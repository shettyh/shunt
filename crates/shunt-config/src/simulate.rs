use std::collections::BTreeMap;
use std::sync::Arc;

use http::header::{HOST, HeaderName, HeaderValue};
use http::{Method, Request};
use serde::{Deserialize, Serialize};
use shunt_engine::{PathMatch, RuntimeRegistry};
use shunt_plugin_sdk::{HookMask, PluginRegistry};

use crate::compiler::SnapshotCompiler;
use crate::error::ConfigError;
use crate::ir::GatewayConfig;
use crate::provider::LoadedConfig;
use crate::schema_registry::PluginSchemaRegistry;
use crate::verify::verify_bundle;

const NON_FAST_PATH_HOOKS: HookMask = HookMask::REQUEST_BODY_BUFFERED
    .union(HookMask::REQUEST_BODY_STREAM)
    .union(HookMask::ON_RESPONSE_BODY_INSPECTED)
    .union(HookMask::RESPONSE_BODY_STREAM);

/// Synthetic HTTP request parameters passed to [`simulate_request`] / [`simulate_request_with_registry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulateInput {
    pub method: String,
    #[serde(default)]
    pub host: Option<String>,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Single plugin execution step on the simulated route's compiled pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedPluginStep {
    /// Plugin attachment layer: `"global"`, `"group"`, or `"route"`.
    pub layer: String,
    pub name: String,
    pub hook_mask: Vec<String>,
    pub fast_path_sync: bool,
}

/// Route shadowing diagnostic surfaced alongside simulation results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulateShadowWarning {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub route_id: Option<String>,
}

/// Result of compiling a [`GatewayConfig`] and simulating route matching and plugin execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulateOutput {
    pub matched_route_id: Option<String>,
    pub route_group_id: Option<String>,
    pub match_kind: Option<String>,
    pub captured_path_params: BTreeMap<String, String>,
    pub effective_upstream: Option<String>,
    pub compiled_hook_mask: Option<String>,
    pub compiled_hook_flags: Vec<String>,
    pub fast_path_eligible: bool,
    pub plugin_chain: Vec<SimulatedPluginStep>,
    pub shadowing_warnings: Vec<SimulateShadowWarning>,
}

/// Compiles `config` using an empty [`PluginRegistry`] and simulates routing for `req`.
///
/// Configurations that attach plugins should call [`simulate_request_with_registry`] with a
/// populated [`PluginRegistry`] so plugin configs are validated and runtime [`HookMask`]s reflect
/// exact compiled behavior.
pub fn simulate_request(
    config: &GatewayConfig,
    req: &SimulateInput,
) -> Result<SimulateOutput, ConfigError> {
    let empty = PluginRegistry::new();
    simulate_request_with_registry(config, &empty, req)
}

/// Compiles `config` with `registry` via [`SnapshotCompiler::compile`], matches `req` with
/// [`shunt_engine::GatewaySnapshot::match_route`], extracts path parameters, attributes plugin
/// layers, computes `fast_path_eligible`, and includes any `route.shadowed` warnings from
/// [`verify_bundle`].
pub fn simulate_request_with_registry(
    config: &GatewayConfig,
    registry: &PluginRegistry,
    req: &SimulateInput,
) -> Result<SimulateOutput, ConfigError> {
    let http_req = build_simulation_request(req)?;
    let cloned_registry = clone_plugin_registry(registry);
    let compiler =
        SnapshotCompiler::new(Arc::new(cloned_registry), Arc::new(RuntimeRegistry::new()));
    let loaded = LoadedConfig {
        source_name: "simulate".to_owned(),
        config: config.clone(),
        digest: String::new(),
    };
    let bundle = compiler.compile(&loaded)?;

    let report = verify_bundle(&bundle, None, false);
    let shadowing_warnings: Vec<SimulateShadowWarning> = report
        .diagnostics
        .into_iter()
        .filter(|d| d.rule == "route.shadowed")
        .map(|d| SimulateShadowWarning {
            code: d.rule,
            message: d.message,
            route_id: d.subject,
        })
        .collect();

    let Some(matched) = bundle.snapshot.match_route(&http_req) else {
        return Ok(SimulateOutput {
            matched_route_id: None,
            route_group_id: None,
            match_kind: None,
            captured_path_params: BTreeMap::new(),
            effective_upstream: None,
            compiled_hook_mask: None,
            compiled_hook_flags: Vec::new(),
            fast_path_eligible: false,
            plugin_chain: Vec::new(),
            shadowing_warnings,
        });
    };

    let match_kind = Some(match_kind_str(&matched.matcher.path).to_owned());
    let mut captured_path_params = BTreeMap::new();
    let params = matched.matcher.path.extract_params(http_req.uri().path());
    for (k, v) in params.iter() {
        captured_path_params.insert(k.to_owned(), v.to_owned());
    }

    let route_idx = bundle
        .snapshot
        .routes
        .iter()
        .position(|r| Arc::ptr_eq(r, matched))
        .ok_or_else(|| {
            ConfigError::Validation(vec![
                "simulate: matched route missing from compiled snapshot".to_owned(),
            ])
        })?;
    let route_ir = &bundle.config.routes[route_idx];
    let route_group_id = route_ir.group.clone();

    let global_len = bundle.config.plugins.len();
    let group_len = route_ir
        .group
        .as_deref()
        .and_then(|gid| bundle.config.route_group(gid))
        .map_or(0, |g| g.plugins.len());

    let schema_reg = PluginSchemaRegistry::builtin();
    let plugin_chain: Vec<SimulatedPluginStep> = matched
        .plugins
        .iter()
        .enumerate()
        .map(|(idx, plugin)| {
            let layer = if idx < global_len {
                "global"
            } else if idx < global_len + group_len {
                "group"
            } else {
                "route"
            };
            let name = plugin.name().to_owned();
            let hook_mask = plugin
                .hook_mask()
                .flag_names()
                .into_iter()
                .map(str::to_owned)
                .collect();
            let fast_path_sync = schema_reg
                .get(&name)
                .is_some_and(|desc| desc.fast_path_sync);
            SimulatedPluginStep {
                layer: layer.to_owned(),
                name,
                hook_mask,
                fast_path_sync,
            }
        })
        .collect();

    let compiled_hook_mask = Some(matched.hook_mask.to_string());
    let compiled_hook_flags = matched
        .hook_mask
        .flag_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let fast_path_eligible = !matched.hook_mask.intersects(NON_FAST_PATH_HOOKS)
        && plugin_chain.iter().all(|step| step.fast_path_sync);

    Ok(SimulateOutput {
        matched_route_id: Some(matched.id.clone()),
        route_group_id,
        match_kind,
        captured_path_params,
        effective_upstream: Some(matched.upstream.clone()),
        compiled_hook_mask,
        compiled_hook_flags,
        fast_path_eligible,
        plugin_chain,
        shadowing_warnings,
    })
}

fn clone_plugin_registry(registry: &PluginRegistry) -> PluginRegistry {
    let mut cloned = PluginRegistry::new();
    for name in registry.plugin_names() {
        if let Some(factory) = registry.get(name) {
            cloned.register_arc(Arc::clone(factory));
        }
    }
    cloned
}

fn build_simulation_request(req: &SimulateInput) -> Result<Request<()>, ConfigError> {
    let method_trimmed = req.method.trim();
    if method_trimmed.is_empty() {
        return Err(ConfigError::Validation(vec![
            "simulate: method cannot be empty".to_owned(),
        ]));
    }
    let method_upper = method_trimmed.to_ascii_uppercase();
    let method = Method::from_bytes(method_upper.as_bytes()).map_err(|err| {
        ConfigError::Validation(vec![format!(
            "simulate: invalid HTTP method `{}`: {err}",
            req.method
        )])
    })?;

    let path_trimmed = req.path.trim();
    if path_trimmed.is_empty() || !path_trimmed.starts_with('/') {
        return Err(ConfigError::Validation(vec![
            "simulate: path must start with `/`".to_owned(),
        ]));
    }

    let mut http_req = Request::builder()
        .method(method)
        .uri(path_trimmed)
        .body(())
        .map_err(|err| {
            ConfigError::Validation(vec![format!(
                "simulate: invalid request path `{path_trimmed}`: {err}"
            )])
        })?;

    for (k, v) in &req.headers {
        let name = HeaderName::from_bytes(k.trim().as_bytes()).map_err(|err| {
            ConfigError::Validation(vec![format!("simulate: invalid header name `{k}`: {err}")])
        })?;
        let val = HeaderValue::from_str(v).map_err(|err| {
            ConfigError::Validation(vec![format!(
                "simulate: invalid header value for `{k}`: {err}"
            )])
        })?;
        http_req.headers_mut().append(name, val);
    }

    if let Some(host) = req.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let host_val = HeaderValue::from_str(host).map_err(|err| {
            ConfigError::Validation(vec![format!("simulate: invalid host `{host}`: {err}")])
        })?;
        http_req.headers_mut().insert(HOST, host_val);
    }

    Ok(http_req)
}

fn match_kind_str(path: &PathMatch) -> &'static str {
    match path {
        PathMatch::Any => "any",
        PathMatch::Exact(_) => "exact",
        PathMatch::Prefix(_) => "prefix",
        PathMatch::Template(_) => "path_template",
        PathMatch::Regex(_) => "path_regex",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use shunt_plugin_sdk::{
        BuildContext, HookMask, HttpPlugin, PluginBuildError, PluginConfig, PluginFactory,
    };
    use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};

    use crate::ir::{
        PluginAttachment, RouteGroupIr, RouteIr, UpstreamEndpointIr, UpstreamIr, UpstreamTlsIr,
    };

    use super::*;

    fn make_upstream(name: &str, url: &str) -> UpstreamIr {
        UpstreamIr {
            name: name.to_owned(),
            endpoints: vec![UpstreamEndpointIr::Url(url.to_owned())],
            http2_only: false,
            connect_timeout_ms: 5_000,
            pool_idle_timeout_ms: 90_000,
            pool_max_idle_per_host: 64,
            unhealthy_threshold: 3,
            unhealthy_cooldown_ms: 10_000,
            tls: UpstreamTlsIr::default(),
            health_check: None,
        }
    }

    fn make_route(id: &str) -> RouteIr {
        RouteIr {
            id: id.to_owned(),
            group: None,
            hosts: Vec::new(),
            path_prefix: None,
            path_exact: None,
            path_template: None,
            path_regex: None,
            methods: Vec::new(),
            headers: BTreeMap::new(),
            upstream: None,
            strip_prefix: None,
            max_body_bytes: None,
            max_attempts: None,
            response_headers_timeout_ms: None,
            idle_chunk_timeout_ms: None,
            allow_websockets: None,
            mirrors: Vec::new(),
            plugins: Vec::new(),
        }
    }

    fn base_config() -> GatewayConfig {
        let mut cfg = GatewayConfig::default();
        cfg.upstreams
            .push(make_upstream("backend_a", "http://127.0.0.1:9001"));
        cfg.upstreams
            .push(make_upstream("backend_b", "http://127.0.0.1:9002"));
        cfg
    }

    fn core_registry() -> PluginRegistry {
        let mut reg = PluginRegistry::new();
        register_builtin_plugins(&mut reg, Arc::new(PrometheusMetrics::new()));
        reg
    }

    struct BufferingCustomPlugin;
    impl HttpPlugin for BufferingCustomPlugin {
        fn name(&self) -> &str {
            "custom-buffer"
        }
        fn hook_mask(&self) -> HookMask {
            HookMask::REQUEST_BODY_BUFFERED
        }
    }
    struct BufferingCustomFactory;
    impl PluginFactory for BufferingCustomFactory {
        fn name(&self) -> &str {
            "custom-buffer"
        }
        fn build(
            &self,
            _config: &PluginConfig,
            _ctx: &BuildContext,
        ) -> Result<Arc<dyn HttpPlugin>, PluginBuildError> {
            Ok(Arc::new(BufferingCustomPlugin))
        }
    }

    struct SyncUnknownPlugin;
    impl HttpPlugin for SyncUnknownPlugin {
        fn name(&self) -> &str {
            "custom-sync"
        }
        fn hook_mask(&self) -> HookMask {
            HookMask::ON_REQUEST_HEADERS
        }
    }
    struct SyncUnknownFactory;
    impl PluginFactory for SyncUnknownFactory {
        fn name(&self) -> &str {
            "custom-sync"
        }
        fn build(
            &self,
            _config: &PluginConfig,
            _ctx: &BuildContext,
        ) -> Result<Arc<dyn HttpPlugin>, PluginBuildError> {
            Ok(Arc::new(SyncUnknownPlugin))
        }
    }

    #[test]
    fn simulates_all_match_kinds_params_query_host_and_headers() {
        let mut cfg = base_config();
        cfg.routes = vec![
            RouteIr {
                path_exact: Some("/healthz".to_owned()),
                methods: vec!["GET".to_owned()],
                upstream: Some("backend_a".to_owned()),
                ..make_route("exact_health")
            },
            RouteIr {
                hosts: vec!["*.api.example.com".to_owned()],
                path_template: Some("/v1/orders/{order_id}/{*rest}".to_owned()),
                methods: vec!["POST".to_owned()],
                headers: BTreeMap::from([("x-env".to_owned(), "prod".to_owned())]),
                upstream: Some("backend_b".to_owned()),
                ..make_route("tpl_order")
            },
            RouteIr {
                path_regex: Some(r"^/users/(?P<uid>[0-9]+)/profile$".to_owned()),
                upstream: Some("backend_a".to_owned()),
                ..make_route("re_user")
            },
            RouteIr {
                path_prefix: Some("/assets".to_owned()),
                upstream: Some("backend_b".to_owned()),
                ..make_route("prefix_static")
            },
            RouteIr {
                upstream: Some("backend_a".to_owned()),
                ..make_route("catchall")
            },
        ];

        let out_exact = simulate_request(
            &cfg,
            &SimulateInput {
                method: "get".to_owned(),
                host: None,
                path: "/healthz?check=1".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(out_exact.matched_route_id.as_deref(), Some("exact_health"));
        assert_eq!(out_exact.match_kind.as_deref(), Some("exact"));
        assert!(out_exact.captured_path_params.is_empty());
        assert_eq!(out_exact.effective_upstream.as_deref(), Some("backend_a"));
        assert_eq!(out_exact.compiled_hook_mask.as_deref(), Some("EMPTY"));
        assert!(out_exact.compiled_hook_flags.is_empty());
        assert!(out_exact.fast_path_eligible);

        let out_tpl = simulate_request(
            &cfg,
            &SimulateInput {
                method: "POST".to_owned(),
                host: Some("v2.API.Example.com:8443".to_owned()),
                path: "/v1/orders/ord-99/items/sku-1?dry=true".to_owned(),
                headers: BTreeMap::from([("x-env".to_owned(), "prod".to_owned())]),
            },
        )
        .unwrap();
        assert_eq!(out_tpl.matched_route_id.as_deref(), Some("tpl_order"));
        assert_eq!(out_tpl.match_kind.as_deref(), Some("path_template"));
        assert_eq!(
            out_tpl.captured_path_params,
            BTreeMap::from([
                ("order_id".to_owned(), "ord-99".to_owned()),
                ("rest".to_owned(), "items/sku-1".to_owned()),
            ])
        );
        assert_eq!(out_tpl.effective_upstream.as_deref(), Some("backend_b"));

        let out_re = simulate_request(
            &cfg,
            &SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/users/42/profile".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(out_re.matched_route_id.as_deref(), Some("re_user"));
        assert_eq!(out_re.match_kind.as_deref(), Some("path_regex"));
        assert_eq!(
            out_re.captured_path_params,
            BTreeMap::from([("uid".to_owned(), "42".to_owned())])
        );

        let out_prefix = simulate_request(
            &cfg,
            &SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/assets/app.js".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(
            out_prefix.matched_route_id.as_deref(),
            Some("prefix_static")
        );
        assert_eq!(out_prefix.match_kind.as_deref(), Some("prefix"));

        let out_any = simulate_request(
            &cfg,
            &SimulateInput {
                method: "DELETE".to_owned(),
                host: None,
                path: "/anything".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(out_any.matched_route_id.as_deref(), Some("catchall"));
        assert_eq!(out_any.match_kind.as_deref(), Some("any"));
    }

    #[test]
    fn simulates_layered_plugin_chain_fast_path_and_shadowing_warnings() {
        let mut cfg = base_config();
        cfg.plugins.push(PluginAttachment {
            id: None,
            name: "request-id".to_owned(),
            config: json!({ "echo_in_response": false }),
        });
        cfg.route_groups.push(RouteGroupIr {
            id: "api_v1".to_owned(),
            path_prefix: Some("/api".to_owned()),
            upstream: Some("backend_a".to_owned()),
            plugins: vec![PluginAttachment {
                id: None,
                name: "rate-limit".to_owned(),
                config: json!({ "requests_per_second": 50.0, "burst": 10 }),
            }],
            ..Default::default()
        });
        cfg.routes = vec![
            RouteIr {
                group: Some("api_v1".to_owned()),
                path_prefix: Some("/v1".to_owned()),
                plugins: vec![PluginAttachment {
                    id: None,
                    name: "access-log".to_owned(),
                    config: json!({}),
                }],
                ..make_route("broad_prefix")
            },
            RouteIr {
                group: Some("api_v1".to_owned()),
                path_exact: Some("/v1/users".to_owned()),
                ..make_route("shadowed_exact")
            },
        ];

        let reg = core_registry();
        let out = simulate_request_with_registry(
            &cfg,
            &reg,
            &SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/api/v1/users".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();

        assert_eq!(out.matched_route_id.as_deref(), Some("broad_prefix"));
        assert_eq!(out.route_group_id.as_deref(), Some("api_v1"));
        assert_eq!(out.effective_upstream.as_deref(), Some("backend_a"));
        assert_eq!(out.match_kind.as_deref(), Some("prefix"));
        assert!(out.fast_path_eligible);
        assert_eq!(
            out.plugin_chain,
            vec![
                SimulatedPluginStep {
                    layer: "global".to_owned(),
                    name: "request-id".to_owned(),
                    hook_mask: vec!["on_request_headers".to_owned()],
                    fast_path_sync: true,
                },
                SimulatedPluginStep {
                    layer: "group".to_owned(),
                    name: "rate-limit".to_owned(),
                    hook_mask: vec![
                        "on_request_headers".to_owned(),
                        "on_response_headers".to_owned(),
                    ],
                    fast_path_sync: true,
                },
                SimulatedPluginStep {
                    layer: "route".to_owned(),
                    name: "access-log".to_owned(),
                    hook_mask: vec!["on_request_headers".to_owned(), "on_complete".to_owned()],
                    fast_path_sync: true,
                },
            ]
        );
        assert_eq!(out.shadowing_warnings.len(), 1);
        assert_eq!(out.shadowing_warnings[0].code, "route.shadowed");
        assert_eq!(
            out.shadowing_warnings[0].route_id.as_deref(),
            Some("shadowed_exact")
        );

        // `simulate_request` with empty registry rejects configs containing plugins.
        assert!(
            simulate_request(
                &cfg,
                &SimulateInput {
                    method: "GET".to_owned(),
                    host: None,
                    path: "/api/v1/users".to_owned(),
                    headers: BTreeMap::new(),
                }
            )
            .is_err()
        );
    }

    #[test]
    fn fast_path_is_false_for_buffering_streaming_or_unknown_plugins() {
        let mut reg = core_registry();
        reg.register(BufferingCustomFactory);
        reg.register(SyncUnknownFactory);

        let mut cfg = base_config();
        cfg.routes = vec![
            RouteIr {
                path_exact: Some("/compressed".to_owned()),
                upstream: Some("backend_a".to_owned()),
                plugins: vec![PluginAttachment {
                    id: None,
                    name: "compression".to_owned(),
                    config: json!({}),
                }],
                ..make_route("streaming_compression")
            },
            RouteIr {
                path_exact: Some("/buffered".to_owned()),
                upstream: Some("backend_a".to_owned()),
                plugins: vec![PluginAttachment {
                    id: None,
                    name: "custom-buffer".to_owned(),
                    config: json!({}),
                }],
                ..make_route("buffered_custom")
            },
            RouteIr {
                path_exact: Some("/unlisted".to_owned()),
                upstream: Some("backend_a".to_owned()),
                plugins: vec![PluginAttachment {
                    id: None,
                    name: "custom-sync".to_owned(),
                    config: json!({}),
                }],
                ..make_route("unlisted_sync")
            },
        ];

        let out_comp = simulate_request_with_registry(
            &cfg,
            &reg,
            &SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/compressed".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert!(!out_comp.fast_path_eligible);

        let out_buf = simulate_request_with_registry(
            &cfg,
            &reg,
            &SimulateInput {
                method: "POST".to_owned(),
                host: None,
                path: "/buffered".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert!(!out_buf.fast_path_eligible);

        let out_unlisted = simulate_request_with_registry(
            &cfg,
            &reg,
            &SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/unlisted".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert!(!out_unlisted.fast_path_eligible);
        assert!(!out_unlisted.plugin_chain[0].fast_path_sync);
    }

    #[test]
    fn no_match_and_invalid_inputs_behave_cleanly() {
        let mut cfg = base_config();
        cfg.routes.push(RouteIr {
            path_exact: Some("/ping".to_owned()),
            methods: vec!["GET".to_owned()],
            upstream: Some("backend_a".to_owned()),
            ..make_route("only_get")
        });

        let miss = simulate_request(
            &cfg,
            &SimulateInput {
                method: "POST".to_owned(),
                host: None,
                path: "/ping".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert!(miss.matched_route_id.is_none());
        assert!(miss.match_kind.is_none());
        assert!(miss.effective_upstream.is_none());
        assert!(miss.compiled_hook_mask.is_none());
        assert!(!miss.fast_path_eligible);
        assert!(miss.plugin_chain.is_empty());

        for bad in [
            SimulateInput {
                method: "".to_owned(),
                host: None,
                path: "/ping".to_owned(),
                headers: BTreeMap::new(),
            },
            SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "ping".to_owned(),
                headers: BTreeMap::new(),
            },
            SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/ping".to_owned(),
                headers: BTreeMap::from([("bad header".to_owned(), "v".to_owned())]),
            },
        ] {
            assert!(matches!(
                simulate_request(&cfg, &bad),
                Err(ConfigError::Validation(_))
            ));
        }
    }
}
