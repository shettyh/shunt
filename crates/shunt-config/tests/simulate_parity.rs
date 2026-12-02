use std::collections::BTreeMap;
use std::sync::Arc;

use http::header::{HOST, HeaderName, HeaderValue};
use http::{Method, Request};
use proptest::prelude::*;
use serde_json::json;
use shunt_config::{
    GatewayConfig, LoadedConfig, PluginAttachment, PluginSchemaRegistry, RouteGroupIr, RouteIr,
    SimulateInput, SnapshotCompiler, UpstreamEndpointIr, UpstreamIr, UpstreamTlsIr,
    simulate_request, simulate_request_with_registry,
};
use shunt_engine::RuntimeRegistry;
use shunt_plugin_sdk::{HookMask, PluginRegistry};
use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};

#[derive(Debug, Clone)]
enum GenPathKind {
    Exact(String),
    Prefix(String),
    Template(String),
    Regex(String),
    Any,
}

fn arb_segment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("v1".to_owned()),
        Just("users".to_owned()),
        Just("orders".to_owned()),
        Just("items".to_owned()),
        Just("healthz".to_owned()),
        Just("42".to_owned()),
        Just("abc".to_owned()),
    ]
}

fn arb_path_kind() -> impl Strategy<Value = GenPathKind> {
    prop_oneof![
        // Exact
        prop::collection::vec(arb_segment(), 1..=3)
            .prop_map(|segs| GenPathKind::Exact(format!("/{}", segs.join("/")))),
        // Prefix
        prop::collection::vec(arb_segment(), 1..=2)
            .prop_map(|segs| GenPathKind::Prefix(format!("/{}", segs.join("/")))),
        // Template
        (arb_segment(), any::<bool>()).prop_map(|(prefix, use_wildcard)| {
            if use_wildcard {
                GenPathKind::Template(format!("/{prefix}/{{id}}/{{*rest}}"))
            } else {
                GenPathKind::Template(format!("/{prefix}/{{id}}/detail"))
            }
        }),
        // Regex
        arb_segment().prop_map(|prefix| {
            GenPathKind::Regex(format!(r"^/{prefix}/(?P<item>[a-z0-9]+)/info$"))
        }),
        // Any
        Just(GenPathKind::Any),
    ]
}

fn arb_hosts() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        Just(vec![]),
        Just(vec!["api.example.com".to_owned()]),
        Just(vec!["*.example.com".to_owned()]),
        Just(vec!["internal.local".to_owned()]),
    ]
}

fn arb_methods() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        Just(vec![]),
        Just(vec!["GET".to_owned()]),
        Just(vec!["POST".to_owned()]),
        Just(vec!["GET".to_owned(), "POST".to_owned()]),
    ]
}

fn arb_headers() -> impl Strategy<Value = BTreeMap<String, String>> {
    prop_oneof![
        Just(BTreeMap::new()),
        Just(BTreeMap::from([("x-env".to_owned(), "prod".to_owned())])),
        Just(BTreeMap::from([("x-env".to_owned(), "staging".to_owned())])),
    ]
}

fn arb_route_spec() -> impl Strategy<
    Value = (
        GenPathKind,
        Vec<String>,
        Vec<String>,
        BTreeMap<String, String>,
        bool,
        u8,
    ),
> {
    (
        arb_path_kind(),
        arb_hosts(),
        arb_methods(),
        arb_headers(),
        any::<bool>(),
        0u8..3,
    )
}

fn arb_request() -> impl Strategy<Value = SimulateInput> {
    let method = prop_oneof![
        Just("GET".to_owned()),
        Just("get".to_owned()),
        Just("POST".to_owned()),
        Just("post".to_owned()),
        Just("DELETE".to_owned()),
    ];
    let host = prop_oneof![
        Just(None),
        Just(Some("api.example.com".to_owned())),
        Just(Some("v2.EXAMPLE.com:8443".to_owned())),
        Just(Some("internal.local".to_owned())),
        Just(Some("unknown.test".to_owned())),
    ];
    let path = prop_oneof![
        prop::collection::vec(arb_segment(), 1..=4).prop_map(|segs| format!("/{}", segs.join("/"))),
        (arb_segment(), arb_segment()).prop_map(|(p, id)| format!("/{p}/{id}/detail?verbose=1")),
        (arb_segment(), arb_segment(), arb_segment())
            .prop_map(|(p, id, tail)| format!("/{p}/{id}/{tail}/extra?foo=bar")),
        (arb_segment(), arb_segment()).prop_map(|(p, item)| format!("/{p}/{item}/info")),
        Just("/".to_owned()),
    ];
    let headers = prop_oneof![
        Just(BTreeMap::new()),
        Just(BTreeMap::from([("x-env".to_owned(), "prod".to_owned())])),
        Just(BTreeMap::from([("x-env".to_owned(), "staging".to_owned())])),
        Just(BTreeMap::from([("x-other".to_owned(), "1".to_owned())])),
    ];
    (method, host, path, headers).prop_map(|(method, host, path, headers)| SimulateInput {
        method,
        host,
        path,
        headers,
    })
}

fn build_http_req(input: &SimulateInput) -> Request<()> {
    let method = Method::from_bytes(input.method.trim().to_ascii_uppercase().as_bytes()).unwrap();
    let mut req = Request::builder()
        .method(method)
        .uri(input.path.trim())
        .body(())
        .unwrap();
    for (k, v) in &input.headers {
        let name = HeaderName::from_bytes(k.as_bytes()).unwrap();
        let val = HeaderValue::from_str(v).unwrap();
        req.headers_mut().append(name, val);
    }
    if let Some(host) = input
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        req.headers_mut()
            .insert(HOST, HeaderValue::from_str(host).unwrap());
    }
    req
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn simulate_matches_gateway_snapshot_across_linear_and_indexed_dispatchers(
        specs in prop::collection::vec(arb_route_spec(), 1..=26),
        req in arb_request(),
        with_plugins in any::<bool>(),
    ) {
        let mut cfg = GatewayConfig {
            upstreams: vec![
                UpstreamIr {
                    name: "up_a".to_owned(),
                    endpoints: vec![UpstreamEndpointIr::Url("http://127.0.0.1:9001".to_owned())],
                    http2_only: false,
                    connect_timeout_ms: 5_000,
                    pool_idle_timeout_ms: 90_000,
                    pool_max_idle_per_host: 64,
                    unhealthy_threshold: 3,
                    unhealthy_cooldown_ms: 10_000,
                    tls: UpstreamTlsIr::default(),
                    health_check: None,
                },
                UpstreamIr {
                    name: "up_b".to_owned(),
                    endpoints: vec![UpstreamEndpointIr::Url("http://127.0.0.1:9002".to_owned())],
                    http2_only: false,
                    connect_timeout_ms: 5_000,
                    pool_idle_timeout_ms: 90_000,
                    pool_max_idle_per_host: 64,
                    unhealthy_threshold: 3,
                    unhealthy_cooldown_ms: 10_000,
                    tls: UpstreamTlsIr::default(),
                    health_check: None,
                },
            ],
            ..Default::default()
        };

        if with_plugins {
            cfg.plugins.push(PluginAttachment {
                id: None,
                name: "request-id".to_owned(),
                config: json!({}),
            });
            cfg.route_groups.push(RouteGroupIr {
                id: "grp".to_owned(),
                upstream: Some("up_a".to_owned()),
                plugins: vec![PluginAttachment {
                    id: None,
                    name: "access-log".to_owned(),
                    config: json!({}),
                }],
                ..Default::default()
            });
        }

        for (idx, (kind, hosts, methods, headers, use_up_b, plugin_kind)) in specs.into_iter().enumerate() {
            let mut route = RouteIr {
                id: format!("r_{idx}"),
                group: if with_plugins && idx % 2 == 0 {
                    Some("grp".to_owned())
                } else {
                    None
                },
                hosts,
                path_prefix: None,
                path_exact: None,
                path_template: None,
                path_regex: None,
                methods,
                headers,
                upstream: Some(if use_up_b { "up_b" } else { "up_a" }.to_owned()),
                strip_prefix: None,
                max_body_bytes: None,
                max_attempts: None,
                response_headers_timeout_ms: None,
                idle_chunk_timeout_ms: None,
                allow_websockets: None,
                mirrors: Vec::new(),
                plugins: Vec::new(),
            };
            match kind {
                GenPathKind::Exact(p) => route.path_exact = Some(p),
                GenPathKind::Prefix(p) => route.path_prefix = Some(p),
                GenPathKind::Template(pattern) => route.path_template = Some(pattern),
                GenPathKind::Regex(re) => route.path_regex = Some(re),
                GenPathKind::Any => {}
            }
            if with_plugins {
                match plugin_kind {
                    1 => route.plugins.push(PluginAttachment {
                        id: None,
                        name: "compression".to_owned(),
                        config: json!({}),
                    }),
                    2 => route.plugins.push(PluginAttachment {
                        id: None,
                        name: "rate-limit".to_owned(),
                        config: json!({ "requests_per_second": 100.0, "burst": 50 }),
                    }),
                    _ => {}
                }
            }
            cfg.routes.push(route);
        }

        let mut reg = PluginRegistry::new();
        register_builtin_plugins(&mut reg, Arc::new(PrometheusMetrics::new()));

        let sim = simulate_request_with_registry(&cfg, &reg, &req).unwrap();
        if !with_plugins {
            let sim_no_reg = simulate_request(&cfg, &req).unwrap();
            prop_assert_eq!(&sim, &sim_no_reg);
        }

        // Compile reference snapshot directly and compare match_route & match_route_linear.
        let compiler = SnapshotCompiler::new(Arc::new(reg), Arc::new(RuntimeRegistry::new()));
        let loaded = LoadedConfig {
            source_name: "parity-test".to_owned(),
            config: cfg.clone(),
            digest: String::new(),
        };
        let bundle = compiler.compile(&loaded).unwrap();

        let http_req = build_http_req(&req);
        let indexed_match = bundle.snapshot.match_route(&http_req);
        let linear_match = bundle.snapshot.match_route_linear(&http_req);
        prop_assert_eq!(
            indexed_match.map(|r| &r.id),
            linear_match.map(|r| &r.id),
            "RouteIndex vs linear mismatch on {} {}",
            req.method,
            req.path
        );

        match indexed_match {
            None => {
                prop_assert!(sim.matched_route_id.is_none());
                prop_assert!(sim.effective_upstream.is_none());
                prop_assert!(sim.compiled_hook_mask.is_none());
                prop_assert!(!sim.fast_path_eligible);
                prop_assert!(sim.plugin_chain.is_empty());
            }
            Some(matched) => {
                prop_assert_eq!(sim.matched_route_id.as_deref(), Some(matched.id.as_str()));
                prop_assert_eq!(sim.effective_upstream.as_deref(), Some(matched.upstream.as_str()));
                let expected_mask = matched.hook_mask.to_string();
                prop_assert_eq!(sim.compiled_hook_mask.as_deref(), Some(expected_mask.as_str()));
                let expected_flags: Vec<String> = matched
                    .hook_mask
                    .flag_names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                prop_assert_eq!(&sim.compiled_hook_flags, &expected_flags);

                let expected_params: BTreeMap<String, String> = matched
                    .matcher
                    .path
                    .extract_params(http_req.uri().path())
                    .iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect();
                prop_assert_eq!(&sim.captured_path_params, &expected_params);

                let schema_reg = PluginSchemaRegistry::builtin();
                let non_fast = HookMask::REQUEST_BODY_BUFFERED
                    | HookMask::REQUEST_BODY_STREAM
                    | HookMask::ON_RESPONSE_BODY_INSPECTED
                    | HookMask::RESPONSE_BODY_STREAM;
                let expected_fast = !matched.hook_mask.intersects(non_fast)
                    && matched.plugins.iter().all(|p| {
                        schema_reg.get(p.name()).is_some_and(|d| d.fast_path_sync)
                    });
                prop_assert_eq!(sim.fast_path_eligible, expected_fast);
                prop_assert_eq!(sim.plugin_chain.len(), matched.plugins.len());
            }
        }
    }
}
