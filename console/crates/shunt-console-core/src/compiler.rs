use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use serde_json::Value;
use shunt_ai::{AiMetrics, register_ai_plugins};
use shunt_config::{
    AdminConfig, GatewayConfig, LoadedConfig, PluginAttachment, PluginSchemaRegistry, RouteGroupIr,
    RouteIr, ServerConfig, Severity, SnapshotCompiler, StateBackendKind, StateConfig,
    TelemetryConfig, UpstreamIr, VerifyReport, verify_bundle,
};
use shunt_engine::RuntimeRegistry;
use shunt_mcp::{McpMetrics, register_mcp_plugins};
use shunt_plugin_sdk::PluginRegistry;
use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};

use crate::crypto::{sha256_hex, sha256_prefixed};
use crate::diff::{is_secret_key, url_has_embedded_credentials};
use crate::error::{ConsoleError, DiagnosticItem};
use crate::models::{
    ExtractedSecretRef, TopologyResource, TopologyResourceKind, ValidateDraftResult,
};

const DUMMY_ED25519_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n";

/// Output of compiling relational cluster draft resources into canonical `GatewayConfig` IR.
pub struct CompiledTopology {
    pub config: GatewayConfig,
    /// Redacted canonical TOML (safe for storage, UI preview, diffs, and `export.toml`).
    pub redacted_toml: String,
    pub digest: String,
    pub verify_report: VerifyReport,
    pub diagnostics: Vec<DiagnosticItem>,
    pub route_count: usize,
    pub upstream_count: usize,
}

/// Compiles normalized `topology_resources` into canonical Shunt `GatewayConfig` IR and runs
/// Shunt's exact `GatewayConfig::validate()`, `SnapshotCompiler::compile()`, and `verify_bundle()`.
pub struct ConsoleCompiler;

impl ConsoleCompiler {
    /// Builds a `GatewayConfig` from relational cluster resources.
    pub fn assemble_gateway_config(
        resources: &[TopologyResource],
    ) -> Result<GatewayConfig, ConsoleError> {
        let mut cfg = GatewayConfig::default();

        let mut sorted: Vec<&TopologyResource> = resources
            .iter()
            .filter(|r| r.draft_state != "deleted")
            .collect();
        sorted.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then(a.slug.cmp(&b.slug)));

        for res in sorted {
            match res.kind {
                TopologyResourceKind::Server => {
                    cfg.server =
                        serde_json::from_value::<ServerConfig>(res.spec.clone()).map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid server resource `{}`: {e}",
                                res.slug
                            ))
                        })?;
                }
                TopologyResourceKind::Admin => {
                    cfg.admin =
                        serde_json::from_value::<AdminConfig>(res.spec.clone()).map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid admin resource `{}`: {e}",
                                res.slug
                            ))
                        })?;
                }
                TopologyResourceKind::State => {
                    cfg.state =
                        serde_json::from_value::<StateConfig>(res.spec.clone()).map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid state resource `{}`: {e}",
                                res.slug
                            ))
                        })?;
                }
                TopologyResourceKind::Telemetry => {
                    cfg.telemetry = serde_json::from_value::<TelemetryConfig>(res.spec.clone())
                        .map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid telemetry resource `{}`: {e}",
                                res.slug
                            ))
                        })?;
                }
                TopologyResourceKind::GlobalPlugin => {
                    let plugin = serde_json::from_value::<PluginAttachment>(res.spec.clone())
                        .map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid global_plugin `{}`: {e}",
                                res.slug
                            ))
                        })?;
                    cfg.plugins.push(plugin);
                }
                TopologyResourceKind::Upstream => {
                    let mut up =
                        serde_json::from_value::<UpstreamIr>(res.spec.clone()).map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid upstream `{}`: {e}",
                                res.slug
                            ))
                        })?;
                    if up.name.is_empty() {
                        up.name = res.slug.clone();
                    }
                    cfg.upstreams.push(up);
                }
                TopologyResourceKind::RouteGroup => {
                    let mut rg =
                        serde_json::from_value::<RouteGroupIr>(res.spec.clone()).map_err(|e| {
                            ConsoleError::BadRequest(format!(
                                "invalid route_group `{}`: {e}",
                                res.slug
                            ))
                        })?;
                    if rg.id.is_empty() {
                        rg.id = res.slug.clone();
                    }
                    cfg.route_groups.push(rg);
                }
                TopologyResourceKind::Route => {
                    let mut r =
                        serde_json::from_value::<RouteIr>(res.spec.clone()).map_err(|e| {
                            ConsoleError::BadRequest(format!("invalid route `{}`: {e}", res.slug))
                        })?;
                    if r.id.is_empty() {
                        r.id = res.slug.clone();
                    }
                    cfg.routes.push(r);
                }
            }
        }

        Ok(cfg)
    }

    /// Validates, dry-run compiles against all registered Shunt plugins (`shunt-plugins`,
    /// `shunt-ai`, `shunt-mcp`), and runs `shunt verify` on the assembled draft.
    pub fn compile_and_verify(
        cluster_slug: &str,
        resources: &[TopologyResource],
        strict: bool,
    ) -> Result<CompiledTopology, ConsoleError> {
        Self::compile_and_verify_with_resolver(
            cluster_slug,
            resources,
            strict,
            None::<fn(&str) -> Result<String, ConsoleError>>,
        )
    }

    /// Validates and compiles a cluster draft using an optional Vault secret resolver for
    /// dry-run compilation while keeping `redacted_toml` and `digest` strictly redacted.
    pub fn compile_and_verify_with_resolver<F>(
        cluster_slug: &str,
        resources: &[TopologyResource],
        strict: bool,
        mut resolver: Option<F>,
    ) -> Result<CompiledTopology, ConsoleError>
    where
        F: FnMut(&str) -> Result<String, ConsoleError>,
    {
        let cfg = Self::assemble_gateway_config(resources)?;
        let redacted_toml = toml::to_string_pretty(&cfg).map_err(|e| {
            ConsoleError::Internal(format!("failed to serialize canonical shunt.toml: {e}"))
        })?;
        let digest = sha256_prefixed(redacted_toml.as_bytes());

        // Substitute Vault values (if resolved) or type-aware safe placeholders during dry-run
        // compilation only. `redacted_toml` and `digest` remain untouched.
        let mut dry_run_val = serde_json::to_value(&cfg)
            .map_err(|e| ConsoleError::Internal(format!("serialize config for dry-run: {e}")))?;

        inject_ai_sync_defaults_in_value(&mut dry_run_val);
        inject_mcp_sync_defaults_in_value(&mut dry_run_val);
        inject_telemetry_defaults_in_value(&mut dry_run_val, None);

        let mut missing_warnings = Vec::new();
        let mut unresolved_tls = false;
        substitute_dry_run_secrets(
            &mut dry_run_val,
            &[],
            resolver.as_mut(),
            &mut missing_warnings,
            &mut unresolved_tls,
        );

        let mut dry_run_cfg: GatewayConfig = serde_json::from_value(dry_run_val).map_err(|e| {
            ConsoleError::Internal(format!("deserialize dry-run config failed: {e}"))
        })?;
        if unresolved_tls {
            dry_run_cfg.server.tls = None;
        }

        // 1. Validate canonical IR.
        if let Err(err) = dry_run_cfg.validate() {
            let diagnostics = vec![DiagnosticItem {
                severity: "error".to_owned(),
                rule: "ir.validate".to_owned(),
                subject: None,
                message: err.to_string(),
            }];
            return Err(ConsoleError::Validation {
                message: err.to_string(),
                diagnostics,
            });
        }

        // 2. Dry-run compile through SnapshotCompiler with all 30 plugin packs.
        let compiler = build_validation_compiler();
        let loaded = LoadedConfig {
            source_name: format!("console:{cluster_slug}:draft"),
            config: dry_run_cfg,
            digest: digest.clone(),
        };

        let bundle = compiler
            .compile(&loaded)
            .map_err(|err| ConsoleError::Validation {
                message: err.to_string(),
                diagnostics: vec![DiagnosticItem {
                    severity: "error".to_owned(),
                    rule: "snapshot.compile".to_owned(),
                    subject: None,
                    message: err.to_string(),
                }],
            })?;

        let mut verify_report = verify_bundle(&bundle, None, strict);
        let mut diagnostics: Vec<DiagnosticItem> = verify_report
            .diagnostics
            .iter()
            .map(|d| DiagnosticItem {
                severity: match d.severity {
                    Severity::Error => "error".to_owned(),
                    Severity::Warning => "warning".to_owned(),
                    Severity::Info => "info".to_owned(),
                },
                rule: d.rule.clone(),
                subject: d.subject.clone(),
                message: d.message.clone(),
            })
            .collect();

        if !missing_warnings.is_empty() {
            verify_report.warnings += missing_warnings.len();
            if strict {
                verify_report.passed = false;
            }
            diagnostics.extend(missing_warnings);
        }

        Ok(CompiledTopology {
            route_count: bundle.inspect.routes.len(),
            upstream_count: bundle.inspect.upstreams.len(),
            config: cfg,
            redacted_toml,
            digest,
            verify_report,
            diagnostics,
        })
    }

    /// Runs validation and returns a structured report without failing on verify errors
    /// (for interactive UI live validation).
    pub fn validate_preview(
        cluster_slug: &str,
        resources: &[TopologyResource],
    ) -> Result<ValidateDraftResult, ConsoleError> {
        Self::validate_preview_with_resolver(
            cluster_slug,
            resources,
            None::<fn(&str) -> Result<String, ConsoleError>>,
        )
    }

    /// Runs live validation preview using an optional Vault resolver so existing Vault secrets
    /// (e.g. TLS PEMs, JWKS, Redis URLs) validate realistically.
    pub fn validate_preview_with_resolver<F>(
        cluster_slug: &str,
        resources: &[TopologyResource],
        resolver: Option<F>,
    ) -> Result<ValidateDraftResult, ConsoleError>
    where
        F: FnMut(&str) -> Result<String, ConsoleError>,
    {
        match Self::compile_and_verify_with_resolver(cluster_slug, resources, false, resolver) {
            Ok(compiled) => Ok(ValidateDraftResult {
                valid: compiled.verify_report.passed,
                errors: compiled.verify_report.errors,
                warnings: compiled.verify_report.warnings,
                infos: compiled.verify_report.infos,
                digest: compiled.digest,
                compiled_toml: compiled.redacted_toml,
                diagnostics: compiled.diagnostics,
                route_count: compiled.route_count,
                upstream_count: compiled.upstream_count,
            }),
            Err(ConsoleError::Validation { diagnostics, .. }) => {
                let cfg = Self::assemble_gateway_config(resources).unwrap_or_default();
                let compiled_toml = toml::to_string_pretty(&cfg).unwrap_or_default();
                let digest = sha256_prefixed(compiled_toml.as_bytes());
                Ok(ValidateDraftResult {
                    valid: false,
                    errors: diagnostics.len(),
                    warnings: 0,
                    infos: 0,
                    digest,
                    compiled_toml,
                    diagnostics,
                    route_count: cfg.routes.len(),
                    upstream_count: cfg.upstreams.len(),
                })
            }
            Err(other) => Err(other),
        }
    }

    /// Resolves `secret:<slug>` references and injects default Channel 2 sync namespaces and
    /// managed telemetry/audit defaults inside a compiled TOML string for delivery over Channel 1.
    pub fn resolve_secrets_for_delivery<F>(
        compiled_toml: &str,
        resolver: F,
    ) -> Result<String, ConsoleError>
    where
        F: FnMut(&str) -> Result<String, ConsoleError>,
    {
        Self::resolve_secrets_for_delivery_with_revision(compiled_toml, None, resolver)
    }

    /// Revision-aware variant of [`Self::resolve_secrets_for_delivery`] that also stamps
    /// `telemetry.resource_attributes["shunt.revision"]` when telemetry export is active.
    pub fn resolve_secrets_for_delivery_with_revision<F>(
        compiled_toml: &str,
        revision: Option<u64>,
        mut resolver: F,
    ) -> Result<String, ConsoleError>
    where
        F: FnMut(&str) -> Result<String, ConsoleError>,
    {
        let cfg: GatewayConfig = toml::from_str(compiled_toml).map_err(|e| {
            ConsoleError::Internal(format!("re-parse stored revision TOML failed: {e}"))
        })?;
        let mut val = serde_json::to_value(&cfg)
            .map_err(|e| ConsoleError::Internal(format!("serialize revision config: {e}")))?;
        let mut changed = inject_ai_sync_defaults_in_value(&mut val);
        changed |= inject_mcp_sync_defaults_in_value(&mut val);
        changed |= inject_telemetry_defaults_in_value(&mut val, revision);
        resolve_json_secrets(&mut val, &mut resolver, &mut changed)?;
        if !changed {
            return Ok(compiled_toml.to_owned());
        }
        let resolved_cfg: GatewayConfig = serde_json::from_value(val).map_err(|e| {
            ConsoleError::Internal(format!("deserialize resolved revision config: {e}"))
        })?;
        toml::to_string_pretty(&resolved_cfg)
            .map_err(|e| ConsoleError::Internal(format!("serialize resolved delivery TOML: {e}")))
    }

    /// Walks a parsed `GatewayConfig`, extracts inline secrets from TLS, state, telemetry, and
    /// schema-declared `secret_fields` across all 30 plugins, deduplicates identical values via
    /// SHA-256, and rewrites them to `"secret:<slug>"`.
    ///
    /// Returns `(rewritten_config, Vec<(ExtractedSecretRef, plaintext_value)>)`.
    pub fn extract_inline_secrets(
        cfg: &GatewayConfig,
        existing_cluster_slugs: &HashSet<String>,
    ) -> Result<(GatewayConfig, Vec<(ExtractedSecretRef, String)>), ConsoleError> {
        let mut val = serde_json::to_value(cfg)
            .map_err(|e| ConsoleError::Internal(format!("serialize config for extraction: {e}")))?;

        let mut extractor = SecretExtractor {
            existing_cluster_slugs,
            hash_to_slug: BTreeMap::new(),
            used_slugs: HashSet::new(),
            extracted: Vec::new(),
        };

        // 1. server.tls PEM fields
        if let Some(tls) = val
            .get_mut("server")
            .and_then(|s| s.get_mut("tls"))
            .and_then(Value::as_object_mut)
        {
            for (field, hint) in [
                ("cert_pem", "tls-cert"),
                ("key_pem", "tls-key"),
                ("client_ca_pem", "tls-client-ca"),
            ] {
                if let Some(leaf) = tls.get_mut(field) {
                    extractor.extract_leaf(leaf, &format!("server.tls.{field}"), hint);
                }
            }
            if let Some(sni_arr) = tls.get_mut("sni").and_then(Value::as_array_mut) {
                for (idx, entry) in sni_arr.iter_mut().enumerate() {
                    if let Some(obj) = entry.as_object_mut() {
                        let host = obj
                            .get("host")
                            .and_then(Value::as_str)
                            .unwrap_or("sni")
                            .to_owned();
                        for (field, suffix) in [("cert_pem", "cert"), ("key_pem", "key")] {
                            if let Some(leaf) = obj.get_mut(field) {
                                extractor.extract_leaf(
                                    leaf,
                                    &format!("server.tls.sni[{idx}].{field}"),
                                    &format!("tls-{host}-{suffix}"),
                                );
                            }
                        }
                    }
                }
            }
        }

        // 2. state.password & state.url with embedded credentials
        if let Some(state_obj) = val.get_mut("state").and_then(Value::as_object_mut) {
            if let Some(pw) = state_obj.get_mut("password") {
                extractor.extract_leaf(pw, "state.password", "state-password");
            }
            if let Some(Value::String(url)) = state_obj.get_mut("url")
                && url_has_embedded_credentials(url)
            {
                let mut leaf = Value::String(url.clone());
                extractor.extract_leaf(&mut leaf, "state.url", "state-url");
                if let Value::String(replaced) = leaf {
                    *url = replaced;
                }
            }
        }

        // 3. telemetry.headers secret headers
        if let Some(headers) = val
            .get_mut("telemetry")
            .and_then(|t| t.get_mut("headers"))
            .and_then(Value::as_object_mut)
        {
            let keys: Vec<String> = headers.keys().cloned().collect();
            for k in keys {
                if is_secret_key(&k)
                    && let Some(leaf) = headers.get_mut(&k)
                {
                    extractor.extract_leaf(
                        leaf,
                        &format!("telemetry.headers.{k}"),
                        &format!("telemetry-{k}"),
                    );
                }
            }
        }

        // 4. Global plugins
        if let Some(plugins) = val.get_mut("plugins").and_then(Value::as_array_mut) {
            for (idx, p) in plugins.iter_mut().enumerate() {
                extractor.extract_plugin(p, &format!("plugins[{idx}]"));
            }
        }

        // 5. Route-group plugins
        if let Some(groups) = val.get_mut("route_groups").and_then(Value::as_array_mut) {
            for (g_idx, g) in groups.iter_mut().enumerate() {
                let g_id = g
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("group-{g_idx}"));
                if let Some(plugins) = g.get_mut("plugins").and_then(Value::as_array_mut) {
                    for (p_idx, p) in plugins.iter_mut().enumerate() {
                        extractor
                            .extract_plugin(p, &format!("route_groups.{g_id}.plugins[{p_idx}]"));
                    }
                }
            }
        }

        // 6. Route plugins
        if let Some(routes) = val.get_mut("routes").and_then(Value::as_array_mut) {
            for (r_idx, r) in routes.iter_mut().enumerate() {
                let r_id = r
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("route-{r_idx}"));
                if let Some(plugins) = r.get_mut("plugins").and_then(Value::as_array_mut) {
                    for (p_idx, p) in plugins.iter_mut().enumerate() {
                        extractor.extract_plugin(p, &format!("routes.{r_id}.plugins[{p_idx}]"));
                    }
                }
            }
        }

        let rewritten: GatewayConfig = serde_json::from_value(val).map_err(|e| {
            ConsoleError::Internal(format!("deserialize rewritten config failed: {e}"))
        })?;
        Ok((rewritten, extractor.extracted))
    }

    /// Decomposes a [`GatewayConfig`] into relational `(kind, slug, sort_order, spec_json)` entries.
    pub fn decompose_gateway_config(
        cfg: &GatewayConfig,
    ) -> Result<Vec<(TopologyResourceKind, String, i64, Value)>, ConsoleError> {
        let mut items = vec![
            (
                TopologyResourceKind::Server,
                "default".to_owned(),
                0,
                serde_json::to_value(&cfg.server)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ),
            (
                TopologyResourceKind::Admin,
                "default".to_owned(),
                0,
                serde_json::to_value(&cfg.admin)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ),
            (
                TopologyResourceKind::State,
                "default".to_owned(),
                0,
                serde_json::to_value(&cfg.state)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ),
            (
                TopologyResourceKind::Telemetry,
                "default".to_owned(),
                0,
                serde_json::to_value(&cfg.telemetry)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ),
        ];

        let mut used_slugs: HashSet<(&'static str, String)> = HashSet::new();

        for (idx, p) in cfg.plugins.iter().enumerate() {
            let base =
                p.id.as_deref()
                    .map(sanitize_slug)
                    .unwrap_or_else(|| sanitize_slug(&format!("{}-{}", p.name, idx + 1)));
            let slug = unique_kind_slug(&mut used_slugs, TopologyResourceKind::GlobalPlugin, &base);
            items.push((
                TopologyResourceKind::GlobalPlugin,
                slug,
                idx as i64,
                serde_json::to_value(p).map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ));
        }
        for (idx, u) in cfg.upstreams.iter().enumerate() {
            let base = sanitize_slug(&u.name);
            let slug = unique_kind_slug(&mut used_slugs, TopologyResourceKind::Upstream, &base);
            items.push((
                TopologyResourceKind::Upstream,
                slug,
                idx as i64,
                serde_json::to_value(u).map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ));
        }
        for (idx, rg) in cfg.route_groups.iter().enumerate() {
            let base = sanitize_slug(&rg.id);
            let slug = unique_kind_slug(&mut used_slugs, TopologyResourceKind::RouteGroup, &base);
            items.push((
                TopologyResourceKind::RouteGroup,
                slug,
                idx as i64,
                serde_json::to_value(rg).map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ));
        }
        for (idx, r) in cfg.routes.iter().enumerate() {
            let base = sanitize_slug(&r.id);
            let slug = unique_kind_slug(&mut used_slugs, TopologyResourceKind::Route, &base);
            items.push((
                TopologyResourceKind::Route,
                slug,
                idx as i64,
                serde_json::to_value(r).map_err(|e| ConsoleError::Internal(e.to_string()))?,
            ));
        }
        Ok(items)
    }

    /// Decomposes a raw `shunt.toml` into relational `(kind, slug, sort_order, spec_json)` entries
    /// for lossless import into a cluster draft.
    pub fn decompose_toml(
        toml_src: &str,
    ) -> Result<Vec<(TopologyResourceKind, String, i64, Value)>, ConsoleError> {
        let cfg: GatewayConfig = toml::from_str(toml_src)
            .map_err(|e| ConsoleError::BadRequest(format!("invalid shunt.toml: {e}")))?;
        Self::decompose_gateway_config(&cfg)
    }

    /// Returns the clean, neutral starter `shunt.toml` skeleton for a newly created cluster.
    ///
    /// Every Shunt cluster is unified by default and can serve HTTP APIs, AI models, and MCP
    /// servers simultaneously without locking the cluster into a single gateway mode.
    pub fn default_cluster_toml() -> &'static str {
        r#"[server]
listen = "0.0.0.0:8080"
drain_timeout_ms = 30000

[admin]
enabled = true
listen = "127.0.0.1:9090"
ui = false

[[plugins]]
name = "request-id"

[[plugins]]
name = "metrics"
"#
    }
}

struct SecretExtractor<'a> {
    existing_cluster_slugs: &'a HashSet<String>,
    hash_to_slug: BTreeMap<String, String>,
    used_slugs: HashSet<String>,
    extracted: Vec<(ExtractedSecretRef, String)>,
}

impl<'a> SecretExtractor<'a> {
    fn extract_plugin(&mut self, plugin_val: &mut Value, base_path: &str) {
        let Some(plugin_name) = plugin_val
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            return;
        };
        let Some(desc) = PluginSchemaRegistry::builtin().get(&plugin_name) else {
            return;
        };
        let Some(cfg) = plugin_val.get_mut("config") else {
            return;
        };
        for pattern in desc.secret_fields {
            let segs: Vec<&str> = pattern.split('.').collect();
            let hint_prefix = sanitize_slug(&format!(
                "{}-{}",
                plugin_name,
                pattern
                    .replace("[]", "")
                    .replace(".*", "")
                    .replace('.', "-")
            ));
            self.walk_pattern(cfg, &segs, &format!("{base_path}.config"), &hint_prefix);
        }
    }

    fn walk_pattern(&mut self, val: &mut Value, segs: &[&str], cur_path: &str, hint: &str) {
        let Some((head, tail)) = segs.split_first() else {
            self.extract_leaf(val, cur_path, hint);
            return;
        };

        if let Some(arr_field) = head.strip_suffix("[]") {
            if let Some(arr) = val.get_mut(arr_field).and_then(Value::as_array_mut) {
                for (idx, item) in arr.iter_mut().enumerate() {
                    let next_path = format!("{cur_path}.{arr_field}[{idx}]");
                    self.walk_pattern(item, tail, &next_path, hint);
                }
            }
        } else if *head == "*" {
            if let Some(obj) = val.as_object_mut() {
                let keys: Vec<String> = obj.keys().cloned().collect();
                for k in keys {
                    if let Some(child) = obj.get_mut(&k) {
                        let next_path = format!("{cur_path}.{k}");
                        let next_hint = sanitize_slug(&format!("{hint}-{k}"));
                        self.walk_pattern(child, tail, &next_path, &next_hint);
                    }
                }
            }
        } else if let Some(child) = val.get_mut(*head) {
            let next_path = format!("{cur_path}.{head}");
            self.walk_pattern(child, tail, &next_path, hint);
        }
    }

    fn extract_leaf(&mut self, val: &mut Value, path: &str, hint: &str) {
        match val {
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with("secret:")
                    || trimmed.starts_with("env:")
                    || trimmed.starts_with("sha256:")
                    || trimmed == "[REDACTED]"
                {
                    return;
                }
                let plaintext = s.clone();
                let slug = self.assign_slug(&plaintext, hint);
                let secret_ref = format!("secret:{slug}");
                let created = !self.existing_cluster_slugs.contains(&slug);
                *s = secret_ref.clone();
                self.extracted.push((
                    ExtractedSecretRef {
                        path: path.to_owned(),
                        slug,
                        env_or_secret_ref: secret_ref,
                        created,
                    },
                    plaintext,
                ));
            }
            Value::Array(arr) => {
                for (idx, item) in arr.iter_mut().enumerate() {
                    self.extract_leaf(item, &format!("{path}[{idx}]"), hint);
                }
            }
            _ => {}
        }
    }

    fn assign_slug(&mut self, plaintext: &str, hint: &str) -> String {
        let digest = sha256_hex(plaintext.as_bytes());
        if let Some(existing) = self.hash_to_slug.get(&digest) {
            return existing.clone();
        }
        let base = sanitize_slug(hint);
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while self.used_slugs.contains(&candidate) {
            let tag = format!("-{suffix}");
            let max_base = 64usize.saturating_sub(tag.len());
            let truncated: String = base.chars().take(max_base).collect();
            candidate = format!("{}{}", truncated.trim_end_matches(['-', '_']), tag);
            suffix += 1;
        }
        self.used_slugs.insert(candidate.clone());
        self.hash_to_slug.insert(digest, candidate.clone());
        candidate
    }
}

/// Resolves which topology revision a node should run based on `ring_assignments` and `node_labels`.
///
/// Exact `key=value` selectors take precedence over the wildcard `"*"` default ring.
pub fn resolve_target_revision(
    ring_assignments: &BTreeMap<String, u64>,
    node_labels: &BTreeMap<String, String>,
) -> Option<u64> {
    for (selector, rev) in ring_assignments {
        if selector == "*" {
            continue;
        }
        if selector_matches_labels(selector, node_labels) {
            return Some(*rev);
        }
    }
    ring_assignments.get("*").copied()
}

/// Checks whether a selector like `"*"` or `"ring=canary,region=us-east-1"` matches `labels`.
pub fn selector_matches_labels(selector: &str, labels: &BTreeMap<String, String>) -> bool {
    let trimmed = selector.trim();
    if trimmed == "*" || trimmed.is_empty() {
        return true;
    }
    trimmed.split(',').all(|part| {
        let Some((k, v)) = part.trim().split_once('=') else {
            return false;
        };
        labels.get(k.trim()).map(String::as_str) == Some(v.trim())
    })
}

/// Builds a [`PluginRegistry`] containing all 30 built-in Core (14), AI (11), and MCP (5) plugins.
pub fn build_validation_registry() -> PluginRegistry {
    let metrics = Arc::new(PrometheusMetrics::new());
    let ai_metrics = Arc::new(AiMetrics::new());
    let mcp_metrics = Arc::new(McpMetrics::new());
    let mut registry = PluginRegistry::new();
    register_builtin_plugins(&mut registry, metrics);
    register_ai_plugins(&mut registry, ai_metrics);
    register_mcp_plugins(&mut registry, mcp_metrics);
    registry
}

fn build_validation_compiler() -> SnapshotCompiler {
    SnapshotCompiler::new(
        Arc::new(build_validation_registry()),
        Arc::new(RuntimeRegistry::new()),
    )
}

/// Prepares a [`GatewayConfig`] for request simulation by resolving Vault `secret:<slug>` refs
/// and safely falling back on unresolved TLS PEMs or Redis URLs so pure routing/plugin
/// simulation succeeds even when external runtime endpoints or Vault secrets are absent.
pub fn prepare_config_for_simulation<F>(
    cfg: &GatewayConfig,
    mut resolver: F,
) -> Result<GatewayConfig, ConsoleError>
where
    F: FnMut(&str) -> Result<String, ConsoleError>,
{
    let mut val = serde_json::to_value(cfg)
        .map_err(|e| ConsoleError::Internal(format!("serialize config for simulation: {e}")))?;
    inject_ai_sync_defaults_in_value(&mut val);
    inject_mcp_sync_defaults_in_value(&mut val);
    inject_telemetry_defaults_in_value(&mut val, None);
    let mut dummy_warnings = Vec::new();
    let mut unresolved_tls = false;
    substitute_dry_run_secrets(
        &mut val,
        &[],
        Some(&mut resolver),
        &mut dummy_warnings,
        &mut unresolved_tls,
    );
    let mut sim_cfg: GatewayConfig = serde_json::from_value(val)
        .map_err(|e| ConsoleError::Internal(format!("deserialize simulation config: {e}")))?;
    if unresolved_tls {
        sim_cfg.server.tls = None;
    }
    if sim_cfg.state.backend == StateBackendKind::Redis {
        let url_needs_fallback = sim_cfg
            .state
            .url
            .as_deref()
            .is_some_and(|u| u.starts_with("env:") || u.starts_with("secret:"));
        if url_needs_fallback {
            sim_cfg.state.backend = StateBackendKind::Memory;
            sim_cfg.state.url = None;
        }
    }
    Ok(sim_cfg)
}

fn substitute_dry_run_secrets<F>(
    val: &mut Value,
    path: &[&str],
    mut resolver: Option<&mut F>,
    missing_warnings: &mut Vec<DiagnosticItem>,
    unresolved_tls: &mut bool,
) where
    F: FnMut(&str) -> Result<String, ConsoleError>,
{
    match val {
        Value::String(s) => {
            if let Some(slug) = s.strip_prefix("secret:").map(str::trim) {
                if let Some(res_fn) = resolver.as_deref_mut() {
                    match res_fn(slug) {
                        Ok(resolved) => {
                            *s = resolved;
                            return;
                        }
                        Err(err) => {
                            missing_warnings.push(DiagnosticItem {
                                severity: "warning".to_owned(),
                                rule: "vault.secret_missing".to_owned(),
                                subject: Some(format!("secret:{slug}")),
                                message: err.to_string(),
                            });
                        }
                    }
                }
                if path.starts_with(&["server", "tls"]) {
                    *unresolved_tls = true;
                }
                *s = dry_run_placeholder_for_path(path, slug);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                substitute_dry_run_secrets(
                    item,
                    path,
                    resolver.as_deref_mut(),
                    missing_warnings,
                    unresolved_tls,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let mut child_path = path.to_vec();
                child_path.push(k.as_str());
                substitute_dry_run_secrets(
                    v,
                    &child_path,
                    resolver.as_deref_mut(),
                    missing_warnings,
                    unresolved_tls,
                );
            }
        }
        _ => {}
    }
}

fn dry_run_placeholder_for_path(path: &[&str], slug: &str) -> String {
    match path.last().copied() {
        Some("jwks_inline") => {
            r#"{"keys":[{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","alg":"HS256"}]}"#
                .to_owned()
        }
        Some("public_key_pem") => DUMMY_ED25519_SPKI_PEM.to_owned(),
        Some("url") if path.first().copied() == Some("state") => {
            "redis://127.0.0.1:6379".to_owned()
        }
        _ => format!("__console_dry_run_secret_{slug}__"),
    }
}

fn resolve_json_secrets<F>(
    val: &mut Value,
    resolver: &mut F,
    changed: &mut bool,
) -> Result<(), ConsoleError>
where
    F: FnMut(&str) -> Result<String, ConsoleError>,
{
    match val {
        Value::String(s) => {
            if let Some(slug) = s.strip_prefix("secret:") {
                *s = resolver(slug.trim())?;
                *changed = true;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                resolve_json_secrets(item, resolver, changed)?;
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                resolve_json_secrets(v, resolver, changed)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Returns `true` if a compiled TOML mentions any AI plugin eligible for Channel 2 default
/// `sync_namespace` / `pricing_sync_namespace` injection.
pub fn toml_may_need_ai_sync_defaults(toml_src: &str) -> bool {
    toml_src.contains("ai-virtual-keys")
        || toml_src.contains("ai-budget")
        || toml_src.contains("ai-model-router")
        || toml_src.contains("ai-usage-tracker")
}

/// Injects canonical Channel 2 namespace defaults (`ai.virtual_keys`, `ai.budgets`, `ai.pricing`)
/// onto unset/blank AI plugin configs inside a serialized `GatewayConfig` JSON value.
pub fn inject_ai_sync_defaults_in_value(val: &mut Value) -> bool {
    fn set_if_unset(
        cfg: &mut serde_json::Map<String, Value>,
        key: &str,
        default_val: &str,
    ) -> bool {
        let is_unset = match cfg.get(key) {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };
        if is_unset {
            cfg.insert(key.to_owned(), Value::String(default_val.to_owned()));
            true
        } else {
            false
        }
    }

    fn patch_plugins(plugins: Option<&mut Vec<Value>>) -> bool {
        let Some(arr) = plugins else {
            return false;
        };
        let mut changed = false;
        for plugin in arr {
            let Some(obj) = plugin.as_object_mut() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            let needs_patch = matches!(
                name.as_str(),
                "ai-virtual-keys" | "ai-budget" | "ai-model-router" | "ai-usage-tracker"
            );
            if !needs_patch {
                continue;
            }
            if !obj.get("config").is_some_and(Value::is_object) {
                obj.insert("config".to_owned(), Value::Object(serde_json::Map::new()));
            }
            let Some(cfg) = obj.get_mut("config").and_then(Value::as_object_mut) else {
                continue;
            };
            match name.as_str() {
                "ai-virtual-keys" => {
                    changed |= set_if_unset(cfg, "sync_namespace", "ai.virtual_keys");
                }
                "ai-budget" => {
                    changed |= set_if_unset(cfg, "sync_namespace", "ai.budgets");
                    changed |= set_if_unset(cfg, "pricing_sync_namespace", "ai.pricing");
                }
                "ai-model-router" | "ai-usage-tracker" => {
                    changed |= set_if_unset(cfg, "pricing_sync_namespace", "ai.pricing");
                }
                _ => {}
            }
        }
        changed
    }

    let mut changed = false;
    changed |= patch_plugins(val.get_mut("plugins").and_then(Value::as_array_mut));
    if let Some(groups) = val.get_mut("route_groups").and_then(Value::as_array_mut) {
        for g in groups {
            changed |= patch_plugins(g.get_mut("plugins").and_then(Value::as_array_mut));
        }
    }
    if let Some(routes) = val.get_mut("routes").and_then(Value::as_array_mut) {
        for r in routes {
            changed |= patch_plugins(r.get_mut("plugins").and_then(Value::as_array_mut));
        }
    }
    changed
}

/// Returns `true` if a compiled TOML mentions any MCP plugin eligible for Channel 2 / Channel 3
/// managed default injection.
pub fn toml_may_need_mcp_sync_defaults(toml_src: &str) -> bool {
    toml_src.contains("mcp-auth")
        || toml_src.contains("mcp-router")
        || toml_src.contains("mcp-guardrails")
}

/// Injects canonical Channel 2 namespace defaults (`mcp.agent_acls`, `mcp.approvals`,
/// `mcp.kill_switch`) and Channel 3 endpoints onto unset/blank MCP plugin configs inside a
/// serialized `GatewayConfig` JSON value.
pub fn inject_mcp_sync_defaults_in_value(val: &mut Value) -> bool {
    fn set_str_if_unset(
        cfg: &mut serde_json::Map<String, Value>,
        key: &str,
        default_val: &str,
    ) -> bool {
        let is_unset = match cfg.get(key) {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };
        if is_unset {
            cfg.insert(key.to_owned(), Value::String(default_val.to_owned()));
            true
        } else {
            false
        }
    }

    fn set_bool_if_unset(
        cfg: &mut serde_json::Map<String, Value>,
        key: &str,
        default_val: bool,
    ) -> bool {
        let is_unset = matches!(cfg.get(key), None | Some(Value::Null));
        if is_unset {
            cfg.insert(key.to_owned(), Value::Bool(default_val));
            true
        } else {
            false
        }
    }

    fn patch_plugins(plugins: Option<&mut Vec<Value>>) -> bool {
        let Some(arr) = plugins else {
            return false;
        };
        let mut changed = false;
        for plugin in arr {
            let Some(obj) = plugin.as_object_mut() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            let needs_patch = matches!(name.as_str(), "mcp-auth" | "mcp-router" | "mcp-guardrails");
            if !needs_patch {
                continue;
            }
            if !obj.get("config").is_some_and(Value::is_object) {
                obj.insert("config".to_owned(), Value::Object(serde_json::Map::new()));
            }
            let Some(cfg) = obj.get_mut("config").and_then(Value::as_object_mut) else {
                continue;
            };
            match name.as_str() {
                "mcp-auth" => {
                    changed |= set_str_if_unset(cfg, "sync_namespace", "mcp.agent_acls");
                    changed |= set_str_if_unset(cfg, "kill_switch_namespace", "mcp.kill_switch");
                }
                "mcp-router" => {
                    changed |= set_str_if_unset(
                        cfg,
                        "catalog_endpoint",
                        "/cp/v1/nodes/{node_id}/mcp-catalog",
                    );
                }
                "mcp-guardrails" => {
                    changed |= set_str_if_unset(cfg, "sync_namespace", "mcp.agent_acls");
                    changed |= set_str_if_unset(cfg, "approvals_namespace", "mcp.approvals");
                    changed |= set_str_if_unset(cfg, "kill_switch_namespace", "mcp.kill_switch");
                    changed |= set_str_if_unset(cfg, "approval_endpoint", "/cp/v1/mcp/approvals");
                    changed |= set_bool_if_unset(cfg, "console_managed", true);
                }
                _ => {}
            }
        }
        changed
    }

    let mut changed = false;
    changed |= patch_plugins(val.get_mut("plugins").and_then(Value::as_array_mut));
    if let Some(groups) = val.get_mut("route_groups").and_then(Value::as_array_mut) {
        for g in groups {
            changed |= patch_plugins(g.get_mut("plugins").and_then(Value::as_array_mut));
        }
    }
    if let Some(routes) = val.get_mut("routes").and_then(Value::as_array_mut) {
        for r in routes {
            changed |= patch_plugins(r.get_mut("plugins").and_then(Value::as_array_mut));
        }
    }
    changed
}

/// Returns `true` if a compiled TOML mentions `[telemetry]`, `otel-trace`, `ai-audit`, or
/// `mcp-telemetry` eligible for Console-managed ingest default injection.
pub fn toml_may_need_telemetry_defaults(toml_src: &str) -> bool {
    toml_src.contains("otel-trace")
        || toml_src.contains("ai-audit")
        || toml_src.contains("mcp-telemetry")
        || toml_src.contains("[telemetry]")
}

/// Injects Console-managed `/ingest/v1/{traces,audit}` defaults and optional `shunt.revision`
/// resource attribute onto serialized `GatewayConfig` JSON values without mutating stored
/// `redacted_toml`.
pub fn inject_telemetry_defaults_in_value(val: &mut Value, revision: Option<u64>) -> bool {
    fn is_unset_str(v: Option<&Value>) -> bool {
        match v {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => false,
        }
    }

    fn patch_plugins(plugins: Option<&mut Vec<Value>>, has_otel_trace: &mut bool) -> bool {
        let Some(arr) = plugins else {
            return false;
        };
        let mut changed = false;
        for plugin in arr {
            let Some(obj) = plugin.as_object_mut() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            match name.as_str() {
                "otel-trace" => {
                    *has_otel_trace = true;
                }
                "ai-audit" => {
                    if !obj.get("config").is_some_and(Value::is_object) {
                        obj.insert("config".to_owned(), Value::Object(serde_json::Map::new()));
                    }
                    if let Some(cfg) = obj.get_mut("config").and_then(Value::as_object_mut) {
                        let needs_wh = !cfg.get("webhook").is_some_and(Value::is_object);
                        if needs_wh {
                            let mut wh = serde_json::Map::new();
                            wh.insert(
                                "url".to_owned(),
                                Value::String("/ingest/v1/audit".to_owned()),
                            );
                            cfg.insert("webhook".to_owned(), Value::Object(wh));
                            changed = true;
                        } else if let Some(wh) =
                            cfg.get_mut("webhook").and_then(Value::as_object_mut)
                            && is_unset_str(wh.get("url"))
                        {
                            wh.insert(
                                "url".to_owned(),
                                Value::String("/ingest/v1/audit".to_owned()),
                            );
                            changed = true;
                        }
                    }
                }
                "mcp-telemetry" => {
                    if !obj.get("config").is_some_and(Value::is_object) {
                        obj.insert("config".to_owned(), Value::Object(serde_json::Map::new()));
                    }
                    if let Some(cfg) = obj.get_mut("config").and_then(Value::as_object_mut)
                        && is_unset_str(cfg.get("audit_endpoint"))
                    {
                        cfg.insert(
                            "audit_endpoint".to_owned(),
                            Value::String("/ingest/v1/audit".to_owned()),
                        );
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        changed
    }

    let mut changed = false;
    let mut has_otel_trace = false;
    changed |= patch_plugins(
        val.get_mut("plugins").and_then(Value::as_array_mut),
        &mut has_otel_trace,
    );
    if let Some(groups) = val.get_mut("route_groups").and_then(Value::as_array_mut) {
        for g in groups {
            changed |= patch_plugins(
                g.get_mut("plugins").and_then(Value::as_array_mut),
                &mut has_otel_trace,
            );
        }
    }
    if let Some(routes) = val.get_mut("routes").and_then(Value::as_array_mut) {
        for r in routes {
            changed |= patch_plugins(
                r.get_mut("plugins").and_then(Value::as_array_mut),
                &mut has_otel_trace,
            );
        }
    }

    let cur_enabled = val
        .get("telemetry")
        .and_then(|t| t.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let endpoint_unset = is_unset_str(val.get("telemetry").and_then(|t| t.get("endpoint")));

    if has_otel_trace || cur_enabled {
        if !val.get("telemetry").is_some_and(Value::is_object)
            && let Some(root) = val.as_object_mut()
        {
            root.insert(
                "telemetry".to_owned(),
                Value::Object(serde_json::Map::new()),
            );
        }
        if let Some(telemetry) = val.get_mut("telemetry").and_then(Value::as_object_mut) {
            if endpoint_unset {
                telemetry.insert(
                    "endpoint".to_owned(),
                    Value::String("/ingest/v1/traces".to_owned()),
                );
                changed = true;
                if !cur_enabled {
                    telemetry.insert("enabled".to_owned(), Value::Bool(true));
                }
            }
            let final_enabled = telemetry
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if final_enabled && let Some(rev) = revision {
                if !telemetry
                    .get("resource_attributes")
                    .is_some_and(Value::is_object)
                {
                    telemetry.insert(
                        "resource_attributes".to_owned(),
                        Value::Object(serde_json::Map::new()),
                    );
                }
                if let Some(attrs) = telemetry
                    .get_mut("resource_attributes")
                    .and_then(Value::as_object_mut)
                {
                    let rev_str = rev.to_string();
                    if attrs.get("shunt.revision").and_then(Value::as_str) != Some(rev_str.as_str())
                    {
                        attrs.insert("shunt.revision".to_owned(), Value::String(rev_str));
                        changed = true;
                    }
                }
            }
        }
    }

    changed
}

fn unique_kind_slug(
    used: &mut HashSet<(&'static str, String)>,
    kind: TopologyResourceKind,
    base: &str,
) -> String {
    let k = kind.as_str();
    let mut candidate = base.to_owned();
    let mut suffix = 2usize;
    while !used.insert((k, candidate.clone())) {
        let tag = format!("-{suffix}");
        let max_base = 64usize.saturating_sub(tag.len());
        let truncated: String = base.chars().take(max_base).collect();
        candidate = format!("{}{}", truncated.trim_end_matches(['-', '_']), tag);
        suffix += 1;
    }
    candidate
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    let mut trimmed = out.trim_matches(['-', '_']).to_owned();
    if trimmed.is_empty() {
        return "default".to_owned();
    }
    if !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        trimmed.insert_str(0, "s-");
    }
    let truncated: String = trimmed.chars().take(64).collect();
    let final_slug = truncated.trim_end_matches(['-', '_']).to_owned();
    if final_slug.is_empty() {
        "default".to_owned()
    } else {
        final_slug
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::RwLock;

    use serde_json::{Map, json};
    use shunt_config::PluginPack;
    use shunt_plugin_sdk::{
        BuildContext, InMemoryTelemetrySink, PluginConfig, StateStore, TelemetrySink,
    };

    use super::*;

    #[test]
    fn default_cluster_skeleton_compiles_and_verifies_cleanly() {
        let toml_src = ConsoleCompiler::default_cluster_toml();
        let items = ConsoleCompiler::decompose_toml(toml_src).unwrap();
        let resources: Vec<TopologyResource> = items
            .into_iter()
            .map(|(kind, slug, sort_order, spec)| TopologyResource {
                id: format!("r_{slug}"),
                cluster_id: "cls_1".to_owned(),
                kind,
                slug,
                sort_order,
                version: 1,
                etag: "\"1\"".to_owned(),
                spec,
                draft_state: "active".to_owned(),
                updated_by: "test".to_owned(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .collect();
        let compiled = ConsoleCompiler::compile_and_verify("test", &resources, false).unwrap();
        assert!(
            compiled.verify_report.passed,
            "default cluster skeleton failed verify: {:?}",
            compiled.diagnostics
        );
    }

    #[test]
    fn ring_selector_prefers_canary_over_wildcard() {
        let mut rings = BTreeMap::new();
        rings.insert("*".to_owned(), 1);
        rings.insert("ring=canary".to_owned(), 2);

        let mut canary = BTreeMap::new();
        canary.insert("ring".to_owned(), "canary".to_owned());
        let mut stable = BTreeMap::new();
        stable.insert("ring".to_owned(), "stable".to_owned());

        assert_eq!(resolve_target_revision(&rings, &canary), Some(2));
        assert_eq!(resolve_target_revision(&rings, &stable), Some(1));
    }

    fn materialize_top_level_defaults(schema: &Value) -> Value {
        let mut out = Map::new();
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            for (key, prop_schema) in props {
                if let Some(default_val) = prop_schema.get("default") {
                    out.insert(key.clone(), default_val.clone());
                }
            }
        }
        Value::Object(out)
    }

    #[test]
    fn all_30_plugins_across_core_ai_mcp_parity_with_schema_registry_and_hook_masks() {
        let runtime_reg = build_validation_registry();
        let schema_reg = PluginSchemaRegistry::builtin();

        assert_eq!(schema_reg.list().len(), 30);
        assert_eq!(schema_reg.by_pack(PluginPack::Core).len(), 14);
        assert_eq!(schema_reg.by_pack(PluginPack::Ai).len(), 11);
        assert_eq!(schema_reg.by_pack(PluginPack::Mcp).len(), 5);

        let schema_names: BTreeSet<&str> = schema_reg.list().iter().map(|d| d.name).collect();
        let factory_names: BTreeSet<&str> = runtime_reg.plugin_names().into_iter().collect();
        assert_eq!(
            schema_names, factory_names,
            "PluginSchemaRegistry and runtime PluginRegistry names must match across Core, AI, and MCP"
        );

        let minimal_overrides: HashMap<&str, Value> = HashMap::from([
            ("bearer-auth", json!({ "tokens": ["test-token"] })),
            (
                "jwt-auth",
                json!({ "keys": [{ "alg": "HS256", "secret": "super-secret" }] }),
            ),
            ("ip-filter", json!({ "allow": ["127.0.0.1/32"] })),
            ("body-limit", json!({ "max_bytes": 1024 })),
            (
                "ai-virtual-keys",
                json!({ "keys": [{ "id": "k1", "api_key": "vk-test-123" }] }),
            ),
            (
                "ai-model-router",
                json!({
                    "strategy": "latency",
                    "include_routing_headers": true,
                    "rules": [{
                        "pattern": "gpt-*",
                        "targets": [{ "provider": "openai", "upstream": "up_openai" }]
                    }]
                }),
            ),
            (
                "ai-token-rate-limit",
                json!({
                    "key_by": "header",
                    "header_name": "x-tenant-id"
                }),
            ),
            (
                "ai-audit",
                json!({
                    "include_headers": ["x-request-id"],
                    "otlp_events": { "enabled": true }
                }),
            ),
            (
                "ai-provider-adapter",
                json!({
                    "providers": {
                        "openai": {
                            "dialect": "openai_compatible",
                            "auth": { "type": "bearer", "api_keys": ["sk-test-1", "sk-test-2"] }
                        }
                    }
                }),
            ),
            (
                "ai-failover",
                json!({
                    "cooldown_ms": 5000,
                    "failover_on_context_overflow": true
                }),
            ),
            (
                "ai-audit",
                json!({
                    "otlp_events": { "enabled": true }
                }),
            ),
            (
                "ai-alerts",
                json!({
                    "targets": [{
                        "type": "http",
                        "name": "wh",
                        "url": "http://127.0.0.1:9999/alerts"
                    }]
                }),
            ),
            (
                "mcp-auth",
                json!({ "keys": [{ "id": "agent1", "api_key": "mcp-key-1" }] }),
            ),
            (
                "mcp-router",
                json!({
                    "servers": {
                        "github": { "upstream": "mcp_gh" }
                    }
                }),
            ),
        ]);

        let maximal_overrides: HashMap<&str, Value> = HashMap::from([
            ("bearer-auth", json!({ "tokens": ["test-token"] })),
            (
                "jwt-auth",
                json!({ "keys": [{ "alg": "HS256", "secret": "super-secret" }] }),
            ),
            ("ip-filter", json!({ "allow": ["127.0.0.1/32"] })),
            ("body-limit", json!({ "max_bytes": 1024 })),
            (
                "request-id",
                json!({
                    "header_name": "x-request-id",
                    "trust_incoming": true,
                    "echo_in_response": true
                }),
            ),
            (
                "header-rewrite",
                json!({
                    "request_set": { "x-req": "1" },
                    "upstream_set": { "x-up": "1" },
                    "response_set": { "x-res": "1" }
                }),
            ),
            (
                "otel-trace",
                json!({
                    "sample_rate": 1.0,
                    "respect_parent_sampling": true,
                    "propagate_headers": true,
                    "emit_response_header": true
                }),
            ),
            (
                "ai-virtual-keys",
                json!({ "keys": [{ "id": "k1", "api_key": "vk-test-123" }] }),
            ),
            (
                "ai-model-router",
                json!({
                    "strategy": "latency",
                    "include_routing_headers": true,
                    "rules": [{
                        "pattern": "gpt-*",
                        "targets": [{ "provider": "openai", "upstream": "up_openai" }]
                    }]
                }),
            ),
            (
                "ai-token-rate-limit",
                json!({
                    "key_by": "header",
                    "header_name": "x-tenant-id"
                }),
            ),
            (
                "ai-audit",
                json!({
                    "include_headers": ["x-request-id"],
                    "otlp_events": { "enabled": true }
                }),
            ),
            (
                "ai-provider-adapter",
                json!({
                    "providers": {
                        "openai": {
                            "dialect": "openai_compatible",
                            "auth": { "type": "bearer", "api_keys": ["sk-test-1", "sk-test-2"] }
                        }
                    }
                }),
            ),
            (
                "ai-failover",
                json!({
                    "cooldown_ms": 5000,
                    "failover_on_context_overflow": true
                }),
            ),
            (
                "ai-guardrails",
                json!({
                    "presets": ["pii"],
                    "direction": "both",
                    "action": "redact"
                }),
            ),
            (
                "ai-alerts",
                json!({
                    "targets": [{
                        "type": "http",
                        "name": "wh",
                        "url": "http://127.0.0.1:9999/alerts"
                    }]
                }),
            ),
            (
                "mcp-auth",
                json!({ "keys": [{ "id": "agent1", "api_key": "mcp-key-1" }] }),
            ),
            (
                "mcp-router",
                json!({
                    "servers": {
                        "github": { "upstream": "mcp_gh" }
                    }
                }),
            ),
            (
                "mcp-guardrails",
                json!({
                    "inspect_sse_responses": true,
                    "response_detectors": ["email"]
                }),
            ),
        ]);

        let store = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let sink: Arc<dyn TelemetrySink> = Arc::new(InMemoryTelemetrySink::new(16));

        for desc in schema_reg.list() {
            // (a) Materialized defaults + minimal required fields must build and satisfy desc.hook_mask.contains(...)
            let mut def_raw = materialize_top_level_defaults(&desc.config_schema);
            if let Some(overrides) = minimal_overrides.get(desc.name)
                && let (Some(base), Some(over)) = (def_raw.as_object_mut(), overrides.as_object())
            {
                for (k, v) in over {
                    base.insert(k.clone(), v.clone());
                }
            }
            let def_ctx = BuildContext::new(
                format!("parity:default:{}", desc.name),
                Arc::clone(&store),
                Arc::clone(&touched),
            );
            let def_built = runtime_reg
                .build(desc.name, &PluginConfig::new(def_raw), &def_ctx)
                .unwrap_or_else(|e| {
                    panic!(
                        "plugin `{}` ({:?}) failed default build: {e}",
                        desc.name, desc.pack
                    )
                });
            assert_eq!(def_built.name(), desc.name);
            assert!(
                desc.hook_mask.contains(def_built.hook_mask()),
                "plugin `{}` descriptor mask {:?} does not cover default-built mask {:?}",
                desc.name,
                desc.hook_mask,
                def_built.hook_mask()
            );

            // (b) Maximal config must match worst-case descriptor hook_mask exactly
            let mut max_raw = materialize_top_level_defaults(&desc.config_schema);
            if let Some(overrides) = maximal_overrides.get(desc.name)
                && let (Some(base), Some(over)) = (max_raw.as_object_mut(), overrides.as_object())
            {
                for (k, v) in over {
                    base.insert(k.clone(), v.clone());
                }
            }
            let max_ctx = BuildContext::new(
                format!("parity:maximal:{}", desc.name),
                Arc::clone(&store),
                Arc::clone(&touched),
            )
            .with_telemetry_sink(Some(Arc::clone(&sink)));
            let max_built = runtime_reg
                .build(desc.name, &PluginConfig::new(max_raw), &max_ctx)
                .unwrap_or_else(|e| {
                    panic!(
                        "plugin `{}` ({:?}) failed maximal build: {e}",
                        desc.name, desc.pack
                    )
                });
            assert_eq!(
                desc.hook_mask,
                max_built.hook_mask(),
                "plugin `{}` descriptor worst-case hook_mask {:?} != maximal built hook_mask {:?}",
                desc.name,
                desc.hook_mask,
                max_built.hook_mask()
            );
        }
    }

    #[test]
    fn extract_inline_secrets_deduplicates_and_preserves_refs() {
        let toml_src = r#"
[server]
listen = "127.0.0.1:0"
[server.tls]
cert_pem = "-----BEGIN CERTIFICATE-----\nCERTA\n-----END CERTIFICATE-----\n"
key_pem = "-----BEGIN PRIVATE KEY-----\nKEYA\n-----END PRIVATE KEY-----\n"

[[upstreams]]
name = "backend"
endpoints = ["http://127.0.0.1:9000"]

[[plugins]]
name = "bearer-auth"
[plugins.config]
tokens = ["raw-tok-1", "secret:already-vault", "env:ENV_TOK", "raw-tok-1"]

[[routes]]
id = "ai"
path_prefix = "/v1"
upstream = "backend"

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
[routes.plugins.config.providers.openai.auth]
type = "bearer"
api_key = "sk-openai-inline"
"#;
        let cfg: GatewayConfig = toml::from_str(toml_src).unwrap();
        let existing = HashSet::new();
        let (rewritten, extracted) =
            ConsoleCompiler::extract_inline_secrets(&cfg, &existing).unwrap();

        // cert_pem, key_pem, tokens[0], tokens[3] (deduped slug), openai api_key => 5 refs, 4 unique slugs
        assert_eq!(extracted.len(), 5);
        assert!(
            rewritten
                .server
                .tls
                .as_ref()
                .unwrap()
                .cert_pem
                .as_deref()
                .unwrap()
                .starts_with("secret:")
        );
        assert!(
            rewritten
                .server
                .tls
                .as_ref()
                .unwrap()
                .key_pem
                .as_deref()
                .unwrap()
                .starts_with("secret:")
        );
        let tok0 = rewritten.plugins[0].config["tokens"][0].as_str().unwrap();
        let tok1 = rewritten.plugins[0].config["tokens"][1].as_str().unwrap();
        let tok2 = rewritten.plugins[0].config["tokens"][2].as_str().unwrap();
        let tok3 = rewritten.plugins[0].config["tokens"][3].as_str().unwrap();
        assert!(tok0.starts_with("secret:"));
        assert_eq!(tok0, tok3, "identical plaintext must reuse same slug");
        assert_eq!(tok1, "secret:already-vault");
        assert_eq!(tok2, "env:ENV_TOK");
    }

    #[test]
    fn dry_run_validation_and_simulation_succeed_for_unresolved_jwt_auth_secrets() {
        let toml_src = r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "backend"
endpoints = ["http://127.0.0.1:9000"]

[[routes]]
id = "pubkey_route"
path_exact = "/pubkey"
upstream = "backend"

[[routes.plugins]]
name = "jwt-auth"
[routes.plugins.config]
keys = [{ alg = "EdDSA", public_key_pem = "secret:missing-pub-key" }]

[[routes]]
id = "jwks_route"
path_exact = "/jwks"
upstream = "backend"

[[routes.plugins]]
name = "jwt-auth"
[routes.plugins.config]
jwks_inline = "secret:missing-jwks"
"#;
        let items = ConsoleCompiler::decompose_toml(toml_src).unwrap();
        let resources: Vec<TopologyResource> = items
            .into_iter()
            .map(|(kind, slug, sort_order, spec)| TopologyResource {
                id: format!("r_{kind:?}_{slug}"),
                cluster_id: "cls_1".to_owned(),
                kind,
                slug,
                sort_order,
                version: 1,
                etag: "\"1\"".to_owned(),
                spec,
                draft_state: "active".to_owned(),
                updated_by: "test".to_owned(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .collect();

        let validation = ConsoleCompiler::validate_preview("test", &resources).unwrap();
        assert!(
            validation.valid,
            "expected dry-run validation to pass with unresolved jwt-auth secrets, got: {:?}",
            validation.diagnostics
        );
        assert_eq!(validation.errors, 0);
        assert!(validation.compiled_toml.contains("secret:missing-pub-key"));
        assert!(validation.compiled_toml.contains("secret:missing-jwks"));

        let compiled = ConsoleCompiler::compile_and_verify("test", &resources, false).unwrap();
        let sim_cfg = prepare_config_for_simulation(&compiled.config, |slug| {
            Err(ConsoleError::NotFound(format!("missing {slug}")))
        })
        .unwrap();
        let reg = build_validation_registry();

        let out_pubkey = shunt_config::simulate_request_with_registry(
            &sim_cfg,
            &reg,
            &shunt_config::SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/pubkey".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(out_pubkey.matched_route_id.as_deref(), Some("pubkey_route"));

        let out_jwks = shunt_config::simulate_request_with_registry(
            &sim_cfg,
            &reg,
            &shunt_config::SimulateInput {
                method: "GET".to_owned(),
                host: None,
                path: "/jwks".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(out_jwks.matched_route_id.as_deref(), Some("jwks_route"));
    }

    #[test]
    fn ai_sync_namespace_defaults_injected_on_dry_run_sim_and_delivery_only() {
        let toml_src = r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "up_openai"
endpoints = ["http://127.0.0.1:9000"]

[[routes]]
id = "ai_gw"
path_prefix = "/v1"
upstream = "up_openai"

[[routes.plugins]]
name = "ai-virtual-keys"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
default_targets = [{ provider = "openai", upstream = "up_openai", model = "gpt-4o" }]

[[routes.plugins]]
name = "ai-budget"

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
api_key = "secret:openai-key"

[[routes.plugins]]
name = "ai-usage-tracker"
"#;
        let items = ConsoleCompiler::decompose_toml(toml_src).unwrap();
        let resources: Vec<TopologyResource> = items
            .into_iter()
            .map(|(kind, slug, sort_order, spec)| TopologyResource {
                id: format!("r_{kind:?}_{slug}"),
                cluster_id: "cls_1".to_owned(),
                kind,
                slug,
                sort_order,
                version: 1,
                etag: "\"1\"".to_owned(),
                spec,
                draft_state: "active".to_owned(),
                updated_by: "test".to_owned(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .collect();

        // Dry-run compile succeeds even though ai-virtual-keys has empty keys and no sync_namespace in draft!
        let compiled = ConsoleCompiler::compile_and_verify_with_resolver(
            "test",
            &resources,
            false,
            Some(|_: &str| Ok("sk-resolved".to_owned())),
        )
        .unwrap();
        assert!(compiled.verify_report.passed, "{:?}", compiled.diagnostics);
        // Stored redacted_toml stays clean (does not force-add unset sync_namespace or plaintext secrets).
        assert!(!compiled.redacted_toml.contains("ai.virtual_keys"));
        assert!(!compiled.redacted_toml.contains("ai.budgets"));
        assert!(!compiled.redacted_toml.contains("sk-resolved"));

        // Simulation works with empty static keys.
        let sim_cfg =
            prepare_config_for_simulation(&compiled.config, |_| Ok("sk-resolved".to_owned()))
                .unwrap();
        let sim_out = shunt_config::simulate_request_with_registry(
            &sim_cfg,
            &build_validation_registry(),
            &shunt_config::SimulateInput {
                method: "POST".to_owned(),
                host: None,
                path: "/v1/chat/completions".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(sim_out.matched_route_id.as_deref(), Some("ai_gw"));

        // Delivery TOML injects all 4 defaults AND resolves Vault secrets.
        let delivered =
            ConsoleCompiler::resolve_secrets_for_delivery(&compiled.redacted_toml, |_| {
                Ok("sk-resolved".to_owned())
            })
            .unwrap();
        let del_cfg: GatewayConfig = toml::from_str(&delivered).unwrap();
        let plugins = &del_cfg.routes[0].plugins;
        assert_eq!(plugins[0].config["sync_namespace"], "ai.virtual_keys");
        assert_eq!(plugins[1].config["pricing_sync_namespace"], "ai.pricing");
        assert_eq!(plugins[2].config["sync_namespace"], "ai.budgets");
        assert_eq!(plugins[2].config["pricing_sync_namespace"], "ai.pricing");
        assert_eq!(plugins[4].config["pricing_sync_namespace"], "ai.pricing");
        assert_eq!(
            plugins[3].config["providers"]["openai"]["api_key"],
            "sk-resolved"
        );
    }

    #[test]
    fn mcp_sync_namespace_defaults_injected_on_dry_run_sim_and_delivery_only() {
        let toml_src = r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "up_mcp"
endpoints = ["http://127.0.0.1:9001"]

[[routes]]
id = "mcp_gw"
path_prefix = "/mcp"
upstream = "up_mcp"

[[routes.plugins]]
name = "mcp-auth"

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config.servers.github]
upstream = "up_mcp"
static_tools = [{ name = "list_repos" }]
[routes.plugins.config.servers.github.auth]
type = "bearer"
api_key = "secret:github-pat"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config.policy_webhook]
url = "https://opa.internal/eval"
api_key = "secret:opa-token"
"#;
        let items = ConsoleCompiler::decompose_toml(toml_src).unwrap();
        let resources: Vec<TopologyResource> = items
            .into_iter()
            .map(|(kind, slug, sort_order, spec)| TopologyResource {
                id: format!("r_{kind:?}_{slug}"),
                cluster_id: "cls_1".to_owned(),
                kind,
                slug,
                sort_order,
                version: 1,
                etag: "\"1\"".to_owned(),
                spec,
                draft_state: "active".to_owned(),
                updated_by: "test".to_owned(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .collect();

        // Dry-run compile succeeds even though mcp-auth has empty static keys and no sync_namespace in draft.
        let compiled = ConsoleCompiler::compile_and_verify_with_resolver(
            "test",
            &resources,
            false,
            Some(|slug: &str| Ok(format!("resolved-{slug}"))),
        )
        .unwrap();
        assert!(compiled.verify_report.passed, "{:?}", compiled.diagnostics);

        // Stored redacted_toml remains clean of injected Channel 2/3 defaults and resolved secrets.
        assert!(!compiled.redacted_toml.contains("mcp.agent_acls"));
        assert!(!compiled.redacted_toml.contains("mcp.approvals"));
        assert!(!compiled.redacted_toml.contains("mcp.kill_switch"));
        assert!(!compiled.redacted_toml.contains("/cp/v1/mcp/approvals"));
        assert!(!compiled.redacted_toml.contains("resolved-github-pat"));
        assert!(!compiled.redacted_toml.contains("resolved-opa-token"));
        assert!(toml_may_need_mcp_sync_defaults(&compiled.redacted_toml));

        // Simulation succeeds with injected defaults.
        let sim_cfg =
            prepare_config_for_simulation(&compiled.config, |slug| Ok(format!("resolved-{slug}")))
                .unwrap();
        let sim_out = shunt_config::simulate_request_with_registry(
            &sim_cfg,
            &build_validation_registry(),
            &shunt_config::SimulateInput {
                method: "POST".to_owned(),
                host: None,
                path: "/mcp".to_owned(),
                headers: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(sim_out.matched_route_id.as_deref(), Some("mcp_gw"));

        // Delivery TOML injects all 8 MCP Channel 2/3 defaults AND resolves Vault secrets.
        let delivered =
            ConsoleCompiler::resolve_secrets_for_delivery(&compiled.redacted_toml, |slug| {
                Ok(format!("resolved-{slug}"))
            })
            .unwrap();
        let del_cfg: GatewayConfig = toml::from_str(&delivered).unwrap();
        let plugins = &del_cfg.routes[0].plugins;
        assert_eq!(plugins[0].config["sync_namespace"], "mcp.agent_acls");
        assert_eq!(
            plugins[0].config["kill_switch_namespace"],
            "mcp.kill_switch"
        );
        assert_eq!(
            plugins[1].config["catalog_endpoint"],
            "/cp/v1/nodes/{node_id}/mcp-catalog"
        );
        assert_eq!(
            plugins[1].config["servers"]["github"]["auth"]["api_key"],
            "resolved-github-pat"
        );
        assert_eq!(plugins[2].config["sync_namespace"], "mcp.agent_acls");
        assert_eq!(plugins[2].config["approvals_namespace"], "mcp.approvals");
        assert_eq!(
            plugins[2].config["kill_switch_namespace"],
            "mcp.kill_switch"
        );
        assert_eq!(
            plugins[2].config["approval_endpoint"],
            "/cp/v1/mcp/approvals"
        );
        assert_eq!(plugins[2].config["console_managed"], true);
        assert_eq!(
            plugins[2].config["policy_webhook"]["api_key"],
            "resolved-opa-token"
        );
    }

    #[test]
    fn extract_inline_secrets_extracts_mcp_plugin_secrets_and_preserves_sha256_hashes() {
        let toml_src = r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "up_mcp"
endpoints = ["http://127.0.0.1:9001"]

[[routes]]
id = "mcp_gw"
path_prefix = "/mcp"
upstream = "up_mcp"

[[routes.plugins]]
name = "mcp-auth"
[routes.plugins.config]
keys = [
  { id = "hashed_agent", api_key = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
  { id = "raw_agent", api_key = "raw-mcp-agent-secret" }
]

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config.upstream_auth]
type = "bearer"
api_key = "raw-upstream-pat"
[routes.plugins.config.servers.github]
upstream = "up_mcp"
[routes.plugins.config.servers.github.auth]
type = "bearer"
api_key = "raw-github-pat"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config.policy_webhook]
url = "https://opa.internal/eval"
api_key = "raw-opa-secret"
"#;
        let cfg: GatewayConfig = toml::from_str(toml_src).unwrap();
        let existing = HashSet::new();
        let (rewritten, extracted) =
            ConsoleCompiler::extract_inline_secrets(&cfg, &existing).unwrap();

        // sha256: hash must remain untouched; the 4 plaintext secrets must be extracted.
        assert_eq!(extracted.len(), 4);
        let auth_keys = rewritten.routes[0].plugins[0].config["keys"]
            .as_array()
            .unwrap();
        assert_eq!(
            auth_keys[0]["api_key"].as_str().unwrap(),
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert!(
            auth_keys[1]["api_key"]
                .as_str()
                .unwrap()
                .starts_with("secret:")
        );
        assert!(
            rewritten.routes[0].plugins[1].config["upstream_auth"]["api_key"]
                .as_str()
                .unwrap()
                .starts_with("secret:")
        );
        assert!(
            rewritten.routes[0].plugins[1].config["servers"]["github"]["auth"]["api_key"]
                .as_str()
                .unwrap()
                .starts_with("secret:")
        );
        assert!(
            rewritten.routes[0].plugins[2].config["policy_webhook"]["api_key"]
                .as_str()
                .unwrap()
                .starts_with("secret:")
        );
    }

    #[test]
    fn telemetry_defaults_injection_wires_ingest_and_revision_while_keeping_redacted_clean() {
        let toml_src = r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "up_ai"
endpoints = ["http://127.0.0.1:9001"]

[[plugins]]
name = "otel-trace"
[plugins.config]
sample_rate = 1.0

[[routes]]
id = "r_ai"
path_prefix = "/v1"
upstream = "up_ai"

[[routes.plugins]]
name = "ai-audit"

[[routes.plugins]]
name = "mcp-telemetry"
"#;
        let items = ConsoleCompiler::decompose_toml(toml_src).unwrap();
        let resources: Vec<TopologyResource> = items
            .into_iter()
            .map(|(kind, slug, sort_order, spec)| TopologyResource {
                id: format!("r_{slug}"),
                cluster_id: "cls_1".to_owned(),
                kind,
                slug,
                sort_order,
                version: 1,
                etag: "\"1\"".to_owned(),
                spec,
                draft_state: "active".to_owned(),
                updated_by: "test".to_owned(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .collect();

        let compiled = ConsoleCompiler::compile_and_verify("prod", &resources, false).unwrap();
        assert!(compiled.verify_report.passed, "{:?}", compiled.diagnostics);
        assert!(!compiled.redacted_toml.contains("/ingest/v1/traces"));
        assert!(!compiled.redacted_toml.contains("/ingest/v1/audit"));

        let delivered = ConsoleCompiler::resolve_secrets_for_delivery_with_revision(
            &compiled.redacted_toml,
            Some(7),
            |_| unreachable!("no secrets"),
        )
        .unwrap();
        let cfg: GatewayConfig = toml::from_str(&delivered).unwrap();
        assert!(cfg.telemetry.enabled);
        assert_eq!(cfg.telemetry.endpoint.as_deref(), Some("/ingest/v1/traces"));
        assert_eq!(
            cfg.telemetry
                .resource_attributes
                .get("shunt.revision")
                .map(String::as_str),
            Some("7")
        );
        assert_eq!(
            cfg.routes[0].plugins[0].config["webhook"]["url"],
            "/ingest/v1/audit"
        );
        assert_eq!(
            cfg.routes[0].plugins[1].config["audit_endpoint"],
            "/ingest/v1/audit"
        );
    }
}
