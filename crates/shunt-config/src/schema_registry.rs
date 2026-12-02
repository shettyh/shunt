use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shunt_plugin_sdk::HookMask;

/// Canonical JSON Schema draft identifier used by every plugin descriptor.
pub const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// Built-in plugin pack classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginPack {
    /// First-party general HTTP plugins (`shunt-plugins`).
    Core,
    /// AI gateway, routing, guardrail, budget, and observability plugins (`shunt-ai`).
    Ai,
    /// Model Context Protocol gateway, ACL, guardrail, and telemetry plugins (`shunt-mcp`).
    Mcp,
}

/// Static metadata and JSON Schema 2020-12 contract describing a built-in Shunt plugin.
#[derive(Debug, Clone, Serialize)]
pub struct PluginDescriptor {
    pub name: &'static str,
    pub pack: PluginPack,
    pub summary: &'static str,
    pub hook_mask: HookMask,
    pub fast_path_sync: bool,
    pub config_schema: Value,
    pub secret_fields: &'static [&'static str],
    pub recommended_before: &'static [&'static str],
    pub recommended_after: &'static [&'static str],
}

/// Read-only registry of all 30 built-in Shunt plugins across `Core`, `Ai`, and `Mcp` packs.
#[derive(Debug, Clone)]
pub struct PluginSchemaRegistry {
    descriptors: Vec<PluginDescriptor>,
}

impl PluginSchemaRegistry {
    /// Returns the process-wide singleton registry of all built-in Shunt plugin schemas.
    pub fn builtin() -> &'static Self {
        static REGISTRY: OnceLock<PluginSchemaRegistry> = OnceLock::new();
        REGISTRY.get_or_init(Self::build_builtin)
    }

    /// Looks up a built-in plugin descriptor by canonical kebab-case plugin name.
    pub fn get(&self, name: &str) -> Option<&PluginDescriptor> {
        self.descriptors.iter().find(|d| d.name == name)
    }

    /// Returns all registered plugin descriptors in canonical pack/pipeline order.
    pub fn list(&self) -> &[PluginDescriptor] {
        &self.descriptors
    }

    /// Returns all descriptors belonging to `pack` in canonical order.
    pub fn by_pack(&self, pack: PluginPack) -> Vec<&PluginDescriptor> {
        self.descriptors.iter().filter(|d| d.pack == pack).collect()
    }

    fn build_builtin() -> Self {
        let mut descriptors = Vec::with_capacity(30);
        descriptors.extend(core_descriptors());
        descriptors.extend(ai_descriptors());
        descriptors.extend(mcp_descriptors());
        Self { descriptors }
    }
}

impl Default for PluginSchemaRegistry {
    fn default() -> Self {
        Self::builtin().clone()
    }
}

fn schema_object(properties: Value) -> Value {
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "type": "object",
        "properties": properties,
    })
}

fn schema_object_strict(properties: Value, required: &[&str]) -> Value {
    let mut obj = json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "type": "object",
        "properties": properties,
        "additionalProperties": false,
    });
    if !required.is_empty()
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("required".to_owned(), json!(required));
    }
    obj
}

fn schema_object_with_required(properties: Value, required: &[&str]) -> Value {
    let mut obj = schema_object(properties);
    if !required.is_empty()
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("required".to_owned(), json!(required));
    }
    obj
}

fn budget_window_schema(default_val: Option<&str>) -> Value {
    let mut base = json!({
        "oneOf": [
            { "type": "string", "enum": ["hourly", "daily", "monthly"] },
            {
                "type": "object",
                "required": ["seconds"],
                "properties": {
                    "seconds": { "type": "integer", "minimum": 1 }
                }
            }
        ]
    });
    if let Some(d) = default_val
        && let Some(map) = base.as_object_mut()
    {
        map.insert("default".to_owned(), json!(d));
    }
    base
}

fn model_pricing_schema() -> Value {
    json!({
        "type": "object",
        "required": ["input_per_million_usd"],
        "properties": {
            "input_per_million_usd": { "type": "number", "minimum": 0.0 },
            "output_per_million_usd": { "type": "number", "minimum": 0.0, "default": 0.0 },
            "cached_input_per_million_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "cache_write_per_million_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "long_context_threshold_tokens": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "long_context_input_per_million_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "long_context_output_per_million_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "long_context_cached_input_per_million_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "long_context_cache_write_per_million_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "max_input_tokens": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "max_output_tokens": { "type": ["integer", "null"], "minimum": 1, "default": null }
        }
    })
}

fn target_spec_schema() -> Value {
    json!({
        "type": "object",
        "required": ["provider", "upstream"],
        "properties": {
            "provider": { "type": "string", "minLength": 1 },
            "upstream": { "type": "string", "minLength": 1 },
            "model": { "type": ["string", "null"], "default": null },
            "endpoint_override": { "type": ["string", "null"], "default": null },
            "capabilities": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": [
                        "chat", "streaming", "tools", "vision", "json_schema",
                        "reasoning", "embeddings", "completions", "rerank",
                        "moderations", "images", "audio", "realtime", "files", "batches"
                    ]
                },
                "default": []
            },
            "weight": { "type": "integer", "minimum": 1, "default": 1 },
            "default_params": { "type": "object", "default": {} },
            "override_params": { "type": "object", "default": {} },
            "context_window": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "max_output_tokens": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "zdr": { "type": "boolean", "default": false },
            "regions": { "type": "array", "items": { "type": "string" }, "default": [] },
            "tags": { "type": "array", "items": { "type": "string" }, "default": [] },
            "upstream_rpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "upstream_tpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "ttft_timeout_ms": { "type": ["integer", "null"], "minimum": 1, "default": null }
        }
    })
}

fn core_descriptors() -> Vec<PluginDescriptor> {
    vec![
        PluginDescriptor {
            name: "request-id",
            pack: PluginPack::Core,
            summary: "Assign or propagate a unique request ID header and echo it in responses.",
            hook_mask: HookMask::ON_REQUEST_HEADERS.union(HookMask::ON_RESPONSE_HEADERS),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "header_name": { "type": "string", "default": "x-request-id" },
                "trust_incoming": { "type": "boolean", "default": true },
                "echo_in_response": { "type": "boolean", "default": true }
            })),
            secret_fields: &[],
            recommended_before: &["access-log"],
            recommended_after: &[],
        },
        PluginDescriptor {
            name: "access-log",
            pack: PluginPack::Core,
            summary: "Emit structured request access logs with optional phase timings.",
            hook_mask: HookMask::ON_REQUEST_HEADERS.union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "include_timings": { "type": "boolean", "default": false }
            })),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "bearer-auth",
            pack: PluginPack::Core,
            summary: "Authenticate incoming requests using static or env-backed Bearer tokens.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object_with_required(
                json!({
                    "tokens": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "oneOf": [
                                { "type": "string", "minLength": 1 },
                                {
                                    "type": "object",
                                    "required": ["token", "subject"],
                                    "properties": {
                                        "token": { "type": "string", "minLength": 1 },
                                        "subject": { "type": "string", "minLength": 1 }
                                    }
                                }
                            ]
                        }
                    },
                    "realm": { "type": "string", "default": "shunt" },
                    "strip_header": { "type": "boolean", "default": false }
                }),
                &["tokens"],
            ),
            secret_fields: &["tokens", "tokens[].token"],
            recommended_before: &["rate-limit", "mcp-router"],
            recommended_after: &["request-id", "ip-filter"],
        },
        PluginDescriptor {
            name: "jwt-auth",
            pack: PluginPack::Core,
            summary: "Verify JWTs via JWKS, OIDC discovery, or static HMAC/PEM keys with claim checks.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "jwks_uri": { "type": ["string", "null"], "default": null },
                    "oidc_discovery_url": { "type": ["string", "null"], "default": null },
                    "oidc_discovery": { "type": "boolean", "default": false },
                    "jwks_inline": { "type": ["string", "null"], "default": null },
                    "jwks_file": { "type": ["string", "null"], "default": null },
                    "keys": {
                        "type": "array",
                        "default": [],
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "kid": { "type": ["string", "null"], "default": null },
                                "alg": {
                                    "type": ["string", "null"],
                                    "enum": [
                                        "HS256", "HS384", "HS512",
                                        "RS256", "RS384", "RS512",
                                        "PS256", "PS384", "PS512",
                                        "ES256", "ES384", "EdDSA", null
                                    ],
                                    "default": null
                                },
                                "secret": { "type": ["string", "null"], "default": null },
                                "public_key_pem": { "type": ["string", "null"], "default": null },
                                "public_key_file": { "type": ["string", "null"], "default": null }
                            }
                        }
                    },
                    "algorithms": {
                        "type": "array",
                        "default": [],
                        "items": {
                            "type": "string",
                            "enum": [
                                "HS256", "HS384", "HS512",
                                "RS256", "RS384", "RS512",
                                "PS256", "PS384", "PS512",
                                "ES256", "ES384", "EdDSA"
                            ]
                        }
                    },
                    "issuer": { "type": ["string", "null"], "default": null },
                    "issuers": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "audience": { "type": ["string", "null"], "default": null },
                    "audiences": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "require_exp": { "type": "boolean", "default": true },
                    "clock_skew_secs": { "type": "integer", "minimum": 0, "default": 60 },
                    "required_scopes": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "required_claims": { "type": "object", "default": {} },
                    "forward_claims": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "default": {}
                    },
                    "header_name": { "type": ["string", "null"], "default": null },
                    "cookie_name": { "type": ["string", "null"], "default": null },
                    "query_param": { "type": ["string", "null"], "default": null },
                    "strip_header": { "type": "boolean", "default": false },
                    "allow_missing": { "type": "boolean", "default": false },
                    "realm": { "type": "string", "default": "shunt" },
                    "jwks_cache_ttl_secs": { "type": "integer", "minimum": 1, "default": 300 },
                    "jwks_min_refresh_secs": { "type": "integer", "minimum": 0, "default": 10 },
                    "jwks_timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 }
                }),
                &[],
            ),
            secret_fields: &["keys[].secret", "jwks_inline"],
            recommended_before: &["rate-limit", "mcp-auth", "mcp-router"],
            recommended_after: &["request-id", "ip-filter"],
        },
        PluginDescriptor {
            name: "mtls-auth",
            pack: PluginPack::Core,
            summary: "Authenticate clients via TLS client certificate CN, SAN, or SHA-256 fingerprint.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "require_cert": { "type": "boolean", "default": true },
                    "allowed_cns": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "allowed_san_dns": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "allowed_san_uris": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "allowed_fingerprints": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "subject_header": { "type": ["string", "null"], "default": null },
                    "dn_header": { "type": ["string", "null"], "default": null },
                    "fingerprint_header": { "type": ["string", "null"], "default": null },
                    "san_uri_header": { "type": ["string", "null"], "default": null }
                }),
                &[],
            ),
            secret_fields: &[],
            recommended_before: &["rate-limit", "mcp-auth", "mcp-router"],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "ip-filter",
            pack: PluginPack::Core,
            summary: "Allow or deny requests by IP/CIDR with trusted proxy X-Forwarded-For extraction.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "allow": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "deny": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "precedence": {
                        "type": "string",
                        "enum": ["deny_first", "allow_first"],
                        "default": "deny_first"
                    },
                    "trusted_proxies": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "use_forwarded_for": { "type": "boolean", "default": false },
                    "client_ip_header": { "type": ["string", "null"], "default": null },
                    "status_code": { "type": "integer", "minimum": 400, "maximum": 599, "default": 403 }
                }),
                &[],
            ),
            secret_fields: &[],
            recommended_before: &["bearer-auth", "jwt-auth", "rate-limit"],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "body-limit",
            pack: PluginPack::Core,
            summary: "Enforce a maximum request body size on both Content-Length and streaming bodies.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "max_bytes": { "type": "integer", "minimum": 0 },
                    "status_code": { "type": "integer", "minimum": 400, "maximum": 499, "default": 413 }
                }),
                &["max_bytes"],
            ),
            secret_fields: &[],
            recommended_before: &["ai-model-router", "mcp-router"],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "compression",
            pack: PluginPack::Core,
            summary: "Streaming HTTP response compression supporting zstd, brotli, gzip, and deflate.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::RESPONSE_BODY_STREAM),
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "encodings": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["zstd", "br", "gzip", "deflate"] },
                        "default": ["zstd", "br", "gzip"]
                    },
                    "min_size_bytes": { "type": "integer", "minimum": 0, "default": 1024 },
                    "level": { "type": "integer", "minimum": 1, "maximum": 19, "default": 4 },
                    "content_types": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "flush_chunks": { "type": "boolean", "default": false }
                }),
                &[],
            ),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &[],
        },
        PluginDescriptor {
            name: "redirect",
            pack: PluginPack::Core,
            summary: "Short-circuit matching requests with an HTTP 3xx redirect response.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "status_code": {
                        "type": "integer",
                        "enum": [301, 302, 303, 307, 308],
                        "default": 302
                    },
                    "scheme": { "type": ["string", "null"], "enum": ["http", "https", null], "default": null },
                    "hostname": { "type": ["string", "null"], "default": null },
                    "port": { "type": ["integer", "null"], "minimum": 1, "maximum": 65535, "default": null },
                    "path_replace_full": { "type": ["string", "null"], "default": null },
                    "path_match_prefix": { "type": ["string", "null"], "default": null },
                    "path_replace_prefix": { "type": ["string", "null"], "default": null },
                    "preserve_query": { "type": "boolean", "default": true }
                }),
                &[],
            ),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "rate-limit",
            pack: PluginPack::Core,
            summary: "Token-bucket rate limiter keyed globally, by client IP, or by request header.",
            hook_mask: HookMask::ON_REQUEST_HEADERS.union(HookMask::ON_RESPONSE_HEADERS),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "requests_per_second": { "type": "number", "exclusiveMinimum": 0.0, "default": 100.0 },
                "burst": { "type": "integer", "minimum": 1, "default": 100 },
                "key": {
                    "type": "string",
                    "enum": ["global", "client_ip", "header"],
                    "default": "client_ip"
                },
                "header_name": { "type": ["string", "null"], "default": null },
                "max_entries": { "type": "integer", "minimum": 1, "default": 100000 },
                "idle_ttl_ms": { "type": "integer", "minimum": 0, "default": 300000 },
                "distributed": { "type": "boolean", "default": true }
            })),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &[
                "request-id",
                "ip-filter",
                "bearer-auth",
                "jwt-auth",
                "mtls-auth",
            ],
        },
        PluginDescriptor {
            name: "header-rewrite",
            pack: PluginPack::Core,
            summary: "Set, append, or remove request, upstream, and response headers and rewrite paths/Host.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::ON_UPSTREAM_REQUEST)
                .union(HookMask::ON_RESPONSE_HEADERS),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "request_set": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "request_add": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "request_remove": { "type": "array", "items": { "type": "string" }, "default": [] },
                "upstream_set": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "upstream_remove": { "type": "array", "items": { "type": "string" }, "default": [] },
                "response_set": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "response_add": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "response_remove": { "type": "array", "items": { "type": "string" }, "default": [] },
                "upstream_host": { "type": ["string", "null"], "default": null },
                "path_replace_full": { "type": ["string", "null"], "default": null },
                "path_match_prefix": { "type": ["string", "null"], "default": null },
                "path_replace_prefix": { "type": ["string", "null"], "default": null }
            })),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "cors",
            pack: PluginPack::Core,
            summary: "Handle CORS preflight OPTIONS requests and inject Access-Control response headers.",
            hook_mask: HookMask::ON_REQUEST_HEADERS.union(HookMask::ON_RESPONSE_HEADERS),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "allow_origins": { "type": "array", "items": { "type": "string" }, "default": ["*"] },
                "allow_methods": {
                    "type": "array",
                    "items": { "type": "string" },
                    "default": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
                },
                "allow_headers": {
                    "type": "array",
                    "items": { "type": "string" },
                    "default": ["authorization", "content-type"]
                },
                "expose_headers": { "type": "array", "items": { "type": "string" }, "default": [] },
                "allow_credentials": { "type": "boolean", "default": false },
                "max_age_secs": { "type": ["integer", "null"], "minimum": 0, "default": 600 }
            })),
            secret_fields: &[],
            recommended_before: &["bearer-auth", "jwt-auth", "rate-limit"],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "otel-trace",
            pack: PluginPack::Core,
            summary: "W3C traceparent/tracestate distributed tracing and OpenTelemetry span export.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::ON_UPSTREAM_REQUEST)
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "sample_rate": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 1.0 },
                "respect_parent_sampling": { "type": "boolean", "default": true },
                "propagate_headers": { "type": "boolean", "default": true },
                "emit_response_header": { "type": "boolean", "default": false }
            })),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &["request-id"],
        },
        PluginDescriptor {
            name: "metrics",
            pack: PluginPack::Core,
            summary: "Record per-route/upstream Prometheus request counters, latency histograms, and byte totals.",
            hook_mask: HookMask::ON_COMPLETE,
            fast_path_sync: true,
            config_schema: schema_object(json!({})),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &[],
        },
    ]
}

fn ai_descriptors() -> Vec<PluginDescriptor> {
    let model_limit_override_schema = json!({
        "type": "object",
        "properties": {
            "rpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "tpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "max_parallel_requests": { "type": ["integer", "null"], "minimum": 1, "default": null },
            "budget_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "budget_soft_limit_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
            "budget_window": { "anyOf": [budget_window_schema(None), { "type": "null" }], "default": null }
        }
    });

    let provider_auth_schema = json!({
        "default": { "type": "none" },
        "oneOf": [
            {
                "type": "object",
                "required": ["type"],
                "properties": {
                    "type": { "const": "none" }
                }
            },
            {
                "type": "object",
                "required": ["type"],
                "properties": {
                    "type": { "const": "bearer" },
                    "api_key": { "type": ["string", "null"], "default": null },
                    "api_keys": { "type": "array", "items": { "type": "string" }, "default": [] }
                }
            },
            {
                "type": "object",
                "required": ["type", "header"],
                "properties": {
                    "type": { "const": "header" },
                    "header": { "type": "string", "minLength": 1 },
                    "api_key": { "type": ["string", "null"], "default": null },
                    "api_keys": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "prefix": { "type": ["string", "null"], "default": null }
                }
            },
            {
                "type": "object",
                "required": ["type", "access_key_id", "secret_access_key"],
                "properties": {
                    "type": { "const": "aws_sigv4" },
                    "access_key_id": { "type": "string", "minLength": 1 },
                    "secret_access_key": { "type": "string", "minLength": 1 },
                    "session_token": { "type": ["string", "null"], "default": null },
                    "service": { "type": ["string", "null"], "default": null }
                }
            },
            {
                "type": "object",
                "required": ["type"],
                "properties": {
                    "type": { "const": "client_passthrough" },
                    "source_header": { "type": ["string", "null"], "default": null },
                    "header": { "type": ["string", "null"], "default": null },
                    "prefix": { "type": ["string", "null"], "default": null }
                }
            },
            {
                "type": "object",
                "required": ["type"],
                "additionalProperties": false,
                "properties": {
                    "type": { "const": "aws_iam" },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "env", "imds", "ecs", "web_identity"],
                        "default": "auto"
                    },
                    "service": { "type": ["string", "null"], "default": null },
                    "role_arn": { "type": ["string", "null"], "default": null },
                    "role_session_name": { "type": ["string", "null"], "default": null },
                    "external_id": { "type": ["string", "null"], "default": null },
                    "session_duration_secs": { "type": ["integer", "null"], "minimum": 900, "maximum": 43200, "default": null },
                    "web_identity_token_file": { "type": ["string", "null"], "default": null },
                    "imds_endpoint": { "type": ["string", "null"], "default": null },
                    "ecs_credentials_uri": { "type": ["string", "null"], "default": null },
                    "ecs_auth_token": { "type": ["string", "null"], "default": null },
                    "sts_endpoint": { "type": ["string", "null"], "default": null },
                    "refresh_margin_secs": { "type": "integer", "minimum": 0, "default": 300 },
                    "max_cache_ttl_secs": { "type": ["integer", "null"], "minimum": 1, "default": null },
                    "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 }
                }
            },
            {
                "type": "object",
                "required": ["type"],
                "additionalProperties": false,
                "properties": {
                    "type": { "const": "gcp_iam" },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "metadata", "service_account", "authorized_user"],
                        "default": "auto"
                    },
                    "credentials_file": { "type": ["string", "null"], "default": null },
                    "credentials_json": { "type": ["string", "null"], "default": null },
                    "scopes": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "metadata_endpoint": { "type": ["string", "null"], "default": null },
                    "token_uri": { "type": ["string", "null"], "default": null },
                    "service_account_email": { "type": ["string", "null"], "default": null },
                    "refresh_margin_secs": { "type": "integer", "minimum": 0, "default": 300 },
                    "max_cache_ttl_secs": { "type": ["integer", "null"], "minimum": 1, "default": null },
                    "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 }
                }
            },
            {
                "type": "object",
                "required": ["type"],
                "additionalProperties": false,
                "properties": {
                    "type": { "const": "azure_ad" },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "managed_identity", "client_credentials", "workload_identity"],
                        "default": "auto"
                    },
                    "tenant_id": { "type": ["string", "null"], "default": null },
                    "client_id": { "type": ["string", "null"], "default": null },
                    "client_secret": { "type": ["string", "null"], "default": null },
                    "federated_token_file": { "type": ["string", "null"], "default": null },
                    "scope": { "type": "string", "default": "https://cognitiveservices.azure.com/.default" },
                    "resource": { "type": ["string", "null"], "default": null },
                    "authority_host": { "type": ["string", "null"], "default": null },
                    "imds_endpoint": { "type": ["string", "null"], "default": null },
                    "refresh_margin_secs": { "type": "integer", "minimum": 0, "default": 300 },
                    "max_cache_ttl_secs": { "type": ["integer", "null"], "minimum": 1, "default": null },
                    "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 }
                }
            }
        ]
    });

    let mut provider_props = serde_json::Map::new();
    for (k, v) in [
        (
            "preset",
            json!({
                "type": ["string", "null"],
                "enum": [
                    "openai", "anthropic", "gemini", "azure_openai", "azure",
                    "bedrock", "groq", "deepseek", "fireworks", "together",
                    "mistral", "cohere", "jina", "voyage", "xai",
                    "openrouter", "ollama", "vllm", null
                ],
                "default": null
            }),
        ),
        (
            "dialect",
            json!({
                "type": ["string", "null"],
                "enum": ["openai_compatible", "openai", "anthropic", "azure_openai", "azure", "gemini", "bedrock", null],
                "default": null
            }),
        ),
        ("auth", provider_auth_schema),
        (
            "api_key",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "api_keys",
            json!({ "type": "array", "items": { "type": "string" }, "default": [] }),
        ),
        (
            "key_cooldown_ms",
            json!({ "type": "integer", "minimum": 0, "default": 30000 }),
        ),
        (
            "key_rotate_statuses",
            json!({ "type": "array", "items": { "type": "integer" }, "default": [429, 401, 403] }),
        ),
        (
            "chat_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "embeddings_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "responses_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "completions_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "rerank_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "moderations_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "images_base_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "audio_base_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "realtime_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "files_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "batches_path",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "include_stream_usage",
            json!({ "type": ["boolean", "null"], "default": null }),
        ),
        (
            "organization",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "project",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "anthropic_version",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "default_max_tokens",
            json!({ "type": ["integer", "null"], "minimum": 1, "default": null }),
        ),
        (
            "api_version",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "vertex_project",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "vertex_location",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "region",
            json!({ "type": ["string", "null"], "default": null }),
        ),
        (
            "drop_params",
            json!({
                "oneOf": [
                    { "type": "boolean" },
                    { "type": "array", "items": { "type": "string" } }
                ],
                "default": false
            }),
        ),
        ("default_params", json!({ "type": "object", "default": {} })),
        (
            "override_params",
            json!({ "type": "object", "default": {} }),
        ),
        (
            "extra_headers",
            json!({ "type": "object", "additionalProperties": { "type": "string" }, "default": {} }),
        ),
    ] {
        provider_props.insert(k.to_owned(), v);
    }
    let provider_instance_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(provider_props),
    });

    let ai_endpoint_enum = json!([
        "chat_completions",
        "anthropic_messages",
        "anthropic_count_tokens",
        "open_ai_responses",
        "embeddings",
        "completions",
        "rerank",
        "moderations",
        "images_generations",
        "images_edits",
        "images_variations",
        "audio_speech",
        "audio_transcriptions",
        "audio_translations",
        "realtime",
        "files",
        "batches",
        "models_list",
        "model_retrieve",
        "generation_retrieve"
    ]);

    let guardrail_detector_enum = json!([
        "email",
        "ssn",
        "credit_card",
        "phone",
        "ip_address",
        "aws_access_key",
        "open_ai_api_key",
        "anthropic_api_key",
        "git_hub_token",
        "stripe_key",
        "slack_token",
        "gcp_api_key",
        "jwt",
        "private_key",
        "bearer_token",
        "prompt_injection"
    ]);

    let alert_kind_enum = json!([
        "budget_soft_warning",
        "budget_hard_exceeded",
        "circuit_breaker_open",
        "failover_exhausted",
        "guardrail_block"
    ]);

    vec![
        PluginDescriptor {
            name: "ai-virtual-keys",
            pack: PluginPack::Ai,
            summary: "Authenticate AI clients with virtual API keys, per-key model/provider ACLs, and quota/budget policies.",
            hook_mask: HookMask::ON_REQUEST_HEADERS,
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "strip_key_header": { "type": "boolean", "default": true },
                "accept_bearer": { "type": "boolean", "default": true },
                "accept_x_api_key": { "type": "boolean", "default": true },
                "accept_ws_subprotocol": { "type": "boolean", "default": true },
                "custom_header": { "type": ["string", "null"], "default": null },
                "sync_namespace": { "type": ["string", "null"], "default": null },
                "keys": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["id", "api_key"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "api_key": { "type": "string", "minLength": 1 },
                            "org": { "type": ["string", "null"], "default": null },
                            "team": { "type": ["string", "null"], "default": null },
                            "enabled": { "type": "boolean", "default": true },
                            "expires_at": {
                                "oneOf": [
                                    { "type": "integer", "minimum": 0 },
                                    { "type": "string", "format": "date-time" },
                                    { "type": "null" }
                                ],
                                "default": null
                            },
                            "allowed_models": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "allowed_providers": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "provider_overrides": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "array",
                                    "items": target_spec_schema()
                                },
                                "default": {}
                            },
                            "rpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "tpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "max_parallel_requests": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "budget_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
                            "budget_soft_limit_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
                            "budget_window": { "anyOf": [budget_window_schema(None), { "type": "null" }], "default": null },
                            "model_limits": {
                                "type": "object",
                                "additionalProperties": model_limit_override_schema,
                                "default": {}
                            },
                            "metadata": {
                                "type": "object",
                                "additionalProperties": { "type": "string" },
                                "default": {}
                            }
                        }
                    }
                }
            })),
            secret_fields: &["keys[].api_key"],
            recommended_before: &[
                "ai-model-router",
                "ai-guardrails",
                "ai-cache",
                "ai-token-rate-limit",
                "ai-budget",
            ],
            recommended_after: &["request-id", "ip-filter"],
        },
        PluginDescriptor {
            name: "ai-model-router",
            pack: PluginPack::Ai,
            summary: "Route AI model aliases and capability requests across providers using priority, weighted, latency, cost, throughput, or headroom strategies.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::REQUEST_BODY_BUFFERED)
                .union(HookMask::ON_ROUTE)
                .union(HookMask::ON_UPSTREAM_SELECT)
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "max_body_bytes": { "type": "integer", "minimum": 1, "default": 1048576 },
                "auto_max_attempts": { "type": "boolean", "default": true },
                "serve_models_endpoint": { "type": "boolean", "default": true },
                "serve_count_tokens_endpoint": { "type": "boolean", "default": true },
                "strategy": {
                    "type": "string",
                    "enum": ["priority", "weighted", "latency", "cost", "throughput", "headroom"],
                    "default": "priority"
                },
                "default_strategy": {
                    "type": ["string", "null"],
                    "enum": ["priority", "weighted", "latency", "cost", "throughput", "headroom", null],
                    "default": null
                },
                "include_routing_headers": { "type": "boolean", "default": false },
                "latency": {
                    "type": "object",
                    "default": {},
                    "properties": {
                        "ewma_alpha": { "type": "number", "exclusiveMinimum": 0.0, "maximum": 1.0, "default": 0.3 },
                        "error_penalty_weight": { "type": "number", "minimum": 0.0, "default": 5.0 },
                        "min_samples": { "type": "integer", "minimum": 1, "default": 1 },
                        "stale_after_ms": { "type": "integer", "minimum": 0, "default": 60000 }
                    }
                },
                "throughput": {
                    "type": "object",
                    "default": {},
                    "properties": {
                        "ewma_alpha": { "type": "number", "exclusiveMinimum": 0.0, "maximum": 1.0, "default": 0.3 },
                        "error_penalty_weight": { "type": "number", "minimum": 0.0, "default": 5.0 },
                        "min_samples": { "type": "integer", "minimum": 1, "default": 1 },
                        "stale_after_ms": { "type": "integer", "minimum": 0, "default": 60000 }
                    }
                },
                "pricing": {
                    "type": "object",
                    "additionalProperties": model_pricing_schema(),
                    "default": {}
                },
                "pricing_file": { "type": ["string", "null"], "default": null },
                "pricing_sync_namespace": { "type": ["string", "null"], "default": null },
                "use_builtin_pricing": { "type": "boolean", "default": true },
                "default_pricing": { "anyOf": [model_pricing_schema(), { "type": "null" }], "default": null },
                "unknown_cost_policy": { "type": "string", "enum": ["last", "free"], "default": "last" },
                "cost_estimated_output_tokens": { "type": "integer", "minimum": 0, "default": 256 },
                "allow_request_routing_overrides": { "type": "boolean", "default": false },
                "enforce_context_window": { "type": "boolean", "default": true },
                "context_window_safety_margin_tokens": { "type": "integer", "minimum": 0, "default": 0 },
                "end_user_header": { "type": ["string", "null"], "default": null },
                "shadow_targets": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["name", "url"],
                        "properties": {
                            "name": { "type": "string", "minLength": 1 },
                            "url": { "type": "string", "minLength": 1 },
                            "model": { "type": ["string", "null"], "default": null },
                            "sample_rate": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 1.0 },
                            "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 },
                            "max_in_flight": { "type": "integer", "minimum": 1, "default": 64 },
                            "headers": {
                                "type": "object",
                                "additionalProperties": { "type": "string" },
                                "default": {}
                            },
                            "models": { "type": "array", "items": { "type": "string" }, "default": [] }
                        }
                    }
                },
                "exposed_models": { "type": "array", "items": { "type": "string" }, "default": [] },
                "models": {
                    "type": "object",
                    "additionalProperties": {
                        "oneOf": [
                            { "type": "array", "items": target_spec_schema() },
                            {
                                "type": "object",
                                "required": ["targets"],
                                "properties": {
                                    "strategy": {
                                        "type": ["string", "null"],
                                        "enum": ["priority", "weighted", "latency", "cost", "throughput", "headroom", null],
                                        "default": null
                                    },
                                    "targets": { "type": "array", "items": target_spec_schema() }
                                }
                            }
                        ]
                    },
                    "default": {}
                },
                "rules": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["pattern", "targets"],
                        "properties": {
                            "pattern": { "type": "string", "minLength": 1 },
                            "strategy": {
                                "type": ["string", "null"],
                                "enum": ["priority", "weighted", "latency", "cost", "throughput", "headroom", null],
                                "default": null
                            },
                            "targets": { "type": "array", "items": target_spec_schema() }
                        }
                    }
                },
                "default_targets": { "type": "array", "items": target_spec_schema(), "default": [] },
                "files_targets": { "type": "array", "items": target_spec_schema(), "default": [] },
                "batches_targets": { "type": "array", "items": target_spec_schema(), "default": [] }
            })),
            secret_fields: &["shadow_targets[].headers.*"],
            recommended_before: &[
                "ai-guardrails",
                "ai-cache",
                "ai-token-rate-limit",
                "ai-budget",
                "ai-provider-adapter",
                "ai-failover",
            ],
            recommended_after: &["ai-virtual-keys"],
        },
        PluginDescriptor {
            name: "ai-guardrails",
            pack: PluginPack::Ai,
            summary: "Detect, redact, warn, or block PII, secrets, prompt injection, regex/keyword rules, and external guardrail callouts.",
            hook_mask: HookMask::REQUEST_BODY_BUFFERED
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::RESPONSE_BODY_STREAM),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "presets": {
                    "type": "array",
                    "items": { "type": "string", "enum": ["pii", "secrets", "prompt_injection", "all"] },
                    "default": []
                },
                "detectors": {
                    "type": "array",
                    "items": { "type": "string", "enum": guardrail_detector_enum },
                    "default": []
                },
                "direction": { "type": "string", "enum": ["request", "response", "both"], "default": "both" },
                "action": { "type": "string", "enum": ["allow", "warn", "redact", "block"], "default": "redact" },
                "prompt_injection_action": {
                    "type": ["string", "null"],
                    "enum": ["allow", "warn", "redact", "block", null],
                    "default": null
                },
                "redaction_mode": { "type": "string", "enum": ["mask", "hash", "partial"], "default": "mask" },
                "regex_rules": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["name", "pattern"],
                        "properties": {
                            "name": { "type": "string" },
                            "pattern": { "type": "string" },
                            "direction": { "type": "string", "enum": ["request", "response", "both"], "default": "both" },
                            "action": { "type": "string", "enum": ["allow", "warn", "redact", "block"], "default": "block" },
                            "replacement": { "type": ["string", "null"], "default": null },
                            "message": { "type": ["string", "null"], "default": null },
                            "status_code": { "type": ["integer", "null"], "minimum": 400, "maximum": 599, "default": null }
                        }
                    }
                },
                "keyword_rules": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["name", "keywords"],
                        "properties": {
                            "name": { "type": "string" },
                            "keywords": { "type": "array", "items": { "type": "string" } },
                            "case_sensitive": { "type": "boolean", "default": false },
                            "whole_word": { "type": "boolean", "default": true },
                            "direction": { "type": "string", "enum": ["request", "response", "both"], "default": "both" },
                            "action": { "type": "string", "enum": ["allow", "warn", "redact", "block"], "default": "block" },
                            "replacement": { "type": ["string", "null"], "default": null },
                            "message": { "type": ["string", "null"], "default": null },
                            "status_code": { "type": ["integer", "null"], "minimum": 400, "maximum": 599, "default": null }
                        }
                    }
                },
                "policy": {
                    "type": "object",
                    "default": {},
                    "properties": {
                        "max_prompt_chars": { "type": ["integer", "null"], "minimum": 1, "default": null },
                        "max_messages": { "type": ["integer", "null"], "minimum": 1, "default": null },
                        "blocked_roles": { "type": "array", "items": { "type": "string" }, "default": [] },
                        "skip_roles": { "type": "array", "items": { "type": "string" }, "default": [] },
                        "allowed_models": { "type": "array", "items": { "type": "string" }, "default": [] },
                        "skip_models": { "type": "array", "items": { "type": "string" }, "default": [] }
                    }
                },
                "external": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["name", "kind"],
                        "properties": {
                            "name": { "type": "string" },
                            "kind": {
                                "type": "string",
                                "enum": ["webhook", "opa", "presidio", "lakera", "bedrock_guardrails", "llama_guard"]
                            },
                            "url": { "type": ["string", "null"], "default": null },
                            "stages": {
                                "type": "array",
                                "items": { "type": "string", "enum": ["pre_request", "post_response", "stream"] },
                                "default": []
                            },
                            "action": { "type": "string", "enum": ["allow", "warn", "redact", "block"], "default": "block" },
                            "timeout_ms": { "type": "integer", "minimum": 1, "default": 2000 },
                            "fail_open": { "type": "boolean", "default": false },
                            "headers": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                            "api_key": { "type": ["string", "null"], "default": null },
                            "language": { "type": "string", "default": "en" },
                            "entities": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "score_threshold": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.5 },
                            "anonymizer_url": { "type": ["string", "null"], "default": null },
                            "project_id": { "type": ["string", "null"], "default": null },
                            "guardrail_id": { "type": ["string", "null"], "default": null },
                            "guardrail_version": { "type": "string", "default": "DRAFT" },
                            "region": { "type": ["string", "null"], "default": null },
                            "aws_access_key_id": { "type": ["string", "null"], "default": null },
                            "aws_secret_access_key": { "type": ["string", "null"], "default": null },
                            "aws_session_token": { "type": ["string", "null"], "default": null },
                            "model": { "type": "string", "default": "meta-llama/Llama-Guard-3-8B" }
                        }
                    }
                },
                "block_status": { "type": "integer", "minimum": 400, "maximum": 599, "default": 400 },
                "block_message": { "type": ["string", "null"], "default": null },
                "response_block_message": { "type": ["string", "null"], "default": null },
                "on_stream_violation": { "type": "string", "enum": ["redact_and_stop", "abort"], "default": "redact_and_stop" },
                "stream_window_chars": { "type": "integer", "minimum": 1, "default": 256 },
                "stream_overlap_chars": { "type": "integer", "minimum": 0, "default": 64 },
                "stream_holdback_chars": { "type": ["integer", "null"], "minimum": 0, "default": null },
                "max_response_bytes": { "type": "integer", "minimum": 1, "default": 4194304 },
                "emit_headers": { "type": "boolean", "default": true }
            })),
            secret_fields: &[
                "external[].api_key",
                "external[].aws_secret_access_key",
                "external[].aws_session_token",
                "external[].headers.*",
            ],
            recommended_before: &["ai-cache", "ai-audit", "ai-alerts"],
            recommended_after: &["ai-virtual-keys", "ai-model-router"],
        },
        PluginDescriptor {
            name: "ai-cache",
            pack: PluginPack::Ai,
            summary: "Response and streaming SSE cache with tenant isolation, singleflight coalescing, Redis sharing, and optional semantic vector lookup.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::REQUEST_BODY_BUFFERED)
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::RESPONSE_BODY_STREAM)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "ttl_secs": { "type": "integer", "minimum": 1, "default": 300 },
                "max_entries": { "type": "integer", "minimum": 1, "default": 1024 },
                "max_total_bytes": { "type": "integer", "minimum": 1, "default": 33554432 },
                "max_entry_bytes": { "type": "integer", "minimum": 1, "default": 524288 },
                "scope": { "type": "string", "enum": ["virtual_key", "team", "global"], "default": "virtual_key" },
                "require_deterministic": { "type": "boolean", "default": true },
                "cache_streaming": { "type": "boolean", "default": false },
                "singleflight": { "type": "boolean", "default": false },
                "singleflight_timeout_ms": { "type": "integer", "minimum": 1, "default": 30000 },
                "semantic": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "required": ["endpoint"],
                            "properties": {
                                "mode": { "type": "string", "enum": ["embedding_http", "webhook"], "default": "embedding_http" },
                                "endpoint": { "type": "string", "minLength": 1 },
                                "model": { "type": ["string", "null"], "default": null },
                                "api_key": { "type": ["string", "null"], "default": null },
                                "similarity_threshold": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.95 },
                                "max_entries": { "type": "integer", "minimum": 1, "default": 512 },
                                "timeout_ms": { "type": "integer", "minimum": 1, "default": 2000 },
                                "fail_closed": { "type": "boolean", "default": false }
                            }
                        }
                    ],
                    "default": null
                },
                "endpoints": {
                    "type": "array",
                    "items": { "type": "string", "enum": ai_endpoint_enum },
                    "default": [
                        "embeddings",
                        "chat_completions",
                        "anthropic_messages",
                        "open_ai_responses",
                        "completions",
                        "rerank"
                    ]
                },
                "respect_cache_control": { "type": "boolean", "default": true },
                "emit_headers": { "type": "boolean", "default": true },
                "include_target_in_key": { "type": "boolean", "default": true },
                "distributed": { "type": "boolean", "default": true }
            })),
            secret_fields: &["semantic.api_key"],
            recommended_before: &["ai-token-rate-limit", "ai-budget", "ai-provider-adapter"],
            recommended_after: &["ai-virtual-keys", "ai-model-router", "ai-guardrails"],
        },
        PluginDescriptor {
            name: "ai-token-rate-limit",
            pack: PluginPack::Ai,
            summary: "Enforce RPM, pre-flight estimated/reconciled TPM, and max parallel request concurrency limits.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::REQUEST_BODY_BUFFERED)
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "rpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "tpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "max_parallel_requests": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "concurrency_lease_ttl_secs": { "type": "integer", "minimum": 1, "default": 300 },
                "window_secs": { "type": "integer", "minimum": 1, "default": 60 },
                "key_by": {
                    "type": "string",
                    "enum": ["virtual_key", "team", "org", "end_user", "client_ip", "global", "header"],
                    "default": "virtual_key"
                },
                "header_name": { "type": ["string", "null"], "default": null },
                "reconcile_usage": { "type": "boolean", "default": true },
                "reserve_output_tokens_cap": { "type": "integer", "minimum": 0, "default": 0 },
                "max_entries": { "type": "integer", "minimum": 1, "default": 100000 },
                "distributed": { "type": "boolean", "default": true }
            })),
            secret_fields: &[],
            recommended_before: &["ai-provider-adapter"],
            recommended_after: &["ai-virtual-keys", "ai-model-router", "ai-cache"],
        },
        PluginDescriptor {
            name: "ai-budget",
            pack: PluginPack::Ai,
            summary: "Track USD spend per key, team, org, end-user, or global window with hard/soft budgets and preflight reservation.",
            hook_mask: HookMask::REQUEST_BODY_BUFFERED
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "scope": {
                    "type": "string",
                    "enum": ["virtual_key", "team", "org", "end_user", "global"],
                    "default": "virtual_key"
                },
                "default_limit_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
                "soft_warning_ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.8 },
                "window": budget_window_schema(Some("daily")),
                "mode": { "type": "string", "enum": ["hard", "soft"], "default": "hard" },
                "reject_status": { "type": "integer", "enum": [429, 402], "default": 429 },
                "use_builtin_pricing": { "type": "boolean", "default": true },
                "pricing": { "type": "object", "additionalProperties": model_pricing_schema(), "default": {} },
                "pricing_file": { "type": ["string", "null"], "default": null },
                "default_pricing": { "anyOf": [model_pricing_schema(), { "type": "null" }], "default": null },
                "team_budgets": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "object",
                        "required": ["limit_usd"],
                        "properties": {
                            "limit_usd": { "type": "number", "minimum": 0.0 },
                            "soft_limit_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
                            "window": { "anyOf": [budget_window_schema(None), { "type": "null" }], "default": null }
                        }
                    },
                    "default": {}
                },
                "org_budgets": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "object",
                        "required": ["limit_usd"],
                        "properties": {
                            "limit_usd": { "type": "number", "minimum": 0.0 },
                            "soft_limit_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
                            "window": { "anyOf": [budget_window_schema(None), { "type": "null" }], "default": null }
                        }
                    },
                    "default": {}
                },
                "end_user_budget_usd": { "type": ["number", "null"], "minimum": 0.0, "default": null },
                "end_user_budget_window": { "anyOf": [budget_window_schema(None), { "type": "null" }], "default": null },
                "preflight_reserve": { "type": "boolean", "default": false },
                "reserve_output_tokens_cap": { "type": "integer", "minimum": 0, "default": 1024 },
                "distributed": { "type": "boolean", "default": true },
                "sync_namespace": { "type": ["string", "null"], "default": null },
                "pricing_sync_namespace": { "type": ["string", "null"], "default": null }
            })),
            secret_fields: &[],
            recommended_before: &["ai-provider-adapter", "ai-alerts"],
            recommended_after: &["ai-virtual-keys", "ai-model-router", "ai-cache"],
        },
        PluginDescriptor {
            name: "ai-provider-adapter",
            pack: PluginPack::Ai,
            summary: "Translate requests, responses, SSE streams, and auth (static keys, pools, SigV4, BYOK, AWS/GCP/Azure IAM) across LLM dialects.",
            hook_mask: HookMask::ON_ROUTE
                .union(HookMask::ON_UPSTREAM_REQUEST)
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::RESPONSE_BODY_STREAM),
            fast_path_sync: true,
            config_schema: schema_object_strict(
                json!({
                    "providers": {
                        "type": "object",
                        "default": {},
                        "additionalProperties": provider_instance_schema,
                    },
                    "response_headers": { "type": "boolean", "default": true },
                    "max_non_stream_response_bytes": { "type": "integer", "minimum": 1, "default": 16777216 }
                }),
                &[],
            ),
            secret_fields: &[
                "providers.*.api_key",
                "providers.*.api_keys",
                "providers.*.auth.api_key",
                "providers.*.auth.api_keys",
                "providers.*.auth.secret_access_key",
                "providers.*.auth.session_token",
                "providers.*.auth.credentials_json",
                "providers.*.auth.client_secret",
                "providers.*.auth.ecs_auth_token",
                "providers.*.extra_headers.*",
            ],
            recommended_before: &[],
            recommended_after: &[
                "ai-model-router",
                "ai-cache",
                "ai-token-rate-limit",
                "ai-budget",
            ],
        },
        PluginDescriptor {
            name: "ai-failover",
            pack: PluginPack::Ai,
            summary: "Retry failed upstream AI calls across fallback targets with cooldown circuit breakers and context-overflow detection.",
            hook_mask: HookMask::ON_UPSTREAM_SELECT
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::ON_RESPONSE_BODY_INSPECTED),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "retry_statuses": { "type": "array", "items": { "type": "integer" }, "default": [429, 500, 502, 503, 504, 529] },
                "cooldown_ms": { "type": "integer", "minimum": 0, "default": 0 },
                "failure_threshold": { "type": "integer", "minimum": 1, "default": 1 },
                "respect_retry_after": { "type": "boolean", "default": false },
                "max_cooldown_ms": { "type": "integer", "minimum": 0, "default": 60000 },
                "distributed": { "type": "boolean", "default": true },
                "ttft_timeout_ms": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "failover_on_context_overflow": { "type": "boolean", "default": false },
                "context_overflow_max_inspect_bytes": { "type": "integer", "minimum": 1, "default": 65536 }
            })),
            secret_fields: &[],
            recommended_before: &["ai-alerts"],
            recommended_after: &["ai-model-router"],
        },
        PluginDescriptor {
            name: "ai-usage-tracker",
            pack: PluginPack::Ai,
            summary: "Extract token usage, cost, TTFT, and Prometheus metrics from JSON/SSE responses and serve /v1/generation.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::RESPONSE_BODY_STREAM)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "log_usage": { "type": "boolean", "default": true },
                "max_json_inspect_bytes": { "type": "integer", "minimum": 1, "default": 4194304 },
                "generation_store_capacity": { "type": "integer", "minimum": 0, "default": 4096 },
                "serve_generation_endpoint": { "type": "boolean", "default": true },
                "emit_generation_id_header": { "type": "boolean", "default": true },
                "pricing_sync_namespace": { "type": ["string", "null"], "default": null }
            })),
            secret_fields: &[],
            recommended_before: &["ai-audit"],
            recommended_after: &["ai-model-router"],
        },
        PluginDescriptor {
            name: "ai-audit",
            pack: PluginPack::Ai,
            summary: "Emit PII/secret-redacted prompt & completion audit records to JSONL files, OTLP span events, or signed HTTP webhooks.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::REQUEST_BODY_BUFFERED)
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::RESPONSE_BODY_STREAM)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "include_prompt": { "type": "boolean", "default": true },
                "include_completion": { "type": "boolean", "default": true },
                "redact_pii": { "type": "boolean", "default": true },
                "redact_secrets": { "type": "boolean", "default": true },
                "redaction_mode": { "type": "string", "enum": ["mask", "hash", "partial"], "default": "mask" },
                "redact_patterns": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["name", "pattern"],
                        "properties": {
                            "name": { "type": "string" },
                            "pattern": { "type": "string" },
                            "replacement": { "type": ["string", "null"], "default": null }
                        }
                    }
                },
                "max_capture_bytes": { "type": "integer", "minimum": 1, "default": 65536 },
                "sample_rate": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 1.0 },
                "include_headers": { "type": "array", "items": { "type": "string" }, "default": [] },
                "only_on_guardrail_trigger": { "type": "boolean", "default": false },
                "only_on_error": { "type": "boolean", "default": false },
                "jsonl": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "required": ["path"],
                            "properties": {
                                "path": { "type": "string", "minLength": 1 },
                                "max_file_bytes": { "type": ["integer", "null"], "minimum": 1, "default": null },
                                "queue_capacity": { "type": "integer", "minimum": 1, "default": 1024 }
                            }
                        }
                    ],
                    "default": null
                },
                "otlp_events": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "properties": {
                                "enabled": { "type": "boolean", "default": true }
                            }
                        }
                    ],
                    "default": null
                },
                "webhook": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "required": ["url"],
                            "properties": {
                                "url": { "type": "string", "minLength": 1 },
                                "headers": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                                "signing_secret": { "type": ["string", "null"], "default": null },
                                "batch_size": { "type": "integer", "minimum": 1, "default": 1 },
                                "flush_interval_ms": { "type": "integer", "minimum": 1, "default": 1000 },
                                "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 },
                                "queue_capacity": { "type": "integer", "minimum": 1, "default": 1024 }
                            }
                        }
                    ],
                    "default": null
                }
            })),
            secret_fields: &["webhook.signing_secret", "webhook.headers.*"],
            recommended_before: &[],
            recommended_after: &["ai-guardrails", "ai-usage-tracker"],
        },
        PluginDescriptor {
            name: "ai-alerts",
            pack: PluginPack::Ai,
            summary: "Dispatch deduplicated operational alerts for budgets, circuit breakers, failovers, and guardrail blocks to Slack, PagerDuty, or HTTP webhooks.",
            hook_mask: HookMask::ON_COMPLETE,
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "events": {
                    "type": "array",
                    "items": { "type": "string", "enum": alert_kind_enum },
                    "default": [
                        "budget_soft_warning",
                        "budget_hard_exceeded",
                        "circuit_breaker_open",
                        "failover_exhausted",
                        "guardrail_block"
                    ]
                },
                "dedup_window_ms": { "type": "integer", "minimum": 0, "default": 60000 },
                "queue_capacity": { "type": "integer", "minimum": 1, "default": 256 },
                "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 },
                "source": { "type": "string", "default": "shunt" },
                "targets": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "oneOf": [
                            {
                                "type": "object",
                                "required": ["type", "name", "url"],
                                "properties": {
                                    "type": { "const": "slack" },
                                    "name": { "type": ["string", "null"], "default": null },
                                    "url": { "type": "string", "minLength": 1 },
                                    "channel": { "type": ["string", "null"], "default": null },
                                    "username": { "type": ["string", "null"], "default": null },
                                    "events": { "type": "array", "items": { "type": "string", "enum": alert_kind_enum }, "default": [] },
                                    "timeout_ms": { "type": ["integer", "null"], "minimum": 1, "default": null }
                                }
                            },
                            {
                                "type": "object",
                                "required": ["type", "name", "routing_key"],
                                "properties": {
                                    "type": { "const": "pagerduty" },
                                    "name": { "type": ["string", "null"], "default": null },
                                    "url": { "type": ["string", "null"], "default": null },
                                    "routing_key": { "type": "string", "minLength": 1 },
                                    "events": { "type": "array", "items": { "type": "string", "enum": alert_kind_enum }, "default": [] },
                                    "timeout_ms": { "type": ["integer", "null"], "minimum": 1, "default": null }
                                }
                            },
                            {
                                "type": "object",
                                "required": ["type", "name", "url"],
                                "properties": {
                                    "type": { "const": "http" },
                                    "name": { "type": ["string", "null"], "default": null },
                                    "url": { "type": "string", "minLength": 1 },
                                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                                    "signing_secret": { "type": ["string", "null"], "default": null },
                                    "events": { "type": "array", "items": { "type": "string", "enum": alert_kind_enum }, "default": [] },
                                    "timeout_ms": { "type": ["integer", "null"], "minimum": 1, "default": null }
                                }
                            }
                        ]
                    }
                }
            })),
            secret_fields: &[
                "targets[].routing_key",
                "targets[].signing_secret",
                "targets[].headers.*",
            ],
            recommended_before: &[],
            recommended_after: &["ai-budget", "ai-failover", "ai-guardrails"],
        },
    ]
}

fn mcp_descriptors() -> Vec<PluginDescriptor> {
    let mcp_upstream_auth_schema = json!({
        "default": { "type": "none" },
        "oneOf": [
            {
                "type": "object",
                "required": ["type"],
                "properties": {
                    "type": { "const": "none" }
                }
            },
            {
                "type": "object",
                "required": ["type", "api_key"],
                "properties": {
                    "type": { "const": "bearer" },
                    "api_key": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "required": ["type", "header", "api_key"],
                "properties": {
                    "type": { "const": "header" },
                    "header": { "type": "string", "minLength": 1 },
                    "api_key": { "type": "string", "minLength": 1 }
                }
            }
        ]
    });

    let mcp_detector_enum = json!([
        "email",
        "ssn",
        "credit_card",
        "aws_key",
        "api_key",
        "private_key",
        "jwt",
        "prompt_injection"
    ]);

    vec![
        PluginDescriptor {
            name: "mcp-auth",
            pack: PluginPack::Mcp,
            summary: "Authenticate MCP agents via virtual keys or forwarded identity headers, enforce tool/server ACLs, bind Mcp-Session-Id, and serve OAuth metadata.",
            hook_mask: HookMask::ON_REQUEST_HEADERS.union(HookMask::ON_RESPONSE_HEADERS),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "strip_key_header": { "type": "boolean", "default": true },
                "accept_bearer": { "type": "boolean", "default": true },
                "accept_x_mcp_api_key": { "type": "boolean", "default": true },
                "custom_header": { "type": ["string", "null"], "default": null },
                "identity_header": { "type": ["string", "null"], "default": null },
                "allow_unlisted_identities": { "type": "boolean", "default": false },
                "bind_session_to_principal": { "type": "boolean", "default": true },
                "session_bind_ttl_secs": { "type": "integer", "minimum": 1, "default": 3600 },
                "max_session_bindings": { "type": "integer", "minimum": 1, "default": 16384 },
                "oauth_protected_resource": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "required": ["resource"],
                            "properties": {
                                "path": { "type": "string", "default": "/.well-known/oauth-protected-resource" },
                                "resource": { "type": "string", "minLength": 1 },
                                "authorization_servers": { "type": "array", "items": { "type": "string" }, "default": [] },
                                "scopes_supported": { "type": "array", "items": { "type": "string" }, "default": [] },
                                "bearer_methods_supported": { "type": "array", "items": { "type": "string" }, "default": [] }
                            }
                        }
                    ],
                    "default": null
                },
                "sync_namespace": { "type": ["string", "null"], "default": null },
                "kill_switch_namespace": { "type": ["string", "null"], "default": null },
                "keys": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "api_key": { "type": ["string", "null"], "default": null },
                            "team": { "type": ["string", "null"], "default": null },
                            "agent_id": { "type": ["string", "null"], "default": null },
                            "enabled": { "type": "boolean", "default": true },
                            "allowed_servers": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "allowed_tools": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "denied_tools": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "hidden_tools": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "allowed_resources": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "allowed_prompts": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "allowed_methods": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "rpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "tool_rpm": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "max_calls_per_session": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "max_parallel_calls": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "metadata": {
                                "type": "object",
                                "additionalProperties": { "type": "string" },
                                "default": {}
                            }
                        }
                    }
                }
            })),
            secret_fields: &["keys[].api_key"],
            recommended_before: &["mcp-router", "mcp-guardrails", "mcp-rate-limit"],
            recommended_after: &["jwt-auth", "mtls-auth"],
        },
        PluginDescriptor {
            name: "mcp-router",
            pack: PluginPack::Mcp,
            summary: "Parse JSON-RPC 2.0 MCP traffic and multiplex or passthrough calls across backend MCP servers with virtual sessions and tool discovery.",
            hook_mask: HookMask::ON_REQUEST_HEADERS
                .union(HookMask::REQUEST_BODY_BUFFERED)
                .union(HookMask::ON_ROUTE)
                .union(HookMask::ON_UPSTREAM_SELECT)
                .union(HookMask::ON_UPSTREAM_REQUEST)
                .union(HookMask::ON_RESPONSE_HEADERS),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "max_body_bytes": { "type": "integer", "minimum": 1, "default": 2097152 },
                "namespace_separator": { "type": "string", "default": "__" },
                "server_name": { "type": "string", "default": "shunt-mcp-gateway" },
                "server_version": { "type": "string", "default": env!("CARGO_PKG_VERSION") },
                "allow_batch": { "type": "boolean", "default": false },
                "response_headers": { "type": "boolean", "default": true },
                "mirror_mcp_name_header": { "type": "boolean", "default": true },
                "catalog_ttl_secs": { "type": "integer", "minimum": 1, "default": 60 },
                "session_ttl_secs": { "type": "integer", "minimum": 1, "default": 3600 },
                "max_sessions": { "type": "integer", "minimum": 1, "default": 16384 },
                "discovery_timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 },
                "partial_discovery_ok": { "type": "boolean", "default": true },
                "upstream_path": { "type": ["string", "null"], "default": null },
                "upstream_auth": mcp_upstream_auth_schema,
                "default_server_label": { "type": ["string", "null"], "default": null },
                "default_sse_server": { "type": ["string", "null"], "default": null },
                "catalog_endpoint": { "type": ["string", "null"], "default": null },
                "catalog_report_interval_secs": { "type": "integer", "minimum": 1, "default": 60 },
                "node_id": { "type": ["string", "null"], "default": null },
                "servers": {
                    "type": "object",
                    "default": {},
                    "additionalProperties": {
                        "type": "object",
                        "required": ["upstream"],
                        "properties": {
                            "upstream": { "type": "string", "minLength": 1 },
                            "endpoint": { "type": ["string", "null"], "default": null },
                            "path": { "type": ["string", "null"], "default": null },
                            "auth": mcp_upstream_auth_schema,
                            "resource_prefixes": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "stateful": { "type": "boolean", "default": false },
                            "static_tools": { "type": "array", "items": { "type": "object" }, "default": [] },
                            "description": { "type": ["string", "null"], "default": null },
                            "enabled": { "type": "boolean", "default": true }
                        }
                    }
                }
            })),
            secret_fields: &["upstream_auth.api_key", "servers.*.auth.api_key"],
            recommended_before: &["mcp-guardrails", "mcp-rate-limit", "mcp-telemetry"],
            recommended_after: &["mcp-auth", "jwt-auth", "mtls-auth", "bearer-auth"],
        },
        PluginDescriptor {
            name: "mcp-guardrails",
            pack: PluginPack::Mcp,
            summary: "Enforce MCP tool allow/deny lists, human-approval gates, argument schema/regex validation, PII/injection scanning, and policy webhooks.",
            hook_mask: HookMask::REQUEST_BODY_BUFFERED
                .union(HookMask::ON_RESPONSE_HEADERS)
                .union(HookMask::ON_RESPONSE_BODY_INSPECTED)
                .union(HookMask::RESPONSE_BODY_STREAM),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "allowed_tools": { "type": "array", "items": { "type": "string" }, "default": [] },
                "denied_tools": { "type": "array", "items": { "type": "string" }, "default": [] },
                "require_approval_tools": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "oneOf": [
                            { "type": "string", "minLength": 1 },
                            {
                                "type": "object",
                                "required": ["tool"],
                                "properties": {
                                    "tool": { "type": "string", "minLength": 1 },
                                    "mode": { "type": "string", "enum": ["async", "hold_wait"], "default": "async" },
                                    "wait_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300, "default": 60 },
                                    "approver_roles": { "type": "array", "items": { "type": "string" }, "default": [] },
                                    "allow_session_grant": { "type": "boolean", "default": false }
                                }
                            }
                        ]
                    }
                },
                "argument_rules": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["tool"],
                        "properties": {
                            "tool": { "type": "string", "minLength": 1 },
                            "max_arg_bytes": { "type": ["integer", "null"], "minimum": 1, "default": null },
                            "required_args": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "forbidden_args": { "type": "array", "items": { "type": "string" }, "default": [] },
                            "allow_patterns": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                            "deny_patterns": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} }
                        }
                    }
                },
                "argument_detectors": { "type": "array", "items": { "type": "string", "enum": mcp_detector_enum }, "default": [] },
                "argument_action": { "type": "string", "enum": ["block", "redact", "audit_only"], "default": "block" },
                "response_detectors": { "type": "array", "items": { "type": "string", "enum": mcp_detector_enum }, "default": [] },
                "response_deny_patterns": { "type": "array", "items": { "type": "string" }, "default": [] },
                "response_action": { "type": "string", "enum": ["block", "redact", "audit_only"], "default": "block" },
                "max_inspect_response_bytes": { "type": "integer", "minimum": 1, "default": 2097152 },
                "policy_webhook": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "required": ["url"],
                            "properties": {
                                "url": { "type": "string", "minLength": 1 },
                                "api_key": { "type": ["string", "null"], "default": null },
                                "timeout_ms": { "type": "integer", "minimum": 1, "default": 1500 },
                                "fail_open": { "type": "boolean", "default": false }
                            }
                        }
                    ],
                    "default": null
                },
                "inspect_sse_responses": { "type": "boolean", "default": true },
                "sync_namespace": { "type": ["string", "null"], "default": null },
                "approvals_namespace": { "type": ["string", "null"], "default": null },
                "kill_switch_namespace": { "type": ["string", "null"], "default": null },
                "approval_endpoint": { "type": ["string", "null"], "default": null },
                "approval_wait_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300, "default": 60 },
                "allow_client_approval_header": { "type": ["boolean", "null"], "default": null },
                "console_managed": { "type": "boolean", "default": false }
            })),
            secret_fields: &["policy_webhook.api_key"],
            recommended_before: &["mcp-telemetry"],
            recommended_after: &["mcp-router", "mcp-auth"],
        },
        PluginDescriptor {
            name: "mcp-rate-limit",
            pack: PluginPack::Mcp,
            summary: "Rate-limit MCP requests, tool calls, per-session call caps, parallel concurrency, and identical stuck-agent call loops.",
            hook_mask: HookMask::REQUEST_BODY_BUFFERED.union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "rpm": { "type": "integer", "minimum": 0, "default": 0 },
                "tool_rpm": { "type": "integer", "minimum": 0, "default": 0 },
                "window_secs": { "type": "integer", "minimum": 1, "default": 60 },
                "max_calls_per_session": { "type": "integer", "minimum": 0, "default": 0 },
                "session_window_secs": { "type": "integer", "minimum": 1, "default": 3600 },
                "max_parallel_calls": { "type": "integer", "minimum": 0, "default": 0 },
                "tool_limits": {
                    "type": "object",
                    "default": {},
                    "additionalProperties": {
                        "type": "object",
                        "required": ["rpm"],
                        "properties": {
                            "rpm": { "type": "integer", "minimum": 0 },
                            "window_secs": { "type": "integer", "minimum": 1, "default": 60 }
                        }
                    }
                },
                "loop_breaker": {
                    "oneOf": [
                        { "type": "null" },
                        {
                            "type": "object",
                            "required": ["max_repeats"],
                            "properties": {
                                "max_repeats": { "type": "integer", "minimum": 1 },
                                "window_secs": { "type": "integer", "minimum": 1, "default": 60 }
                            }
                        }
                    ],
                    "default": null
                },
                "max_buckets": { "type": "integer", "minimum": 1, "default": 32768 }
            })),
            secret_fields: &[],
            recommended_before: &["mcp-telemetry"],
            recommended_after: &["mcp-router", "mcp-auth"],
        },
        PluginDescriptor {
            name: "mcp-telemetry",
            pack: PluginPack::Mcp,
            summary: "Record MCP Prometheus metrics, detect tool-level JSON-RPC/isError failures, enrich OTLP spans, and emit structured call/HTTP audit events.",
            hook_mask: HookMask::ON_RESPONSE_HEADERS
                .union(HookMask::RESPONSE_BODY_STREAM)
                .union(HookMask::ON_COMPLETE),
            fast_path_sync: true,
            config_schema: schema_object(json!({
                "log_calls": { "type": "boolean", "default": true },
                "inspect_tool_errors": { "type": "boolean", "default": true },
                "max_inspect_bytes": { "type": "integer", "minimum": 1, "default": 524288 },
                "audit_endpoint": { "type": ["string", "null"], "default": null },
                "batch_size": { "type": "integer", "minimum": 1, "default": 32 },
                "flush_interval_ms": { "type": "integer", "minimum": 25, "default": 500 },
                "timeout_ms": { "type": "integer", "minimum": 100, "default": 5000 },
                "queue_capacity": { "type": "integer", "minimum": 1, "default": 1024 },
                "audit_all_calls": { "type": "boolean", "default": false }
            })),
            secret_fields: &[],
            recommended_before: &[],
            recommended_after: &["mcp-router", "mcp-guardrails", "mcp-rate-limit"],
        },
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::sync::{Arc, RwLock};

    use serde_json::{Map, Value};
    use shunt_plugin_sdk::{
        BuildContext, InMemoryTelemetrySink, PluginConfig, PluginRegistry, StateStore,
        TelemetrySink,
    };
    use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};

    use super::*;

    fn type_allows(ty: &Value, expected: &str) -> bool {
        match ty {
            Value::String(s) => s == expected,
            Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(expected)),
            _ => false,
        }
    }

    fn value_matches_type(val: &Value, ty: &Value) -> bool {
        let allowed: Vec<&str> = match ty {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            _ => return false,
        };
        match val {
            Value::Null => allowed.contains(&"null"),
            Value::Bool(_) => allowed.contains(&"boolean"),
            Value::String(_) => allowed.contains(&"string"),
            Value::Array(_) => allowed.contains(&"array"),
            Value::Object(_) => allowed.contains(&"object"),
            Value::Number(n) => {
                if allowed.contains(&"number") {
                    true
                } else if allowed.contains(&"integer") {
                    n.is_i64()
                        || n.is_u64()
                        || n.as_f64()
                            .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
                } else {
                    false
                }
            }
        }
    }

    fn value_matches_schema(val: &Value, schema: &Map<String, Value>) -> Result<(), String> {
        if let Some(const_val) = schema.get("const")
            && val != const_val
        {
            return Err(format!("value {val} does not equal const {const_val}"));
        }
        if let Some(enum_val) = schema.get("enum")
            && let Some(arr) = enum_val.as_array()
            && !arr.contains(val)
        {
            return Err(format!("value {val} is not in enum {enum_val}"));
        }
        if let Some(ty) = schema.get("type")
            && !value_matches_type(val, ty)
        {
            return Err(format!("value {val} does not match type {ty}"));
        }
        if let Some(num) = val.as_f64() {
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
                && num < min
            {
                return Err(format!("number {num} < minimum {min}"));
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
                && num > max
            {
                return Err(format!("number {num} > maximum {max}"));
            }
            if let Some(emin) = schema.get("exclusiveMinimum").and_then(Value::as_f64)
                && num <= emin
            {
                return Err(format!("number {num} <= exclusiveMinimum {emin}"));
            }
            if let Some(emax) = schema.get("exclusiveMaximum").and_then(Value::as_f64)
                && num >= emax
            {
                return Err(format!("number {num} >= exclusiveMaximum {emax}"));
            }
        }
        if let Some(s) = val.as_str()
            && let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
            && (s.chars().count() as u64) < min_len
        {
            return Err(format!("string {s:?} shorter than minLength {min_len}"));
        }
        if let Some(arr) = val.as_array() {
            if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
                && (arr.len() as u64) < min_items
            {
                return Err(format!("array len {} < minItems {min_items}", arr.len()));
            }
            if let Some(item_schema) = schema.get("items").and_then(Value::as_object) {
                for (idx, item) in arr.iter().enumerate() {
                    value_matches_schema(item, item_schema)
                        .map_err(|e| format!("item[{idx}]: {e}"))?;
                }
            }
        }
        if let Some(obj) = val.as_object() {
            if let Some(req) = schema.get("required").and_then(Value::as_array) {
                for key in req.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(key) {
                        return Err(format!("object missing required key `{key}`"));
                    }
                }
            }
            if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(prop_schema) = props.get(k).and_then(Value::as_object) {
                        value_matches_schema(v, prop_schema)
                            .map_err(|e| format!("property `{k}`: {e}"))?;
                    } else if schema.get("additionalProperties").and_then(Value::as_bool)
                        == Some(false)
                    {
                        return Err(format!("disallowed additional property `{k}`"));
                    }
                }
            }
        }
        if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
            let matches = branches
                .iter()
                .filter(|b| {
                    b.as_object()
                        .is_some_and(|o| value_matches_schema(val, o).is_ok())
                })
                .count();
            if matches != 1 {
                return Err(format!(
                    "value {val} matched {matches} branches in oneOf (expected 1)"
                ));
            }
        }
        if let Some(branches) = schema.get("anyOf").and_then(Value::as_array)
            && !branches.iter().any(|b| {
                b.as_object()
                    .is_some_and(|o| value_matches_schema(val, o).is_ok())
            })
        {
            return Err(format!("value {val} matched 0 branches in anyOf"));
        }
        if let Some(branches) = schema.get("allOf").and_then(Value::as_array) {
            for b in branches {
                let Some(o) = b.as_object() else {
                    return Err("allOf branch is not an object".to_owned());
                };
                value_matches_schema(val, o)?;
            }
        }
        Ok(())
    }

    fn validate_schema_node(plugin: &str, path: &str, node: &Value) {
        let obj = node.as_object().unwrap_or_else(|| {
            panic!("{plugin} at {path}: schema node must be an object, got {node}")
        });

        if let Some(req) = obj.get("required") {
            let req_arr = req
                .as_array()
                .unwrap_or_else(|| panic!("{plugin} at {path}: `required` must be an array"));
            let props = obj
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or_else(|| {
                    panic!("{plugin} at {path}: `required` present without object `properties`")
                });
            for item in req_arr {
                let key = item.as_str().unwrap_or_else(|| {
                    panic!("{plugin} at {path}: `required` entry must be string: {item}")
                });
                assert!(
                    props.contains_key(key),
                    "{plugin} at {path}: required key `{key}` missing from `properties`"
                );
            }
        }

        if let Some(enum_val) = obj.get("enum") {
            let arr = enum_val
                .as_array()
                .unwrap_or_else(|| panic!("{plugin} at {path}: `enum` must be an array"));
            assert!(
                !arr.is_empty(),
                "{plugin} at {path}: `enum` must not be empty"
            );
            if arr.iter().any(Value::is_null)
                && let Some(ty) = obj.get("type")
            {
                assert!(
                    type_allows(ty, "null"),
                    "{plugin} at {path}: `enum` contains null so `type` must include \"null\" (got {ty})"
                );
            }
        }

        if let Some(default_val) = obj.get("default")
            && let Err(err) = value_matches_schema(default_val, obj)
        {
            panic!("{plugin} at {path}: invalid `default`: {err}");
        }

        if let Some(props) = obj.get("properties") {
            let props_obj = props
                .as_object()
                .unwrap_or_else(|| panic!("{plugin} at {path}: `properties` must be an object"));
            for (k, v) in props_obj {
                validate_schema_node(plugin, &format!("{path}.properties.{k}"), v);
            }
        }

        if let Some(items) = obj.get("items") {
            if items.is_object() {
                validate_schema_node(plugin, &format!("{path}.items"), items);
            } else if !items.is_boolean() {
                panic!(
                    "{plugin} at {path}: JSON Schema 2020-12 `items` must be an object or boolean, got {items}"
                );
            }
        }

        if let Some(addl) = obj.get("additionalProperties")
            && addl.is_object()
        {
            validate_schema_node(plugin, &format!("{path}.additionalProperties"), addl);
        }

        for kw in ["oneOf", "anyOf", "allOf"] {
            if let Some(branches) = obj.get(kw) {
                let arr = branches
                    .as_array()
                    .unwrap_or_else(|| panic!("{plugin} at {path}: `{kw}` must be an array"));
                assert!(
                    !arr.is_empty(),
                    "{plugin} at {path}: `{kw}` must not be empty"
                );
                for (idx, sub) in arr.iter().enumerate() {
                    validate_schema_node(plugin, &format!("{path}.{kw}[{idx}]"), sub);
                }
            }
        }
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
    fn builtin_registry_contains_all_30_plugins_across_3_packs() {
        let reg = PluginSchemaRegistry::builtin();
        assert_eq!(reg.list().len(), 30);
        assert_eq!(reg.by_pack(PluginPack::Core).len(), 14);
        assert_eq!(reg.by_pack(PluginPack::Ai).len(), 11);
        assert_eq!(reg.by_pack(PluginPack::Mcp).len(), 5);

        let mut seen = BTreeSet::new();
        for desc in reg.list() {
            assert!(
                seen.insert(desc.name),
                "duplicate plugin descriptor: {}",
                desc.name
            );
            assert!(!desc.summary.is_empty(), "{} missing summary", desc.name);
            let fetched = reg.get(desc.name).expect("get by name");
            assert_eq!(fetched.name, desc.name);
            assert_eq!(fetched.pack, desc.pack);
        }
        assert!(reg.get("non-existent-plugin").is_none());
    }

    #[test]
    fn every_plugin_schema_is_valid_json_schema_2020_12_object() {
        let reg = PluginSchemaRegistry::builtin();
        for desc in reg.list() {
            let obj = desc
                .config_schema
                .as_object()
                .unwrap_or_else(|| panic!("{} config_schema must be an object", desc.name));
            assert_eq!(
                obj.get("$schema").and_then(Value::as_str),
                Some(JSON_SCHEMA_DRAFT_2020_12),
                "{} missing 2020-12 $schema",
                desc.name
            );
            assert_eq!(
                obj.get("type").and_then(Value::as_str),
                Some("object"),
                "{} must have type=object",
                desc.name
            );
            assert!(
                obj.get("properties").is_some_and(Value::is_object),
                "{} must define properties object",
                desc.name
            );
            validate_schema_node(desc.name, "$", &desc.config_schema);
        }

        // Structs marked `#[serde(deny_unknown_fields)]` must advertise `additionalProperties: false`.
        for strict_plugin in [
            "jwt-auth",
            "mtls-auth",
            "ip-filter",
            "body-limit",
            "compression",
            "redirect",
            "ai-provider-adapter",
        ] {
            let desc = reg.get(strict_plugin).unwrap();
            assert_eq!(
                desc.config_schema
                    .get("additionalProperties")
                    .and_then(Value::as_bool),
                Some(false),
                "{strict_plugin} should disallow additionalProperties"
            );
        }
    }

    #[test]
    fn core_descriptors_match_shunt_plugins_factories_and_worst_case_hook_masks() {
        let mut plugin_reg = PluginRegistry::new();
        register_builtin_plugins(&mut plugin_reg, Arc::new(PrometheusMetrics::new()));

        let schema_reg = PluginSchemaRegistry::builtin();
        let core_names: BTreeSet<&str> = schema_reg
            .by_pack(PluginPack::Core)
            .into_iter()
            .map(|d| d.name)
            .collect();
        let factory_names: BTreeSet<&str> = plugin_reg.plugin_names().into_iter().collect();
        assert_eq!(core_names, factory_names);

        let minimal_overrides: HashMap<&str, Value> = HashMap::from([
            ("bearer-auth", json!({ "tokens": ["test-token"] })),
            (
                "jwt-auth",
                json!({ "keys": [{ "alg": "HS256", "secret": "super-secret" }] }),
            ),
            ("ip-filter", json!({ "allow": ["127.0.0.1/32"] })),
            ("body-limit", json!({ "max_bytes": 1024 })),
        ]);

        let store = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));

        // (a) Materialize top-level defaults from every Core schema and verify factory builds
        // succeed (all-default plugins build with zero overrides; required-input plugins build
        // with minimal required fields merged onto their schema defaults).
        for desc in schema_reg.by_pack(PluginPack::Core) {
            let mut raw_cfg = materialize_top_level_defaults(&desc.config_schema);
            if let Some(overrides) = minimal_overrides.get(desc.name)
                && let (Some(base_map), Some(over_map)) =
                    (raw_cfg.as_object_mut(), overrides.as_object())
            {
                for (k, v) in over_map {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            let cfg = PluginConfig::new(raw_cfg);
            let ctx = BuildContext::new(
                format!("test:default:{}", desc.name),
                Arc::clone(&store),
                Arc::clone(&touched),
            );
            let built = plugin_reg.build(desc.name, &cfg, &ctx).unwrap_or_else(|e| {
                panic!(
                    "failed building core plugin `{}` from materialized defaults: {e}",
                    desc.name
                )
            });
            assert_eq!(built.name(), desc.name);
            assert!(
                desc.hook_mask.contains(built.hook_mask()),
                "core plugin `{}` descriptor mask {:?} does not cover default-built mask {:?}",
                desc.name,
                desc.hook_mask,
                built.hook_mask()
            );
        }

        // (b) Build maximal configs for conditional-mask Core plugins (`request-id`,
        // `header-rewrite`, `otel-trace` with TelemetrySink) and verify descriptor worst-case
        // `hook_mask` equals `built.hook_mask()` across all 14 Core plugins.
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
                json!({ "header_name": "x-request-id", "trust_incoming": true, "echo_in_response": true }),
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
        ]);

        let sink: Arc<dyn TelemetrySink> = Arc::new(InMemoryTelemetrySink::new(16));
        for desc in schema_reg.by_pack(PluginPack::Core) {
            let mut raw_cfg = materialize_top_level_defaults(&desc.config_schema);
            if let Some(overrides) = maximal_overrides.get(desc.name)
                && let (Some(base_map), Some(over_map)) =
                    (raw_cfg.as_object_mut(), overrides.as_object())
            {
                for (k, v) in over_map {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            let cfg = PluginConfig::new(raw_cfg);
            let ctx = BuildContext::new(
                format!("test:maximal:{}", desc.name),
                Arc::clone(&store),
                Arc::clone(&touched),
            )
            .with_telemetry_sink(Some(Arc::clone(&sink)));
            let built = plugin_reg.build(desc.name, &cfg, &ctx).unwrap_or_else(|e| {
                panic!("failed building maximal core plugin `{}`: {e}", desc.name)
            });
            assert_eq!(
                desc.hook_mask,
                built.hook_mask(),
                "core plugin `{}` descriptor worst-case hook_mask {:?} != maximal built hook_mask {:?}",
                desc.name,
                desc.hook_mask,
                built.hook_mask()
            );
        }
    }

    #[test]
    fn ordering_hints_align_with_verify_rules() {
        let reg = PluginSchemaRegistry::builtin();

        // AI ordering rules from verify.rs
        let router = reg.get("ai-model-router").unwrap();
        assert!(router.recommended_after.contains(&"ai-virtual-keys"));
        for after_router in [
            "ai-cache",
            "ai-provider-adapter",
            "ai-failover",
            "ai-token-rate-limit",
            "ai-budget",
        ] {
            assert!(
                router.recommended_before.contains(&after_router),
                "ai-model-router should recommend running before {after_router}"
            );
        }

        let guardrails = reg.get("ai-guardrails").unwrap();
        assert!(guardrails.recommended_before.contains(&"ai-cache"));

        let cache = reg.get("ai-cache").unwrap();
        assert!(cache.recommended_before.contains(&"ai-token-rate-limit"));
        assert!(cache.recommended_before.contains(&"ai-budget"));

        let audit = reg.get("ai-audit").unwrap();
        assert!(audit.recommended_after.contains(&"ai-guardrails"));
        assert!(audit.recommended_after.contains(&"ai-usage-tracker"));

        let alerts = reg.get("ai-alerts").unwrap();
        assert!(alerts.recommended_after.contains(&"ai-budget"));
        assert!(alerts.recommended_after.contains(&"ai-failover"));
        assert!(alerts.recommended_after.contains(&"ai-guardrails"));

        // MCP ordering rules from verify.rs
        let mcp_auth = reg.get("mcp-auth").unwrap();
        assert!(mcp_auth.recommended_before.contains(&"mcp-router"));

        let mcp_router = reg.get("mcp-router").unwrap();
        assert!(mcp_router.recommended_before.contains(&"mcp-guardrails"));
        assert!(mcp_router.recommended_before.contains(&"mcp-rate-limit"));
        assert!(mcp_router.recommended_after.contains(&"mcp-auth"));
    }

    #[test]
    fn descriptor_serializes_hook_mask_as_snake_case_strings() {
        let desc = PluginSchemaRegistry::builtin().get("compression").unwrap();
        let val = serde_json::to_value(desc).unwrap();
        assert_eq!(val["name"], "compression");
        assert_eq!(val["pack"], "core");
        assert_eq!(val["fast_path_sync"], true);
        assert_eq!(
            val["hook_mask"],
            json!([
                "on_request_headers",
                "on_response_headers",
                "response_body_stream"
            ])
        );
    }

    #[test]
    fn mcp_schemas_validate_governance_defaults_and_approval_rule_variants() {
        let reg = PluginSchemaRegistry::builtin();

        let auth_desc = reg.get("mcp-auth").unwrap();
        let auth_keys_props = &auth_desc.config_schema["properties"]["keys"]["items"]["properties"];
        assert!(auth_keys_props.get("hidden_tools").is_some());

        let router_desc = reg.get("mcp-router").unwrap();
        let router_defaults = materialize_top_level_defaults(&router_desc.config_schema);
        assert_eq!(router_defaults["catalog_endpoint"], Value::Null);
        assert_eq!(router_defaults["catalog_report_interval_secs"], json!(60));
        assert_eq!(router_defaults["node_id"], Value::Null);

        let guardrails_desc = reg.get("mcp-guardrails").unwrap();
        let gr_defaults = materialize_top_level_defaults(&guardrails_desc.config_schema);
        assert_eq!(gr_defaults["sync_namespace"], Value::Null);
        assert_eq!(gr_defaults["approvals_namespace"], Value::Null);
        assert_eq!(gr_defaults["kill_switch_namespace"], Value::Null);
        assert_eq!(gr_defaults["approval_endpoint"], Value::Null);
        assert_eq!(gr_defaults["approval_wait_timeout_secs"], json!(60));
        assert_eq!(gr_defaults["allow_client_approval_header"], Value::Null);
        assert_eq!(gr_defaults["console_managed"], json!(false));

        let telemetry_desc = reg.get("mcp-telemetry").unwrap();
        let tel_defaults = materialize_top_level_defaults(&telemetry_desc.config_schema);
        assert_eq!(tel_defaults["log_calls"], json!(true));
        assert_eq!(tel_defaults["inspect_tool_errors"], json!(true));
        assert_eq!(tel_defaults["max_inspect_bytes"], json!(524_288));
        assert_eq!(tel_defaults["audit_endpoint"], Value::Null);
        assert_eq!(tel_defaults["batch_size"], json!(32));
        assert_eq!(tel_defaults["flush_interval_ms"], json!(500));
        assert_eq!(tel_defaults["timeout_ms"], json!(5000));
        assert_eq!(tel_defaults["queue_capacity"], json!(1024));
        assert_eq!(tel_defaults["audit_all_calls"], json!(false));

        let req_appr_items =
            &guardrails_desc.config_schema["properties"]["require_approval_tools"]["items"];
        let one_of = req_appr_items["oneOf"].as_array().unwrap();
        assert_eq!(one_of.len(), 2);
        assert!(
            value_matches_schema(
                &json!("github__create_issue"),
                one_of[0].as_object().unwrap()
            )
            .is_ok()
        );
        assert!(
            value_matches_schema(
                &json!({
                    "tool": "github__delete_repo",
                    "mode": "hold_wait",
                    "wait_timeout_secs": 45,
                    "approver_roles": ["ClusterOperator"],
                    "allow_session_grant": false
                }),
                one_of[1].as_object().unwrap()
            )
            .is_ok()
        );
    }
}
