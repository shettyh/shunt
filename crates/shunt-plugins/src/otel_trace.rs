use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use shunt_plugin_sdk::{
    BuildContext, Flow, HeaderMap, HeaderName, HeaderValue, HookMask, HookResult, HookTiming,
    HttpPlugin, PluginBuildError, PluginConfig, PluginFactory, RequestCtx, RequestHead,
    RequestSummary, ResponseHead, SpanHandle, SpanKind, SpanStatusCode, TelemetrySink,
    TraceContext, UpstreamRequest, current_unix_nanos, header,
};

const MAX_SESSION_ID_BYTES: usize = 256;
const MAX_HOOKS_ENTRIES: usize = 128;
const MAX_HOOKS_JSON_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
struct SessionId(String);

fn normalize_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let mut end = trimmed.len().min(MAX_SESSION_ID_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let bounded = &trimmed[..end];
    if bounded.is_empty() {
        None
    } else {
        Some(bounded.to_owned())
    }
}

fn extract_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-shunt-session-id")
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .and_then(normalize_session_id)
        .or_else(|| {
            headers
                .get("mcp-session-id")
                .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
                .and_then(normalize_session_id)
        })
}

#[derive(Serialize)]
struct OtelHookEntry<'a> {
    plugin: &'a str,
    hook: &'a str,
    duration_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks: Option<usize>,
}

fn encode_hook_timings_json(timings: &[HookTiming]) -> Option<String> {
    enum AccEntry<'a> {
        Single {
            plugin: &'a str,
            hook: &'a str,
            duration: Duration,
        },
        Chunk {
            plugin: &'a str,
            hook: &'a str,
            chunks: usize,
            duration: Duration,
        },
    }

    let mut acc: Vec<AccEntry<'_>> = Vec::new();
    let mut chunk_idx: HashMap<(&str, &str), usize> = HashMap::new();

    for timing in timings {
        if timing.plugin == "admin-inspector" || timing.plugin == "dev-waterfall" {
            continue;
        }
        if timing.hook == "on_response_body_chunk" || timing.hook == "on_request_body_chunk" {
            if let Some(&idx) = chunk_idx.get(&(timing.plugin.as_str(), timing.hook)) {
                if let AccEntry::Chunk {
                    chunks, duration, ..
                } = &mut acc[idx]
                {
                    *chunks += 1;
                    *duration += timing.duration;
                }
            } else if acc.len() < MAX_HOOKS_ENTRIES {
                let idx = acc.len();
                chunk_idx.insert((timing.plugin.as_str(), timing.hook), idx);
                acc.push(AccEntry::Chunk {
                    plugin: timing.plugin.as_str(),
                    hook: timing.hook,
                    chunks: 1,
                    duration: timing.duration,
                });
            }
        } else if acc.len() < MAX_HOOKS_ENTRIES {
            acc.push(AccEntry::Single {
                plugin: timing.plugin.as_str(),
                hook: timing.hook,
                duration: timing.duration,
            });
        }
    }

    if acc.is_empty() {
        return None;
    }

    let mut entries: Vec<OtelHookEntry<'_>> = acc
        .into_iter()
        .map(|entry| match entry {
            AccEntry::Single {
                plugin,
                hook,
                duration,
            } => OtelHookEntry {
                plugin,
                hook,
                duration_us: duration.as_micros().min(u64::MAX as u128) as u64,
                chunks: None,
            },
            AccEntry::Chunk {
                plugin,
                hook,
                chunks,
                duration,
            } => OtelHookEntry {
                plugin,
                hook,
                duration_us: duration.as_micros().min(u64::MAX as u128) as u64,
                chunks: Some(chunks),
            },
        })
        .collect();

    while !entries.is_empty() {
        if let Ok(json) = serde_json::to_string(&entries)
            && json.len() <= MAX_HOOKS_JSON_BYTES
        {
            return Some(json);
        }
        entries.pop();
    }
    None
}

fn default_sample_rate() -> f64 {
    1.0
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct OtelTraceConfig {
    /// Sampling ratio in `[0.0, 1.0]` applied to root traces (or all traces when
    /// `respect_parent_sampling = false`). Default: `1.0`.
    #[serde(default = "default_sample_rate")]
    sample_rate: f64,
    /// When `true` (default), follow the sampled flag from a valid incoming W3C `traceparent`.
    #[serde(default = "default_true")]
    respect_parent_sampling: bool,
    /// Inject W3C `traceparent` (and `tracestate` when present) onto upstream requests (default: `true`).
    #[serde(default = "default_true")]
    propagate_headers: bool,
    /// Emit `x-trace-id` header on client responses (default: `false`; enables `ON_RESPONSE_HEADERS`
    /// only when `true`).
    #[serde(default)]
    emit_response_header: bool,
}

impl Default for OtelTraceConfig {
    fn default() -> Self {
        Self {
            sample_rate: default_sample_rate(),
            respect_parent_sampling: true,
            propagate_headers: true,
            emit_response_header: false,
        }
    }
}

/// Factory for the `otel-trace` plugin.
pub struct OtelTraceFactory;

impl PluginFactory for OtelTraceFactory {
    fn name(&self) -> &str {
        "otel-trace"
    }

    fn build(
        &self,
        config: &PluginConfig,
        ctx: &BuildContext,
    ) -> Result<Arc<dyn HttpPlugin>, PluginBuildError> {
        let cfg: OtelTraceConfig = config.deserialize(self.name())?;
        if !cfg.sample_rate.is_finite() || !(0.0..=1.0).contains(&cfg.sample_rate) {
            return Err(PluginBuildError::BuildFailed {
                plugin: self.name().to_owned(),
                message: "`sample_rate` must be a finite number in [0.0, 1.0]".to_owned(),
            });
        }
        Ok(Arc::new(OtelTracePlugin {
            sample_rate: cfg.sample_rate,
            respect_parent_sampling: cfg.respect_parent_sampling,
            propagate_headers: cfg.propagate_headers,
            emit_response_header: cfg.emit_response_header,
            sink: ctx.telemetry_sink(),
        }))
    }
}

/// W3C Trace Context propagation and OpenTelemetry HTTP span emitter.
///
/// - Parses incoming `traceparent` / `tracestate` headers and establishes a [`TraceContext`].
/// - Propagates `traceparent` / `tracestate` to upstream services in `on_upstream_request`.
/// - When sampled and a gateway `[telemetry]` [`TelemetrySink`] is configured, attaches a
///   [`SpanHandle`] to `ctx.extensions` so downstream plugins (e.g., `shunt-ai`) can enrich
///   the span with GenAI semantic attributes without coupling to OTLP or `shunt-engine`.
pub struct OtelTracePlugin {
    sample_rate: f64,
    respect_parent_sampling: bool,
    propagate_headers: bool,
    emit_response_header: bool,
    sink: Option<Arc<dyn TelemetrySink>>,
}

impl OtelTracePlugin {
    pub fn new(
        sample_rate: f64,
        respect_parent_sampling: bool,
        propagate_headers: bool,
        emit_response_header: bool,
        sink: Option<Arc<dyn TelemetrySink>>,
    ) -> Self {
        Self {
            sample_rate: sample_rate.clamp(0.0, 1.0),
            respect_parent_sampling,
            propagate_headers,
            emit_response_header,
            sink,
        }
    }
}

impl HttpPlugin for OtelTracePlugin {
    fn name(&self) -> &str {
        "otel-trace"
    }

    fn hook_mask(&self) -> HookMask {
        let mut mask = HookMask::ON_REQUEST_HEADERS;
        if self.propagate_headers {
            mask |= HookMask::ON_UPSTREAM_REQUEST;
        }
        if self.emit_response_header {
            mask |= HookMask::ON_RESPONSE_HEADERS;
        }
        if self.sink.is_some() {
            mask |= HookMask::ON_COMPLETE;
        }
        mask
    }

    fn on_request_headers<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        req: &'a mut RequestHead,
    ) -> HookResult<'a, Flow> {
        let parent = req
            .headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .and_then(TraceContext::parse_traceparent);

        let tracestate = req
            .headers
            .get("tracestate")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let trace_ctx = match parent {
            Some(p) => {
                let sampled = if self.respect_parent_sampling {
                    p.is_sampled()
                } else {
                    TraceContext::should_sample_trace_id(p.trace_id, self.sample_rate)
                };
                TraceContext::child_from(p, sampled, tracestate)
            }
            None => {
                let mut root = TraceContext::new_root(false);
                let sampled = TraceContext::should_sample_trace_id(root.trace_id, self.sample_rate);
                if sampled {
                    root.trace_flags = 0x01;
                }
                root
            }
        };

        let session_id = extract_session_id(&req.headers);

        if let Some(sink) = &self.sink
            && trace_ctx.is_sampled()
        {
            let method = req.method.as_str().to_owned();
            let path = req.uri.path().to_owned();
            let span_name = format!("{method} {path}");
            let span = SpanHandle::start(
                &trace_ctx,
                span_name,
                SpanKind::Server,
                current_unix_nanos(),
                Arc::clone(sink),
            );
            span.set_str("http.request.method", method);
            span.set_str("url.path", path);
            if let Some(host) = req
                .headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|h| !h.is_empty())
            {
                span.set_str("server.address", host);
            } else if let Some(sni) = &ctx.tls_sni {
                span.set_str("server.address", sni.as_str());
            }
            span.set_str("network.peer.address", ctx.client_addr.ip().to_string());
            if let Some(ref sid) = session_id {
                span.set_str("shunt.session_id", sid.as_str());
            }
            ctx.insert_ext(span);
        }

        if let Some(sid) = session_id {
            ctx.insert_ext(SessionId(sid));
        }
        ctx.insert_ext(trace_ctx);
        HookResult::Ready(Flow::Continue)
    }

    fn on_upstream_request<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        req: &'a mut UpstreamRequest,
    ) -> HookResult<'a, Flow> {
        if !self.propagate_headers {
            return HookResult::Ready(Flow::Continue);
        }
        if let Some(tc) = ctx.get_ext::<TraceContext>() {
            if let Ok(val) = HeaderValue::from_str(&tc.format_traceparent()) {
                req.headers
                    .insert(HeaderName::from_static("traceparent"), val);
            }
            if let Some(ts) = &tc.tracestate
                && let Ok(val) = HeaderValue::from_str(ts)
            {
                req.headers
                    .insert(HeaderName::from_static("tracestate"), val);
            }
        }
        if let Some(sid) = ctx.get_ext::<SessionId>()
            && let Ok(val) = HeaderValue::from_str(&sid.0)
        {
            req.headers
                .insert(HeaderName::from_static("x-shunt-session-id"), val);
        }
        HookResult::Ready(Flow::Continue)
    }

    fn on_response_headers<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        res: &'a mut ResponseHead,
    ) -> HookResult<'a, Flow> {
        if self.emit_response_header
            && let Some(tc) = ctx.get_ext::<TraceContext>()
            && let Ok(val) = HeaderValue::from_str(&tc.trace_id_hex())
        {
            res.headers
                .insert(HeaderName::from_static("x-trace-id"), val);
        }
        HookResult::Ready(Flow::Continue)
    }

    fn on_complete<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        summary: &'a RequestSummary,
    ) -> HookResult<'a, ()> {
        if let Some(sid) = ctx.get_ext::<SessionId>() {
            ctx.annotate_str("shunt.session_id", &sid.0);
        }
        if !ctx.route_hook_mask.is_empty() {
            ctx.annotate_str("shunt.hook_mask", &ctx.route_hook_mask.to_string());
        }

        let Some(span) = ctx.get_ext::<SpanHandle>() else {
            return HookResult::Ready(());
        };

        span.set_int("shunt.request_id", summary.request_id as i64);
        if let Some(route) = &summary.route_id {
            span.set_str("http.route", route.as_str());
        }
        if let Some(up) = &summary.upstream {
            span.set_str("shunt.upstream", up.as_str());
        }
        if let Some(ep) = &summary.endpoint {
            span.set_str("shunt.upstream.endpoint", ep.as_str());
        }
        if let Some(status) = summary.status {
            span.set_int("http.response.status_code", status.as_u16() as i64);
        }
        span.set_int("shunt.attempts", summary.attempts as i64);
        span.set_int("shunt.request.bytes", summary.request_bytes as i64);
        span.set_int("shunt.response.bytes", summary.response_bytes as i64);
        if let Some(ttfb) = summary.ttfb {
            span.set_float("shunt.ttfb_ms", ttfb.as_secs_f64() * 1000.0);
            span.set_int(
                "shunt.ttfb_us",
                ttfb.as_micros().min(i64::MAX as u128) as i64,
            );
        }
        if let Some(hooks_json) = encode_hook_timings_json(&summary.hook_timings) {
            span.set_str("shunt.hooks", hooks_json);
        }
        if summary.aborted_mid_stream {
            span.set_bool("shunt.stream_aborted", true);
        }

        let (status_code, status_msg) = if summary.aborted_mid_stream {
            (
                SpanStatusCode::Error,
                summary
                    .error
                    .clone()
                    .or_else(|| Some("response stream aborted".to_owned())),
            )
        } else if let Some(err) = &summary.error {
            (SpanStatusCode::Error, Some(err.clone()))
        } else if let Some(s) = summary.status
            && s.is_server_error()
        {
            (SpanStatusCode::Error, Some(format!("HTTP {}", s.as_u16())))
        } else {
            (SpanStatusCode::Ok, None)
        };

        span.finalize(current_unix_nanos(), status_code, status_msg);
        HookResult::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::RwLock;
    use std::time::Duration;

    use shunt_plugin_sdk::{
        HeaderMap, InMemoryTelemetrySink, Method, SpanValue, StateStore, StatusCode,
        TraceAnnotations, Uri, Version,
    };

    use super::*;

    fn test_build_ctx(sink: Option<Arc<dyn TelemetrySink>>) -> BuildContext {
        BuildContext::new(
            "global:otel-trace",
            Arc::new(StateStore::new()),
            Arc::new(RwLock::new(HashSet::new())),
        )
        .with_telemetry_sink(sink)
    }

    #[test]
    fn propagates_w3c_traceparent_and_emits_http_span() {
        let sink = Arc::new(InMemoryTelemetrySink::new(16));
        let factory = OtelTraceFactory;
        let plugin = factory
            .build(
                &PluginConfig::new(serde_json::json!({
                    "sample_rate": 1.0,
                    "emit_response_header": true
                })),
                &test_build_ctx(Some(Arc::clone(&sink) as Arc<dyn TelemetrySink>)),
            )
            .unwrap();

        assert!(plugin.hook_mask().contains(HookMask::ON_RESPONSE_HEADERS));
        assert!(plugin.hook_mask().contains(HookMask::ON_COMPLETE));

        let addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut ctx = RequestCtx::new(7, addr, None);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("traceparent"),
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        headers.insert(
            HeaderName::from_static("tracestate"),
            HeaderValue::from_static("vendor=abc"),
        );
        let mut req_head = RequestHead {
            method: Method::POST,
            uri: Uri::from_static("/v1/chat/completions"),
            version: Version::HTTP_11,
            headers,
        };

        assert!(matches!(
            plugin.on_request_headers(&mut ctx, &mut req_head),
            HookResult::Ready(Flow::Continue)
        ));

        let mut up_req = UpstreamRequest {
            method: Method::POST,
            uri: Uri::from_static("/v1/chat/completions"),
            headers: HeaderMap::new(),
            body: None,
            endpoint_uri: None,
        };
        assert!(matches!(
            plugin.on_upstream_request(&mut ctx, &mut up_req),
            HookResult::Ready(Flow::Continue)
        ));
        let forwarded = up_req.headers.get("traceparent").unwrap().to_str().unwrap();
        assert!(forwarded.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(!forwarded.contains("00f067aa0ba902b7"));
        assert_eq!(up_req.headers.get("tracestate").unwrap(), "vendor=abc");

        let mut res_head = ResponseHead {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
        };
        assert!(matches!(
            plugin.on_response_headers(&mut ctx, &mut res_head),
            HookResult::Ready(Flow::Continue)
        ));
        assert_eq!(
            res_head.headers.get("x-trace-id").unwrap(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );

        let summary = RequestSummary {
            request_id: 7,
            route_id: Some("ai_route".into()),
            upstream: Some("openai".into()),
            endpoint: Some("http://127.0.0.1:8080".into()),
            status: Some(StatusCode::OK),
            attempts: 1,
            request_bytes: 120,
            response_bytes: 256,
            ttfb: Some(Duration::from_millis(12)),
            total_duration: Duration::from_millis(25),
            error: None,
            aborted_mid_stream: false,
            hook_timings: Vec::new(),
        };
        assert!(matches!(
            plugin.on_complete(&ctx, &summary),
            HookResult::Ready(())
        ));
        drop(ctx);

        let spans = sink.spans();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(
            spans[0].parent_span_id_hex().as_deref(),
            Some("00f067aa0ba902b7")
        );
        assert_eq!(
            spans[0].attributes.get("http.route"),
            Some(&SpanValue::String("ai_route".to_owned()))
        );
        assert_eq!(
            spans[0].attributes.get("http.response.status_code"),
            Some(&SpanValue::Int(200))
        );
    }

    #[test]
    fn unsampled_parent_suppresses_span_allocation_and_export() {
        let sink = Arc::new(InMemoryTelemetrySink::new(16));
        let plugin = OtelTracePlugin::new(
            1.0,
            true,
            true,
            false,
            Some(Arc::clone(&sink) as Arc<dyn TelemetrySink>),
        );
        assert!(!plugin.hook_mask().contains(HookMask::ON_RESPONSE_HEADERS));

        let addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let mut ctx = RequestCtx::new(8, addr, None);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("traceparent"),
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"),
        );
        let mut req_head = RequestHead {
            method: Method::GET,
            uri: Uri::from_static("/ping"),
            version: Version::HTTP_11,
            headers,
        };
        plugin.on_request_headers(&mut ctx, &mut req_head);
        assert!(ctx.get_ext::<SpanHandle>().is_none());
        drop(ctx);
        assert!(sink.spans().is_empty());
    }

    #[test]
    fn session_id_precedence_normalization_propagation_and_waterfall_attributes() {
        let sink = Arc::new(InMemoryTelemetrySink::new(16));
        let plugin = OtelTraceFactory
            .build(
                &PluginConfig::new(serde_json::json!({
                    "sample_rate": 1.0,
                    "propagate_headers": true
                })),
                &test_build_ctx(Some(Arc::clone(&sink) as Arc<dyn TelemetrySink>)),
            )
            .unwrap();

        let addr: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let mut ctx = RequestCtx::new(9, addr, None)
            .with_route_hook_mask(HookMask::ON_REQUEST_HEADERS | HookMask::ON_COMPLETE);
        ctx.insert_ext(TraceAnnotations::new());

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-shunt-session-id"),
            HeaderValue::from_static("  sess-primary-123  "),
        );
        headers.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("sess-fallback-999"),
        );
        let mut req_head = RequestHead {
            method: Method::POST,
            uri: Uri::from_static("/v1/chat/completions"),
            version: Version::HTTP_11,
            headers,
        };
        plugin.on_request_headers(&mut ctx, &mut req_head);

        let mut up_req = UpstreamRequest {
            method: Method::POST,
            uri: Uri::from_static("/v1/chat/completions"),
            headers: HeaderMap::new(),
            body: None,
            endpoint_uri: None,
        };
        plugin.on_upstream_request(&mut ctx, &mut up_req);
        assert_eq!(
            up_req.headers.get("x-shunt-session-id").unwrap(),
            "sess-primary-123"
        );

        let summary = RequestSummary {
            request_id: 9,
            route_id: Some("ai_main".into()),
            upstream: Some("openai".into()),
            endpoint: Some("http://127.0.0.1:8080".into()),
            status: Some(StatusCode::OK),
            attempts: 1,
            request_bytes: 50,
            response_bytes: 100,
            ttfb: Some(Duration::from_micros(1_250)),
            total_duration: Duration::from_millis(5),
            error: None,
            aborted_mid_stream: false,
            hook_timings: vec![
                HookTiming {
                    plugin: "admin-inspector".into(),
                    hook: "on_request_headers",
                    duration: Duration::from_micros(99),
                },
                HookTiming {
                    plugin: "dev-waterfall".into(),
                    hook: "on_request_headers",
                    duration: Duration::from_micros(88),
                },
                HookTiming {
                    plugin: "jwt-auth".into(),
                    hook: "on_request_headers",
                    duration: Duration::from_micros(12),
                },
                HookTiming {
                    plugin: "ai-provider-adapter".into(),
                    hook: "on_response_body_chunk",
                    duration: Duration::from_micros(30),
                },
                HookTiming {
                    plugin: "ai-provider-adapter".into(),
                    hook: "on_response_body_chunk",
                    duration: Duration::from_micros(45),
                },
            ],
        };
        plugin.on_complete(&ctx, &summary);
        let ann = ctx.get_ext::<TraceAnnotations>().unwrap().snapshot();
        assert_eq!(
            ann.get("shunt.session_id"),
            Some(&SpanValue::String("sess-primary-123".into()))
        );
        assert_eq!(
            ann.get("shunt.hook_mask"),
            Some(&SpanValue::String(
                "on_request_headers | on_complete".into()
            ))
        );
        drop(ctx);

        let spans = sink.spans();
        assert_eq!(spans.len(), 1);
        let attrs = &spans[0].attributes;
        assert_eq!(
            attrs.get("shunt.session_id"),
            Some(&SpanValue::String("sess-primary-123".into()))
        );
        assert_eq!(attrs.get("shunt.ttfb_us"), Some(&SpanValue::Int(1_250)));
        assert_eq!(
            attrs.get("shunt.hook_mask"),
            Some(&SpanValue::String(
                "on_request_headers | on_complete".into()
            ))
        );
        let SpanValue::String(hooks_raw) = attrs.get("shunt.hooks").unwrap() else {
            panic!("expected shunt.hooks string");
        };
        let hooks: serde_json::Value = serde_json::from_str(hooks_raw).unwrap();
        let arr = hooks.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["plugin"], "jwt-auth");
        assert_eq!(arr[0]["duration_us"], 12);
        assert!(arr[0].get("chunks").is_none());
        assert_eq!(arr[1]["plugin"], "ai-provider-adapter");
        assert_eq!(arr[1]["hook"], "on_response_body_chunk");
        assert_eq!(arr[1]["duration_us"], 75);
        assert_eq!(arr[1]["chunks"], 2);
    }

    #[test]
    fn session_id_fallback_truncation_control_rejection_and_unsampled_annotations() {
        let mut h_fallback = HeaderMap::new();
        h_fallback.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("mcp-sess-1"),
        );
        assert_eq!(
            extract_session_id(&h_fallback).as_deref(),
            Some("mcp-sess-1")
        );

        let long_raw = "a".repeat(300);
        let normalized = normalize_session_id(&long_raw).unwrap();
        assert_eq!(normalized.len(), MAX_SESSION_ID_BYTES);

        assert!(normalize_session_id("   ").is_none());
        assert!(normalize_session_id("bad\x07id").is_none());
        assert!(normalize_session_id("bad\u{0085}id").is_none());

        // Multi-byte UTF-8 session ID in HTTP headers truncates cleanly at <= 256B on char boundary
        let utf8_raw = format!("abc{}", "🦀".repeat(64));
        assert_eq!(utf8_raw.len(), 3 + 64 * 4);
        let mut h_utf8 = HeaderMap::new();
        h_utf8.insert(
            HeaderName::from_static("x-shunt-session-id"),
            HeaderValue::from_str(&utf8_raw).unwrap(),
        );
        let extracted_utf8 = extract_session_id(&h_utf8).expect("valid UTF-8 header must extract");
        assert_eq!(extracted_utf8.len(), 3 + 63 * 4);
        assert_eq!(extracted_utf8, format!("abc{}", "🦀".repeat(63)));

        // Invalid UTF-8 bytes or control chars in header are rejected cleanly
        let mut h_invalid = HeaderMap::new();
        h_invalid.insert(
            HeaderName::from_static("x-shunt-session-id"),
            HeaderValue::from_bytes(&[0xff, 0xfe, b'a']).unwrap(),
        );
        assert!(extract_session_id(&h_invalid).is_none());

        // Unsampled trace still populates TraceAnnotations when present
        let sink = Arc::new(InMemoryTelemetrySink::new(8));
        let plugin = OtelTracePlugin::new(
            1.0,
            true,
            false,
            false,
            Some(Arc::clone(&sink) as Arc<dyn TelemetrySink>),
        );
        let addr: SocketAddr = "127.0.0.1:50003".parse().unwrap();
        let mut ctx = RequestCtx::new(10, addr, None).with_route_hook_mask(HookMask::ON_COMPLETE);
        ctx.insert_ext(TraceAnnotations::new());
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("traceparent"),
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"),
        );
        headers.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("unsampled-sess"),
        );
        let mut req_head = RequestHead {
            method: Method::POST,
            uri: Uri::from_static("/mcp"),
            version: Version::HTTP_11,
            headers,
        };
        plugin.on_request_headers(&mut ctx, &mut req_head);
        assert!(ctx.get_ext::<SpanHandle>().is_none());

        let mut up_req = UpstreamRequest {
            method: Method::POST,
            uri: Uri::from_static("/mcp"),
            headers: HeaderMap::new(),
            body: None,
            endpoint_uri: None,
        };
        plugin.on_upstream_request(&mut ctx, &mut up_req);
        assert!(up_req.headers.get("x-shunt-session-id").is_none());

        let summary = RequestSummary {
            request_id: 10,
            route_id: None,
            upstream: None,
            endpoint: None,
            status: Some(StatusCode::OK),
            attempts: 0,
            request_bytes: 0,
            response_bytes: 0,
            ttfb: None,
            total_duration: Duration::from_millis(1),
            error: None,
            aborted_mid_stream: false,
            hook_timings: Vec::new(),
        };
        plugin.on_complete(&ctx, &summary);
        let ann = ctx.get_ext::<TraceAnnotations>().unwrap().snapshot();
        assert_eq!(
            ann.get("shunt.session_id"),
            Some(&SpanValue::String("unsampled-sess".into()))
        );
        assert_eq!(
            ann.get("shunt.hook_mask"),
            Some(&SpanValue::String("on_complete".into()))
        );
    }
}
