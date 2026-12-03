use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shunt_plugin_sdk::{
    BuildContext, Bytes, Clock, Flow, HeaderValue, HookMask, HookResult, HttpClient, HttpPlugin,
    HttpRequest, PluginBuildError, PluginConfig, PluginFactory, RequestCtx, RequestSummary,
    ResponseHead, StateStore, StreamFlow, TraceContext, Uri, header,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::auth::McpSessionBindingTable;
use crate::guardrails::McpGuardrailStatsTable;
use crate::rate_limit::McpRateLimitTable;
use crate::router::{McpCatalogTable, McpSessionTable};
use crate::types::{
    KillSwitchScope, McpEarlyRejectMeta, McpGuardrailFinding, McpGuardrailSummary,
    McpKillSwitchHit, McpLoopBreakInfo, McpPrincipal, McpRequestMeta, canonical_json_bytes,
    extract_mcp_response_payloads, is_sse_content_type, resolve_env_secret, sha256_hex,
};

const MCP_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0,
];

#[derive(Debug, Clone)]
struct HistogramState {
    buckets: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Default for HistogramState {
    fn default() -> Self {
        Self {
            buckets: vec![0; MCP_LATENCY_BUCKETS.len() + 1],
            sum: 0.0,
            count: 0,
        }
    }
}

impl HistogramState {
    fn observe(&mut self, value_secs: f64) {
        self.sum += value_secs;
        self.count += 1;
        for (idx, &bound) in MCP_LATENCY_BUCKETS.iter().enumerate() {
            if value_secs <= bound {
                self.buckets[idx] += 1;
            }
        }
        *self.buckets.last_mut().unwrap() += 1;
    }
}

#[derive(Debug, Default)]
struct McpMetricsData {
    /// (server, method, tool, status) -> count
    requests_total: BTreeMap<(String, String, String, u16), u64>,
    /// (server, tool, outcome) -> count
    tool_calls_total: BTreeMap<(String, String, String), u64>,
    /// (direction, detector, action) -> count
    guardrail_triggers_total: BTreeMap<(String, String, String), u64>,
    /// tool -> loop break count
    loop_breaks_total: BTreeMap<String, u64>,
    /// (server, method) -> duration histogram
    duration_seconds: BTreeMap<(String, String), HistogramState>,
}

/// Thread-safe Prometheus & Inspector metrics collector for `shunt-mcp`.
#[derive(Debug, Default)]
pub struct McpMetrics {
    data: RwLock<McpMetricsData>,
}

/// Point-in-time aggregate counters from [`McpMetrics`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct McpMetricsSnapshot {
    pub total_requests: u64,
    pub total_tool_calls: u64,
    pub total_tool_errors: u64,
    pub total_guardrail_triggers: u64,
    pub total_loop_breaks: u64,
}

impl McpMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_request(
        &self,
        server: &str,
        method: &str,
        tool: &str,
        status: u16,
        duration_secs: f64,
    ) {
        let mut guard = self.data.write().expect("McpMetrics poisoned");
        *guard
            .requests_total
            .entry((
                server.to_owned(),
                method.to_owned(),
                tool.to_owned(),
                status,
            ))
            .or_insert(0) += 1;
        guard
            .duration_seconds
            .entry((server.to_owned(), method.to_owned()))
            .or_default()
            .observe(duration_secs);
    }

    pub fn record_tool_call(&self, server: &str, tool: &str, outcome: &str) {
        let mut guard = self.data.write().expect("McpMetrics poisoned");
        *guard
            .tool_calls_total
            .entry((server.to_owned(), tool.to_owned(), outcome.to_owned()))
            .or_insert(0) += 1;
    }

    pub fn record_guardrail_trigger(&self, direction: &str, detector: &str, action: &str) {
        let mut guard = self.data.write().expect("McpMetrics poisoned");
        *guard
            .guardrail_triggers_total
            .entry((direction.to_owned(), detector.to_owned(), action.to_owned()))
            .or_insert(0) += 1;
    }

    pub fn record_loop_break(&self, tool: &str) {
        let mut guard = self.data.write().expect("McpMetrics poisoned");
        *guard.loop_breaks_total.entry(tool.to_owned()).or_insert(0) += 1;
    }

    pub fn snapshot(&self) -> McpMetricsSnapshot {
        let guard = self.data.read().expect("McpMetrics poisoned");
        let total_requests: u64 = guard.requests_total.values().copied().sum();
        let mut total_tool_calls = 0u64;
        let mut total_tool_errors = 0u64;
        for ((_, _, outcome), &count) in &guard.tool_calls_total {
            total_tool_calls += count;
            if outcome != "ok" {
                total_tool_errors += count;
            }
        }
        let total_guardrail_triggers: u64 = guard.guardrail_triggers_total.values().copied().sum();
        let total_loop_breaks: u64 = guard.loop_breaks_total.values().copied().sum();

        McpMetricsSnapshot {
            total_requests,
            total_tool_calls,
            total_tool_errors,
            total_guardrail_triggers,
            total_loop_breaks,
        }
    }

    /// Renders all collected MCP counters & histograms in Prometheus exposition format.
    pub fn render_prometheus(&self) -> String {
        let guard = self.data.read().expect("McpMetrics poisoned");
        let mut out = String::new();

        if !guard.requests_total.is_empty() {
            out.push_str(
                "# HELP shunt_mcp_requests_total Total MCP JSON-RPC requests processed.\n",
            );
            out.push_str("# TYPE shunt_mcp_requests_total counter\n");
            for ((server, method, tool, status), count) in &guard.requests_total {
                let _ = writeln!(
                    out,
                    "shunt_mcp_requests_total{{server=\"{}\",method=\"{}\",tool=\"{}\",status=\"{status}\"}} {count}",
                    escape_prom(server),
                    escape_prom(method),
                    escape_prom(tool),
                );
            }
        }

        if !guard.tool_calls_total.is_empty() {
            out.push_str(
                "# HELP shunt_mcp_tool_calls_total Total MCP tools/call invocations by outcome.\n",
            );
            out.push_str("# TYPE shunt_mcp_tool_calls_total counter\n");
            for ((server, tool, outcome), count) in &guard.tool_calls_total {
                let _ = writeln!(
                    out,
                    "shunt_mcp_tool_calls_total{{server=\"{}\",tool=\"{}\",outcome=\"{}\"}} {count}",
                    escape_prom(server),
                    escape_prom(tool),
                    escape_prom(outcome),
                );
            }
        }

        if !guard.guardrail_triggers_total.is_empty() {
            out.push_str(
                "# HELP shunt_mcp_guardrail_triggers_total Total MCP guardrail detections by direction, detector, and action.\n",
            );
            out.push_str("# TYPE shunt_mcp_guardrail_triggers_total counter\n");
            for ((direction, detector, action), count) in &guard.guardrail_triggers_total {
                let _ = writeln!(
                    out,
                    "shunt_mcp_guardrail_triggers_total{{direction=\"{}\",detector=\"{}\",action=\"{}\"}} {count}",
                    escape_prom(direction),
                    escape_prom(detector),
                    escape_prom(action),
                );
            }
        }

        if !guard.loop_breaks_total.is_empty() {
            out.push_str(
                "# HELP shunt_mcp_loop_breaks_total Total MCP agent loop-breaker trips.\n",
            );
            out.push_str("# TYPE shunt_mcp_loop_breaks_total counter\n");
            for (tool, count) in &guard.loop_breaks_total {
                let _ = writeln!(
                    out,
                    "shunt_mcp_loop_breaks_total{{tool=\"{}\"}} {count}",
                    escape_prom(tool),
                );
            }
        }

        if !guard.duration_seconds.is_empty() {
            out.push_str(
                "# HELP shunt_mcp_duration_seconds End-to-end MCP request duration in seconds.\n",
            );
            out.push_str("# TYPE shunt_mcp_duration_seconds histogram\n");
            for ((server, method), hist) in &guard.duration_seconds {
                let s_esc = escape_prom(server);
                let m_esc = escape_prom(method);
                for (idx, bound) in MCP_LATENCY_BUCKETS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "shunt_mcp_duration_seconds_bucket{{server=\"{s_esc}\",method=\"{m_esc}\",le=\"{bound}\"}} {}",
                        hist.buckets[idx],
                    );
                }
                let _ = writeln!(
                    out,
                    "shunt_mcp_duration_seconds_bucket{{server=\"{s_esc}\",method=\"{m_esc}\",le=\"+Inf\"}} {}",
                    hist.buckets[MCP_LATENCY_BUCKETS.len()],
                );
                let _ = writeln!(
                    out,
                    "shunt_mcp_duration_seconds_sum{{server=\"{s_esc}\",method=\"{m_esc}\"}} {:.6}",
                    hist.sum,
                );
                let _ = writeln!(
                    out,
                    "shunt_mcp_duration_seconds_count{{server=\"{s_esc}\",method=\"{m_esc}\"}} {}",
                    hist.count,
                );
            }
        }

        out
    }
}

fn escape_prom(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

const DEFAULT_AUDIT_BATCH_SIZE: usize = 32;
const DEFAULT_AUDIT_FLUSH_INTERVAL_MS: u64 = 500;
const DEFAULT_AUDIT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_AUDIT_QUEUE_CAPACITY: usize = 1024;

fn default_true() -> bool {
    true
}

fn default_max_inspect_bytes() -> usize {
    512 * 1024
}

fn default_audit_batch_size() -> usize {
    DEFAULT_AUDIT_BATCH_SIZE
}

fn default_audit_flush_interval_ms() -> u64 {
    DEFAULT_AUDIT_FLUSH_INTERVAL_MS
}

fn default_audit_timeout_ms() -> u64 {
    DEFAULT_AUDIT_TIMEOUT_MS
}

fn default_audit_queue_capacity() -> usize {
    DEFAULT_AUDIT_QUEUE_CAPACITY
}

/// Structured security & call audit event emitted by `mcp-telemetry` to `/ingest/v1/audit`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpAuditEvent {
    pub schema_version: u8,
    pub source: String,
    pub category: String,
    pub severity: String,
    pub timestamp_unix_ms: u64,
    pub request_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub mcp_server: String,
    pub mcp_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_session_id: Option<String>,
    pub mcp_outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_sha256: Option<String>,
    pub guardrail_blocked: bool,
    pub guardrail_redacted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guardrail_findings: Vec<McpGuardrailFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_break_repeats: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch_scope: Option<KillSwitchScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub status: u16,
    pub duration_ms: u64,
}

/// Point-in-time HTTP audit sink counters exposed via `inspect_mcp_runtime`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct McpAuditStatsSnapshot {
    pub events_queued: u64,
    pub events_sent: u64,
    pub events_dropped: u64,
    pub events_errors: u64,
}

/// Reload-persistent atomic HTTP audit sink counters stored in `StateStore`.
#[derive(Debug, Default)]
pub struct McpAuditStatsTable {
    events_queued: AtomicU64,
    events_sent: AtomicU64,
    events_dropped: AtomicU64,
    events_errors: AtomicU64,
}

impl McpAuditStatsTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> McpAuditStatsSnapshot {
        McpAuditStatsSnapshot {
            events_queued: self.events_queued.load(Ordering::Relaxed),
            events_sent: self.events_sent.load(Ordering::Relaxed),
            events_dropped: self.events_dropped.load(Ordering::Relaxed),
            events_errors: self.events_errors.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledMcpAuditSink {
    uri: Uri,
    batch_size: usize,
    flush_interval: Duration,
    timeout: Duration,
    tx: mpsc::Sender<McpAuditEvent>,
    pending_rx: Arc<Mutex<Option<mpsc::Receiver<McpAuditEvent>>>>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct McpTelemetryConfig {
    /// Emit structured audit logs on `on_complete` (default: true).
    #[serde(default = "default_true")]
    log_calls: bool,
    /// Inspect response body chunks to detect JSON-RPC `error` or MCP `result.isError: true` (default: true).
    #[serde(default = "default_true")]
    inspect_tool_errors: bool,
    /// Maximum response bytes buffered for error inspection (default: 512 KiB).
    #[serde(default = "default_max_inspect_bytes")]
    max_inspect_bytes: usize,
    /// Optional HTTP audit ingest endpoint (e.g., `"/ingest/v1/audit"`, `"http(s)://..."`, or `"env:VAR"`).
    audit_endpoint: Option<String>,
    /// Maximum events per HTTP batch (default: 32).
    #[serde(default = "default_audit_batch_size")]
    batch_size: usize,
    /// Maximum milliseconds before flushing a partial batch (default: 500).
    #[serde(default = "default_audit_flush_interval_ms")]
    flush_interval_ms: u64,
    /// HTTP request timeout in milliseconds (default: 5000).
    #[serde(default = "default_audit_timeout_ms")]
    timeout_ms: u64,
    /// Bounded non-blocking queue capacity (default: 1024).
    #[serde(default = "default_audit_queue_capacity")]
    queue_capacity: usize,
    /// Emit HTTP audit events for all MCP calls, not only security/error events (default: false).
    audit_all_calls: bool,
}

impl Default for McpTelemetryConfig {
    fn default() -> Self {
        Self {
            log_calls: true,
            inspect_tool_errors: true,
            max_inspect_bytes: default_max_inspect_bytes(),
            audit_endpoint: None,
            batch_size: DEFAULT_AUDIT_BATCH_SIZE,
            flush_interval_ms: DEFAULT_AUDIT_FLUSH_INTERVAL_MS,
            timeout_ms: DEFAULT_AUDIT_TIMEOUT_MS,
            queue_capacity: DEFAULT_AUDIT_QUEUE_CAPACITY,
            audit_all_calls: false,
        }
    }
}

#[derive(Debug, Clone)]
struct ResponseInspectBuf {
    is_sse: bool,
    buf: Vec<u8>,
    truncated: bool,
}

/// Plugin factory for `mcp-telemetry`.
pub struct McpTelemetryFactory {
    metrics: Arc<McpMetrics>,
}

impl McpTelemetryFactory {
    pub fn new(metrics: Arc<McpMetrics>) -> Self {
        Self { metrics }
    }
}

fn has_dot_dot_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        seg == ".."
            || seg.eq_ignore_ascii_case("%2e%2e")
            || seg.eq_ignore_ascii_case(".%2e")
            || seg.eq_ignore_ascii_case("%2e.")
    })
}

fn is_valid_audit_endpoint_uri(uri: &Uri) -> bool {
    match uri.scheme_str() {
        Some("http" | "https" | "mock") => uri.authority().is_some(),
        None => {
            uri.authority().is_none()
                && (uri.path().starts_with("/ingest/v1/") || uri.path().starts_with("/cp/v1/"))
                && !has_dot_dot_segment(uri.path())
        }
        Some(_) => false,
    }
}

impl PluginFactory for McpTelemetryFactory {
    fn name(&self) -> &str {
        "mcp-telemetry"
    }

    fn build(
        &self,
        config: &PluginConfig,
        ctx: &BuildContext,
    ) -> Result<Arc<dyn HttpPlugin>, PluginBuildError> {
        let cfg: McpTelemetryConfig = config.deserialize(self.name())?;
        let audit_sink = match cfg
            .audit_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let resolved =
                    resolve_env_secret(raw).map_err(|e| PluginBuildError::BuildFailed {
                        plugin: self.name().to_owned(),
                        message: format!("audit_endpoint: {e}"),
                    })?;
                let uri: Uri = resolved
                    .parse()
                    .map_err(|e| PluginBuildError::BuildFailed {
                        plugin: self.name().to_owned(),
                        message: format!("audit_endpoint `{resolved}` is invalid: {e}"),
                    })?;
                if !is_valid_audit_endpoint_uri(&uri) {
                    return Err(PluginBuildError::BuildFailed {
                        plugin: self.name().to_owned(),
                        message: format!(
                            "audit_endpoint `{resolved}` must be an http(s):// or mock:// URL, or a relative /ingest/v1/... or /cp/v1/... path"
                        ),
                    });
                }
                let (tx, rx) = mpsc::channel(cfg.queue_capacity.max(1));
                Some(CompiledMcpAuditSink {
                    uri,
                    batch_size: cfg.batch_size.max(1),
                    flush_interval: Duration::from_millis(cfg.flush_interval_ms.max(25)),
                    timeout: Duration::from_millis(cfg.timeout_ms.max(100)),
                    tx,
                    pending_rx: Arc::new(Mutex::new(Some(rx))),
                })
            }
            None => None,
        };

        let audit_stats = ctx
            .state_handle()
            .get_or_init("mcp_audit_stats", McpAuditStatsTable::new);

        Ok(Arc::new(McpTelemetryPlugin {
            log_calls: cfg.log_calls,
            inspect_tool_errors: cfg.inspect_tool_errors,
            max_inspect_bytes: cfg.max_inspect_bytes.max(1024),
            audit_all_calls: cfg.audit_all_calls,
            audit_sink,
            http_client: ctx.http_client(),
            audit_stats,
            metrics: Arc::clone(&self.metrics),
        }))
    }
}

/// MCP Prometheus metrics, OTLP span enrichment, and structured audit logger / HTTP audit sink.
pub struct McpTelemetryPlugin {
    log_calls: bool,
    inspect_tool_errors: bool,
    max_inspect_bytes: usize,
    audit_all_calls: bool,
    audit_sink: Option<CompiledMcpAuditSink>,
    http_client: Option<Arc<dyn HttpClient>>,
    audit_stats: Arc<McpAuditStatsTable>,
    metrics: Arc<McpMetrics>,
}

impl McpTelemetryPlugin {
    fn ensure_worker_started(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (Some(sink), Some(client)) = (&self.audit_sink, &self.http_client) else {
            return;
        };
        let rx = sink
            .pending_rx
            .lock()
            .expect("mcp-telemetry pending_rx poisoned")
            .take();
        if let Some(rx) = rx {
            let sink_cfg = sink.clone();
            let client = Arc::clone(client);
            let stats = Arc::clone(&self.audit_stats);
            handle.spawn(run_mcp_audit_worker(sink_cfg, client, rx, stats));
        }
    }

    fn enqueue_audit_event(&self, event: McpAuditEvent) {
        let Some(sink) = &self.audit_sink else {
            return;
        };
        self.ensure_worker_started();
        if sink.tx.try_send(event).is_ok() {
            self.audit_stats
                .events_queued
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.audit_stats
                .events_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn run_mcp_audit_worker(
    sink: CompiledMcpAuditSink,
    client: Arc<dyn HttpClient>,
    mut rx: mpsc::Receiver<McpAuditEvent>,
    stats: Arc<McpAuditStatsTable>,
) {
    let mut batch: Vec<McpAuditEvent> = Vec::with_capacity(sink.batch_size.min(256));
    let mut ticker = tokio::time::interval(sink.flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some(ev) => {
                        batch.push(ev);
                        if batch.len() >= sink.batch_size {
                            flush_mcp_audit_batch(&sink, client.as_ref(), &mut batch, &stats).await;
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            flush_mcp_audit_batch(&sink, client.as_ref(), &mut batch, &stats).await;
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    flush_mcp_audit_batch(&sink, client.as_ref(), &mut batch, &stats).await;
                }
            }
        }
    }
}

async fn flush_mcp_audit_batch(
    sink: &CompiledMcpAuditSink,
    client: &dyn HttpClient,
    batch: &mut Vec<McpAuditEvent>,
    stats: &Arc<McpAuditStatsTable>,
) {
    let events = std::mem::take(batch);
    let count = events.len() as u64;
    let body_bytes = match serde_json::to_vec(&json!({ "events": events })) {
        Ok(b) => b,
        Err(err) => {
            warn!(plugin = "mcp-telemetry", error = %err, "failed to serialize MCP audit batch");
            stats.events_errors.fetch_add(count, Ordering::Relaxed);
            return;
        }
    };

    let req = HttpRequest::post(sink.uri.clone())
        .with_header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .with_timeout(sink.timeout)
        .with_max_response_bytes(64 * 1024)
        .with_body(body_bytes);

    match client.send(req).await {
        Ok(resp) if resp.status.is_success() => {
            stats.events_sent.fetch_add(count, Ordering::Relaxed);
            debug!(
                plugin = "mcp-telemetry",
                count,
                status = resp.status.as_u16(),
                "delivered MCP audit event batch"
            );
        }
        Ok(resp) => {
            stats.events_errors.fetch_add(count, Ordering::Relaxed);
            warn!(
                plugin = "mcp-telemetry",
                status = resp.status.as_u16(),
                count,
                "MCP audit endpoint returned non-2xx status"
            );
        }
        Err(err) => {
            stats.events_errors.fetch_add(count, Ordering::Relaxed);
            warn!(plugin = "mcp-telemetry", error = %err, count, "MCP audit batch delivery failed");
        }
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

impl HttpPlugin for McpTelemetryPlugin {
    fn name(&self) -> &str {
        "mcp-telemetry"
    }

    fn hook_mask(&self) -> HookMask {
        let mut mask = HookMask::ON_COMPLETE;
        if self.inspect_tool_errors {
            mask |= HookMask::ON_RESPONSE_HEADERS | HookMask::RESPONSE_BODY_STREAM;
        }
        mask
    }

    fn on_response_headers<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        res: &'a mut ResponseHead,
    ) -> HookResult<'a, Flow> {
        if self.inspect_tool_errors && ctx.get_ext::<McpRequestMeta>().is_some() {
            ctx.insert_ext(ResponseInspectBuf {
                is_sse: is_sse_content_type(&res.headers),
                buf: Vec::new(),
                truncated: false,
            });
        }
        HookResult::Ready(Flow::Continue)
    }

    fn on_response_body_chunk<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        chunk: &'a mut Bytes,
        _end_of_stream: bool,
    ) -> HookResult<'a, StreamFlow> {
        if !chunk.is_empty()
            && let Some(state) = ctx.get_ext_mut::<ResponseInspectBuf>()
            && !state.truncated
        {
            if state.buf.len().saturating_add(chunk.len()) <= self.max_inspect_bytes {
                state.buf.extend_from_slice(chunk);
            } else {
                state.truncated = true;
            }
        }
        HookResult::Ready(StreamFlow::Continue)
    }

    fn on_complete<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        summary: &'a RequestSummary,
    ) -> HookResult<'a, ()> {
        let status_code = summary.status.map(|s| s.as_u16()).unwrap_or(0);
        let duration_secs = summary.total_duration.as_secs_f64();
        let duration_ms = summary.total_duration.as_millis() as u64;
        let trace_id = ctx
            .get_ext::<TraceContext>()
            .map(TraceContext::trace_id_hex);

        let Some(meta) = ctx.get_ext::<McpRequestMeta>() else {
            let Some(reject) = ctx.get_ext::<McpEarlyRejectMeta>() else {
                return HookResult::Ready(());
            };
            let tool_label = reject.tool_name.as_deref().unwrap_or("-");
            let outcome = match reject.category {
                "mcp.kill_switch" | "mcp_auth" | "mcp_acl" => "denied",
                _ if status_code >= 500 || summary.error.is_some() => "upstream_error",
                _ => "jsonrpc_error",
            };

            self.metrics.record_request(
                &reject.server,
                &reject.method,
                tool_label,
                status_code,
                duration_secs,
            );
            if reject.method == "tools/call" {
                self.metrics
                    .record_tool_call(&reject.server, tool_label, outcome);
            }

            if ctx.has_trace_collectors() {
                ctx.annotate_str("mcp.method", &reject.method);
                ctx.annotate_str("mcp.server", &reject.server);
                ctx.annotate_str("mcp.outcome", outcome);
                if let Some(ref tool) = reject.tool_name {
                    ctx.annotate_str("mcp.tool", tool);
                }
                if let Some(ref sid) = reject.session_id {
                    ctx.annotate_str("mcp.session_id", sid);
                }
                if let Some(ref pid) = reject.principal_id {
                    ctx.annotate_str("mcp.principal", pid);
                }
                if reject.category == "mcp.kill_switch" {
                    ctx.annotate_bool("mcp.guardrail.blocked", true);
                }
            }

            if self.log_calls {
                info!(
                    request_id = summary.request_id,
                    mcp_method = %reject.method,
                    mcp_server = %reject.server,
                    mcp_tool = %tool_label,
                    mcp_principal = %reject.principal_id.as_deref().unwrap_or("-"),
                    mcp_session = %reject.session_id.as_deref().unwrap_or("-"),
                    mcp_outcome = %outcome,
                    args_sha256 = "-",
                    status = status_code,
                    duration_ms,
                    reason_code = %reject.reason_code,
                    "mcp_audit"
                );
            }

            if self.audit_sink.is_some() {
                let severity = match reject.category {
                    "mcp.kill_switch" => "critical",
                    "mcp_auth" | "mcp_acl" => "high",
                    _ => "warn",
                };
                self.enqueue_audit_event(McpAuditEvent {
                    schema_version: 1,
                    source: "mcp-telemetry".to_owned(),
                    category: reject.category.to_owned(),
                    severity: severity.to_owned(),
                    timestamp_unix_ms: current_unix_ms(),
                    request_id: summary.request_id,
                    trace_id,
                    route_id: summary.route_id.clone(),
                    principal_id: reject.principal_id.clone(),
                    team: reject.team.clone(),
                    mcp_server: reject.server.clone(),
                    mcp_method: reject.method.clone(),
                    mcp_tool: reject.tool_name.clone(),
                    mcp_session_id: reject.session_id.clone(),
                    mcp_outcome: outcome.to_owned(),
                    args_sha256: None,
                    guardrail_blocked: reject.category == "mcp.kill_switch",
                    guardrail_redacted: false,
                    guardrail_findings: Vec::new(),
                    loop_break_repeats: None,
                    kill_switch_scope: reject.kill_switch_scope,
                    kill_switch_rule_id: reject.kill_switch_rule_id.clone(),
                    reason_code: Some(reject.reason_code.to_owned()),
                    detail: Some(reject.detail.clone()),
                    status: status_code,
                    duration_ms,
                });
            }

            return HookResult::Ready(());
        };

        let tool_label = meta.tool_name.as_deref().unwrap_or("-");

        self.metrics.record_request(
            &meta.server,
            &meta.method,
            tool_label,
            status_code,
            duration_secs,
        );

        let guardrail = ctx.get_ext::<McpGuardrailSummary>();
        let loop_break = ctx.get_ext::<McpLoopBreakInfo>();
        let ks_hit = ctx.get_ext::<McpKillSwitchHit>();
        let principal = ctx.get_ext::<McpPrincipal>();

        let mut outcome = "ok";
        if loop_break.is_some() {
            outcome = "loop_broken";
        } else if guardrail.is_some_and(|g| g.blocked) {
            outcome = "blocked";
        } else if status_code == 429 {
            outcome = "rate_limited";
        } else if status_code == 401 || status_code == 403 {
            outcome = "denied";
        } else if status_code >= 500 || summary.error.is_some() {
            outcome = "upstream_error";
        } else if let Some(resp_buf) = ctx.get_ext::<ResponseInspectBuf>()
            && !resp_buf.buf.is_empty()
        {
            let ct = if resp_buf.is_sse {
                Some("text/event-stream")
            } else {
                Some("application/json")
            };
            let payloads = extract_mcp_response_payloads(ct, &resp_buf.buf);
            for p in payloads {
                if p.get("error").is_some() {
                    outcome = "jsonrpc_error";
                    break;
                }
                if p.get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    outcome = "tool_error";
                    break;
                }
            }
        }

        if meta.method == "tools/call" {
            self.metrics
                .record_tool_call(&meta.server, tool_label, outcome);
        }

        // Enrich active OTLP span and Admin Inspector TraceAnnotations
        if ctx.has_trace_collectors() {
            ctx.annotate_str("mcp.method", &meta.method);
            ctx.annotate_str("mcp.server", &meta.server);
            ctx.annotate_str("mcp.outcome", outcome);
            if let Some(ref tool) = meta.tool_name {
                ctx.annotate_str("mcp.tool", tool);
            }
            if let Some(ref sid) = meta.session_id {
                ctx.annotate_str("mcp.session_id", sid);
            }
            if let Some(ref ver) = meta.protocol_version {
                ctx.annotate_str("mcp.protocol_version", ver);
            }
            if let Some(p) = principal {
                ctx.annotate_str("mcp.principal", &p.id);
            }
            if let Some(g) = guardrail {
                ctx.annotate_bool("mcp.guardrail.blocked", g.blocked);
                ctx.annotate_bool("mcp.guardrail.redacted", g.redacted);
            }
        }

        let args_sha256 = if self.log_calls || self.audit_sink.is_some() {
            meta.arguments
                .as_ref()
                .map(|a| sha256_hex(&canonical_json_bytes(a)))
        } else {
            None
        };

        if self.log_calls {
            info!(
                request_id = summary.request_id,
                mcp_method = %meta.method,
                mcp_server = %meta.server,
                mcp_tool = %tool_label,
                mcp_principal = %principal.map(|p| p.id.as_str()).unwrap_or("-"),
                mcp_session = %meta.session_id.as_deref().unwrap_or("-"),
                mcp_outcome = %outcome,
                args_sha256 = %args_sha256.as_deref().unwrap_or("-"),
                status = status_code,
                duration_ms,
                "mcp_audit"
            );
        }

        if self.audit_sink.is_some() {
            let has_guardrail_activity =
                guardrail.is_some_and(|g| g.blocked || g.redacted || !g.findings.is_empty());
            let is_security_or_error = loop_break.is_some()
                || ks_hit.is_some()
                || has_guardrail_activity
                || status_code >= 400
                || summary.error.is_some()
                || outcome != "ok";

            if self.audit_all_calls || is_security_or_error {
                let ks_finding =
                    guardrail.and_then(|g| g.findings.iter().find(|f| f.detector == "kill_switch"));
                let (category, severity, reason_code, detail) = if ks_finding.is_some()
                    || ks_hit.is_some()
                {
                    (
                        "mcp.kill_switch",
                        "critical",
                        Some("kill_switch".to_owned()),
                        ks_finding
                            .map(|ks| ks.detail.clone())
                            .or_else(|| summary.error.clone()),
                    )
                } else if let Some(lb) = loop_break {
                    (
                        "mcp_rate_limit",
                        "high",
                        Some("loop_breaker".to_owned()),
                        Some(format!(
                            "loop breaker tripped on `{}` after {} repeats",
                            lb.tool, lb.repeats
                        )),
                    )
                } else if status_code == 429 {
                    (
                        "mcp_rate_limit",
                        "warn",
                        Some("rate_limited".to_owned()),
                        summary.error.clone(),
                    )
                } else if let Some(g) = guardrail.filter(|g| g.blocked) {
                    let first = g
                        .findings
                        .iter()
                        .find(|f| f.action == "block" || f.action == "approval_required");
                    (
                        "mcp_guardrails",
                        "high",
                        first.map(|f| f.detector.clone()),
                        first.map(|f| f.detail.clone()),
                    )
                } else if let Some(g) = guardrail.filter(|g| g.redacted || !g.findings.is_empty()) {
                    let sev = if g.redacted { "warn" } else { "info" };
                    let first = g.findings.first();
                    (
                        "mcp_guardrails",
                        sev,
                        first.map(|f| f.detector.clone()),
                        first.map(|f| f.detail.clone()),
                    )
                } else if status_code == 401 || status_code == 403 {
                    (
                        "mcp_auth",
                        "high",
                        Some("denied".to_owned()),
                        summary.error.clone(),
                    )
                } else if outcome != "ok" || status_code >= 400 || summary.error.is_some() {
                    (
                        "mcp_call",
                        "warn",
                        Some(outcome.to_owned()),
                        summary.error.clone(),
                    )
                } else {
                    ("mcp_call", "info", None, None)
                };

                self.enqueue_audit_event(McpAuditEvent {
                    schema_version: 1,
                    source: "mcp-telemetry".to_owned(),
                    category: category.to_owned(),
                    severity: severity.to_owned(),
                    timestamp_unix_ms: current_unix_ms(),
                    request_id: summary.request_id,
                    trace_id,
                    route_id: summary.route_id.clone(),
                    principal_id: principal.map(|p| p.id.clone()),
                    team: principal.and_then(|p| p.team.clone()),
                    mcp_server: meta.server.clone(),
                    mcp_method: meta.method.clone(),
                    mcp_tool: meta.tool_name.clone(),
                    mcp_session_id: meta.session_id.clone(),
                    mcp_outcome: outcome.to_owned(),
                    args_sha256,
                    guardrail_blocked: guardrail.is_some_and(|g| g.blocked),
                    guardrail_redacted: guardrail.is_some_and(|g| g.redacted),
                    guardrail_findings: guardrail.map(|g| g.findings.clone()).unwrap_or_default(),
                    loop_break_repeats: loop_break.map(|lb| lb.repeats),
                    kill_switch_scope: ks_hit.map(|k| k.scope),
                    kill_switch_rule_id: ks_hit.and_then(|k| k.rule_id.clone()),
                    reason_code,
                    detail,
                    status: status_code,
                    duration_ms,
                });
            }
        }

        HookResult::Ready(())
    }
}

/// Builds a read-only JSON status snapshot of live `shunt-mcp` runtime state
/// for the Admin API (`GET /api/status` under `"mcp"`).
pub fn inspect_mcp_runtime(metrics: &McpMetrics, state: &StateStore, clock: &dyn Clock) -> Value {
    let now = clock.now();
    let metrics_snap = metrics.snapshot();

    let mut active_sessions = 0usize;
    let mut upstream_session_links = 0usize;
    for (_, _, table) in state.collect_by_type::<McpSessionTable>() {
        let s = table.snapshot(now);
        active_sessions += s.active_sessions;
        upstream_session_links += s.upstream_session_links;
    }

    let mut active_session_bindings = 0usize;
    for (_, _, table) in state.collect_by_type::<McpSessionBindingTable>() {
        active_session_bindings += table.active_count(now);
    }

    let mut cached_catalogs = 0usize;
    let mut cached_items = 0usize;
    for (_, _, table) in state.collect_by_type::<McpCatalogTable>() {
        let c = table.snapshot(now);
        cached_catalogs += c.cached_catalogs;
        cached_items += c.cached_items;
    }

    let mut guardrails = Vec::new();
    for (scope, _, table) in state.collect_by_type::<McpGuardrailStatsTable>() {
        guardrails.push(json!({
            "scope": scope,
            "stats": table.snapshot(),
        }));
    }

    let mut rate_limits = Vec::new();
    for (scope, _, table) in state.collect_by_type::<McpRateLimitTable>() {
        rate_limits.push(json!({
            "scope": scope,
            "stats": table.snapshot(now),
        }));
    }

    let mut audit = Vec::new();
    for (scope, _, table) in state.collect_by_type::<McpAuditStatsTable>() {
        audit.push(json!({
            "scope": scope,
            "stats": table.snapshot(),
        }));
    }

    json!({
        "metrics": metrics_snap,
        "sessions": {
            "active_sessions": active_sessions,
            "upstream_session_links": upstream_session_links,
            "active_session_bindings": active_session_bindings,
        },
        "catalogs": {
            "cached_catalogs": cached_catalogs,
            "cached_items": cached_items,
        },
        "guardrails": guardrails,
        "rate_limits": rate_limits,
        "audit": audit,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::RwLock;

    use shunt_plugin_sdk::{
        BoxFuture, HttpClientError, HttpResponse, InMemoryTelemetrySink, SpanHandle, SpanKind,
        SpanValue, StatusCode, TelemetrySink, TraceAnnotations, TraceContext, current_unix_nanos,
    };

    use super::*;
    use crate::types::KillSwitchScope;

    #[derive(Debug, Default)]
    struct MockAuditHttpClient {
        requests: Arc<Mutex<Vec<(String, Value)>>>,
    }

    impl HttpClient for MockAuditHttpClient {
        fn send<'a>(
            &'a self,
            request: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, HttpClientError>> {
            Box::pin(async move {
                let uri = request.uri.to_string();
                let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
                self.requests.lock().unwrap().push((uri, body));
                Ok(HttpResponse {
                    status: StatusCode::ACCEPTED,
                    headers: shunt_plugin_sdk::HeaderMap::new(),
                    body: Bytes::from_static(br#"{"ok":true}"#),
                })
            })
        }
    }

    fn test_summary(request_id: u64, status: StatusCode) -> RequestSummary {
        RequestSummary {
            request_id,
            route_id: Some("mcp_route".to_owned()),
            upstream: Some("mcp_up".to_owned()),
            endpoint: Some("http://127.0.0.1:8080/mcp".to_owned()),
            status: Some(status),
            attempts: 1,
            request_bytes: 128,
            response_bytes: 64,
            ttfb: Some(Duration::from_millis(2)),
            total_duration: Duration::from_millis(5),
            error: None,
            aborted_mid_stream: false,
            hook_timings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn mcp_telemetry_http_audit_sink_batches_security_and_early_reject_events() {
        let client = Arc::new(MockAuditHttpClient::default());
        let store = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let build_ctx = BuildContext::new("route:mcp:mcp-telemetry", Arc::clone(&store), touched)
            .with_http_client(Some(Arc::clone(&client) as Arc<dyn HttpClient>));

        let factory = McpTelemetryFactory::new(Arc::new(McpMetrics::new()));
        let plugin = factory
            .build(
                &PluginConfig::new(json!({
                    "log_calls": false,
                    "inspect_tool_errors": true,
                    "audit_endpoint": "/ingest/v1/audit",
                    "batch_size": 2,
                    "flush_interval_ms": 50,
                    "audit_all_calls": false
                })),
                &build_ctx,
            )
            .unwrap();

        let addr: SocketAddr = "127.0.0.1:41000".parse().unwrap();

        // 1. Normal ok call: NOT emitted when audit_all_calls = false
        let mut ok_ctx = RequestCtx::new(1, addr, None);
        ok_ctx.route_id = Some("mcp_route".to_owned());
        ok_ctx.insert_ext(McpRequestMeta {
            jsonrpc_id: Some(json!(1)),
            method: "tools/list".to_owned(),
            is_notification: false,
            server: "github".to_owned(),
            upstream: Some("gh".to_owned()),
            tool_name: None,
            backend_tool_name: None,
            resource_uri: None,
            prompt_name: None,
            backend_prompt_name: None,
            arguments: None,
            session_id: Some("sess-ok".to_owned()),
            protocol_version: None,
            approved: false,
            handled_locally: true,
        });
        plugin.on_complete(&ok_ctx, &test_summary(1, StatusCode::OK));

        // 2. Blocked guardrail call: MUST emit even with audit_all_calls = false
        let mut gr_ctx = RequestCtx::new(2, addr, None);
        gr_ctx.route_id = Some("mcp_route".to_owned());
        gr_ctx.insert_ext(TraceContext::new_root(true));
        gr_ctx.insert_ext(McpPrincipal {
            id: "agent-1".to_owned(),
            team: Some("platform".to_owned()),
            ..Default::default()
        });
        gr_ctx.insert_ext(McpRequestMeta {
            jsonrpc_id: Some(json!(2)),
            method: "tools/call".to_owned(),
            is_notification: false,
            server: "github".to_owned(),
            upstream: Some("gh".to_owned()),
            tool_name: Some("github__delete_repo".to_owned()),
            backend_tool_name: Some("delete_repo".to_owned()),
            resource_uri: None,
            prompt_name: None,
            backend_prompt_name: None,
            arguments: Some(json!({"repo": "acme/core"})),
            session_id: Some("sess-1".to_owned()),
            protocol_version: None,
            approved: false,
            handled_locally: false,
        });
        gr_ctx.insert_ext(McpGuardrailSummary {
            blocked: true,
            redacted: false,
            findings: vec![McpGuardrailFinding {
                direction: "request".to_owned(),
                detector: "tool_policy".to_owned(),
                action: "block".to_owned(),
                detail: "tool denied".to_owned(),
            }],
        });
        plugin.on_complete(&gr_ctx, &test_summary(2, StatusCode::FORBIDDEN));

        // 3. Early kill-switch rejection before McpRequestMeta exists: MUST emit + enrich span/annotations
        let sink = Arc::new(InMemoryTelemetrySink::new(8));
        let mut ks_ctx = RequestCtx::new(3, addr, None);
        ks_ctx.route_id = Some("mcp_route".to_owned());
        let tc = TraceContext::new_root(true);
        let span = SpanHandle::start(
            &tc,
            "POST /mcp",
            SpanKind::Server,
            current_unix_nanos(),
            Arc::clone(&sink) as Arc<dyn TelemetrySink>,
        );
        ks_ctx.insert_ext(tc);
        ks_ctx.insert_ext(span);
        ks_ctx.insert_ext(TraceAnnotations::new());
        ks_ctx.insert_ext(McpEarlyRejectMeta {
            category: "mcp.kill_switch",
            reason_code: "kill_switch",
            detail: "MCP access halted by kill-switch: compromised agent".to_owned(),
            method: "POST".to_owned(),
            server: "-".to_owned(),
            tool_name: None,
            principal_id: Some("agent-1".to_owned()),
            team: Some("platform".to_owned()),
            session_id: Some("sess-ks".to_owned()),
            kill_switch_scope: Some(KillSwitchScope::Principal),
            kill_switch_rule_id: Some("ks-rule-1".to_owned()),
        });
        plugin.on_complete(&ks_ctx, &test_summary(3, StatusCode::FORBIDDEN));
        let ann = ks_ctx.get_ext::<TraceAnnotations>().unwrap().snapshot();
        assert_eq!(
            ann.get("mcp.outcome"),
            Some(&SpanValue::String("denied".to_owned()))
        );
        assert_eq!(
            ann.get("mcp.principal"),
            Some(&SpanValue::String("agent-1".to_owned()))
        );
        assert_eq!(
            ann.get("mcp.guardrail.blocked"),
            Some(&SpanValue::Bool(true))
        );

        // 4. Guardrails-enforced kill-switch (McpRequestMeta + McpKillSwitchHit, early_reject = None)
        let mut ks_gr_ctx = RequestCtx::new(4, addr, None);
        ks_gr_ctx.route_id = Some("mcp_route".to_owned());
        ks_gr_ctx.insert_ext(McpPrincipal {
            id: "agent-1".to_owned(),
            team: Some("platform".to_owned()),
            ..Default::default()
        });
        ks_gr_ctx.insert_ext(McpRequestMeta {
            jsonrpc_id: Some(json!(4)),
            method: "tools/call".to_owned(),
            is_notification: false,
            server: "github".to_owned(),
            upstream: Some("gh".to_owned()),
            tool_name: Some("github__danger".to_owned()),
            backend_tool_name: Some("danger".to_owned()),
            resource_uri: None,
            prompt_name: None,
            backend_prompt_name: None,
            arguments: Some(json!({})),
            session_id: Some("sess-ks".to_owned()),
            protocol_version: None,
            approved: false,
            handled_locally: false,
        });
        ks_gr_ctx.insert_ext(McpKillSwitchHit {
            scope: KillSwitchScope::Tool,
            rule_id: Some("ks-tool-unit".to_owned()),
        });
        ks_gr_ctx.insert_ext(McpGuardrailSummary {
            blocked: true,
            redacted: false,
            findings: vec![McpGuardrailFinding {
                direction: "request".to_owned(),
                detector: "kill_switch".to_owned(),
                action: "block".to_owned(),
                detail: "tool halted".to_owned(),
            }],
        });
        plugin.on_complete(&ks_gr_ctx, &test_summary(4, StatusCode::FORBIDDEN));

        // Wait briefly for the batches (2 + 1) to flush
        tokio::time::sleep(Duration::from_millis(80)).await;

        let reqs = client.requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].0, "/ingest/v1/audit");
        let events = reqs[0].1["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);

        assert_eq!(events[0]["source"], "mcp-telemetry");
        assert_eq!(events[0]["category"], "mcp_guardrails");
        assert_eq!(events[0]["severity"], "high");
        assert_eq!(events[0]["mcp_outcome"], "blocked");
        assert_eq!(events[0]["mcp_tool"], "github__delete_repo");
        assert_eq!(events[0]["principal_id"], "agent-1");
        assert_eq!(events[0]["team"], "platform");
        assert!(events[0]["args_sha256"].as_str().unwrap().len() == 64);
        assert_eq!(events[0]["guardrail_blocked"], true);

        assert_eq!(events[1]["category"], "mcp.kill_switch");
        assert_eq!(events[1]["severity"], "critical");
        assert_eq!(events[1]["kill_switch_scope"], "principal");
        assert_eq!(events[1]["kill_switch_rule_id"], "ks-rule-1");
        assert_eq!(events[1]["reason_code"], "kill_switch");

        let events_b2 = reqs[1].1["events"].as_array().unwrap();
        assert_eq!(events_b2.len(), 1);
        assert_eq!(events_b2[0]["category"], "mcp.kill_switch");
        assert_eq!(events_b2[0]["severity"], "critical");
        assert_eq!(events_b2[0]["mcp_outcome"], "blocked");
        assert_eq!(events_b2[0]["kill_switch_scope"], "tool");
        assert_eq!(events_b2[0]["kill_switch_rule_id"], "ks-tool-unit");
        assert_eq!(events_b2[0]["reason_code"], "kill_switch");

        let stats = store.collect_by_type::<McpAuditStatsTable>()[0]
            .2
            .snapshot();
        assert_eq!(stats.events_queued, 3);
        assert_eq!(stats.events_sent, 3);
        assert_eq!(stats.events_dropped, 0);
    }

    #[test]
    fn mcp_telemetry_validates_audit_endpoint_and_drops_on_full_queue() {
        let store = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let build_ctx = BuildContext::new("route:mcp:mcp-telemetry", Arc::clone(&store), touched);
        let factory = McpTelemetryFactory::new(Arc::new(McpMetrics::new()));

        // Reject invalid relative path, path-traversal segments, and unsupported schemes
        assert!(
            factory
                .build(
                    &PluginConfig::new(json!({ "audit_endpoint": "/other/audit" })),
                    &build_ctx,
                )
                .is_err()
        );
        assert!(
            factory
                .build(
                    &PluginConfig::new(json!({ "audit_endpoint": "/ingest/v1/../api/v1/secrets" })),
                    &build_ctx,
                )
                .is_err()
        );
        assert!(
            factory
                .build(
                    &PluginConfig::new(json!({ "audit_endpoint": "/cp/v1/%2e%2e/api/v1/secrets" })),
                    &build_ctx,
                )
                .is_err()
        );
        assert!(
            factory
                .build(
                    &PluginConfig::new(json!({ "audit_endpoint": "ftp://example.com/audit" })),
                    &build_ctx,
                )
                .is_err()
        );

        // Build outside Tokio with audit_all_calls = true and queue_capacity = 2
        let plugin = factory
            .build(
                &PluginConfig::new(json!({
                    "log_calls": false,
                    "audit_endpoint": "https://audit.example.com/ingest/v1/audit",
                    "queue_capacity": 2,
                    "audit_all_calls": true
                })),
                &build_ctx,
            )
            .unwrap();
        assert_eq!(
            plugin.hook_mask(),
            HookMask::ON_RESPONSE_HEADERS | HookMask::RESPONSE_BODY_STREAM | HookMask::ON_COMPLETE
        );

        let addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        for id in 1..=3 {
            let mut ctx = RequestCtx::new(id, addr, None);
            ctx.insert_ext(McpRequestMeta {
                jsonrpc_id: Some(json!(id)),
                method: "ping".to_owned(),
                is_notification: false,
                server: "github".to_owned(),
                upstream: None,
                tool_name: None,
                backend_tool_name: None,
                resource_uri: None,
                prompt_name: None,
                backend_prompt_name: None,
                arguments: None,
                session_id: None,
                protocol_version: None,
                approved: false,
                handled_locally: true,
            });
            plugin.on_complete(&ctx, &test_summary(id, StatusCode::OK));
        }

        let stats = store.collect_by_type::<McpAuditStatsTable>()[0]
            .2
            .snapshot();
        assert_eq!(stats.events_queued, 2);
        assert_eq!(stats.events_dropped, 1);
    }
}
