use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde::de::Deserializer;
use serde_json::{Value, json};
use shunt_ai::PricingCatalog;
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tokio::sync::RwLock;

use crate::crypto::{new_id, sha256_hex};
use crate::db::{ConsoleStore, DbKind, DbPool, WriteTx, on_db, on_tx};
use crate::error::ConsoleError;
use crate::models::{
    AiGoldenSignalsDto, AiUsageEventInput, HttpGoldenSignalsDto, McpGoldenSignalsDto,
    MetricsFilter, MetricsSummaryDto, MetricsTimeseriesPointDto, MetricsTimeseriesResponse,
    RecordMcpIncidentInput, SecurityAuditEventRecord, SecurityAuditFilter, SecurityAuditPage,
    SlowRouteDto, TraceCorrelationResponse, TraceHookSpanDto, TraceRecordDto, TraceSearchFilter,
    TraceSearchPage, TraceSessionTotalsDto, TraceSpanEventDto,
};

pub const LATENCY_HIST_BOUNDS_US: [i64; 20] = [
    100,
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    60_000_000,
    120_000_000,
    300_000_000,
];

pub const TTFT_HIST_BOUNDS_MS: [i64; 20] = [
    5, 10, 25, 50, 100, 200, 350, 500, 750, 1_000, 1_500, 2_000, 3_000, 5_000, 7_500, 10_000,
    15_000, 20_000, 30_000, 60_000,
];

const PRICING_CACHE_TTL: Duration = Duration::from_secs(30);
const TEAM_CACHE_TTL: Duration = Duration::from_secs(30);

// =============================================================================
// OTLP/HTTP JSON & /ingest/v1/audit Wire Schemas
// =============================================================================

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpExportTraceRequest {
    #[serde(default, alias = "resource_spans")]
    pub resource_spans: Vec<OtlpResourceSpans>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpResourceSpans {
    #[serde(default)]
    pub resource: Option<OtlpResource>,
    #[serde(default, alias = "scope_spans")]
    pub scope_spans: Vec<OtlpScopeSpans>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpResource {
    #[serde(default)]
    pub attributes: Vec<OtlpKeyValue>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpScopeSpans {
    #[serde(default)]
    pub spans: Vec<OtlpSpan>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpSpan {
    #[serde(default, alias = "trace_id")]
    pub trace_id: String,
    #[serde(default, alias = "span_id")]
    pub span_id: String,
    #[serde(default, alias = "parent_span_id")]
    pub parent_span_id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_span_kind")]
    pub kind: i64,
    #[serde(
        default,
        alias = "start_time_unix_nano",
        deserialize_with = "de_opt_u64_flexible"
    )]
    pub start_time_unix_nano: Option<u64>,
    #[serde(
        default,
        alias = "end_time_unix_nano",
        deserialize_with = "de_opt_u64_flexible"
    )]
    pub end_time_unix_nano: Option<u64>,
    #[serde(default)]
    pub attributes: Vec<OtlpKeyValue>,
    #[serde(default)]
    pub events: Vec<OtlpSpanEvent>,
    #[serde(default)]
    pub status: Option<OtlpStatus>,
}

fn default_span_kind() -> i64 {
    2
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpSpanEvent {
    #[serde(
        default,
        alias = "time_unix_nano",
        deserialize_with = "de_opt_u64_flexible"
    )]
    pub time_unix_nano: Option<u64>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub attributes: Vec<OtlpKeyValue>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpStatus {
    #[serde(default)]
    pub code: Option<i64>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OtlpKeyValue {
    pub key: String,
    #[serde(default)]
    pub value: OtlpAnyValue,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpAnyValue {
    #[serde(default, alias = "string_value")]
    pub string_value: Option<String>,
    #[serde(default, alias = "int_value", deserialize_with = "de_opt_i64_flexible")]
    pub int_value: Option<i64>,
    #[serde(
        default,
        alias = "double_value",
        deserialize_with = "de_opt_f64_flexible"
    )]
    pub double_value: Option<f64>,
    #[serde(default, alias = "bool_value")]
    pub bool_value: Option<bool>,
    #[serde(default, alias = "array_value")]
    pub array_value: Option<Value>,
    #[serde(default, alias = "kvlist_value")]
    pub kvlist_value: Option<Value>,
}

impl OtlpAnyValue {
    fn to_json(&self) -> Value {
        if let Some(ref s) = self.string_value {
            Value::String(s.clone())
        } else if let Some(i) = self.int_value {
            json!(i)
        } else if let Some(f) = self.double_value {
            json!(f)
        } else if let Some(b) = self.bool_value {
            Value::Bool(b)
        } else if let Some(ref arr) = self.array_value {
            arr.clone()
        } else if let Some(ref kv) = self.kvlist_value {
            kv.clone()
        } else {
            Value::Null
        }
    }

    fn as_str_lossy(&self) -> Option<String> {
        if let Some(ref s) = self.string_value {
            Some(s.clone())
        } else if let Some(i) = self.int_value {
            Some(i.to_string())
        } else if let Some(f) = self.double_value {
            Some(f.to_string())
        } else {
            self.bool_value.map(|b| b.to_string())
        }
    }

    fn as_i64(&self) -> Option<i64> {
        if let Some(i) = self.int_value {
            Some(i)
        } else if let Some(f) = self.double_value {
            Some(f.round() as i64)
        } else if let Some(ref s) = self.string_value {
            s.trim().parse::<i64>().ok()
        } else {
            None
        }
    }

    fn as_f64(&self) -> Option<f64> {
        if let Some(f) = self.double_value {
            Some(f)
        } else if let Some(i) = self.int_value {
            Some(i as f64)
        } else if let Some(ref s) = self.string_value {
            s.trim().parse::<f64>().ok()
        } else {
            None
        }
    }

    fn as_bool(&self) -> Option<bool> {
        if let Some(b) = self.bool_value {
            Some(b)
        } else if let Some(i) = self.int_value {
            Some(i != 0)
        } else if let Some(ref s) = self.string_value {
            match s.trim() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            }
        } else {
            None
        }
    }
}

fn de_opt_u64_flexible<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok()))
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("invalid unsigned integer")),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("expected string or integer")),
    }
}

fn de_opt_i64_flexible<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("invalid integer")),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("expected string or integer")),
    }
}

fn de_opt_f64_flexible<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("invalid float")),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("expected string or number")),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AiAuditRecordInput {
    pub schema_version: u8,
    pub timestamp_unix_ms: u64,
    pub request_id: u64,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub requested_model: Option<String>,
    #[serde(default)]
    pub served_model: Option<String>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub ttft_ms: Option<u64>,
    #[serde(default)]
    pub prompt_tokens: Option<u64>,
    #[serde(default)]
    pub completion_tokens: Option<u64>,
    #[serde(default)]
    pub cached_prompt_tokens: Option<u64>,
    #[serde(default)]
    pub reasoning_tokens: Option<u64>,
    #[serde(default)]
    pub cache_status: Option<String>,
    #[serde(default)]
    pub guardrail_action: Option<String>,
    #[serde(default)]
    pub guardrail_rules: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub completion: Option<String>,
    #[serde(default)]
    pub redactions_applied: usize,
    #[serde(default)]
    pub aborted_mid_stream: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct McpGuardrailFindingInput {
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub detector: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct McpAuditEventInput {
    pub schema_version: u8,
    pub source: String,
    pub category: String,
    pub severity: String,
    pub timestamp_unix_ms: u64,
    pub request_id: u64,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    pub mcp_server: String,
    pub mcp_method: String,
    #[serde(default)]
    pub mcp_tool: Option<String>,
    #[serde(default)]
    pub mcp_session_id: Option<String>,
    pub mcp_outcome: String,
    #[serde(default)]
    pub args_sha256: Option<String>,
    #[serde(default)]
    pub guardrail_blocked: bool,
    #[serde(default)]
    pub guardrail_redacted: bool,
    #[serde(default)]
    pub guardrail_findings: Vec<McpGuardrailFindingInput>,
    #[serde(default)]
    pub loop_break_repeats: Option<u64>,
    #[serde(default)]
    pub kill_switch_scope: Option<String>,
    #[serde(default)]
    pub kill_switch_rule_id: Option<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub enum AuditIngestEnvelope {
    McpEvents { events: Vec<McpAuditEventInput> },
    AiRecords { records: Vec<AiAuditRecordInput> },
}

impl AuditIngestEnvelope {
    pub fn parse_json_bytes(bytes: &[u8]) -> Result<Self, ConsoleError> {
        let val: Value = serde_json::from_slice(bytes)
            .map_err(|e| ConsoleError::BadRequest(format!("invalid audit JSON payload: {e}")))?;
        let Some(obj) = val.as_object() else {
            return Err(ConsoleError::BadRequest(
                "audit payload must be a JSON object".to_owned(),
            ));
        };
        if let Some(ev_val) = obj.get("events") {
            let events: Vec<McpAuditEventInput> =
                serde_json::from_value(ev_val.clone()).map_err(|e| {
                    ConsoleError::BadRequest(format!("invalid mcp-telemetry events: {e}"))
                })?;
            return Ok(Self::McpEvents { events });
        }
        if let Some(rec_val) = obj.get("records") {
            let records: Vec<AiAuditRecordInput> = serde_json::from_value(rec_val.clone())
                .map_err(|e| ConsoleError::BadRequest(format!("invalid ai-audit records: {e}")))?;
            return Ok(Self::AiRecords { records });
        }
        if obj.get("source").and_then(Value::as_str) == Some("mcp-telemetry") {
            let ev: McpAuditEventInput = serde_json::from_value(val).map_err(|e| {
                ConsoleError::BadRequest(format!("invalid single mcp-telemetry event: {e}"))
            })?;
            return Ok(Self::McpEvents { events: vec![ev] });
        }
        if obj.contains_key("schema_version")
            && obj.contains_key("timestamp_unix_ms")
            && obj.contains_key("request_id")
        {
            let rec: AiAuditRecordInput = serde_json::from_value(val)
                .map_err(|e| ConsoleError::BadRequest(format!("invalid ai-audit record: {e}")))?;
            return Ok(Self::AiRecords { records: vec![rec] });
        }
        Err(ConsoleError::BadRequest(
            "unrecognized audit envelope (expected `events`, `records`, or bare AuditRecord)"
                .to_owned(),
        ))
    }

    pub fn len(&self) -> usize {
        match self {
            Self::McpEvents { events } => events.len(),
            Self::AiRecords { records } => records.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// =============================================================================
// Isolated TelemetryStore
// =============================================================================

pub struct TelemetryStore {
    pub(crate) pool: DbPool,
    pub(crate) db_kind: DbKind,
    pub(crate) sqlite_write_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) control_store: Arc<ConsoleStore>,
    cluster_org_cache: RwLock<HashMap<String, String>>,
    pricing_cache: RwLock<HashMap<String, (Instant, Arc<PricingCatalog>)>>,
    team_cache: RwLock<HashMap<(String, String), (Instant, String)>>,
    vk_team_cache: RwLock<HashMap<String, (Instant, String)>>,
}

impl TelemetryStore {
    /// Connects an isolated telemetry DB pool (sharing only on `sqlite::memory:` where separate
    /// pools cannot share an anonymous in-memory database).
    pub async fn connect(
        database_url: &str,
        control_store: Arc<ConsoleStore>,
    ) -> Result<Self, ConsoleError> {
        let url = database_url.trim();
        let (pool, db_kind, sqlite_write_lock) =
            if url.starts_with("postgres://") || url.starts_with("postgresql://") {
                let pg = PgPoolOptions::new()
                    .max_connections(8)
                    .acquire_timeout(Duration::from_secs(5))
                    .connect(url)
                    .await?;
                (
                    DbPool::Postgres(pg),
                    DbKind::Postgres,
                    Arc::new(tokio::sync::Mutex::new(())),
                )
            } else {
                let sqlite_url = if url.starts_with("sqlite:") {
                    url.to_owned()
                } else {
                    format!("sqlite://{url}")
                };
                if sqlite_url.contains(":memory:") {
                    (
                        control_store.pool.clone(),
                        DbKind::Sqlite,
                        Arc::clone(&control_store.sqlite_write_lock),
                    )
                } else {
                    let opts = SqliteConnectOptions::from_str(&sqlite_url)?
                        .create_if_missing(true)
                        .journal_mode(SqliteJournalMode::Wal)
                        .synchronous(SqliteSynchronous::Normal)
                        .foreign_keys(false)
                        .busy_timeout(Duration::from_secs(15));
                    let sq = SqlitePoolOptions::new()
                        .max_connections(4)
                        .acquire_timeout(Duration::from_secs(5))
                        .connect_with(opts)
                        .await?;
                    (
                        DbPool::Sqlite(sq),
                        DbKind::Sqlite,
                        Arc::new(tokio::sync::Mutex::new(())),
                    )
                }
            };

        Ok(Self {
            pool,
            db_kind,
            sqlite_write_lock,
            control_store,
            cluster_org_cache: RwLock::new(HashMap::new()),
            pricing_cache: RwLock::new(HashMap::new()),
            team_cache: RwLock::new(HashMap::new()),
            vk_team_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Synchronous lazy constructor used by [`AppState::new`] so existing test harnesses keep
    /// their exact synchronous constructor signature while still isolating file/PG pools.
    pub fn from_store_lazy(control_store: Arc<ConsoleStore>) -> Self {
        let (pool, db_kind, sqlite_write_lock) = if control_store.is_memory_sqlite {
            (
                control_store.pool.clone(),
                control_store.db_kind(),
                Arc::clone(&control_store.sqlite_write_lock),
            )
        } else {
            match control_store.db_kind() {
                DbKind::Postgres => {
                    let pg = PgPoolOptions::new()
                        .max_connections(8)
                        .acquire_timeout(Duration::from_secs(5))
                        .connect_lazy(&control_store.database_url)
                        .expect("valid postgres url in ConsoleStore");
                    (
                        DbPool::Postgres(pg),
                        DbKind::Postgres,
                        Arc::new(tokio::sync::Mutex::new(())),
                    )
                }
                DbKind::Sqlite => {
                    let opts = SqliteConnectOptions::from_str(&control_store.database_url)
                        .expect("valid sqlite url in ConsoleStore")
                        .create_if_missing(true)
                        .journal_mode(SqliteJournalMode::Wal)
                        .synchronous(SqliteSynchronous::Normal)
                        .foreign_keys(false)
                        .busy_timeout(Duration::from_secs(15));
                    let sq = SqlitePoolOptions::new()
                        .max_connections(4)
                        .acquire_timeout(Duration::from_secs(5))
                        .connect_lazy_with(opts);
                    (
                        DbPool::Sqlite(sq),
                        DbKind::Sqlite,
                        Arc::new(tokio::sync::Mutex::new(())),
                    )
                }
            }
        };

        Self {
            pool,
            db_kind,
            sqlite_write_lock,
            control_store,
            cluster_org_cache: RwLock::new(HashMap::new()),
            pricing_cache: RwLock::new(HashMap::new()),
            team_cache: RwLock::new(HashMap::new()),
            vk_team_cache: RwLock::new(HashMap::new()),
        }
    }

    pub(crate) async fn begin_write_tx(&self) -> Result<WriteTx<'_>, ConsoleError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let guard = self.sqlite_write_lock.lock().await;
                let tx = p.begin_with("BEGIN IMMEDIATE").await?;
                Ok(WriteTx::Sqlite { tx, _guard: guard })
            }
            DbPool::Postgres(p) => {
                let tx = p.begin().await?;
                Ok(WriteTx::Postgres { tx })
            }
        }
    }

    pub fn db_kind(&self) -> DbKind {
        self.db_kind
    }

    pub async fn resolve_cluster_org(&self, cluster_id: &str) -> Result<String, ConsoleError> {
        if let Some(org_id) = self.cluster_org_cache.read().await.get(cluster_id).cloned() {
            return Ok(org_id);
        }
        let cluster = self.control_store.get_cluster_by_id(cluster_id).await?;
        self.cluster_org_cache
            .write()
            .await
            .insert(cluster_id.to_owned(), cluster.org_id.clone());
        Ok(cluster.org_id)
    }

    async fn resolve_pricing(&self, cluster_id: &str) -> Result<Arc<PricingCatalog>, ConsoleError> {
        if let Some((at, cat)) = self.pricing_cache.read().await.get(cluster_id).cloned()
            && at.elapsed() < PRICING_CACHE_TTL
        {
            return Ok(cat);
        }
        let cat = Arc::new(
            self.control_store
                .cluster_pricing_catalog(cluster_id)
                .await?,
        );
        self.pricing_cache
            .write()
            .await
            .insert(cluster_id.to_owned(), (Instant::now(), Arc::clone(&cat)));
        Ok(cat)
    }

    async fn resolve_vk_metadata(&self, key_id: &str) -> BTreeMap<String, String> {
        let trimmed_key = key_id.trim();
        if trimmed_key.is_empty() {
            return BTreeMap::new();
        }
        let raw: Option<String> = on_db!(&self.control_store.pool, |p| {
            sqlx::query_scalar("SELECT metadata_json FROM ai_virtual_keys WHERE id = $1 LIMIT 1")
                .bind(trimmed_key)
                .fetch_optional(p)
                .await
                .ok()
                .flatten()
        });
        raw.and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    async fn resolve_team_id(&self, org_id: &str, key_id: &str, raw_team: &str) -> String {
        let trimmed_key = key_id.trim();
        if !trimmed_key.is_empty() {
            if let Some((at, tid)) = self.vk_team_cache.read().await.get(trimmed_key).cloned()
                && at.elapsed() < TEAM_CACHE_TTL
            {
                return tid;
            }
            let found: Option<String> = on_db!(&self.control_store.pool, |p| {
                sqlx::query_scalar("SELECT team_id FROM ai_virtual_keys WHERE id = $1 LIMIT 1")
                    .bind(trimmed_key)
                    .fetch_optional(p)
                    .await
                    .ok()
                    .flatten()
            });
            if let Some(tid) = found.filter(|s| !s.is_empty()) {
                self.vk_team_cache
                    .write()
                    .await
                    .insert(trimmed_key.to_owned(), (Instant::now(), tid.clone()));
                return tid;
            }
        }

        let trimmed_team = raw_team.trim();
        if !trimmed_team.is_empty() {
            let cache_key = (org_id.to_owned(), trimmed_team.to_owned());
            if let Some((at, tid)) = self.team_cache.read().await.get(&cache_key).cloned()
                && at.elapsed() < TEAM_CACHE_TTL
            {
                return tid;
            }
            let found: Option<String> = on_db!(&self.control_store.pool, |p| {
                sqlx::query_scalar(
                    "SELECT id FROM teams WHERE org_id = $1 AND (id = $2 OR slug = $2) LIMIT 1",
                )
                .bind(org_id)
                .bind(trimmed_team)
                .fetch_optional(p)
                .await
                .ok()
                .flatten()
            });
            if let Some(tid) = found.filter(|s| !s.is_empty()) {
                self.team_cache
                    .write()
                    .await
                    .insert(cache_key, (Instant::now(), tid.clone()));
                return tid;
            }
            return trimmed_team.to_owned();
        }

        String::new()
    }

    // =========================================================================
    // Ingestion: OTLP/HTTP JSON Traces & Rollups
    // =========================================================================

    pub async fn ingest_otlp_traces_batch(
        &self,
        cluster_id: &str,
        org_id: &str,
        node_id: &str,
        req: OtlpExportTraceRequest,
    ) -> Result<Vec<TraceRecordDto>, ConsoleError> {
        let pricing = self.resolve_pricing(cluster_id).await?;

        struct PreparedSpan {
            dto: TraceRecordDto,
            hooks_json: String,
            attrs_json: String,
            events_json: String,
            ai_usage: Option<AiUsageEventInput>,
            saved_backfill: Option<(String, i64)>,
            security_event: Option<PreparedSecurityEvent>,
            cache_hit: bool,
            failover_count: i64,
            guardrail_blocked: bool,
            guardrail_redacted: bool,
        }

        let mut prepared = Vec::new();
        for rs in req.resource_spans {
            let mut res_attrs = HashMap::new();
            if let Some(res) = rs.resource {
                for kv in res.attributes {
                    res_attrs.insert(kv.key, kv.value);
                }
            }
            let res_revision = res_attrs
                .get("shunt.revision")
                .and_then(OtlpAnyValue::as_str_lossy)
                .unwrap_or_default();

            for ss in rs.scope_spans {
                for span in ss.spans {
                    let mut attrs_map: HashMap<String, OtlpAnyValue> = HashMap::new();
                    let mut attrs_json_obj = serde_json::Map::new();
                    for kv in span.attributes {
                        attrs_json_obj.insert(kv.key.clone(), kv.value.to_json());
                        attrs_map.insert(kv.key, kv.value);
                    }
                    for (rk, rv) in &res_attrs {
                        attrs_json_obj
                            .entry(format!("resource.{rk}"))
                            .or_insert_with(|| rv.to_json());
                    }

                    let raw_start_ns = span.start_time_unix_nano.unwrap_or(0);
                    let raw_end_ns = span.end_time_unix_nano.unwrap_or(raw_start_ns);
                    let duration_us = if raw_start_ns > 0 {
                        (raw_end_ns.saturating_sub(raw_start_ns) / 1_000) as i64
                    } else {
                        0
                    };
                    let now_ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos().min(i64::MAX as u128) as u64)
                        .unwrap_or(0);
                    let ts_nanos = if raw_start_ns > 0 {
                        raw_start_ns
                    } else {
                        now_ns
                    };
                    let start_ns = ts_nanos;
                    let end_ns = if raw_end_ns > 0 { raw_end_ns } else { start_ns };
                    let ts_secs = (ts_nanos / 1_000_000_000) as i64;
                    let ts_sub_ns = (ts_nanos % 1_000_000_000) as u32;
                    let dt = DateTime::from_timestamp(ts_secs, ts_sub_ns).unwrap_or_else(Utc::now);
                    let ts_str = dt.to_rfc3339();
                    let ts_epoch = dt.timestamp();

                    let trace_id = if span.trace_id.trim().is_empty() {
                        new_id("tr")
                    } else {
                        span.trace_id.trim().to_owned()
                    };
                    let span_id = if span.span_id.trim().is_empty() {
                        new_id("sp")
                    } else {
                        span.span_id.trim().to_owned()
                    };
                    let id = format!("{cluster_id}:{trace_id}:{span_id}");

                    let parent_span_id = span
                        .parent_span_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);

                    let request_id = attrs_map
                        .get("shunt.request_id")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let session_id = attrs_map
                        .get("shunt.session_id")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .or_else(|| {
                            attrs_map
                                .get("mcp.session_id")
                                .and_then(OtlpAnyValue::as_str_lossy)
                        })
                        .unwrap_or_default();

                    let method = attrs_map
                        .get("http.request.method")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let path = attrs_map
                        .get("url.path")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .or_else(|| {
                            attrs_map
                                .get("http.target")
                                .and_then(OtlpAnyValue::as_str_lossy)
                        })
                        .unwrap_or_default();
                    let route_id = attrs_map
                        .get("http.route")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let upstream = attrs_map
                        .get("shunt.upstream")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let upstream_endpoint = attrs_map
                        .get("shunt.upstream.endpoint")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let status_code = attrs_map
                        .get("http.response.status_code")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);
                    let ttfb_us = attrs_map
                        .get("shunt.ttfb_us")
                        .and_then(OtlpAnyValue::as_i64)
                        .or_else(|| {
                            attrs_map
                                .get("shunt.ttfb_ms")
                                .and_then(OtlpAnyValue::as_f64)
                                .map(|ms| (ms * 1_000.0).round() as i64)
                        });
                    let ttft_ms = attrs_map
                        .get("shunt.ai.ttft_ms")
                        .and_then(OtlpAnyValue::as_f64)
                        .map(|ms| ms.round() as i64);

                    let revision = attrs_map
                        .get("shunt.revision")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| res_revision.clone());
                    let hook_mask = attrs_map
                        .get("shunt.hook_mask")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let hooks: Vec<TraceHookSpanDto> = attrs_map
                        .get("shunt.hooks")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .and_then(|raw| serde_json::from_str::<Vec<TraceHookSpanDto>>(&raw).ok())
                        .unwrap_or_default();
                    let hooks_json =
                        serde_json::to_string(&hooks).unwrap_or_else(|_| "[]".to_owned());

                    // Redact raw prompt/completion content inside span events before persistence.
                    let mut redacted_events = Vec::with_capacity(span.events.len());
                    let mut event_guardrail_action: Option<String> = None;
                    let mut event_guardrail_findings = 0i64;
                    for ev in &span.events {
                        let mut ev_attrs = serde_json::Map::new();
                        for kv in &ev.attributes {
                            if kv.key == "gen_ai.prompt" || kv.key == "gen_ai.completion" {
                                if let Some(raw_text) = kv.value.as_str_lossy() {
                                    let digest_key = if kv.key == "gen_ai.prompt" {
                                        "gen_ai.prompt_sha256"
                                    } else {
                                        "gen_ai.completion_sha256"
                                    };
                                    ev_attrs.insert(
                                        digest_key.to_owned(),
                                        Value::String(sha256_hex(raw_text.as_bytes())),
                                    );
                                    ev_attrs.insert(
                                        kv.key.clone(),
                                        Value::String("[REDACTED]".to_owned()),
                                    );
                                }
                            } else {
                                ev_attrs.insert(kv.key.clone(), kv.value.to_json());
                            }
                        }
                        if ev.name == "gen_ai.guardrail.decision" {
                            if let Some(act) = ev_attrs
                                .get("gen_ai.guardrail.action")
                                .and_then(Value::as_str)
                            {
                                event_guardrail_action = Some(act.to_owned());
                            }
                            if let Some(cnt) = ev_attrs
                                .get("gen_ai.guardrail.finding_count")
                                .and_then(Value::as_i64)
                            {
                                event_guardrail_findings = event_guardrail_findings.max(cnt);
                            }
                        }
                        redacted_events.push(TraceSpanEventDto {
                            time_unix_nano: ev.time_unix_nano.unwrap_or(0),
                            name: ev.name.clone(),
                            attributes: Value::Object(ev_attrs),
                        });
                    }
                    let events_json =
                        serde_json::to_string(&redacted_events).unwrap_or_else(|_| "[]".to_owned());

                    // AI attributes
                    let gen_ai_op = attrs_map
                        .get("gen_ai.operation.name")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let provider_id = attrs_map
                        .get("gen_ai.provider.name")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let model_req = attrs_map
                        .get("gen_ai.request.model")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let model_resp = attrs_map
                        .get("gen_ai.response.model")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let model = if !model_resp.is_empty() {
                        model_resp.clone()
                    } else {
                        model_req.clone()
                    };
                    let key_id = attrs_map
                        .get("shunt.ai.key_id")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let raw_team = attrs_map
                        .get("shunt.ai.team")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let team_id = self.resolve_team_id(org_id, &key_id, &raw_team).await;
                    let cache_status = attrs_map
                        .get("shunt.ai.cache_status")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let input_tokens = attrs_map
                        .get("gen_ai.usage.input_tokens")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);
                    let output_tokens = attrs_map
                        .get("gen_ai.usage.output_tokens")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);
                    let cached_tokens = attrs_map
                        .get("gen_ai.usage.cache_read.input_tokens")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);
                    let cache_creation_tokens = attrs_map
                        .get("gen_ai.usage.cache_creation.input_tokens")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);
                    let reasoning_tokens = attrs_map
                        .get("gen_ai.usage.reasoning_tokens")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);
                    let failover_count = attrs_map
                        .get("shunt.ai.failovers")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(0);

                    // MCP attributes
                    let mcp_method = attrs_map
                        .get("mcp.method")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let mcp_server = attrs_map
                        .get("mcp.server")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let mcp_tool = attrs_map
                        .get("mcp.tool")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let mcp_outcome = attrs_map
                        .get("mcp.outcome")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let mcp_principal = attrs_map
                        .get("mcp.principal")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let mcp_blocked = attrs_map
                        .get("mcp.guardrail.blocked")
                        .and_then(OtlpAnyValue::as_bool)
                        .unwrap_or(false);
                    let mcp_redacted = attrs_map
                        .get("mcp.guardrail.redacted")
                        .and_then(OtlpAnyValue::as_bool)
                        .unwrap_or(false);

                    let pillar =
                        if !mcp_method.is_empty() || !mcp_server.is_empty() || !mcp_tool.is_empty()
                        {
                            "mcp".to_owned()
                        } else if !gen_ai_op.is_empty()
                            || !provider_id.is_empty()
                            || !model.is_empty()
                            || !key_id.is_empty()
                            || !cache_status.is_empty()
                        {
                            "ai".to_owned()
                        } else {
                            "http".to_owned()
                        };

                    let ai_guardrail_action = attrs_map
                        .get("shunt.ai.guardrail.action")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .or(event_guardrail_action);
                    let ai_guardrail_findings = attrs_map
                        .get("shunt.ai.guardrail.findings")
                        .and_then(OtlpAnyValue::as_i64)
                        .unwrap_or(event_guardrail_findings);

                    let guardrail_action = if let Some(act) = ai_guardrail_action {
                        act
                    } else if mcp_blocked {
                        "block".to_owned()
                    } else if mcp_redacted {
                        "redact".to_owned()
                    } else {
                        String::new()
                    };

                    let guardrail_blocked = guardrail_action == "block" || mcp_blocked;
                    let guardrail_redacted = guardrail_action == "redact" || mcp_redacted;
                    let guardrail_triggered = guardrail_blocked
                        || guardrail_redacted
                        || guardrail_action == "warn"
                        || ai_guardrail_findings > 0;

                    let is_cache_hit =
                        matches!(cache_status.as_str(), "hit" | "semantic_hit" | "coalesced");
                    let explicit_cost_nano = attrs_map
                        .get("shunt.ai.cost_nano_usd")
                        .and_then(OtlpAnyValue::as_i64)
                        .filter(|v| *v >= 0);
                    let explicit_saved_nano = attrs_map
                        .get("shunt.ai.saved_cost_nano_usd")
                        .and_then(OtlpAnyValue::as_i64)
                        .filter(|v| *v >= 0);
                    let saved_cost_nano = explicit_saved_nano
                        .or_else(|| {
                            attrs_map
                                .get("shunt.ai.saved_cost_usd")
                                .and_then(OtlpAnyValue::as_f64)
                                .filter(|v| v.is_finite() && *v > 0.0)
                                .map(usd_to_nano_usd)
                        })
                        .unwrap_or(0);

                    let (cost_nano_usd, saved_cost_nano_usd) = if is_cache_hit {
                        let effective_saved = if saved_cost_nano > 0 {
                            saved_cost_nano
                        } else if pillar == "ai" && (input_tokens > 0 || output_tokens > 0) {
                            let served_model = if !model.is_empty() {
                                model.as_str()
                            } else {
                                model_req.as_str()
                            };
                            pricing
                                .lookup(served_model, model_req.as_str())
                                .map(|mp| {
                                    mp.cost_nano_usd_detailed(
                                        input_tokens.max(0) as u64,
                                        cached_tokens.max(0) as u64,
                                        cache_creation_tokens.max(0) as u64,
                                        output_tokens.max(0) as u64,
                                    ) as i64
                                })
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        (0i64, effective_saved)
                    } else if let Some(explicit_nano) = explicit_cost_nano {
                        (explicit_nano, saved_cost_nano)
                    } else if let Some(explicit_usd) = attrs_map
                        .get("shunt.ai.cost_usd")
                        .and_then(OtlpAnyValue::as_f64)
                        .filter(|v| v.is_finite() && *v > 0.0)
                    {
                        (usd_to_nano_usd(explicit_usd), saved_cost_nano)
                    } else if pillar == "ai" && (input_tokens > 0 || output_tokens > 0) {
                        let served_model = if !model.is_empty() {
                            model.as_str()
                        } else {
                            model_req.as_str()
                        };
                        let nano = pricing
                            .lookup(served_model, model_req.as_str())
                            .map(|mp| {
                                mp.cost_nano_usd_detailed(
                                    input_tokens.max(0) as u64,
                                    cached_tokens.max(0) as u64,
                                    cache_creation_tokens.max(0) as u64,
                                    output_tokens.max(0) as u64,
                                ) as i64
                            })
                            .unwrap_or(0);
                        (nano, saved_cost_nano)
                    } else {
                        (0i64, saved_cost_nano)
                    };

                    let stream_aborted = attrs_map
                        .get("shunt.stream_aborted")
                        .and_then(OtlpAnyValue::as_bool)
                        .unwrap_or(false);
                    let otlp_status_code = span.status.as_ref().and_then(|s| s.code).unwrap_or(0);
                    let error_message = span
                        .status
                        .as_ref()
                        .and_then(|s| s.message.clone())
                        .filter(|s| !s.trim().is_empty());
                    let status_ok = otlp_status_code != 2 && !stream_aborted && status_code < 500;

                    let ip_filter_val = attrs_map
                        .get("security.ip_filter")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let auth_subject = attrs_map
                        .get("auth.subject")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .unwrap_or_default();
                    let end_user = attrs_map
                        .get("shunt.ai.end_user")
                        .and_then(OtlpAnyValue::as_str_lossy)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| auth_subject.clone());

                    let ai_usage_id = if !request_id.is_empty() {
                        format!("aiu:{cluster_id}:{trace_id}:{request_id}")
                    } else {
                        format!("aiu:{cluster_id}:{trace_id}:{span_id}")
                    };

                    let (ai_usage, saved_backfill) = if pillar == "ai" {
                        let eff_cache_status = if cache_status.is_empty() {
                            "miss".to_owned()
                        } else {
                            cache_status.clone()
                        };
                        let eff_guardrail_action = if guardrail_action.is_empty() {
                            "allow".to_owned()
                        } else {
                            guardrail_action.clone()
                        };
                        let mut tags = self.resolve_vk_metadata(&key_id).await;
                        if !revision.is_empty() {
                            tags.insert("revision".to_owned(), revision.clone());
                        }
                        if let Some(cc) = attrs_map
                            .get("shunt.ai.cost_center")
                            .or_else(|| attrs_map.get("cost_center"))
                            .and_then(OtlpAnyValue::as_str_lossy)
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty())
                        {
                            tags.insert("cost_center".to_owned(), cc);
                        }
                        for (k, v) in &attrs_map {
                            if let Some(tag_k) = k
                                .strip_prefix("shunt.tag.")
                                .or_else(|| k.strip_prefix("shunt.ai.tag."))
                                && !tag_k.is_empty()
                                && let Some(tag_v) = v.as_str_lossy()
                                && !tag_v.is_empty()
                            {
                                tags.insert(tag_k.to_owned(), tag_v);
                            }
                        }
                        let backfill = if is_cache_hit && saved_cost_nano_usd > 0 {
                            Some((ai_usage_id.clone(), saved_cost_nano_usd))
                        } else {
                            None
                        };
                        let input = AiUsageEventInput {
                            id: ai_usage_id,
                            ts: ts_str.clone(),
                            org_id: org_id.to_owned(),
                            cluster_id: cluster_id.to_owned(),
                            trace_id: trace_id.clone(),
                            request_id: request_id.clone(),
                            team_id: team_id.clone(),
                            key_id: key_id.clone(),
                            end_user,
                            endpoint_kind: if !gen_ai_op.is_empty() {
                                gen_ai_op.clone()
                            } else {
                                "chat_completions".to_owned()
                            },
                            model_requested: model_req.clone(),
                            model_served: model.clone(),
                            provider_id: provider_id.clone(),
                            status_code: if status_code > 0 { status_code } else { 200 },
                            input_tokens,
                            output_tokens,
                            cached_tokens,
                            reasoning_tokens,
                            cost_nano_usd,
                            saved_cost_nano_usd,
                            ttft_ms,
                            total_ms: duration_us / 1_000,
                            cache_status: eff_cache_status,
                            failover_count,
                            guardrail_action: eff_guardrail_action,
                            tags,
                        };
                        (Some(input), backfill)
                    } else {
                        (None, None)
                    };

                    let sec_req_part = if !request_id.is_empty() {
                        request_id.clone()
                    } else {
                        span_id.clone()
                    };
                    let security_event = if guardrail_triggered
                        || ip_filter_val == "denied"
                        || matches!(status_code, 401 | 403 | 429)
                    {
                        let (category, severity, action, reason_code, detail) =
                            if ip_filter_val == "denied" {
                                (
                                    "ip_filter".to_owned(),
                                    "high".to_owned(),
                                    "block".to_owned(),
                                    "ip_denied".to_owned(),
                                    format!("IP filter denied request on {method} {path}"),
                                )
                            } else if guardrail_triggered {
                                let sev = if guardrail_blocked { "high" } else { "warn" };
                                let cat = if pillar == "mcp" {
                                    "mcp_guardrails"
                                } else {
                                    "ai_guardrails"
                                };
                                (
                                    cat.to_owned(),
                                    sev.to_owned(),
                                    guardrail_action.clone(),
                                    "guardrail".to_owned(),
                                    format!(
                                        "Guardrail action `{}` on {method} {path}",
                                        guardrail_action
                                    ),
                                )
                            } else if status_code == 429 {
                                (
                                    "rate_limit".to_owned(),
                                    "warn".to_owned(),
                                    "throttle".to_owned(),
                                    "http_429".to_owned(),
                                    format!("HTTP 429 rate limited on {method} {path}"),
                                )
                            } else {
                                (
                                    "auth_denied".to_owned(),
                                    "high".to_owned(),
                                    "deny".to_owned(),
                                    format!("http_{status_code}"),
                                    format!("HTTP {status_code} access denied on {method} {path}"),
                                )
                            };

                        let principal = if !mcp_principal.is_empty() {
                            mcp_principal.clone()
                        } else if !auth_subject.is_empty() {
                            auth_subject.clone()
                        } else {
                            key_id.clone()
                        };

                        Some(PreparedSecurityEvent {
                            id: format!("sec:{cluster_id}:{trace_id}:{sec_req_part}"),
                            cluster_id: cluster_id.to_owned(),
                            org_id: org_id.to_owned(),
                            node_id: node_id.to_owned(),
                            ts: ts_str.clone(),
                            ts_epoch,
                            source: "otel-trace".to_owned(),
                            pillar: pillar.clone(),
                            category,
                            severity,
                            action,
                            principal_id: principal,
                            team_id: team_id.clone(),
                            key_id: key_id.clone(),
                            session_id: session_id.clone(),
                            trace_id: trace_id.clone(),
                            request_id: request_id.clone(),
                            route_id: route_id.clone(),
                            model: model.clone(),
                            provider_id: provider_id.clone(),
                            mcp_server: mcp_server.clone(),
                            mcp_tool: mcp_tool.clone(),
                            status_code,
                            redactions_applied: if guardrail_redacted { 1 } else { 0 },
                            reason_code,
                            detail,
                            metadata_json: json!({
                                "span_id": span_id,
                                "mcp_outcome": mcp_outcome,
                            })
                            .to_string(),
                        })
                    } else {
                        None
                    };

                    let attrs_val = Value::Object(attrs_json_obj);
                    let attrs_json =
                        serde_json::to_string(&attrs_val).unwrap_or_else(|_| "{}".to_owned());

                    let dto = TraceRecordDto {
                        id,
                        cluster_id: cluster_id.to_owned(),
                        org_id: org_id.to_owned(),
                        node_id: node_id.to_owned(),
                        trace_id,
                        span_id,
                        parent_span_id,
                        session_id: non_empty_opt(&session_id),
                        request_id: non_empty_opt(&request_id),
                        span_name: span.name,
                        span_kind: span.kind,
                        ts: ts_str,
                        ts_epoch,
                        start_time_ns: start_ns as i64,
                        end_time_ns: end_ns as i64,
                        pillar,
                        method,
                        path,
                        route_id: non_empty_opt(&route_id),
                        upstream: non_empty_opt(&upstream),
                        upstream_endpoint: non_empty_opt(&upstream_endpoint),
                        status_code,
                        duration_us,
                        ttfb_us,
                        ttft_ms,
                        key_id: non_empty_opt(&key_id),
                        team_id: non_empty_opt(&team_id),
                        model: non_empty_opt(&model),
                        provider_id: non_empty_opt(&provider_id),
                        mcp_server: non_empty_opt(&mcp_server),
                        mcp_tool: non_empty_opt(&mcp_tool),
                        mcp_method: non_empty_opt(&mcp_method),
                        mcp_outcome: non_empty_opt(&mcp_outcome),
                        guardrail_action: non_empty_opt(&guardrail_action),
                        guardrail_triggered,
                        cache_status: non_empty_opt(&cache_status),
                        cost_nano_usd,
                        saved_cost_nano_usd,
                        input_tokens,
                        output_tokens,
                        cached_tokens,
                        revision: non_empty_opt(&revision),
                        hook_mask: non_empty_opt(&hook_mask),
                        hooks,
                        attributes: attrs_val,
                        events: redacted_events,
                        status_ok,
                        error_message,
                    };

                    prepared.push(PreparedSpan {
                        dto,
                        hooks_json,
                        attrs_json,
                        events_json,
                        ai_usage,
                        saved_backfill,
                        security_event,
                        cache_hit: is_cache_hit,
                        failover_count,
                        guardrail_blocked,
                        guardrail_redacted,
                    });
                }
            }
        }

        if prepared.is_empty() {
            return Ok(Vec::new());
        }

        let mut newly_inserted = Vec::new();
        let mut rollup_1m: BTreeMap<RollupKey, RollupDelta> = BTreeMap::new();
        let mut rollup_1h: BTreeMap<RollupKey, RollupDelta> = BTreeMap::new();
        let mut rollup_1d: BTreeMap<RollupKey, RollupDelta> = BTreeMap::new();
        let mut ai_events = Vec::new();
        let mut saved_backfills = Vec::new();

        let mut wtx = self.begin_write_tx().await?;
        let db_kind = self.db_kind;
        on_tx!(&mut wtx, |tx| {
            let mut next_ingest_seq = if db_kind == DbKind::Sqlite {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COALESCE(MAX(ingest_seq), 0) FROM trace_records",
                )
                .fetch_one(&mut **tx)
                .await?
            } else {
                0
            };
            let insert_sql = if db_kind == DbKind::Postgres {
                "INSERT INTO trace_records
                 (id, cluster_id, org_id, node_id, trace_id, span_id, parent_span_id,
                  session_id, request_id, span_name, span_kind, ts, ts_epoch, start_time_ns,
                  end_time_ns, pillar, method, path, route_id, upstream, upstream_endpoint,
                  status_code, duration_us, ttfb_us, ttft_ms, key_id, team_id, model,
                  provider_id, mcp_server, mcp_tool, mcp_method, mcp_outcome,
                  guardrail_action, guardrail_triggered, cache_status, cost_nano_usd,
                  saved_cost_nano_usd, input_tokens, output_tokens, cached_tokens, revision,
                  hook_mask, hooks_json, attributes_json, events_json, status_ok, error_message,
                  ingest_seq)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                         $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28,
                         $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40, $41,
                         $42, $43, $44, $45, $46, $47, $48, nextval('trace_records_ingest_seq_seq'))
                 ON CONFLICT (id) DO NOTHING"
            } else {
                "INSERT INTO trace_records
                 (id, cluster_id, org_id, node_id, trace_id, span_id, parent_span_id,
                  session_id, request_id, span_name, span_kind, ts, ts_epoch, start_time_ns,
                  end_time_ns, pillar, method, path, route_id, upstream, upstream_endpoint,
                  status_code, duration_us, ttfb_us, ttft_ms, key_id, team_id, model,
                  provider_id, mcp_server, mcp_tool, mcp_method, mcp_outcome,
                  guardrail_action, guardrail_triggered, cache_status, cost_nano_usd,
                  saved_cost_nano_usd, input_tokens, output_tokens, cached_tokens, revision,
                  hook_mask, hooks_json, attributes_json, events_json, status_ok, error_message,
                  ingest_seq)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                         $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28,
                         $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40, $41,
                         $42, $43, $44, $45, $46, $47, $48, $49)
                 ON CONFLICT (id) DO NOTHING"
            };

            for item in &prepared {
                let d = &item.dto;
                let mut q = sqlx::query(insert_sql)
                    .bind(&d.id)
                    .bind(&d.cluster_id)
                    .bind(&d.org_id)
                    .bind(&d.node_id)
                    .bind(&d.trace_id)
                    .bind(&d.span_id)
                    .bind(d.parent_span_id.as_deref().unwrap_or(""))
                    .bind(d.session_id.as_deref().unwrap_or(""))
                    .bind(d.request_id.as_deref().unwrap_or(""))
                    .bind(&d.span_name)
                    .bind(d.span_kind)
                    .bind(&d.ts)
                    .bind(d.ts_epoch)
                    .bind(d.start_time_ns)
                    .bind(d.end_time_ns)
                    .bind(&d.pillar)
                    .bind(&d.method)
                    .bind(&d.path)
                    .bind(d.route_id.as_deref().unwrap_or(""))
                    .bind(d.upstream.as_deref().unwrap_or(""))
                    .bind(d.upstream_endpoint.as_deref().unwrap_or(""))
                    .bind(d.status_code)
                    .bind(d.duration_us)
                    .bind(d.ttfb_us)
                    .bind(d.ttft_ms)
                    .bind(d.key_id.as_deref().unwrap_or(""))
                    .bind(d.team_id.as_deref().unwrap_or(""))
                    .bind(d.model.as_deref().unwrap_or(""))
                    .bind(d.provider_id.as_deref().unwrap_or(""))
                    .bind(d.mcp_server.as_deref().unwrap_or(""))
                    .bind(d.mcp_tool.as_deref().unwrap_or(""))
                    .bind(d.mcp_method.as_deref().unwrap_or(""))
                    .bind(d.mcp_outcome.as_deref().unwrap_or(""))
                    .bind(d.guardrail_action.as_deref().unwrap_or(""))
                    .bind(if d.guardrail_triggered { 1i64 } else { 0i64 })
                    .bind(d.cache_status.as_deref().unwrap_or(""))
                    .bind(d.cost_nano_usd)
                    .bind(d.saved_cost_nano_usd)
                    .bind(d.input_tokens)
                    .bind(d.output_tokens)
                    .bind(d.cached_tokens)
                    .bind(d.revision.as_deref().unwrap_or(""))
                    .bind(d.hook_mask.as_deref().unwrap_or(""))
                    .bind(&item.hooks_json)
                    .bind(&item.attrs_json)
                    .bind(&item.events_json)
                    .bind(if d.status_ok { 1i64 } else { 0i64 })
                    .bind(d.error_message.as_deref().unwrap_or(""));
                if db_kind == DbKind::Sqlite {
                    next_ingest_seq += 1;
                    q = q.bind(next_ingest_seq);
                }
                let rows = q.execute(&mut **tx).await?.rows_affected();

                if rows == 0 {
                    continue;
                }

                newly_inserted.push(d.clone());
                if let Some(ref aiu) = item.ai_usage {
                    ai_events.push(aiu.clone());
                }
                if let Some(ref bf) = item.saved_backfill {
                    saved_backfills.push(bf.clone());
                }
                if let Some(ref sec) = item.security_event {
                    upsert_security_event_tx(tx, sec, false).await?;
                }

                let mut span_delta = RollupDelta {
                    request_count: 1,
                    ..Default::default()
                };
                if (400..500).contains(&d.status_code) {
                    span_delta.error_4xx_count = 1;
                } else if d.status_code >= 500 || !d.status_ok {
                    span_delta.error_5xx_count = 1;
                }
                span_delta.total_duration_us = d.duration_us.max(0);
                span_delta.max_duration_us = d.duration_us.max(0);
                if let Some(ttfb) = d.ttfb_us {
                    span_delta.total_ttfb_us = ttfb.max(0);
                    span_delta.ttfb_count = 1;
                }
                if let Some(ttft) = d.ttft_ms {
                    span_delta.total_ttft_ms = ttft.max(0);
                    span_delta.ttft_count = 1;
                    let b = hist_bucket_idx(ttft.max(0), &TTFT_HIST_BOUNDS_MS);
                    span_delta.ttft_hist[b] = 1;
                }
                let lat_b = hist_bucket_idx(d.duration_us.max(0), &LATENCY_HIST_BOUNDS_US);
                span_delta.latency_hist[lat_b] = 1;
                span_delta.input_tokens = d.input_tokens.max(0);
                span_delta.output_tokens = d.output_tokens.max(0);
                span_delta.cached_tokens = d.cached_tokens.max(0);
                span_delta.cost_nano_usd = d.cost_nano_usd.max(0);
                span_delta.saved_cost_nano_usd = d.saved_cost_nano_usd.max(0);
                if item.cache_hit {
                    span_delta.cache_hits = 1;
                }
                span_delta.failover_count = item.failover_count.max(0);
                if item.guardrail_blocked {
                    span_delta.guardrail_blocks = 1;
                }
                if item.guardrail_redacted {
                    span_delta.guardrail_redactions = 1;
                }
                if d.pillar == "mcp"
                    && (d.mcp_method.as_deref() == Some("tools/call") || d.mcp_tool.is_some())
                {
                    span_delta.mcp_tool_calls = 1;
                    let is_err = d.status_code >= 400
                        || matches!(
                            d.mcp_outcome.as_deref(),
                            Some(
                                "blocked"
                                    | "denied"
                                    | "loop_broken"
                                    | "rate_limited"
                                    | "upstream_error"
                                    | "jsonrpc_error"
                                    | "tool_error"
                            )
                        );
                    if is_err {
                        span_delta.mcp_tool_errors = 1;
                    }
                }

                let dim = RollupDims {
                    cluster_id: d.cluster_id.clone(),
                    org_id: d.org_id.clone(),
                    pillar: d.pillar.clone(),
                    route_id: d.route_id.clone().unwrap_or_default(),
                    model: d.model.clone().unwrap_or_default(),
                    provider_id: d.provider_id.clone().unwrap_or_default(),
                    mcp_server: d.mcp_server.clone().unwrap_or_default(),
                    mcp_tool: d.mcp_tool.clone().unwrap_or_default(),
                };

                let m_epoch = d.ts_epoch - d.ts_epoch.rem_euclid(60);
                let h_epoch = d.ts_epoch - d.ts_epoch.rem_euclid(3600);
                let d_epoch = d.ts_epoch - d.ts_epoch.rem_euclid(86_400);

                rollup_1m
                    .entry(RollupKey::from_epoch(
                        m_epoch,
                        "%Y-%m-%dT%H:%M:00Z",
                        dim.clone(),
                    ))
                    .or_default()
                    .add_assign(&span_delta);
                rollup_1h
                    .entry(RollupKey::from_epoch(
                        h_epoch,
                        "%Y-%m-%dT%H:00:00Z",
                        dim.clone(),
                    ))
                    .or_default()
                    .add_assign(&span_delta);
                rollup_1d
                    .entry(RollupKey::from_epoch(d_epoch, "%Y-%m-%dT00:00:00Z", dim))
                    .or_default()
                    .add_assign(&span_delta);
            }
        });

        apply_rollup_deltas_tx(&mut wtx, db_kind, "metrics_rollups_1m", &rollup_1m).await?;
        apply_rollup_deltas_tx(&mut wtx, db_kind, "metrics_rollups_1h", &rollup_1h).await?;
        apply_rollup_deltas_tx(&mut wtx, db_kind, "metrics_rollups_1d", &rollup_1d).await?;
        wtx.commit().await?;

        if !ai_events.is_empty() {
            self.control_store
                .ingest_ai_usage_events(&ai_events)
                .await?;
        }
        if !saved_backfills.is_empty() {
            self.control_store
                .backfill_ai_usage_saved_cost(&saved_backfills)
                .await?;
        }

        Ok(newly_inserted)
    }

    // =========================================================================
    // Ingestion: /ingest/v1/audit (ai-audit & mcp-telemetry)
    // =========================================================================

    pub async fn ingest_audit_events_batch(
        &self,
        cluster_id: &str,
        org_id: &str,
        node_id: &str,
        envelope: AuditIngestEnvelope,
    ) -> Result<usize, ConsoleError> {
        let pricing = self.resolve_pricing(cluster_id).await?;
        let mut security_events: Vec<(PreparedSecurityEvent, bool)> = Vec::new();
        let mut ai_events: Vec<AiUsageEventInput> = Vec::new();
        let mut loop_breaker_incidents: Vec<RecordMcpIncidentInput> = Vec::new();
        let mut processed_count = 0usize;

        match envelope {
            AuditIngestEnvelope::McpEvents { events } => {
                for ev in events {
                    processed_count += 1;
                    let ts_epoch = (ev.timestamp_unix_ms / 1_000) as i64;
                    let ts_sub_ns = ((ev.timestamp_unix_ms % 1_000) * 1_000_000) as u32;
                    let ts_str = DateTime::from_timestamp(ts_epoch, ts_sub_ns)
                        .unwrap_or_else(Utc::now)
                        .to_rfc3339();
                    let trace_id = ev
                        .trace_id
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or_default()
                        .to_owned();
                    let req_id_str = ev.request_id.to_string();
                    let sec_id = if !trace_id.is_empty() {
                        format!("sec:{cluster_id}:{trace_id}:{req_id_str}")
                    } else {
                        format!(
                            "sec:{cluster_id}:mcp:{node_id}:{}:{req_id_str}",
                            ev.timestamp_unix_ms
                        )
                    };
                    let team_id = self
                        .resolve_team_id(org_id, "", ev.team.as_deref().unwrap_or_default())
                        .await;
                    let is_security_or_error = ev.category != "mcp_call"
                        || ev.mcp_outcome != "ok"
                        || ev.guardrail_blocked
                        || ev.guardrail_redacted
                        || ev.status >= 400
                        || ev.loop_break_repeats.is_some()
                        || ev.kill_switch_scope.is_some();

                    if is_security_or_error {
                        let action = if ev.kill_switch_scope.is_some() {
                            "kill_switch".to_owned()
                        } else if ev.loop_break_repeats.is_some() {
                            "loop_break".to_owned()
                        } else if ev.guardrail_blocked {
                            "block".to_owned()
                        } else if ev.guardrail_redacted {
                            "redact".to_owned()
                        } else {
                            ev.mcp_outcome.clone()
                        };
                        let metadata = json!({
                            "mcp_method": ev.mcp_method,
                            "mcp_outcome": ev.mcp_outcome,
                            "args_sha256": ev.args_sha256,
                            "guardrail_blocked": ev.guardrail_blocked,
                            "guardrail_redacted": ev.guardrail_redacted,
                            "guardrail_findings": ev.guardrail_findings.iter().map(|f| json!({
                                "direction": f.direction,
                                "detector": f.detector,
                                "action": f.action,
                                "detail": f.detail,
                            })).collect::<Vec<_>>(),
                            "loop_break_repeats": ev.loop_break_repeats,
                            "kill_switch_scope": ev.kill_switch_scope,
                            "kill_switch_rule_id": ev.kill_switch_rule_id,
                            "duration_ms": ev.duration_ms,
                        });
                        let detail = ev.detail.clone().unwrap_or_else(|| {
                            format!(
                                "MCP {} on server `{}` ({})",
                                ev.mcp_method, ev.mcp_server, ev.mcp_outcome
                            )
                        });
                        let reason_code = ev.reason_code.clone().unwrap_or_else(|| {
                            if ev.loop_break_repeats.is_some() {
                                "loop_breaker".to_owned()
                            } else {
                                ev.mcp_outcome.clone()
                            }
                        });
                        security_events.push((
                            PreparedSecurityEvent {
                                id: sec_id,
                                cluster_id: cluster_id.to_owned(),
                                org_id: org_id.to_owned(),
                                node_id: node_id.to_owned(),
                                ts: ts_str,
                                ts_epoch,
                                source: ev.source.clone(),
                                pillar: "mcp".to_owned(),
                                category: ev.category.clone(),
                                severity: ev.severity.clone(),
                                action,
                                principal_id: ev.principal_id.clone().unwrap_or_default(),
                                team_id,
                                key_id: String::new(),
                                session_id: ev.mcp_session_id.clone().unwrap_or_default(),
                                trace_id,
                                request_id: req_id_str,
                                route_id: ev.route_id.clone().unwrap_or_default(),
                                model: String::new(),
                                provider_id: String::new(),
                                mcp_server: ev.mcp_server.clone(),
                                mcp_tool: ev.mcp_tool.clone().unwrap_or_default(),
                                status_code: ev.status as i64,
                                redactions_applied: if ev.guardrail_redacted { 1 } else { 0 },
                                reason_code,
                                detail,
                                metadata_json: metadata.to_string(),
                            },
                            true, // overwrite/enrich any earlier OTLP-synthesized security row
                        ));
                    }

                    if let Some(repeats) = ev.loop_break_repeats {
                        loop_breaker_incidents.push(RecordMcpIncidentInput {
                            node_id: Some(node_id.to_owned()),
                            kind: "loop_breaker".to_owned(),
                            severity: match ev.severity.as_str() {
                                "critical" | "high" | "medium" | "low" => ev.severity.clone(),
                                _ => "high".to_owned(),
                            },
                            principal_id: ev.principal_id.clone(),
                            session_id: ev.mcp_session_id.clone(),
                            server_name: Some(ev.mcp_server.clone()),
                            tool_name: ev.mcp_tool.clone(),
                            detail: ev.detail.clone().unwrap_or_else(|| {
                                format!("MCP loop-breaker triggered after {repeats} repeats")
                            }),
                            metadata: json!({
                                "loop_break_repeats": repeats,
                                "reason_code": ev.reason_code,
                                "trace_id": ev.trace_id,
                            }),
                        });
                    }
                }
            }
            AuditIngestEnvelope::AiRecords { records } => {
                for rec in records {
                    processed_count += 1;
                    let ts_epoch = (rec.timestamp_unix_ms / 1_000) as i64;
                    let ts_sub_ns = ((rec.timestamp_unix_ms % 1_000) * 1_000_000) as u32;
                    let ts_str = DateTime::from_timestamp(ts_epoch, ts_sub_ns)
                        .unwrap_or_else(Utc::now)
                        .to_rfc3339();
                    let trace_id = rec
                        .trace_id
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or_default()
                        .to_owned();
                    let req_id_str = rec.request_id.to_string();
                    let key_id = rec.key_id.clone().unwrap_or_default();
                    let team_id = self
                        .resolve_team_id(org_id, &key_id, rec.team.as_deref().unwrap_or_default())
                        .await;
                    let model_req = rec.requested_model.clone().unwrap_or_default();
                    let model_served = rec
                        .served_model
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| model_req.clone());
                    let provider_id = rec.provider.clone().unwrap_or_default();
                    let cache_status = rec
                        .cache_status
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "miss".to_owned());
                    let is_cache_hit =
                        matches!(cache_status.as_str(), "hit" | "semantic_hit" | "coalesced");
                    let in_tok = rec.prompt_tokens.unwrap_or(0) as i64;
                    let out_tok = rec.completion_tokens.unwrap_or(0) as i64;
                    let cached_tok = rec.cached_prompt_tokens.unwrap_or(0) as i64;
                    let reasoning_tok = rec.reasoning_tokens.unwrap_or(0) as i64;

                    let cost_nano_usd = if is_cache_hit {
                        0
                    } else if in_tok > 0 || out_tok > 0 {
                        let served_model = if !model_served.is_empty() {
                            model_served.as_str()
                        } else {
                            model_req.as_str()
                        };
                        pricing
                            .lookup(served_model, model_req.as_str())
                            .map(|mp| {
                                mp.cost_nano_usd_detailed(
                                    in_tok.max(0) as u64,
                                    cached_tok.max(0) as u64,
                                    0,
                                    out_tok.max(0) as u64,
                                ) as i64
                            })
                            .unwrap_or(0)
                    } else {
                        0
                    };

                    let aiu_id = if !trace_id.is_empty() {
                        format!("aiu:{cluster_id}:{trace_id}:{req_id_str}")
                    } else {
                        format!(
                            "aiu:{cluster_id}:{node_id}:req:{req_id_str}:{}",
                            rec.timestamp_unix_ms
                        )
                    };
                    let guardrail_action = rec
                        .guardrail_action
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "allow".to_owned());

                    let mut tags = self.resolve_vk_metadata(&key_id).await;
                    if let Some(ref ep) = rec.endpoint {
                        tags.insert("endpoint".to_owned(), ep.clone());
                    }

                    ai_events.push(AiUsageEventInput {
                        id: aiu_id,
                        ts: ts_str.clone(),
                        org_id: org_id.to_owned(),
                        cluster_id: cluster_id.to_owned(),
                        trace_id: trace_id.clone(),
                        request_id: req_id_str.clone(),
                        team_id: team_id.clone(),
                        key_id: key_id.clone(),
                        end_user: String::new(),
                        endpoint_kind: rec
                            .endpoint
                            .clone()
                            .unwrap_or_else(|| "chat_completions".to_owned()),
                        model_requested: model_req,
                        model_served: model_served.clone(),
                        provider_id: provider_id.clone(),
                        status_code: rec.status.unwrap_or(200) as i64,
                        input_tokens: in_tok,
                        output_tokens: out_tok,
                        cached_tokens: cached_tok,
                        reasoning_tokens: reasoning_tok,
                        cost_nano_usd,
                        saved_cost_nano_usd: 0,
                        ttft_ms: rec.ttft_ms.map(|v| v as i64),
                        total_ms: rec.duration_ms as i64,
                        cache_status,
                        failover_count: 0,
                        guardrail_action: guardrail_action.clone(),
                        tags,
                    });

                    let status_code = rec.status.unwrap_or(200) as i64;
                    let is_guardrail_event =
                        matches!(guardrail_action.as_str(), "block" | "redact" | "warn")
                            || rec.redactions_applied > 0
                            || !rec.guardrail_rules.is_empty();
                    let is_sec_event = is_guardrail_event
                        || matches!(status_code, 401 | 403 | 429)
                        || status_code >= 500
                        || rec.aborted_mid_stream
                        || rec.error.is_some();

                    if is_sec_event {
                        let prompt_sha256 = rec.prompt.as_deref().map(|p| sha256_hex(p.as_bytes()));
                        let completion_sha256 =
                            rec.completion.as_deref().map(|c| sha256_hex(c.as_bytes()));
                        // Privacy-by-default: NEVER store raw prompt or completion text in security_audit_events!
                        let metadata = json!({
                            "endpoint": rec.endpoint,
                            "stream": rec.stream,
                            "guardrail_rules": rec.guardrail_rules,
                            "redactions_applied": rec.redactions_applied,
                            "aborted_mid_stream": rec.aborted_mid_stream,
                            "error": rec.error,
                            "prompt_sha256": prompt_sha256,
                            "completion_sha256": completion_sha256,
                            "prompt_len": rec.prompt.as_deref().map(str::len),
                            "completion_len": rec.completion.as_deref().map(str::len),
                        });
                        let (category, severity) = if is_guardrail_event {
                            let sev = if guardrail_action == "block" {
                                "high"
                            } else {
                                "warn"
                            };
                            ("ai_guardrails".to_owned(), sev.to_owned())
                        } else if status_code == 429 {
                            ("rate_limit".to_owned(), "warn".to_owned())
                        } else if matches!(status_code, 401 | 403) {
                            ("auth_denied".to_owned(), "high".to_owned())
                        } else {
                            ("ai_error".to_owned(), "warn".to_owned())
                        };
                        let detail = rec.error.clone().unwrap_or_else(|| {
                            format!(
                                "AI audit event `{guardrail_action}` (redactions={}, status={status_code})",
                                rec.redactions_applied
                            )
                        });
                        let sec_id = if !trace_id.is_empty() {
                            format!("sec:{cluster_id}:{trace_id}:{req_id_str}")
                        } else {
                            format!(
                                "sec:{cluster_id}:ai:{node_id}:{}:{req_id_str}",
                                rec.timestamp_unix_ms
                            )
                        };

                        security_events.push((
                            PreparedSecurityEvent {
                                id: sec_id,
                                cluster_id: cluster_id.to_owned(),
                                org_id: org_id.to_owned(),
                                node_id: node_id.to_owned(),
                                ts: ts_str,
                                ts_epoch,
                                source: "ai-audit".to_owned(),
                                pillar: "ai".to_owned(),
                                category,
                                severity,
                                action: guardrail_action,
                                principal_id: key_id.clone(),
                                team_id,
                                key_id,
                                session_id: String::new(),
                                trace_id,
                                request_id: req_id_str,
                                route_id: rec.route_id.clone().unwrap_or_default(),
                                model: model_served,
                                provider_id,
                                mcp_server: String::new(),
                                mcp_tool: String::new(),
                                status_code,
                                redactions_applied: rec.redactions_applied as i64,
                                reason_code: if is_guardrail_event {
                                    "guardrail".to_owned()
                                } else {
                                    format!("http_{status_code}")
                                },
                                detail,
                                metadata_json: metadata.to_string(),
                            },
                            true,
                        ));
                    }
                }
            }
        }

        if !security_events.is_empty() {
            let mut wtx = self.begin_write_tx().await?;
            on_tx!(&mut wtx, |tx| {
                for (sec, overwrite) in &security_events {
                    upsert_security_event_tx(tx, sec, *overwrite).await?;
                }
            });
            wtx.commit().await?;
        }

        if !ai_events.is_empty() {
            self.control_store
                .ingest_ai_usage_events(&ai_events)
                .await?;
        }

        for inc in loop_breaker_incidents {
            let _ = self
                .control_store
                .ensure_loop_breaker_incident(cluster_id, inc)
                .await;
        }

        Ok(processed_count)
    }

    // =========================================================================
    // Queries: Trace Explorer, Cross-Pillar Correlation & Security Audit
    // =========================================================================

    pub async fn search_traces(
        &self,
        filter: &TraceSearchFilter,
    ) -> Result<TraceSearchPage, ConsoleError> {
        let limit = filter.limit.clamp(1, 200);
        let mut clauses = vec!["cluster_id = $1".to_owned()];
        let mut binds: Vec<BindVal> = vec![BindVal::Text(filter.cluster_id.clone())];
        let mut idx = 2usize;

        if !append_trace_search_clauses(filter, &mut clauses, &mut binds, &mut idx) {
            return Ok(TraceSearchPage {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        if let Some(ref raw_cur) = filter.cursor {
            let (c_ts, c_id) = decode_cursor(raw_cur)?;
            let ts_ph = idx;
            let id_ph = idx + 1;
            clauses.push(format!(
                "(ts_epoch < ${ts_ph} OR (ts_epoch = ${ts_ph} AND id < ${id_ph}))"
            ));
            binds.push(BindVal::Int(c_ts));
            binds.push(BindVal::Text(c_id));
            idx += 2;
        }

        let fetch_limit = limit + 1;
        let sql = format!(
            "SELECT id, cluster_id, org_id, node_id, trace_id, span_id, parent_span_id,
                    session_id, request_id, span_name, span_kind, ts, ts_epoch, start_time_ns,
                    end_time_ns, pillar, method, path, route_id, upstream, upstream_endpoint,
                    status_code, duration_us, ttfb_us, ttft_ms, key_id, team_id, model,
                    provider_id, mcp_server, mcp_tool, mcp_method, mcp_outcome,
                    guardrail_action, guardrail_triggered, cache_status, cost_nano_usd,
                    saved_cost_nano_usd, input_tokens, output_tokens, cached_tokens, revision,
                    hook_mask, hooks_json, attributes_json, events_json, status_ok, error_message
             FROM trace_records
             WHERE {}
             ORDER BY ts_epoch DESC, id DESC
             LIMIT ${idx}",
            clauses.join(" AND ")
        );
        binds.push(BindVal::Int(fetch_limit));

        let mut items: Vec<TraceRecordDto> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter().map(row_to_trace_dto).collect()
        });

        let next_cursor = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items
                .last()
                .map(|last| encode_cursor(last.ts_epoch, &last.id))
        } else {
            None
        };

        Ok(TraceSearchPage { items, next_cursor })
    }

    pub async fn list_traces_after_id(
        &self,
        filter: &TraceSearchFilter,
        after_id: &str,
        limit: i64,
    ) -> Result<Vec<TraceRecordDto>, ConsoleError> {
        let anchor: Option<(i64, i64, i64, String)> = on_db!(&self.pool, |p| {
            sqlx::query_as(
                "SELECT ingest_seq, ts_epoch, start_time_ns, id
                 FROM trace_records
                 WHERE cluster_id = $1 AND id = $2
                 LIMIT 1",
            )
            .bind(&filter.cluster_id)
            .bind(after_id)
            .fetch_optional(p)
            .await?
        });
        let Some((anchor_seq, anchor_ts, anchor_start, anchor_id)) = anchor else {
            return Ok(Vec::new());
        };
        let lim = limit.clamp(1, 500);
        let mut clauses = vec!["cluster_id = $1".to_owned()];
        let mut binds: Vec<BindVal> = vec![BindVal::Text(filter.cluster_id.clone())];
        let mut idx = 2usize;
        if !append_trace_search_clauses(filter, &mut clauses, &mut binds, &mut idx) {
            return Ok(Vec::new());
        }
        let order_by = if anchor_seq > 0 {
            clauses.push(format!("ingest_seq > ${idx}"));
            binds.push(BindVal::Int(anchor_seq));
            idx += 1;
            "ingest_seq ASC, id ASC"
        } else {
            let ts_ph = idx;
            let st_ph = idx + 1;
            let id_ph = idx + 2;
            clauses.push(format!(
                "(ingest_seq > 0 OR ts_epoch > ${ts_ph} OR (ts_epoch = ${ts_ph} AND (start_time_ns > ${st_ph} OR (start_time_ns = ${st_ph} AND id > ${id_ph}))))"
            ));
            binds.push(BindVal::Int(anchor_ts));
            binds.push(BindVal::Int(anchor_start));
            binds.push(BindVal::Text(anchor_id));
            idx += 3;
            "ingest_seq ASC, ts_epoch ASC, start_time_ns ASC, id ASC"
        };
        let sql = format!(
            "SELECT id, cluster_id, org_id, node_id, trace_id, span_id, parent_span_id,
                    session_id, request_id, span_name, span_kind, ts, ts_epoch, start_time_ns,
                    end_time_ns, pillar, method, path, route_id, upstream, upstream_endpoint,
                    status_code, duration_us, ttfb_us, ttft_ms, key_id, team_id, model,
                    provider_id, mcp_server, mcp_tool, mcp_method, mcp_outcome,
                    guardrail_action, guardrail_triggered, cache_status, cost_nano_usd,
                    saved_cost_nano_usd, input_tokens, output_tokens, cached_tokens, revision,
                    hook_mask, hooks_json, attributes_json, events_json, status_ok, error_message
             FROM trace_records
             WHERE {}
             ORDER BY {order_by}
             LIMIT ${idx}",
            clauses.join(" AND ")
        );
        binds.push(BindVal::Int(lim));

        let items: Vec<TraceRecordDto> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter().map(row_to_trace_dto).collect()
        });
        Ok(items)
    }

    pub async fn get_trace_correlation(
        &self,
        cluster_id: &str,
        trace_id: &str,
        include_session: bool,
        developer_scope: Option<(&[String], &[String])>,
    ) -> Result<TraceCorrelationResponse, ConsoleError> {
        let mut spans: Vec<TraceRecordDto> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, cluster_id, org_id, node_id, trace_id, span_id, parent_span_id,
                        session_id, request_id, span_name, span_kind, ts, ts_epoch, start_time_ns,
                        end_time_ns, pillar, method, path, route_id, upstream, upstream_endpoint,
                        status_code, duration_us, ttfb_us, ttft_ms, key_id, team_id, model,
                        provider_id, mcp_server, mcp_tool, mcp_method, mcp_outcome,
                        guardrail_action, guardrail_triggered, cache_status, cost_nano_usd,
                        saved_cost_nano_usd, input_tokens, output_tokens, cached_tokens, revision,
                        hook_mask, hooks_json, attributes_json, events_json, status_ok, error_message
                 FROM trace_records
                 WHERE cluster_id = $1 AND trace_id = $2
                 ORDER BY start_time_ns ASC, ts_epoch ASC, id ASC",
            )
            .bind(cluster_id)
            .bind(trace_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_trace_dto).collect()
        });

        if spans.is_empty() {
            return Err(ConsoleError::NotFound(format!(
                "trace `{trace_id}` not found in cluster `{cluster_id}`"
            )));
        }

        let dev_sets: Option<(HashSet<&str>, HashSet<&str>)> =
            developer_scope.map(|(tids, kids)| {
                (
                    tids.iter().map(String::as_str).collect(),
                    kids.iter().map(String::as_str).collect(),
                )
            });

        if let Some((ref tids_set, ref kids_set)) = dev_sets {
            let allowed = spans
                .iter()
                .any(|s| trace_matches_dev_scope(tids_set, kids_set, s));
            if !allowed {
                return Err(ConsoleError::Forbidden(
                    "Developer cannot access trace outside assigned team or owned virtual keys"
                        .to_owned(),
                ));
            }
            spans.retain(|s| trace_matches_dev_scope(tids_set, kids_set, s));
        }

        let mut session_ids_set: HashSet<String> = HashSet::new();
        for s in &spans {
            if let Some(ref sid) = s.session_id
                && !sid.is_empty()
            {
                session_ids_set.insert(sid.clone());
            }
        }
        let mut session_ids: Vec<String> = session_ids_set.into_iter().collect();
        session_ids.sort();

        let mut session_spans = if include_session && !session_ids.is_empty() {
            let mut ph = Vec::with_capacity(session_ids.len());
            for i in 0..session_ids.len() {
                ph.push(format!("${}", i + 2));
            }
            let sql = format!(
                "SELECT id, cluster_id, org_id, node_id, trace_id, span_id, parent_span_id,
                        session_id, request_id, span_name, span_kind, ts, ts_epoch, start_time_ns,
                        end_time_ns, pillar, method, path, route_id, upstream, upstream_endpoint,
                        status_code, duration_us, ttfb_us, ttft_ms, key_id, team_id, model,
                        provider_id, mcp_server, mcp_tool, mcp_method, mcp_outcome,
                        guardrail_action, guardrail_triggered, cache_status, cost_nano_usd,
                        saved_cost_nano_usd, input_tokens, output_tokens, cached_tokens, revision,
                        hook_mask, hooks_json, attributes_json, events_json, status_ok, error_message
                 FROM trace_records
                 WHERE cluster_id = $1 AND session_id IN ({})
                 ORDER BY start_time_ns ASC, ts_epoch ASC, id ASC",
                ph.join(", ")
            );
            on_db!(&self.pool, |p| {
                let mut q = sqlx::query(&sql).bind(cluster_id);
                for sid in &session_ids {
                    q = q.bind(sid);
                }
                let rows = q.fetch_all(p).await?;
                rows.into_iter().map(row_to_trace_dto).collect()
            })
        } else {
            spans.clone()
        };

        if let Some((ref tids_set, ref kids_set)) = dev_sets {
            session_spans.retain(|s| trace_matches_dev_scope(tids_set, kids_set, s));
        }

        let mut trace_id_set: HashSet<String> = HashSet::new();
        trace_id_set.insert(trace_id.to_owned());
        for s in &session_spans {
            trace_id_set.insert(s.trace_id.clone());
        }
        let mut all_trace_ids: Vec<String> = trace_id_set.into_iter().collect();
        all_trace_ids.sort();

        let mut ai_usage_events = self
            .control_store
            .list_ai_usage_events_for_traces(cluster_id, &all_trace_ids)
            .await?;

        let mut security_audit_events = self
            .list_security_audit_for_correlation(cluster_id, &all_trace_ids, &session_ids)
            .await?;

        let mut mcp_approvals = self
            .control_store
            .list_mcp_approvals_for_sessions(cluster_id, &session_ids)
            .await?;

        if let Some((ref tids_set, ref kids_set)) = dev_sets {
            ai_usage_events.retain(|ev| {
                (!ev.team_id.is_empty() && tids_set.contains(ev.team_id.as_str()))
                    || (!ev.key_id.is_empty() && kids_set.contains(ev.key_id.as_str()))
            });
            let dev_tids_vec: Vec<String> = tids_set.iter().map(|s| (*s).to_owned()).collect();
            let team_agent_ids: HashSet<String> = self
                .control_store
                .list_mcp_agent_ids_for_teams(cluster_id, &dev_tids_vec)
                .await?
                .into_iter()
                .collect();
            security_audit_events.retain(|ev| {
                if let Some(ref tid) = ev.team_id
                    && tids_set.contains(tid.as_str())
                {
                    return true;
                }
                if let Some(ref kid) = ev.key_id
                    && kids_set.contains(kid.as_str())
                {
                    return true;
                }
                if ev.team_id.is_none()
                    && ev.key_id.is_none()
                    && ev.pillar == "mcp"
                    && let Some(ref pid) = ev.principal_id
                    && team_agent_ids.contains(pid.as_str())
                {
                    return true;
                }
                false
            });
            mcp_approvals.retain(|ap| team_agent_ids.contains(&ap.principal_id));
        }

        let trace_duration_us = compute_wall_clock_us(&spans);
        let session_wall_clock_us = compute_wall_clock_us(&session_spans);
        let ai_span_count = session_spans.iter().filter(|s| s.pillar == "ai").count();
        let llm_turns = ai_span_count.max(ai_usage_events.len());
        let mcp_tool_calls = session_spans
            .iter()
            .filter(|s| {
                s.pillar == "mcp"
                    && (s.mcp_method.as_deref() == Some("tools/call") || s.mcp_tool.is_some())
            })
            .count();

        let (
            input_tokens,
            output_tokens,
            cached_tokens,
            total_cost_nano_usd,
            total_saved_cost_nano_usd,
        ) = if !ai_usage_events.is_empty() {
            (
                ai_usage_events.iter().map(|e| e.input_tokens).sum(),
                ai_usage_events.iter().map(|e| e.output_tokens).sum(),
                ai_usage_events.iter().map(|e| e.cached_tokens).sum(),
                ai_usage_events.iter().map(|e| e.cost_nano_usd).sum(),
                ai_usage_events.iter().map(|e| e.saved_cost_nano_usd).sum(),
            )
        } else {
            (
                session_spans.iter().map(|s| s.input_tokens).sum(),
                session_spans.iter().map(|s| s.output_tokens).sum(),
                session_spans.iter().map(|s| s.cached_tokens).sum(),
                session_spans.iter().map(|s| s.cost_nano_usd).sum(),
                session_spans.iter().map(|s| s.saved_cost_nano_usd).sum(),
            )
        };

        let span_guardrail_hits = session_spans
            .iter()
            .filter(|s| s.guardrail_triggered)
            .count();
        let audit_guardrail_hits = security_audit_events
            .iter()
            .filter(|e| {
                e.category.contains("guardrail")
                    || e.category.contains("kill_switch")
                    || e.redactions_applied > 0
            })
            .count();

        let session_totals = TraceSessionTotalsDto {
            total_spans: session_spans.len(),
            trace_duration_us,
            session_wall_clock_us,
            llm_turns,
            mcp_tool_calls,
            input_tokens,
            output_tokens,
            cached_tokens,
            total_cost_nano_usd,
            total_saved_cost_nano_usd,
            guardrail_interventions: span_guardrail_hits.max(audit_guardrail_hits),
            approval_interventions: mcp_approvals.len(),
        };

        Ok(TraceCorrelationResponse {
            trace_id: trace_id.to_owned(),
            session_ids,
            spans,
            session_spans,
            ai_usage_events,
            security_audit_events,
            mcp_approvals,
            session_totals,
        })
    }

    async fn list_security_audit_for_correlation(
        &self,
        cluster_id: &str,
        trace_ids: &[String],
        session_ids: &[String],
    ) -> Result<Vec<SecurityAuditEventRecord>, ConsoleError> {
        if trace_ids.is_empty() && session_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut binds: Vec<String> = vec![cluster_id.to_owned()];
        let mut idx = 2usize;
        let mut or_parts = Vec::new();
        if !trace_ids.is_empty() {
            let mut ph = Vec::with_capacity(trace_ids.len());
            for tid in trace_ids {
                ph.push(format!("${idx}"));
                binds.push(tid.clone());
                idx += 1;
            }
            or_parts.push(format!("trace_id IN ({})", ph.join(", ")));
        }
        if !session_ids.is_empty() {
            let mut ph = Vec::with_capacity(session_ids.len());
            for sid in session_ids {
                ph.push(format!("${idx}"));
                binds.push(sid.clone());
                idx += 1;
            }
            or_parts.push(format!("session_id IN ({})", ph.join(", ")));
        }
        let sql = format!(
            "SELECT id, cluster_id, org_id, node_id, ts, ts_epoch, source, pillar, category,
                    severity, action, principal_id, team_id, key_id, session_id, trace_id,
                    request_id, route_id, model, provider_id, mcp_server, mcp_tool, status_code,
                    redactions_applied, reason_code, detail, metadata_json
             FROM security_audit_events
             WHERE cluster_id = $1 AND ({})
             ORDER BY ts_epoch ASC, id ASC",
            or_parts.join(" OR ")
        );
        let items = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &binds {
                q = q.bind(b);
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter().map(row_to_security_audit_record).collect()
        });
        Ok(items)
    }

    pub async fn list_security_audit(
        &self,
        filter: &SecurityAuditFilter,
    ) -> Result<SecurityAuditPage, ConsoleError> {
        let limit = filter.limit.clamp(1, 200);
        let mut clauses: Vec<String> = Vec::new();
        let mut binds: Vec<BindVal> = Vec::new();
        let mut idx = 1usize;

        if let Some(ref scopes) = filter.allowed_scopes {
            if scopes.is_empty() {
                return Ok(SecurityAuditPage {
                    items: Vec::new(),
                    next_cursor: None,
                });
            }
            let mut scope_clauses = Vec::new();
            for (org_opt, cls_opt) in scopes {
                match (org_opt, cls_opt) {
                    (None, None) => {
                        scope_clauses.clear();
                        break;
                    }
                    (Some(oid), Some(cid)) => {
                        let o_ph = idx;
                        let c_ph = idx + 1;
                        scope_clauses.push(format!("(org_id = ${o_ph} AND cluster_id = ${c_ph})"));
                        binds.push(BindVal::Text(oid.clone()));
                        binds.push(BindVal::Text(cid.clone()));
                        idx += 2;
                    }
                    (Some(oid), None) => {
                        scope_clauses.push(format!("org_id = ${idx}"));
                        binds.push(BindVal::Text(oid.clone()));
                        idx += 1;
                    }
                    (None, Some(cid)) => {
                        scope_clauses.push(format!("cluster_id = ${idx}"));
                        binds.push(BindVal::Text(cid.clone()));
                        idx += 1;
                    }
                }
            }
            if !scope_clauses.is_empty() {
                clauses.push(format!("({})", scope_clauses.join(" OR ")));
            }
        }

        if let Some(ref oid) = filter.org_id {
            clauses.push(format!("org_id = ${idx}"));
            binds.push(BindVal::Text(oid.clone()));
            idx += 1;
        }
        if let Some(ref cid) = filter.cluster_id {
            clauses.push(format!("cluster_id = ${idx}"));
            binds.push(BindVal::Text(cid.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.pillar {
            clauses.push(format!("pillar = ${idx}"));
            binds.push(BindVal::Text(v.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.category {
            clauses.push(format!("category = ${idx}"));
            binds.push(BindVal::Text(v.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.severity {
            clauses.push(format!("severity = ${idx}"));
            binds.push(BindVal::Text(v.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.principal_id {
            clauses.push(format!("principal_id = ${idx}"));
            binds.push(BindVal::Text(v.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.trace_id {
            clauses.push(format!("trace_id = ${idx}"));
            binds.push(BindVal::Text(v.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.session_id {
            clauses.push(format!("session_id = ${idx}"));
            binds.push(BindVal::Text(v.clone()));
            idx += 1;
        }
        if let Some(ref v) = filter.search {
            let pat = format!("%{}%", v.trim());
            let p1 = idx;
            clauses.push(format!(
                "(detail LIKE ${p1} OR category LIKE ${p1} OR mcp_tool LIKE ${p1} OR model LIKE ${p1} OR principal_id LIKE ${p1})"
            ));
            binds.push(BindVal::Text(pat));
            idx += 1;
        }
        if let Some(from) = filter.from_epoch {
            clauses.push(format!("ts_epoch >= ${idx}"));
            binds.push(BindVal::Int(from));
            idx += 1;
        }
        if let Some(to) = filter.to_epoch {
            clauses.push(format!("ts_epoch <= ${idx}"));
            binds.push(BindVal::Int(to));
            idx += 1;
        }
        if let Some(ref raw_cur) = filter.cursor {
            let (c_ts, c_id) = decode_cursor(raw_cur)?;
            let ts_ph = idx;
            let id_ph = idx + 1;
            clauses.push(format!(
                "(ts_epoch < ${ts_ph} OR (ts_epoch = ${ts_ph} AND id < ${id_ph}))"
            ));
            binds.push(BindVal::Int(c_ts));
            binds.push(BindVal::Text(c_id));
            idx += 2;
        }

        let where_sql = if clauses.is_empty() {
            "1 = 1".to_owned()
        } else {
            clauses.join(" AND ")
        };
        let fetch_limit = limit + 1;
        let sql = format!(
            "SELECT id, cluster_id, org_id, node_id, ts, ts_epoch, source, pillar, category,
                    severity, action, principal_id, team_id, key_id, session_id, trace_id,
                    request_id, route_id, model, provider_id, mcp_server, mcp_tool, status_code,
                    redactions_applied, reason_code, detail, metadata_json
             FROM security_audit_events
             WHERE {where_sql}
             ORDER BY ts_epoch DESC, id DESC
             LIMIT ${idx}"
        );
        binds.push(BindVal::Int(fetch_limit));

        let mut items: Vec<SecurityAuditEventRecord> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter().map(row_to_security_audit_record).collect()
        });

        let next_cursor = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items
                .last()
                .map(|last| encode_cursor(last.ts_epoch, &last.id))
        } else {
            None
        };

        Ok(SecurityAuditPage { items, next_cursor })
    }

    // =========================================================================
    // Queries: Golden-Signal Rollup Summary & Timeseries
    // =========================================================================

    pub async fn get_metrics_summary(
        &self,
        filter: &MetricsFilter,
    ) -> Result<MetricsSummaryDto, ConsoleError> {
        let (table, _) = rollup_table_for_window(&filter.window)?;
        let (where_sql, binds) = build_metrics_rollup_where(filter);
        let summary_sql = metrics_summary_rollups_sql(table, &where_sql);

        struct AggRow {
            pillar: String,
            request_count: i64,
            error_4xx_count: i64,
            error_5xx_count: i64,
            total_duration_us: i64,
            total_ttfb_us: i64,
            ttfb_count: i64,
            input_tokens: i64,
            output_tokens: i64,
            cached_tokens: i64,
            cost_nano_usd: i64,
            saved_cost_nano_usd: i64,
            cache_hits: i64,
            failover_count: i64,
            guardrail_blocks: i64,
            guardrail_redactions: i64,
            mcp_tool_calls: i64,
            mcp_tool_errors: i64,
        }

        let agg_rows: Vec<AggRow> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&summary_sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter()
                .map(|r| AggRow {
                    pillar: r.get("pillar"),
                    request_count: r.get("request_count"),
                    error_4xx_count: r.get("error_4xx_count"),
                    error_5xx_count: r.get("error_5xx_count"),
                    total_duration_us: r.get("total_duration_us"),
                    total_ttfb_us: r.get("total_ttfb_us"),
                    ttfb_count: r.get("ttfb_count"),
                    input_tokens: r.get("input_tokens"),
                    output_tokens: r.get("output_tokens"),
                    cached_tokens: r.get("cached_tokens"),
                    cost_nano_usd: r.get("cost_nano_usd"),
                    saved_cost_nano_usd: r.get("saved_cost_nano_usd"),
                    cache_hits: r.get("cache_hits"),
                    failover_count: r.get("failover_count"),
                    guardrail_blocks: r.get("guardrail_blocks"),
                    guardrail_redactions: r.get("guardrail_redactions"),
                    mcp_tool_calls: r.get("mcp_tool_calls"),
                    mcp_tool_errors: r.get("mcp_tool_errors"),
                })
                .collect()
        });

        struct HistRouteRow {
            route_id: String,
            request_count: i64,
            error_4xx_count: i64,
            error_5xx_count: i64,
            total_duration_us: i64,
            max_duration_us: i64,
            latency_hist_json: String,
            ttft_hist_json: String,
        }
        let hist_sql = format!(
            "SELECT route_id, request_count, error_4xx_count, error_5xx_count,
                    total_duration_us, max_duration_us, latency_hist_json, ttft_hist_json
             FROM {table}
             WHERE {where_sql}"
        );
        let raw_hist_rows: Vec<HistRouteRow> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&hist_sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter()
                .map(|r| HistRouteRow {
                    route_id: r.get("route_id"),
                    request_count: r.get("request_count"),
                    error_4xx_count: r.get("error_4xx_count"),
                    error_5xx_count: r.get("error_5xx_count"),
                    total_duration_us: r.get("total_duration_us"),
                    max_duration_us: r.get("max_duration_us"),
                    latency_hist_json: r.get("latency_hist_json"),
                    ttft_hist_json: r.get("ttft_hist_json"),
                })
                .collect()
        });

        let mut fleet_latency_hist = [0i64; 21];
        let mut ai_ttft_hist = [0i64; 21];
        #[derive(Default)]
        struct RouteAccum {
            request_count: i64,
            errors: i64,
            total_duration_us: i64,
            max_duration_us: i64,
            hist: [i64; 21],
        }
        let mut by_route: HashMap<String, RouteAccum> = HashMap::new();
        for row in raw_hist_rows {
            let lat = parse_hist_array(&row.latency_hist_json);
            let ttft = parse_hist_array(&row.ttft_hist_json);
            for i in 0..21 {
                fleet_latency_hist[i] = fleet_latency_hist[i].saturating_add(lat[i]);
                ai_ttft_hist[i] = ai_ttft_hist[i].saturating_add(ttft[i]);
            }
            if !row.route_id.is_empty() {
                let entry = by_route.entry(row.route_id).or_default();
                entry.request_count = entry.request_count.saturating_add(row.request_count);
                entry.errors = entry
                    .errors
                    .saturating_add(row.error_4xx_count)
                    .saturating_add(row.error_5xx_count);
                entry.total_duration_us = entry
                    .total_duration_us
                    .saturating_add(row.total_duration_us);
                entry.max_duration_us = entry.max_duration_us.max(row.max_duration_us);
                for (dst, &src) in entry.hist.iter_mut().zip(lat.iter()) {
                    *dst = dst.saturating_add(src);
                }
            }
        }

        let mut total_http_requests = 0i64;
        let mut total_4xx = 0i64;
        let mut total_5xx = 0i64;
        let mut total_ttfb_us = 0i64;
        let mut total_ttfb_count = 0i64;

        let mut ai_requests = 0i64;
        let mut ai_input_tokens = 0i64;
        let mut ai_output_tokens = 0i64;
        let mut ai_cached_tokens = 0i64;
        let mut ai_failovers = 0i64;
        let mut ai_cache_hits = 0i64;
        let mut ai_cost_nano = 0i64;
        let mut ai_saved_nano = 0i64;
        let mut guardrail_blocks = 0i64;
        let mut guardrail_redactions = 0i64;

        let mut mcp_requests = 0i64;
        let mut mcp_tool_calls = 0i64;
        let mut mcp_tool_errors = 0i64;

        for r in agg_rows {
            total_http_requests = total_http_requests.saturating_add(r.request_count);
            total_4xx = total_4xx.saturating_add(r.error_4xx_count);
            total_5xx = total_5xx.saturating_add(r.error_5xx_count);
            total_ttfb_us = total_ttfb_us.saturating_add(r.total_ttfb_us);
            total_ttfb_count = total_ttfb_count.saturating_add(r.ttfb_count);
            guardrail_blocks = guardrail_blocks.saturating_add(r.guardrail_blocks);
            guardrail_redactions = guardrail_redactions.saturating_add(r.guardrail_redactions);

            if r.pillar == "ai" {
                ai_requests = ai_requests.saturating_add(r.request_count);
                ai_input_tokens = ai_input_tokens.saturating_add(r.input_tokens);
                ai_output_tokens = ai_output_tokens.saturating_add(r.output_tokens);
                ai_cached_tokens = ai_cached_tokens.saturating_add(r.cached_tokens);
                ai_failovers = ai_failovers.saturating_add(r.failover_count);
                ai_cache_hits = ai_cache_hits.saturating_add(r.cache_hits);
                ai_cost_nano = ai_cost_nano.saturating_add(r.cost_nano_usd);
                ai_saved_nano = ai_saved_nano.saturating_add(r.saved_cost_nano_usd);
            } else if r.pillar == "mcp" {
                mcp_requests = mcp_requests.saturating_add(r.request_count);
                mcp_tool_calls = mcp_tool_calls.saturating_add(r.mcp_tool_calls);
                mcp_tool_errors = mcp_tool_errors.saturating_add(r.mcp_tool_errors);
            }
            let _ = r.total_duration_us;
        }

        let window_secs = (filter.to_epoch - filter.from_epoch).max(1);
        let rps = (total_http_requests as f64) / (window_secs as f64);
        let error_rate = if total_http_requests > 0 {
            ((total_4xx + total_5xx) as f64) / (total_http_requests as f64)
        } else {
            0.0
        };
        let p50_latency_ms =
            quantile_from_hist(&fleet_latency_hist, &LATENCY_HIST_BOUNDS_US, 0.50) / 1_000.0;
        let p95_latency_ms =
            quantile_from_hist(&fleet_latency_hist, &LATENCY_HIST_BOUNDS_US, 0.95) / 1_000.0;
        let p99_latency_ms =
            quantile_from_hist(&fleet_latency_hist, &LATENCY_HIST_BOUNDS_US, 0.99) / 1_000.0;
        let avg_ttfb_ms = if total_ttfb_count > 0 {
            ((total_ttfb_us as f64) / (total_ttfb_count as f64)) / 1_000.0
        } else {
            0.0
        };

        let mut top_slow_routes: Vec<SlowRouteDto> = by_route
            .into_iter()
            .map(|(route_id, acc)| {
                let avg_latency_ms = if acc.request_count > 0 {
                    ((acc.total_duration_us as f64) / (acc.request_count as f64)) / 1_000.0
                } else {
                    0.0
                };
                let p95_ms = quantile_from_hist(&acc.hist, &LATENCY_HIST_BOUNDS_US, 0.95) / 1_000.0;
                let max_latency_ms = (acc.max_duration_us as f64) / 1_000.0;
                let err_rate = if acc.request_count > 0 {
                    (acc.errors as f64) / (acc.request_count as f64)
                } else {
                    0.0
                };
                SlowRouteDto {
                    route_id,
                    request_count: acc.request_count,
                    avg_latency_ms,
                    p95_latency_ms: p95_ms,
                    max_latency_ms,
                    error_rate: err_rate,
                }
            })
            .collect();
        top_slow_routes.sort_by(|a, b| {
            b.p95_latency_ms
                .total_cmp(&a.p95_latency_ms)
                .then_with(|| b.avg_latency_ms.total_cmp(&a.avg_latency_ms))
        });
        top_slow_routes.truncate(10);

        let ttft_p95_ms = quantile_from_hist(&ai_ttft_hist, &TTFT_HIST_BOUNDS_MS, 0.95);
        let tokens_per_sec = ((ai_input_tokens + ai_output_tokens) as f64) / (window_secs as f64);
        let failover_rate = if ai_requests > 0 {
            (ai_failovers as f64) / (ai_requests as f64)
        } else {
            0.0
        };
        let cache_hit_rate = if ai_requests > 0 {
            (ai_cache_hits as f64) / (ai_requests as f64)
        } else {
            0.0
        };

        // MCP governance live counts (approvals, kill-switches, loop-breaker trips)
        let (pending_approvals, approved_approvals, denied_approvals): (i64, i64, i64) = on_db!(
            &self.control_store.pool,
            |p| {
                let row = sqlx::query(
                    "SELECT
                        CAST(COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS BIGINT) AS pending_cnt,
                        CAST(COALESCE(SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END), 0) AS BIGINT) AS approved_cnt,
                        CAST(COALESCE(SUM(CASE WHEN status = 'denied' THEN 1 ELSE 0 END), 0) AS BIGINT) AS denied_cnt
                     FROM mcp_approvals
                     WHERE cluster_id = $1",
                )
                .bind(&filter.cluster_id)
                .fetch_one(p)
                .await?;
                (
                    row.get("pending_cnt"),
                    row.get("approved_cnt"),
                    row.get("denied_cnt"),
                )
            }
        );

        let now_epoch = Utc::now().timestamp();
        let active_kill_switches: i64 = on_db!(&self.control_store.pool, |p| {
            sqlx::query_scalar(
                "SELECT CAST(COUNT(*) AS BIGINT)
                 FROM mcp_kill_switches
                 WHERE cluster_id = $1 AND active = 1
                   AND (expires_epoch IS NULL OR expires_epoch > $2)",
            )
            .bind(&filter.cluster_id)
            .bind(now_epoch)
            .fetch_one(p)
            .await?
        });

        let loop_breaker_trips: i64 = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT CAST(COUNT(*) AS BIGINT)
                 FROM security_audit_events
                 WHERE cluster_id = $1 AND ts_epoch >= $2 AND ts_epoch <= $3
                   AND (reason_code = 'loop_breaker' OR action = 'loop_break' OR category = 'mcp_rate_limit')",
            )
            .bind(&filter.cluster_id)
            .bind(filter.from_epoch)
            .bind(filter.to_epoch)
            .fetch_one(p)
            .await?
        });

        let from_str = DateTime::from_timestamp(filter.from_epoch, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        let to_str = DateTime::from_timestamp(filter.to_epoch, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();

        Ok(MetricsSummaryDto {
            cluster_id: filter.cluster_id.clone(),
            window: filter.window.clone(),
            from: from_str,
            to: to_str,
            window_secs,
            http: HttpGoldenSignalsDto {
                total_requests: total_http_requests,
                rps,
                error_4xx_count: total_4xx,
                error_5xx_count: total_5xx,
                error_rate,
                p50_latency_ms,
                p95_latency_ms,
                p99_latency_ms,
                avg_ttfb_ms,
                top_slow_routes,
            },
            ai: AiGoldenSignalsDto {
                total_requests: ai_requests,
                input_tokens: ai_input_tokens,
                output_tokens: ai_output_tokens,
                cached_tokens: ai_cached_tokens,
                tokens_per_sec,
                ttft_p95_ms,
                failover_count: ai_failovers,
                failover_rate,
                cache_hits: ai_cache_hits,
                cache_hit_rate,
                cost_nano_usd: ai_cost_nano,
                saved_cost_nano_usd: ai_saved_nano,
                cost_usd: (ai_cost_nano as f64) / 1_000_000_000.0,
                saved_cost_usd: (ai_saved_nano as f64) / 1_000_000_000.0,
                guardrail_blocks,
                guardrail_redactions,
            },
            mcp: McpGoldenSignalsDto {
                total_requests: mcp_requests,
                tool_calls: mcp_tool_calls,
                tool_calls_rps: (mcp_tool_calls as f64) / (window_secs as f64),
                tool_errors: mcp_tool_errors,
                tool_error_rate: if mcp_tool_calls > 0 {
                    (mcp_tool_errors as f64) / (mcp_tool_calls as f64)
                } else {
                    0.0
                },
                pending_approvals,
                approved_approvals,
                denied_approvals,
                loop_breaker_trips,
                active_kill_switches,
            },
        })
    }

    pub async fn get_metrics_timeseries(
        &self,
        filter: &MetricsFilter,
    ) -> Result<MetricsTimeseriesResponse, ConsoleError> {
        let (table, granularity) = rollup_table_for_window(&filter.window)?;
        let (where_sql, binds) = build_metrics_rollup_where(filter);
        let ts_sql = metrics_timeseries_rollups_sql(table, &where_sql);

        struct BucketAggRow {
            bucket_ts: String,
            bucket_epoch: i64,
            pillar: String,
            request_count: i64,
            error_4xx_count: i64,
            error_5xx_count: i64,
            total_ttfb_us: i64,
            ttfb_count: i64,
            input_tokens: i64,
            output_tokens: i64,
            cached_tokens: i64,
            cost_nano_usd: i64,
            saved_cost_nano_usd: i64,
            cache_hits: i64,
            failover_count: i64,
            guardrail_blocks: i64,
            guardrail_redactions: i64,
            mcp_tool_calls: i64,
            mcp_tool_errors: i64,
        }

        let agg_rows: Vec<BucketAggRow> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&ts_sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter()
                .map(|r| BucketAggRow {
                    bucket_ts: r.get("bucket_ts"),
                    bucket_epoch: r.get("bucket_epoch"),
                    pillar: r.get("pillar"),
                    request_count: r.get("request_count"),
                    error_4xx_count: r.get("error_4xx_count"),
                    error_5xx_count: r.get("error_5xx_count"),
                    total_ttfb_us: r.get("total_ttfb_us"),
                    ttfb_count: r.get("ttfb_count"),
                    input_tokens: r.get("input_tokens"),
                    output_tokens: r.get("output_tokens"),
                    cached_tokens: r.get("cached_tokens"),
                    cost_nano_usd: r.get("cost_nano_usd"),
                    saved_cost_nano_usd: r.get("saved_cost_nano_usd"),
                    cache_hits: r.get("cache_hits"),
                    failover_count: r.get("failover_count"),
                    guardrail_blocks: r.get("guardrail_blocks"),
                    guardrail_redactions: r.get("guardrail_redactions"),
                    mcp_tool_calls: r.get("mcp_tool_calls"),
                    mcp_tool_errors: r.get("mcp_tool_errors"),
                })
                .collect()
        });

        let hist_sql =
            format!("SELECT bucket_ts, latency_hist_json FROM {table} WHERE {where_sql}");
        let hist_rows: Vec<(String, String)> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&hist_sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter()
                .map(|r| (r.get("bucket_ts"), r.get("latency_hist_json")))
                .collect()
        });

        let mut hist_by_bucket: HashMap<String, [i64; 21]> = HashMap::new();
        for (bts, raw) in hist_rows {
            let parsed = parse_hist_array(&raw);
            let entry = hist_by_bucket.entry(bts).or_insert([0i64; 21]);
            for i in 0..21 {
                entry[i] = entry[i].saturating_add(parsed[i]);
            }
        }

        #[derive(Default)]
        struct PointAccum {
            bucket_ts: String,
            bucket_epoch: i64,
            http_requests: i64,
            http_4xx: i64,
            http_5xx: i64,
            total_ttfb_us: i64,
            ttfb_count: i64,
            ai_requests: i64,
            ai_input_tokens: i64,
            ai_output_tokens: i64,
            ai_cached_tokens: i64,
            ai_cost_nano_usd: i64,
            ai_saved_cost_nano_usd: i64,
            ai_cache_hits: i64,
            ai_failovers: i64,
            mcp_tool_calls: i64,
            mcp_tool_errors: i64,
            guardrail_blocks: i64,
            guardrail_redactions: i64,
        }

        let mut points_map: BTreeMap<(i64, String), PointAccum> = BTreeMap::new();
        for r in agg_rows {
            let entry = points_map
                .entry((r.bucket_epoch, r.bucket_ts.clone()))
                .or_insert_with(|| PointAccum {
                    bucket_ts: r.bucket_ts.clone(),
                    bucket_epoch: r.bucket_epoch,
                    ..Default::default()
                });
            entry.http_requests = entry.http_requests.saturating_add(r.request_count);
            entry.http_4xx = entry.http_4xx.saturating_add(r.error_4xx_count);
            entry.http_5xx = entry.http_5xx.saturating_add(r.error_5xx_count);
            entry.total_ttfb_us = entry.total_ttfb_us.saturating_add(r.total_ttfb_us);
            entry.ttfb_count = entry.ttfb_count.saturating_add(r.ttfb_count);
            entry.guardrail_blocks = entry.guardrail_blocks.saturating_add(r.guardrail_blocks);
            entry.guardrail_redactions = entry
                .guardrail_redactions
                .saturating_add(r.guardrail_redactions);
            if r.pillar == "ai" {
                entry.ai_requests = entry.ai_requests.saturating_add(r.request_count);
                entry.ai_input_tokens = entry.ai_input_tokens.saturating_add(r.input_tokens);
                entry.ai_output_tokens = entry.ai_output_tokens.saturating_add(r.output_tokens);
                entry.ai_cached_tokens = entry.ai_cached_tokens.saturating_add(r.cached_tokens);
                entry.ai_cost_nano_usd = entry.ai_cost_nano_usd.saturating_add(r.cost_nano_usd);
                entry.ai_saved_cost_nano_usd = entry
                    .ai_saved_cost_nano_usd
                    .saturating_add(r.saved_cost_nano_usd);
                entry.ai_cache_hits = entry.ai_cache_hits.saturating_add(r.cache_hits);
                entry.ai_failovers = entry.ai_failovers.saturating_add(r.failover_count);
            } else if r.pillar == "mcp" {
                entry.mcp_tool_calls = entry.mcp_tool_calls.saturating_add(r.mcp_tool_calls);
                entry.mcp_tool_errors = entry.mcp_tool_errors.saturating_add(r.mcp_tool_errors);
            }
        }

        let points = points_map
            .into_values()
            .map(|p| {
                let hist = hist_by_bucket
                    .get(&p.bucket_ts)
                    .copied()
                    .unwrap_or([0i64; 21]);
                let http_p50_ms =
                    quantile_from_hist(&hist, &LATENCY_HIST_BOUNDS_US, 0.50) / 1_000.0;
                let http_p95_ms =
                    quantile_from_hist(&hist, &LATENCY_HIST_BOUNDS_US, 0.95) / 1_000.0;
                let http_p99_ms =
                    quantile_from_hist(&hist, &LATENCY_HIST_BOUNDS_US, 0.99) / 1_000.0;
                let avg_ttfb_ms = if p.ttfb_count > 0 {
                    ((p.total_ttfb_us as f64) / (p.ttfb_count as f64)) / 1_000.0
                } else {
                    0.0
                };
                MetricsTimeseriesPointDto {
                    bucket_ts: p.bucket_ts,
                    bucket_epoch: p.bucket_epoch,
                    http_requests: p.http_requests,
                    http_4xx: p.http_4xx,
                    http_5xx: p.http_5xx,
                    http_p50_ms,
                    http_p95_ms,
                    http_p99_ms,
                    avg_ttfb_ms,
                    ai_requests: p.ai_requests,
                    ai_input_tokens: p.ai_input_tokens,
                    ai_output_tokens: p.ai_output_tokens,
                    ai_cached_tokens: p.ai_cached_tokens,
                    ai_cost_nano_usd: p.ai_cost_nano_usd,
                    ai_saved_cost_nano_usd: p.ai_saved_cost_nano_usd,
                    ai_cache_hits: p.ai_cache_hits,
                    ai_failovers: p.ai_failovers,
                    mcp_tool_calls: p.mcp_tool_calls,
                    mcp_tool_errors: p.mcp_tool_errors,
                    guardrail_blocks: p.guardrail_blocks,
                    guardrail_redactions: p.guardrail_redactions,
                }
            })
            .collect();

        let from_str = DateTime::from_timestamp(filter.from_epoch, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        let to_str = DateTime::from_timestamp(filter.to_epoch, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();

        Ok(MetricsTimeseriesResponse {
            cluster_id: filter.cluster_id.clone(),
            window: filter.window.clone(),
            granularity: granularity.to_owned(),
            from: from_str,
            to: to_str,
            points,
        })
    }
}

// =============================================================================
// Internal Rollup, Histogram & SQL Helpers
// =============================================================================

#[derive(Clone)]
enum BindVal {
    Text(String),
    Int(i64),
}

fn trace_matches_dev_scope(
    dev_team_ids: &HashSet<&str>,
    dev_keys: &HashSet<&str>,
    dto: &TraceRecordDto,
) -> bool {
    if let Some(ref tid) = dto.team_id
        && dev_team_ids.contains(tid.as_str())
    {
        return true;
    }
    if let Some(ref kid) = dto.key_id
        && dev_keys.contains(kid.as_str())
    {
        return true;
    }
    false
}

fn append_trace_search_clauses(
    filter: &TraceSearchFilter,
    clauses: &mut Vec<String>,
    binds: &mut Vec<BindVal>,
    idx: &mut usize,
) -> bool {
    if let Some(ref p) = filter.pillar {
        clauses.push(format!("pillar = ${}", *idx));
        binds.push(BindVal::Text(p.clone()));
        *idx += 1;
    }
    if let Some(s_min) = filter.status_min {
        clauses.push(format!("status_code >= ${}", *idx));
        binds.push(BindVal::Int(s_min));
        *idx += 1;
    }
    if let Some(s_max) = filter.status_max {
        clauses.push(format!("status_code <= ${}", *idx));
        binds.push(BindVal::Int(s_max));
        *idx += 1;
    }
    if let Some(sc) = filter.status_code {
        clauses.push(format!("status_code = ${}", *idx));
        binds.push(BindVal::Int(sc));
        *idx += 1;
    }
    if let Some(min_dur) = filter.min_duration_us {
        clauses.push(format!("duration_us >= ${}", *idx));
        binds.push(BindVal::Int(min_dur));
        *idx += 1;
    }
    if let Some(ref v) = filter.key_id {
        clauses.push(format!("key_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.team_id {
        clauses.push(format!("team_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.model {
        clauses.push(format!("model = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.provider_id {
        clauses.push(format!("provider_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.mcp_server {
        clauses.push(format!("mcp_server = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.mcp_tool {
        clauses.push(format!("mcp_tool = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.guardrail_action {
        let norm = normalize_guardrail_action(v);
        clauses.push(format!("guardrail_action = ${}", *idx));
        binds.push(BindVal::Text(norm));
        *idx += 1;
    }
    if let Some(gt) = filter.guardrail_triggered {
        clauses.push(format!("guardrail_triggered = ${}", *idx));
        binds.push(BindVal::Int(if gt { 1 } else { 0 }));
        *idx += 1;
    }
    if let Some(ref v) = filter.cache_status {
        clauses.push(format!("cache_status = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.trace_id {
        clauses.push(format!("trace_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.session_id {
        clauses.push(format!("session_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.request_id {
        clauses.push(format!("request_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.node_id {
        clauses.push(format!("node_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(ref v) = filter.route_id {
        clauses.push(format!("route_id = ${}", *idx));
        binds.push(BindVal::Text(v.clone()));
        *idx += 1;
    }
    if let Some(from) = filter.from_epoch {
        clauses.push(format!("ts_epoch >= ${}", *idx));
        binds.push(BindVal::Int(from));
        *idx += 1;
    }
    if let Some(to) = filter.to_epoch {
        clauses.push(format!("ts_epoch <= ${}", *idx));
        binds.push(BindVal::Int(to));
        *idx += 1;
    }
    if filter.developer_team_ids.is_some() || filter.developer_key_ids.is_some() {
        let mut scope_parts = Vec::new();
        if let Some(ref dev_tids) = filter.developer_team_ids
            && !dev_tids.is_empty()
        {
            let mut ph = Vec::with_capacity(dev_tids.len());
            for tid in dev_tids {
                ph.push(format!("${}", *idx));
                binds.push(BindVal::Text(tid.clone()));
                *idx += 1;
            }
            scope_parts.push(format!("team_id IN ({})", ph.join(", ")));
        }
        if let Some(ref dev_keys) = filter.developer_key_ids
            && !dev_keys.is_empty()
        {
            let mut ph = Vec::with_capacity(dev_keys.len());
            for k in dev_keys {
                ph.push(format!("${}", *idx));
                binds.push(BindVal::Text(k.clone()));
                *idx += 1;
            }
            scope_parts.push(format!("key_id IN ({})", ph.join(", ")));
        }
        if scope_parts.is_empty() {
            return false;
        }
        clauses.push(format!("({})", scope_parts.join(" OR ")));
    }
    true
}

struct PreparedSecurityEvent {
    id: String,
    cluster_id: String,
    org_id: String,
    node_id: String,
    ts: String,
    ts_epoch: i64,
    source: String,
    pillar: String,
    category: String,
    severity: String,
    action: String,
    principal_id: String,
    team_id: String,
    key_id: String,
    session_id: String,
    trace_id: String,
    request_id: String,
    route_id: String,
    model: String,
    provider_id: String,
    mcp_server: String,
    mcp_tool: String,
    status_code: i64,
    redactions_applied: i64,
    reason_code: String,
    detail: String,
    metadata_json: String,
}

async fn upsert_security_event_tx<'a, DB: sqlx::Database>(
    tx: &mut sqlx::Transaction<'a, DB>,
    sec: &PreparedSecurityEvent,
    overwrite: bool,
) -> Result<(), sqlx::Error>
where
    for<'q> <DB as sqlx::Database>::Arguments<'q>: sqlx::IntoArguments<'q, DB>,
    for<'c> &'c mut <DB as sqlx::Database>::Connection: sqlx::Executor<'c, Database = DB>,
    for<'e> String: sqlx::Encode<'e, DB> + sqlx::Type<DB>,
    for<'e> i64: sqlx::Encode<'e, DB> + sqlx::Type<DB>,
{
    let conflict_clause = if overwrite {
        "ON CONFLICT (id) DO UPDATE SET
            source = excluded.source,
            pillar = excluded.pillar,
            category = excluded.category,
            severity = excluded.severity,
            action = excluded.action,
            principal_id = CASE WHEN excluded.principal_id != '' THEN excluded.principal_id ELSE security_audit_events.principal_id END,
            team_id = CASE WHEN excluded.team_id != '' THEN excluded.team_id ELSE security_audit_events.team_id END,
            key_id = CASE WHEN excluded.key_id != '' THEN excluded.key_id ELSE security_audit_events.key_id END,
            session_id = CASE WHEN excluded.session_id != '' THEN excluded.session_id ELSE security_audit_events.session_id END,
            route_id = CASE WHEN excluded.route_id != '' THEN excluded.route_id ELSE security_audit_events.route_id END,
            model = CASE WHEN excluded.model != '' THEN excluded.model ELSE security_audit_events.model END,
            provider_id = CASE WHEN excluded.provider_id != '' THEN excluded.provider_id ELSE security_audit_events.provider_id END,
            mcp_server = CASE WHEN excluded.mcp_server != '' THEN excluded.mcp_server ELSE security_audit_events.mcp_server END,
            mcp_tool = CASE WHEN excluded.mcp_tool != '' THEN excluded.mcp_tool ELSE security_audit_events.mcp_tool END,
            status_code = CASE WHEN excluded.status_code > 0 THEN excluded.status_code ELSE security_audit_events.status_code END,
            redactions_applied = CASE WHEN excluded.redactions_applied > security_audit_events.redactions_applied THEN excluded.redactions_applied ELSE security_audit_events.redactions_applied END,
            reason_code = CASE WHEN excluded.reason_code != '' THEN excluded.reason_code ELSE security_audit_events.reason_code END,
            detail = CASE WHEN excluded.detail != '' THEN excluded.detail ELSE security_audit_events.detail END,
            metadata_json = excluded.metadata_json"
    } else {
        "ON CONFLICT (id) DO NOTHING"
    };

    let sql = format!(
        "INSERT INTO security_audit_events
         (id, cluster_id, org_id, node_id, ts, ts_epoch, source, pillar, category, severity,
          action, principal_id, team_id, key_id, session_id, trace_id, request_id, route_id,
          model, provider_id, mcp_server, mcp_tool, status_code, redactions_applied, reason_code,
          detail, metadata_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
                 $19, $20, $21, $22, $23, $24, $25, $26, $27)
         {conflict_clause}"
    );
    sqlx::query(&sql)
        .bind(&sec.id)
        .bind(&sec.cluster_id)
        .bind(&sec.org_id)
        .bind(&sec.node_id)
        .bind(&sec.ts)
        .bind(sec.ts_epoch)
        .bind(&sec.source)
        .bind(&sec.pillar)
        .bind(&sec.category)
        .bind(&sec.severity)
        .bind(&sec.action)
        .bind(&sec.principal_id)
        .bind(&sec.team_id)
        .bind(&sec.key_id)
        .bind(&sec.session_id)
        .bind(&sec.trace_id)
        .bind(&sec.request_id)
        .bind(&sec.route_id)
        .bind(&sec.model)
        .bind(&sec.provider_id)
        .bind(&sec.mcp_server)
        .bind(&sec.mcp_tool)
        .bind(sec.status_code)
        .bind(sec.redactions_applied)
        .bind(&sec.reason_code)
        .bind(&sec.detail)
        .bind(&sec.metadata_json)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct RollupDims {
    cluster_id: String,
    org_id: String,
    pillar: String,
    route_id: String,
    model: String,
    provider_id: String,
    mcp_server: String,
    mcp_tool: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct RollupKey {
    bucket_epoch: i64,
    bucket_ts: String,
    dims: RollupDims,
}

impl RollupKey {
    fn from_epoch(bucket_epoch: i64, fmt: &str, dims: RollupDims) -> Self {
        let bucket_ts = DateTime::from_timestamp(bucket_epoch, 0)
            .unwrap_or_else(Utc::now)
            .format(fmt)
            .to_string();
        Self {
            bucket_ts,
            bucket_epoch,
            dims,
        }
    }
}

#[derive(Default)]
struct RollupDelta {
    request_count: i64,
    error_4xx_count: i64,
    error_5xx_count: i64,
    total_duration_us: i64,
    max_duration_us: i64,
    total_ttfb_us: i64,
    ttfb_count: i64,
    total_ttft_ms: i64,
    ttft_count: i64,
    input_tokens: i64,
    output_tokens: i64,
    cached_tokens: i64,
    cost_nano_usd: i64,
    saved_cost_nano_usd: i64,
    cache_hits: i64,
    failover_count: i64,
    guardrail_blocks: i64,
    guardrail_redactions: i64,
    mcp_tool_calls: i64,
    mcp_tool_errors: i64,
    latency_hist: [i64; 21],
    ttft_hist: [i64; 21],
}

impl RollupDelta {
    fn add_assign(&mut self, other: &Self) {
        self.request_count = self.request_count.saturating_add(other.request_count);
        self.error_4xx_count = self.error_4xx_count.saturating_add(other.error_4xx_count);
        self.error_5xx_count = self.error_5xx_count.saturating_add(other.error_5xx_count);
        self.total_duration_us = self
            .total_duration_us
            .saturating_add(other.total_duration_us);
        self.max_duration_us = self.max_duration_us.max(other.max_duration_us);
        self.total_ttfb_us = self.total_ttfb_us.saturating_add(other.total_ttfb_us);
        self.ttfb_count = self.ttfb_count.saturating_add(other.ttfb_count);
        self.total_ttft_ms = self.total_ttft_ms.saturating_add(other.total_ttft_ms);
        self.ttft_count = self.ttft_count.saturating_add(other.ttft_count);
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cached_tokens = self.cached_tokens.saturating_add(other.cached_tokens);
        self.cost_nano_usd = self.cost_nano_usd.saturating_add(other.cost_nano_usd);
        self.saved_cost_nano_usd = self
            .saved_cost_nano_usd
            .saturating_add(other.saved_cost_nano_usd);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.failover_count = self.failover_count.saturating_add(other.failover_count);
        self.guardrail_blocks = self.guardrail_blocks.saturating_add(other.guardrail_blocks);
        self.guardrail_redactions = self
            .guardrail_redactions
            .saturating_add(other.guardrail_redactions);
        self.mcp_tool_calls = self.mcp_tool_calls.saturating_add(other.mcp_tool_calls);
        self.mcp_tool_errors = self.mcp_tool_errors.saturating_add(other.mcp_tool_errors);
        for i in 0..21 {
            self.latency_hist[i] = self.latency_hist[i].saturating_add(other.latency_hist[i]);
            self.ttft_hist[i] = self.ttft_hist[i].saturating_add(other.ttft_hist[i]);
        }
    }
}

async fn apply_rollup_deltas_tx<'a>(
    wtx: &mut WriteTx<'a>,
    db_kind: DbKind,
    table: &str,
    deltas: &BTreeMap<RollupKey, RollupDelta>,
) -> Result<(), ConsoleError> {
    if deltas.is_empty() {
        return Ok(());
    }
    let insert_sql = format!(
        "INSERT INTO {table}
         (bucket_ts, cluster_id, org_id, pillar, route_id, model, provider_id, mcp_server,
          mcp_tool, bucket_epoch, request_count, error_4xx_count, error_5xx_count,
          total_duration_us, max_duration_us, total_ttfb_us, ttfb_count, total_ttft_ms,
          ttft_count, input_tokens, output_tokens, cached_tokens, cost_nano_usd,
          saved_cost_nano_usd, cache_hits, failover_count, guardrail_blocks,
          guardrail_redactions, mcp_tool_calls, mcp_tool_errors, latency_hist_json,
          ttft_hist_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32)
         ON CONFLICT (bucket_ts, cluster_id, org_id, pillar, route_id, model, provider_id, mcp_server, mcp_tool)
         DO NOTHING"
    );
    let for_update = match db_kind {
        DbKind::Postgres => " FOR UPDATE",
        DbKind::Sqlite => "",
    };
    let select_hist_sql = format!(
        "SELECT latency_hist_json, ttft_hist_json
         FROM {table}
         WHERE bucket_ts = $1 AND cluster_id = $2 AND org_id = $3 AND pillar = $4
           AND route_id = $5 AND model = $6 AND provider_id = $7 AND mcp_server = $8
           AND mcp_tool = $9{for_update}"
    );
    let update_sql = format!(
        "UPDATE {table}
         SET request_count = request_count + $1,
             error_4xx_count = error_4xx_count + $2,
             error_5xx_count = error_5xx_count + $3,
             total_duration_us = total_duration_us + $4,
             max_duration_us = CASE WHEN $5 > max_duration_us THEN $5 ELSE max_duration_us END,
             total_ttfb_us = total_ttfb_us + $6,
             ttfb_count = ttfb_count + $7,
             total_ttft_ms = total_ttft_ms + $8,
             ttft_count = ttft_count + $9,
             input_tokens = input_tokens + $10,
             output_tokens = output_tokens + $11,
             cached_tokens = cached_tokens + $12,
             cost_nano_usd = cost_nano_usd + $13,
             saved_cost_nano_usd = saved_cost_nano_usd + $14,
             cache_hits = cache_hits + $15,
             failover_count = failover_count + $16,
             guardrail_blocks = guardrail_blocks + $17,
             guardrail_redactions = guardrail_redactions + $18,
             mcp_tool_calls = mcp_tool_calls + $19,
             mcp_tool_errors = mcp_tool_errors + $20,
             latency_hist_json = $21,
             ttft_hist_json = $22
         WHERE bucket_ts = $23 AND cluster_id = $24 AND org_id = $25 AND pillar = $26
           AND route_id = $27 AND model = $28 AND provider_id = $29 AND mcp_server = $30
           AND mcp_tool = $31"
    );

    on_tx!(wtx, |tx| {
        for (k, d) in deltas {
            let lat_json = serialize_hist_array(&d.latency_hist);
            let ttft_json = serialize_hist_array(&d.ttft_hist);
            let inserted = sqlx::query(&insert_sql)
                .bind(&k.bucket_ts)
                .bind(&k.dims.cluster_id)
                .bind(&k.dims.org_id)
                .bind(&k.dims.pillar)
                .bind(&k.dims.route_id)
                .bind(&k.dims.model)
                .bind(&k.dims.provider_id)
                .bind(&k.dims.mcp_server)
                .bind(&k.dims.mcp_tool)
                .bind(k.bucket_epoch)
                .bind(d.request_count)
                .bind(d.error_4xx_count)
                .bind(d.error_5xx_count)
                .bind(d.total_duration_us)
                .bind(d.max_duration_us)
                .bind(d.total_ttfb_us)
                .bind(d.ttfb_count)
                .bind(d.total_ttft_ms)
                .bind(d.ttft_count)
                .bind(d.input_tokens)
                .bind(d.output_tokens)
                .bind(d.cached_tokens)
                .bind(d.cost_nano_usd)
                .bind(d.saved_cost_nano_usd)
                .bind(d.cache_hits)
                .bind(d.failover_count)
                .bind(d.guardrail_blocks)
                .bind(d.guardrail_redactions)
                .bind(d.mcp_tool_calls)
                .bind(d.mcp_tool_errors)
                .bind(&lat_json)
                .bind(&ttft_json)
                .execute(&mut **tx)
                .await?
                .rows_affected();

            if inserted > 0 {
                continue;
            }

            let existing = sqlx::query(&select_hist_sql)
                .bind(&k.bucket_ts)
                .bind(&k.dims.cluster_id)
                .bind(&k.dims.org_id)
                .bind(&k.dims.pillar)
                .bind(&k.dims.route_id)
                .bind(&k.dims.model)
                .bind(&k.dims.provider_id)
                .bind(&k.dims.mcp_server)
                .bind(&k.dims.mcp_tool)
                .fetch_one(&mut **tx)
                .await?;

            let existing_lat: String = existing.get("latency_hist_json");
            let existing_ttft: String = existing.get("ttft_hist_json");
            let merged_lat = merge_hist_json(&existing_lat, &d.latency_hist);
            let merged_ttft = merge_hist_json(&existing_ttft, &d.ttft_hist);

            sqlx::query(&update_sql)
                .bind(d.request_count)
                .bind(d.error_4xx_count)
                .bind(d.error_5xx_count)
                .bind(d.total_duration_us)
                .bind(d.max_duration_us)
                .bind(d.total_ttfb_us)
                .bind(d.ttfb_count)
                .bind(d.total_ttft_ms)
                .bind(d.ttft_count)
                .bind(d.input_tokens)
                .bind(d.output_tokens)
                .bind(d.cached_tokens)
                .bind(d.cost_nano_usd)
                .bind(d.saved_cost_nano_usd)
                .bind(d.cache_hits)
                .bind(d.failover_count)
                .bind(d.guardrail_blocks)
                .bind(d.guardrail_redactions)
                .bind(d.mcp_tool_calls)
                .bind(d.mcp_tool_errors)
                .bind(&merged_lat)
                .bind(&merged_ttft)
                .bind(&k.bucket_ts)
                .bind(&k.dims.cluster_id)
                .bind(&k.dims.org_id)
                .bind(&k.dims.pillar)
                .bind(&k.dims.route_id)
                .bind(&k.dims.model)
                .bind(&k.dims.provider_id)
                .bind(&k.dims.mcp_server)
                .bind(&k.dims.mcp_tool)
                .execute(&mut **tx)
                .await?;
        }
    });
    Ok(())
}

fn rollup_table_for_window(window: &str) -> Result<(&'static str, &'static str), ConsoleError> {
    match window.trim() {
        "15m" | "1h" => Ok(("metrics_rollups_1m", "1m")),
        "24h" | "7d" => Ok(("metrics_rollups_1h", "1h")),
        "30d" => Ok(("metrics_rollups_1d", "1d")),
        other => Err(ConsoleError::BadRequest(format!(
            "unsupported metrics window `{other}`; expected 15m, 1h, 24h, 7d, or 30d"
        ))),
    }
}

fn build_metrics_rollup_where(filter: &MetricsFilter) -> (String, Vec<BindVal>) {
    let mut clauses = vec![
        "cluster_id = $1".to_owned(),
        "bucket_epoch >= $2".to_owned(),
        "bucket_epoch <= $3".to_owned(),
    ];
    let mut binds = vec![
        BindVal::Text(filter.cluster_id.clone()),
        BindVal::Int(filter.from_epoch),
        BindVal::Int(filter.to_epoch),
    ];
    let mut idx = 4usize;
    if let Some(ref v) = filter.route_id {
        clauses.push(format!("route_id = ${idx}"));
        binds.push(BindVal::Text(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = filter.model {
        clauses.push(format!("model = ${idx}"));
        binds.push(BindVal::Text(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = filter.provider_id {
        clauses.push(format!("provider_id = ${idx}"));
        binds.push(BindVal::Text(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = filter.mcp_server {
        clauses.push(format!("mcp_server = ${idx}"));
        binds.push(BindVal::Text(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = filter.mcp_tool {
        clauses.push(format!("mcp_tool = ${idx}"));
        binds.push(BindVal::Text(v.clone()));
    }
    (clauses.join(" AND "), binds)
}

pub(crate) fn metrics_summary_rollups_sql(table: &str, where_sql: &str) -> String {
    format!(
        "SELECT pillar,
                CAST(COALESCE(SUM(request_count), 0) AS BIGINT) AS request_count,
                CAST(COALESCE(SUM(error_4xx_count), 0) AS BIGINT) AS error_4xx_count,
                CAST(COALESCE(SUM(error_5xx_count), 0) AS BIGINT) AS error_5xx_count,
                CAST(COALESCE(SUM(total_duration_us), 0) AS BIGINT) AS total_duration_us,
                CAST(COALESCE(MAX(max_duration_us), 0) AS BIGINT) AS max_duration_us,
                CAST(COALESCE(SUM(total_ttfb_us), 0) AS BIGINT) AS total_ttfb_us,
                CAST(COALESCE(SUM(ttfb_count), 0) AS BIGINT) AS ttfb_count,
                CAST(COALESCE(SUM(total_ttft_ms), 0) AS BIGINT) AS total_ttft_ms,
                CAST(COALESCE(SUM(ttft_count), 0) AS BIGINT) AS ttft_count,
                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT) AS input_tokens,
                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT) AS output_tokens,
                CAST(COALESCE(SUM(cached_tokens), 0) AS BIGINT) AS cached_tokens,
                CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT) AS cost_nano_usd,
                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT) AS saved_cost_nano_usd,
                CAST(COALESCE(SUM(cache_hits), 0) AS BIGINT) AS cache_hits,
                CAST(COALESCE(SUM(failover_count), 0) AS BIGINT) AS failover_count,
                CAST(COALESCE(SUM(guardrail_blocks), 0) AS BIGINT) AS guardrail_blocks,
                CAST(COALESCE(SUM(guardrail_redactions), 0) AS BIGINT) AS guardrail_redactions,
                CAST(COALESCE(SUM(mcp_tool_calls), 0) AS BIGINT) AS mcp_tool_calls,
                CAST(COALESCE(SUM(mcp_tool_errors), 0) AS BIGINT) AS mcp_tool_errors
         FROM {table}
         WHERE {where_sql}
         GROUP BY pillar"
    )
}

pub(crate) fn metrics_timeseries_rollups_sql(table: &str, where_sql: &str) -> String {
    format!(
        "SELECT bucket_ts,
                bucket_epoch,
                pillar,
                CAST(COALESCE(SUM(request_count), 0) AS BIGINT) AS request_count,
                CAST(COALESCE(SUM(error_4xx_count), 0) AS BIGINT) AS error_4xx_count,
                CAST(COALESCE(SUM(error_5xx_count), 0) AS BIGINT) AS error_5xx_count,
                CAST(COALESCE(SUM(total_ttfb_us), 0) AS BIGINT) AS total_ttfb_us,
                CAST(COALESCE(SUM(ttfb_count), 0) AS BIGINT) AS ttfb_count,
                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT) AS input_tokens,
                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT) AS output_tokens,
                CAST(COALESCE(SUM(cached_tokens), 0) AS BIGINT) AS cached_tokens,
                CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT) AS cost_nano_usd,
                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT) AS saved_cost_nano_usd,
                CAST(COALESCE(SUM(cache_hits), 0) AS BIGINT) AS cache_hits,
                CAST(COALESCE(SUM(failover_count), 0) AS BIGINT) AS failover_count,
                CAST(COALESCE(SUM(guardrail_blocks), 0) AS BIGINT) AS guardrail_blocks,
                CAST(COALESCE(SUM(guardrail_redactions), 0) AS BIGINT) AS guardrail_redactions,
                CAST(COALESCE(SUM(mcp_tool_calls), 0) AS BIGINT) AS mcp_tool_calls,
                CAST(COALESCE(SUM(mcp_tool_errors), 0) AS BIGINT) AS mcp_tool_errors
         FROM {table}
         WHERE {where_sql}
         GROUP BY bucket_ts, bucket_epoch, pillar
         ORDER BY bucket_epoch ASC, bucket_ts ASC"
    )
}

fn hist_bucket_idx(val: i64, bounds: &[i64; 20]) -> usize {
    for (idx, bound) in bounds.iter().enumerate() {
        if val < *bound {
            return idx;
        }
    }
    20
}

fn parse_hist_array(raw: &str) -> [i64; 21] {
    let mut out = [0i64; 21];
    if let Ok(vec) = serde_json::from_str::<Vec<i64>>(raw) {
        for (i, v) in vec.into_iter().take(21).enumerate() {
            out[i] = v.max(0);
        }
    }
    out
}

fn serialize_hist_array(counts: &[i64; 21]) -> String {
    serde_json::to_string(&counts[..]).unwrap_or_else(|_| "[]".to_owned())
}

fn merge_hist_json(existing_json: &str, delta: &[i64; 21]) -> String {
    let mut counts = parse_hist_array(existing_json);
    for i in 0..21 {
        counts[i] = counts[i].saturating_add(delta[i]);
    }
    serialize_hist_array(&counts)
}

pub fn quantile_from_hist(counts: &[i64; 21], bounds: &[i64; 20], q: f64) -> f64 {
    let total: i64 = counts.iter().sum();
    if total <= 0 {
        return 0.0;
    }
    let target = (total as f64) * q.clamp(0.0, 1.0);
    let mut cumulative = 0i64;
    for (idx, &cnt) in counts.iter().enumerate() {
        if cnt == 0 {
            continue;
        }
        let prev = cumulative;
        cumulative += cnt;
        if (cumulative as f64) >= target {
            let low = if idx == 0 {
                0.0
            } else {
                bounds[idx - 1] as f64
            };
            let high = if idx < bounds.len() {
                bounds[idx] as f64
            } else {
                // Overflow bucket: estimate at upper bound
                bounds[bounds.len() - 1] as f64 * 1.5
            };
            let frac = ((target - prev as f64) / (cnt as f64)).clamp(0.0, 1.0);
            return low + (high - low) * frac;
        }
    }
    bounds[bounds.len() - 1] as f64
}

fn usd_to_nano_usd(usd: f64) -> i64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    (usd * 1_000_000_000.0).round() as i64
}

fn non_empty_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

pub fn normalize_guardrail_action(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "blocked" | "block" => "block".to_owned(),
        "redacted" | "redact" => "redact".to_owned(),
        "warned" | "warn" => "warn".to_owned(),
        "allowed" | "allow" => "allow".to_owned(),
        other => other.to_owned(),
    }
}

fn encode_cursor(ts_epoch: i64, id: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{ts_epoch}:{id}"))
}

fn decode_cursor(raw: &str) -> Result<(i64, String), ConsoleError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| ConsoleError::BadRequest("invalid pagination cursor".to_owned()))?;
    let s = String::from_utf8(decoded)
        .map_err(|_| ConsoleError::BadRequest("invalid pagination cursor".to_owned()))?;
    let (ts_raw, id) = s
        .split_once(':')
        .ok_or_else(|| ConsoleError::BadRequest("invalid pagination cursor".to_owned()))?;
    let ts_epoch = ts_raw
        .parse::<i64>()
        .map_err(|_| ConsoleError::BadRequest("invalid pagination cursor".to_owned()))?;
    if id.is_empty() {
        return Err(ConsoleError::BadRequest(
            "invalid pagination cursor".to_owned(),
        ));
    }
    Ok((ts_epoch, id.to_owned()))
}

fn compute_wall_clock_us(spans: &[TraceRecordDto]) -> i64 {
    let mut min_ns = i64::MAX;
    let mut max_ns = i64::MIN;
    let mut max_dur = 0i64;
    for s in spans {
        if s.start_time_ns > 0 && s.end_time_ns >= s.start_time_ns {
            min_ns = min_ns.min(s.start_time_ns);
            max_ns = max_ns.max(s.end_time_ns);
        }
        max_dur = max_dur.max(s.duration_us);
    }
    if min_ns < i64::MAX && max_ns >= min_ns {
        (max_ns - min_ns) / 1_000
    } else {
        max_dur
    }
}

fn row_to_trace_dto<R: Row>(r: R) -> TraceRecordDto
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let hooks_raw: String = r.get("hooks_json");
    let attrs_raw: String = r.get("attributes_json");
    let events_raw: String = r.get("events_json");
    TraceRecordDto {
        id: r.get("id"),
        cluster_id: r.get("cluster_id"),
        org_id: r.get("org_id"),
        node_id: r.get("node_id"),
        trace_id: r.get("trace_id"),
        span_id: r.get("span_id"),
        parent_span_id: non_empty_opt(&r.get::<String, _>("parent_span_id")),
        session_id: non_empty_opt(&r.get::<String, _>("session_id")),
        request_id: non_empty_opt(&r.get::<String, _>("request_id")),
        span_name: r.get("span_name"),
        span_kind: r.get("span_kind"),
        ts: r.get("ts"),
        ts_epoch: r.get("ts_epoch"),
        start_time_ns: r.get("start_time_ns"),
        end_time_ns: r.get("end_time_ns"),
        pillar: r.get("pillar"),
        method: r.get("method"),
        path: r.get("path"),
        route_id: non_empty_opt(&r.get::<String, _>("route_id")),
        upstream: non_empty_opt(&r.get::<String, _>("upstream")),
        upstream_endpoint: non_empty_opt(&r.get::<String, _>("upstream_endpoint")),
        status_code: r.get("status_code"),
        duration_us: r.get("duration_us"),
        ttfb_us: r.get("ttfb_us"),
        ttft_ms: r.get("ttft_ms"),
        key_id: non_empty_opt(&r.get::<String, _>("key_id")),
        team_id: non_empty_opt(&r.get::<String, _>("team_id")),
        model: non_empty_opt(&r.get::<String, _>("model")),
        provider_id: non_empty_opt(&r.get::<String, _>("provider_id")),
        mcp_server: non_empty_opt(&r.get::<String, _>("mcp_server")),
        mcp_tool: non_empty_opt(&r.get::<String, _>("mcp_tool")),
        mcp_method: non_empty_opt(&r.get::<String, _>("mcp_method")),
        mcp_outcome: non_empty_opt(&r.get::<String, _>("mcp_outcome")),
        guardrail_action: non_empty_opt(&r.get::<String, _>("guardrail_action")),
        guardrail_triggered: r.get::<i64, _>("guardrail_triggered") != 0,
        cache_status: non_empty_opt(&r.get::<String, _>("cache_status")),
        cost_nano_usd: r.get("cost_nano_usd"),
        saved_cost_nano_usd: r.get("saved_cost_nano_usd"),
        input_tokens: r.get("input_tokens"),
        output_tokens: r.get("output_tokens"),
        cached_tokens: r.get("cached_tokens"),
        revision: non_empty_opt(&r.get::<String, _>("revision")),
        hook_mask: non_empty_opt(&r.get::<String, _>("hook_mask")),
        hooks: serde_json::from_str(&hooks_raw).unwrap_or_default(),
        attributes: serde_json::from_str(&attrs_raw).unwrap_or_else(|_| json!({})),
        events: serde_json::from_str(&events_raw).unwrap_or_default(),
        status_ok: r.get::<i64, _>("status_ok") != 0,
        error_message: non_empty_opt(&r.get::<String, _>("error_message")),
    }
}

fn row_to_security_audit_record<R: Row>(r: R) -> SecurityAuditEventRecord
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let meta_raw: String = r.get("metadata_json");
    SecurityAuditEventRecord {
        id: r.get("id"),
        cluster_id: r.get("cluster_id"),
        org_id: r.get("org_id"),
        node_id: r.get("node_id"),
        ts: r.get("ts"),
        ts_epoch: r.get("ts_epoch"),
        source: r.get("source"),
        pillar: r.get("pillar"),
        category: r.get("category"),
        severity: r.get("severity"),
        action: r.get("action"),
        principal_id: non_empty_opt(&r.get::<String, _>("principal_id")),
        team_id: non_empty_opt(&r.get::<String, _>("team_id")),
        key_id: non_empty_opt(&r.get::<String, _>("key_id")),
        session_id: non_empty_opt(&r.get::<String, _>("session_id")),
        trace_id: non_empty_opt(&r.get::<String, _>("trace_id")),
        request_id: non_empty_opt(&r.get::<String, _>("request_id")),
        route_id: non_empty_opt(&r.get::<String, _>("route_id")),
        model: non_empty_opt(&r.get::<String, _>("model")),
        provider_id: non_empty_opt(&r.get::<String, _>("provider_id")),
        mcp_server: non_empty_opt(&r.get::<String, _>("mcp_server")),
        mcp_tool: non_empty_opt(&r.get::<String, _>("mcp_tool")),
        status_code: r.get("status_code"),
        redactions_applied: r.get("redactions_applied"),
        reason_code: non_empty_opt(&r.get::<String, _>("reason_code")),
        detail: r.get("detail"),
        metadata: serde_json::from_str(&meta_raw).unwrap_or_else(|_| json!({})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ConsoleStoreConfig, InitialBootstrapInput};
    use crate::models::{FinopsFilter, UpsertTeamInput};

    #[test]
    fn telemetry_rollup_sum_and_max_queries_cast_to_bigint() {
        use sqlx::postgres::PgTypeInfo;

        assert!(<i64 as sqlx::Type<sqlx::Postgres>>::compatible(
            &PgTypeInfo::with_name("INT8")
        ));
        assert!(!<i64 as sqlx::Type<sqlx::Postgres>>::compatible(
            &PgTypeInfo::with_name("NUMERIC")
        ));

        let sum_sql = metrics_summary_rollups_sql("metrics_rollups_1m", "cluster_id = $1");
        let ts_sql = metrics_timeseries_rollups_sql("metrics_rollups_1h", "cluster_id = $1");

        for sql in [&sum_sql, &ts_sql] {
            let agg_count = sql.matches("SUM(").count() + sql.matches("MAX(").count();
            assert_eq!(
                agg_count,
                sql.matches("AS BIGINT)").count(),
                "every SUM(...)/MAX(...) must be explicitly cast AS BIGINT: {sql}"
            );
        }

        let summary_cols = [
            "request_count",
            "error_4xx_count",
            "error_5xx_count",
            "total_duration_us",
            "total_ttfb_us",
            "ttfb_count",
            "total_ttft_ms",
            "ttft_count",
            "input_tokens",
            "output_tokens",
            "cached_tokens",
            "cost_nano_usd",
            "saved_cost_nano_usd",
            "cache_hits",
            "failover_count",
            "guardrail_blocks",
            "guardrail_redactions",
            "mcp_tool_calls",
            "mcp_tool_errors",
        ];
        for col in summary_cols {
            let expected = format!("CAST(COALESCE(SUM({col}), 0) AS BIGINT) AS {col}");
            assert!(
                sum_sql.contains(&expected),
                "missing `{expected}` in {sum_sql}"
            );
        }
        assert!(
            sum_sql
                .contains("CAST(COALESCE(MAX(max_duration_us), 0) AS BIGINT) AS max_duration_us"),
            "missing max_duration_us cast in {sum_sql}"
        );
    }

    #[tokio::test]
    async fn otlp_audit_parsing_finops_dedup_and_saved_cost_backfill() {
        let store = Arc::new(
            ConsoleStore::connect(ConsoleStoreConfig {
                database_url: "sqlite::memory:".to_owned(),
                master_key_encoded: None,
            })
            .await
            .unwrap(),
        );
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.test".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "super-secret-password".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();
        let actor = crate::models::AuditActor::system("test");
        let team = store
            .upsert_team(
                &boot.organization.id,
                "platform",
                UpsertTeamInput {
                    name: "Platform".to_owned(),
                    budget_usd: None,
                    soft_limit_usd: None,
                    budget_window: None,
                    max_key_budget_usd: None,
                    allowed_models: None,
                    allowed_providers: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let telemetry = TelemetryStore::from_store_lazy(Arc::clone(&store));

        // 1. Ingest OTLP span with string AND numeric intValue/timestamps + shunt.hooks + prompt redaction
        let now_ns = (Utc::now().timestamp() as u64) * 1_000_000_000;
        let otlp_json = json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "shunt"}},
                        {"key": "shunt.revision", "value": {"stringValue": "42"}}
                    ]
                },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "spanId": "bbbbbbbbbbbbbbbb",
                        "name": "POST /v1/chat/completions",
                        "kind": 2,
                        "startTimeUnixNano": now_ns.to_string(),
                        "endTimeUnixNano": now_ns + 250_000_000,
                        "attributes": [
                            {"key": "http.request.method", "value": {"stringValue": "POST"}},
                            {"key": "url.path", "value": {"stringValue": "/v1/chat/completions"}},
                            {"key": "http.route", "value": {"stringValue": "ai_chat"}},
                            {"key": "http.response.status_code", "value": {"intValue": 200}},
                            {"key": "shunt.request_id", "value": {"intValue": "77"}},
                            {"key": "shunt.session_id", "value": {"stringValue": "sess-alpha"}},
                            {"key": "shunt.ttfb_us", "value": {"intValue": "120000"}},
                            {"key": "shunt.hook_mask", "value": {"stringValue": "on_request_headers | on_complete"}},
                            {"key": "shunt.hooks", "value": {"stringValue": "[{\"plugin\":\"ai-virtual-keys\",\"hook\":\"on_request_headers\",\"duration_us\":15}]"}},
                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                            {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                            {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                            {"key": "gen_ai.response.model", "value": {"stringValue": "gpt-4o-mini"}},
                            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "1000"}},
                            {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 500}},
                            {"key": "shunt.ai.team", "value": {"stringValue": "platform"}},
                            {"key": "shunt.ai.ttft_ms", "value": {"doubleValue": 85.0}},
                            {"key": "shunt.ai.guardrail.action", "value": {"stringValue": "redact"}}
                        ],
                        "events": [{
                            "timeUnixNano": now_ns,
                            "name": "gen_ai.content.prompt",
                            "attributes": [
                                {"key": "gen_ai.prompt", "value": {"stringValue": "secret SSN 123-45-6789"}}
                            ]
                        }],
                        "status": {"code": 1}
                    }]
                }]
            }]
        });
        let otlp_req: OtlpExportTraceRequest = serde_json::from_value(otlp_json).unwrap();
        let inserted = telemetry
            .ingest_otlp_traces_batch(
                &boot.cluster.id,
                &boot.organization.id,
                "node-1",
                otlp_req.clone(),
            )
            .await
            .unwrap();
        assert_eq!(inserted.len(), 1);
        assert_eq!(inserted[0].pillar, "ai");
        assert_eq!(inserted[0].revision.as_deref(), Some("42"));
        assert_eq!(inserted[0].team_id.as_deref(), Some(team.id.as_str()));
        assert_eq!(inserted[0].hooks.len(), 1);
        assert!(inserted[0].cost_nano_usd > 0);
        // Prompt event must be redacted
        let ev_str = serde_json::to_string(&inserted[0].events).unwrap();
        assert!(!ev_str.contains("123-45-6789"));
        assert!(ev_str.contains("gen_ai.prompt_sha256"));

        // Duplicate OTLP retry must insert 0 rows and NOT double-count rollups or FinOps
        let retry_inserted = telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "node-1", otlp_req)
            .await
            .unwrap();
        assert_eq!(retry_inserted.len(), 0);

        // Matching ai-audit record for same (trace_id, request_id) must NOT double-count FinOps
        let audit_env = AuditIngestEnvelope::parse_json_bytes(
            &serde_json::to_vec(&json!({
                "schema_version": 1,
                "timestamp_unix_ms": (Utc::now().timestamp() as u64) * 1000,
                "request_id": 77,
                "trace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "route_id": "ai_chat",
                "team": "platform",
                "provider": "openai",
                "requested_model": "gpt-4o-mini",
                "served_model": "gpt-4o-mini",
                "stream": false,
                "status": 200,
                "duration_ms": 250,
                "prompt_tokens": 1000,
                "completion_tokens": 500,
                "guardrail_action": "redact",
                "prompt": "raw user prompt never stored",
                "redactions_applied": 1,
                "aborted_mid_stream": false
            }))
            .unwrap(),
        )
        .unwrap();
        telemetry
            .ingest_audit_events_batch(&boot.cluster.id, &boot.organization.id, "node-1", audit_env)
            .await
            .unwrap();

        let finops_before_cache = store
            .query_finops_summary(&FinopsFilter {
                org_id: boot.organization.id.clone(),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(finops_before_cache.total_requests, 1);
        assert_eq!(finops_before_cache.cost_nano_usd, inserted[0].cost_nano_usd);

        // Security audit must NOT contain raw prompt text
        let sec_page = telemetry
            .list_security_audit(&SecurityAuditFilter {
                cluster_id: Some(boot.cluster.id.clone()),
                limit: 20,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(sec_page.items.len(), 1);
        let sec_json = serde_json::to_string(&sec_page.items[0]).unwrap();
        assert!(!sec_json.contains("raw user prompt never stored"));
        assert!(sec_json.contains("prompt_sha256"));

        // 2. Reverse order on cache hit: ai-audit arrives BEFORE OTLP span carrying saved_cost_usd
        let cache_audit = AuditIngestEnvelope::parse_json_bytes(
            &serde_json::to_vec(&json!({
                "records": [{
                    "schema_version": 1,
                    "timestamp_unix_ms": (Utc::now().timestamp() as u64) * 1000,
                    "request_id": 88,
                    "trace_id": "cccccccccccccccccccccccccccccccc",
                    "team": "platform",
                    "provider": "openai",
                    "requested_model": "gpt-4o-mini",
                    "served_model": "gpt-4o-mini",
                    "cache_status": "hit",
                    "status": 200,
                    "duration_ms": 5,
                    "redactions_applied": 0,
                    "aborted_mid_stream": false
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        telemetry
            .ingest_audit_events_batch(
                &boot.cluster.id,
                &boot.organization.id,
                "node-1",
                cache_audit,
            )
            .await
            .unwrap();

        let cache_otlp: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "cccccccccccccccccccccccccccccccc",
                        "spanId": "dddddddddddddddd",
                        "name": "POST /v1/chat/completions",
                        "kind": 2,
                        "startTimeUnixNano": now_ns.to_string(),
                        "endTimeUnixNano": (now_ns + 5_000_000).to_string(),
                        "attributes": [
                            {"key": "http.request.method", "value": {"stringValue": "POST"}},
                            {"key": "url.path", "value": {"stringValue": "/v1/chat/completions"}},
                            {"key": "http.response.status_code", "value": {"intValue": 200}},
                            {"key": "shunt.request_id", "value": {"intValue": 88}},
                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                            {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                            {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                            {"key": "shunt.ai.team", "value": {"stringValue": "platform"}},
                            {"key": "shunt.ai.cache_status", "value": {"stringValue": "hit"}},
                            {"key": "shunt.ai.saved_cost_usd", "value": {"doubleValue": 0.00045}}
                        ],
                        "status": {"code": 1}
                    }]
                }]
            }]
        }))
        .unwrap();
        let cache_inserted = telemetry
            .ingest_otlp_traces_batch(
                &boot.cluster.id,
                &boot.organization.id,
                "node-1",
                cache_otlp,
            )
            .await
            .unwrap();
        assert_eq!(cache_inserted.len(), 1);
        assert_eq!(cache_inserted[0].cost_nano_usd, 0);
        assert_eq!(cache_inserted[0].saved_cost_nano_usd, 450_000);

        let finops_after_cache = store
            .query_finops_summary(&FinopsFilter {
                org_id: boot.organization.id.clone(),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(finops_after_cache.total_requests, 2);
        assert_eq!(finops_after_cache.saved_cost_nano_usd, 450_000);
        assert_eq!(finops_after_cache.cache_hits, 1);

        // Verify hourly rollup also received the backfilled saved_cost_nano_usd
        let ts = store
            .query_finops_timeseries(
                &FinopsFilter {
                    org_id: boot.organization.id.clone(),
                    limit: 100,
                    ..Default::default()
                },
                "hourly",
            )
            .await
            .unwrap();
        let rollup_saved: i64 = ts.iter().map(|b| b.saved_cost_nano_usd).sum();
        assert_eq!(rollup_saved, 450_000);

        // Verify ttft_p95_ms from ttft_hist_json (> 0 because first AI span had ttft_ms = 85.0)
        let now_ep = Utc::now().timestamp();
        let metrics = telemetry
            .get_metrics_summary(&MetricsFilter {
                cluster_id: boot.cluster.id.clone(),
                window: "1h".to_owned(),
                from_epoch: now_ep - 3600,
                to_epoch: now_ep + 60,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            metrics.ai.ttft_p95_ms > 0.0,
            "expected ttft_p95_ms > 0, got {}",
            metrics.ai.ttft_p95_ms
        );
        assert!(metrics.http.p95_latency_ms > 0.0);
        assert!(metrics.http.avg_ttfb_ms > 0.0);

        // 3. Ingest mcp-telemetry loop_break_repeats events + verify active mcp_incidents + loop_breaker_trips + cursor pagination
        let mcp_env = AuditIngestEnvelope::parse_json_bytes(
            &serde_json::to_vec(&json!({
                "events": [
                    {
                        "schema_version": 1,
                        "source": "mcp-telemetry",
                        "category": "mcp_rate_limit",
                        "severity": "high",
                        "timestamp_unix_ms": (now_ep as u64) * 1000,
                        "request_id": 501,
                        "trace_id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                        "principal_id": "agent-loop",
                        "mcp_server": "github",
                        "mcp_method": "tools/call",
                        "mcp_tool": "github__list_issues",
                        "mcp_session_id": "sess-loop",
                        "mcp_outcome": "loop_broken",
                        "loop_break_repeats": 5,
                        "reason_code": "loop_breaker",
                        "status": 429,
                        "duration_ms": 2
                    },
                    {
                        "schema_version": 1,
                        "source": "mcp-telemetry",
                        "category": "mcp_rate_limit",
                        "severity": "high",
                        "timestamp_unix_ms": ((now_ep + 1) as u64) * 1000,
                        "request_id": 502,
                        "trace_id": "ffffffffffffffffffffffffffffffff",
                        "principal_id": "agent-loop",
                        "mcp_server": "github",
                        "mcp_method": "tools/call",
                        "mcp_tool": "github__list_issues",
                        "mcp_session_id": "sess-loop",
                        "mcp_outcome": "loop_broken",
                        "loop_break_repeats": 6,
                        "reason_code": "loop_breaker",
                        "status": 429,
                        "duration_ms": 2
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        telemetry
            .ingest_audit_events_batch(&boot.cluster.id, &boot.organization.id, "node-1", mcp_env)
            .await
            .unwrap();

        let incidents = store
            .list_mcp_incidents(&boot.cluster.id, Some("active"))
            .await
            .unwrap();
        assert_eq!(
            incidents.len(),
            1,
            "loop-breaker incidents should deduplicate active row"
        );
        assert_eq!(incidents[0].kind, "loop_breaker");

        let metrics2 = telemetry
            .get_metrics_summary(&MetricsFilter {
                cluster_id: boot.cluster.id.clone(),
                window: "1h".to_owned(),
                from_epoch: now_ep - 3600,
                to_epoch: now_ep + 60,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(metrics2.mcp.loop_breaker_trips, 2);

        let p1 = telemetry
            .list_security_audit(&SecurityAuditFilter {
                cluster_id: Some(boot.cluster.id.clone()),
                limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(p1.items.len(), 2);
        let cur = p1.next_cursor.unwrap();
        let p2 = telemetry
            .list_security_audit(&SecurityAuditFilter {
                cluster_id: Some(boot.cluster.id.clone()),
                limit: 2,
                cursor: Some(cur),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(p2.items.len(), 1);
    }

    #[tokio::test]
    async fn rollup_key_btreemap_deterministic_ord_and_multi_batch_merge() {
        let store = Arc::new(
            ConsoleStore::connect(ConsoleStoreConfig {
                database_url: "sqlite::memory:".to_owned(),
                master_key_encoded: None,
            })
            .await
            .unwrap(),
        );
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.test".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "super-secret-password".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();
        let telemetry = TelemetryStore::from_store_lazy(Arc::clone(&store));

        let make_key = |epoch: i64, route: &str| {
            RollupKey::from_epoch(
                epoch,
                "%Y-%m-%dT%H:%M:00Z",
                RollupDims {
                    cluster_id: boot.cluster.id.clone(),
                    org_id: boot.organization.id.clone(),
                    pillar: "http".to_owned(),
                    route_id: route.to_owned(),
                    model: String::new(),
                    provider_id: String::new(),
                    mcp_server: String::new(),
                    mcp_tool: String::new(),
                },
            )
        };

        let k_a = make_key(1_700_000_040, "alpha");
        let k_b = make_key(1_700_000_040, "beta");
        let k_c = make_key(1_700_000_100, "alpha");

        let mut map_forward = BTreeMap::new();
        map_forward.insert(k_a.clone(), RollupDelta::default());
        map_forward.insert(k_b.clone(), RollupDelta::default());
        map_forward.insert(k_c.clone(), RollupDelta::default());

        let mut map_reverse = BTreeMap::new();
        map_reverse.insert(k_c.clone(), RollupDelta::default());
        map_reverse.insert(k_b.clone(), RollupDelta::default());
        map_reverse.insert(k_a.clone(), RollupDelta::default());

        let order_fwd: Vec<_> = map_forward.keys().cloned().collect();
        let order_rev: Vec<_> = map_reverse.keys().cloned().collect();
        assert_eq!(order_fwd, vec![k_a.clone(), k_b.clone(), k_c.clone()]);
        assert_eq!(order_fwd, order_rev);

        // Batch 1 inserted in forward order
        let mut batch1 = BTreeMap::new();
        let mut d1 = RollupDelta {
            request_count: 2,
            total_duration_us: 1_000,
            max_duration_us: 700,
            ..Default::default()
        };
        d1.latency_hist[2] = 2;
        batch1.insert(k_a.clone(), d1);
        batch1.insert(
            k_b.clone(),
            RollupDelta {
                request_count: 1,
                total_duration_us: 500,
                max_duration_us: 500,
                ..Default::default()
            },
        );
        let mut wtx1 = telemetry.begin_write_tx().await.unwrap();
        apply_rollup_deltas_tx(&mut wtx1, telemetry.db_kind, "metrics_rollups_1m", &batch1)
            .await
            .unwrap();
        wtx1.commit().await.unwrap();

        // Batch 2 inserted in reverse order (overlapping k_b, k_a + new k_c)
        let mut batch2 = BTreeMap::new();
        batch2.insert(
            k_c.clone(),
            RollupDelta {
                request_count: 3,
                total_duration_us: 900,
                max_duration_us: 400,
                ..Default::default()
            },
        );
        batch2.insert(
            k_b.clone(),
            RollupDelta {
                request_count: 4,
                error_5xx_count: 1,
                total_duration_us: 2_000,
                max_duration_us: 900,
                ..Default::default()
            },
        );
        let mut d2_a = RollupDelta {
            request_count: 1,
            total_duration_us: 250,
            max_duration_us: 250,
            ..Default::default()
        };
        d2_a.latency_hist[2] = 1;
        d2_a.latency_hist[4] = 1;
        batch2.insert(k_a.clone(), d2_a);

        let mut wtx2 = telemetry.begin_write_tx().await.unwrap();
        apply_rollup_deltas_tx(&mut wtx2, telemetry.db_kind, "metrics_rollups_1m", &batch2)
            .await
            .unwrap();
        wtx2.commit().await.unwrap();

        let summary = telemetry
            .get_metrics_summary(&MetricsFilter {
                cluster_id: boot.cluster.id.clone(),
                window: "1h".to_owned(),
                from_epoch: 1_700_000_000,
                to_epoch: 1_700_000_200,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(summary.http.total_requests, 11);
        assert_eq!(summary.http.error_5xx_count, 1);

        let ts = telemetry
            .get_metrics_timeseries(&MetricsFilter {
                cluster_id: boot.cluster.id.clone(),
                window: "1h".to_owned(),
                from_epoch: 1_700_000_000,
                to_epoch: 1_700_000_200,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ts.points.len(), 2);
        assert_eq!(ts.points[0].http_requests, 8);
        assert_eq!(ts.points[1].http_requests, 3);
    }

    #[tokio::test]
    async fn developer_trace_correlation_filters_cross_team_session_spans_and_events() {
        let store = Arc::new(
            ConsoleStore::connect(ConsoleStoreConfig {
                database_url: "sqlite::memory:".to_owned(),
                master_key_encoded: None,
            })
            .await
            .unwrap(),
        );
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.test".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "super-secret-password".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();
        let actor = crate::models::AuditActor::system("test");
        let team_a = store
            .upsert_team(
                &boot.organization.id,
                "team-a",
                UpsertTeamInput {
                    name: "Team A".to_owned(),
                    budget_usd: None,
                    soft_limit_usd: None,
                    budget_window: None,
                    max_key_budget_usd: None,
                    allowed_models: None,
                    allowed_providers: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        let team_b = store
            .upsert_team(
                &boot.organization.id,
                "team-b",
                UpsertTeamInput {
                    name: "Team B".to_owned(),
                    budget_usd: None,
                    soft_limit_usd: None,
                    budget_window: None,
                    max_key_budget_usd: None,
                    allowed_models: None,
                    allowed_providers: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let vk_a = store
            .create_virtual_key(
                &boot.organization.id,
                serde_json::from_value(json!({
                    "name": "vk-a",
                    "cluster": boot.cluster.id,
                    "team_id": team_a.id
                }))
                .unwrap(),
                &actor,
            )
            .await
            .unwrap()
            .key;
        let vk_b = store
            .create_virtual_key(
                &boot.organization.id,
                serde_json::from_value(json!({
                    "name": "vk-b",
                    "cluster": boot.cluster.id,
                    "team_id": team_b.id
                }))
                .unwrap(),
                &actor,
            )
            .await
            .unwrap()
            .key;

        // Register MCP agents bound to team-a and team-b sharing the same session_id
        store
            .upsert_mcp_agent(
                &boot.cluster.id,
                "agent-a",
                crate::models::UpsertMcpAgentInput {
                    name: Some("Agent A".to_owned()),
                    team_id: Some(team_a.id.clone()),
                    ..Default::default()
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        store
            .upsert_mcp_agent(
                &boot.cluster.id,
                "agent-b",
                crate::models::UpsertMcpAgentInput {
                    name: Some("Agent B".to_owned()),
                    team_id: Some(team_b.id.clone()),
                    ..Default::default()
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let shared_session = "shared-sess-collide";
        let _app_a = store
            .request_or_reuse_mcp_approval(
                &boot.cluster.id,
                "node-1",
                crate::models::CreateMcpApprovalRpcInput {
                    principal_id: "agent-a".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__create_issue".to_owned(),
                    canonical_args_sha256: "sha256:aaaa".to_owned(),
                    arguments_redacted: json!({}),
                    mode: "async".to_owned(),
                    wait_timeout_secs: 60,
                    session_id: Some(shared_session.to_owned()),
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();
        let _app_b = store
            .request_or_reuse_mcp_approval(
                &boot.cluster.id,
                "node-1",
                crate::models::CreateMcpApprovalRpcInput {
                    principal_id: "agent-b".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__delete_repo".to_owned(),
                    canonical_args_sha256: "sha256:bbbb".to_owned(),
                    arguments_redacted: json!({}),
                    mode: "async".to_owned(),
                    wait_timeout_secs: 60,
                    session_id: Some(shared_session.to_owned()),
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();

        let telemetry = TelemetryStore::from_store_lazy(Arc::clone(&store));
        let now_ns = (Utc::now().timestamp() as u64) * 1_000_000_000;
        let otlp_req: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [
                        {
                            "traceId": "1111111111111111111111111111111a",
                            "spanId": "aaaaaaaaaaaaaaaa",
                            "name": "POST /v1/chat/completions",
                            "kind": 2,
                            "startTimeUnixNano": now_ns.to_string(),
                            "endTimeUnixNano": (now_ns + 10_000_000).to_string(),
                            "attributes": [
                                {"key": "shunt.session_id", "value": {"stringValue": shared_session}},
                                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                                {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": 100}},
                                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 50}},
                                {"key": "shunt.ai.key_id", "value": {"stringValue": vk_a.id}},
                                {"key": "shunt.ai.team", "value": {"stringValue": team_a.id}},
                                {"key": "shunt.ai.cost_nano_usd", "value": {"intValue": 1000}},
                                {"key": "shunt.ai.guardrail.action", "value": {"stringValue": "warn"}}
                            ],
                            "status": {"code": 1}
                        },
                        {
                            "traceId": "2222222222222222222222222222222b",
                            "spanId": "bbbbbbbbbbbbbbbb",
                            "name": "POST /v1/chat/completions",
                            "kind": 2,
                            "startTimeUnixNano": (now_ns + 20_000_000).to_string(),
                            "endTimeUnixNano": (now_ns + 30_000_000).to_string(),
                            "attributes": [
                                {"key": "shunt.session_id", "value": {"stringValue": shared_session}},
                                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                                {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": 900}},
                                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 450}},
                                {"key": "shunt.ai.key_id", "value": {"stringValue": vk_b.id}},
                                {"key": "shunt.ai.team", "value": {"stringValue": team_b.id}},
                                {"key": "shunt.ai.cost_nano_usd", "value": {"intValue": 99000}},
                                {"key": "shunt.ai.guardrail.action", "value": {"stringValue": "block"}}
                            ],
                            "status": {"code": 1}
                        }
                    ]
                }]
            }]
        }))
        .unwrap();
        telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "node-1", otlp_req)
            .await
            .unwrap();

        // Developer A (scoped strictly to team_a + vk_a) queries trace A with include_session=true
        let dev_a_teams = vec![team_a.id.clone()];
        let dev_a_keys = vec![vk_a.id.clone()];
        let corr_a = telemetry
            .get_trace_correlation(
                &boot.cluster.id,
                "1111111111111111111111111111111a",
                true,
                Some((&dev_a_teams, &dev_a_keys)),
            )
            .await
            .unwrap();

        assert_eq!(corr_a.session_spans.len(), 1);
        assert_eq!(
            corr_a.session_spans[0].trace_id,
            "1111111111111111111111111111111a"
        );
        assert_eq!(corr_a.ai_usage_events.len(), 1);
        assert_eq!(corr_a.ai_usage_events[0].key_id, vk_a.id);
        assert_eq!(corr_a.security_audit_events.len(), 1);
        assert_eq!(
            corr_a.security_audit_events[0].key_id.as_deref(),
            Some(vk_a.id.as_str())
        );
        assert_eq!(corr_a.mcp_approvals.len(), 1);
        assert_eq!(corr_a.mcp_approvals[0].principal_id, "agent-a");
        assert_eq!(corr_a.session_totals.total_spans, 1);
        assert_eq!(corr_a.session_totals.total_cost_nano_usd, 1000);
        assert_eq!(corr_a.session_totals.input_tokens, 100);

        // Developer A cannot directly access team_b trace
        let denied = telemetry
            .get_trace_correlation(
                &boot.cluster.id,
                "2222222222222222222222222222222b",
                true,
                Some((&dev_a_teams, &dev_a_keys)),
            )
            .await;
        assert!(matches!(denied, Err(ConsoleError::Forbidden(_))));

        // Multi-team Developer (bound to both team_a and team_b) sees both
        let dev_ab_teams = vec![team_a.id.clone(), team_b.id.clone()];
        let corr_ab = telemetry
            .get_trace_correlation(
                &boot.cluster.id,
                "1111111111111111111111111111111a",
                true,
                Some((&dev_ab_teams, &[])),
            )
            .await
            .unwrap();
        assert_eq!(corr_ab.session_spans.len(), 2);
        assert_eq!(corr_ab.session_totals.total_cost_nano_usd, 100_000);
    }

    #[tokio::test]
    async fn list_traces_after_id_handles_filtered_overflow_and_omitted_start_time() {
        let store = Arc::new(
            ConsoleStore::connect(ConsoleStoreConfig {
                database_url: "sqlite::memory:".to_owned(),
                master_key_encoded: None,
            })
            .await
            .unwrap(),
        );
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.test".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "super-secret-password".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();
        let telemetry = TelemetryStore::from_store_lazy(Arc::clone(&store));

        // 1. Anchor span with explicit startTimeUnixNano slightly in the future (+100ms in current second)
        let now_sec = Utc::now().timestamp() as u64;
        let anchor_ns = now_sec * 1_000_000_000 + 900_000_000;
        let anchor_req: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "aaaa0000000000000000000000000000",
                        "spanId": "aaaa000000000001",
                        "name": "POST /v1/chat/completions",
                        "startTimeUnixNano": anchor_ns.to_string(),
                        "endTimeUnixNano": (anchor_ns + 1_000_000).to_string(),
                        "attributes": [
                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                            {"key": "shunt.ai.team", "value": {"stringValue": "team-a"}}
                        ]
                    }]
                }]
            }]
        }))
        .unwrap();
        let anchor = telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "n1", anchor_req)
            .await
            .unwrap();
        let anchor_id = anchor[0].id.clone();

        // 2. Same-second span omitting `startTimeUnixNano` completely (must get wall-clock start_time_ns > 0 AND higher ingest_seq)
        let omitted_req: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "aaaa0000000000000000000000000001",
                        "spanId": "aaaa000000000002",
                        "name": "POST /v1/chat/completions",
                        "attributes": [
                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                            {"key": "shunt.ai.team", "value": {"stringValue": "team-a"}}
                        ]
                    }]
                }]
            }]
        }))
        .unwrap();
        let omitted = telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "n1", omitted_req)
            .await
            .unwrap();
        assert!(
            omitted[0].start_time_ns > 0,
            "omitted startTimeUnixNano should initialize from wall-clock ns"
        );

        // 3. Ingest 210 non-matching HTTP spans, then 1 matching AI span
        let mut noise_spans = Vec::with_capacity(210);
        for i in 0..210u64 {
            noise_spans.push(json!({
                "traceId": format!("bbbb{i:028x}"),
                "spanId": format!("bbbb{i:012x}"),
                "name": format!("GET /noise/{i}"),
                "startTimeUnixNano": (anchor_ns + i + 1).to_string(),
                "endTimeUnixNano": (anchor_ns + i + 2).to_string(),
                "attributes": [
                    {"key": "http.request.method", "value": {"stringValue": "GET"}},
                    {"key": "shunt.ai.team", "value": {"stringValue": "team-b"}}
                ]
            }));
        }
        let noise_req: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{ "scopeSpans": [{ "spans": noise_spans }] }]
        }))
        .unwrap();
        telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "n1", noise_req)
            .await
            .unwrap();

        let target_req: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "cccc0000000000000000000000000002",
                        "spanId": "cccc000000000003",
                        "name": "POST /v1/chat/completions",
                        "startTimeUnixNano": (anchor_ns + 500).to_string(),
                        "endTimeUnixNano": (anchor_ns + 600).to_string(),
                        "attributes": [
                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                            {"key": "shunt.ai.team", "value": {"stringValue": "team-a"}}
                        ]
                    }]
                }]
            }]
        }))
        .unwrap();
        telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "n1", target_req)
            .await
            .unwrap();

        // Replay filtered by pillar=ai and developer_team_ids=[team-a] with limit=200 must recover BOTH omitted & target spans
        let filter = TraceSearchFilter {
            cluster_id: boot.cluster.id.clone(),
            pillar: Some("ai".to_owned()),
            developer_team_ids: Some(vec!["team-a".to_owned()]),
            ..Default::default()
        };
        let replayed = telemetry
            .list_traces_after_id(&filter, &anchor_id, 200)
            .await
            .unwrap();
        let trace_ids: Vec<&str> = replayed.iter().map(|r| r.trace_id.as_str()).collect();
        assert_eq!(
            trace_ids,
            vec![
                "aaaa0000000000000000000000000001",
                "cccc0000000000000000000000000002",
            ]
        );
    }
}
