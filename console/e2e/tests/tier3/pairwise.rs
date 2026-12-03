use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::stream::{self, FuturesUnordered, StreamExt};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use shunt_console_e2e::client::{
    ApiResponse, ConsoleClient, McpClient, McpRpcResponse, OtlpSpanInput, OtlpTraceBuilder,
};
use shunt_console_e2e::fixtures::{
    canonical_args_sha256, count_table_rows, minimal_http_toml, sha256_prefixed,
    tamper_admin_audit_row,
};
use shunt_console_e2e::harness::{
    BootstrappedCluster, ConsoleProcess, ShuntNodeOpts, ShuntNodeProcess, poll_until,
    run_console_audit_verify,
};
use shunt_console_e2e::mocks::{
    HttpEchoMock, LlmMockRule, LlmMockServer, McpMockConfig, McpMockServer,
};
use uuid::Uuid;

// =============================================================================
// Local Tier 3 Helpers (`console/e2e/src/*` is read-only to M-E2E-4)
// =============================================================================

async fn patch_json_if_match<T: Serialize>(
    client: &ConsoleClient,
    path: &str,
    etag: &str,
    payload: &T,
) -> Result<ApiResponse, String> {
    let bytes = Bytes::from(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
    client
        .request(
            Method::PATCH,
            path,
            &[("if-match", etag)],
            Some(("application/json".to_owned(), bytes)),
        )
        .await
}

async fn poll_mcp_initialize(client: &mut McpClient, timeout: Duration) -> McpRpcResponse {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.initialize().await
            && resp.is_ok()
        {
            return resp;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for MCP initialize"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

async fn poll_mcp_call<F>(
    client: &mut McpClient,
    tool: &str,
    args: Value,
    timeout: Duration,
    mut pred: F,
) -> McpRpcResponse
where
    F: FnMut(&McpRpcResponse) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.tools_call(tool, args.clone()).await
            && pred(&resp)
        {
            return resp;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for MCP tools/call `{tool}`"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

fn backdate_trace_records(db_path: &Path, seconds_ago: i64) -> Result<usize, String> {
    let conn = Connection::open(db_path)
        .map_err(|e| format!("failed to open sqlite `{}`: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("failed to set busy_timeout: {e}"))?;

    let mut stmt = conn
        .prepare("PRAGMA table_info(trace_records)")
        .map_err(|e| format!("PRAGMA table_info(trace_records) failed: {e}"))?;
    let cols: Vec<(String, String)> = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(1)?, row.get::<_, String>(2)?))
        })
        .map_err(|e| format!("read trace_records schema failed: {e}"))?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);

    let past_dt = Utc::now() - ChronoDuration::seconds(seconds_ago);
    let past_rfc3339 = past_dt.to_rfc3339();
    let past_ns = past_dt.timestamp_nanos_opt().unwrap_or(0);
    let past_ms = past_dt.timestamp_millis();
    let past_secs = past_dt.timestamp();

    let mut total_updated = 0usize;
    for (col_name, col_type) in cols {
        let lc = col_name.to_ascii_lowercase();
        if !matches!(
            lc.as_str(),
            "started_at"
                | "ended_at"
                | "created_at"
                | "ts"
                | "ts_epoch"
                | "ts_unix_ms"
                | "started_at_ns"
                | "ended_at_ns"
                | "start_time_ns"
                | "start_ns"
                | "end_ns"
        ) {
            continue;
        }
        let is_int = col_type.to_ascii_uppercase().contains("INT");
        let sql = format!("UPDATE trace_records SET {col_name} = ?1");
        let affected = if is_int {
            let val = if lc.ends_with("_ns") {
                past_ns
            } else if lc == "ts_epoch" {
                past_secs
            } else {
                past_ms
            };
            conn.execute(&sql, params![val])
        } else {
            conn.execute(&sql, params![past_rfc3339])
        }
        .map_err(|e| format!("backdate trace_records.{col_name} failed: {e}"))?;
        total_updated = total_updated.max(affected);
    }
    Ok(total_updated)
}

fn count_rollup_rows(db_path: &Path, table: &str) -> Result<i64, String> {
    const ALLOWED: &[&str] = &[
        "metrics_rollups_1m",
        "metrics_rollups_1h",
        "metrics_rollups_1d",
        "metrics_rollups_daily",
        "ai_spend_rollups_hourly",
        "ai_spend_rollups_daily",
    ];
    if !ALLOWED.contains(&table) {
        return Err(format!("rollup table `{table}` not in allowlist"));
    }
    let conn = Connection::open(db_path)
        .map_err(|e| format!("failed to open sqlite `{}`: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("failed to set busy_timeout: {e}"))?;
    let sql = format!("SELECT COUNT(*) FROM {table}");
    conn.query_row(&sql, [], |r| r.get(0))
        .map_err(|e| format!("count rows on `{table}` failed: {e}"))
}

fn proxy_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .expect("proxy reqwest client")
}

fn hook_mask_has(val: &Value, snake_name: &str) -> bool {
    let upper = snake_name.to_ascii_uppercase();
    match val {
        Value::Array(arr) => arr.iter().any(|item| {
            item.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(snake_name) || s == upper)
        }),
        Value::String(s) => s.to_ascii_lowercase().contains(snake_name),
        _ => false,
    }
}

async fn create_role_token(client: &ConsoleClient, org: &str, role: &str, name: &str) -> String {
    let resp = client
        .post_json(
            &format!("/api/v1/orgs/{org}/api-tokens"),
            &json!({ "name": name, "role": role }),
        )
        .await
        .expect("create role token");
    resp.assert_status(StatusCode::CREATED);
    resp.value()["plaintext_token"]
        .as_str()
        .expect("plaintext_token")
        .to_owned()
}

async fn create_team_member_client(
    cluster: &BootstrappedCluster,
    email: &str,
    password: &str,
    role: &str,
    team: &str,
) -> ConsoleClient {
    let resp = cluster
        .client
        .post_json(
            &format!("/api/v1/orgs/{}/users", cluster.org_slug),
            &json!({
                "email": email,
                "display_name": email,
                "password": password,
                "role": role,
                "team_id": team,
            }),
        )
        .await
        .expect("create team user");
    resp.assert_status(StatusCode::CREATED);

    let client = cluster.client.without_auth();
    client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": email, "password": password }),
        )
        .await
        .expect("login team user")
        .assert_status(StatusCode::OK);
    client
}

fn vk_id(val: &Value) -> String {
    val["key"]["id"]
        .as_str()
        .or_else(|| val["virtual_key"]["id"].as_str())
        .or_else(|| val["id"].as_str())
        .expect("virtual key id")
        .to_owned()
}

fn extract_items(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    for key in [
        "items",
        "approvals",
        "tools",
        "entries",
        "traces",
        "rules",
        "events",
    ] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            return arr.clone();
        }
    }
    Vec::new()
}

fn sum_csv_i64_column(csv_body: &str, col_name: &str) -> i64 {
    let mut lines = csv_body.lines().filter(|l| !l.trim().is_empty());
    let header = lines.next().expect("CSV header line");
    let col_idx = header
        .split(',')
        .position(|h| h.trim().trim_matches('"') == col_name)
        .unwrap_or_else(|| panic!("CSV column `{col_name}` missing in header: {header}"));
    let mut sum = 0i64;
    for line in lines {
        let fields: Vec<&str> = line.split(',').collect();
        let raw = fields
            .get(col_idx)
            .unwrap_or_else(|| panic!("missing column {col_idx} in CSV row: {line}"))
            .trim()
            .trim_matches('"');
        let val: i64 = raw
            .parse()
            .unwrap_or_else(|e| panic!("non-integer `{raw}` in `{col_name}`: {e}"));
        sum = sum.checked_add(val).expect("CSV i64 overflow");
    }
    sum
}

fn now_ns() -> u64 {
    Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or(1_700_000_000_000_000_000) as u64
}

fn new_traceparent() -> (String, String) {
    let trace_id = Uuid::new_v4().simple().to_string();
    let span_id = Uuid::new_v4().simple().to_string()[..16].to_owned();
    let tp = format!("00-{trace_id}-{span_id}-01");
    (trace_id, tp)
}

#[derive(Default)]
struct AiTomlOpts<'a> {
    listen_addr: &'a str,
    primary_llm_url: &'a str,
    secondary_llm_url: Option<&'a str>,
    enable_telemetry: bool,
    enable_guardrails: bool,
    enable_cache: bool,
    enable_budget: bool,
    enable_audit: bool,
}

fn ai_governed_toml(opts: AiTomlOpts<'_>) -> String {
    let AiTomlOpts {
        listen_addr,
        primary_llm_url,
        secondary_llm_url,
        enable_telemetry,
        enable_guardrails,
        enable_cache,
        enable_budget,
        enable_audit,
    } = opts;
    let telemetry_block = if enable_telemetry {
        r#"
[telemetry]
enabled = true
backend = "otlp_http"
service_name = "shunt-e2e"
flush_interval_ms = 150
batch_size = 1

[[plugins]]
name = "otel-trace"
[plugins.config]
sample_rate = 1.0
respect_parent_sampling = true
propagate_headers = true
emit_response_header = true
"#
        .to_owned()
    } else {
        String::new()
    };

    let secondary_upstream = secondary_llm_url
        .map(|u| {
            format!(
                r#"
[[upstreams]]
name = "ai_openai_secondary"
endpoints = ["{u}"]
"#
            )
        })
        .unwrap_or_default();

    let prod_chat_rule = if secondary_llm_url.is_some() {
        r#"
[[routes.plugins.config.rules]]
pattern = "prod-chat"
strategy = "priority"
targets = [
  { provider = "openai_primary", model = "gpt-4o-mini", upstream = "ai_openai" },
  { provider = "openai_secondary", model = "gpt-4o-mini", upstream = "ai_openai_secondary" }
]
"#
    } else {
        ""
    };

    let guardrails_plugin = if enable_guardrails {
        r#"
[[routes.plugins]]
name = "ai-guardrails"
[routes.plugins.config]
presets = ["pii"]
action = "redact"
redaction_mode = "mask"
prompt_injection_action = "block"
emit_headers = true

[[routes.plugins.config.keyword_rules]]
name = "forbidden_token_block"
keywords = ["FORBIDDEN_TOKEN"]
action = "block"

[[routes.plugins.config.regex_rules]]
name = "aws_key_block"
pattern = "AKIA[0-9A-Z]{16}"
action = "block"
"#
    } else {
        ""
    };

    let cache_plugin = if enable_cache {
        r#"
[[routes.plugins]]
name = "ai-cache"
[routes.plugins.config]
ttl_secs = 60
scope = "virtual_key"
require_deterministic = true
emit_headers = true
"#
    } else {
        ""
    };

    let budget_plugin = if enable_budget {
        r#"
[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "virtual_key"
mode = "hard"
reject_status = 429
window = "daily"
use_builtin_pricing = false
sync_namespace = "ai.budgets"
pricing_sync_namespace = "ai.pricing"

[routes.plugins.config.default_pricing]
input_per_million_usd = 2.0
output_per_million_usd = 8.0
cached_input_per_million_usd = 0.5
"#
    } else {
        ""
    };

    let secondary_provider = if secondary_llm_url.is_some() {
        r#"
[routes.plugins.config.providers.openai_primary]
dialect = "openai_compatible"
auth = { type = "bearer", api_key = "sk-mock-primary" }
include_stream_usage = true

[routes.plugins.config.providers.openai_secondary]
dialect = "openai_compatible"
auth = { type = "bearer", api_key = "sk-mock-secondary" }
include_stream_usage = true
"#
    } else {
        ""
    };

    let failover_plugin = if secondary_llm_url.is_some() {
        r#"
[[routes.plugins]]
name = "ai-failover"
[routes.plugins.config]
retry_statuses = [503]
cooldown_ms = 5000
failure_threshold = 1
"#
    } else {
        ""
    };

    let audit_plugin = if enable_audit {
        r#"
[[routes.plugins]]
name = "ai-audit"
[routes.plugins.config]
include_prompt = true
include_completion = true
redact_pii = true
redact_secrets = true
redaction_mode = "mask"
[routes.plugins.config.otlp_events]
enabled = true
"#
    } else {
        ""
    };

    format!(
        r#"[server]
listen = "{listen_addr}"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false
{telemetry_block}
[[upstreams]]
name = "ai_openai"
endpoints = ["{primary_llm_url}"]
{secondary_upstream}
[[routes]]
id = "ai_chat"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"
max_attempts = 3

[[routes.plugins]]
name = "ai-virtual-keys"
[routes.plugins.config]
sync_namespace = "ai.virtual_keys"
strip_key_header = true

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
max_body_bytes = 2097152
auto_max_attempts = true
include_routing_headers = true

[[routes.plugins.config.rules]]
pattern = "gpt-*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]
{prod_chat_rule}{guardrails_plugin}{cache_plugin}{budget_plugin}
[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
response_headers = true

[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock-openai" }}
include_stream_usage = true
{secondary_provider}{failover_plugin}
[[routes.plugins]]
name = "ai-usage-tracker"
[routes.plugins.config]
log_usage = true
{audit_plugin}"#
    )
}

fn mcp_full_mock_config() -> McpMockConfig {
    McpMockConfig {
        tools: vec![
            json!({
                "name": "list_issues",
                "description": "List repository issues",
                "inputSchema": {
                    "type": "object",
                    "properties": { "repo": { "type": "string" } }
                }
            }),
            json!({
                "name": "create_issue",
                "description": "Create a repository issue",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": { "type": "string" },
                        "title": { "type": "string" }
                    },
                    "required": ["repo", "title"]
                }
            }),
            json!({
                "name": "delete_repo",
                "description": "Delete repository",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": { "type": "string" },
                        "confirm": { "type": "boolean" }
                    },
                    "required": ["repo"]
                }
            }),
        ],
        ..Default::default()
    }
}

fn mcp_governed_toml(listen_addr: &str, mcp_mock_url: &str, enable_telemetry: bool) -> String {
    let telemetry_block = if enable_telemetry {
        r#"
[telemetry]
enabled = true
backend = "otlp_http"
service_name = "shunt-e2e"
flush_interval_ms = 150
batch_size = 1

[[plugins]]
name = "otel-trace"
[plugins.config]
sample_rate = 1.0
respect_parent_sampling = true
propagate_headers = true
emit_response_header = true
"#
        .to_owned()
    } else {
        String::new()
    };

    format!(
        r#"[server]
listen = "{listen_addr}"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false
{telemetry_block}
[[upstreams]]
name = "mcp_github"
endpoints = ["{mcp_mock_url}"]

[[routes]]
id = "mcp_main"
path_prefix = "/mcp"
methods = ["GET", "POST", "DELETE"]
upstream = "mcp_github"

[[routes.plugins]]
name = "mcp-auth"
[routes.plugins.config]
sync_namespace = "mcp.agent_acls"
kill_switch_namespace = "mcp.kill_switch"
strip_key_header = true
bind_session_to_principal = true

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config]
max_body_bytes = 2097152

[routes.plugins.config.servers.github]
upstream = "mcp_github"
endpoint = "{mcp_mock_url}/mcp"
path = "/mcp"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
sync_namespace = "mcp.agent_acls"
approvals_namespace = "mcp.approvals"
kill_switch_namespace = "mcp.kill_switch"
console_managed = true
argument_detectors = ["aws_key", "private_key"]
argument_action = "block"

[[routes.plugins]]
name = "mcp-telemetry"
[routes.plugins.config]
log_calls = true
inspect_tool_errors = true
"#
    )
}

// =============================================================================
// T3-P01 .. T3-P20: 20 Pairwise Cross-Feature Combinatorial Tests (F1..F20)
// =============================================================================

#[tokio::test]
async fn t3_p01_canary_drift_status_and_rollback_recovery() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut canary_opts =
        ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    canary_opts.node_name = Some("canary-1".to_owned());
    canary_opts.node_labels = Some("ring=canary".to_owned());
    let _canary = cluster.spawn_node(canary_opts).await;

    let mut stable_opts =
        ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    stable_opts.node_name = Some("stable-1".to_owned());
    stable_opts.node_labels = Some("ring=stable".to_owned());
    let stable = cluster.spawn_node(stable_opts).await;

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 2 && nodes.iter().all(|n| n["status"] == "synced")
        })
        .await;

    let rev1_digest = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1")
        .await
        .unwrap()
        .value()["digest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Register a canary observer node that reports reload failure on Rev #2 (`drifted`).
    let reg_err = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "canary-err-node",
                "shunt_version": "0.1.0",
                "labels": { "ring": "canary" }
            }),
        )
        .await
        .unwrap();
    reg_err.assert_status(StatusCode::CREATED);
    let err_id = reg_err.value()["node_id"].as_str().unwrap().to_owned();
    let err_tok = reg_err.value()["node_token"].as_str().unwrap().to_owned();

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/v2_canary",
            &json!({
                "spec": { "id": "v2_canary", "path_prefix": "/v2-canary", "upstream": "backend" }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "ring=canary", "notes": "canary rev2" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    cluster
        .client
        .with_bearer(&err_tok)
        .post_json(
            &format!("/cp/v1/nodes/{err_id}/heartbeat"),
            &json!({
                "node_id": err_id,
                "shunt_version": "0.1.0",
                "labels": { "ring": "canary" },
                "active_revision": 1,
                "active_digest": rev1_digest,
                "last_reload_error": "invalid TLS cert PEM",
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    let nodes_after_err = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    let err_node = nodes_after_err
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == err_id)
        .unwrap();
    assert_eq!(err_node["status"], "drifted");
    assert_eq!(err_node["last_reload_error"], "invalid TLS cert PEM");
    let stable_node = nodes_after_err
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "stable-1")
        .unwrap();
    assert_eq!(stable_node["status"], "synced");
    assert_eq!(stable_node["active_revision"], 1);

    // Verify structured & TOML diff between Rev #2 and Rev #1.
    let diff = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/2/diff?against=1")
        .await
        .unwrap();
    diff.assert_status(StatusCode::OK);
    assert!(diff.text().contains("v2_canary") || diff.text().contains("/v2-canary"));

    // Clean rollback to Rev #1 clears ring=canary divergence.
    let rb = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions/1:rollback",
            &json!({ "ring_selector": "*" }),
        )
        .await
        .unwrap();
    rb.assert_status(StatusCode::OK);
    let rb_val = rb.value();
    assert_eq!(rb_val["ring_assignments"]["*"], 1);
    assert!(rb_val["ring_assignments"].get("ring=canary").is_none());

    // Delete simulated error node and publish fixed Rev #3 to canary, then promote fleet-wide.
    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/nodes/{err_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "ring=canary", "notes": "fixed canary rev3" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes
                .iter()
                .find(|n| n["name"] == "canary-1")
                .is_some_and(|n| n["active_revision"] == 3 && n["status"] == "synced")
        })
        .await;

    cluster
        .client
        .post_json("/api/v1/clusters/prod/revisions/3:promote", &json!({}))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes
                .iter()
                .all(|n| n["active_revision"] == 3 && n["status"] == "synced")
        })
        .await;

    let resp = proxy_client()
        .get(format!("{}/v2-canary/ping", stable.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn t3_p02_fleet_heartbeat_ingest_isolation_under_load() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start_with_console_env(
        Some(&toml_cfg),
        &[
            ("SHUNT_CONSOLE_INGEST_QUEUE_CAPACITY", "16"),
            ("SHUNT_CONSOLE_INGEST_WORKERS", "1"),
        ],
    )
    .await;

    let mut n_opts =
        ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    n_opts.node_name = Some("iso-live-node".to_owned());
    let _live = cluster.spawn_node(n_opts).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "iso-hb-node",
                "shunt_version": "0.1.0",
                "labels": { "ring": "stable" }
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_id = reg.value()["node_id"].as_str().unwrap().to_owned();
    let node_tok = reg.value()["node_token"].as_str().unwrap().to_owned();

    let rev1_digest = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1")
        .await
        .unwrap()
        .value()["digest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Open Channel 2 stream before launching the ingest flood.
    let mut ch2_stream = cluster
        .client
        .with_bearer(&node_tok)
        .sse(
            "/cp/v1/clusters/prod/state/stream?namespaces=ai.virtual_keys",
            &[],
            None,
        )
        .await
        .expect("Channel 2 SSE connect");

    // Flood `/ingest/v1/traces` and `/ingest/v1/audit` concurrently to saturate bounded queues.
    let mut flood_trace_builder = OtlpTraceBuilder::new("shunt-flood");
    let flood_t0 = now_ns();
    for i in 0..25_u64 {
        flood_trace_builder = flood_trace_builder.add_span(OtlpSpanInput {
            trace_id: OtlpTraceBuilder::random_trace_id(),
            span_id: OtlpTraceBuilder::random_span_id(),
            parent_span_id: None,
            name: format!("http.proxy.{i}"),
            kind: 2,
            start_ns: flood_t0,
            end_ns: flood_t0 + 1_000_000,
            status_code: 1,
            status_message: None,
            attributes: vec![("http.response.status_code".into(), json!(200))],
        });
    }
    let flood_trace_payload = Arc::new(flood_trace_builder.build());
    let flood_audit_payload = Arc::new(json!({
        "records": (0..25).map(|i| json!({
            "schema_version": 1,
            "timestamp_unix_ms": Utc::now().timestamp_millis(),
            "request_id": i + 1,
            "status": 200,
            "guardrail_action": "allow"
        })).collect::<Vec<_>>()
    }));

    let count_429 = Arc::new(AtomicUsize::new(0));
    let count_5xx = Arc::new(AtomicUsize::new(0));
    let count_unexpected = Arc::new(AtomicUsize::new(0));
    let cp_done = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let base_url = cluster.console.base_url().to_owned();
    let flood_tok = node_tok.clone();
    let c429 = Arc::clone(&count_429);
    let c5xx = Arc::clone(&count_5xx);
    let cunexp = Arc::clone(&count_unexpected);
    let cpd = Arc::clone(&cp_done);
    let stop = Arc::clone(&stop_flag);
    let tp = Arc::clone(&flood_trace_payload);
    let ap = Arc::clone(&flood_audit_payload);

    let flood_handle = tokio::spawn(async move {
        let client = ConsoleClient::new(base_url).with_bearer(flood_tok);
        stream::iter(0..4_000_usize)
            .for_each_concurrent(160, move |idx| {
                let c = client.clone();
                let c429 = Arc::clone(&c429);
                let c5xx = Arc::clone(&c5xx);
                let cunexp = Arc::clone(&cunexp);
                let cpd = Arc::clone(&cpd);
                let stop = Arc::clone(&stop);
                let tp = Arc::clone(&tp);
                let ap = Arc::clone(&ap);
                async move {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let res = if idx % 2 == 0 {
                        c.post_json("/ingest/v1/traces", &*tp).await
                    } else {
                        c.post_json("/ingest/v1/audit", &*ap).await
                    };
                    if let Ok(r) = res {
                        if r.status == StatusCode::TOO_MANY_REQUESTS {
                            if c429.fetch_add(1, Ordering::Relaxed) + 1 >= 5
                                && cpd.load(Ordering::Relaxed)
                            {
                                stop.store(true, Ordering::Relaxed);
                            }
                        } else if r.status.is_server_error() {
                            c5xx.fetch_add(1, Ordering::Relaxed);
                        } else if r.status != StatusCode::OK && r.status != StatusCode::ACCEPTED {
                            cunexp.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
            .await;
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Simultaneously verify heartbeats, fleet inventory reads, and Channel 2 delivery stay fast & healthy.
    let node_client = cluster.client.with_bearer(&node_tok);
    for _ in 0..10 {
        let t0 = Instant::now();
        let hb = node_client
            .post_json(
                &format!("/cp/v1/nodes/{node_id}/heartbeat"),
                &json!({
                    "node_id": node_id,
                    "shunt_version": "0.1.0",
                    "labels": { "ring": "stable" },
                    "active_revision": 1,
                    "active_digest": rev1_digest,
                    "synced_seqs": {},
                    "status": {}
                }),
            )
            .await
            .unwrap();
        hb.assert_status(StatusCode::NO_CONTENT);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "heartbeat latency degraded under ingest load: {:?}",
            t0.elapsed()
        );

        let inv = cluster
            .client
            .get("/api/v1/clusters/prod/nodes")
            .await
            .unwrap();
        inv.assert_status(StatusCode::OK);
        assert!(
            inv.value()
                .as_array()
                .unwrap()
                .iter()
                .filter(|n| n["id"] == node_id || n["name"] == "iso-live-node")
                .all(|n| n["status"] == "synced")
        );
    }

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/iso_k",
            &json!({ "value": { "id": "iso_k", "enabled": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let delta_ev = ch2_stream
        .wait_for(Duration::from_secs(5), |ev| {
            ev.event.as_deref() == Some("delta") && ev.data.contains("iso_k")
        })
        .await
        .expect("Channel 2 delta during ingest flood");
    assert!(delta_ev.data.contains("iso_k"));

    cp_done.store(true, Ordering::Relaxed);
    if count_429.load(Ordering::Relaxed) >= 5 {
        stop_flag.store(true, Ordering::Relaxed);
    }
    let _ = tokio::time::timeout(Duration::from_secs(15), flood_handle).await;
    stop_flag.store(true, Ordering::Relaxed);
    assert_eq!(
        count_5xx.load(Ordering::Relaxed),
        0,
        "ingest flood must never produce 5xx"
    );
    assert_eq!(
        count_unexpected.load(Ordering::Relaxed),
        0,
        "unexpected ingest status under flood"
    );
    assert!(
        count_429.load(Ordering::Relaxed) >= 1,
        "expected backpressure 429 shedding under burst load"
    );
}

#[tokio::test]
async fn t3_p03_schema_registry_drives_studio_plugin_chain_and_validation() {
    let mock = LlmMockServer::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    let schemas_resp = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    schemas_resp.assert_status(StatusCode::OK);
    let schemas = schemas_resp.value();
    let arr = schemas.as_array().expect("schemas array");

    for desc in arr {
        assert_eq!(
            desc["config_schema"]["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }
    let vk_desc = arr.iter().find(|d| d["name"] == "ai-virtual-keys").unwrap();
    let adapter_desc = arr
        .iter()
        .find(|d| d["name"] == "ai-provider-adapter")
        .unwrap();
    assert!(
        vk_desc["recommended_before"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ai-model-router")
    );
    assert!(!adapter_desc["secret_fields"].as_array().unwrap().is_empty());

    // Create Vault secret referenced in schema-advertised `secret_fields`.
    let secret_plain = "plain-secret-03-never-leak";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/demo-key",
            &json!({
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "vault",
                "value": secret_plain
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/upstreams/u1",
            &json!({ "spec": { "name": "u1", "endpoints": [mock.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Intentionally attach `ai-budget` BEFORE `ai-model-router` and `ai-virtual-keys` AFTER it.
    let bad_plugins = json!([
        { "name": "ai-budget", "config": { "mode": "hard" } },
        {
            "name": "ai-model-router",
            "config": {
                "max_body_bytes": 2097152,
                "rules": [{ "pattern": "gpt-*", "targets": [{ "provider": "openai", "upstream": "u1" }] }]
            }
        },
        { "name": "ai-virtual-keys", "config": { "sync_namespace": "ai.virtual_keys" } },
        {
            "name": "ai-provider-adapter",
            "config": {
                "providers": {
                    "openai": {
                        "dialect": "openai_compatible",
                        "auth": { "type": "bearer", "api_key": "secret:demo-key" }
                    }
                }
            }
        }
    ]);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/r_ai",
            &json!({
                "spec": {
                    "id": "r_ai",
                    "path_exact": "/v1/chat/completions",
                    "methods": ["POST"],
                    "upstream": "u1",
                    "plugins": bad_plugins
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let val_bad = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap();
    val_bad.assert_status(StatusCode::OK);
    let val_bad_json = val_bad.value();
    assert_eq!(val_bad_json["valid"], false);
    assert!(
        val_bad_json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "ai.plugin_order")
    );

    let strict_pub = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "strict": true }),
        )
        .await
        .unwrap();
    strict_pub.assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // Reorder per `PluginSchemaRegistry`: ai-virtual-keys -> ai-model-router -> ai-budget -> ai-provider-adapter.
    let good_plugins = json!([
        { "name": "ai-virtual-keys", "config": { "sync_namespace": "ai.virtual_keys" } },
        {
            "name": "ai-model-router",
            "config": {
                "max_body_bytes": 2097152,
                "rules": [{ "pattern": "gpt-*", "targets": [{ "provider": "openai", "upstream": "u1" }] }]
            }
        },
        { "name": "ai-budget", "config": { "mode": "hard" } },
        {
            "name": "ai-provider-adapter",
            "config": {
                "providers": {
                    "openai": {
                        "dialect": "openai_compatible",
                        "auth": { "type": "bearer", "api_key": "secret:demo-key" }
                    }
                }
            }
        }
    ]);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/r_ai",
            &json!({
                "spec": {
                    "id": "r_ai",
                    "path_exact": "/v1/chat/completions",
                    "methods": ["POST"],
                    "upstream": "u1",
                    "plugins": good_plugins
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let val_good = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap();
    val_good.assert_status(StatusCode::OK);
    assert_eq!(val_good.value()["errors"], 0);

    let pub_ok = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "strict": true }),
        )
        .await
        .unwrap();
    pub_ok.assert_status(StatusCode::CREATED);
    let pub_val = pub_ok.value();
    let rev_num = pub_val["revision"].as_u64().unwrap();
    let rev1_digest = pub_val["digest"].as_str().unwrap().to_owned();

    let exported = cluster
        .client
        .get(&format!(
            "/api/v1/clusters/prod/revisions/{rev_num}/export.toml"
        ))
        .await
        .unwrap();
    exported.assert_status(StatusCode::OK);
    let exported_toml = exported.text();
    assert!(exported_toml.contains("secret:demo-key"));
    assert!(!exported_toml.contains(secret_plain));

    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "prod-clone", "name": "Prod Clone" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    let imp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod-clone/import-toml",
            &json!({ "toml": exported_toml }),
        )
        .await
        .unwrap();
    imp.assert_status(StatusCode::OK);
    let imp_val = imp.value();
    assert_eq!(imp_val["valid"], true);
    assert_eq!(imp_val["digest"], rev1_digest);
}

#[tokio::test]
async fn t3_p04_schema_fast_path_flags_match_simulator_hook_mask() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    let schemas = cluster
        .client
        .get("/api/v1/plugins/schemas")
        .await
        .unwrap()
        .value();
    let arr = schemas.as_array().unwrap();
    let req_id_schema = arr.iter().find(|d| d["name"] == "request-id").unwrap();
    let hdr_schema = arr.iter().find(|d| d["name"] == "header-rewrite").unwrap();
    let mcp_schema = arr.iter().find(|d| d["name"] == "mcp-router").unwrap();
    let failover_schema = arr.iter().find(|d| d["name"] == "ai-failover").unwrap();

    assert_eq!(req_id_schema["fast_path_sync"], true);
    assert_eq!(hdr_schema["fast_path_sync"], true);
    assert!(hook_mask_has(
        &mcp_schema["hook_mask"],
        "request_body_buffered"
    ));
    // Verify canonical serialization of `HookMask::ON_RESPONSE_BODY_INSPECTED`.
    assert!(hook_mask_has(
        &failover_schema["hook_mask"],
        "on_response_body_inspected"
    ));

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/upstreams/backend",
            &json!({ "spec": { "name": "backend", "endpoints": [mock.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/fast_route",
            &json!({
                "spec": {
                    "id": "fast_route",
                    "path_prefix": "/fast",
                    "upstream": "backend",
                    "plugins": [
                        { "name": "request-id", "config": {} },
                        { "name": "header-rewrite", "config": { "request_set": { "x-fast": "1" } } }
                    ]
                },
                "sort_order": 1
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/mcp_route",
            &json!({
                "spec": {
                    "id": "mcp_route",
                    "path_prefix": "/mcp",
                    "methods": ["POST"],
                    "upstream": "backend",
                    "plugins": [{
                        "name": "mcp-router",
                        "config": { "servers": { "srv": { "upstream": "backend" } } }
                    }]
                },
                "sort_order": 2
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let sim_fast = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "GET",
                "host": "localhost",
                "path": "/fast/ping",
                "headers": {}
            }),
        )
        .await
        .unwrap();
    sim_fast.assert_status(StatusCode::OK);
    let sf = sim_fast.value();
    assert_eq!(sf["matched_route_id"], "fast_route");
    assert_eq!(sf["fast_path_eligible"], true);
    let fast_chain = sf["plugin_chain"].as_array().unwrap();
    assert!(fast_chain.iter().all(|s| s["fast_path_sync"] == true));
    assert!(!hook_mask_has(
        &sf["compiled_hook_mask"],
        "request_body_buffered"
    ));

    let sim_mcp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "POST",
                "host": "localhost",
                "path": "/mcp",
                "headers": {}
            }),
        )
        .await
        .unwrap();
    sim_mcp.assert_status(StatusCode::OK);
    let sm = sim_mcp.value();
    assert_eq!(sm["matched_route_id"], "mcp_route");
    assert_eq!(sm["fast_path_eligible"], false);
    assert!(hook_mask_has(
        &sm["compiled_hook_mask"],
        "request_body_buffered"
    ));
}

#[tokio::test]
async fn t3_p05_routes_reorder_studio_updates_simulator_shadowing_and_proxy() {
    let mock_broad = HttpEchoMock::start().await;
    let mock_exact = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/upstreams/up_broad",
            &json!({ "spec": { "name": "up_broad", "endpoints": [mock_broad.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/upstreams/up_exact",
            &json!({ "spec": { "name": "up_exact", "endpoints": [mock_exact.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/broad_api",
            &json!({
                "spec": { "id": "broad_api", "path_prefix": "/api", "upstream": "up_broad" },
                "sort_order": 1
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/exact_health",
            &json!({
                "spec": { "id": "exact_health", "path_exact": "/api/v2/health", "upstream": "up_exact" },
                "sort_order": 2
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let sim_before = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "GET",
                "host": "localhost",
                "path": "/api/v2/health",
                "headers": {}
            }),
        )
        .await
        .unwrap();
    sim_before.assert_status(StatusCode::OK);
    let sb = sim_before.value();
    assert_eq!(sb["matched_route_id"], "broad_api");
    assert_eq!(sb["effective_upstream"], "up_broad");
    assert!(
        sb["shadowing_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "route.shadowed")
    );

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes:reorder",
            &json!({ "order": ["exact_health", "broad_api"] }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let sim_after = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "GET",
                "host": "localhost",
                "path": "/api/v2/health",
                "headers": {}
            }),
        )
        .await
        .unwrap();
    sim_after.assert_status(StatusCode::OK);
    let sa = sim_after.value();
    assert_eq!(sa["matched_route_id"], "exact_health");
    assert_eq!(sa["effective_upstream"], "up_exact");
    assert!(sa["shadowing_warnings"].as_array().unwrap().is_empty());

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "reordered" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("reorder-live".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let live = proxy_client()
        .get(format!("{}/api/v2/health", node.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    assert_eq!(mock_exact.requests().len(), 1);
    assert!(mock_broad.requests().is_empty());
}

#[tokio::test]
async fn t3_p06_canary_rollback_preserves_virtual_keys_and_rotation() {
    let llm = LlmMockServer::start().await;
    let echo = HttpEchoMock::start().await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm.base_url(),
        ..Default::default()
    });
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("canary-vk".to_owned());
    opts.node_labels = Some("ring=canary".to_owned());
    let node = cluster.spawn_node(opts).await;

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let vk_keep = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "vk-keep", "cluster": "prod", "allowed_models": ["gpt-*"] }),
        )
        .await
        .unwrap();
    vk_keep.assert_status(StatusCode::CREATED);
    let vk_keep_val = vk_keep.value();
    let keep_id = vk_id(&vk_keep_val);
    let sk_keep_1 = vk_keep_val["plaintext_key"].as_str().unwrap().to_owned();

    let vk_rev = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "vk-revoke", "cluster": "prod", "allowed_models": ["gpt-*"] }),
        )
        .await
        .unwrap();
    vk_rev.assert_status(StatusCode::CREATED);
    let vk_rev_val = vk_rev.value();
    let rev_id = vk_id(&vk_rev_val);
    let sk_rev_1 = vk_rev_val["plaintext_key"].as_str().unwrap().to_owned();

    let http = proxy_client();
    let chat_payload = json!({
        "model": "gpt-4o-mini",
        "messages": [{ "role": "user", "content": "hello" }]
    });

    // Wait for Channel 2 convergence of both keys.
    poll_until(Duration::from_secs(10), || async {
        let r1 = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_keep_1)
            .json(&chat_payload)
            .send()
            .await
            .ok()?;
        let r2 = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_rev_1)
            .json(&chat_payload)
            .send()
            .await
            .ok()?;
        if r1.status() == StatusCode::OK && r2.status() == StatusCode::OK {
            Some(())
        } else {
            None
        }
    })
    .await;

    // Rotate vk_keep with grace window and revoke vk_revoke.
    let rot = cluster
        .client
        .post_json(
            &format!("/api/v1/orgs/acme/virtual-keys/{keep_id}:rotate"),
            &json!({ "grace_window_secs": 60 }),
        )
        .await
        .unwrap();
    rot.assert_status(StatusCode::OK);
    let sk_keep_2 = rot.value()["plaintext_key"].as_str().unwrap().to_owned();

    cluster
        .client
        .post_empty(&format!("/api/v1/orgs/acme/virtual-keys/{rev_id}:revoke"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    poll_until(Duration::from_secs(10), || async {
        let r_new = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_keep_2)
            .json(&chat_payload)
            .send()
            .await
            .ok()?;
        let r_rev = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_rev_1)
            .json(&chat_payload)
            .send()
            .await
            .ok()?;
        if r_new.status() == StatusCode::OK && r_rev.status() == StatusCode::UNAUTHORIZED {
            Some(())
        } else {
            None
        }
    })
    .await;

    // Publish Channel 1 Rev #2 to canary, then rollback to Rev #1.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/upstreams/echo",
            &json!({ "spec": { "name": "echo", "endpoints": [echo.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/extra_canary",
            &json!({
                "spec": { "id": "extra_canary", "path_prefix": "/v1/extra-canary", "upstream": "echo" }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "ring=canary", "notes": "rev2 canary" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes.len() == 1 && nodes[0]["active_revision"] == 2 && nodes[0]["status"] == "synced"
        })
        .await;

    assert_eq!(
        http.get(format!("{}/v1/extra-canary/ping", node.proxy_url()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions/1:rollback",
            &json!({ "ring_selector": "*" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes.len() == 1 && nodes[0]["active_revision"] == 1
        })
        .await;

    assert_eq!(
        http.get(format!("{}/v1/extra-canary/ping", node.proxy_url()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Channel 2 virtual key state must remain completely intact after Channel 1 rollback.
    for (tok, expected) in [
        (&sk_keep_1, StatusCode::OK),
        (&sk_keep_2, StatusCode::OK),
        (&sk_rev_1, StatusCode::UNAUTHORIZED),
    ] {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(tok)
            .json(&chat_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), expected);
    }
}

#[tokio::test]
async fn t3_p07_virtual_key_grace_rotation_and_budget_continuity() {
    let llm = LlmMockServer::start().await;
    llm.set_default_rule(LlmMockRule {
        prompt_tokens: 1000,
        completion_tokens: 500,
        ..Default::default()
    });
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm.base_url(),
        enable_budget: true,
        ..Default::default()
    });
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("vk-budget-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    // 1000 * $2/1M + 500 * $8/1M = 2_000_000 + 4_000_000 = 6_000_000 nano-USD ($0.006) per request.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/pricing",
            &json!({
                "entries": {
                    "gpt-4o-mini": {
                        "input_per_million_usd": 2.0,
                        "output_per_million_usd": 8.0
                    }
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let minted = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({
                "name": "vk-rot-budget",
                "cluster": "prod",
                "budget_usd": 0.01,
                "allowed_models": ["gpt-4o-mini"]
            }),
        )
        .await
        .unwrap();
    minted.assert_status(StatusCode::CREATED);
    let mv = minted.value();
    let key_id = vk_id(&mv);
    let key_etag = minted.etag().unwrap_or_default();
    let sk_old = mv["plaintext_key"].as_str().unwrap().to_owned();

    let http = proxy_client();
    let payload = json!({
        "model": "gpt-4o-mini",
        "messages": [{ "role": "user", "content": "req" }]
    });

    // Request #1 with sk_old -> $0.006 spent.
    poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_old)
            .json(&payload)
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK {
            Some(())
        } else {
            None
        }
    })
    .await;

    // Rotate with 2s grace -> sk_new shares the exact same `key_id` spend bucket!
    let rot = cluster
        .client
        .post_json(
            &format!("/api/v1/orgs/acme/virtual-keys/{key_id}:rotate"),
            &json!({ "grace_window_secs": 2 }),
        )
        .await
        .unwrap();
    rot.assert_status(StatusCode::OK);
    let sk_new = rot.value()["plaintext_key"].as_str().unwrap().to_owned();

    poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_new)
            .json(&payload)
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK {
            Some(())
        } else {
            None
        }
    })
    .await;

    // Request #3 with sk_old exceeds $0.01 (now $0.012 spent) -> 429 budget_exceeded.
    let over = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&sk_old)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        over.headers()
            .get("x-shunt-budget-warning")
            .and_then(|v| v.to_str().ok()),
        Some("hard_limit_exceeded")
    );

    // Raise budget to $1.00 and wait past 2s grace expiry -> sk_old becomes 401 while sk_new succeeds 200.
    let patch_resp = patch_json_if_match(
        &cluster.client,
        &format!("/api/v1/orgs/acme/virtual-keys/{key_id}"),
        &key_etag,
        &json!({ "budget_usd": 1.0 }),
    )
    .await
    .unwrap();
    if patch_resp.status == StatusCode::PRECONDITION_FAILED {
        cluster
            .client
            .patch_json(
                &format!("/api/v1/orgs/acme/virtual-keys/{key_id}"),
                &json!({ "budget_usd": 1.0 }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    } else {
        patch_resp.assert_status(StatusCode::OK);
    }

    // Sleep past the 2s grace period before polling so we do not issue billable calls during grace.
    tokio::time::sleep(Duration::from_millis(2200)).await;

    poll_until(Duration::from_secs(10), || async {
        let r_old = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_old)
            .json(&payload)
            .send()
            .await
            .ok()?;
        let r_new = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk_new)
            .json(&payload)
            .send()
            .await
            .ok()?;
        if r_old.status() == StatusCode::UNAUTHORIZED && r_new.status() == StatusCode::OK {
            Some(())
        } else {
            None
        }
    })
    .await;
}

#[tokio::test]
async fn t3_p08_developer_rbac_bounds_on_virtual_keys_and_proxy() {
    let llm = LlmMockServer::start().await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm.base_url(),
        ..Default::default()
    });
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/ml",
            &json!({
                "name": "ML Team",
                "budget_usd": 100.0,
                "max_key_budget_usd": 10.0,
                "allowed_models": ["gpt-4o-mini"],
                "allowed_providers": ["openai"]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/ops",
            &json!({ "name": "Ops Team", "budget_usd": 50.0, "max_key_budget_usd": 5.0 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Create team-scoped developer users + login (matches Console team RBAC binding).
    let dev_ml = create_team_member_client(
        &cluster,
        "dev-ml@acme.test",
        "dev-pass-123",
        "developer",
        "ml",
    )
    .await;
    let dev_ops = create_team_member_client(
        &cluster,
        "dev-ops@acme.test",
        "dev-pass-123",
        "developer",
        "ops",
    )
    .await;

    // Out-of-bounds budget & model must fail 403 Problem Details.
    let over_budget = dev_ml
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "too-rich", "team": "ml", "cluster": "prod", "budget_usd": 25.0 }),
        )
        .await
        .unwrap();
    over_budget.assert_problem(StatusCode::FORBIDDEN, "");

    let bad_model = dev_ml
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({
                "name": "bad-mod",
                "team": "ml",
                "cluster": "prod",
                "budget_usd": 5.0,
                "allowed_models": ["claude-3-5-sonnet*"]
            }),
        )
        .await
        .unwrap();
    bad_model.assert_problem(StatusCode::FORBIDDEN, "");

    // Valid within-bounds key creation.
    let valid_resp = dev_ml
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({
                "name": "ml-valid",
                "team": "ml",
                "cluster": "prod",
                "budget_usd": 5.0,
                "allowed_models": ["gpt-4o-mini"],
                "allowed_providers": ["openai"]
            }),
        )
        .await
        .unwrap();
    valid_resp.assert_status(StatusCode::CREATED);
    let vv = valid_resp.value();
    let ml_key_id = vk_id(&vv);
    let ml_plaintext = vv["plaintext_key"].as_str().unwrap().to_owned();

    // Raising budget above ceiling via PATCH or cross-team ops developer revoke -> 403.
    dev_ml
        .patch_json(
            &format!("/api/v1/orgs/acme/virtual-keys/{ml_key_id}"),
            &json!({ "budget_usd": 15.0 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);
    dev_ops
        .post_empty(&format!(
            "/api/v1/orgs/acme/virtual-keys/{ml_key_id}:revoke"
        ))
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("rbac-vk-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let http = proxy_client();
    poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&ml_plaintext)
            .json(&json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] }))
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK { Some(()) } else { None }
    })
    .await;

    // Disallowed model on data plane -> 403.
    let denied = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&ml_plaintext)
        .json(&json!({ "model": "gpt-4o", "messages": [{ "role": "user", "content": "hi" }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn t3_p09_team_budget_and_pricing_sync_drives_finops_nano_usd_ledger() {
    let llm = LlmMockServer::start().await;
    llm.set_default_rule(LlmMockRule {
        prompt_tokens: 1500,
        completion_tokens: 500,
        cached_tokens: 500,
        ..Default::default()
    });
    let placeholder = BootstrappedCluster::start(None).await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm.base_url(),
        enable_telemetry: true,
        enable_budget: true,
        enable_audit: true,
        ..Default::default()
    });
    placeholder
        .client
        .post_json(
            "/api/v1/clusters/prod/import-toml",
            &json!({ "toml": toml_cfg }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    placeholder
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "ai finops" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let mut opts = ShuntNodeOpts::new(
        placeholder.console.base_url(),
        "prod",
        &placeholder.bootstrap_token,
    );
    opts.node_name = Some("finops-node".to_owned());
    let node = placeholder.spawn_node(opts).await;
    placeholder
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    // 1000 uncached * 2000 + 500 cached * 500 + 500 output * 8000 = 6_250_000 nano-USD per request.
    placeholder
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/pricing",
            &json!({
                "entries": {
                    "gpt-4o-mini": {
                        "input_per_million_usd": 2.0,
                        "cached_input_per_million_usd": 0.5,
                        "output_per_million_usd": 8.0
                    }
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    placeholder
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/alpha",
            &json!({
                "name": "Alpha",
                "budget_usd": 0.012,
                "budget_window": "daily"
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    placeholder
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/budgets/team/alpha",
            &json!({
                "limit_usd": 0.012,
                "window": "daily",
                "mode": "hard"
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let ch2_budgets = placeholder
        .client
        .get("/api/v1/clusters/prod/state/ai.budgets")
        .await
        .unwrap();
    ch2_budgets.assert_status(StatusCode::OK);
    assert!(ch2_budgets.text().contains("team:acme/alpha"));

    let vk = placeholder
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({
                "name": "vk-alpha",
                "team": "alpha",
                "cluster": "prod",
                "allowed_models": ["gpt-4o-mini"],
                "metadata": { "cost_center": "CC-909" }
            }),
        )
        .await
        .unwrap();
    vk.assert_status(StatusCode::CREATED);
    let sk = vk.value()["plaintext_key"].as_str().unwrap().to_owned();

    let http = proxy_client();
    let body = json!({
        "model": "gpt-4o-mini",
        "messages": [{ "role": "user", "content": "calc cost" }]
    });

    // Req 1 & 2 succeed (12_500_000 nano-USD >= 12_000_000 hard limit); Req 3 triggers 429.
    poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk)
            .json(&body)
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK {
            Some(())
        } else {
            None
        }
    })
    .await;
    let r2 = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&sk)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let r3 = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&sk)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);

    let summary = poll_until(Duration::from_secs(10), || async {
        let resp = placeholder
            .client
            .get("/api/v1/orgs/acme/finops/summary?team=alpha")
            .await
            .ok()?;
        if resp.status != StatusCode::OK {
            return None;
        }
        let v = resp.value();
        if v["total_requests"]
            .as_u64()
            .or_else(|| v["request_count"].as_u64())
            .unwrap_or(0)
            >= 2
        {
            Some(v)
        } else {
            None
        }
    })
    .await;
    assert_eq!(summary["cost_nano_usd"], 12_500_000);

    let csv_resp = placeholder
        .client
        .get("/api/v1/orgs/acme/finops/export.csv?team=alpha")
        .await
        .unwrap();
    csv_resp.assert_status(StatusCode::OK);
    assert!(
        csv_resp
            .header("content-type")
            .unwrap_or_default()
            .contains("text/csv")
    );
    assert_eq!(
        sum_csv_i64_column(&csv_resp.text(), "cost_nano_usd"),
        12_500_000
    );
    assert!(count_table_rows(placeholder.console.db_path(), "ai_usage_events").unwrap() >= 2);
}

#[tokio::test]
async fn t3_p10_smart_routing_failover_and_cache_roi_in_finops() {
    let llm_primary = LlmMockServer::start().await;
    let llm_secondary = LlmMockServer::start().await;
    llm_primary.enqueue_rule(LlmMockRule {
        status: 503,
        ..Default::default()
    });
    llm_secondary.set_default_rule(LlmMockRule {
        prompt_tokens: 1000,
        completion_tokens: 200,
        response_text: "secondary-ok".to_owned(),
        ..Default::default()
    });

    let cluster = BootstrappedCluster::start(None).await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm_primary.base_url(),
        secondary_llm_url: Some(&llm_secondary.base_url()),
        enable_telemetry: true,
        enable_cache: true,
        enable_budget: true,
        enable_audit: true,
        ..Default::default()
    });
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/import-toml",
            &json!({ "toml": toml_cfg }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "failover+cache" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("failover-cache-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let vk = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "vk-roi", "cluster": "prod" }),
        )
        .await
        .unwrap();
    vk.assert_status(StatusCode::CREATED);
    let sk = vk.value()["plaintext_key"].as_str().unwrap().to_owned();

    let http = proxy_client();
    let req_body = json!({
        "model": "prod-chat",
        "temperature": 0,
        "messages": [{ "role": "user", "content": "cache me" }]
    });

    let r1 = poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk)
            .json(&req_body)
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK {
            Some(r)
        } else {
            None
        }
    })
    .await;
    assert_eq!(
        r1.headers()
            .get("x-shunt-cache")
            .and_then(|v| v.to_str().ok()),
        Some("miss")
    );
    assert_eq!(llm_secondary.requests().len(), 1);

    let r2 = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&sk)
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.headers()
            .get("x-shunt-cache")
            .and_then(|v| v.to_str().ok()),
        Some("hit")
    );
    assert_eq!(llm_secondary.requests().len(), 1);

    let summary = poll_until(Duration::from_secs(10), || async {
        let s = cluster
            .client
            .get("/api/v1/orgs/acme/finops/summary")
            .await
            .ok()?;
        if s.status != StatusCode::OK {
            return None;
        }
        let v = s.value();
        if v["cache_hits"].as_u64().unwrap_or(0) >= 1
            && v["cost_nano_usd"].as_i64().unwrap_or(0) > 0
        {
            Some(v)
        } else {
            None
        }
    })
    .await;
    assert_eq!(summary["saved_cost_nano_usd"], summary["cost_nano_usd"]);

    let breakdown = cluster
        .client
        .get("/api/v1/orgs/acme/finops/breakdown?group_by=provider")
        .await
        .unwrap();
    breakdown.assert_status(StatusCode::OK);
    assert!(breakdown.text().contains("openai_secondary"));
}

#[tokio::test]
async fn t3_p11_smart_routing_playground_execution_inspector_and_guardrails() {
    let llm_a = LlmMockServer::start().await;
    let llm_b = LlmMockServer::start().await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm_a.base_url(),
        secondary_llm_url: Some(&llm_b.base_url()),
        enable_guardrails: true,
        enable_budget: true,
        ..Default::default()
    });
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("playground-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let vk = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "vk-pg", "cluster": "prod" }),
        )
        .await
        .unwrap();
    vk.assert_status(StatusCode::CREATED);
    let sk = vk.value()["plaintext_key"].as_str().unwrap().to_owned();

    // 1. Playground run invokes cluster routing + guardrails and returns Execution Inspector telemetry.
    let pg_val = poll_until(Duration::from_secs(10), || async {
        let pg = cluster
            .client
            .post_json(
                "/api/v1/clusters/prod/ai/playground:run",
                &json!({
                    "model": "prod-chat",
                    "virtual_key": sk,
                    "messages": [{ "role": "user", "content": "Contact alice@example.com about status" }]
                }),
            )
            .await
            .ok()?;
        if pg.status == StatusCode::OK {
            let v = pg.value();
            if v["status"].as_u64() == Some(200) {
                return Some(v);
            }
        }
        None
    })
    .await;
    let insp = pg_val
        .get("inspector")
        .or_else(|| {
            pg_val
                .get("runs")
                .and_then(|r| r.get(0))
                .and_then(|r| r.get("inspector"))
        })
        .unwrap_or(&pg_val);
    assert!(
        insp["selected_provider"].is_string() || insp["provider"].is_string(),
        "expected provider in inspector: {pg_val}"
    );
    assert!(
        insp["selected_model"].is_string() || insp["model"].is_string(),
        "expected model in inspector: {pg_val}"
    );
    assert!(
        insp["cost_nano_usd"].as_i64().unwrap_or(0) > 0,
        "expected positive cost_nano_usd in inspector: {pg_val}"
    );
    assert!(
        insp["ttft_ms"].is_number() || insp["total_ms"].is_number(),
        "expected latency metric in inspector: {pg_val}"
    );
    assert!(
        insp["guardrail_action"].as_str() == Some("redact")
            || !insp["guardrail_findings"]
                .as_array()
                .unwrap_or(&vec![])
                .is_empty(),
        "expected guardrail redaction in inspector: {pg_val}"
    );
    assert!(
        llm_a
            .requests()
            .iter()
            .chain(llm_b.requests().iter())
            .any(|r| r.body.to_string().contains("[REDACTED:EMAIL]"))
    );

    // 2. Dry-run `guardrails:test` parity against live `shunt` proxy.
    let dry_redact = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/guardrails:test",
            &json!({ "text": "My email is bob@acme.test" }),
        )
        .await
        .unwrap();
    dry_redact.assert_status(StatusCode::OK);
    let dr_val = dry_redact.value();
    assert_eq!(dr_val["effective_action"], "redact");
    assert!(
        dr_val["redacted_text"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:EMAIL]")
    );

    let dry_block = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/guardrails:test",
            &json!({ "text": "Contains FORBIDDEN_TOKEN" }),
        )
        .await
        .unwrap();
    dry_block.assert_status(StatusCode::OK);
    assert_eq!(dry_block.value()["effective_action"], "block");

    llm_a.clear_requests();
    let http = proxy_client();
    let live_redact = poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk)
            .json(&json!({
                "model": "gpt-4o-mini",
                "messages": [{ "role": "user", "content": "My email is bob@acme.test" }]
            }))
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK {
            Some(r)
        } else {
            None
        }
    })
    .await;
    assert_eq!(
        live_redact
            .headers()
            .get("x-shunt-guardrail-action")
            .and_then(|v| v.to_str().ok()),
        Some("redact")
    );
    assert!(
        llm_a
            .requests()
            .iter()
            .any(|r| r.body.to_string().contains("[REDACTED:EMAIL]")
                && !r.body.to_string().contains("bob@acme.test"))
    );

    let live_block = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&sk)
        .json(&json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": "Contains FORBIDDEN_TOKEN" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(live_block.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn t3_p12_guardrails_block_and_redaction_to_trace_explorer() {
    let llm = LlmMockServer::start().await;
    let cluster = BootstrappedCluster::start(None).await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm.base_url(),
        enable_telemetry: true,
        enable_guardrails: true,
        enable_audit: true,
        ..Default::default()
    });
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/import-toml",
            &json!({ "toml": toml_cfg }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "guardrail traces" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("gr-trace-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let vk = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "vk-gr-trace", "cluster": "prod" }),
        )
        .await
        .unwrap();
    vk.assert_status(StatusCode::CREATED);
    let sk = vk.value()["plaintext_key"].as_str().unwrap().to_owned();

    let (trace_redact, tp_redact) = new_traceparent();
    let (trace_block, tp_block) = new_traceparent();
    let pii_secret = "secret-user@acme.test";
    let aws_secret = "AKIAIOSFODNN7EXAMPLE";

    let http = proxy_client();
    poll_until(Duration::from_secs(10), || async {
        let r = http
            .post(format!("{}/v1/chat/completions", node.proxy_url()))
            .bearer_auth(&sk)
            .header("traceparent", &tp_redact)
            .json(&json!({
                "model": "gpt-4o-mini",
                "messages": [{ "role": "user", "content": format!("Email me at {pii_secret}") }]
            }))
            .send()
            .await
            .ok()?;
        if r.status() == StatusCode::OK {
            Some(())
        } else {
            None
        }
    })
    .await;

    let blk = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .bearer_auth(&sk)
        .header("traceparent", &tp_block)
        .json(&json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": aws_secret }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blk.status(), StatusCode::BAD_REQUEST);

    let blocked_list = poll_until(Duration::from_secs(10), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces?q=guardrail:blocked")
            .await
            .ok()?;
        if r.status == StatusCode::OK && r.text().contains(&trace_block) {
            Some(r.value())
        } else {
            None
        }
    })
    .await;
    assert!(blocked_list.to_string().contains(&trace_block));

    let redacted_list = poll_until(Duration::from_secs(10), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces?q=guardrail:redacted")
            .await
            .ok()?;
        if r.status == StatusCode::OK && r.text().contains(&trace_redact) {
            Some(r.value())
        } else {
            None
        }
    })
    .await;
    assert!(redacted_list.to_string().contains(&trace_redact));

    for tid in [&trace_block, &trace_redact] {
        let detail = cluster
            .client
            .get(&format!("/api/v1/clusters/prod/traces/{tid}"))
            .await
            .unwrap();
        detail.assert_status(StatusCode::OK);
        let txt = detail.text();
        assert!(txt.contains("ai-guardrails"));
        assert!(!txt.contains(pii_secret));
        assert!(!txt.contains(aws_secret));
    }

    let sec_audit = cluster.client.get("/api/v1/audit/security").await.unwrap();
    sec_audit.assert_status(StatusCode::OK);
    assert!(!sec_audit.text().contains(pii_secret));
    assert!(!sec_audit.text().contains(aws_secret));
}

#[tokio::test]
async fn t3_p13_mcp_catalog_discovery_feeds_agent_acl_policy_test() {
    let mcp = McpMockServer::start(mcp_full_mock_config()).await;
    let toml_cfg = mcp_governed_toml("127.0.0.1:0", &mcp.mcp_url(), false);
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mcp-cat-acl".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    // Seed temporary discovery key or let node report catalog on startup / tools/list.
    let agent_secret = "mcp-ci-bot-secret-13";
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/ci-bot",
            &json!({
                "id": "ci-bot",
                "name": "ci-bot",
                "enabled": true,
                "key_hashes": [sha256_prefixed(agent_secret.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__list_issues"],
                "denied_tools": ["github__delete_repo"],
                "tool_arg_rules": {
                    "github__list_issues": {
                        "required_args": ["repo"],
                        "allow_patterns": { "repo": "^acme/[a-z0-9-]+$" }
                    }
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let mut mcp_client =
        McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(agent_secret);
    poll_mcp_initialize(&mut mcp_client, Duration::from_secs(10)).await;
    let list_resp = mcp_client.tools_list().await.unwrap();
    assert!(list_resp.is_ok());

    // Verify Channel 3 catalog discovery populated both tools and inputSchema.
    let catalog = poll_until(Duration::from_secs(12), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/catalog")
            .await
            .ok()?;
        if r.status == StatusCode::OK
            && r.text().contains("github__list_issues")
            && r.text().contains("github__delete_repo")
        {
            Some(r.value())
        } else {
            None
        }
    })
    .await;
    assert!(
        catalog.to_string().contains("inputSchema")
            || catalog.to_string().contains("input_schema")
            || catalog.to_string().contains("\"schema\"")
    );

    // Policy test parity before live enforcement checks.
    for (tool, args, expected_decision) in [
        (
            "github__list_issues",
            json!({ "repo": "acme/shunt" }),
            "allow",
        ),
        (
            "github__list_issues",
            json!({ "repo": "other/repo" }),
            "deny",
        ),
        (
            "github__delete_repo",
            json!({ "repo": "acme/shunt" }),
            "deny",
        ),
    ] {
        let pt = cluster
            .client
            .post_json(
                "/api/v1/clusters/prod/mcp/policy:test",
                &json!({ "agent_id": "ci-bot", "tool": tool, "arguments": args }),
            )
            .await
            .unwrap();
        pt.assert_status(StatusCode::OK);
        assert_eq!(pt.value()["decision"], expected_decision);
    }

    // `tools/list` must hide `github__delete_repo` and expose only `github__list_issues`.
    let tools = list_resp.result().unwrap()["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "github__list_issues"));
    assert!(!tools.iter().any(|t| t["name"] == "github__delete_repo"));

    let ok_call = mcp_client
        .tools_call("github__list_issues", json!({ "repo": "acme/shunt" }))
        .await
        .unwrap();
    assert!(ok_call.is_ok());

    let bad_arg_call = mcp_client
        .tools_call("github__list_issues", json!({ "repo": "other/repo" }))
        .await
        .unwrap();
    assert!(matches!(
        bad_arg_call.error_code(),
        Some(-32003) | Some(-32030)
    ));

    let denied_tool_call = mcp_client
        .tools_call("github__delete_repo", json!({ "repo": "acme/shunt" }))
        .await
        .unwrap();
    assert_eq!(denied_tool_call.error_code(), Some(-32003));
}

#[tokio::test]
async fn t3_p14_mcp_catalog_risk_tags_and_async_approval_enforcement() {
    let mcp = McpMockServer::start(mcp_full_mock_config()).await;
    let toml_cfg = mcp_governed_toml("127.0.0.1:0", &mcp.mcp_url(), false);
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mcp-async-app".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let ops_secret = "mcp-ops-bot-secret-14";
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/ops-bot",
            &json!({
                "id": "ops-bot",
                "name": "ops-bot",
                "enabled": true,
                "key_hashes": [sha256_prefixed(ops_secret.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__list_issues", "github__delete_repo"],
                "require_approval_tools": [{ "tool": "github__delete_repo", "mode": "async" }]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let mut mcp_client =
        McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(ops_secret);
    poll_mcp_initialize(&mut mcp_client, Duration::from_secs(10)).await;
    mcp_client.tools_list().await.unwrap();

    // Verify `github__delete_repo` is tagged `destructive` in discovered catalog.
    let catalog = poll_until(Duration::from_secs(12), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/catalog")
            .await
            .ok()?;
        if r.status == StatusCode::OK && r.text().contains("github__delete_repo") {
            Some(r.value())
        } else {
            None
        }
    })
    .await;
    let del_entry = extract_items(&catalog)
        .into_iter()
        .find(|e| {
            e["namespaced_name"] == "github__delete_repo"
                || e["tool_name"] == "github__delete_repo"
                || e["name"] == "github__delete_repo"
                || e["tool"] == "github__delete_repo"
        })
        .expect("github__delete_repo catalog entry");
    assert_eq!(del_entry["risk_level"], "destructive");

    // Spoofed `x-shunt-approved: true` header MUST be ignored and rejected with -32004.
    let args = json!({ "repo": "acme/old", "confirm": true });
    let pending_resp = mcp_client
        .tools_call_with_headers(
            "github__delete_repo",
            args.clone(),
            &[("x-shunt-approved", "true")],
        )
        .await
        .unwrap();
    assert_eq!(pending_resp.error_code(), Some(-32004));
    let approval_id = pending_resp
        .error_data()
        .and_then(|d| d["approval_id"].as_str())
        .expect("approval_id in error.data")
        .to_owned();

    let pending_list = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/approvals?status=pending")
        .await
        .unwrap()
        .value();
    let approvals = extract_items(&pending_list);
    let app_row = approvals
        .iter()
        .find(|a| a["id"] == approval_id)
        .expect("pending approval row");
    assert_eq!(
        app_row["canonical_args_sha256"],
        canonical_args_sha256(&args)
    );

    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{approval_id}:approve"),
            &json!({ "rationale": "ticket-101", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Mutated arguments -> -32003 (args_sha256 mismatch).
    let tampered = mcp_client
        .tools_call(
            "github__delete_repo",
            json!({ "repo": "acme/prod", "confirm": true }),
        )
        .await
        .unwrap();
    assert_eq!(tampered.error_code(), Some(-32003));

    // Identical arguments with reordered keys -> succeeds 200 and strips approval headers.
    mcp.clear_requests();
    let approved_call = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(r) = mcp_client
                .tools_call_with_headers(
                    "github__delete_repo",
                    json!({ "confirm": true, "repo": "acme/old" }),
                    &[
                        ("x-shunt-approved", "true"),
                        ("x-shunt-approval-id", "fake"),
                    ],
                )
                .await
                && r.is_ok()
            {
                break r;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for approved tools/call"
            );
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    };
    assert!(approved_call.is_ok());

    let upstream_reqs = mcp.requests();
    let call_req = upstream_reqs
        .iter()
        .find(|r| r.body["method"] == "tools/call")
        .expect("upstream tools/call");
    assert!(!call_req.headers.contains_key("x-shunt-approved"));
    assert!(!call_req.headers.contains_key("x-shunt-approval-id"));

    // Replay of identical call must NOT succeed (single-use grant consumed).
    let replay = mcp_client
        .tools_call("github__delete_repo", args)
        .await
        .unwrap();
    assert!(!replay.is_ok());
}

#[tokio::test]
async fn t3_p15_agent_acl_change_overrides_session_approval_grant() {
    let mcp = McpMockServer::start(mcp_full_mock_config()).await;
    let toml_cfg = mcp_governed_toml("127.0.0.1:0", &mcp.mcp_url(), false);
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mcp-acl-sess".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let dev_secret = "mcp-dev-bot-secret-15";
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/dev-bot",
            &json!({
                "id": "dev-bot",
                "name": "dev-bot",
                "enabled": true,
                "key_hashes": [sha256_prefixed(dev_secret.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__list_issues", "github__create_issue"],
                "require_approval_tools": [{
                    "tool": "github__create_issue",
                    "mode": "hold_wait",
                    "wait_timeout_secs": 10,
                    "allow_session_grant": true
                }]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let mut mcp_client =
        McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(dev_secret);
    poll_mcp_initialize(&mut mcp_client, Duration::from_secs(10)).await;

    let mut held_client = mcp_client.clone();
    let held_task = tokio::spawn(async move {
        held_client
            .tools_call(
                "github__create_issue",
                json!({ "repo": "acme/a", "title": "t1" }),
            )
            .await
            .unwrap()
    });

    let approval_id = poll_until(Duration::from_secs(10), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/approvals?status=pending")
            .await
            .ok()?;
        let arr = extract_items(&r.value());
        arr.iter()
            .find(|a| {
                a["tool"] == "github__create_issue" || a["tool_name"] == "github__create_issue"
            })
            .and_then(|a| a["id"].as_str().map(ToOwned::to_owned))
    })
    .await;

    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{approval_id}:approve"),
            &json!({ "rationale": "session grant", "scope": "session_tool" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let held_resp = held_task.await.unwrap();
    assert!(held_resp.is_ok());

    // Second call in same session succeeds immediately without new approval.
    let second_resp = mcp_client
        .tools_call(
            "github__create_issue",
            json!({ "repo": "acme/a", "title": "t2" }),
        )
        .await
        .unwrap();
    assert!(second_resp.is_ok());

    // Update ACL moving `github__create_issue` to `denied_tools` -> supersedes session grant!
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/dev-bot",
            &json!({
                "id": "dev-bot",
                "name": "dev-bot",
                "enabled": true,
                "key_hashes": [sha256_prefixed(dev_secret.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__list_issues"],
                "denied_tools": ["github__create_issue"]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(list) = mcp_client.tools_list().await
            && let Some(tools) = list
                .result()
                .and_then(|res| res.get("tools"))
                .and_then(Value::as_array)
            && !tools.iter().any(|t| t["name"] == "github__create_issue")
            && let Ok(blocked) = mcp_client
                .tools_call(
                    "github__create_issue",
                    json!({ "repo": "acme/a", "title": "t3" }),
                )
                .await
            && blocked.error_code() == Some(-32003)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ACL denial to supersede session grant"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

#[tokio::test]
async fn t3_p16_kill_switch_to_security_audit_and_golden_signals() {
    let mcp = McpMockServer::start(mcp_full_mock_config()).await;
    let toml_cfg = mcp_governed_toml("127.0.0.1:0", &mcp.mcp_url(), true);
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mcp-ks-obs".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let agent_secret = "mcp-obs-bot-16";
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/obs-bot",
            &json!({
                "id": "obs-bot",
                "name": "obs-bot",
                "enabled": true,
                "key_hashes": [sha256_prefixed(agent_secret.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__list_issues"]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let mut mcp_client =
        McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(agent_secret);
    poll_mcp_initialize(&mut mcp_client, Duration::from_secs(10)).await;
    let sid = mcp_client.session_id().expect("session id").to_owned();
    assert!(
        mcp_client
            .tools_call("github__list_issues", json!({ "repo": "acme/a" }))
            .await
            .unwrap()
            .is_ok()
    );

    // Activate session-scoped kill-switch.
    let ks = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({ "scope": "session", "target": sid, "reason": "loop detected" }),
        )
        .await
        .unwrap();
    ks.assert_status(StatusCode::CREATED);
    let ks_val = ks.value();
    let ks_id = ks_val["rule"]["id"]
        .as_str()
        .or_else(|| ks_val["id"].as_str())
        .unwrap()
        .to_owned();

    poll_mcp_call(
        &mut mcp_client,
        "github__list_issues",
        json!({ "repo": "acme/a" }),
        Duration::from_secs(10),
        |r| r.error_code() == Some(-32003),
    )
    .await;

    // Verify Security Audit Center & Golden-Signal Overview reflect the kill-switch intervention.
    poll_until(Duration::from_secs(10), || async {
        let sec = cluster.client.get("/api/v1/audit/security").await.ok()?;
        if sec.status == StatusCode::OK && sec.text().contains("kill_switch") {
            Some(())
        } else {
            None
        }
    })
    .await;

    let metrics = poll_until(Duration::from_secs(10), || async {
        let m = cluster
            .client
            .get("/api/v1/clusters/prod/metrics/summary?window=15m")
            .await
            .ok()?;
        if m.status == StatusCode::OK {
            let v = m.value();
            let http = v.get("http").unwrap_or(&v);
            if http["total_requests"].as_u64().unwrap_or(0) >= 2 {
                return Some(v);
            }
        }
        None
    })
    .await;
    let mcp_metrics = metrics.get("mcp").unwrap_or(&metrics);
    assert!(mcp_metrics["active_kill_switches"].as_u64().unwrap_or(0) >= 1);

    let admin_verify = cluster
        .client
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap();
    admin_verify.assert_status(StatusCode::OK);
    assert_eq!(admin_verify.value()["valid"], true);

    // Lift kill-switch and verify recovery.
    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    poll_mcp_call(
        &mut mcp_client,
        "github__list_issues",
        json!({ "repo": "acme/a" }),
        Duration::from_secs(10),
        |r| r.is_ok(),
    )
    .await;
}

#[tokio::test]
async fn t3_p17_kill_switch_survives_lkg_outage_and_rbac_audit() {
    let mcp = McpMockServer::start(mcp_full_mock_config()).await;
    let toml_cfg = mcp_governed_toml("127.0.0.1:0", &mcp.mcp_url(), false);
    let mut cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let aud_tok = create_role_token(&cluster.client, "acme", "auditor", "aud-17").await;
    let co_tok = create_role_token(&cluster.client, "acme", "cluster_operator", "co-17").await;

    // Auditor cannot trigger kill-switch (403).
    cluster
        .client
        .with_bearer(&aud_tok)
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({ "scope": "tool", "target": "github__delete_repo", "reason": "denied" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);

    let cache_dir = cluster.workspace.cache_dir("lkg-ks");
    let lkg_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-lkg-node".to_owned());
    opts.cache_dir = Some(cache_dir.clone());
    opts.cache_key = Some(lkg_key.to_owned());
    let mut node = cluster.spawn_node(opts.clone()).await;

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let agent_secret = "mcp-lkg-agent-17";
    cluster
        .client
        .with_bearer(&co_tok)
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/lkg-bot",
            &json!({
                "id": "lkg-bot",
                "name": "lkg-bot",
                "enabled": true,
                "key_hashes": [sha256_prefixed(agent_secret.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__list_issues", "github__delete_repo"]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let mut mcp_client =
        McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(agent_secret);
    poll_mcp_initialize(&mut mcp_client, Duration::from_secs(10)).await;
    assert!(
        mcp_client
            .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
            .await
            .unwrap()
            .is_ok()
    );

    // cluster_operator creates tool-scoped kill-switch -> converges and persists to encrypted LKG.
    cluster
        .client
        .with_bearer(&co_tok)
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({ "scope": "tool", "target": "github__delete_repo", "reason": "emergency freeze" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    poll_mcp_call(
        &mut mcp_client,
        "github__delete_repo",
        json!({ "repo": "acme/x" }),
        Duration::from_secs(10),
        |r| r.error_code() == Some(-32003),
    )
    .await;

    let ks_lkg_path = cache_dir.join("state.mcp.kill_switch.lkg");
    let ks_lkg_bytes = poll_until(Duration::from_secs(8), || async {
        std::fs::read(&ks_lkg_path).ok()
    })
    .await;
    assert!(ks_lkg_bytes.starts_with(b"SHUNT_ENC_V1:"));

    // Stop node, kill Console, and cold-boot node purely from encrypted LKG cache.
    node.stop_gracefully();
    let db_url = cluster.console.db_url().to_owned();
    let mk = cluster.console.master_key().map(ToOwned::to_owned);
    cluster.console.kill();

    let mut lkg_opts = opts;
    lkg_opts.token = String::new();
    let cold_node = ShuntNodeProcess::spawn(lkg_opts).await;

    let mut cold_client =
        McpClient::new(format!("{}/mcp", cold_node.proxy_url())).with_bearer(agent_secret);
    poll_mcp_initialize(&mut cold_client, Duration::from_secs(8)).await;

    let blocked = cold_client
        .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
        .await
        .unwrap();
    assert_eq!(blocked.error_code(), Some(-32003));
    let allowed = cold_client
        .tools_call("github__list_issues", json!({ "repo": "acme/x" }))
        .await
        .unwrap();
    assert!(allowed.is_ok());

    let cli_verify = run_console_audit_verify(&db_url, mk.as_deref());
    assert!(cli_verify.status.success());
    let cli_json: Value = serde_json::from_str(&cli_verify.stdout).unwrap();
    assert_eq!(cli_json["valid"], true);
}

#[tokio::test]
async fn t3_p18_ingest_saturation_compactor_preserves_rollups() {
    let mut cluster = BootstrappedCluster::start(None).await;
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "compactor-node",
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_tok = reg.value()["node_token"].as_str().unwrap().to_owned();
    let ingest_client = cluster.client.with_bearer(&node_tok);

    // Ingest deterministic batch of 20 OTLP `gen_ai` spans (18 OK + 2 error, 500_000 nano-USD each = 10_000_000).
    let mut builder = OtlpTraceBuilder::new("shunt-e2e");
    let t0 = now_ns();
    for i in 0..20u64 {
        let is_err = i >= 18;
        builder = builder.add_span(OtlpSpanInput {
            trace_id: OtlpTraceBuilder::random_trace_id(),
            span_id: OtlpTraceBuilder::random_span_id(),
            parent_span_id: None,
            name: "gen_ai.chat".to_owned(),
            kind: 2,
            start_ns: t0 + i * 1_000_000,
            end_ns: t0 + i * 1_000_000 + 25_000_000,
            status_code: if is_err { 2 } else { 1 },
            status_message: None,
            attributes: vec![
                (
                    "http.response.status_code".into(),
                    json!(if is_err { 500 } else { 200 }),
                ),
                ("gen_ai.operation.name".into(), json!("chat")),
                ("gen_ai.provider.name".into(), json!("openai")),
                ("gen_ai.request.model".into(), json!("gpt-4o-mini")),
                ("gen_ai.usage.input_tokens".into(), json!(100)),
                ("gen_ai.usage.output_tokens".into(), json!(50)),
                ("shunt.ai.cost_nano_usd".into(), json!(500_000)),
                ("shunt.org_id".into(), json!(cluster.org_id)),
                ("shunt.cluster_id".into(), json!(cluster.cluster_id)),
            ],
        });
    }
    let batch_resp = ingest_client
        .post_json("/ingest/v1/traces", &builder.build())
        .await
        .unwrap();
    assert!(
        batch_resp.status == StatusCode::OK || batch_resp.status == StatusCode::ACCEPTED,
        "unexpected ingest status {}",
        batch_resp.status
    );

    poll_until(Duration::from_secs(10), || async {
        let rows = count_table_rows(cluster.console.db_path(), "trace_records").ok()?;
        if rows >= 20 { Some(rows) } else { None }
    })
    .await;

    let baseline_metrics = poll_until(Duration::from_secs(10), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/metrics/summary?window=24h")
            .await
            .ok()?;
        if r.status == StatusCode::OK {
            let v = r.value();
            let http = v.get("http").unwrap_or(&v);
            if http["total_requests"].as_u64().unwrap_or(0) >= 20 {
                return Some(v);
            }
        }
        None
    })
    .await;
    let base_http = baseline_metrics.get("http").unwrap_or(&baseline_metrics);
    let base_errors = base_http["error_5xx_count"]
        .as_u64()
        .or_else(|| base_http["status_5xx"].as_u64())
        .or_else(|| base_http["errors_5xx"].as_u64())
        .or_else(|| baseline_metrics["error_count"].as_u64())
        .unwrap_or(0);
    assert!(
        base_errors >= 2,
        "expected >= 2 errors in metrics summary: {baseline_metrics}"
    );
    let baseline_finops = cluster
        .client
        .get("/api/v1/orgs/acme/finops/summary")
        .await
        .unwrap()
        .value();
    assert_eq!(baseline_finops["cost_nano_usd"], 10_000_000);
    assert!(
        count_rollup_rows(cluster.console.db_path(), "metrics_rollups_1h").unwrap_or(0) >= 1
            || count_rollup_rows(cluster.console.db_path(), "metrics_rollups_1m").unwrap_or(0) >= 1
    );

    // Backdate raw `trace_records` beyond TTL (30 days) and trigger compaction, confirming raw rows are pruned while rollups survive.
    let db_path = cluster.console.db_path().to_path_buf();
    let master_key = cluster.console.master_key().map(ToOwned::to_owned);
    cluster.console.stop();
    backdate_trace_records(&db_path, 86_400 * 30).unwrap();
    cluster.console = ConsoleProcess::spawn_with_db(
        db_path.clone(),
        master_key,
        &[("SHUNT_CONSOLE_COMPACTOR_INTERVAL_SECS", "1")],
    )
    .await;
    cluster.client = ConsoleClient::new(cluster.console.base_url());
    cluster
        .client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "admin@acme.test", "password": "super-secret-password" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let pruned_rows = poll_until(Duration::from_secs(10), || async {
        let rows = count_table_rows(&db_path, "trace_records").ok()?;
        (rows == 0).then_some(rows)
    })
    .await;
    assert_eq!(pruned_rows, 0, "backdated trace_records must be pruned");

    // Re-point ingest_client to restarted Console URL and exercise concurrent burst saturation (`429` shedding safe).
    let ingest_client = cluster.client.with_bearer(&node_tok);
    let mut futs = FuturesUnordered::new();
    for _ in 0..250 {
        let c = ingest_client.clone();
        futs.push(async move {
            let b = OtlpTraceBuilder::new("burst")
                .add_span(OtlpSpanInput {
                    trace_id: OtlpTraceBuilder::random_trace_id(),
                    span_id: OtlpTraceBuilder::random_span_id(),
                    parent_span_id: None,
                    name: "burst.span".to_owned(),
                    kind: 2,
                    start_ns: now_ns(),
                    end_ns: now_ns() + 1_000_000,
                    status_code: 1,
                    status_message: None,
                    attributes: vec![("http.response.status_code".into(), json!(200))],
                })
                .build();
            c.post_json("/ingest/v1/traces", &b).await.map(|r| r.status)
        });
    }
    while let Some(res) = futs.next().await {
        if let Ok(st) = res {
            assert!(
                st == StatusCode::OK
                    || st == StatusCode::ACCEPTED
                    || st == StatusCode::TOO_MANY_REQUESTS
            );
        }
    }

    let post_metrics = cluster
        .client
        .get("/api/v1/clusters/prod/metrics/summary?range=30d")
        .await
        .unwrap()
        .value();
    let post_http = post_metrics.get("http").unwrap_or(&post_metrics);
    assert!(post_http["total_requests"].as_u64().unwrap_or(0) >= 20);

    let post_finops = cluster
        .client
        .get("/api/v1/orgs/acme/finops/summary")
        .await
        .unwrap()
        .value();
    assert_eq!(post_finops["cost_nano_usd"], 10_000_000);
}

#[tokio::test]
async fn t3_p19_compaction_vs_live_trace_sse_tail_and_correlation() {
    let mut cluster = BootstrappedCluster::start(None).await;
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "sse-corr-node",
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_tok = reg.value()["node_token"].as_str().unwrap().to_owned();
    let ingest_client = cluster.client.with_bearer(&node_tok);

    // Seed an older trace and backdate it before opening live SSE tail.
    let old_tid = OtlpTraceBuilder::random_trace_id();
    let t0 = now_ns();
    let old_payload = OtlpTraceBuilder::new("shunt-e2e")
        .add_span(OtlpSpanInput {
            trace_id: old_tid.clone(),
            span_id: OtlpTraceBuilder::random_span_id(),
            parent_span_id: None,
            name: "old.span".to_owned(),
            kind: 2,
            start_ns: t0,
            end_ns: t0 + 1_000_000,
            status_code: 1,
            status_message: None,
            attributes: vec![("shunt.cluster_id".into(), json!(cluster.cluster_id))],
        })
        .build();
    ingest_client
        .post_json("/ingest/v1/traces", &old_payload)
        .await
        .unwrap();
    let db_path = cluster.console.db_path().to_path_buf();
    let master_key = cluster.console.master_key().map(ToOwned::to_owned);
    poll_until(Duration::from_secs(8), || async {
        let rows = count_table_rows(&db_path, "trace_records").ok()?;
        if rows >= 1 { Some(()) } else { None }
    })
    .await;
    cluster.console.stop();
    backdate_trace_records(&db_path, 86_400 * 30).unwrap();
    cluster.console = ConsoleProcess::spawn_with_db(
        db_path.clone(),
        master_key,
        &[("SHUNT_CONSOLE_COMPACTOR_INTERVAL_SECS", "1")],
    )
    .await;
    cluster.client = ConsoleClient::new(cluster.console.base_url());
    cluster
        .client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "admin@acme.test", "password": "super-secret-password" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let ingest_client = cluster.client.with_bearer(&node_tok);

    // Assert backdated `old_tid` was actually pruned before opening live SSE tail.
    poll_until(Duration::from_secs(10), || async {
        let rows = count_table_rows(&db_path, "trace_records").ok()?;
        (rows == 0).then_some(())
    })
    .await;
    let traces_after_compact = cluster
        .client
        .get("/api/v1/clusters/prod/traces")
        .await
        .unwrap();
    traces_after_compact.assert_status(StatusCode::OK);
    assert!(
        !traces_after_compact.text().contains(&old_tid),
        "pruned trace `{old_tid}` still returned by /traces"
    );
    cluster
        .client
        .get(&format!("/api/v1/clusters/prod/traces/{old_tid}"))
        .await
        .unwrap()
        .assert_status(StatusCode::NOT_FOUND);

    // Open live SSE tail stream.
    let mut sse = cluster
        .client
        .sse("/api/v1/clusters/prod/traces/stream?pillar=ai", &[], None)
        .await
        .expect("open traces SSE stream");

    // Ingest correlated AI + MCP spans sharing `trace_id` and `session_id`.
    let corr_tid = OtlpTraceBuilder::random_trace_id();
    let ai_sid = OtlpTraceBuilder::random_span_id();
    let mcp_sid = OtlpTraceBuilder::random_span_id();
    let now = now_ns();
    let corr_payload = OtlpTraceBuilder::new("shunt-e2e")
        .add_span(OtlpSpanInput {
            trace_id: corr_tid.clone(),
            span_id: ai_sid.clone(),
            parent_span_id: None,
            name: "gen_ai.chat".to_owned(),
            kind: 2,
            start_ns: now,
            end_ns: now + 30_000_000,
            status_code: 1,
            status_message: None,
            attributes: vec![
                ("shunt.cluster_id".into(), json!(cluster.cluster_id)),
                ("shunt.session_id".into(), json!("agent-sess-19")),
                ("gen_ai.operation.name".into(), json!("chat")),
                ("gen_ai.request.model".into(), json!("gpt-4o-mini")),
                ("shunt.ai.cost_nano_usd".into(), json!(250_000)),
            ],
        })
        .add_span(OtlpSpanInput {
            trace_id: corr_tid.clone(),
            span_id: mcp_sid,
            parent_span_id: Some(ai_sid),
            name: "mcp.tools/call".to_owned(),
            kind: 2,
            start_ns: now + 35_000_000,
            end_ns: now + 50_000_000,
            status_code: 1,
            status_message: None,
            attributes: vec![
                ("shunt.cluster_id".into(), json!(cluster.cluster_id)),
                ("shunt.session_id".into(), json!("agent-sess-19")),
                ("mcp.method".into(), json!("tools/call")),
                ("mcp.tool".into(), json!("github__list_issues")),
                ("mcp.session_id".into(), json!("agent-sess-19")),
            ],
        })
        .build();
    ingest_client
        .post_json("/ingest/v1/traces", &corr_payload)
        .await
        .unwrap();

    let ev = sse
        .wait_for(Duration::from_secs(10), |ev| {
            ev.event.as_deref() == Some("trace") && ev.data.contains(&corr_tid)
        })
        .await
        .expect("live SSE trace frame");
    assert!(ev.data.contains(&corr_tid));

    let by_sess = cluster
        .client
        .get("/api/v1/clusters/prod/traces?session_id=agent-sess-19")
        .await
        .unwrap();
    by_sess.assert_status(StatusCode::OK);
    assert!(by_sess.text().contains(&corr_tid));

    let detail = cluster
        .client
        .get(&format!("/api/v1/clusters/prod/traces/{corr_tid}"))
        .await
        .unwrap();
    detail.assert_status(StatusCode::OK);
    let d_txt = detail.text();
    assert!(d_txt.contains("gen_ai.chat"));
    assert!(d_txt.contains("github__list_issues"));
}

#[tokio::test]
async fn t3_p20_rbac_scoped_audit_golden_signals_and_tamper_verify() {
    let llm = LlmMockServer::start().await;
    let toml_cfg = ai_governed_toml(AiTomlOpts {
        listen_addr: "127.0.0.1:0",
        primary_llm_url: &llm.base_url(),
        ..Default::default()
    });
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/alpha",
            &json!({ "name": "Alpha", "budget_usd": 100.0, "max_key_budget_usd": 10.0 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/beta",
            &json!({ "name": "Beta", "budget_usd": 100.0, "max_key_budget_usd": 10.0 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let dev_alpha = create_team_member_client(
        &cluster,
        "dev-alpha@acme.test",
        "dev-pass-123",
        "developer",
        "alpha",
    )
    .await;
    let aud_tok = create_role_token(&cluster.client, "acme", "auditor", "aud-20").await;
    let auditor = cluster.client.with_bearer(&aud_tok);

    // Developer RBAC bounds (F8): ceiling breach, cross-team FinOps, admin audit, cluster mutation -> 403.
    dev_alpha
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "k-too-big", "team": "alpha", "cluster": "prod", "budget_usd": 50.0 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);
    dev_alpha
        .get("/api/v1/orgs/acme/finops/summary?team=beta")
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);
    dev_alpha
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);
    dev_alpha
        .put_json(
            "/api/v1/clusters/prod/routes/dev_bad",
            &json!({ "spec": { "id": "dev_bad", "path_prefix": "/x", "upstream": "ai_openai" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);

    // Auditor read-only access across Audit Center & Golden Signals (F19), mutations -> 403.
    auditor
        .get("/api/v1/audit/security")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    auditor
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let verify_ok = auditor.get("/api/v1/audit/admin:verify").await.unwrap();
    verify_ok.assert_status(StatusCode::OK);
    assert_eq!(verify_ok.value()["valid"], true);
    auditor
        .get("/api/v1/clusters/prod/metrics/summary?range=15m")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    auditor
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);

    // SPA security headers + non-HTML 404 on unknown `/ingest/v1/nonexistent` (F20).
    let spa = cluster.client.get("/").await.unwrap();
    spa.assert_status(StatusCode::OK);
    assert_eq!(spa.header("x-frame-options"), Some("DENY"));
    assert_eq!(spa.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(spa.header("referrer-policy"), Some("no-referrer"));

    let missing_ingest = cluster.client.get("/ingest/v1/nonexistent").await.unwrap();
    missing_ingest.assert_status(StatusCode::NOT_FOUND);
    assert!(!missing_ingest.text().contains("<!doctype html"));

    // Tamper `admin_audit_log` seq = 2 -> both API `:verify` and CLI `audit verify` catch it.
    tamper_admin_audit_row(cluster.console.db_path(), 2, "tampered.action").unwrap();

    let api_tamper = cluster
        .client
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap();
    api_tamper.assert_status(StatusCode::OK);
    let tv = api_tamper.value();
    assert_eq!(tv["valid"], false);
    assert_eq!(tv["first_tampered_seq"], 2);

    let cli_tamper =
        run_console_audit_verify(cluster.console.db_url(), cluster.console.master_key());
    assert!(!cli_tamper.status.success());
    let cli_val: Value = serde_json::from_str(&cli_tamper.stdout).unwrap();
    assert_eq!(cli_val["valid"], false);
    assert_eq!(cli_val["first_tampered_seq"], 2);
}
