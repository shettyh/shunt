use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::{Connection, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn open_sqlite_rw(db_path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(db_path)
        .map_err(|e| format!("failed to open sqlite `{}`: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("failed to set busy_timeout: {e}"))?;
    Ok(conn)
}

pub fn tamper_admin_audit_row(db_path: &Path, seq: u64, new_action: &str) -> Result<(), String> {
    let conn = open_sqlite_rw(db_path)?;
    let affected = conn
        .execute(
            "UPDATE admin_audit_log SET action = ?1 WHERE seq = ?2",
            params![new_action, seq as i64],
        )
        .map_err(|e| format!("update admin_audit_log failed: {e}"))?;
    if affected != 1 {
        return Err(format!(
            "expected 1 row updated in admin_audit_log for seq={seq}, got {affected}"
        ));
    }
    Ok(())
}

pub fn delete_admin_audit_row(db_path: &Path, seq: u64) -> Result<(), String> {
    let conn = open_sqlite_rw(db_path)?;
    let affected = conn
        .execute(
            "DELETE FROM admin_audit_log WHERE seq = ?1",
            params![seq as i64],
        )
        .map_err(|e| format!("delete admin_audit_log failed: {e}"))?;
    if affected != 1 {
        return Err(format!(
            "expected 1 row deleted in admin_audit_log for seq={seq}, got {affected}"
        ));
    }
    Ok(())
}

pub fn count_table_rows(db_path: &Path, table: &str) -> Result<i64, String> {
    const ALLOWED_TABLES: &[&str] = &[
        "organizations",
        "teams",
        "users",
        "sessions",
        "role_bindings",
        "api_tokens",
        "clusters",
        "node_bootstrap_tokens",
        "nodes",
        "secrets",
        "topology_resources",
        "topology_revisions",
        "control_events",
        "control_state_current",
        "admin_audit_log",
        "trace_records",
        "security_audit_events",
        "ai_usage_events",
        "ai_spend_rollups_hourly",
        "ai_spend_rollups_daily",
        "mcp_catalog_entries",
        "mcp_approvals",
    ];
    if !ALLOWED_TABLES.contains(&table) {
        return Err(format!("table `{table}` is not in allowlist"));
    }
    let conn = open_sqlite_rw(db_path)?;
    let sql = format!("SELECT COUNT(*) FROM {table}");
    let count: i64 = conn
        .query_row(&sql, [], |r| r.get(0))
        .map_err(|e| format!("count rows on `{table}` failed: {e}"))?;
    Ok(count)
}

pub fn backdate_node_heartbeat(
    db_path: &Path,
    node_id: &str,
    seconds_ago: i64,
) -> Result<(), String> {
    let conn = open_sqlite_rw(db_path)?;
    let ts = (Utc::now() - ChronoDuration::seconds(seconds_ago)).to_rfc3339();
    let affected = conn
        .execute(
            "UPDATE nodes SET last_heartbeat_at = ?1 WHERE id = ?2",
            params![ts, node_id],
        )
        .map_err(|e| format!("backdate node heartbeat failed: {e}"))?;
    if affected != 1 {
        return Err(format!(
            "expected 1 row updated in nodes for id={node_id}, got {affected}"
        ));
    }
    Ok(())
}

pub fn backdate_cluster_updated_at(
    db_path: &Path,
    cluster_slug: &str,
    seconds_ago: i64,
) -> Result<(), String> {
    let conn = open_sqlite_rw(db_path)?;
    let ts = (Utc::now() - ChronoDuration::seconds(seconds_ago)).to_rfc3339();
    let affected = conn
        .execute(
            "UPDATE clusters SET updated_at = ?1 WHERE slug = ?2",
            params![ts, cluster_slug],
        )
        .map_err(|e| format!("backdate cluster updated_at failed: {e}"))?;
    if affected != 1 {
        return Err(format!(
            "expected 1 row updated in clusters for slug={cluster_slug}, got {affected}"
        ));
    }
    Ok(())
}

pub fn expire_bootstrap_token(db_path: &Path, token_id: &str) -> Result<(), String> {
    let conn = open_sqlite_rw(db_path)?;
    let ts = (Utc::now() - ChronoDuration::seconds(60)).to_rfc3339();
    let affected = conn
        .execute(
            "UPDATE node_bootstrap_tokens SET expires_at = ?1 WHERE id = ?2",
            params![ts, token_id],
        )
        .map_err(|e| format!("expire bootstrap token failed: {e}"))?;
    if affected != 1 {
        return Err(format!(
            "expected 1 row updated in node_bootstrap_tokens for id={token_id}, got {affected}"
        ));
    }
    Ok(())
}

pub fn compact_control_events_before(
    db_path: &Path,
    cluster_slug: &str,
    namespace: &str,
    max_seq_inclusive: u64,
) -> Result<usize, String> {
    let conn = open_sqlite_rw(db_path)?;
    let cluster_id: String = conn
        .query_row(
            "SELECT id FROM clusters WHERE slug = ?1",
            params![cluster_slug],
            |r| r.get(0),
        )
        .map_err(|e| format!("lookup cluster `{cluster_slug}` failed: {e}"))?;
    let affected = conn
        .execute(
            "DELETE FROM control_events WHERE cluster_id = ?1 AND namespace = ?2 AND seq <= ?3",
            params![cluster_id, namespace, max_seq_inclusive as i64],
        )
        .map_err(|e| format!("compact control_events failed: {e}"))?;
    Ok(affected)
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    format!("sha256:{}", hex::encode(digest))
}

/// Produces deterministic compact JSON bytes with recursively sorted object keys.
pub fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    let normalized = sort_json_value(val);
    serde_json::to_vec(&normalized).expect("canonical JSON serialize")
}

pub fn canonical_args_sha256(val: &Value) -> String {
    sha256_prefixed(&canonical_json_bytes(val))
}

fn sort_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), sort_json_value(v)))
                .collect();
            serde_json::to_value(sorted).expect("sorted map to Value")
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

pub fn minimal_http_toml(listen_addr: &str, upstream_url: &str) -> String {
    format!(
        r#"[server]
listen = "{listen_addr}"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[plugins]]
name = "request-id"

[[upstreams]]
name = "backend"
endpoints = ["{upstream_url}"]

[[routes]]
id = "api_root"
path_prefix = "/api"
upstream = "backend"
"#
    )
}

pub fn minimal_http_toml_with_health(listen_addr: &str, upstream_url: &str) -> String {
    format!(
        r#"[server]
listen = "{listen_addr}"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[plugins]]
name = "request-id"

[[upstreams]]
name = "backend"
endpoints = ["{upstream_url}"]

[upstreams.health_check]
kind = "http"
path = "/health"
method = "GET"
expected_statuses = [200]
interval_ms = 150
timeout_ms = 1000
unhealthy_threshold = 2
healthy_threshold = 1
initial_healthy = true

[[routes]]
id = "api_root"
path_prefix = "/api"
upstream = "backend"
"#
    )
}

pub fn rich_roundtrip_toml(listen_addr: &str, upstream_url: &str) -> String {
    format!(
        r#"[server]
listen = "{listen_addr}"
drain_timeout_ms = 5000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[state]
backend = "memory"

[telemetry]
enabled = false
backend = "otlp_http"
service_name = "shunt-e2e"

[[plugins]]
name = "request-id"

[[plugins]]
name = "metrics"

[[upstreams]]
name = "orders_svc"
endpoints = ["{upstream_url}"]

[[route_groups]]
id = "api_v2"
hosts = ["api.example.com", "*.example.com"]
path_prefix = "/v2"
upstream = "orders_svc"

[route_groups.headers]
x-group = "v2"

[[route_groups.plugins]]
name = "header-rewrite"

[route_groups.plugins.config]
request_set = {{ "x-injected" = "from-group" }}

[[routes]]
id = "order_status_tpl"
group = "api_v2"
path_template = "/orders/{{order_id}}/status"
methods = ["GET"]

[[routes]]
id = "order_id_regex"
path_regex = "^/legacy/orders/(?P<legacy_id>[0-9]+)$"
methods = ["GET"]
upstream = "orders_svc"

[[routes]]
id = "exact_health"
path_exact = "/healthz"
methods = ["GET"]
upstream = "orders_svc"

[[routes]]
id = "prefix_catchall"
path_prefix = "/public"
upstream = "orders_svc"
"#
    )
}

pub fn ai_gateway_toml(
    listen_addr: &str,
    openai_mock_url: &str,
    anthropic_mock_url: Option<&str>,
) -> String {
    let anth_upstream = anthropic_mock_url
        .map(|u| {
            format!(
                r#"
[[upstreams]]
name = "ai_anthropic"
endpoints = ["{u}"]
"#
            )
        })
        .unwrap_or_default();

    let anth_rule = if anthropic_mock_url.is_some() {
        r#"
[[routes.plugins.config.rules]]
pattern = "claude-*"
targets = [{ provider = "anthropic", upstream = "ai_anthropic" }]
"#
    } else {
        ""
    };

    let anth_provider = if anthropic_mock_url.is_some() {
        r#"
[routes.plugins.config.providers.anthropic]
dialect = "anthropic"
auth = { type = "header", header = "x-api-key", api_key = "sk-mock-anthropic" }
anthropic_version = "2023-06-01"
default_max_tokens = 1024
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

[[upstreams]]
name = "ai_openai"
endpoints = ["{openai_mock_url}"]
{anth_upstream}
[[routes]]
id = "ai_chat"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"
max_attempts = 2

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
max_body_bytes = 2097152
auto_max_attempts = true

[[routes.plugins.config.rules]]
pattern = "gpt-*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]
{anth_rule}
[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
response_headers = true

[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock-openai" }}
include_stream_usage = true
{anth_provider}"#
    )
}

pub fn mcp_gateway_toml(listen_addr: &str, mcp_mock_url: &str) -> String {
    format!(
        r#"[server]
listen = "{listen_addr}"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "mcp_github"
endpoints = ["{mcp_mock_url}"]

[[routes]]
id = "mcp_main"
path_prefix = "/mcp"
methods = ["GET", "POST", "DELETE"]
upstream = "mcp_github"

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config]
max_body_bytes = 2097152

[routes.plugins.config.servers.github]
upstream = "mcp_github"
endpoint = "{mcp_mock_url}/mcp"
path = "/mcp"
"#
    )
}
