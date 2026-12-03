use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use reqwest::StatusCode;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use shunt_console_e2e::client::{ConsoleClient, McpClient, OtlpSpanInput, OtlpTraceBuilder};
use shunt_console_e2e::fixtures::{count_table_rows, sha256_prefixed};
use shunt_console_e2e::harness::{
    BootstrappedCluster, ConsoleProcess, ShuntNodeOpts, poll_until, run_console_audit_verify,
};
use shunt_console_e2e::mocks::{HttpEchoMock, LlmMockServer, McpMockConfig, McpMockServer};

async fn register_node(cluster: &BootstrappedCluster, name: &str) -> (String, String) {
    register_node_in_cluster(cluster, "prod", name).await
}

async fn register_node_in_cluster(
    cluster: &BootstrappedCluster,
    cluster_slug: &str,
    name: &str,
) -> (String, String) {
    let bt = if cluster_slug == "prod" {
        cluster.bootstrap_token.clone()
    } else {
        cluster
            .create_bootstrap_token(
                cluster_slug,
                &format!("bt-{name}"),
                Default::default(),
                Some(2),
                Some(24),
            )
            .await["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let resp = cluster
        .client
        .with_bearer(&bt)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": cluster_slug,
                "node_name": name,
                "shunt_version": "0.1.0",
                "labels": {},
            }),
        )
        .await
        .expect("register node");
    resp.assert_status(StatusCode::CREATED);
    let val = resp.value();
    (
        val["node_id"].as_str().unwrap().to_owned(),
        val["node_token"].as_str().unwrap().to_owned(),
    )
}

async fn create_role_token(cluster: &BootstrappedCluster, name: &str, role: &str) -> String {
    let resp = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/api-tokens",
            &json!({ "name": name, "role": role }),
        )
        .await
        .expect("create role token");
    resp.assert_status(StatusCode::CREATED);
    resp.value()["plaintext_token"].as_str().unwrap().to_owned()
}

fn make_span(
    trace_id: &str,
    span_id: &str,
    name: &str,
    start_ns: u64,
    end_ns: u64,
    status_code: u32,
    attributes: Vec<(&str, Value)>,
) -> OtlpSpanInput {
    OtlpSpanInput {
        trace_id: trace_id.to_owned(),
        span_id: span_id.to_owned(),
        parent_span_id: None,
        name: name.to_owned(),
        kind: 2,
        start_ns,
        end_ns,
        status_code,
        status_message: None,
        attributes: attributes
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    }
}

async fn post_traces(node_client: &ConsoleClient, payload: &Value) {
    let resp = node_client
        .post_json("/ingest/v1/traces", payload)
        .await
        .expect("post /ingest/v1/traces");
    assert!(
        resp.status == StatusCode::OK || resp.status == StatusCode::ACCEPTED,
        "expected 200/202 from /ingest/v1/traces, got {}: {}",
        resp.status,
        resp.text()
    );
}

fn open_sqlite(db_path: &Path) -> Connection {
    let conn = Connection::open(db_path).expect("open sqlite db");
    conn.busy_timeout(Duration::from_secs(5))
        .expect("set busy_timeout");
    conn
}

fn query_scalar_i64(db_path: &Path, sql: &str) -> i64 {
    let conn = open_sqlite(db_path);
    conn.query_row(sql, [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("query `{sql}` failed: {e}"))
}

fn detect_ts_column(conn: &Connection, table: &str) -> (String, bool) {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .expect("pragma table_info");
    let cols: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
        .expect("map cols")
        .filter_map(Result::ok)
        .collect();
    for candidate in ["ts", "ts_unix_ms", "started_at_ns", "created_at"] {
        if let Some((name, ty)) = cols.iter().find(|(c, _)| c == candidate) {
            let is_int = ty.to_ascii_uppercase().contains("INT");
            return (name.clone(), is_int);
        }
    }
    panic!("could not find timestamp column on `{table}`: {cols:?}");
}

fn backdate_telemetry_rows(db_path: &Path, table: &str, days_ago: i64, keep_newest: usize) {
    let conn = open_sqlite(db_path);
    let (ts_col, is_int) = detect_ts_column(&conn, table);
    let target_dt = Utc::now() - ChronoDuration::days(days_ago);
    let new_ts_val: rusqlite::types::Value = if is_int {
        if ts_col.ends_with("_ns") {
            rusqlite::types::Value::Integer(target_dt.timestamp_nanos_opt().unwrap_or(0))
        } else {
            rusqlite::types::Value::Integer(target_dt.timestamp_millis())
        }
    } else {
        rusqlite::types::Value::Text(target_dt.to_rfc3339())
    };
    let mut stmt_cols = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .expect("pragma table_info");
    let has_ts_epoch = stmt_cols
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .filter_map(Result::ok)
        .any(|c| c == "ts_epoch");
    drop(stmt_cols);

    if has_ts_epoch && ts_col != "ts_epoch" {
        let sql = format!(
            "UPDATE {table} SET {ts_col} = ?1, ts_epoch = ?2
             WHERE rowid NOT IN (
                 SELECT rowid FROM {table} ORDER BY rowid DESC LIMIT ?3
             )"
        );
        conn.execute(
            &sql,
            params![new_ts_val, target_dt.timestamp(), keep_newest as i64],
        )
        .unwrap_or_else(|e| panic!("backdate `{table}` failed: {e}"));
    } else {
        let sql = format!(
            "UPDATE {table} SET {ts_col} = ?1
             WHERE rowid NOT IN (
                 SELECT rowid FROM {table} ORDER BY rowid DESC LIMIT ?2
             )"
        );
        conn.execute(&sql, params![new_ts_val, keep_newest as i64])
            .unwrap_or_else(|e| panic!("backdate `{table}` failed: {e}"));
    }
}

fn bulk_insert_trace_records_for_row_cap(
    db_path: &Path,
    cluster_id: &str,
    old_count: usize,
    newest_count: usize,
) {
    let mut conn = open_sqlite(db_path);
    let (ts_col, is_int) = detect_ts_column(&conn, "trace_records");
    let old_dt = Utc::now() - ChronoDuration::hours(1);
    let new_dt = Utc::now();
    let org_id: String = conn
        .query_row(
            "SELECT org_id FROM clusters WHERE id = ?1 LIMIT 1",
            params![cluster_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| "org_default".to_owned());

    let mut stmt_cols = conn
        .prepare("PRAGMA table_info(trace_records)")
        .expect("pragma table_info");
    let col_names: Vec<String> = stmt_cols
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    drop(stmt_cols);

    let has_col = |c: &str| col_names.iter().any(|x| x == c);
    let id_col = has_col("id");
    let org_col = has_col("org_id");
    let span_col = has_col("span_id");
    let ts_epoch_col = has_col("ts_epoch") && ts_col != "ts_epoch";
    let pillar_col = has_col("pillar");
    let status_col = has_col("status_code");
    let dur_col = has_col("duration_us")
        .then_some("duration_us")
        .or_else(|| has_col("duration_ms").then_some("duration_ms"));
    let method_col = has_col("method");
    let path_col = has_col("path");

    let mut insert_cols = vec!["cluster_id", "trace_id", ts_col.as_str()];
    if id_col {
        insert_cols.push("id");
    }
    if org_col {
        insert_cols.push("org_id");
    }
    if span_col {
        insert_cols.push("span_id");
    }
    if ts_epoch_col {
        insert_cols.push("ts_epoch");
    }
    if pillar_col {
        insert_cols.push("pillar");
    }
    if status_col {
        insert_cols.push("status_code");
    }
    if let Some(dc) = dur_col {
        insert_cols.push(dc);
    }
    if method_col {
        insert_cols.push("method");
    }
    if path_col {
        insert_cols.push("path");
    }

    let placeholders: Vec<String> = (1..=insert_cols.len()).map(|i| format!("?{i}")).collect();
    let insert_sql = format!(
        "INSERT INTO trace_records ({}) VALUES ({})",
        insert_cols.join(", "),
        placeholders.join(", ")
    );

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .expect("begin immediate tx");
    {
        let mut stmt = tx.prepare(&insert_sql).expect("prepare bulk insert");
        let encode_ts = |dt: chrono::DateTime<Utc>| -> rusqlite::types::Value {
            if is_int {
                if ts_col.ends_with("_ns") {
                    rusqlite::types::Value::Integer(dt.timestamp_nanos_opt().unwrap_or(0))
                } else {
                    rusqlite::types::Value::Integer(dt.timestamp_millis())
                }
            } else {
                rusqlite::types::Value::Text(dt.to_rfc3339())
            }
        };

        for i in 0..(old_count + newest_count) {
            let is_newest = i >= old_count;
            let dt = if is_newest { new_dt } else { old_dt };
            let trace_id = if is_newest {
                format!("newest_{}", i - old_count)
            } else {
                format!("old_{i}")
            };
            let ts_val = encode_ts(dt);

            let mut values: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(cluster_id.to_owned()),
                rusqlite::types::Value::Text(trace_id.clone()),
                ts_val,
            ];
            if id_col {
                values.push(rusqlite::types::Value::Text(format!("tr_{i}")));
            }
            if org_col {
                values.push(rusqlite::types::Value::Text(org_id.clone()));
            }
            if span_col {
                values.push(rusqlite::types::Value::Text(format!("sp_{i:014}")));
            }
            if ts_epoch_col {
                values.push(rusqlite::types::Value::Integer(dt.timestamp()));
            }
            if pillar_col {
                values.push(rusqlite::types::Value::Text("http".to_owned()));
            }
            if status_col {
                values.push(rusqlite::types::Value::Integer(200));
            }
            if dur_col.is_some() {
                values.push(rusqlite::types::Value::Integer(10));
            }
            if method_col {
                values.push(rusqlite::types::Value::Text("GET".to_owned()));
            }
            if path_col {
                values.push(rusqlite::types::Value::Text("/bulk".to_owned()));
            }
            stmt.execute(rusqlite::params_from_iter(values))
                .expect("execute bulk insert");
        }
    }
    tx.commit().expect("commit bulk insert");
}

fn extract_items(val: &Value) -> &[Value] {
    if let Some(arr) = val.as_array() {
        return arr;
    }
    for key in ["items", "traces", "events", "rows", "series", "buckets"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            return arr;
        }
    }
    &[]
}

fn now_ns() -> u64 {
    Utc::now()
        .timestamp_nanos_opt()
        .expect("timestamp_nanos_opt") as u64
}

// =============================================================================
// Feature #16: Isolated /ingest/v1/traces & /ingest/v1/audit (5 Tier 1)
// =============================================================================

#[tokio::test]
async fn t1_f16_ingest_otlp_traces_proto3_json_strings_and_numeric_fallback() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_node_id, node_tok) = register_node(&cluster, "ingest-otlp-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    let t1 = OtlpTraceBuilder::random_trace_id();
    let s1 = OtlpTraceBuilder::random_span_id();
    let base_ns = now_ns();

    let payload_proto3 = OtlpTraceBuilder::new("shunt-edge")
        .add_span(make_span(
            &t1,
            &s1,
            "GET /api/chat",
            base_ns,
            base_ns + 25_000_000,
            1,
            vec![
                ("http.request.method", json!("GET")),
                ("url.path", json!("/api/chat")),
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
            ],
        ))
        .build();
    post_traces(&node_client, &payload_proto3).await;

    let t2 = OtlpTraceBuilder::random_trace_id();
    let s2 = OtlpTraceBuilder::random_span_id();
    let numeric_raw = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [{ "key": "service.name", "value": { "stringValue": "shunt-edge" } }]
            },
            "scopeSpans": [{
                "spans": [{
                    "traceId": t2,
                    "spanId": s2,
                    "name": "POST /api/numeric",
                    "kind": 2,
                    "startTimeUnixNano": base_ns,
                    "endTimeUnixNano": base_ns + 40_000_000_u64,
                    "attributes": [
                        { "key": "http.request.method", "value": { "stringValue": "POST" } },
                        { "key": "http.response.status_code", "value": { "intValue": 201 } }
                    ],
                    "status": { "code": 1 }
                }]
            }]
        }]
    });
    let r2 = node_client
        .post_raw(
            "/ingest/v1/traces",
            "application/json",
            serde_json::to_vec(&numeric_raw).unwrap(),
        )
        .await
        .unwrap();
    assert!(r2.status == StatusCode::OK || r2.status == StatusCode::ACCEPTED);

    let traces = poll_until(Duration::from_secs(6), || async {
        let resp = cluster
            .client
            .get("/api/v1/clusters/prod/traces")
            .await
            .ok()?;
        if resp.status != StatusCode::OK {
            return None;
        }
        let txt = resp.text();
        (txt.contains(&t1) && txt.contains(&t2)).then_some(resp.value())
    })
    .await;

    let items = extract_items(&traces);
    let rec1 = items.iter().find(|x| x["trace_id"] == t1).unwrap();
    let rec2 = items.iter().find(|x| x["trace_id"] == t2).unwrap();
    assert_eq!(rec1["status_code"], 200);
    assert_eq!(rec2["status_code"], 201);
}

#[tokio::test]
async fn t1_f16_ingest_batched_audit_events_ai_and_mcp() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_node_id, node_tok) = register_node(&cluster, "ingest-audit-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    let now_ms = Utc::now().timestamp_millis() as u64;
    let prompt_text = "Contact [REDACTED:EMAIL]";
    let prompt_sha256 = sha256_prefixed(prompt_text.as_bytes())
        .trim_start_matches("sha256:")
        .to_owned();
    let ai_batch = json!({
        "records": [{
            "schema_version": 1,
            "timestamp_unix_ms": now_ms,
            "request_id": 101,
            "trace_id": OtlpTraceBuilder::random_trace_id(),
            "key_id": "vk_redacted_1",
            "guardrail_action": "redact",
            "redactions_applied": 1,
            "prompt": prompt_text,
        }]
    });
    let mcp_batch = json!({
        "events": [{
            "schema_version": 1,
            "source": "mcp-telemetry",
            "category": "mcp_guardrails",
            "severity": "high",
            "timestamp_unix_ms": now_ms,
            "request_id": 202,
            "trace_id": OtlpTraceBuilder::random_trace_id(),
            "principal_id": "agent-audit-1",
            "mcp_server": "github",
            "mcp_method": "tools/call",
            "mcp_tool": "delete_repo",
            "mcp_outcome": "blocked",
            "guardrail_blocked": true,
            "args_sha256": sha256_prefixed(b"{\"repo\":\"acme/x\"}"),
        }]
    });

    let resp_ai = node_client
        .post_json("/ingest/v1/audit", &ai_batch)
        .await
        .unwrap();
    assert_eq!(resp_ai.status, StatusCode::ACCEPTED, "{}", resp_ai.text());
    let resp_mcp = node_client
        .post_json("/ingest/v1/audit", &mcp_batch)
        .await
        .unwrap();
    assert_eq!(resp_mcp.status, StatusCode::ACCEPTED, "{}", resp_mcp.text());

    let feed = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/audit/security?cluster=prod")
            .await
            .ok()?;
        if r.status != StatusCode::OK {
            return None;
        }
        let txt = r.text();
        (txt.contains(&prompt_sha256) && txt.contains("delete_repo")).then_some(r.value())
    })
    .await;

    assert!(
        !feed.to_string().contains(prompt_text),
        "privacy-by-default must store prompt_sha256, not raw prompt text"
    );
    let items = extract_items(&feed);
    assert!(items.len() >= 2);
}

#[tokio::test]
async fn t1_f16_console_compiler_telemetry_and_audit_wiring_live_node() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[telemetry]
enabled = true
backend = "otlp_http"
service_name = "shunt-e2e-obs"
batch_size = 1
flush_interval_ms = 100

[[plugins]]
name = "otel-trace"

[[upstreams]]
name = "backend"
endpoints = ["{}"]

[[routes]]
id = "api_root"
path_prefix = "/api"
upstream = "backend"
"#,
        mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let (_node_id, node_tok) = register_node(&cluster, "compiler-tel-check").await;
    let bundle = cluster
        .client
        .with_bearer(&node_tok)
        .get("/cp/v1/clusters/prod/topology/revisions/1")
        .await
        .unwrap();
    bundle.assert_status(StatusCode::OK);
    let compiled_toml = bundle.value()["compiled_toml"].as_str().unwrap().to_owned();
    assert!(
        compiled_toml.contains("/ingest/v1/traces"),
        "expected ConsoleCompiler to wire /ingest/v1/traces into node bundle:\n{compiled_toml}"
    );
    assert!(!compiled_toml.contains(&node_tok));

    let exported = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1/export.toml")
        .await
        .unwrap();
    exported.assert_status(StatusCode::OK);
    assert!(!exported.text().contains(&node_tok));

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("live-tel-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "live-tel-node" && n["status"] == "synced")
        })
        .await;

    let http = reqwest::Client::new();
    let proxy_resp = http
        .get(format!("{}/api/hello", node.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_resp.status(), StatusCode::OK);

    poll_until(Duration::from_secs(8), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces")
            .await
            .ok()?;
        (r.status == StatusCode::OK && r.text().contains("/api/hello")).then_some(())
    })
    .await;
}

#[tokio::test]
async fn t1_f16_mcp_telemetry_http_audit_sink_live_delivery() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[telemetry]
enabled = true
backend = "otlp_http"
service_name = "shunt-e2e-mcp-tel"
batch_size = 1
flush_interval_ms = 100

[[plugins]]
name = "otel-trace"

[[upstreams]]
name = "mcp_github"
endpoints = ["{}"]

[[routes]]
id = "mcp_main"
path_prefix = "/mcp"
methods = ["GET", "POST", "DELETE"]
upstream = "mcp_github"

[[routes.plugins]]
name = "mcp-auth"
[routes.plugins.config]
sync_namespace = "mcp.agent_acls"
strip_key_header = true

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config]
[routes.plugins.config.servers.github]
upstream = "mcp_github"
endpoint = "{}/mcp"
path = "/mcp"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
denied_tools = ["github__delete_repo"]

[[routes.plugins]]
name = "mcp-telemetry"
[routes.plugins.config]
log_calls = true
inspect_tool_errors = true
"#,
        mock.base_url(),
        mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-mcp-tel";
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/mcp.agent_acls/agent-tel",
            &json!({
                "value": {
                    "id": "agent-tel",
                    "enabled": true,
                    "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
                    "allowed_servers": ["github"],
                    "allowed_tools": ["github__*"],
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mcp-tel-live".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "mcp-tel-live" && n["status"] == "synced")
        })
        .await;

    let mut mcp = poll_until(Duration::from_secs(12), || async {
        let mut c = McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(agent_tok);
        match c.initialize().await {
            Ok(r) if r.is_ok() => Some(c),
            _ => None,
        }
    })
    .await;

    assert!(
        mcp.tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );
    let blocked = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
        .await
        .unwrap();
    assert!(!blocked.is_ok());

    poll_until(Duration::from_secs(8), || async {
        let r = cluster
            .client
            .get("/api/v1/audit/security?cluster=prod")
            .await
            .ok()?;
        (r.status == StatusCode::OK && r.text().contains("delete_repo")).then_some(())
    })
    .await;

    poll_until(Duration::from_secs(8), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces?pillar=mcp")
            .await
            .ok()?;
        (r.status == StatusCode::OK && r.text().contains("github__list_issues")).then_some(())
    })
    .await;
}

#[tokio::test]
async fn t1_f16_ingest_node_cluster_attribution_and_span_events() {
    let cluster = BootstrappedCluster::start(None).await;
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "staging", "name": "Staging", "environment": "staging" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let (prod_nid, prod_tok) = register_node_in_cluster(&cluster, "prod", "prod-n1").await;
    let (_stg_nid, stg_tok) = register_node_in_cluster(&cluster, "staging", "stg-n1").await;

    let prod_trace = OtlpTraceBuilder::random_trace_id();
    let stg_trace = OtlpTraceBuilder::random_trace_id();
    let base_ns = now_ns();

    let prod_payload = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [{ "key": "service.name", "value": { "stringValue": "shunt" } }]
            },
            "scopeSpans": [{
                "spans": [{
                    "traceId": prod_trace,
                    "spanId": OtlpTraceBuilder::random_span_id(),
                    "name": "POST /v1/chat/completions",
                    "kind": 2,
                    "startTimeUnixNano": base_ns.to_string(),
                    "endTimeUnixNano": (base_ns + 50_000_000).to_string(),
                    "attributes": [
                        { "key": "gen_ai.request.model", "value": { "stringValue": "gpt-4o" } },
                        { "key": "http.response.status_code", "value": { "intValue": "200" } }
                    ],
                    "events": [
                        {
                            "timeUnixNano": (base_ns + 1_000_000).to_string(),
                            "name": "gen_ai.content.prompt",
                            "attributes": [{ "key": "content", "value": { "stringValue": "hello" } }]
                        },
                        {
                            "timeUnixNano": (base_ns + 40_000_000).to_string(),
                            "name": "gen_ai.content.completion",
                            "attributes": [{ "key": "content", "value": { "stringValue": "world" } }]
                        },
                        {
                            "timeUnixNano": (base_ns + 2_000_000).to_string(),
                            "name": "gen_ai.guardrail.decision",
                            "attributes": [{ "key": "action", "value": { "stringValue": "allow" } }]
                        }
                    ],
                    "status": { "code": 1 }
                }]
            }]
        }]
    });
    post_traces(&cluster.client.with_bearer(&prod_tok), &prod_payload).await;

    let stg_payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &stg_trace,
            &OtlpTraceBuilder::random_span_id(),
            "GET /stg-only",
            base_ns,
            base_ns + 15_000_000,
            1,
            vec![("http.response.status_code", json!(200))],
        ))
        .build();
    post_traces(&cluster.client.with_bearer(&stg_tok), &stg_payload).await;

    let detail = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get(&format!("/api/v1/clusters/prod/traces/{prod_trace}"))
            .await
            .ok()?;
        (r.status == StatusCode::OK).then_some(r.value())
    })
    .await;
    let detail_txt = detail.to_string();
    assert!(detail_txt.contains(&prod_nid));
    assert!(detail_txt.contains("gen_ai.content.prompt"));
    assert!(detail_txt.contains("gen_ai.content.completion"));
    assert!(detail_txt.contains("gen_ai.guardrail.decision"));

    let prod_list = cluster
        .client
        .get("/api/v1/clusters/prod/traces")
        .await
        .unwrap();
    prod_list.assert_status(StatusCode::OK);
    assert!(!prod_list.text().contains(&stg_trace));
}

// =============================================================================
// Feature #17: Bounded TelemetryStore, Rollups & Compactor (5 Tier 1)
// =============================================================================

#[tokio::test]
async fn t1_f17_telemetry_store_persists_traces_rollups_and_security_events() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "store-persist-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "GET /api/http",
            base_ns,
            base_ns + 15_000_000,
            1,
            vec![
                ("http.request.method", json!("GET")),
                ("http.response.status_code", json!(200)),
            ],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 80_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("gen_ai.usage.input_tokens", json!(100)),
                ("gen_ai.usage.output_tokens", json!(50)),
            ],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /mcp",
            base_ns,
            base_ns + 30_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("mcp.tool", json!("github__list_issues")),
                ("mcp.outcome", json!("ok")),
            ],
        ))
        .build();
    post_traces(&node_client, &payload).await;

    let audit_resp = node_client
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "records": [{
                    "schema_version": 1,
                    "timestamp_unix_ms": Utc::now().timestamp_millis() as u64,
                    "request_id": 101,
                    "guardrail_action": "block",
                    "guardrail_rules": ["pii"],
                    "status": 400,
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        audit_resp.status,
        StatusCode::ACCEPTED,
        "{}",
        audit_resp.text()
    );

    let db = cluster.console.db_path();
    poll_until(Duration::from_secs(6), || async {
        let tr = count_table_rows(db, "trace_records").unwrap_or(0);
        let sa = count_table_rows(db, "security_audit_events").unwrap_or(0);
        (tr >= 3 && sa >= 1).then_some(())
    })
    .await;

    assert!(query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1m") >= 1);
    assert!(query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1h") >= 1);
    assert!(query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1d") >= 1);
}

#[tokio::test]
async fn t1_f17_metrics_rollups_1m_1h_1d_aggregation_accuracy() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "rollup-acc-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let durations_ms_200 = [10_u64, 20, 30, 40, 50, 100, 200];
    let mut builder = OtlpTraceBuilder::new("shunt");
    for d in durations_ms_200 {
        builder = builder.add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + d * 1_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("gen_ai.usage.input_tokens", json!(100)),
                ("gen_ai.usage.output_tokens", json!(50)),
            ],
        ));
    }
    for _ in 0..2 {
        builder = builder.add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "GET /api/limited",
            base_ns,
            base_ns + 5_000_000,
            2,
            vec![("http.response.status_code", json!(429))],
        ));
    }
    builder = builder.add_span(make_span(
        &OtlpTraceBuilder::random_trace_id(),
        &OtlpTraceBuilder::random_span_id(),
        "GET /api/err",
        base_ns,
        base_ns + 500_000_000,
        2,
        vec![("http.response.status_code", json!(502))],
    ));

    post_traces(&node_client, &builder.build()).await;

    let summary = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/metrics/summary?window=1h")
            .await
            .ok()?;
        if r.status != StatusCode::OK {
            return None;
        }
        let v = r.value();
        let total = v["http"]["total_requests"]
            .as_u64()
            .or_else(|| v["total_requests"].as_u64())
            .unwrap_or(0);
        (total == 10).then_some(v)
    })
    .await;

    let http = summary.get("http").unwrap_or(&summary);
    assert_eq!(http["total_requests"], 10);
    assert_eq!(http["error_4xx_count"].as_u64(), Some(2));
    assert_eq!(http["error_5xx_count"].as_u64(), Some(1));
    let p50 = http["p50_latency_ms"].as_f64().unwrap();
    let p95 = http["p95_latency_ms"].as_f64().unwrap();
    let p99 = http["p99_latency_ms"].as_f64().unwrap();
    assert!(p50 <= p95 && p95 <= p99, "p50={p50} p95={p95} p99={p99}");

    let ai = summary.get("ai").unwrap_or(&summary);
    assert_eq!(ai["input_tokens"], 700);
    assert_eq!(ai["output_tokens"], 350);

    let db = cluster.console.db_path();
    assert!(query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1m") >= 1);
    assert!(query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1h") >= 1);
    assert!(query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1d") >= 1);
}

#[tokio::test]
async fn t1_f17_finops_bridge_cost_nano_usd_and_saved_cost_from_ingest() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "finops-bridge-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let span_paid = make_span(
        &OtlpTraceBuilder::random_trace_id(),
        &OtlpTraceBuilder::random_span_id(),
        "POST /v1/chat/completions",
        base_ns,
        base_ns + 120_000_000,
        1,
        vec![
            ("http.response.status_code", json!(200)),
            ("gen_ai.provider.name", json!("openai")),
            ("gen_ai.request.model", json!("gpt-4o-mini")),
            ("gen_ai.usage.input_tokens", json!(1000)),
            ("gen_ai.usage.output_tokens", json!(500)),
            ("shunt.ai.key_id", json!("vk_fin")),
            ("shunt.ai.team", json!("ml")),
            ("shunt.ai.cost_usd", json!(0.00045)),
        ],
    );
    let span_cached = make_span(
        &OtlpTraceBuilder::random_trace_id(),
        &OtlpTraceBuilder::random_span_id(),
        "POST /v1/chat/completions",
        base_ns,
        base_ns + 10_000_000,
        1,
        vec![
            ("http.response.status_code", json!(200)),
            ("gen_ai.provider.name", json!("openai")),
            ("gen_ai.request.model", json!("gpt-4o-mini")),
            ("gen_ai.usage.input_tokens", json!(1000)),
            ("gen_ai.usage.output_tokens", json!(500)),
            ("shunt.ai.key_id", json!("vk_fin")),
            ("shunt.ai.team", json!("ml")),
            ("shunt.ai.cache_status", json!("hit")),
            ("shunt.ai.saved_cost_usd", json!(0.00045)),
        ],
    );
    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(span_paid)
            .add_span(span_cached)
            .build(),
    )
    .await;

    let audit_resp = node_client
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "records": [{
                    "schema_version": 1,
                    "timestamp_unix_ms": Utc::now().timestamp_millis() as u64,
                    "request_id": 777,
                    "trace_id": OtlpTraceBuilder::random_trace_id(),
                    "key_id": "vk_fin",
                    "team": "ml",
                    "provider": "openai",
                    "requested_model": "custom-unpriced",
                    "served_model": "custom-unpriced",
                    "status": 200,
                    "duration_ms": 50,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        audit_resp.status,
        StatusCode::ACCEPTED,
        "{}",
        audit_resp.text()
    );

    let db = cluster.console.db_path();
    poll_until(Duration::from_secs(6), || async {
        let rows = count_table_rows(db, "ai_usage_events").unwrap_or(0);
        (rows >= 3).then_some(())
    })
    .await;

    let sum_cost = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(cost_nano_usd), 0) FROM ai_usage_events",
    );
    let sum_saved = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(saved_cost_nano_usd), 0) FROM ai_usage_events",
    );
    assert_eq!(sum_cost, 450_000);
    assert!(sum_saved >= 450_000);

    let hourly_cost = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(cost_nano_usd), 0) FROM ai_spend_rollups_hourly",
    );
    let daily_cost = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(cost_nano_usd), 0) FROM ai_spend_rollups_daily",
    );
    assert_eq!(hourly_cost, sum_cost);
    assert_eq!(daily_cost, sum_cost);
}

#[tokio::test]
async fn t1_f17_ttl_compaction_prunes_expired_raw_rows_preserves_rollups() {
    let mut cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "ttl-compact-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let mut builder = OtlpTraceBuilder::new("shunt");
    for i in 0..12 {
        builder = builder.add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            &format!("POST /v1/chat/{i}"),
            base_ns,
            base_ns + 25_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("shunt.ai.cost_usd", json!(0.0001)),
            ],
        ));
    }
    post_traces(&node_client, &builder.build()).await;

    let mut sec_events = Vec::new();
    let now_ms = Utc::now().timestamp_millis() as u64;
    for i in 0..4 {
        sec_events.push(json!({
            "schema_version": 1,
            "source": "mcp-telemetry",
            "category": "mcp_guardrails",
            "severity": "warn",
            "timestamp_unix_ms": now_ms,
            "request_id": 200 + i,
            "mcp_server": "github",
            "mcp_method": "tools/call",
            "mcp_tool": format!("tool_{i}"),
            "mcp_outcome": "blocked",
            "guardrail_blocked": true,
        }));
    }
    let audit_resp = node_client
        .post_json("/ingest/v1/audit", &json!({ "events": sec_events }))
        .await
        .unwrap();
    assert_eq!(
        audit_resp.status,
        StatusCode::ACCEPTED,
        "{}",
        audit_resp.text()
    );

    let db_path = cluster.console.db_path().to_path_buf();
    poll_until(Duration::from_secs(6), || async {
        let tr = count_table_rows(&db_path, "trace_records").unwrap_or(0);
        let sa = count_table_rows(&db_path, "security_audit_events").unwrap_or(0);
        (tr == 12 && sa == 4).then_some(())
    })
    .await;

    cluster.console.stop();
    backdate_telemetry_rows(&db_path, "trace_records", 10, 2);
    backdate_telemetry_rows(&db_path, "security_audit_events", 95, 1);

    let restarted = ConsoleProcess::spawn_with_db(
        db_path.clone(),
        Some(ConsoleProcess::default_master_key()),
        &[],
    )
    .await;
    cluster.console = restarted;
    cluster.client = ConsoleClient::new(cluster.console.base_url());
    // Re-authenticate via admin API login so session cookie is fresh.
    cluster
        .client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "admin@acme.test", "password": "super-secret-password" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    poll_until(Duration::from_secs(10), || async {
        let tr = count_table_rows(&db_path, "trace_records").unwrap_or(99);
        let sa = count_table_rows(&db_path, "security_audit_events").unwrap_or(99);
        (tr == 2 && sa == 1).then_some(())
    })
    .await;

    let summary = cluster
        .client
        .get("/api/v1/clusters/prod/metrics/summary?window=30d")
        .await
        .unwrap();
    summary.assert_status(StatusCode::OK);
    let val = summary.value();
    let total = val["http"]["total_requests"]
        .as_u64()
        .or_else(|| val["total_requests"].as_u64())
        .unwrap_or(0);
    assert_eq!(total, 12);
    assert!(query_scalar_i64(&db_path, "SELECT COUNT(*) FROM metrics_rollups_1h") >= 1);
}

#[tokio::test]
async fn t1_f17_row_cap_compaction_bounds_trace_records_preserves_newest_and_rollups() {
    let mut cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "rowcap-compact-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let mut builder = OtlpTraceBuilder::new("shunt");
    for i in 0..5 {
        builder = builder.add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            &format!("GET /pre/{i}"),
            base_ns,
            base_ns + 20_000_000,
            1,
            vec![("http.response.status_code", json!(200))],
        ));
    }
    post_traces(&node_client, &builder.build()).await;

    let db_path = cluster.console.db_path().to_path_buf();
    poll_until(Duration::from_secs(6), || async {
        (count_table_rows(&db_path, "trace_records").unwrap_or(0) == 5).then_some(())
    })
    .await;

    cluster.console.stop();
    bulk_insert_trace_records_for_row_cap(&db_path, &cluster.cluster_id, 500_500, 5);
    assert!(count_table_rows(&db_path, "trace_records").unwrap() > 500_000);

    let restarted = ConsoleProcess::spawn_with_db(
        db_path.clone(),
        Some(ConsoleProcess::default_master_key()),
        &[],
    )
    .await;
    cluster.console = restarted;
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

    poll_until(Duration::from_secs(15), || async {
        let cnt = count_table_rows(&db_path, "trace_records").unwrap_or(i64::MAX);
        (cnt <= 500_000).then_some(())
    })
    .await;

    let newest = cluster
        .client
        .get("/api/v1/clusters/prod/traces?trace_id=newest_0")
        .await
        .unwrap();
    newest.assert_status(StatusCode::OK);
    assert!(newest.text().contains("newest_0"));
    assert!(query_scalar_i64(&db_path, "SELECT COUNT(*) FROM metrics_rollups_1h") >= 1);
}

// =============================================================================
// Feature #18: Trace Explorer, µs Waterfall & Cross-Pillar Correlation (5 T1)
// =============================================================================

#[tokio::test]
async fn t1_f18_trace_explorer_faceted_search_all_facets_and_cursor_pagination() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "facet-search-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let mut ids = Vec::new();
    for _ in 0..8 {
        ids.push(OtlpTraceBuilder::random_trace_id());
    }

    let spans = vec![
        make_span(
            &ids[0],
            &OtlpTraceBuilder::random_span_id(),
            "GET /http/ok",
            base_ns,
            base_ns + 40_000_000,
            1,
            vec![("http.response.status_code", json!(200))],
        ),
        make_span(
            &ids[1],
            &OtlpTraceBuilder::random_span_id(),
            "GET /http/err",
            base_ns,
            base_ns + 750_000_000,
            2,
            vec![("http.response.status_code", json!(502))],
        ),
        make_span(
            &ids[2],
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 100_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o")),
                ("shunt.ai.key_id", json!("vk_a")),
                ("shunt.ai.cache_status", json!("hit")),
                ("shunt.session_id", json!("sess_facet_1")),
            ],
        ),
        make_span(
            &ids[3],
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 200_000_000,
            2,
            vec![
                ("http.response.status_code", json!(403)),
                ("gen_ai.request.model", json!("claude-3-5-sonnet")),
                ("shunt.ai.key_id", json!("vk_b")),
                ("shunt.ai.guardrail.action", json!("block")),
            ],
        ),
        make_span(
            &ids[4],
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 90_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o")),
                ("shunt.ai.key_id", json!("vk_a")),
                ("shunt.ai.guardrail.action", json!("redact")),
            ],
        ),
        make_span(
            &ids[5],
            &OtlpTraceBuilder::random_span_id(),
            "POST /mcp",
            base_ns,
            base_ns + 60_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("mcp.tool", json!("github__list_issues")),
                ("mcp.session_id", json!("sess_facet_1")),
            ],
        ),
        make_span(
            &ids[6],
            &OtlpTraceBuilder::random_span_id(),
            "POST /mcp",
            base_ns,
            base_ns + 800_000_000,
            2,
            vec![
                ("http.response.status_code", json!(403)),
                ("mcp.tool", json!("github__delete_repo")),
                ("mcp.guardrail.blocked", json!(true)),
            ],
        ),
        make_span(
            &ids[7],
            &OtlpTraceBuilder::random_span_id(),
            "POST /mcp",
            base_ns,
            base_ns + 45_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("mcp.tool", json!("postgres__query")),
                ("mcp.guardrail.redacted", json!(true)),
            ],
        ),
    ];

    let mut builder = OtlpTraceBuilder::new("shunt");
    for s in spans {
        builder = builder.add_span(s);
    }
    post_traces(&node_client, &builder.build()).await;

    poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces?limit=20")
            .await
            .ok()?;
        (r.status == StatusCode::OK && extract_items(&r.value()).len() == 8).then_some(())
    })
    .await;

    let trace_q = format!("trace_id={}", ids[0]);
    let facet_checks = vec![
        ("pillar=ai", vec![&ids[2], &ids[3], &ids[4]]),
        ("pillar=mcp", vec![&ids[5], &ids[6], &ids[7]]),
        ("pillar=http", vec![&ids[0], &ids[1]]),
        ("status_min=400", vec![&ids[1], &ids[3], &ids[6]]),
        ("min_duration_us=500000", vec![&ids[1], &ids[6]]),
        ("key_id=vk_a", vec![&ids[2], &ids[4]]),
        ("model=gpt-4o", vec![&ids[2], &ids[4]]),
        ("mcp_tool=github__list_issues", vec![&ids[5]]),
        ("guardrail_action=block", vec![&ids[3], &ids[6]]),
        ("guardrail_action=redact", vec![&ids[4], &ids[7]]),
        ("cache_status=hit", vec![&ids[2]]),
        (trace_q.as_str(), vec![&ids[0]]),
        ("session_id=sess_facet_1", vec![&ids[2], &ids[5]]),
    ];

    for (q, expected) in facet_checks {
        let resp = cluster
            .client
            .get(&format!("/api/v1/clusters/prod/traces?{q}&limit=20"))
            .await
            .unwrap();
        resp.assert_status(StatusCode::OK);
        let got: BTreeSet<String> = extract_items(&resp.value())
            .iter()
            .filter_map(|x| x["trace_id"].as_str().map(ToOwned::to_owned))
            .collect();
        let exp: BTreeSet<String> = expected.into_iter().cloned().collect();
        assert_eq!(got, exp, "facet mismatch for `{q}`");
    }

    // Cursor pagination with limit=3 across all 8 traces.
    let mut seen = HashSet::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let url = match cursor {
            Some(ref c) => format!("/api/v1/clusters/prod/traces?limit=3&cursor={c}"),
            None => "/api/v1/clusters/prod/traces?limit=3".to_owned(),
        };
        let resp = cluster.client.get(&url).await.unwrap();
        resp.assert_status(StatusCode::OK);
        let val = resp.value();
        for item in extract_items(&val) {
            let tid = item["trace_id"].as_str().unwrap().to_owned();
            assert!(seen.insert(tid), "duplicate trace_id across cursor pages");
        }
        cursor = val
            .get("next_cursor")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen.len(), 8);
}

#[tokio::test]
async fn t1_f18_trace_detail_per_hook_microsecond_waterfall_and_metadata() {
    let cluster = BootstrappedCluster::start(None).await;
    let (node_id, node_tok) = register_node(&cluster, "waterfall-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let tid = OtlpTraceBuilder::random_trace_id();
    let base_ns = now_ns();

    let hooks_json = json!([
        { "plugin": "request-id", "hook": "on_request_headers", "duration_us": 3 },
        { "plugin": "ai-virtual-keys", "hook": "on_request_headers", "duration_us": 7 },
        { "plugin": "ai-budget", "hook": "on_request_headers", "duration_us": 11 },
        { "plugin": "ai-model-router", "hook": "request_body_buffered", "duration_us": 15 }
    ]);

    let payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &tid,
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 45_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("shunt.revision", json!(1)),
                (
                    "shunt.hook_mask",
                    json!("ON_REQUEST_HEADERS|REQUEST_BODY_BUFFERED"),
                ),
                ("shunt.ttfb_us", json!(12000)),
                ("shunt.hooks", Value::String(hooks_json.to_string())),
            ],
        ))
        .build();
    post_traces(&node_client, &payload).await;

    let detail = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get(&format!("/api/v1/clusters/prod/traces/{tid}"))
            .await
            .ok()?;
        (r.status == StatusCode::OK).then_some(r.value())
    })
    .await;

    let txt = detail.to_string();
    assert!(txt.contains(&node_id));
    assert!(txt.contains("request-id"));
    assert!(txt.contains("ai-model-router"));
    assert!(txt.contains("15"));
}

#[tokio::test]
async fn t1_f18_trace_live_tail_sse_filtered_and_last_event_id_replay() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "sse-tail-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let mut sse = cluster
        .client
        .sse("/api/v1/clusters/prod/traces/stream?pillar=ai", &[], None)
        .await
        .expect("connect trace live tail SSE");

    let http_tid = OtlpTraceBuilder::random_trace_id();
    let ai_tid1 = OtlpTraceBuilder::random_trace_id();
    let ai_tid2 = OtlpTraceBuilder::random_trace_id();
    let ai_tid3 = OtlpTraceBuilder::random_trace_id();

    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &http_tid,
                &OtlpTraceBuilder::random_span_id(),
                "GET /http-ignored",
                base_ns,
                base_ns + 5_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .add_span(make_span(
                &ai_tid1,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 20_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("gpt-4o")),
                ],
            ))
            .add_span(make_span(
                &ai_tid2,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 30_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("gpt-4o")),
                ],
            ))
            .build(),
    )
    .await;

    let ev1 = sse
        .wait_for(Duration::from_secs(6), |ev| {
            assert!(
                !ev.data.contains(&http_tid),
                "filtered SSE stream must not deliver http trace"
            );
            ev.event.as_deref() == Some("trace") && ev.data.contains(&ai_tid1)
        })
        .await
        .expect("first AI trace SSE event");
    let first_id = ev1.id.clone().expect("SSE event id");

    let ev2 = sse
        .wait_for(Duration::from_secs(6), |ev| {
            assert!(!ev.data.contains(&http_tid));
            ev.event.as_deref() == Some("trace") && ev.data.contains(&ai_tid2)
        })
        .await
        .expect("second AI trace SSE event");
    assert!(ev2.id.is_some());
    drop(sse);

    // Reconnect with Last-Event-ID = first_id and ingest 3rd AI trace.
    let mut sse2 = cluster
        .client
        .sse(
            "/api/v1/clusters/prod/traces/stream?pillar=ai",
            &[],
            Some(&first_id),
        )
        .await
        .expect("reconnect trace live tail SSE");

    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &ai_tid3,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 35_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("gpt-4o")),
                ],
            ))
            .build(),
    )
    .await;

    let ev3 = sse2
        .wait_for(Duration::from_secs(6), |ev| {
            assert!(
                !ev.data.contains(&ai_tid1),
                "replayed stream must not duplicate first_id trace"
            );
            ev.event.as_deref() == Some("trace") && ev.data.contains(&ai_tid3)
        })
        .await
        .expect("third AI trace SSE event after Last-Event-ID replay");
    assert!(ev3.data.contains(&ai_tid3));
}

#[tokio::test]
async fn t1_f18_cross_pillar_ai_plus_mcp_correlation_live_shunt_node() {
    let llm_mock = LlmMockServer::start().await;
    let mcp_mock = McpMockServer::start(McpMockConfig::default()).await;

    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[telemetry]
enabled = true
backend = "otlp_http"
service_name = "shunt-cross-pillar"
batch_size = 1
flush_interval_ms = 100

[[plugins]]
name = "otel-trace"

[[upstreams]]
name = "ai_openai"
endpoints = ["{}"]

[[upstreams]]
name = "mcp_github"
endpoints = ["{}"]

[[routes]]
id = "ai_chat"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "gpt-*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock-openai" }}
include_stream_usage = true

[[routes.plugins]]
name = "ai-usage-tracker"
[routes.plugins.config]

[[routes]]
id = "mcp_main"
path_prefix = "/mcp"
methods = ["GET", "POST", "DELETE"]
upstream = "mcp_github"

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config]
[routes.plugins.config.servers.github]
upstream = "mcp_github"
endpoint = "{}/mcp"
path = "/mcp"

[[routes.plugins]]
name = "mcp-telemetry"
[routes.plugins.config]
log_calls = true
"#,
        llm_mock.base_url(),
        mcp_mock.base_url(),
        mcp_mock.base_url()
    );

    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("cross-pillar-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "cross-pillar-node" && n["status"] == "synced")
        })
        .await;

    let shared_trace_id = OtlpTraceBuilder::random_trace_id();
    let traceparent_ai = format!(
        "00-{shared_trace_id}-{}-01",
        OtlpTraceBuilder::random_span_id()
    );
    let traceparent_mcp = format!(
        "00-{shared_trace_id}-{}-01",
        OtlpTraceBuilder::random_span_id()
    );
    let session_id = "agent-run-sess-42";

    let http = reqwest::Client::new();
    let ai_resp = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .header("traceparent", &traceparent_ai)
        .header("x-shunt-session-id", session_id)
        .json(&json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": "list issues" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ai_resp.status(), StatusCode::OK);

    let mut mcp = McpClient::new(format!("{}/mcp", node.proxy_url()))
        .with_header("x-shunt-session-id", session_id);
    assert!(mcp.initialize().await.unwrap().is_ok());
    let mcp_resp = mcp
        .tools_call_with_headers(
            "github__list_issues",
            json!({ "repo": "acme/shunt" }),
            &[("traceparent", &traceparent_mcp)],
        )
        .await
        .unwrap();
    assert!(mcp_resp.is_ok());

    let correlated = poll_until(Duration::from_secs(8), || async {
        let r = cluster
            .client
            .get(&format!("/api/v1/clusters/prod/traces/{shared_trace_id}"))
            .await
            .ok()?;
        if r.status != StatusCode::OK {
            return None;
        }
        let txt = r.text();
        (txt.contains("gpt-4o-mini") && txt.contains("github__list_issues")).then_some(r.value())
    })
    .await;

    let txt = correlated.to_string();
    assert!(txt.contains("gpt-4o-mini"));
    assert!(txt.contains("github__list_issues"));
}

#[tokio::test]
async fn t1_f18_developer_rbac_trace_read_scoping_to_own_keys_or_tenant() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "dev-scope-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    for team in ["team-a", "team-b"] {
        cluster
            .client
            .put_json(
                &format!("/api/v1/orgs/acme/teams/{team}"),
                &json!({ "name": team, "budget_usd": 500.0, "max_key_budget_usd": 50.0 }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    }

    // Create two developer users on distinct teams, authenticate them, and mint real virtual keys.
    let dev_a_user = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/users",
            &json!({
                "email": "deva@acme.test",
                "display_name": "Dev A",
                "password": "dev-a-password",
                "role": "developer",
                "team_id": "team-a"
            }),
        )
        .await
        .unwrap();
    dev_a_user.assert_status(StatusCode::CREATED);

    let dev_b_user = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/users",
            &json!({
                "email": "devb@acme.test",
                "display_name": "Dev B",
                "password": "dev-b-password",
                "role": "developer",
                "team_id": "team-b"
            }),
        )
        .await
        .unwrap();
    dev_b_user.assert_status(StatusCode::CREATED);

    let dev_a_client = ConsoleClient::new(cluster.console.base_url());
    dev_a_client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "deva@acme.test", "password": "dev-a-password" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let dev_b_client = ConsoleClient::new(cluster.console.base_url());
    dev_b_client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "devb@acme.test", "password": "dev-b-password" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let vk_a_resp = dev_a_client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "dev-a-key", "cluster": "prod", "team": "team-a", "budget_usd": 10.0 }),
        )
        .await
        .unwrap();
    vk_a_resp.assert_status(StatusCode::CREATED);
    let vk_a_id = vk_a_resp.value()["key"]["id"].as_str().unwrap().to_owned();

    let vk_b_resp = dev_b_client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "dev-b-key", "cluster": "prod", "team": "team-b", "budget_usd": 10.0 }),
        )
        .await
        .unwrap();
    vk_b_resp.assert_status(StatusCode::CREATED);
    let vk_b_id = vk_b_resp.value()["key"]["id"].as_str().unwrap().to_owned();

    let tid_a = OtlpTraceBuilder::random_trace_id();
    let tid_b = OtlpTraceBuilder::random_trace_id();
    let base_ns = now_ns();
    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &tid_a,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 25_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("gpt-4o")),
                    ("shunt.ai.key_id", json!(vk_a_id)),
                    ("shunt.ai.team", json!("team-a")),
                ],
            ))
            .add_span(make_span(
                &tid_b,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 25_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("gpt-4o")),
                    ("shunt.ai.key_id", json!(vk_b_id)),
                    ("shunt.ai.team", json!("team-b")),
                ],
            ))
            .build(),
    )
    .await;

    poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces")
            .await
            .ok()?;
        let txt = r.text();
        (txt.contains(&tid_a) && txt.contains(&tid_b)).then_some(())
    })
    .await;

    let list_a = dev_a_client
        .get("/api/v1/clusters/prod/traces")
        .await
        .unwrap();
    list_a.assert_status(StatusCode::OK);
    assert!(list_a.text().contains(&tid_a));
    assert!(!list_a.text().contains(&tid_b));

    dev_a_client
        .get(&format!("/api/v1/clusters/prod/traces/{tid_b}"))
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");
}

// =============================================================================
// Feature #19: Security Audit Center & Golden-Signal Overview (5 Tier 1)
// =============================================================================

#[tokio::test]
async fn t1_f19_security_audit_feed_filters_cluster_category_severity_principal_range() {
    let cluster = BootstrappedCluster::start(None).await;
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "staging", "name": "Staging", "environment": "staging" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let (_pn, prod_tok) = register_node_in_cluster(&cluster, "prod", "sec-prod").await;
    let (_sn, stg_tok) = register_node_in_cluster(&cluster, "staging", "sec-stg").await;

    let now_ms = Utc::now().timestamp_millis() as u64;
    let r_prod_mcp = cluster
        .client
        .with_bearer(&prod_tok)
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "events": [
                    {
                        "schema_version": 1,
                        "source": "mcp-telemetry",
                        "category": "mcp_guardrails",
                        "severity": "high",
                        "request_id": 1001,
                        "principal_id": "agent-alpha",
                        "mcp_server": "github",
                        "mcp_method": "tools/call",
                        "mcp_tool": "delete_repo",
                        "mcp_outcome": "blocked",
                        "guardrail_blocked": true,
                        "timestamp_unix_ms": now_ms,
                    },
                    {
                        "schema_version": 1,
                        "source": "mcp-telemetry",
                        "category": "mcp.kill_switch",
                        "severity": "critical",
                        "request_id": 1002,
                        "principal_id": "agent-alpha",
                        "mcp_server": "github",
                        "mcp_method": "tools/call",
                        "mcp_outcome": "killed",
                        "kill_switch_scope": "principal",
                        "timestamp_unix_ms": now_ms,
                    }
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        r_prod_mcp.status,
        StatusCode::ACCEPTED,
        "{}",
        r_prod_mcp.text()
    );

    let r_prod_ai = cluster
        .client
        .with_bearer(&prod_tok)
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "records": [{
                    "schema_version": 1,
                    "timestamp_unix_ms": now_ms,
                    "request_id": 1003,
                    "key_id": "agent-beta",
                    "guardrail_action": "redact",
                    "redactions_applied": 1,
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        r_prod_ai.status,
        StatusCode::ACCEPTED,
        "{}",
        r_prod_ai.text()
    );

    let r_stg_mcp = cluster
        .client
        .with_bearer(&stg_tok)
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "events": [{
                    "schema_version": 1,
                    "source": "mcp-telemetry",
                    "category": "mcp_guardrails",
                    "severity": "high",
                    "request_id": 2001,
                    "principal_id": "agent-alpha",
                    "mcp_server": "github",
                    "mcp_method": "tools/call",
                    "mcp_outcome": "blocked",
                    "guardrail_blocked": true,
                    "timestamp_unix_ms": now_ms,
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        r_stg_mcp.status,
        StatusCode::ACCEPTED,
        "{}",
        r_stg_mcp.text()
    );

    poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/audit/security?cluster=prod")
            .await
            .ok()?;
        (r.status == StatusCode::OK && extract_items(&r.value()).len() >= 3).then_some(())
    })
    .await;

    let from_1h =
        (Utc::now() - ChronoDuration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let to_now =
        (Utc::now() + ChronoDuration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let filtered = cluster
        .client
        .get(&format!(
            "/api/v1/audit/security?cluster=prod&category=mcp_guardrails&severity=high&principal_id=agent-alpha&from={from_1h}&to={to_now}"
        ))
        .await
        .unwrap();
    filtered.assert_status(StatusCode::OK);
    let filtered_val = filtered.value();
    let items = extract_items(&filtered_val);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["principal_id"], "agent-alpha");
    assert_eq!(items[0]["severity"], "high");

    let from =
        (Utc::now() - ChronoDuration::minutes(10)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let to = (Utc::now() + ChronoDuration::minutes(10)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let ranged = cluster
        .client
        .get(&format!(
            "/api/v1/audit/security?cluster=prod&from={from}&to={to}&limit=2"
        ))
        .await
        .unwrap();
    ranged.assert_status(StatusCode::OK);
    assert_eq!(extract_items(&ranged.value()).len(), 2);
}

#[tokio::test]
async fn t1_f19_admin_audit_log_records_all_mutations_and_verifies_via_api_and_cli() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "dev", "name": "Dev" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let secret_val = "super-secret-audit-redacted-value";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/audit-sec",
            &json!({
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "vault",
                "value": secret_val
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k1",
            &json!({ "value": { "enabled": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .delete("/api/v1/clusters/prod/state/ai.virtual_keys/k1")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let _tok = create_role_token(&cluster, "audit-tok", "developer").await;

    let audit = cluster.client.get("/api/v1/audit/admin").await.unwrap();
    audit.assert_status(StatusCode::OK);
    let audit_text = audit.text();
    assert!(!audit_text.contains(secret_val));

    let entries = audit.value();
    let arr = entries.as_array().unwrap();
    assert!(arr.len() >= 5);
    let genesis = arr
        .iter()
        .find(|e| e["seq"] == 1)
        .expect("seq == 1 genesis");
    assert_eq!(genesis["prev_hash"], "0".repeat(64));

    let verify = cluster
        .client
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap();
    verify.assert_status(StatusCode::OK);
    let v_json = verify.value();
    assert_eq!(v_json["valid"], true);
    assert!(v_json["first_tampered_seq"].is_null());

    let cli_out = run_console_audit_verify(cluster.console.db_url(), cluster.console.master_key());
    assert!(
        cli_out.status.success(),
        "CLI audit verify failed: stderr={} stdout={}",
        cli_out.stderr,
        cli_out.stdout
    );
    let cli_json: Value = serde_json::from_str(&cli_out.stdout).unwrap();
    assert_eq!(cli_json["valid"], true);
}

#[tokio::test]
async fn t1_f19_golden_signals_summary_across_all_three_pillars() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "golden-3pillar-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "rogue-agent",
                "reason": "golden signals check",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "GET /api/ok",
            base_ns,
            base_ns + 20_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("shunt.ttfb_ms", json!(12)),
            ],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "GET /api/not-found",
            base_ns,
            base_ns + 15_000_000,
            1,
            vec![("http.response.status_code", json!(404))],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "GET /api/boom",
            base_ns,
            base_ns + 100_000_000,
            2,
            vec![("http.response.status_code", json!(500))],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 250_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("gen_ai.usage.input_tokens", json!(1000)),
                ("gen_ai.usage.output_tokens", json!(500)),
                ("shunt.ai.ttft_ms", json!(85)),
                ("shunt.ai.cache_status", json!("miss")),
                ("shunt.ai.cost_usd", json!(0.0003)),
            ],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 5_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("gen_ai.usage.input_tokens", json!(0)),
                ("gen_ai.usage.output_tokens", json!(0)),
                ("gen_ai.usage.cache_read.input_tokens", json!(200)),
                ("shunt.ai.ttft_ms", json!(12)),
                ("shunt.ai.cache_status", json!("hit")),
                ("shunt.ai.saved_cost_usd", json!(0.0001)),
            ],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /mcp",
            base_ns,
            base_ns + 35_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("mcp.tool", json!("github__list_issues")),
                ("mcp.outcome", json!("ok")),
            ],
        ))
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /mcp",
            base_ns,
            base_ns + 25_000_000,
            2,
            vec![
                ("http.response.status_code", json!(200)),
                ("mcp.tool", json!("github__delete_repo")),
                ("mcp.outcome", json!("tool_error")),
            ],
        ))
        .build();
    post_traces(&node_client, &payload).await;

    let lb_resp = node_client
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "events": [{
                    "schema_version": 1,
                    "source": "mcp-telemetry",
                    "category": "mcp_loop_breaker",
                    "severity": "high",
                    "timestamp_unix_ms": Utc::now().timestamp_millis() as u64,
                    "request_id": 901,
                    "mcp_server": "github",
                    "mcp_method": "tools/call",
                    "mcp_tool": "github__list_issues",
                    "mcp_outcome": "loop_break",
                    "loop_break_repeats": 3,
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(lb_resp.status, StatusCode::ACCEPTED, "{}", lb_resp.text());

    let summary = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/metrics/summary?window=1h")
            .await
            .ok()?;
        if r.status != StatusCode::OK {
            return None;
        }
        let v = r.value();
        let total = v["http"]["total_requests"].as_u64().unwrap_or(0);
        let lb = v["mcp"]["loop_breaker_trips"].as_u64().unwrap_or(0);
        (total >= 6 && lb >= 1).then_some(v)
    })
    .await;

    assert!(summary["http"]["rps"].as_f64().unwrap() > 0.0);
    assert!(summary["http"]["p50_latency_ms"].as_f64().is_some());
    assert!(summary["http"]["p95_latency_ms"].as_f64().is_some());
    assert!(summary["http"]["p99_latency_ms"].as_f64().is_some());
    assert!(summary["http"]["error_rate"].as_f64().unwrap() > 0.0);

    assert_eq!(summary["ai"]["input_tokens"], 1000);
    assert_eq!(summary["ai"]["output_tokens"], 500);
    assert_eq!(summary["ai"]["cached_tokens"], 200);
    assert!(summary["ai"]["cache_hit_rate"].as_f64().unwrap() > 0.0);
    assert!(summary["ai"]["cost_nano_usd"].as_i64().unwrap() >= 300_000);
    assert!(summary["ai"]["saved_cost_nano_usd"].as_i64().unwrap() >= 100_000);

    assert!(summary["mcp"]["tool_calls_rps"].as_f64().unwrap() > 0.0);
    assert!(summary["mcp"]["tool_error_rate"].as_f64().unwrap() > 0.0);
    assert!(summary["mcp"]["loop_breaker_trips"].as_u64().unwrap() >= 1);
    assert!(summary["mcp"]["active_kill_switches"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn t1_f19_golden_signals_summary_and_timeseries_all_valid_ranges() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "ranges-node").await;
    let base_ns = now_ns();

    post_traces(
        &cluster.client.with_bearer(&node_tok),
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &OtlpTraceBuilder::random_trace_id(),
                &OtlpTraceBuilder::random_span_id(),
                "GET /api/ping",
                base_ns,
                base_ns + 10_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .build(),
    )
    .await;

    for window in ["15m", "1h", "24h", "7d", "30d"] {
        let s = cluster
            .client
            .get(&format!(
                "/api/v1/clusters/prod/metrics/summary?window={window}"
            ))
            .await
            .unwrap();
        s.assert_status(StatusCode::OK);

        let ts = cluster
            .client
            .get(&format!(
                "/api/v1/clusters/prod/metrics/timeseries?window={window}"
            ))
            .await
            .unwrap();
        ts.assert_status(StatusCode::OK);
        let ts_val = ts.value();
        let buckets = ts_val["points"].as_array().expect("points array");
        let mut prev_ts: Option<&str> = None;
        for b in buckets {
            if let Some(cur) = b["bucket_ts"].as_str() {
                if let Some(prev) = prev_ts {
                    assert!(
                        prev <= cur,
                        "non-monotonic bucket timestamps in window={window}"
                    );
                }
                prev_ts = Some(cur);
            }
        }
    }
}

#[tokio::test]
async fn t1_f19_auditor_role_can_read_security_and_verify_admin_audit_readonly() {
    let cluster = BootstrappedCluster::start(None).await;
    let aud_tok = create_role_token(&cluster, "auditor-obs", "auditor").await;
    let aud = cluster.client.with_bearer(&aud_tok);

    aud.get("/api/v1/audit/security")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    aud.get("/api/v1/audit/admin")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let verify = aud.get("/api/v1/audit/admin:verify").await.unwrap();
    verify.assert_status(StatusCode::OK);
    assert_eq!(verify.value()["valid"], true);

    aud.get("/api/v1/clusters/prod/metrics/summary?window=1h")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    aud.get("/api/v1/clusters/prod/metrics/timeseries?window=1h")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    aud.put_json(
        "/api/v1/clusters/prod/state/ai.virtual_keys/forbidden_k",
        &json!({ "value": { "enabled": true } }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "");

    aud.post_json(
        "/api/v1/clusters/prod/revisions:publish",
        &json!({ "ring_selector": "*", "notes": "forbidden" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "");
}
