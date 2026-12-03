use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use futures_util::stream::{self, StreamExt};
use reqwest::StatusCode;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use shunt_console_e2e::client::{ConsoleClient, OtlpSpanInput, OtlpTraceBuilder};
use shunt_console_e2e::fixtures::{
    count_table_rows, delete_admin_audit_row, minimal_http_toml, tamper_admin_audit_row,
};
use shunt_console_e2e::harness::{
    BootstrappedCluster, ConsoleProcess, ShuntNodeOpts, poll_until, run_console_audit_verify,
};
use shunt_console_e2e::mocks::{HttpEchoMock, LlmMockServer};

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

async fn register_node(cluster: &BootstrappedCluster, name: &str) -> (String, String) {
    register_node_in_cluster(cluster, "prod", name).await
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

fn backdate_all_telemetry_rows(db_path: &Path, table: &str, days_ago: i64) {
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
        let sql = format!("UPDATE {table} SET {ts_col} = ?1, ts_epoch = ?2");
        conn.execute(&sql, params![new_ts_val, target_dt.timestamp()])
            .unwrap_or_else(|e| panic!("backdate `{table}` failed: {e}"));
    } else {
        let sql = format!("UPDATE {table} SET {ts_col} = ?1");
        conn.execute(&sql, params![new_ts_val])
            .unwrap_or_else(|e| panic!("backdate `{table}` failed: {e}"));
    }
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
// Feature #16: Isolated /ingest/v1/traces & /ingest/v1/audit (5 Tier 2)
// =============================================================================

#[tokio::test]
async fn t2_f16_ingest_auth_rejects_missing_invalid_bootstrap_and_user_tokens() {
    let cluster = BootstrappedCluster::start(None).await;
    let (node_id, node_tok) = register_node(&cluster, "ingest-auth-node").await;
    let admin_tok = create_role_token(&cluster, "ingest-admin-tok", "super_admin").await;

    let trace_body = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "GET /unauth",
            now_ns(),
            now_ns() + 1_000_000,
            1,
            vec![],
        ))
        .build();
    let audit_body = json!({ "events": [{ "source": "ai-audit", "timestamp_unix_ms": Utc::now().timestamp_millis() }] });

    for (endpoint, body) in [
        ("/ingest/v1/traces", &trace_body),
        ("/ingest/v1/audit", &audit_body),
    ] {
        cluster
            .client
            .without_auth()
            .post_json(endpoint, body)
            .await
            .unwrap()
            .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

        cluster
            .client
            .with_bearer("shunt_node_invalid_bogus")
            .post_json(endpoint, body)
            .await
            .unwrap()
            .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

        let bt_resp = cluster
            .client
            .with_bearer(&cluster.bootstrap_token)
            .post_json(endpoint, body)
            .await
            .unwrap();
        assert!(
            bt_resp.status == StatusCode::UNAUTHORIZED || bt_resp.status == StatusCode::FORBIDDEN
        );

        let admin_resp = cluster
            .client
            .with_bearer(&admin_tok)
            .post_json(endpoint, body)
            .await
            .unwrap();
        assert!(
            admin_resp.status == StatusCode::UNAUTHORIZED
                || admin_resp.status == StatusCode::FORBIDDEN
        );
    }

    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/nodes/{node_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    for (endpoint, body) in [
        ("/ingest/v1/traces", &trace_body),
        ("/ingest/v1/audit", &audit_body),
    ] {
        let rev = cluster
            .client
            .with_bearer(&node_tok)
            .post_json(endpoint, body)
            .await
            .unwrap();
        assert!(rev.status == StatusCode::UNAUTHORIZED || rev.status == StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn t2_f16_ingest_backpressure_429_and_control_plane_isolation() {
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
    let (_nid, node_tok) = register_node(&cluster, "flood-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    let mut topo_sse = node_client
        .sse("/cp/v1/clusters/prod/topology/watch", &[], None)
        .await
        .expect("open Channel 1 topology SSE");
    let mut state_sse = node_client
        .sse(
            "/cp/v1/clusters/prod/state/stream?namespaces=ai.virtual_keys",
            &[],
            None,
        )
        .await
        .expect("open Channel 2 state SSE");

    // Drain initial full_sync / revision frames if emitted.
    let _ = topo_sse.next_event(Duration::from_millis(250)).await;
    let _ = state_sse.next_event(Duration::from_millis(250)).await;

    let mut batch_builder = OtlpTraceBuilder::new("shunt");
    let base_ns = now_ns();
    for i in 0..25_u64 {
        batch_builder = batch_builder.add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            &format!("GET /flood/{i}"),
            base_ns,
            base_ns + 5_000_000,
            1,
            vec![("http.response.status_code", json!(200))],
        ));
    }
    let trace_payload = Arc::new(batch_builder.build());
    let audit_payload = Arc::new(json!({
        "records": (0..25).map(|i| json!({
            "schema_version": 1,
            "timestamp_unix_ms": Utc::now().timestamp_millis(),
            "request_id": i + 1,
            "status": 200,
            "guardrail_action": "allow",
        })).collect::<Vec<_>>()
    }));

    let count_429 = Arc::new(AtomicUsize::new(0));
    let count_5xx = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let flood_client = node_client.clone();
    let c429 = Arc::clone(&count_429);
    let c5xx = Arc::clone(&count_5xx);
    let stop = Arc::clone(&stop_flag);
    let tp = Arc::clone(&trace_payload);
    let ap = Arc::clone(&audit_payload);

    let flood_handle = tokio::spawn(async move {
        stream::iter(0..4_000_usize)
            .for_each_concurrent(160, move |idx| {
                let c = flood_client.clone();
                let c429 = Arc::clone(&c429);
                let c5xx = Arc::clone(&c5xx);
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
                            if c429.fetch_add(1, Ordering::Relaxed) + 1 >= 5 {
                                stop.store(true, Ordering::Relaxed);
                            }
                        } else if r.status.is_server_error() {
                            c5xx.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
            .await;
    });

    // Mid-flood, measure Channel 2 delta and Channel 1 revision publish latency (<500ms).
    tokio::time::sleep(Duration::from_millis(80)).await;
    let t_cp = Instant::now();
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/revoked_k",
            &json!({ "value": { "enabled": false } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let delta_ev = state_sse
        .wait_for(Duration::from_millis(500), |ev| {
            ev.event.as_deref() == Some("delta") && ev.data.contains("revoked_k")
        })
        .await
        .expect("Channel 2 delta under ingest load within 500ms");
    assert!(delta_ev.data.contains("revoked_k"));

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/flood_check",
            &json!({
                "spec": { "id": "flood_check", "path_prefix": "/flood-cp", "upstream": "backend" },
                "sort_order": 5
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "under ingest load" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    let rev_ev = topo_sse
        .wait_for(Duration::from_millis(500), |ev| {
            ev.event.as_deref() == Some("revision") && ev.data.contains("\"revision\":2")
        })
        .await
        .expect("Channel 1 revision under ingest load within 500ms");
    assert!(rev_ev.data.contains("\"revision\":2"));
    assert!(t_cp.elapsed() < Duration::from_secs(2));

    let _ = tokio::time::timeout(Duration::from_secs(10), flood_handle).await;
    stop_flag.store(true, Ordering::Relaxed);
    assert_eq!(count_5xx.load(Ordering::Relaxed), 0, "must never 5xx");
    assert!(
        count_429.load(Ordering::Relaxed) >= 1,
        "expected backpressure 429 shedding under burst load"
    );
}

#[tokio::test]
async fn t2_f16_ingest_invalid_paths_return_404_json_never_spa_html() {
    let cluster = BootstrappedCluster::start(None).await;

    for (method, path) in [
        (reqwest::Method::GET, "/ingest/v1/unknown"),
        (reqwest::Method::POST, "/ingest/v1/unknown"),
        (reqwest::Method::GET, "/ingest/nonexistent"),
    ] {
        let resp = cluster
            .client
            .request(method, path, &[], None)
            .await
            .unwrap();
        resp.assert_status(StatusCode::NOT_FOUND);
        let ct = resp.header("content-type").unwrap_or_default();
        assert!(
            !ct.contains("text/html"),
            "SPA HTML leaked on {path}: ct={ct}"
        );
        assert!(
            !resp.text().to_ascii_lowercase().contains("<!doctype html"),
            "HTML doctype leaked on {path}"
        );
        assert!(
            ct.contains("application/problem+json") || ct.contains("application/json"),
            "expected JSON error ct on {path}, got `{ct}`"
        );
        assert!(serde_json::from_slice::<Value>(&resp.body).is_ok());
    }
}

#[tokio::test]
async fn t2_f16_ingest_malformed_json_schema_errors_and_empty_batches() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "malformed-ingest-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    for path in ["/ingest/v1/traces", "/ingest/v1/audit"] {
        let bad = node_client
            .post_raw(path, "application/json", "{bad-json")
            .await
            .unwrap();
        bad.assert_problem(StatusCode::BAD_REQUEST, "");

        let wrong_shape = node_client
            .post_json(path, &json!({ "unexpected": 1 }))
            .await
            .unwrap();
        assert!(
            wrong_shape.status == StatusCode::BAD_REQUEST
                || wrong_shape.status == StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    let empty_tr = node_client
        .post_json("/ingest/v1/traces", &json!({ "resourceSpans": [] }))
        .await
        .unwrap();
    assert!(empty_tr.status == StatusCode::OK || empty_tr.status == StatusCode::ACCEPTED);

    let empty_au = node_client
        .post_json("/ingest/v1/audit", &json!({ "events": [] }))
        .await
        .unwrap();
    assert!(empty_au.status == StatusCode::OK || empty_au.status == StatusCode::ACCEPTED);

    assert_eq!(
        count_table_rows(cluster.console.db_path(), "trace_records").unwrap(),
        0
    );
    assert_eq!(
        count_table_rows(cluster.console.db_path(), "security_audit_events").unwrap(),
        0
    );
}

#[tokio::test]
async fn t2_f16_ingest_spoofed_cluster_or_node_attrs_enforced_by_auth_node() {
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

    let (prod_nid, _prod_tok) = register_node_in_cluster(&cluster, "prod", "prod-1").await;
    let (stg_nid, stg_tok) = register_node_in_cluster(&cluster, "staging", "stg-1").await;

    let tid = OtlpTraceBuilder::random_trace_id();
    let payload = OtlpTraceBuilder::new("shunt")
        .resource_attr("shunt.cluster", "prod")
        .resource_attr("shunt.node_id", prod_nid.as_str())
        .add_span(make_span(
            &tid,
            &OtlpTraceBuilder::random_span_id(),
            "GET /spoofed",
            now_ns(),
            now_ns() + 10_000_000,
            1,
            vec![("http.response.status_code", json!(200))],
        ))
        .build();
    post_traces(&cluster.client.with_bearer(&stg_tok), &payload).await;

    let stg_traces = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/staging/traces")
            .await
            .ok()?;
        (r.status == StatusCode::OK && r.text().contains(&tid)).then_some(r.value())
    })
    .await;
    assert!(stg_traces.to_string().contains(&stg_nid));

    let prod_traces = cluster
        .client
        .get("/api/v1/clusters/prod/traces")
        .await
        .unwrap();
    prod_traces.assert_status(StatusCode::OK);
    assert_eq!(extract_items(&prod_traces.value()).len(), 0);
}

// =============================================================================
// Feature #17: Bounded TelemetryStore, Rollups & Compactor (5 Tier 2)
// =============================================================================

#[tokio::test]
async fn t2_f17_finops_bridge_duplicate_span_idempotency_and_negative_cost_clamp() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "finops-idem-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let tid1 = OtlpTraceBuilder::random_trace_id();
    let sid1 = OtlpTraceBuilder::random_span_id();
    let dup_payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &tid1,
            &sid1,
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 50_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("gen_ai.usage.input_tokens", json!(1000)),
                ("gen_ai.usage.output_tokens", json!(500)),
                ("shunt.ai.key_id", json!("vk_idem")),
                ("shunt.ai.cost_usd", json!(0.0005)),
            ],
        ))
        .build();

    post_traces(&node_client, &dup_payload).await;
    post_traces(&node_client, &dup_payload).await;

    let neg_tid = OtlpTraceBuilder::random_trace_id();
    let neg_payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &neg_tid,
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 50_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o-mini")),
                ("shunt.ai.key_id", json!("vk_neg")),
                ("shunt.ai.cost_usd", json!(-5.0)),
            ],
        ))
        .build();
    post_traces(&node_client, &neg_payload).await;

    let db = cluster.console.db_path();
    poll_until(Duration::from_secs(6), || async {
        let trace_rows = count_table_rows(db, "trace_records").unwrap_or(0);
        let usage_rows = count_table_rows(db, "ai_usage_events").unwrap_or(0);
        let conn = open_sqlite(db);
        let tid1_persisted: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM trace_records WHERE trace_id = ?1",
                params![tid1],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let neg_persisted: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM trace_records WHERE trace_id = ?1",
                params![neg_tid],
                |r| r.get(0),
            )
            .unwrap_or(0);
        (trace_rows >= 2 && usage_rows >= 1 && tid1_persisted >= 1 && neg_persisted >= 1)
            .then_some(())
    })
    .await;

    let sum_cost = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(cost_nano_usd), 0) FROM ai_usage_events",
    );
    assert_eq!(
        sum_cost, 500_000,
        "duplicate span must not double-count and negative cost must clamp to >= 0"
    );
    let min_cost = query_scalar_i64(
        db,
        "SELECT COALESCE(MIN(cost_nano_usd), 0) FROM ai_usage_events",
    );
    assert!(min_cost >= 0);
}

#[tokio::test]
async fn t2_f17_cache_hit_charges_zero_spend_and_records_saved_cost_nano_usd() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "cache-hit-cost-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &OtlpTraceBuilder::random_trace_id(),
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 8_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("gpt-4o")),
                ("gen_ai.usage.input_tokens", json!(2000)),
                ("gen_ai.usage.output_tokens", json!(1000)),
                ("shunt.ai.cache_status", json!("hit")),
                ("shunt.ai.key_id", json!("vk_cache")),
            ],
        ))
        .build();
    post_traces(&node_client, &payload).await;

    let db = cluster.console.db_path();
    poll_until(Duration::from_secs(6), || async {
        (count_table_rows(db, "ai_usage_events").unwrap_or(0) >= 1).then_some(())
    })
    .await;

    let cost = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(cost_nano_usd), 0) FROM ai_usage_events",
    );
    let saved = query_scalar_i64(
        db,
        "SELECT COALESCE(SUM(saved_cost_nano_usd), 0) FROM ai_usage_events",
    );
    assert_eq!(cost, 0);
    assert!(saved > 0);

    let summary = cluster
        .client
        .get("/api/v1/clusters/prod/metrics/summary?window=1h")
        .await
        .unwrap();
    summary.assert_status(StatusCode::OK);
    let s_val = summary.value();
    assert!(s_val["ai"]["cache_hit_rate"].as_f64().unwrap() > 0.0);
    assert!(s_val["ai"]["saved_cost_nano_usd"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn t2_f17_rollup_minute_hour_boundary_alignment_and_empty_cluster_zeroes() {
    let cluster = BootstrappedCluster::start(None).await;

    let empty_sum = cluster
        .client
        .get("/api/v1/clusters/prod/metrics/summary?range=15m")
        .await
        .unwrap();
    empty_sum.assert_status(StatusCode::OK);
    assert_eq!(empty_sum.value()["http"]["rps"].as_f64().unwrap(), 0.0);

    let empty_ts = cluster
        .client
        .get("/api/v1/clusters/prod/metrics/timeseries?range=15m")
        .await
        .unwrap();
    empty_ts.assert_status(StatusCode::OK);

    let (_nid, node_tok) = register_node(&cluster, "boundary-align-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    // Pick deterministic :30:59.900 and :31:00.100 within current UTC hour (falls back to previous hour if :30 is in future).
    let now = Utc::now();
    let candidate = Utc
        .with_ymd_and_hms(
            now.format("%Y").to_string().parse().unwrap(),
            now.format("%m").to_string().parse().unwrap(),
            now.format("%d").to_string().parse().unwrap(),
            now.format("%H").to_string().parse().unwrap(),
            30,
            59,
        )
        .single()
        .unwrap();
    let boundary_base = if candidate > now {
        candidate - ChronoDuration::hours(1)
    } else {
        candidate
    };
    let t_before_ns = (boundary_base.timestamp_nanos_opt().unwrap() + 900_000_000) as u64;
    let t_after_ns = (boundary_base.timestamp_nanos_opt().unwrap() + 1_100_000_000) as u64;

    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &OtlpTraceBuilder::random_trace_id(),
                &OtlpTraceBuilder::random_span_id(),
                "GET /m1",
                t_before_ns,
                t_before_ns + 5_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .add_span(make_span(
                &OtlpTraceBuilder::random_trace_id(),
                &OtlpTraceBuilder::random_span_id(),
                "GET /m2",
                t_after_ns,
                t_after_ns + 5_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .build(),
    )
    .await;

    let db = cluster.console.db_path();
    poll_until(Duration::from_secs(6), || async {
        (query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1m") == 2).then_some(())
    })
    .await;
    assert_eq!(
        query_scalar_i64(db, "SELECT COUNT(*) FROM metrics_rollups_1h"),
        1
    );
}

#[tokio::test]
async fn t2_f17_compactor_retains_security_audit_at_15d_while_pruning_7d_traces() {
    let mut cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "compact-15d-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &OtlpTraceBuilder::random_trace_id(),
                &OtlpTraceBuilder::random_span_id(),
                "GET /old-15d",
                now_ns(),
                now_ns() + 10_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .build(),
    )
    .await;

    node_client
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "events": [{
                    "schema_version": 1,
                    "source": "mcp-telemetry",
                    "category": "mcp_guardrails",
                    "severity": "high",
                    "timestamp_unix_ms": Utc::now().timestamp_millis(),
                    "request_id": 1,
                    "mcp_server": "github",
                    "mcp_method": "tools/call",
                    "mcp_tool": "github__delete_repo",
                    "mcp_outcome": "blocked",
                    "guardrail_blocked": true,
                    "status": 403,
                }]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::ACCEPTED);

    let db_path = cluster.console.db_path().to_path_buf();
    poll_until(Duration::from_secs(6), || async {
        let tr = count_table_rows(&db_path, "trace_records").unwrap_or(0);
        let sa = count_table_rows(&db_path, "security_audit_events").unwrap_or(0);
        (tr >= 1 && sa >= 1).then_some(())
    })
    .await;

    cluster.console.stop();
    backdate_all_telemetry_rows(&db_path, "trace_records", 15);
    backdate_all_telemetry_rows(&db_path, "security_audit_events", 15);

    let restarted = ConsoleProcess::spawn_with_db(
        db_path.clone(),
        Some(ConsoleProcess::default_master_key()),
        &[("SHUNT_CONSOLE_COMPACTOR_INTERVAL_SECS", "1")],
    )
    .await;
    cluster.console = restarted;

    poll_until(Duration::from_secs(10), || async {
        (count_table_rows(&db_path, "trace_records").unwrap_or(99) == 0).then_some(())
    })
    .await;
    assert!(count_table_rows(&db_path, "security_audit_events").unwrap() >= 1);
}

#[tokio::test]
async fn t2_f17_ingest_partial_or_unknown_model_genai_attrs_resilience() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "resilience-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let bad_attrs_tid = OtlpTraceBuilder::random_trace_id();
    let valid_tid = OtlpTraceBuilder::random_trace_id();
    let payload = OtlpTraceBuilder::new("shunt")
        .add_span(make_span(
            &bad_attrs_tid,
            &OtlpTraceBuilder::random_span_id(),
            "POST /v1/chat/completions",
            base_ns,
            base_ns + 20_000_000,
            1,
            vec![
                ("http.response.status_code", json!(200)),
                ("gen_ai.request.model", json!("custom-unpriced-v1")),
                ("gen_ai.usage.input_tokens", json!("not-an-integer")),
            ],
        ))
        .add_span(make_span(
            &valid_tid,
            &OtlpTraceBuilder::random_span_id(),
            "GET /api/healthy-after",
            base_ns,
            base_ns + 15_000_000,
            1,
            vec![("http.response.status_code", json!(200))],
        ))
        .build();
    post_traces(&node_client, &payload).await;

    poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces")
            .await
            .ok()?;
        let txt = r.text();
        (txt.contains(&bad_attrs_tid) && txt.contains(&valid_tid)).then_some(())
    })
    .await;
}

// =============================================================================
// Feature #18: Trace Explorer, µs Waterfall & Cross-Pillar Correlation (5 T2)
// =============================================================================

#[tokio::test]
async fn t2_f18_trace_search_invalid_filter_syntax_and_unknown_trace_or_cluster() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .get("/api/v1/clusters/prod/traces?pillar=bogus")
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .get("/api/v1/clusters/prod/traces?from=not-a-timestamp")
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .get("/api/v1/clusters/prod/traces?from=2026-12-01T00:00:00Z&to=2026-11-01T00:00:00Z")
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .get("/api/v1/clusters/prod/traces?status_min=999")
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .get("/api/v1/clusters/prod/traces?min_duration_us=-5")
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .get("/api/v1/clusters/prod/traces/00000000000000000000000000000000")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");

    cluster
        .client
        .get("/api/v1/clusters/missing-cluster/traces")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");
}

#[tokio::test]
async fn t2_f18_trace_sse_live_tail_slow_consumer_emits_lagged_without_blocking_ingest() {
    let cluster = BootstrappedCluster::start_with_console_env(
        None,
        &[("SHUNT_CONSOLE_TRACE_BUS_CAPACITY", "64")],
    )
    .await;
    let (_nid, node_tok) = register_node(&cluster, "sse-lag-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let mut sse = cluster
        .client
        .sse("/api/v1/clusters/prod/traces/stream", &[], None)
        .await
        .expect("connect trace SSE");

    // Blast 2,000 padded spans (~8MB) without reading SSE so slow consumer fills TCP/SSE
    // buffers and overflows the bounded trace broadcast bus.
    let pad = "x".repeat(4096);
    let mut all_batches = Vec::new();
    for b in 0..40 {
        let mut builder = OtlpTraceBuilder::new("shunt");
        for i in 0..50 {
            builder = builder.add_span(make_span(
                &OtlpTraceBuilder::random_trace_id(),
                &OtlpTraceBuilder::random_span_id(),
                &format!("GET /lag/{b}/{i}"),
                base_ns,
                base_ns + 5_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("shunt.debug.pad", json!(pad)),
                ],
            ));
        }
        all_batches.push(builder.build());
    }

    stream::iter(all_batches)
        .for_each_concurrent(16, |payload| {
            let c = node_client.clone();
            async move {
                let _ = c.post_json("/ingest/v1/traces", &payload).await;
            }
        })
        .await;

    let lagged = sse
        .wait_for(Duration::from_secs(12), |ev| {
            ev.event.as_deref() == Some("lagged")
        })
        .await
        .expect("expected lagged SSE event for slow consumer");
    let lag_json: Value = serde_json::from_str(&lagged.data).unwrap();
    assert!(
        lag_json["dropped"]
            .as_u64()
            .or_else(|| lag_json["skipped"].as_u64())
            .unwrap_or(0)
            > 0
    );

    let fresh_tid = OtlpTraceBuilder::random_trace_id();
    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &fresh_tid,
                &OtlpTraceBuilder::random_span_id(),
                "GET /after-lag",
                now_ns(),
                now_ns() + 5_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .build(),
    )
    .await;

    sse.wait_for(Duration::from_secs(6), |ev| {
        ev.event.as_deref() == Some("trace") && ev.data.contains(&fresh_tid)
    })
    .await
    .expect("live trace stream resumes after lagged notification");
}

#[tokio::test]
async fn t2_f18_developer_rbac_cross_tenant_403_and_mutation_denial() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_json(
            "/api/v1/orgs",
            &json!({ "slug": "beta", "name": "Beta Org" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    cluster
        .client
        .post_json(
            "/api/v1/orgs/beta/clusters",
            &json!({ "slug": "beta-prod", "name": "Beta Prod", "environment": "production" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let (_bnid, beta_tok) = register_node_in_cluster(&cluster, "beta-prod", "beta-n1").await;
    let beta_tid = OtlpTraceBuilder::random_trace_id();
    post_traces(
        &cluster.client.with_bearer(&beta_tok),
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &beta_tid,
                &OtlpTraceBuilder::random_span_id(),
                "GET /beta",
                now_ns(),
                now_ns() + 10_000_000,
                1,
                vec![("http.response.status_code", json!(200))],
            ))
            .build(),
    )
    .await;

    let dev_tok = create_role_token(&cluster, "acme-dev", "developer").await;
    let dev = cluster.client.with_bearer(&dev_tok);

    dev.get("/api/v1/clusters/beta-prod/traces")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    dev.get(&format!("/api/v1/clusters/beta-prod/traces/{beta_tid}"))
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    dev.get("/api/v1/clusters/beta-prod/traces/stream")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    dev.get("/api/v1/audit/admin")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    dev.put_json(
        "/api/v1/clusters/prod/resources/route/r1",
        &json!({ "spec": { "id": "r1", "path_prefix": "/r1", "upstream": "backend" } }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    cluster
        .client
        .without_auth()
        .get("/api/v1/clusters/prod/traces")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn t2_f18_trace_cursor_tampering_and_empty_facet_results() {
    let cluster = BootstrappedCluster::start(None).await;

    let bad_cursor = cluster
        .client
        .get("/api/v1/clusters/prod/traces?cursor=!!!invalid-cursor!!!")
        .await
        .unwrap();
    bad_cursor.assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    let empty = cluster
        .client
        .get("/api/v1/clusters/prod/traces?q=pillar:mcp%20status:>=599")
        .await
        .unwrap();
    empty.assert_status(StatusCode::OK);
    let val = empty.value();
    assert_eq!(extract_items(&val).len(), 0);
    assert!(val["next_cursor"].is_null());
}

#[tokio::test]
async fn t2_f18_cross_pillar_correlation_distinct_sessions_never_bleed() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_nid, node_tok) = register_node(&cluster, "session-iso-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);
    let base_ns = now_ns();

    let trace_a = OtlpTraceBuilder::random_trace_id();
    let trace_b = OtlpTraceBuilder::random_trace_id();

    post_traces(
        &node_client,
        &OtlpTraceBuilder::new("shunt")
            .add_span(make_span(
                &trace_a,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 20_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("gpt-4o-alpha")),
                    ("shunt.session_id", json!("sess_a")),
                ],
            ))
            .add_span(make_span(
                &trace_a,
                &OtlpTraceBuilder::random_span_id(),
                "POST /mcp",
                base_ns + 25_000_000,
                base_ns + 40_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("mcp.tool", json!("github__tool_alpha")),
                    ("mcp.session_id", json!("sess_a")),
                ],
            ))
            .add_span(make_span(
                &trace_b,
                &OtlpTraceBuilder::random_span_id(),
                "POST /v1/chat/completions",
                base_ns,
                base_ns + 20_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("gen_ai.request.model", json!("claude-beta-secret")),
                    ("shunt.session_id", json!("sess_b")),
                ],
            ))
            .add_span(make_span(
                &trace_b,
                &OtlpTraceBuilder::random_span_id(),
                "POST /mcp",
                base_ns + 25_000_000,
                base_ns + 40_000_000,
                1,
                vec![
                    ("http.response.status_code", json!(200)),
                    ("mcp.tool", json!("postgres__tool_beta")),
                    ("mcp.session_id", json!("sess_b")),
                ],
            ))
            .build(),
    )
    .await;

    let detail_a = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get(&format!("/api/v1/clusters/prod/traces/{trace_a}"))
            .await
            .ok()?;
        (r.status == StatusCode::OK).then_some(r.value())
    })
    .await;
    let detail_txt = detail_a.to_string();
    assert!(detail_txt.contains("github__tool_alpha"));
    assert!(!detail_txt.contains("postgres__tool_beta"));
    assert!(!detail_txt.contains("claude-beta-secret"));

    let sess_a = cluster
        .client
        .get("/api/v1/clusters/prod/traces?session_id=sess_a")
        .await
        .unwrap();
    sess_a.assert_status(StatusCode::OK);
    let sess_a_txt = sess_a.text();
    assert!(sess_a_txt.contains(&trace_a));
    assert!(!sess_a_txt.contains(&trace_b));
    assert!(!sess_a_txt.contains("sess_b"));
}

// =============================================================================
// Feature #19: Security Audit Center & Golden-Signal Overview (5 Tier 2)
// =============================================================================

#[tokio::test]
async fn t2_f19_admin_audit_tamper_update_middle_delete_and_last_row_delete() {
    // Case A: UPDATE tamper on seq=2
    {
        let cluster = BootstrappedCluster::start(None).await;
        cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/clusters",
                &json!({ "slug": "c1", "name": "C1" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED);
        cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/clusters",
                &json!({ "slug": "c2", "name": "C2" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED);

        tamper_admin_audit_row(cluster.console.db_path(), 2, "tampered.action").unwrap();
        let v = cluster
            .client
            .get("/api/v1/audit/admin:verify")
            .await
            .unwrap();
        v.assert_status(StatusCode::OK);
        let vj = v.value();
        assert_eq!(vj["valid"], false);
        assert_eq!(vj["first_tampered_seq"], 2);

        let cli = run_console_audit_verify(cluster.console.db_url(), cluster.console.master_key());
        assert!(
            !cli.status.success(),
            "CLI verify must fail on UPDATE tamper"
        );
    }

    // Case B: Middle row DELETE on seq=2
    {
        let cluster = BootstrappedCluster::start(None).await;
        cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/clusters",
                &json!({ "slug": "c1", "name": "C1" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED);
        cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/clusters",
                &json!({ "slug": "c2", "name": "C2" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED);

        delete_admin_audit_row(cluster.console.db_path(), 2).unwrap();
        let v = cluster
            .client
            .get("/api/v1/audit/admin:verify")
            .await
            .unwrap();
        v.assert_status(StatusCode::OK);
        let vj = v.value();
        assert_eq!(vj["valid"], false);
        assert_eq!(vj["first_tampered_seq"], 2);

        let cli = run_console_audit_verify(cluster.console.db_url(), cluster.console.master_key());
        assert!(
            !cli.status.success(),
            "CLI verify must fail on middle row DELETE"
        );
    }

    // Case C: Tail / last-row DELETE on MAX(seq)
    {
        let cluster = BootstrappedCluster::start(None).await;
        cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/clusters",
                &json!({ "slug": "c1", "name": "C1" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED);

        let max_seq = query_scalar_i64(
            cluster.console.db_path(),
            "SELECT MAX(seq) FROM admin_audit_log",
        ) as u64;
        assert!(max_seq >= 2);
        delete_admin_audit_row(cluster.console.db_path(), max_seq).unwrap();

        let v = cluster
            .client
            .get("/api/v1/audit/admin:verify")
            .await
            .unwrap();
        v.assert_status(StatusCode::OK);
        let vj = v.value();
        assert_eq!(
            vj["valid"], false,
            "last-row DELETE on MAX(seq) must fail verification: {vj}"
        );

        let cli = run_console_audit_verify(cluster.console.db_url(), cluster.console.master_key());
        assert!(
            !cli.status.success(),
            "CLI verify must fail on last-row DELETE"
        );
    }
}

#[tokio::test]
async fn t2_f19_golden_signals_invalid_range_400_and_unknown_cluster_404() {
    let cluster = BootstrappedCluster::start(None).await;

    for bad_range in ["5m", "90d", "bogus"] {
        cluster
            .client
            .get(&format!(
                "/api/v1/clusters/prod/metrics/summary?window={bad_range}"
            ))
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

        cluster
            .client
            .get(&format!(
                "/api/v1/clusters/prod/metrics/timeseries?window={bad_range}"
            ))
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }

    cluster
        .client
        .get("/api/v1/clusters/no-such-cluster/metrics/summary?window=1h")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");

    cluster
        .client
        .get("/api/v1/clusters/no-such-cluster/metrics/timeseries?window=1h")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");
}

#[tokio::test]
async fn t2_f19_security_audit_rbac_isolation_and_invalid_filters() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_json(
            "/api/v1/orgs",
            &json!({ "slug": "beta", "name": "Beta Org" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    cluster
        .client
        .post_json(
            "/api/v1/orgs/beta/clusters",
            &json!({ "slug": "beta-prod", "name": "Beta Prod", "environment": "production" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let (_bnid, beta_tok) = register_node_in_cluster(&cluster, "beta-prod", "beta-sec").await;
    cluster
        .client
        .with_bearer(&beta_tok)
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "events": [{
                    "schema_version": 1,
                    "source": "mcp-telemetry",
                    "category": "mcp_guardrails",
                    "severity": "high",
                    "timestamp_unix_ms": Utc::now().timestamp_millis(),
                    "request_id": 1,
                    "mcp_server": "github",
                    "mcp_method": "tools/call",
                    "mcp_outcome": "blocked",
                    "guardrail_blocked": true,
                    "status": 403,
                }]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::ACCEPTED);

    let aud_tok = create_role_token(&cluster, "acme-aud", "auditor").await;
    let dev_tok = create_role_token(&cluster, "acme-dev-sec", "developer").await;

    cluster
        .client
        .with_bearer(&aud_tok)
        .get("/api/v1/audit/security?cluster=beta-prod")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    cluster
        .client
        .with_bearer(&dev_tok)
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    cluster
        .client
        .with_bearer(&dev_tok)
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    cluster
        .client
        .without_auth()
        .get("/api/v1/audit/security")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    for bad_filter in [
        "/api/v1/audit/security?pillar=bad",
        "/api/v1/audit/security?severity=bogus",
        "/api/v1/audit/security?from=not-a-timestamp",
        "/api/v1/audit/security?from=2026-12-01T00:00:00Z&to=2026-11-01T00:00:00Z",
    ] {
        cluster
            .client
            .get(bad_filter)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }
}

#[tokio::test]
async fn t2_f19_security_audit_redacts_secrets_and_prompts_from_ingested_events() {
    let llm_mock = LlmMockServer::start().await;
    let secret_str = "sk-proj-secret1234567890abcdef";
    let pii_email = "alice@example.com";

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
service_name = "shunt-e2e-redact"
batch_size = 1
flush_interval_ms = 100

[[plugins]]
name = "otel-trace"

[[upstreams]]
name = "ai_openai"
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

[[routes.plugins]]
name = "ai-audit"
[routes.plugins.config]
include_prompt = true
include_completion = true
redact_pii = true
redact_secrets = true
otlp_events = {{ enabled = true }}
"#,
        llm_mock.base_url()
    );

    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let (_nid, node_tok) = register_node(&cluster, "redact-direct-node").await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("redact-live-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "redact-live-node" && n["status"] == "synced")
        })
        .await;

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{}/v1/chat/completions", node.proxy_url()))
        .json(&json!({
            "model": "gpt-4o-mini",
            "messages": [{
                "role": "user",
                "content": format!("Reach me at {pii_email} with key {secret_str}")
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Also post an audit event directly containing raw secret/email to ensure ingest scrubs/redacts.
    let direct_trace_id = OtlpTraceBuilder::random_trace_id();
    let audit_ingest = cluster
        .client
        .with_bearer(&node_tok)
        .post_json(
            "/ingest/v1/audit",
            &json!({
                "records": [{
                    "schema_version": 1,
                    "timestamp_unix_ms": Utc::now().timestamp_millis(),
                    "request_id": 42,
                    "trace_id": direct_trace_id,
                    "key_id": "req_audit_redacted",
                    "prompt": format!("Contact {pii_email} using {secret_str}"),
                    "completion": format!("Echo {secret_str} for {pii_email}"),
                    "guardrail_action": "redact",
                    "redactions_applied": 2,
                    "status": 200
                }]
            }),
        )
        .await
        .unwrap();
    assert!(
        audit_ingest.status == StatusCode::OK || audit_ingest.status == StatusCode::ACCEPTED,
        "unexpected /ingest/v1/audit status: {}: {}",
        audit_ingest.status,
        audit_ingest.text()
    );

    let sec = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/audit/security?cluster=prod")
            .await
            .ok()?;
        if r.status != StatusCode::OK {
            return None;
        }
        let val = r.value();
        let items = extract_items(&val);
        let txt = r.text();
        (!items.is_empty()
            && (txt.contains(&direct_trace_id) || txt.contains("req_audit_redacted")))
        .then_some(r)
    })
    .await;
    assert!(!sec.text().contains(secret_str));
    assert!(!sec.text().contains(pii_email));

    let tr = poll_until(Duration::from_secs(6), || async {
        let r = cluster
            .client
            .get("/api/v1/clusters/prod/traces")
            .await
            .ok()?;
        if r.status != StatusCode::OK {
            return None;
        }
        let val = r.value();
        let items = extract_items(&val);
        let txt = r.text();
        if !items.is_empty()
            && (txt.contains("gpt-4o-mini") || txt.contains("/v1/chat/completions"))
        {
            Some(r)
        } else {
            None
        }
    })
    .await;
    assert!(!tr.text().contains(secret_str));
    assert!(!tr.text().contains(pii_email));
}

#[tokio::test]
async fn t2_f19_admin_audit_legacy_slash_verify_path_rejected_clean_break() {
    let cluster = BootstrappedCluster::start(None).await;

    let canonical = cluster
        .client
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap();
    canonical.assert_status(StatusCode::OK);
    assert_eq!(canonical.value()["valid"], true);

    let legacy = cluster
        .client
        .get("/api/v1/audit/admin/verify")
        .await
        .unwrap();
    legacy.assert_status(StatusCode::NOT_FOUND);
    assert!(
        !legacy
            .text()
            .to_ascii_lowercase()
            .contains("<!doctype html")
    );
}
