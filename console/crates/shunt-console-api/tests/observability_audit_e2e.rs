use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{Value, json};
use shunt_config::{
    ConfigProvider, ControlPlaneClientConfig, ControlPlaneConfigProvider, ReloadController,
    SnapshotCompiler, SseParser, start_control_plane_sync,
};
use shunt_console_api::ingest::{IngestJob, spawn_ingest_worker_pool};
use shunt_console_api::{AppState, build_router};
use shunt_console_core::shunt_ai::{AiMetrics, register_ai_plugins};
use shunt_console_core::shunt_mcp::{McpMetrics, register_mcp_plugins};
use shunt_console_core::{ConsoleStore, ConsoleStoreConfig, TelemetryStore, TraceRecordDto};
use shunt_engine::{CoreHttpClient, GatewayServer, RuntimeRegistry};
use shunt_plugin_sdk::{HttpClient, HttpRequest, PluginRegistry, SyncedTableRegistry};
use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast, mpsc};

async fn spawn_console_server() -> (String, Arc<ConsoleStore>, tokio::task::JoinHandle<()>) {
    let store = Arc::new(
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: "sqlite::memory:".to_owned(),
            master_key_encoded: None,
        })
        .await
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(
        AppState::new(Arc::clone(&store), base_url.clone(), false),
        false,
    );
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base_url, store, handle)
}

async fn api_req(
    http: &CoreHttpClient,
    method: http::Method,
    url: &str,
    bearer: Option<&str>,
    if_match: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let uri: Uri = url.parse().unwrap();
    let mut req = HttpRequest::new(method, uri).with_timeout(Duration::from_secs(10));
    if let Some(tok) = bearer {
        req = req.with_header(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
    }
    if let Some(etag) = if_match {
        req = req.with_header(header::IF_MATCH, HeaderValue::from_str(etag).unwrap());
    }
    if let Some(b) = body {
        req = req
            .with_header(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )
            .with_body(serde_json::to_vec(&b).unwrap());
    }
    let resp = http.send(req).await.unwrap();
    let val = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, resp.headers, val)
}

async fn raw_post(
    http: &CoreHttpClient,
    url: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    raw_body: Vec<u8>,
) -> (StatusCode, HeaderMap, Value) {
    let uri: Uri = url.parse().unwrap();
    let mut req = HttpRequest::new(http::Method::POST, uri)
        .with_timeout(Duration::from_secs(10))
        .with_body(raw_body);
    if let Some(tok) = bearer {
        req = req.with_header(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
    }
    if let Some(ct) = content_type {
        req = req.with_header(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
    }
    let resp = http.send(req).await.unwrap();
    let val = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, resp.headers, val)
}

async fn mock_openai_handler(
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let _ = headers;
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("gpt-4o-mini")
        .to_owned();
    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (
        StatusCode::OK,
        out_headers,
        Json(json!({
            "id": "chatcmpl-obs-1",
            "object": "chat.completion",
            "created": 1700000000,
            "model": model,
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "Hello from mock OpenAI!" },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 45,
                "total_tokens": 165
            }
        })),
    )
}

async fn spawn_mock_openai() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route("/v1/chat/completions", post(mock_openai_handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn mock_mcp_handler(
    State(_st): State<()>,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
    let resp_headers = HeaderMap::new();
    match method {
        "initialize" => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock-github-mcp", "version": "1.0.0" }
                }
            })),
        ),
        "tools/list" => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "get_repo",
                            "description": "Read repo metadata",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "repo": { "type": "string" } },
                                "required": ["repo"]
                            }
                        },
                        {
                            "name": "delete_repo",
                            "description": "Delete a repository",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "repo": { "type": "string" } },
                                "required": ["repo"]
                            }
                        }
                    ]
                }
            })),
        ),
        "tools/call" => {
            let tool = body["params"]["name"].as_str().unwrap_or("");
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("executed:{tool}") }],
                        "isError": false
                    }
                })),
            )
        }
        _ => (
            StatusCode::OK,
            resp_headers,
            Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        ),
    }
}

async fn spawn_mock_mcp() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/mcp", post(mock_mcp_handler))
        .with_state(());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn open_sse_stream(
    base_url: &str,
    path_and_query: &str,
    bearer: &str,
) -> BufReader<TcpStream> {
    open_sse_stream_with_last_event_id(base_url, path_and_query, bearer, None).await
}

async fn open_sse_stream_with_last_event_id(
    base_url: &str,
    path_and_query: &str,
    bearer: &str,
    last_event_id: Option<&str>,
) -> BufReader<TcpStream> {
    let authority = base_url
        .strip_prefix("http://")
        .or_else(|| base_url.strip_prefix("https://"))
        .unwrap();
    let mut stream = TcpStream::connect(authority).await.unwrap();
    let extra = last_event_id
        .map(|id| format!("Last-Event-ID: {id}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {bearer}\r\nAccept: text/event-stream\r\n{extra}Connection: keep-alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    // Read HTTP status line & headers via BufReader so any SSE body bytes
    // coalesced into the same TCP segment are preserved for subsequent reads.
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut status_line))
        .await
        .expect("SSE header read timeout")
        .unwrap();
    assert!(n > 0, "SSE stream closed before status line");
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "SSE status: {status_line}"
    );
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("SSE header read timeout")
            .unwrap();
        assert!(n > 0, "SSE stream closed before headers");
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    reader
}

async fn enroll_node_token(
    http: &CoreHttpClient,
    base_url: &str,
    bootstrap_token: &str,
    cluster_slug: &str,
    node_name: &str,
) -> String {
    let (st, _, reg) = api_req(
        http,
        http::Method::POST,
        &format!("{base_url}/cp/v1/nodes/register"),
        Some(bootstrap_token),
        None,
        Some(json!({
            "cluster": cluster_slug,
            "name": node_name,
            "shunt_version": "0.3.0",
            "labels": { "ring": "stable" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register: {reg}");
    reg["node_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn openapi_ingest_auth_media_and_spa_guard_e2e() {
    let (base_url, _store, console_task) = spawn_console_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    // 1. OpenAPI 3.1 contains all 6 RFC 0027 routes & schemas
    let (st, _, spec) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/openapi.json"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let paths = spec["paths"].as_object().unwrap();
    for required in [
        "/api/v1/clusters/{cluster}/traces",
        "/api/v1/clusters/{cluster}/traces/stream",
        "/api/v1/clusters/{cluster}/traces/{trace_id}",
        "/api/v1/clusters/{cluster}/metrics/summary",
        "/api/v1/clusters/{cluster}/metrics/timeseries",
        "/api/v1/audit/security",
        "/api/v1/audit/admin:verify",
    ] {
        assert!(
            paths.contains_key(required),
            "missing OpenAPI path `{required}`"
        );
    }

    // 2. SPA fallback must NEVER hijack `/ingest`, `/ingest/`, `/ingest/*`, `/api`, `/cp`,
    //    or percent-encoded / uppercase variants like `/ingest%2Ffoo`, `/%69ngest`, `/INGEST`.
    for reserved in [
        "/ingest",
        "/ingest/",
        "/ingest/does-not-exist",
        "/ingest%2Ffoo",
        "/%69ngest",
        "/INGEST",
        "/%49%4egest%2Ffoo",
        "/api",
        "/API/foo",
        "/%61pi",
        "/cp",
        "/CP/foo",
        "/cp%2Fbar",
    ] {
        let resp_404 = http
            .send(HttpRequest::get(
                format!("{base_url}{reserved}").parse().unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp_404.status,
            StatusCode::NOT_FOUND,
            "expected 404 for {reserved}"
        );
        let body_str = String::from_utf8_lossy(&resp_404.body);
        assert!(
            !body_str.contains("<html"),
            "SPA hijacked {reserved} 404: {body_str}"
        );
    }
    for spa_route in ["/", "/traces", "/ingest-ui", "/api-docs", "/cp-status"] {
        let resp_200 = http
            .send(HttpRequest::get(
                format!("{base_url}{spa_route}").parse().unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp_200.status,
            StatusCode::OK,
            "expected 200 for {spa_route}"
        );
        let body_str = String::from_utf8_lossy(&resp_200.body);
        assert!(
            body_str.contains("<html"),
            "expected SPA HTML for {spa_route}: {body_str}"
        );
    }

    // Bootstrap cluster & enroll node
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "ops@acme.io",
            "admin_name": "Ops",
            "admin_password": "super-secret-password",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod",
            "cluster_name": "Prod",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let bootstrap_token = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let node_token = enroll_node_token(&http, &base_url, &bootstrap_token, "prod", "n1").await;

    // 3. /ingest/v1/{traces,audit} auth & media guards
    for path in ["/ingest/v1/traces", "/ingest/v1/audit"] {
        let (st_unauth, _, _) = raw_post(
            &http,
            &format!("{base_url}{path}"),
            None,
            Some("application/json"),
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

        let (st_bad_tok, _, _) = raw_post(
            &http,
            &format!("{base_url}{path}"),
            Some("shunt_nt_invalid"),
            Some("application/json"),
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(st_bad_tok, StatusCode::UNAUTHORIZED);

        let (st_proto, _, _) = raw_post(
            &http,
            &format!("{base_url}{path}"),
            Some(&node_token),
            Some("application/x-protobuf"),
            b"proto".to_vec(),
        )
        .await;
        assert_eq!(st_proto, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let (st_bad_json, _, _) = raw_post(
            &http,
            &format!("{base_url}{path}"),
            Some(&node_token),
            Some("application/json"),
            b"{not-json".to_vec(),
        )
        .await;
        assert_eq!(st_bad_json, StatusCode::BAD_REQUEST);
    }

    // 4. Accept string + numeric OTLP intValue/*TimeUnixNano and all 3 audit envelopes
    let now_ns = (Utc::now().timestamp() as u64) * 1_000_000_000;
    let (st, _, res) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/ingest/v1/traces"),
        Some(&node_token),
        None,
        Some(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "11111111111111111111111111111111",
                        "spanId": "2222222222222222",
                        "name": "GET /healthz",
                        "kind": 2,
                        "startTimeUnixNano": now_ns,
                        "endTimeUnixNano": (now_ns + 2_000_000).to_string(),
                        "attributes": [
                            {"key": "http.request.method", "value": {"stringValue": "GET"}},
                            {"key": "url.path", "value": {"stringValue": "/healthz"}},
                            {"key": "http.response.status_code", "value": {"intValue": 200}}
                        ],
                        "status": {"code": 1}
                    }]
                }]
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(res["accepted"], 1);

    // Wait briefly for worker flush & verify trace queryable
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (st_q, _, page) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod/traces"),
            Some(&admin),
            None,
            None,
        )
        .await;
        assert_eq!(st_q, StatusCode::OK);
        if page["items"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "trace never persisted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    console_task.abort();
}

#[tokio::test]
async fn ingest_load_isolation_preserves_channel1_and_channel2_delivery() {
    let store = Arc::new(
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: "sqlite::memory:".to_owned(),
            master_key_encoded: None,
        })
        .await
        .unwrap(),
    );
    let telemetry = Arc::new(TelemetryStore::from_store_lazy(Arc::clone(&store)));
    let (ingest_tx, mut ingest_rx) = mpsc::channel::<IngestJob>(4);
    let (trace_bus, _) = broadcast::channel::<TraceRecordDto>(64);
    let gate = Arc::new(Notify::new());
    let gate_worker = Arc::clone(&gate);
    let telemetry_w = Arc::clone(&telemetry);
    let bus_w = trace_bus.clone();

    // Gate worker until we verify 429 backpressure + Channel 1/2 responsiveness
    let worker_handle = tokio::spawn(async move {
        gate_worker.notified().await;
        let mut drained = 0usize;
        while let Some(job) = ingest_rx.recv().await {
            drained += 1;
            match job {
                IngestJob::Traces {
                    node_id,
                    cluster_id,
                    org_id,
                    payload,
                } => {
                    if let Ok(ins) = telemetry_w
                        .ingest_otlp_traces_batch(&cluster_id, &org_id, &node_id, payload)
                        .await
                    {
                        for d in ins {
                            let _ = bus_w.send(d);
                        }
                    }
                }
                IngestJob::Audit {
                    node_id,
                    cluster_id,
                    org_id,
                    payload,
                } => {
                    let _ = telemetry_w
                        .ingest_audit_events_batch(&cluster_id, &org_id, &node_id, payload)
                        .await;
                }
            }
        }
        drained
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(
        AppState::with_telemetry(
            Arc::clone(&store),
            Arc::clone(&telemetry),
            ingest_tx,
            trace_bus,
            base_url.clone(),
            false,
        ),
        false,
    );
    let console_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = CoreHttpClient::new_default().unwrap();
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "ops@acme.io",
            "admin_name": "Ops",
            "admin_password": "super-secret-password",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod",
            "cluster_name": "Prod",
            "auto_publish": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let bootstrap_token = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Update [server] listen so node can boot
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod/resources/server/default"),
        Some(&admin),
        None,
        Some(json!({ "spec": { "listen": "127.0.0.1:0", "drain_timeout_ms": 1000 } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod/revisions:publish"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Boot live node subscribed to Channel 1 & Channel 2
    let synced_tables = Arc::new(SyncedTableRegistry::new());
    let cp_cfg = ControlPlaneClientConfig {
        base_url: base_url.clone(),
        cluster: "prod".to_owned(),
        token: bootstrap_token.clone(),
        node_name: Some("node-iso".to_owned()),
        public_key_b64: Some(store.signer().public_key_b64().to_owned()),
        heartbeat_interval: Duration::from_millis(100),
        namespaces: vec!["ai.virtual_keys".to_owned()],
        ..ControlPlaneClientConfig::default()
    };
    let cp_provider =
        Arc::new(ControlPlaneConfigProvider::new(cp_cfg, Arc::clone(&synced_tables)).unwrap());
    cp_provider.bootstrap().await.unwrap();
    let mut plugin_reg = PluginRegistry::new();
    register_builtin_plugins(&mut plugin_reg, Arc::new(PrometheusMetrics::new()));
    let runtime = Arc::new(
        RuntimeRegistry::new()
            .with_synced_tables(Arc::clone(&synced_tables))
            .with_http_client(cp_provider.http_client()),
    );
    let compiler = Arc::new(SnapshotCompiler::new(Arc::new(plugin_reg), runtime));
    let initial_bundle = compiler.compile(&cp_provider.load().unwrap()).unwrap();
    let gw_handle = GatewayServer::new(initial_bundle.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let controller = Arc::new(ReloadController::new(
        cp_provider.clone(),
        compiler,
        gw_handle.reloader(),
        initial_bundle.inspect,
    ));
    let sync_handle =
        start_control_plane_sync(Arc::clone(&cp_provider), Arc::clone(&controller), None);

    let node_token = enroll_node_token(&http, &base_url, &bootstrap_token, "prod", "flooder").await;

    // Saturate ingest queue (cap=4) with 20 trace & audit requests -> must get 202 x4 then 429 + Retry-After: 1
    let now_ns = (Utc::now().timestamp() as u64) * 1_000_000_000;
    let mut accepted_cnt = 0usize;
    let mut throttled_cnt = 0usize;
    for i in 0..20usize {
        let (st, hdrs, prob) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/ingest/v1/traces"),
            Some(&node_token),
            None,
            Some(json!({
                "resourceSpans": [{
                    "scopeSpans": [{
                        "spans": [{
                            "traceId": format!("{i:032x}"),
                            "spanId": format!("{i:016x}"),
                            "name": "GET /flood",
                            "startTimeUnixNano": now_ns.to_string(),
                            "endTimeUnixNano": (now_ns + 1_000_000).to_string(),
                            "attributes": [],
                            "status": {"code": 1}
                        }]
                    }]
                }]
            })),
        )
        .await;
        if st == StatusCode::ACCEPTED {
            accepted_cnt += 1;
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "body: {prob}");
            assert_eq!(
                hdrs.get(header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
                Some("1")
            );
            assert!(
                hdrs.get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .contains("application/problem+json")
            );
            throttled_cnt += 1;
        }
    }
    assert_eq!(accepted_cnt, 4);
    assert_eq!(throttled_cnt, 16);

    // Also verify /ingest/v1/audit returns 429 + Retry-After: 1 while saturated
    let (st_aud_429, hdrs_aud_429, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/ingest/v1/audit"),
        Some(&node_token),
        None,
        Some(json!({
            "schema_version": 1,
            "timestamp_unix_ms": (Utc::now().timestamp() as u64) * 1000,
            "request_id": 999,
            "stream": false,
            "duration_ms": 1,
            "redactions_applied": 0,
            "aborted_mid_stream": false
        })),
    )
    .await;
    assert_eq!(st_aud_429, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        hdrs_aud_429
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // While ingest queue is 100% saturated, Channel 1 publish + Channel 2 key push must stay fast and reliable!
    let t0 = tokio::time::Instant::now();
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod/state/ai.virtual_keys/vk_fast"),
        Some(&admin),
        None,
        Some(json!({ "value": { "enabled": true } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod/resources/upstream/up_iso"),
        Some(&admin),
        None,
        Some(json!({ "spec": { "name": "up_iso", "endpoints": ["http://127.0.0.1:9999"] } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, rev_new) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod/revisions:publish"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let expected_rev = rev_new["revision"].as_u64().unwrap();

    let vk_table = synced_tables.get_or_create("ai.virtual_keys");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if cp_provider.active_revision() == expected_rev && vk_table.load().get("vk_fast").is_some()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Channel 1/2 starved under ingest saturation! active_rev={} expected_rev={} vk_entries={:?}",
            cp_provider.active_revision(),
            expected_rev,
            vk_table.load().entries
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "control plane latency degraded: {:?}",
        t0.elapsed()
    );

    // Release gate and verify queued traces flush
    gate.notify_waiters();
    sync_handle.stop();
    gw_handle.shutdown().await;
    console_task.abort();
    let drained = worker_handle.await.unwrap();
    assert_eq!(drained, 4);
}

#[tokio::test]
async fn live_node_cross_pillar_correlation_waterfall_sse_finops_and_metrics_e2e() {
    let (base_url, store, console_task) = spawn_console_server().await;
    let (openai_url, openai_task) = spawn_mock_openai().await;
    let (mcp_url, mcp_task) = spawn_mock_mcp().await;
    let http = CoreHttpClient::new_default().unwrap();

    // 1. Bootstrap cluster
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "ops@acme.io",
            "admin_name": "Ops",
            "admin_password": "super-secret-password",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod-obs",
            "cluster_name": "Prod Obs",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let bootstrap_token = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Import full unified HTTP + AI + MCP topology with otel-trace, ai-audit, mcp-telemetry (NO hardcoded /ingest URLs — ConsoleCompiler injects!)
    let unified_toml = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 1000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[telemetry]
enabled = true
backend = "otlp_http"
service_name = "shunt-e2e"
flush_interval_ms = 100
batch_size = 16

[[plugins]]
name = "request-id"

[[plugins]]
name = "otel-trace"
[plugins.config]
sample_rate = 1.0
propagate_headers = true
emit_response_header = true

[[upstreams]]
name = "up_openai"
endpoints = ["{openai_url}"]

[[upstreams]]
name = "up_mcp"
endpoints = ["{mcp_url}"]

[[routes]]
id = "ai_chat"
path_prefix = "/v1"
upstream = "up_openai"

[[routes.plugins]]
name = "ai-virtual-keys"
[routes.plugins.config]
header = "authorization"
prefix = "Bearer "

[[routes.plugins]]
name = "ai-guardrails"
[routes.plugins.config]
presets = ["pii"]
direction = "request"
action = "redact"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
strategy = "priority"
rules = [{{ pattern = "gpt-*", targets = [{{ provider = "openai", upstream = "up_openai", model = "gpt-4o-mini" }}] }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
[routes.plugins.config.providers.openai.auth]
type = "bearer"
api_key = "sk-real-openai"

[[routes.plugins]]
name = "ai-cache"
[routes.plugins.config]
ttl_secs = 60
require_deterministic = false
scope = "global"

[[routes.plugins]]
name = "ai-usage-tracker"
[routes.plugins.config]
provider = "openai"

[[routes.plugins]]
name = "ai-audit"
[routes.plugins.config]
batch_size = 1
sample_rate = 1.0

[[routes]]
id = "mcp_gw"
path_prefix = "/mcp"
upstream = "up_mcp"

[[routes.plugins]]
name = "mcp-auth"
[routes.plugins.config]
allow_unauthenticated = false

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config.servers.github]
upstream = "up_mcp"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
require_approval_tools = ["github__delete_repo"]
default_approval_mode = "async"
approval_wait_timeout_secs = 10

[[routes.plugins]]
name = "mcp-telemetry"
[routes.plugins.config]
batch_size = 1
flush_interval_ms = 100
audit_all_calls = true
"#
    );

    let (st, _, imp) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-obs/import-toml"),
        Some(&admin),
        None,
        Some(json!({ "toml": unified_toml, "extract_secrets": true, "preview_only": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "import: {imp}");

    let (st, _, rev1) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-obs/revisions:publish"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*", "notes": "unified obs rev 1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "rev1: {rev1}");
    assert!(
        !rev1["compiled_toml"]
            .as_str()
            .unwrap()
            .contains("/ingest/v1/")
    );

    // Create team, virtual key, and MCP agent ACL
    let (st, _, team_res) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/orgs/acme/teams/agents"),
        Some(&admin),
        None,
        Some(json!({ "name": "Agents Team" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "team: {team_res}");
    let team_id = team_res["id"].as_str().unwrap().to_owned();

    let (st, _, vk_res) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs/acme/virtual-keys"),
        Some(&admin),
        None,
        Some(json!({
            "name": "agent-vk",
            "cluster": "prod-obs",
            "team_id": team_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "vk: {vk_res}");
    let vk_id = vk_res["key"]["id"].as_str().unwrap().to_owned();
    let vk_secret = vk_res["plaintext_key"].as_str().unwrap().to_owned();

    let (st, _, agent_res) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-obs/mcp/agents/agent-1"),
        Some(&admin),
        None,
        Some(json!({
            "name": "Agent 1",
            "team": "agents",
            "mint_api_key": true,
            "allowed_servers": ["github"],
            "allowed_tools": ["*"],
            "require_approval_tools": ["github__delete_repo"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "agent: {agent_res}");
    let mcp_secret = agent_res["plaintext_key"].as_str().unwrap().to_owned();

    // 3. Boot live GatewayServer with ALL 3 plugin packs + `with_trace_enabled(runtime.has_active_telemetry())`
    let synced_tables = Arc::new(SyncedTableRegistry::new());
    let cp_cfg = ControlPlaneClientConfig {
        base_url: base_url.clone(),
        cluster: "prod-obs".to_owned(),
        token: bootstrap_token,
        node_name: Some("obs-node-1".to_owned()),
        public_key_b64: Some(store.signer().public_key_b64().to_owned()),
        heartbeat_interval: Duration::from_millis(100),
        namespaces: vec![
            "ai.virtual_keys".to_owned(),
            "ai.budgets".to_owned(),
            "ai.pricing".to_owned(),
            "mcp.agent_acls".to_owned(),
            "mcp.approvals".to_owned(),
            "mcp.kill_switch".to_owned(),
        ],
        ..ControlPlaneClientConfig::default()
    };
    let cp_provider =
        Arc::new(ControlPlaneConfigProvider::new(cp_cfg, Arc::clone(&synced_tables)).unwrap());
    cp_provider.bootstrap().await.unwrap();

    let mut plugin_reg = PluginRegistry::new();
    register_builtin_plugins(&mut plugin_reg, Arc::new(PrometheusMetrics::new()));
    register_ai_plugins(&mut plugin_reg, Arc::new(AiMetrics::new()));
    register_mcp_plugins(&mut plugin_reg, Arc::new(McpMetrics::new()));
    let runtime = Arc::new(
        RuntimeRegistry::new()
            .with_synced_tables(Arc::clone(&synced_tables))
            .with_http_client(cp_provider.http_client()),
    );
    let compiler = Arc::new(SnapshotCompiler::new(
        Arc::new(plugin_reg),
        Arc::clone(&runtime),
    ));
    let loaded = cp_provider.load().unwrap();
    assert_eq!(
        loaded.config.telemetry.endpoint.as_deref(),
        Some("/ingest/v1/traces")
    );
    assert_eq!(
        loaded
            .config
            .telemetry
            .resource_attributes
            .get("shunt.revision")
            .map(String::as_str),
        Some("1")
    );

    let initial_bundle = compiler.compile(&loaded).unwrap();
    let gw_handle = GatewayServer::new(initial_bundle.snapshot)
        .with_trace_enabled(runtime.has_active_telemetry())
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gw_url = format!("http://{}", gw_handle.local_addr());
    let controller = Arc::new(ReloadController::new(
        cp_provider.clone(),
        compiler,
        gw_handle.reloader(),
        initial_bundle.inspect,
    ));
    let sync_handle =
        start_control_plane_sync(Arc::clone(&cp_provider), Arc::clone(&controller), None);

    // Wait for Channel 2 virtual key & MCP agent ACL sync
    let vk_tbl = synced_tables.get_or_create("ai.virtual_keys");
    let acl_tbl = synced_tables.get_or_create("mcp.agent_acls");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while vk_tbl.load().get(&vk_id).is_none() || acl_tbl.load().get("agent-1").is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Channel 2 sync timeout"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 4. Open SSE live tail BEFORE sending traffic
    let mut sse_stream =
        open_sse_stream(&base_url, "/api/v1/clusters/prod-obs/traces/stream", &admin).await;

    // 5. Execute cross-pillar agent workflow sharing traceparent + x-shunt-session-id
    let shared_trace_id = "abcdef0123456789abcdef0123456789";
    let traceparent = format!("00-{shared_trace_id}-1234567890abcdef-01");
    let session_id = "agent-sess-cross-1";

    // (a) LLM chat call with PII redaction (miss -> costs nano-USD)
    let llm_req = HttpRequest::new(
        http::Method::POST,
        format!("{gw_url}/v1/chat/completions").parse().unwrap(),
    )
    .with_header(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {vk_secret}")).unwrap(),
    )
    .with_header(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    )
    .with_header(
        HeaderName::from_static("traceparent"),
        HeaderValue::from_str(&traceparent).unwrap(),
    )
    .with_header(
        HeaderName::from_static("x-shunt-session-id"),
        HeaderValue::from_str(session_id).unwrap(),
    )
    .with_body(
        serde_json::to_vec(&json!({
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Email alice@example.com"}]
        }))
        .unwrap(),
    );
    let llm_resp1 = http.send(llm_req).await.unwrap();
    assert_eq!(llm_resp1.status, StatusCode::OK);

    // (b) Repeat identical LLM chat call -> ai-cache HIT (cost=0, saved_cost_nano_usd > 0)
    let llm_req2 = HttpRequest::new(
        http::Method::POST,
        format!("{gw_url}/v1/chat/completions").parse().unwrap(),
    )
    .with_header(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {vk_secret}")).unwrap(),
    )
    .with_header(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    )
    .with_header(
        HeaderName::from_static("traceparent"),
        HeaderValue::from_str("00-fedcba9876543210fedcba9876543210-1234567890abcdef-01").unwrap(),
    )
    .with_header(
        HeaderName::from_static("x-shunt-session-id"),
        HeaderValue::from_str(session_id).unwrap(),
    )
    .with_body(
        serde_json::to_vec(&json!({
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Email alice@example.com"}]
        }))
        .unwrap(),
    );
    let llm_resp2 = http.send(llm_req2).await.unwrap();
    assert_eq!(llm_resp2.status, StatusCode::OK);
    assert_eq!(
        llm_resp2
            .headers
            .get("x-shunt-cache")
            .and_then(|v| v.to_str().ok()),
        Some("hit"),
        "expected second identical AI call to hit ai-cache"
    );

    // (c) MCP tools/call requiring human approval -> deferred pending -> approve -> retry
    let mcp_call_req = || {
        HttpRequest::new(http::Method::POST, format!("{gw_url}/mcp").parse().unwrap())
            .with_header(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {mcp_secret}")).unwrap(),
            )
            .with_header(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )
            .with_header(
                HeaderName::from_static("traceparent"),
                HeaderValue::from_str(&traceparent).unwrap(),
            )
            .with_header(
                HeaderName::from_static("mcp-session-id"),
                HeaderValue::from_str(session_id).unwrap(),
            )
            .with_body(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "github__delete_repo",
                        "arguments": { "repo": "acme/demo" }
                    }
                }))
                .unwrap(),
            )
    };
    let mcp_pending = http.send(mcp_call_req()).await.unwrap();
    let pending_json: Value = serde_json::from_slice(&mcp_pending.body).unwrap();
    assert_eq!(
        pending_json["error"]["code"], -32004,
        "pending: {pending_json}"
    );

    // Approve pending MCP approval
    let (st, _, approvals) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-obs/mcp/approvals?status=pending"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let approval_id = approvals[0]["id"].as_str().unwrap().to_owned();
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-obs/mcp/approvals/{approval_id}:approve"),
        Some(&admin),
        None,
        Some(json!({ "scope": "single_use", "rationale": "approved for test" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Wait for Channel 2 approval sync and re-execute tool call
    let app_tbl = synced_tables.get_or_create("mcp.approvals");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while app_tbl.load().get(&approval_id).is_none() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mcp_ok = http.send(mcp_call_req()).await.unwrap();
    assert_eq!(mcp_ok.status, StatusCode::OK);

    // (d) Activate MCP kill-switch for `delete_repo` -> blocked call recorded in mcp-telemetry -> /ingest/v1/audit
    let (st, _, ks_res) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-obs/mcp/kill-switch"),
        Some(&admin),
        None,
        Some(json!({
            "scope": "tool",
            "target": "github__delete_repo",
            "reason": "emergency containment"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ks_id = ks_res["rule"]["id"].as_str().unwrap().to_owned();
    let ks_tbl = synced_tables.get_or_create("mcp.kill_switch");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while ks_tbl.load().get(&ks_id).is_none() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mcp_blocked = http.send(mcp_call_req()).await.unwrap();
    let blocked_json: Value = serde_json::from_slice(&mcp_blocked.body).unwrap();
    assert_eq!(blocked_json["error"]["code"], -32003);

    // 6. Verify SSE `/traces/stream` received live `event: trace` frames
    let mut sse_parser = SseParser::default();
    let mut sse_trace_events = Vec::new();
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut buf = [0u8; 4096];
    while sse_trace_events.len() < 4 && tokio::time::Instant::now() < sse_deadline {
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), sse_stream.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            for ev in sse_parser.push(&buf[..n]) {
                if ev.event.as_deref() == Some("trace") {
                    sse_trace_events.push(serde_json::from_str::<Value>(&ev.data).unwrap());
                }
            }
        }
    }
    assert!(
        sse_trace_events.len() >= 4,
        "expected >=4 live SSE trace events, got {}",
        sse_trace_events.len()
    );

    // 7. Wait for all 5 spans + security events to settle and verify correlation + waterfall + metrics + FinOps
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let (st, _, corr) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-obs/traces/{shared_trace_id}"),
            Some(&admin),
            None,
            None,
        )
        .await;
        if st == StatusCode::OK
            && corr["session_spans"]
                .as_array()
                .is_some_and(|s| s.len() >= 5)
            && corr["security_audit_events"]
                .as_array()
                .is_some_and(|s| s.len() >= 2)
        {
            // Verify per-hook µs waterfall (`shunt.hooks`) & revision & hook_mask
            let ai_span = corr["spans"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["pillar"] == "ai")
                .unwrap();
            assert!(!ai_span["hooks"].as_array().unwrap().is_empty());
            assert_eq!(ai_span["revision"].as_str(), Some("1"));
            assert!(ai_span["hook_mask"].as_str().is_some());

            // Verify cross-pillar session correlation (AI + MCP + FinOps + Security Audit + Approvals)
            assert!(
                corr["session_ids"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(session_id))
            );
            assert!(!corr["ai_usage_events"].as_array().unwrap().is_empty());
            assert_eq!(corr["mcp_approvals"].as_array().unwrap().len(), 1);
            assert!(corr["session_totals"]["llm_turns"].as_u64().unwrap() >= 2);
            assert!(corr["session_totals"]["mcp_tool_calls"].as_u64().unwrap() >= 2);
            assert!(
                corr["session_totals"]["total_cost_nano_usd"]
                    .as_i64()
                    .unwrap()
                    > 0
            );
            assert!(
                corr["session_totals"]["total_saved_cost_nano_usd"]
                    .as_i64()
                    .unwrap()
                    > 0
            );
            assert_eq!(
                corr["session_totals"]["approval_interventions"].as_u64(),
                Some(1)
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "correlation did not settle"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 8. Faceted search & cursor pagination
    let (st, _, page1) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-obs/traces?session_id={session_id}&limit=2"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().unwrap();
    let (st, _, page2) = api_req(
        &http,
        http::Method::GET,
        &format!(
            "{base_url}/api/v1/clusters/prod-obs/traces?session_id={session_id}&limit=2&cursor={cursor}"
        ),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!page2["items"].as_array().unwrap().is_empty());

    // Verify pillar & cache_status & mcp_tool filters
    let (st, _, cached_page) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-obs/traces?pillar=ai&cache_status=hit"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cached_page["items"].as_array().unwrap().len(), 1);

    let (st, _, mcp_page) = api_req(
        &http,
        http::Method::GET,
        &format!(
            "{base_url}/api/v1/clusters/prod-obs/traces?pillar=mcp&mcp_tool=github__delete_repo"
        ),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mcp_page["items"].as_array().unwrap().len() >= 3);

    // 9. FinOps summary matches exact deduplicated spend + cache savings
    let (st, _, finops) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/orgs/acme/finops/summary"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(finops["total_requests"].as_i64(), Some(2));
    assert_eq!(finops["cache_hits"].as_i64(), Some(1));
    assert!(finops["cost_nano_usd"].as_i64().unwrap() > 0);
    assert!(finops["saved_cost_nano_usd"].as_i64().unwrap() > 0);

    // 10. Golden-Signal metrics across 15m, 1h, 24h, 7d, 30d
    for win in ["15m", "1h", "24h", "7d", "30d"] {
        let (st, _, summary) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-obs/metrics/summary?window={win}"),
            Some(&admin),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "summary {win}: {summary}");
        assert!(summary["http"]["total_requests"].as_i64().unwrap() >= 5);
        assert!(summary["ai"]["total_requests"].as_i64().unwrap() >= 2);
        assert!(summary["mcp"]["tool_calls"].as_i64().unwrap() >= 3);
        assert_eq!(summary["mcp"]["active_kill_switches"].as_i64(), Some(1));

        let (st_ts, _, ts) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-obs/metrics/timeseries?window={win}"),
            Some(&admin),
            None,
            None,
        )
        .await;
        assert_eq!(st_ts, StatusCode::OK);
        assert!(!ts["points"].as_array().unwrap().is_empty());
    }

    sync_handle.stop();
    gw_handle.shutdown().await;
    openai_task.abort();
    mcp_task.abort();
    console_task.abort();
}

#[tokio::test]
async fn trace_stream_emits_lagged_event_on_broadcast_overflow() {
    let store = Arc::new(
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: "sqlite::memory:".to_owned(),
            master_key_encoded: None,
        })
        .await
        .unwrap(),
    );
    let telemetry = Arc::new(TelemetryStore::from_store_lazy(Arc::clone(&store)));
    let (ingest_tx, ingest_rx) = mpsc::channel::<IngestJob>(64);
    // Deliberately tiny broadcast capacity (2) so 8 bursts force RecvError::Lagged
    let (trace_bus, _) = broadcast::channel::<TraceRecordDto>(2);
    let _workers =
        spawn_ingest_worker_pool(1, ingest_rx, Arc::clone(&telemetry), trace_bus.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(
        AppState::with_telemetry(
            Arc::clone(&store),
            Arc::clone(&telemetry),
            ingest_tx,
            trace_bus.clone(),
            base_url.clone(),
            false,
        ),
        false,
    );
    let console_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = CoreHttpClient::new_default().unwrap();
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "ops@acme.io",
            "admin_name": "Ops",
            "admin_password": "super-secret-password",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod",
            "cluster_name": "Prod",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let cluster_id = boot["cluster"]["id"].as_str().unwrap().to_owned();
    let org_id = boot["organization"]["id"].as_str().unwrap().to_owned();

    let mut sse_stream =
        open_sse_stream(&base_url, "/api/v1/clusters/prod/traces/stream", &admin).await;

    // Publish 10 events immediately without reading from sse_stream to overflow capacity=2
    for i in 0..10 {
        let _ = trace_bus.send(TraceRecordDto {
            id: format!("{cluster_id}:tr{i}:sp{i}"),
            cluster_id: cluster_id.clone(),
            org_id: org_id.clone(),
            node_id: "n1".to_owned(),
            trace_id: format!("tr{i}"),
            span_id: format!("sp{i}"),
            parent_span_id: None,
            session_id: None,
            request_id: None,
            span_name: "GET /".to_owned(),
            span_kind: 2,
            ts: Utc::now().to_rfc3339(),
            ts_epoch: Utc::now().timestamp(),
            start_time_ns: 0,
            end_time_ns: 0,
            pillar: "http".to_owned(),
            method: "GET".to_owned(),
            path: "/".to_owned(),
            route_id: None,
            upstream: None,
            upstream_endpoint: None,
            status_code: 200,
            duration_us: 100,
            ttfb_us: None,
            ttft_ms: None,
            key_id: None,
            team_id: None,
            model: None,
            provider_id: None,
            mcp_server: None,
            mcp_tool: None,
            mcp_method: None,
            mcp_outcome: None,
            guardrail_action: None,
            guardrail_triggered: false,
            cache_status: None,
            cost_nano_usd: 0,
            saved_cost_nano_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
            cached_tokens: 0,
            revision: None,
            hook_mask: None,
            hooks: Vec::new(),
            attributes: json!({}),
            events: Vec::new(),
            status_ok: true,
            error_message: None,
        });
    }

    let mut parser = SseParser::default();
    let mut saw_lagged = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 4096];
    while !saw_lagged && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), sse_stream.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            for ev in parser.push(&buf[..n]) {
                if ev.event.as_deref() == Some("lagged") {
                    let payload: Value = serde_json::from_str(&ev.data).unwrap();
                    assert!(payload["dropped"].as_u64().unwrap_or(0) > 0);
                    saw_lagged = true;
                }
            }
        }
    }
    assert!(
        saw_lagged,
        "expected `event: lagged` on trace stream overflow"
    );
    console_task.abort();
}

#[tokio::test]
async fn rbac_observability_and_multi_tenant_audit_matrix_e2e() {
    let (base_url, _store, console_task) = spawn_console_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    // Bootstrap Org A + Cluster A
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "super@acme.io",
            "admin_name": "Super",
            "admin_password": "super-secret-password",
            "org_slug": "org-a",
            "org_name": "Org A",
            "cluster_slug": "cls-a",
            "cluster_name": "Cluster A",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let super_tok = boot["session_token"].as_str().unwrap().to_owned();
    let boot_a = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let node_a = enroll_node_token(&http, &base_url, &boot_a, "cls-a", "na").await;

    // Create Org B + Cluster B + Bootstrap Token B
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs"),
        Some(&super_tok),
        None,
        Some(json!({ "slug": "org-b", "name": "Org B" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs/org-b/clusters"),
        Some(&super_tok),
        None,
        Some(json!({ "slug": "cls-b", "name": "Cluster B" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, btok_b) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/cls-b/bootstrap-tokens"),
        Some(&super_tok),
        None,
        Some(json!({ "name": "bt-b" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let node_b = enroll_node_token(
        &http,
        &base_url,
        btok_b["plaintext_token"].as_str().unwrap(),
        "cls-b",
        "nb",
    )
    .await;

    // Seed 1 security audit event in Org A and 1 in Org B
    let ts_ms = (Utc::now().timestamp() as u64) * 1000;
    for (ntok, req_id) in [(&node_a, 101u64), (&node_b, 202u64)] {
        let (st, _, _) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/ingest/v1/audit"),
            Some(ntok),
            None,
            Some(json!({
                "schema_version": 1,
                "timestamp_unix_ms": ts_ms,
                "request_id": req_id,
                "status": 403,
                "guardrail_action": "block",
                "redactions_applied": 0,
                "aborted_mid_stream": false
            })),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }

    // Wait for both audit events to persist
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (_, _, p) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/audit/security"),
            Some(&super_tok),
            None,
            None,
        )
        .await;
        if p["items"].as_array().is_some_and(|a| a.len() == 2) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Create Org A Developer, TeamLead, and Auditor API tokens
    let mut role_tokens = BTreeMap::new();
    for role in ["developer", "team_lead", "auditor"] {
        let (st, _, tok) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/api/v1/orgs/org-a/api-tokens"),
            Some(&super_tok),
            None,
            Some(json!({ "name": format!("tok-{role}"), "role": role })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        role_tokens.insert(role, tok["plaintext_token"].as_str().unwrap().to_owned());
    }

    // Developer & TeamLead: 200 on Org A traces/metrics, 403 on Org B, 403 on /audit/security & /audit/admin:verify
    for role in ["developer", "team_lead"] {
        let tok = &role_tokens[role];
        let (st, _, _) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/cls-a/traces"),
            Some(tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/cls-a/metrics/summary"),
            Some(tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/cls-b/traces"),
            Some(tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/audit/security"),
            Some(tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/audit/admin:verify"),
            Some(tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Auditor in Org A: sees ONLY Org A events on /audit/security, 403 on ?cluster=cls-b, 200 on /audit/admin:verify
    let aud_tok = &role_tokens["auditor"];
    let (st, _, sec_a) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/audit/security"),
        Some(aud_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let items_a = sec_a["items"].as_array().unwrap();
    assert_eq!(items_a.len(), 1);
    assert_eq!(items_a[0]["request_id"].as_str(), Some("101"));

    let (st, _, _) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/audit/security?cluster=cls-b"),
        Some(aud_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, ver) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/audit/admin:verify"),
        Some(aud_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver["valid"], true);

    console_task.abort();
}

#[tokio::test]
async fn admin_audit_log_sqlite_row_tampering_detected_via_http_api() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("audit-tamper-api.db");
    let db_url = format!("sqlite://{}", db_path.display());

    let store = Arc::new(
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: db_url.clone(),
            master_key_encoded: None,
        })
        .await
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(
        AppState::new(Arc::clone(&store), base_url.clone(), false),
        false,
    );
    let console_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = CoreHttpClient::new_default().unwrap();
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "ops@acme.io",
            "admin_name": "Ops",
            "admin_password": "super-secret-password",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod",
            "cluster_name": "Prod",
            "auto_publish": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let admin = boot["session_token"].as_str().unwrap().to_owned();

    // Perform extra mutations so seq >= 4
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/orgs/acme/teams/core"),
        Some(&admin),
        None,
        Some(json!({ "name": "Core" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, ver_ok) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/audit/admin:verify"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_ok["valid"], true);

    // Tamper row seq=2 directly in SQLite via sqlite3 CLI
    let out = std::process::Command::new("sqlite3")
        .arg(&db_path)
        .arg("UPDATE admin_audit_log SET diff_json = '{\"tampered\":true}' WHERE seq = 2;")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sqlite3 tamper failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (st, _, ver_bad) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/audit/admin:verify"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_bad["valid"], false);
    assert_eq!(ver_bad["first_tampered_seq"].as_u64(), Some(2));

    console_task.abort();
}

#[tokio::test]
async fn developer_trace_detail_session_isolation_and_sse_replay_e2e() {
    let (base_url, store, console_task) = spawn_console_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "ops@acme.io",
            "admin_name": "Ops",
            "admin_password": "super-secret-password",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod",
            "cluster_name": "Prod",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let org_id = boot["organization"]["id"].as_str().unwrap().to_owned();
    let cluster_id = boot["cluster"]["id"].as_str().unwrap().to_owned();
    let bootstrap_token = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let node_token = enroll_node_token(&http, &base_url, &bootstrap_token, "prod", "n1").await;

    // Create teams team-a, team-b, team-c
    let mut team_ids = BTreeMap::new();
    for slug in ["team-a", "team-b", "team-c"] {
        let (st, _, t) = api_req(
            &http,
            http::Method::PUT,
            &format!("{base_url}/api/v1/orgs/acme/teams/{slug}"),
            Some(&admin),
            None,
            Some(json!({ "name": slug })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        team_ids.insert(slug.to_owned(), t["id"].as_str().unwrap().to_owned());
    }

    // Create Developer A (bound to team-a) and Developer AB (bound to team-a AND team-b)
    let actor = shunt_console_core::AuditActor::system("test");
    let (st, _, dev_a_res) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs/acme/users"),
        Some(&admin),
        None,
        Some(json!({
            "email": "deva@acme.io",
            "display_name": "Dev A",
            "password": "super-secret-password",
            "role": "developer",
            "team_id": team_ids["team-a"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "dev_a: {dev_a_res}");

    let (st, _, dev_ab_res) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs/acme/users"),
        Some(&admin),
        None,
        Some(json!({
            "email": "devab@acme.io",
            "display_name": "Dev AB",
            "password": "super-secret-password",
            "role": "developer",
            "team_id": team_ids["team-a"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "dev_ab: {dev_ab_res}");
    let dev_ab_id = dev_ab_res["user"]["id"].as_str().unwrap().to_owned();
    store
        .create_role_binding(
            &org_id,
            &dev_ab_id,
            shunt_console_core::Role::Developer,
            None,
            Some(team_ids["team-b"].clone()),
            &actor,
        )
        .await
        .unwrap();

    let extract_session = |hdrs: &HeaderMap| -> String {
        hdrs.get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("shunt_console_session=")
            .unwrap()
            .to_owned()
    };

    let (st, hdrs_a, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/auth/login"),
        None,
        None,
        Some(json!({ "email": "deva@acme.io", "password": "super-secret-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_a = extract_session(&hdrs_a);

    let (st, hdrs_ab, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/auth/login"),
        None,
        None,
        Some(json!({ "email": "devab@acme.io", "password": "super-secret-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_ab = extract_session(&hdrs_ab);

    // Virtual keys owned by dev_a and a separate key in team-b
    let (st, _, vk_a) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs/acme/virtual-keys"),
        Some(&tok_a),
        None,
        Some(json!({
            "name": "vk-a",
            "cluster": "prod",
            "team_id": team_ids["team-a"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "vk_a: {vk_a}");
    let vk_a_id = vk_a["key"]["id"].as_str().unwrap().to_owned();

    let (st, _, vk_b) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/orgs/acme/virtual-keys"),
        Some(&admin),
        None,
        Some(json!({
            "name": "vk-b",
            "cluster": "prod",
            "team_id": team_ids["team-b"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let vk_b_id = vk_b["key"]["id"].as_str().unwrap().to_owned();

    // Ingest two AI spans sharing the same session_id across team-a and team-b (second span omits startTimeUnixNano)
    let now_ns = (Utc::now().timestamp() as u64) * 1_000_000_000;
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/ingest/v1/traces"),
        Some(&node_token),
        None,
        Some(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [
                        {
                            "traceId": "aaaa1111111111111111111111111111",
                            "spanId": "aaaa111111111111",
                            "name": "POST /v1/chat/completions",
                            "startTimeUnixNano": (now_ns + 500_000_000).to_string(),
                            "endTimeUnixNano": (now_ns + 505_000_000).to_string(),
                            "attributes": [
                                {"key": "shunt.session_id", "value": {"stringValue": "shared-sess-collide"}},
                                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                                {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                                {"key": "shunt.ai.key_id", "value": {"stringValue": vk_a_id}},
                                {"key": "shunt.ai.team", "value": {"stringValue": team_ids["team-a"]}},
                                {"key": "shunt.ai.cost_nano_usd", "value": {"intValue": 1234}},
                                {"key": "shunt.ai.guardrail.action", "value": {"stringValue": "warn"}}
                            ]
                        },
                        {
                            "traceId": "bbbb2222222222222222222222222222",
                            "spanId": "bbbb222222222222",
                            "name": "POST /v1/chat/completions",
                            "attributes": [
                                {"key": "shunt.session_id", "value": {"stringValue": "shared-sess-collide"}},
                                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                                {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                                {"key": "shunt.ai.key_id", "value": {"stringValue": vk_b_id}},
                                {"key": "shunt.ai.team", "value": {"stringValue": team_ids["team-b"]}},
                                {"key": "shunt.ai.cost_nano_usd", "value": {"intValue": 9999}},
                                {"key": "shunt.ai.guardrail.action", "value": {"stringValue": "block"}}
                            ]
                        }
                    ]
                }]
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    // Wait for persistence
    let anchor_id = format!("{cluster_id}:aaaa1111111111111111111111111111:aaaa111111111111");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (st, _, page) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod/traces"),
            Some(&admin),
            None,
            None,
        )
        .await;
        if st == StatusCode::OK && page["items"].as_array().is_some_and(|a| a.len() >= 2) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 1. Dev A GET /traces/aaaa...?include_session=true must NOT leak team-b span/key/events
    let (st, _, detail_a) = api_req(
        &http,
        http::Method::GET,
        &format!(
            "{base_url}/api/v1/clusters/prod/traces/aaaa1111111111111111111111111111?include_session=true"
        ),
        Some(&tok_a),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sess_spans = detail_a["session_spans"].as_array().unwrap();
    assert_eq!(sess_spans.len(), 1);
    assert_eq!(
        sess_spans[0]["trace_id"].as_str(),
        Some("aaaa1111111111111111111111111111")
    );
    assert_eq!(detail_a["ai_usage_events"].as_array().unwrap().len(), 1);
    assert_eq!(
        detail_a["security_audit_events"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        detail_a["session_totals"]["total_cost_nano_usd"].as_i64(),
        Some(1234)
    );

    // Multi-team Dev AB sees both team-a and team-b, and can filter ?team_id=team-b while still denied team-c
    let (st, _, detail_ab) = api_req(
        &http,
        http::Method::GET,
        &format!(
            "{base_url}/api/v1/clusters/prod/traces/aaaa1111111111111111111111111111?include_session=true"
        ),
        Some(&tok_ab),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail_ab["session_spans"].as_array().unwrap().len(), 2);
    let (st, _, _) = api_req(
        &http,
        http::Method::GET,
        &format!(
            "{base_url}/api/v1/clusters/prod/traces?team_id={}",
            team_ids["team-b"]
        ),
        Some(&tok_ab),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_req(
        &http,
        http::Method::GET,
        &format!(
            "{base_url}/api/v1/clusters/prod/traces?team_id={}",
            team_ids["team-c"]
        ),
        Some(&tok_ab),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Ingest 210 HTTP noise spans + 1 AI span for team-a, then test SSE Last-Event-ID replay with ?pillar=ai
    let mut noise = Vec::with_capacity(210);
    for i in 0..210u64 {
        noise.push(json!({
            "traceId": format!("dddd{i:028x}"),
            "spanId": format!("dddd{i:012x}"),
            "name": format!("GET /noise/{i}"),
            "startTimeUnixNano": (now_ns + 600_000_000 + i).to_string(),
            "endTimeUnixNano": (now_ns + 600_000_001 + i).to_string(),
            "attributes": [
                {"key": "http.request.method", "value": {"stringValue": "GET"}}
            ]
        }));
    }
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/ingest/v1/traces"),
        Some(&node_token),
        None,
        Some(json!({ "resourceSpans": [{ "scopeSpans": [{ "spans": noise }] }] })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/ingest/v1/traces"),
        Some(&node_token),
        None,
        Some(json!({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "eeee3333333333333333333333333333",
                        "spanId": "eeee333333333333",
                        "name": "POST /v1/chat/completions",
                        "attributes": [
                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                            {"key": "shunt.ai.key_id", "value": {"stringValue": vk_a_id}},
                            {"key": "shunt.ai.team", "value": {"stringValue": team_ids["team-a"]}}
                        ]
                    }]
                }]
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    // Wait for all 213 spans to persist
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (_, _, p) = api_req(
            &http,
            http::Method::GET,
            &format!(
                "{base_url}/api/v1/clusters/prod/traces?trace_id=eeee3333333333333333333333333333"
            ),
            Some(&admin),
            None,
            None,
        )
        .await;
        if p["items"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Connect as Dev AB (sees both team-a and team-b) with ?pillar=ai and Last-Event-ID=<anchor_id>
    let mut sse_ab = open_sse_stream_with_last_event_id(
        &base_url,
        "/api/v1/clusters/prod/traces/stream?pillar=ai",
        &tok_ab,
        Some(&anchor_id),
    )
    .await;
    let mut parser = SseParser::default();
    let mut replayed_trace_ids = Vec::new();
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 4096];
    while replayed_trace_ids.len() < 2 && tokio::time::Instant::now() < sse_deadline {
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), sse_ab.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            for ev in parser.push(&buf[..n]) {
                if ev.event.as_deref() == Some("trace") {
                    let v: Value = serde_json::from_str(&ev.data).unwrap();
                    replayed_trace_ids.push(v["trace_id"].as_str().unwrap().to_owned());
                }
            }
        }
    }
    assert_eq!(
        replayed_trace_ids,
        vec![
            "bbbb2222222222222222222222222222",
            "eeee3333333333333333333333333333"
        ],
        "expected both omitted-startTime and post-210-HTTP-noise AI spans to replay cleanly"
    );

    // Connect as Dev A with ?pillar=ai and Last-Event-ID=<anchor_id> -> must receive ONLY eeee... (never bbbb... from team-b)
    let mut sse_a = open_sse_stream_with_last_event_id(
        &base_url,
        "/api/v1/clusters/prod/traces/stream?pillar=ai",
        &tok_a,
        Some(&anchor_id),
    )
    .await;
    let mut parser_a = SseParser::default();
    let mut replayed_a = Vec::new();
    let sse_deadline_a = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < sse_deadline_a {
        match tokio::time::timeout(Duration::from_millis(300), sse_a.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                for ev in parser_a.push(&buf[..n]) {
                    if ev.event.as_deref() == Some("trace") {
                        let v: Value = serde_json::from_str(&ev.data).unwrap();
                        replayed_a.push(v["trace_id"].as_str().unwrap().to_owned());
                    }
                }
                if !replayed_a.is_empty() {
                    // Brief wait to ensure no unexpected second event arrives
                    let _ = tokio::time::timeout(Duration::from_millis(150), sse_a.read(&mut buf))
                        .await;
                    break;
                }
            }
            _ => break,
        }
    }
    assert_eq!(replayed_a, vec!["eeee3333333333333333333333333333"]);

    console_task.abort();
}
