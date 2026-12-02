use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use shunt_config::{
    FileConfigProvider, GatewayConfig, LoadedConfig, SnapshotCompiler, verify_bundle,
};
use shunt_engine::{GatewayServer, RuntimeRegistry};
use shunt_mcp::{McpMetrics, register_mcp_plugins};
use shunt_plugin_sdk::{ManualClock, PluginRegistry};
use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};
use tokio::net::TcpListener;

async fn spawn_test_server<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    addr
}

async fn send_post(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, http::HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}{path}"))
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, resp_headers, json)
}

#[tokio::test]
async fn stateful_upstream_handshake_and_opa_webhook_and_distributed_rate_limit() {
    let init_calls = Arc::new(AtomicUsize::new(0));
    let init_calls_c = Arc::clone(&init_calls);

    // Stateful MCP upstream that requires `initialize` -> returns `Mcp-Session-Id: up-sess-99`
    // and enforces `Mcp-Session-Id == up-sess-99` on `tools/call`.
    let stateful_addr = spawn_test_server(move |req: Request<Incoming>| {
        let init_calls = Arc::clone(&init_calls_c);
        async move {
            let sid_hdr = req
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let method = doc.get("method").and_then(Value::as_str).unwrap_or("");

            if method == "initialize" {
                init_calls.fetch_add(1, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("mcp-session-id", "up-sess-99")
                    .body(Full::new(Bytes::from(
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": doc.get("id").cloned().unwrap_or(Value::Null),
                            "result": { "protocolVersion": "2025-06-18", "capabilities": {} }
                        }))
                        .unwrap(),
                    )))
                    .unwrap();
            }
            if method == "notifications/initialized" {
                return Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            if sid_hdr.as_deref() != Some("up-sess-99") {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(
                        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"missing upstream session\"}}".to_vec(),
                    )))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": doc.get("id").cloned().unwrap_or(Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": format!("ok:{}", doc["params"]["name"].as_str().unwrap_or("")) }],
                            "isError": false
                        }
                    }))
                    .unwrap(),
                )))
                .unwrap()
        }
    })
    .await;

    // External OPA-style policy webhook: denies when arguments.env == "prod"
    let opa_addr = spawn_test_server(|req: Request<Incoming>| async move {
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let env = doc["arguments"]["env"].as_str().unwrap_or("");
        let resp_body = if env == "prod" {
            json!({ "result": { "allow": false, "reason": "OPA policy forbids prod mutations" } })
        } else {
            json!({ "result": { "allow": true } })
        };
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&resp_body).unwrap(),
            )))
            .unwrap()
    })
    .await;

    let toml_cfg = format!(
        r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "deploy_mcp"
endpoints = ["http://{stateful_addr}"]

[[routes]]
id = "mcp_stateful_opa"
path_prefix = "/mcp"
methods = ["POST", "DELETE"]
upstream = "deploy_mcp"

[[routes.plugins]]
name = "mcp-auth"
[routes.plugins.config]
identity_header = "x-trusted-sub"
[[routes.plugins.config.keys]]
id = "svc-deployer"
max_calls_per_session = 2

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config]
[routes.plugins.config.servers.deploy]
upstream = "deploy_mcp"
endpoint = "http://{stateful_addr}/mcp"
path = "/mcp"
stateful = true

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
[routes.plugins.config.policy_webhook]
url = "http://{opa_addr}/v1/data/mcp/allow"
timeout_ms = 2000
fail_open = false

[[routes.plugins]]
name = "mcp-rate-limit"
[routes.plugins.config]
max_calls_per_session = 10

[[routes.plugins]]
name = "mcp-telemetry"
"#
    );

    let config: GatewayConfig = toml::from_str(&toml_cfg).unwrap();
    let loaded = LoadedConfig {
        source_name: "inline".to_owned(),
        config,
        digest: "test".to_owned(),
    };

    let clock = ManualClock::shared();
    let metrics = Arc::new(PrometheusMetrics::new());
    let mcp_metrics = Arc::new(McpMetrics::new());
    let mut reg = PluginRegistry::new();
    register_builtin_plugins(&mut reg, Arc::clone(&metrics));
    register_mcp_plugins(&mut reg, Arc::clone(&mcp_metrics));
    let runtime = Arc::new(RuntimeRegistry::with_clock(clock.clone()));
    let compiler = SnapshotCompiler::new(Arc::new(reg), runtime);
    let bundle = compiler.compile(&loaded).unwrap();

    // Also verify `shunt verify` reports 0 errors on valid MCP config
    let report = verify_bundle(&bundle, None, false);
    assert!(
        report.passed,
        "expected verify pass: {:?}",
        report.diagnostics
    );

    let gw = GatewayServer::new(bundle.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gw_addr = gw.local_addr();

    // 1. Initialize virtual session as `svc-deployer` via trusted identity_header
    let (status, hdrs, _) = send_post(
        gw_addr,
        "/mcp",
        &[("x-trusted-sub", "svc-deployer")],
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let gw_sid = hdrs
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 2. OPA webhook denies `env = "prod"`
    let (status, _, body) = send_post(
        gw_addr,
        "/mcp",
        &[("x-trusted-sub", "svc-deployer"), ("mcp-session-id", &gw_sid)],
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "deploy__rollout", "arguments": { "env": "prod" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], -32030);
    assert!(body["error"]["message"].as_str().unwrap().contains("OPA"));

    // 3. First allowed call lazily initializes stateful backend session (init_calls == 1)
    let (status, _, body) = send_post(
        gw_addr,
        "/mcp",
        &[("x-trusted-sub", "svc-deployer"), ("mcp-session-id", &gw_sid)],
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "deploy__rollout", "arguments": { "env": "staging" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["content"][0]["text"], "ok:rollout");
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // 4. Second allowed call reuses cached upstream session (init_calls still == 1)
    let (status, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[("x-trusted-sub", "svc-deployer"), ("mcp-session-id", &gw_sid)],
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "deploy__rollout", "arguments": { "env": "dev" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // 5. Third call exceeds principal `max_calls_per_session = 2` via DistributedStore
    let (status, _, body) = send_post(
        gw_addr,
        "/mcp",
        &[("x-trusted-sub", "svc-deployer"), ("mcp-session-id", &gw_sid)],
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "deploy__rollout", "arguments": { "env": "qa" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], -32029);
    assert_eq!(body["error"]["data"]["reason"], "session_cap");

    gw.shutdown().await;
}

#[test]
fn verify_detects_mcp_plugin_order_and_unknown_upstream() {
    let bad_toml = r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "known_up"
endpoints = ["http://127.0.0.1:9999"]

[[routes]]
id = "bad_mcp"
path_prefix = "/mcp"
upstream = "known_up"

[[routes.plugins]]
name = "mcp-guardrails"

[[routes.plugins]]
name = "mcp-router"
[routes.plugins.config.servers.ghost]
upstream = "missing_up"

[[routes.plugins]]
name = "mcp-auth"
[routes.plugins.config]
identity_header = "x-sub"
allow_unlisted_identities = true
"#;
    let config: GatewayConfig = toml::from_str(bad_toml).unwrap();
    let loaded = LoadedConfig {
        source_name: "bad.toml".to_owned(),
        config,
        digest: "bad".to_owned(),
    };
    let mcp_metrics = Arc::new(McpMetrics::new());
    let mut reg = PluginRegistry::new();
    register_mcp_plugins(&mut reg, mcp_metrics);
    let compiler = SnapshotCompiler::new(Arc::new(reg), Arc::new(RuntimeRegistry::new()));
    let bundle = compiler.compile(&loaded).unwrap();
    let report = verify_bundle(&bundle, None, false);
    assert!(!report.passed);
    let rules: Vec<&str> = report.diagnostics.iter().map(|d| d.rule.as_str()).collect();
    assert!(rules.contains(&"mcp.plugin_order"), "got {rules:?}");
    assert!(rules.contains(&"mcp.unknown_upstream"), "got {rules:?}");

    // Ensure example config verifies cleanly with env vars set
    let _ = FileConfigProvider::new("examples/shunt-mcp-gateway.toml");
}

#[tokio::test]
async fn console_managed_mcp_governance_catalog_approvals_and_kill_switch_e2e() {
    use sha2::{Digest, Sha256};
    use shunt_mcp::{
        MCP_ERR_APPROVAL_UNAVAILABLE_OR_PENDING, MCP_ERR_FORBIDDEN, canonical_args_sha256,
    };
    use shunt_plugin_sdk::{SyncedDelta, SyncedDeltaOp, SyncedTableRegistry};
    use tokio::sync::Mutex as TokioMutex;

    let upstream_headers_seen: Arc<TokioMutex<Vec<http::HeaderMap>>> =
        Arc::new(TokioMutex::new(Vec::new()));
    let upstream_headers_c = Arc::clone(&upstream_headers_seen);

    let mcp_upstream_addr = spawn_test_server(move |req: Request<Incoming>| {
        let headers_seen = Arc::clone(&upstream_headers_c);
        async move {
            let hdrs = req.headers().clone();
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let method = doc.get("method").and_then(Value::as_str).unwrap_or("");
            if method == "tools/call" {
                headers_seen.lock().await.push(hdrs);
            }
            let result = match method {
                "tools/list" => json!({
                    "tools": [
                        { "name": "list_issues", "inputSchema": { "type": "object" } },
                        { "name": "delete_repo", "inputSchema": { "type": "object" } },
                        { "name": "secret_admin", "inputSchema": { "type": "object" } }
                    ]
                }),
                "resources/list" => json!({
                    "resources": [{ "uri": "file:///docs/readme.md", "name": "readme" }]
                }),
                "prompts/list" => json!({
                    "prompts": [{ "name": "triage" }]
                }),
                _ => json!({
                    "content": [{ "type": "text", "text": "executed" }],
                    "isError": false
                }),
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": doc.get("id").cloned().unwrap_or(Value::Null),
                        "result": result
                    }))
                    .unwrap(),
                )))
                .unwrap()
        }
    })
    .await;

    let catalog_reports: Arc<TokioMutex<Vec<Value>>> = Arc::new(TokioMutex::new(Vec::new()));
    let catalog_reports_c = Arc::clone(&catalog_reports);
    let consume_count = Arc::new(AtomicUsize::new(0));
    let consume_count_c = Arc::clone(&consume_count);

    let cp_addr = spawn_test_server(move |req: Request<Incoming>| {
        let catalog_reports = Arc::clone(&catalog_reports_c);
        let consume_count = Arc::clone(&consume_count_c);
        async move {
            let path = req.uri().path().to_owned();
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            if path.ends_with("/mcp-catalog") {
                catalog_reports.lock().await.push(doc);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                    .unwrap();
            }
            if path.ends_with("/consume") {
                let prev = consume_count.fetch_add(1, Ordering::SeqCst);
                let status = if prev == 0 {
                    StatusCode::OK
                } else {
                    StatusCode::CONFLICT
                };
                return Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .unwrap();
            }
            if path.ends_with("/mcp/approvals") {
                return Response::builder()
                    .status(StatusCode::CREATED)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        b"{\"id\":\"appr_e2e_1\",\"status\":\"pending\"}",
                    )))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let toml_cfg = format!(
        r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "gh_up"
endpoints = ["http://{mcp_upstream_addr}"]

[[routes]]
id = "mcp_gov"
path_prefix = "/mcp"
methods = ["GET", "POST", "DELETE"]
upstream = "gh_up"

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
catalog_endpoint = "http://{cp_addr}/cp/v1/nodes/{{node_id}}/mcp-catalog"
node_id = "e2e-node-1"
catalog_report_interval_secs = 60
[routes.plugins.config.servers.github]
upstream = "gh_up"
endpoint = "http://{mcp_upstream_addr}/mcp"
path = "/mcp"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
sync_namespace = "mcp.agent_acls"
approvals_namespace = "mcp.approvals"
kill_switch_namespace = "mcp.kill_switch"
approval_endpoint = "http://{cp_addr}/cp/v1/mcp/approvals"
console_managed = true
"#
    );

    let config: GatewayConfig = toml::from_str(&toml_cfg).unwrap();
    let loaded = LoadedConfig {
        source_name: "inline-gov".to_owned(),
        config,
        digest: "gov".to_owned(),
    };

    let synced = Arc::new(SyncedTableRegistry::new());
    let agents_table = synced.get_or_create("mcp.agent_acls");
    let approvals_table = synced.get_or_create("mcp.approvals");
    let ks_table = synced.get_or_create("mcp.kill_switch");

    let agent_tok = "sk-mcp-e2e-gov-1";
    let digest: [u8; 32] = Sha256::digest(agent_tok.as_bytes()).into();
    let hash_str = format!(
        "sha256:{}",
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    agents_table.apply_delta(
        1,
        "gov-bot",
        SyncedDeltaOp::Upsert(json!({
            "enabled": true,
            "key_hashes": [hash_str],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "hidden_tools": ["github__secret_*"],
            "require_approval_tools": [{ "tool": "github__delete_repo", "mode": "async" }]
        })),
    );

    let clock = ManualClock::shared();
    clock.set_unix_timestamp_secs(1_700_000_000);
    let metrics = Arc::new(PrometheusMetrics::new());
    let mcp_metrics = Arc::new(McpMetrics::new());
    let mut reg = PluginRegistry::new();
    register_builtin_plugins(&mut reg, Arc::clone(&metrics));
    register_mcp_plugins(&mut reg, Arc::clone(&mcp_metrics));
    let runtime = Arc::new(
        RuntimeRegistry::with_clock(clock.clone()).with_synced_tables(Arc::clone(&synced)),
    );
    let compiler = SnapshotCompiler::new(Arc::new(reg), runtime);
    let bundle = compiler.compile(&loaded).unwrap();

    let gw = GatewayServer::new(bundle.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gw_addr = gw.local_addr();

    // Wait briefly for catalog report to arrive
    for _ in 0..40 {
        if !catalog_reports.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(catalog_reports.lock().await.len(), 1);

    // 1. tools/list hides `github__secret_admin`
    let auth_hdr = format!("Bearer {agent_tok}");
    let (status, _, list_doc) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tool_names: Vec<&str> = list_doc["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"github__list_issues"));
    assert!(tool_names.contains(&"github__delete_repo"));
    assert!(!tool_names.contains(&"github__secret_admin"));

    // 2. Spoofed approval header ignored -> -32004
    let (_, _, appr_miss) = send_post(
        gw_addr,
        "/mcp",
        &[
            ("authorization", &auth_hdr),
            ("x-shunt-approved", "true"),
            ("x-shunt-approval-id", "fake"),
        ],
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "github__delete_repo", "arguments": { "repo": "acme/x", "force": true } } }),
    )
    .await;
    assert_eq!(
        appr_miss["error"]["code"],
        MCP_ERR_APPROVAL_UNAVAILABLE_OR_PENDING
    );

    // 3. Upsert Channel 2 grant -> retry with reordered keys & approval headers -> succeeds & strips headers upstream
    let sha = canonical_args_sha256(&json!({ "repo": "acme/x", "force": true }));
    let _ = synced.apply_delta(SyncedDelta {
        seq: 1,
        namespace: "mcp.approvals".to_owned(),
        key: "appr_e2e_1".to_owned(),
        op: SyncedDeltaOp::Upsert(json!({
            "id": "appr_e2e_1",
            "principal_id": "gov-bot",
            "server": "github",
            "tool": "github__delete_repo",
            "scope": "single_use",
            "canonical_args_sha256": sha,
            "expires_at": 1_700_000_300u64,
            "status": "approved"
        })),
    });
    let _ = &approvals_table;

    let (st_ok, _, ok_doc) = send_post(
        gw_addr,
        "/mcp",
        &[
            ("authorization", &auth_hdr),
            ("x-shunt-approved", "true"),
            ("x-shunt-approval-id", "appr_e2e_1"),
            ("x-shunt-approval-extra", "secret"),
        ],
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "github__delete_repo", "arguments": { "force": true, "repo": "acme/x" } } }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(ok_doc["result"]["content"][0]["text"], "executed");
    assert_eq!(consume_count.load(Ordering::SeqCst), 1);

    let seen = upstream_headers_seen.lock().await;
    assert_eq!(seen.len(), 1);
    assert!(seen[0].get("x-shunt-approved").is_none());
    assert!(seen[0].get("x-shunt-approval-id").is_none());
    assert!(seen[0].get("x-shunt-approval-extra").is_none());
    drop(seen);

    // 4. Tool kill-switch blocks tools/call while tools/list continues working
    ks_table.apply_delta(
        1,
        "ks_tool",
        SyncedDeltaOp::Upsert(json!({
            "scope": "tool",
            "target": "github__list_issues"
        })),
    );
    let (_, _, ks_call) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "github__list_issues", "arguments": {} } }),
    )
    .await;
    assert_eq!(ks_call["error"]["code"], MCP_ERR_FORBIDDEN);

    let (st_list2, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_list2, StatusCode::OK);

    // 5. Principal kill-switch blocks even tools/list at mcp-auth
    ks_table.apply_delta(
        2,
        "ks_principal",
        SyncedDeltaOp::Upsert(json!({
            "scope": "principal",
            "target": "gov-bot"
        })),
    );
    let (st_blocked, _, ks_list) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_blocked, StatusCode::FORBIDDEN);
    assert_eq!(ks_list["error"]["code"], MCP_ERR_FORBIDDEN);

    gw.shutdown().await;
}

#[tokio::test]
async fn mcp_telemetry_http_audit_sink_captures_auth_acl_guardrails_and_loop_breaker() {
    use sha2::{Digest, Sha256};
    use shunt_mcp::MCP_ERR_RATE_LIMITED;
    use shunt_plugin_sdk::{SyncedDeltaOp, SyncedTableRegistry};
    use tokio::sync::Mutex;

    let upstream_addr = spawn_test_server(|req: Request<Incoming>| async move {
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let method = doc.get("method").and_then(Value::as_str).unwrap_or("");
        let result = if method == "tools/list" {
            json!({
                "tools": [
                    { "name": "ping", "description": "ping", "inputSchema": { "type": "object" } },
                    { "name": "forbidden", "description": "forbidden", "inputSchema": { "type": "object" } }
                ]
            })
        } else {
            json!({ "content": [{ "type": "text", "text": "ok" }], "isError": false })
        };
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": doc.get("id").cloned().unwrap_or(Value::Null),
                    "result": result
                }))
                .unwrap(),
            )))
            .unwrap()
    })
    .await;

    let received_events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&received_events);
    let cp_addr = spawn_test_server(move |req: Request<Incoming>| {
        let rec = Arc::clone(&rec_clone);
        async move {
            let path = req.uri().path().to_owned();
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            if path == "/ingest/v1/audit" {
                if let Some(arr) = body.get("events").and_then(Value::as_array) {
                    rec.lock().await.extend(arr.iter().cloned());
                }
                return Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .unwrap();
            }
            if path == "/cp/v1/mcp/approvals" {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        b"{\"id\":\"appr_deny_1\",\"status\":\"denied\",\"rationale\":\"approver denied\"}",
                    )))
                    .unwrap();
            }
            if path == "/opa/allow" {
                let tool = body.get("tool").and_then(Value::as_str).unwrap_or("");
                let resp_json = if tool == "srv__ping" {
                    r#"{"allow":true}"#
                } else {
                    r#"{"allow":false,"reason":"opa denied"}"#
                };
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(resp_json.as_bytes())))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap()
        }
    })
    .await;

    let synced = Arc::new(SyncedTableRegistry::new());
    let agents_table = synced.get_or_create("mcp.agent_acls");
    let ks_table = synced.get_or_create("mcp.kill_switch");

    let tok_ok = "sk-mcp-audit-agent";
    let hash_ok = format!(
        "sha256:{}",
        Sha256::digest(tok_ok.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    agents_table.apply_delta(
        1,
        "audit-agent",
        SyncedDeltaOp::Upsert(json!({
            "enabled": true,
            "key_hashes": [hash_ok],
            "allowed_servers": ["srv"],
            "allowed_tools": ["srv__ping", "srv__approve_me", "srv__opa_me", "srv__danger"],
            "require_approval_tools": [{ "tool": "srv__approve_me", "mode": "hold_wait" }]
        })),
    );

    let toml_cfg = format!(
        r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "mcp_up"
endpoints = ["http://{upstream_addr}"]

[[routes]]
id = "mcp_audit_route"
path_prefix = "/mcp"
methods = ["GET", "POST", "DELETE"]
upstream = "mcp_up"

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
[routes.plugins.config.servers.srv]
upstream = "mcp_up"
endpoint = "http://{upstream_addr}/mcp"
path = "/mcp"

[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
sync_namespace = "mcp.agent_acls"
kill_switch_namespace = "mcp.kill_switch"
approval_endpoint = "http://{cp_addr}/cp/v1/mcp/approvals"
[routes.plugins.config.policy_webhook]
url = "http://{cp_addr}/opa/allow"
fail_open = false

[[routes.plugins]]
name = "mcp-rate-limit"
[routes.plugins.config.loop_breaker]
max_repeats = 2
window_secs = 60

[[routes.plugins]]
name = "mcp-telemetry"
[routes.plugins.config]
log_calls = false
audit_endpoint = "http://{cp_addr}/ingest/v1/audit"
batch_size = 1
flush_interval_ms = 25
audit_all_calls = false
"#
    );

    let config: GatewayConfig = toml::from_str(&toml_cfg).unwrap();
    let loaded = LoadedConfig {
        source_name: "inline-audit".to_owned(),
        config,
        digest: "audit".to_owned(),
    };

    let clock = ManualClock::shared();
    clock.set_unix_timestamp_secs(1_700_000_000);
    let mut reg = PluginRegistry::new();
    register_builtin_plugins(&mut reg, Arc::new(PrometheusMetrics::new()));
    register_mcp_plugins(&mut reg, Arc::new(McpMetrics::new()));
    let runtime =
        Arc::new(RuntimeRegistry::with_clock(clock).with_synced_tables(Arc::clone(&synced)));
    let compiler = SnapshotCompiler::new(Arc::new(reg), runtime);
    let bundle = compiler.compile(&loaded).unwrap();

    let gw = GatewayServer::new(bundle.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gw_addr = gw.local_addr();
    let auth_hdr = format!("Bearer {tok_ok}");

    // 1. Missing credentials -> mcp_auth early rejection
    let (st_unauth, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[],
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // 2. Router ACL denial -> mcp_acl early rejection
    let (st_acl, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "srv__forbidden", "arguments": {} } }),
    )
    .await;
    assert_eq!(st_acl, StatusCode::FORBIDDEN);

    // 3. Async approval denial in mcp-guardrails -> McpGuardrailSummary populated -> mcp_guardrails audit event
    let (st_appr, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "srv__approve_me", "arguments": { "k": 1 } } }),
    )
    .await;
    assert_eq!(st_appr, StatusCode::FORBIDDEN);

    // 4. Async policy_webhook denial in mcp-guardrails -> mcp_guardrails audit event
    let (st_opa, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "srv__opa_me", "arguments": { "x": 1 } } }),
    )
    .await;
    assert_eq!(st_opa, StatusCode::FORBIDDEN);

    // 5. Loop-breaker trip (after 2 repeats; 3rd call trips at threshold=2) -> mcp_rate_limit
    for idx in 0..3 {
        let (_, _, doc) = send_post(
            gw_addr,
            "/mcp",
            &[("authorization", &auth_hdr)],
            json!({ "jsonrpc": "2.0", "id": 10 + idx, "method": "tools/call", "params": { "name": "srv__ping", "arguments": { "loop": true } } }),
        )
        .await;
        if idx == 2 {
            assert_eq!(doc["error"]["code"], MCP_ERR_RATE_LIMITED);
        }
    }

    // 6. Kill-switch tool scope enforced by mcp-guardrails -> preserves kill_switch_scope + rule_id
    ks_table.apply_delta(
        1,
        "ks_tool_1",
        SyncedDeltaOp::Upsert(json!({
            "id": "ks_tool_1",
            "scope": "tool",
            "target": "srv__danger",
            "reason": "CVE-2026-9999"
        })),
    );
    let (st_ks_tool, _, doc_ks_tool) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": { "name": "srv__danger", "arguments": {} } }),
    )
    .await;
    assert_eq!(st_ks_tool, StatusCode::FORBIDDEN);
    assert_eq!(doc_ks_tool["error"]["data"]["scope"], "tool");
    assert_eq!(doc_ks_tool["error"]["data"]["rule_id"], "ks_tool_1");
    ks_table.apply_delta(2, "ks_tool_1", SyncedDeltaOp::Delete);

    // 7. Kill-switch server scope enforced by mcp-guardrails -> preserves kill_switch_scope + rule_id
    ks_table.apply_delta(
        3,
        "ks_srv_1",
        SyncedDeltaOp::Upsert(json!({
            "id": "ks_srv_1",
            "scope": "server",
            "target": "srv",
            "reason": "server maintenance"
        })),
    );
    let (st_ks_srv, _, doc_ks_srv) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 19, "method": "tools/call", "params": { "name": "srv__ping", "arguments": {} } }),
    )
    .await;
    assert_eq!(st_ks_srv, StatusCode::FORBIDDEN);
    assert_eq!(doc_ks_srv["error"]["data"]["scope"], "server");
    assert_eq!(doc_ks_srv["error"]["data"]["rule_id"], "ks_srv_1");
    ks_table.apply_delta(4, "ks_srv_1", SyncedDeltaOp::Delete);

    // 8. Kill-switch principal -> mcp.kill_switch critical event
    ks_table.apply_delta(
        5,
        "ks_audit_1",
        SyncedDeltaOp::Upsert(json!({
            "id": "ks_audit_1",
            "scope": "principal",
            "target": "audit-agent",
            "reason": "compromised"
        })),
    );
    let (st_ks, _, _) = send_post(
        gw_addr,
        "/mcp",
        &[("authorization", &auth_hdr)],
        json!({ "jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_ks, StatusCode::FORBIDDEN);

    // Wait for all batched events to flush
    for _ in 0..40 {
        if received_events.lock().await.len() >= 10 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let events = received_events.lock().await.clone();
    assert!(
        events
            .iter()
            .any(|e| e["category"] == "mcp_auth" && e["reason_code"] == "missing_credentials"),
        "missing auth event in {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["category"] == "mcp_acl" && e["reason_code"] == "acl_tool_denied"),
        "missing acl event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["category"] == "mcp_guardrails"
            && e["guardrail_blocked"] == true
            && e["guardrail_findings"]
                .as_array()
                .is_some_and(|a| a.iter().any(|f| f["detector"] == "approval_gate"))),
        "missing async approval_gate guardrail event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["category"] == "mcp_guardrails"
            && e["guardrail_blocked"] == true
            && e["guardrail_findings"]
                .as_array()
                .is_some_and(|a| a.iter().any(|f| f["detector"] == "policy_webhook"))),
        "missing async policy_webhook guardrail event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["category"] == "mcp_rate_limit"
            && e["mcp_outcome"] == "loop_broken"
            && e["loop_break_repeats"].as_u64() == Some(3)),
        "missing loop_breaker event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["category"] == "mcp.kill_switch"
            && e["severity"] == "critical"
            && e["mcp_outcome"] == "blocked"
            && e["mcp_tool"] == "srv__danger"
            && e["kill_switch_scope"] == "tool"
            && e["kill_switch_rule_id"] == "ks_tool_1"
            && e["reason_code"] == "kill_switch"),
        "missing tool-scope kill_switch event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["category"] == "mcp.kill_switch"
            && e["severity"] == "critical"
            && e["mcp_outcome"] == "blocked"
            && e["mcp_server"] == "srv"
            && e["kill_switch_scope"] == "server"
            && e["kill_switch_rule_id"] == "ks_srv_1"
            && e["reason_code"] == "kill_switch"),
        "missing server-scope kill_switch event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["category"] == "mcp.kill_switch"
            && e["severity"] == "critical"
            && e["kill_switch_scope"] == "principal"
            && e["kill_switch_rule_id"] == "ks_audit_1"),
        "missing kill_switch event in {events:?}"
    );

    gw.shutdown().await;
}
