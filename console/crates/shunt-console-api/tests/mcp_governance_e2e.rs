use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use shunt_config::{
    ConfigProvider, ControlPlaneClientConfig, ControlPlaneConfigProvider, ReloadController,
    SnapshotCompiler, SseParser, start_control_plane_sync,
};
use shunt_console_api::{AppState, build_router};
use shunt_console_core::shunt_mcp::{McpMetrics, register_mcp_plugins};
use shunt_console_core::{ConsoleStore, ConsoleStoreConfig};
use shunt_engine::{CoreHttpClient, GatewayServer, RuntimeRegistry};
use shunt_plugin_sdk::{HttpClient, HttpRequest, PluginRegistry, SyncedTableRegistry};
use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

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

#[derive(Clone)]
struct MockMcpState {
    tool_calls: Arc<AtomicUsize>,
    saw_expected_upstream_auth: Arc<AtomicUsize>,
    saw_leaked_approval_header: Arc<AtomicUsize>,
    last_headers: Arc<Mutex<Vec<(String, String)>>>,
}

async fn mock_mcp_handler(
    State(st): State<MockMcpState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    for (k, _v) in headers.iter() {
        let kl = k.as_str().to_ascii_lowercase();
        if kl == "x-shunt-approved" || kl.starts_with("x-shunt-approval") {
            st.saw_leaked_approval_header.fetch_add(1, Ordering::SeqCst);
        }
    }
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer ghp_live_secret_123")
    {
        st.saw_expected_upstream_auth.fetch_add(1, Ordering::SeqCst);
    }

    let hdr_vec: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    *st.last_headers.lock().await = hdr_vec;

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
                    "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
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
                            "description": "Read repository metadata",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "repo": { "type": "string" } },
                                "required": ["repo"]
                            }
                        },
                        {
                            "name": "create_issue",
                            "description": "Create an issue in a repository",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "repo": { "type": "string" },
                                    "title": { "type": "string" }
                                },
                                "required": ["repo", "title"]
                            }
                        },
                        {
                            "name": "delete_repo",
                            "description": "Delete a repository permanently",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "repo": { "type": "string" } },
                                "required": ["repo"]
                            }
                        },
                        {
                            "name": "drop_db",
                            "description": "Drop database table",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "table": { "type": "string" } },
                                "required": ["table"]
                            }
                        },
                        {
                            "name": "secret_scan",
                            "description": "Internal secret scanner",
                            "inputSchema": { "type": "object", "properties": {} }
                        }
                    ]
                }
            })),
        ),
        "resources/list" => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resources": [
                        { "uri": "github://acme/readme", "name": "README", "mimeType": "text/markdown" }
                    ]
                }
            })),
        ),
        "prompts/list" => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "prompts": [
                        { "name": "triage", "description": "Triage open issues", "arguments": [{ "name": "repo", "required": true }] }
                    ]
                }
            })),
        ),
        "tools/call" => {
            st.tool_calls.fetch_add(1, Ordering::SeqCst);
            let name = body["params"]["name"].as_str().unwrap_or("");
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("executed:{name}") }],
                        "isError": false
                    }
                })),
            )
        }
        _ => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })),
        ),
    }
}

async fn spawn_mock_mcp_server() -> (String, MockMcpState, tokio::task::JoinHandle<()>) {
    let st = MockMcpState {
        tool_calls: Arc::new(AtomicUsize::new(0)),
        saw_expected_upstream_auth: Arc::new(AtomicUsize::new(0)),
        saw_leaked_approval_header: Arc::new(AtomicUsize::new(0)),
        last_headers: Arc::new(Mutex::new(Vec::new())),
    };
    let app = Router::new()
        .route("/mcp", post(mock_mcp_handler))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), st, handle)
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

async fn mcp_call(
    http: &CoreHttpClient,
    gw_url: &str,
    bearer: &str,
    session_id: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let uri: Uri = format!("{gw_url}/mcp").parse().unwrap();
    let mut req = HttpRequest::new(http::Method::POST, uri)
        .with_timeout(Duration::from_secs(12))
        .with_header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        .with_header(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        )
        .with_header(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
        );
    if let Some(sid) = session_id {
        req = req.with_header(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_str(sid).unwrap(),
        );
    }
    for (k, v) in extra_headers {
        req = req.with_header(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    req = req.with_body(serde_json::to_vec(&body).unwrap());
    let resp = http.send(req).await.unwrap();
    let val = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, resp.headers, val)
}

async fn wait_for_table_seq(synced_tables: &SyncedTableRegistry, namespace: &str, target_seq: u64) {
    let tbl = synced_tables.get_or_create(namespace);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if tbl.load().seq >= target_seq {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for namespace `{namespace}` seq >= {target_seq}, got {}",
            tbl.load().seq
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn openapi_includes_rfc0026_routes_and_colon_action_method_guards() {
    let (base_url, _store, console_task) = spawn_console_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    let (st, _, doc) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/openapi.json"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let paths = doc["paths"].as_object().expect("openapi paths");

    for expected in [
        "/api/v1/clusters/{cluster}/mcp/servers",
        "/api/v1/clusters/{cluster}/mcp/servers/{slug}",
        "/api/v1/clusters/{cluster}/mcp/catalog",
        "/api/v1/clusters/{cluster}/mcp/catalog/{id}",
        "/api/v1/clusters/{cluster}/mcp/agents",
        "/api/v1/clusters/{cluster}/mcp/agents/{agent_id}",
        "/api/v1/clusters/{cluster}/mcp/policy:test",
        "/api/v1/clusters/{cluster}/mcp/approvals",
        "/api/v1/clusters/{cluster}/mcp/approvals/stream",
        "/api/v1/clusters/{cluster}/mcp/approvals/{id}",
        "/api/v1/clusters/{cluster}/mcp/approvals/{id}:approve",
        "/api/v1/clusters/{cluster}/mcp/approvals/{id}:deny",
        "/api/v1/clusters/{cluster}/mcp/kill-switch",
        "/api/v1/clusters/{cluster}/mcp/kill-switch/{id}",
        "/api/v1/clusters/{cluster}/mcp/incidents",
        "/api/v1/clusters/{cluster}/mcp/incidents/{id}:resolve",
    ] {
        assert!(
            paths.contains_key(expected),
            "OpenAPI spec missing expected RFC 0026 path `{expected}`"
        );
    }

    // Verify GET on colon-action path returns 405 Allow: POST (authenticated).
    let (_, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "admin@acme.dev",
            "admin_name": "Admin",
            "admin_password": "password1234",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod",
            "cluster_name": "Prod"
        })),
    )
    .await;
    let admin = boot["session_token"].as_str().unwrap();
    let (st, hdrs, _) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod/mcp/approvals/appr_1:approve"),
        Some(admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        hdrs.get(header::ALLOW).and_then(|v| v.to_str().ok()),
        Some("POST")
    );

    console_task.abort();
}

#[tokio::test]
async fn end_to_end_mcp_governance_catalog_acls_approvals_kill_switch_and_fail_closed() {
    let (base_url, store, console_task) = spawn_console_server().await;
    let (mock_mcp_url, mock_state, mock_handle) = spawn_mock_mcp_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    // 1. Bootstrap org, cluster, users (SuperAdmin, TeamLead, ClusterOperator, Developer, Auditor).
    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "admin@acme.dev",
            "admin_name": "Admin",
            "admin_password": "password1234",
            "org_slug": "acme",
            "org_name": "Acme",
            "cluster_slug": "prod-mcp",
            "cluster_name": "Prod MCP",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "bootstrap: {boot}");
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let cluster_id = boot["cluster"]["id"].as_str().unwrap().to_owned();
    let bootstrap_token = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Configure ephemeral gateway listener for in-process test node.
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/resources/server/default"),
        Some(&admin),
        None,
        Some(json!({ "spec": { "listen": "127.0.0.1:0", "drain_timeout_ms": 1000 } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let login = |email: &'static str| {
        let http = &http;
        let base_url = &base_url;
        async move {
            let (st, hdrs, resp) = api_req(
                http,
                http::Method::POST,
                &format!("{base_url}/api/v1/auth/login"),
                None,
                None,
                Some(json!({ "email": email, "password": "password1234" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "login {email}: {resp}");
            let cookie = hdrs
                .get(header::SET_COOKIE)
                .expect("Set-Cookie header on login")
                .to_str()
                .unwrap();
            cookie
                .split(';')
                .next()
                .unwrap()
                .strip_prefix("shunt_console_session=")
                .unwrap()
                .to_owned()
        }
    };

    let mut role_tokens: BTreeMap<&str, String> = BTreeMap::new();
    for (email, role) in [
        ("lead@acme.dev", "team_lead"),
        ("op@acme.dev", "cluster_operator"),
        ("dev@acme.dev", "developer"),
        ("auditor@acme.dev", "auditor"),
    ] {
        let (st, _, usr) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/api/v1/orgs/acme/users"),
            Some(&admin),
            None,
            Some(json!({
                "email": email,
                "display_name": role,
                "password": "password1234",
                "role": role,
                "cluster_id": cluster_id
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "create user {email}: {usr}");
        role_tokens.insert(role, login(email).await);
    }
    let team_lead = &role_tokens["team_lead"];
    let cluster_op = &role_tokens["cluster_operator"];
    let developer = &role_tokens["developer"];
    let auditor = &role_tokens["auditor"];

    // 2. Register MCP Server via Studio (`PUT .../mcp/servers/github`) with inline secret extraction.
    let (st, hdrs, srv_dto) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/servers/github"),
        Some(&admin),
        None,
        Some(json!({
            "endpoints": [mock_mcp_url],
            "path": "/mcp",
            "auth": {
                "type": "bearer",
                "api_key": "ghp_live_secret_123"
            },
            "resource_prefixes": ["github://"],
            "description": "GitHub MCP server"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "upsert server: {srv_dto}");
    let srv_etag = hdrs.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
    assert_eq!(srv_dto["slug"], "github");
    assert!(
        srv_dto["config"]["auth"]["api_key"]
            .as_str()
            .unwrap()
            .starts_with("secret:"),
        "inline server auth secret must be extracted to Vault: {srv_dto}"
    );
    assert!(!srv_dto.to_string().contains("ghp_live_secret_123"));

    // Verify ETag 412 on stale If-Match for MCP server.
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/servers/github"),
        Some(&admin),
        Some("\"stale-etag\""),
        Some(json!({ "upstream": "mcp-github", "endpoint": format!("{mock_mcp_url}/mcp") })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // Add `mcp-auth` and `mcp-guardrails` to `mcp-gateway` route (no static keys, no explicit namespaces -> ConsoleCompiler injects defaults).
    let (st, _, route_res) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-mcp/resources/route/mcp-gateway"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut plugins = route_res["spec"]["plugins"].as_array().unwrap().clone();
    plugins.insert(0, json!({ "name": "mcp-auth", "config": {} }));
    plugins.push(json!({
        "name": "mcp-guardrails",
        "config": {
            "require_approval_tools": [
                {
                    "tool": "github__drop_db",
                    "mode": "hold_wait",
                    "wait_timeout_secs": 1,
                    "allow_session_grant": true
                }
            ]
        }
    }));
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/resources/route/mcp-gateway"),
        Some(&admin),
        Some(&srv_etag),
        Some(json!({
            "spec": {
                "id": "mcp-gateway",
                "path_prefix": "/mcp",
                "upstream": "mcp-github",
                "plugins": plugins
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Publish Revision #1 -> verify redacted compiled_toml stays clean of plaintext secrets & forced defaults.
    let (st, _, rev1) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/revisions:publish"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*", "notes": "mcp rev 1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "rev1: {rev1}");
    let rev1_toml = rev1["compiled_toml"].as_str().unwrap();
    assert!(!rev1_toml.contains("ghp_live_secret_123"));
    assert!(!rev1_toml.contains("mcp.agent_acls"));
    assert!(!rev1_toml.contains("/cp/v1/mcp/approvals"));

    // 3. Boot REAL GatewayServer with `register_mcp_plugins` + `cp_provider.http_client()` wired!
    let synced_tables = Arc::new(SyncedTableRegistry::new());
    let cp_cfg = ControlPlaneClientConfig {
        base_url: base_url.clone(),
        cluster: "prod-mcp".to_owned(),
        token: bootstrap_token,
        node_name: Some("mcp-node-1".to_owned()),
        labels: BTreeMap::from([("ring".to_owned(), "stable".to_owned())]),
        public_key_b64: Some(store.signer().public_key_b64().to_owned()),
        heartbeat_interval: Duration::from_millis(100),
        namespaces: vec![
            "mcp.agent_acls".to_owned(),
            "mcp.approvals".to_owned(),
            "mcp.kill_switch".to_owned(),
        ],
        ..ControlPlaneClientConfig::default()
    };
    let cp_provider =
        Arc::new(ControlPlaneConfigProvider::new(cp_cfg, Arc::clone(&synced_tables)).unwrap());
    cp_provider.bootstrap().await.unwrap();
    assert_eq!(cp_provider.active_revision(), 1);
    let node_id = cp_provider.node_id().unwrap();

    // Verify delivered TOML injected Channel 2/3 defaults and Vault secrets!
    let delivered_loaded = cp_provider.load().unwrap();
    let gw_plugins = &delivered_loaded.config.routes[0].plugins;
    assert_eq!(gw_plugins[0].config["sync_namespace"], "mcp.agent_acls");
    assert_eq!(
        gw_plugins[0].config["kill_switch_namespace"],
        "mcp.kill_switch"
    );
    assert_eq!(
        gw_plugins[1].config["catalog_endpoint"],
        "/cp/v1/nodes/{node_id}/mcp-catalog"
    );
    assert_eq!(
        gw_plugins[1].config["servers"]["github"]["auth"]["api_key"],
        "ghp_live_secret_123"
    );
    assert_eq!(gw_plugins[2].config["sync_namespace"], "mcp.agent_acls");
    assert_eq!(gw_plugins[2].config["approvals_namespace"], "mcp.approvals");
    assert_eq!(
        gw_plugins[2].config["kill_switch_namespace"],
        "mcp.kill_switch"
    );
    assert_eq!(
        gw_plugins[2].config["approval_endpoint"],
        "/cp/v1/mcp/approvals"
    );
    assert_eq!(gw_plugins[2].config["console_managed"], true);

    let mut plugin_reg = PluginRegistry::new();
    register_builtin_plugins(&mut plugin_reg, Arc::new(PrometheusMetrics::new()));
    register_mcp_plugins(&mut plugin_reg, Arc::new(McpMetrics::new()));
    let runtime = Arc::new(
        RuntimeRegistry::new()
            .with_synced_tables(Arc::clone(&synced_tables))
            .with_http_client(cp_provider.http_client()),
    );
    let compiler = Arc::new(SnapshotCompiler::new(Arc::new(plugin_reg), runtime));
    let initial_bundle = compiler.compile(&delivered_loaded).unwrap();
    let gw_handle = GatewayServer::new(initial_bundle.snapshot)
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

    // 4. Live CatalogReporter discovery -> `GET .../mcp/catalog` + manual risk tagging + hash dedup.
    let cat_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let catalog_items: Vec<Value>;
    loop {
        let (st, _, cat) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/catalog"),
            Some(&admin),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let arr = cat.as_array().cloned().unwrap_or_default();
        if arr.len() >= 7 {
            catalog_items = arr;
            break;
        }
        assert!(
            tokio::time::Instant::now() < cat_deadline,
            "timed out waiting for CatalogReporter discovery, got: {arr:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let delete_entry = catalog_items
        .iter()
        .find(|e| e["namespaced_name"] == "github__delete_repo")
        .expect("discovered delete_repo");
    assert_eq!(delete_entry["risk_level"], "destructive");
    assert_eq!(delete_entry["ungoverned"], true);

    let create_entry = catalog_items
        .iter()
        .find(|e| e["namespaced_name"] == "github__create_issue")
        .expect("discovered create_issue");
    assert_eq!(create_entry["risk_level"], "write");

    let get_entry = catalog_items
        .iter()
        .find(|e| e["namespaced_name"] == "github__get_repo")
        .expect("discovered get_repo");
    assert_eq!(get_entry["risk_level"], "read_only");
    let get_entry_id = get_entry["id"].as_str().unwrap().to_owned();
    let get_entry_etag = get_entry["etag"].as_str().unwrap().to_owned();

    assert!(catalog_items.iter().any(|e| e["item_kind"] == "resource"));
    assert!(catalog_items.iter().any(|e| e["item_kind"] == "prompt"));

    // RBAC check on catalog risk update: Developer & Auditor -> 403.
    for tok in [developer, auditor] {
        let (st, _, _) = api_req(
            &http,
            http::Method::PUT,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/catalog/{get_entry_id}"),
            Some(tok),
            Some(&get_entry_etag),
            Some(json!({ "risk_level": "write" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // ETag 412 check on catalog risk update.
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/catalog/{get_entry_id}"),
        Some(&admin),
        Some("\"wrong\""),
        Some(json!({ "risk_level": "write" })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // Valid manual risk update -> `risk_source == "manual"`.
    let (st, _, updated_cat) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/catalog/{get_entry_id}"),
        Some(&admin),
        Some(&get_entry_etag),
        Some(json!({ "risk_level": "write" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "risk update: {updated_cat}");
    assert_eq!(updated_cat["risk_level"], "write");
    assert_eq!(updated_cat["risk_source"], "manual");

    // Verify hash-deduplication & manual risk preservation via direct store check / Channel 3 report.
    let cur_hash = updated_cat["last_catalog_hash"].as_str().unwrap();
    let dedup_res = store
        .ingest_node_mcp_catalog(
            &node_id,
            &store.get_cluster_by_slug("prod-mcp").await.unwrap().id,
            shunt_console_core::McpCatalogReportRequest {
                catalog_hash: cur_hash.to_owned(),
                servers: vec![],
            },
        )
        .await
        .unwrap();
    assert!(dedup_res.deduplicated);
    assert_eq!(dedup_res.updated_entries, 0);

    // Re-ingest with a new hash and verify manual risk override survives!
    let re_ingest = store
        .ingest_node_mcp_catalog(
            &node_id,
            &store.get_cluster_by_slug("prod-mcp").await.unwrap().id,
            shunt_console_core::McpCatalogReportRequest {
                catalog_hash: "sha256:new_hash_0001".to_owned(),
                servers: vec![shunt_console_core::McpCatalogReportServer {
                    server: "github".to_owned(),
                    tools: vec![json!({ "name": "get_repo", "description": "Read repo" })],
                    resources: vec![],
                    prompts: vec![],
                }],
            },
        )
        .await
        .unwrap();
    assert!(!re_ingest.deduplicated);
    let (_, _, cat_after) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/catalog?server=github"),
        Some(&admin),
        None,
        None,
    )
    .await;
    let get_after = cat_after
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["namespaced_name"] == "github__get_repo")
        .unwrap();
    assert_eq!(get_after["risk_level"], "write");
    assert_eq!(get_after["risk_source"], "manual");

    // 5. RBAC & Agent ACL CRUD (`mcp.agent_acls`), live `tools/list` filtering, & `policy:test` parity.
    for tok in [developer, auditor] {
        let (st, _, _) = api_req(
            &http,
            http::Method::PUT,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/agents/ci-bot"),
            Some(tok),
            None,
            Some(json!({ "name": "CI Bot" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // TeamLead is allowed to manage Agent ACLs!
    let (st, hdrs, agent_res) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/agents/ci-bot"),
        Some(team_lead),
        None,
        Some(json!({
            "name": "CI Bot",
            "mint_api_key": true,
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "denied_tools": ["github__delete_repo"],
            "hidden_tools": ["github__secret_*"],
            "require_approval_tools": [
                {
                    "tool": "github__create_issue",
                    "mode": "async",
                    "approver_roles": ["ClusterOperator"],
                    "allow_session_grant": true
                },
                {
                    "tool": "github__drop_db",
                    "mode": "hold_wait",
                    "wait_timeout_secs": 3,
                    "allow_session_grant": true
                }
            ],
            "tool_arg_rules": {
                "github__create_issue": {
                    "required_args": ["repo", "title"],
                    "forbidden_args": ["admin_override"],
                    "allow_patterns": { "repo": "^acme/[a-z0-9-]+$" }
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "upsert agent: {agent_res}");
    let agent_key = agent_res["plaintext_key"].as_str().unwrap().to_owned();
    let agent_etag = hdrs.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
    let agent_seq = agent_res["target_seq"].as_u64().unwrap();
    assert!(agent_key.starts_with("shunt_mcp_"));

    // Verify GET never leaks plaintext_key or current_key_hash.
    let (st, _, fetched_agent) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/agents/ci-bot"),
        Some(auditor),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!fetched_agent.to_string().contains(&agent_key));
    assert!(fetched_agent["auth_config"].get("hashes").is_none());

    // ETag 412 check on Agent ACL update.
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/agents/ci-bot"),
        Some(team_lead),
        Some("\"stale\""),
        Some(json!({ "name": "CI Bot 2" })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);
    let _ = agent_etag;

    // Wait for Channel 2 `mcp.agent_acls` convergence.
    wait_for_table_seq(&synced_tables, "mcp.agent_acls", agent_seq).await;

    // Initialize MCP session & test `tools/list` filtering.
    let (st, init_hdrs, init_body) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        None,
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-agent", "version": "1.0" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "initialize: {init_body}");
    let sess_a = init_hdrs
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (st, _, list_body) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[],
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "tools/list: {list_body}");
    let visible_names: Vec<&str> = list_body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(visible_names.contains(&"github__get_repo"));
    assert!(visible_names.contains(&"github__create_issue"));
    assert!(!visible_names.contains(&"github__delete_repo"));
    assert!(!visible_names.contains(&"github__secret_scan"));

    // Verify `POST .../mcp/policy:test` parity.
    for (tool, args, expected_decision, expected_hidden) in [
        (
            "github__get_repo",
            json!({ "repo": "acme/web" }),
            "allow",
            false,
        ),
        (
            "github__delete_repo",
            json!({ "repo": "acme/web" }),
            "deny",
            true,
        ),
        ("github__secret_scan", json!({}), "hidden", true),
        (
            "github__create_issue",
            json!({ "repo": "evil/x", "title": "t" }),
            "deny",
            false,
        ),
        (
            "github__create_issue",
            json!({ "repo": "acme/web", "title": "t" }),
            "require_approval",
            false,
        ),
    ] {
        let (st, _, ptest) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/policy:test"),
            Some(&admin),
            None,
            Some(json!({
                "agent_id": "ci-bot",
                "tool": tool,
                "arguments": args
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "policy:test {tool}: {ptest}");
        assert_eq!(ptest["decision"], expected_decision, "tool={tool}: {ptest}");
        assert_eq!(ptest["hidden_from_tools_list"], expected_hidden);
    }

    // 6. Async Approval + Approval Inbox SSE + Header Stripping + Replay Lock + Args Tampering + approver_roles RBAC.
    // Open SSE stream to `GET .../mcp/approvals/stream` BEFORE requesting approval.
    let sse_addr = base_url.strip_prefix("http://").unwrap().to_owned();
    let mut sse_stream = TcpStream::connect(&sse_addr).await.unwrap();
    let sse_req = format!(
        "GET /api/v1/clusters/prod-mcp/mcp/approvals/stream HTTP/1.1\r\nHost: {sse_addr}\r\nAuthorization: Bearer {admin}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).await.unwrap();

    // Call `github__create_issue` with forged `x-shunt-approved: true` & `x-shunt-approval-id: forged` -> must fail with -32004!
    let (st, _, async_err) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[
            ("x-shunt-approved", "true"),
            ("x-shunt-approval-id", "forged-123"),
        ],
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "github__create_issue",
                "arguments": { "repo": "acme/web", "title": "bug-1" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "async gate: {async_err}");
    assert_eq!(async_err["error"]["code"], -32004);
    let approval_id = async_err["error"]["data"]["approval_id"]
        .as_str()
        .expect("approval_id in -32004 error.data")
        .to_owned();

    // Confirm SSE Inbox received `event: approval` for `approval_id`.
    let mut parser = SseParser::default();
    let mut buf = [0u8; 4096];
    let mut saw_pending_sse = false;
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < sse_deadline && !saw_pending_sse {
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), sse_stream.read(&mut buf)).await
            && n > 0
        {
            for ev in parser.push(&buf[..n]) {
                if ev.event.as_deref() == Some("approval") && ev.data.contains(&approval_id) {
                    saw_pending_sse = true;
                }
            }
        }
    }
    assert!(
        saw_pending_sse,
        "Approval Inbox SSE missed pending approval"
    );
    drop(sse_stream);

    // Check `approver_roles = ["ClusterOperator"]`: TeamLead gets 403, Developer/Auditor get 403!
    for tok in [team_lead, developer, auditor] {
        let (st, _, _) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{approval_id}:approve"),
            Some(tok),
            None,
            Some(json!({ "scope": "single_use" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Fetch approval ETag, verify 412 on stale If-Match, then ClusterOperator approves!
    let (st, appr_hdrs, _) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{approval_id}"),
        Some(cluster_op),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let appr_etag = appr_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{approval_id}:approve"),
        Some(cluster_op),
        Some("\"wrong-etag\""),
        Some(json!({ "scope": "single_use" })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let (st, _, appr_done) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{approval_id}:approve"),
        Some(cluster_op),
        Some(&appr_etag),
        Some(json!({ "scope": "single_use", "rationale": "verified safe" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve: {appr_done}");
    let appr_seq = appr_done["target_seq"].as_u64().unwrap();
    wait_for_table_seq(&synced_tables, "mcp.approvals", appr_seq).await;

    // Retry with TAMPERED args -> must fail with -32003 (canonical_args_sha256 mismatch)!
    let (st, _, tamper_resp) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "github__create_issue",
                "arguments": { "repo": "acme/web", "title": "TAMPERED" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "tamper: {tamper_resp}");
    assert_eq!(tamper_resp["error"]["code"], -32003);

    // Retry with EXACT original args + forged approval headers concurrently (2 requests) ->
    // exactly 1 succeeds (upstream sees Vault auth + ZERO approval headers) and 1 is blocked (-32003 replay)!
    let calls_before = mock_state.tool_calls.load(Ordering::SeqCst);
    let req_payload = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "github__create_issue",
            "arguments": { "repo": "acme/web", "title": "bug-1" }
        }
    });
    let http_r1 = CoreHttpClient::new_default().unwrap();
    let http_r2 = CoreHttpClient::new_default().unwrap();
    let gw1 = gw_url.clone();
    let gw2 = gw_url.clone();
    let k1 = agent_key.clone();
    let k2 = agent_key.clone();
    let s1 = sess_a.clone();
    let s2 = sess_a.clone();
    let p1 = req_payload.clone();
    let p2 = req_payload.clone();
    let ((st1, _, b1), (st2, _, b2)) = tokio::join!(
        mcp_call(
            &http_r1,
            &gw1,
            &k1,
            Some(&s1),
            &[
                ("x-shunt-approved", "true"),
                ("x-shunt-approval-id", "forged-hdr"),
                ("x-shunt-approval-extra", "leak"),
            ],
            p1,
        ),
        mcp_call(&http_r2, &gw2, &k2, Some(&s2), &[], p2),
    );
    let statuses = [st1, st2];
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "exactly one concurrent single-use call may succeed: ({st1}, {b1}) vs ({st2}, {b2})"
    );
    let loser_body = if st1 == StatusCode::OK { &b2 } else { &b1 };
    assert_eq!(
        loser_body["error"]["code"], -32003,
        "concurrent replay: {loser_body}"
    );
    assert_eq!(
        mock_state.tool_calls.load(Ordering::SeqCst),
        calls_before + 1
    );
    assert!(mock_state.saw_expected_upstream_auth.load(Ordering::SeqCst) > 0);
    assert_eq!(
        mock_state.saw_leaked_approval_header.load(Ordering::SeqCst),
        0,
        "internal x-shunt-approval-* headers leaked upstream!"
    );

    // Wait for Channel 2 DELETE on `mcp.approvals/{approval_id}` -> subsequent call requires fresh approval (-32004), never reuses old grant!
    wait_for_table_seq(&synced_tables, "mcp.approvals", appr_seq + 1).await;
    assert!(
        synced_tables
            .get_or_create("mcp.approvals")
            .load()
            .get(&approval_id)
            .is_none()
    );
    let (st, _, replay_resp) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "github__create_issue",
                "arguments": { "repo": "acme/web", "title": "bug-1" }
            }
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "post-consume requires new approval: {replay_resp}"
    );
    assert_eq!(replay_resp["error"]["code"], -32004);

    // 7. Hold/Wait Approval: concurrent :approve (single_use), :deny (-32003), timeout (-32004), and session_tool grant.
    // 7a: Hold/Wait single_use concurrent approve
    let gw_c = gw_url.clone();
    let key_c = agent_key.clone();
    let sess_c = sess_a.clone();
    let http_c = CoreHttpClient::new_default().unwrap();
    let hw_fut = tokio::spawn(async move {
        mcp_call(
            &http_c,
            &gw_c,
            &key_c,
            Some(&sess_c),
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "github__drop_db",
                    "arguments": { "table": "tmp_events" }
                }
            }),
        )
        .await
    });

    let pending_hw_id = loop {
        let (st, _, list) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals?status=pending"),
            Some(team_lead),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if let Some(item) = list
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["tool_name"] == "github__drop_db")
        {
            break item["id"].as_str().unwrap().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    tokio::time::sleep(Duration::from_millis(120)).await;
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{pending_hw_id}:approve"),
        Some(team_lead),
        None,
        Some(json!({ "scope": "single_use" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (hw_st, _, hw_body) = hw_fut.await.unwrap();
    assert_eq!(hw_st, StatusCode::OK, "hold_wait approve: {hw_body}");
    assert_eq!(hw_body["result"]["content"][0]["text"], "executed:drop_db");

    // Verify Hold/Wait single_use was consumed atomically (re-calling /consume returns 409 Conflict).
    let consume_err = store
        .consume_mcp_approval(
            &store.get_cluster_by_slug("prod-mcp").await.unwrap().id,
            &node_id,
            &pending_hw_id,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        consume_err,
        shunt_console_core::ConsoleError::Conflict(_)
    ));

    // 7b: Hold/Wait deny -> -32003
    let gw_c = gw_url.clone();
    let key_c = agent_key.clone();
    let sess_c = sess_a.clone();
    let http_c = CoreHttpClient::new_default().unwrap();
    let deny_fut = tokio::spawn(async move {
        mcp_call(
            &http_c,
            &gw_c,
            &key_c,
            Some(&sess_c),
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "github__drop_db",
                    "arguments": { "table": "prod_users" }
                }
            }),
        )
        .await
    });
    let pending_deny_id = loop {
        let (_, _, list) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals?status=pending"),
            Some(team_lead),
            None,
            None,
        )
        .await;
        if let Some(item) = list
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["tool_name"] == "github__drop_db")
        {
            break item["id"].as_str().unwrap().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{pending_deny_id}:deny"),
        Some(team_lead),
        None,
        Some(json!({ "rationale": "prod table protected" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (deny_st, _, deny_body) = deny_fut.await.unwrap();
    assert_eq!(deny_st, StatusCode::FORBIDDEN);
    assert_eq!(deny_body["error"]["code"], -32003);

    // 7c: Hold/Wait timeout -> -32004 (set wait_timeout_secs = 1 on github__drop_db)
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/agents/ci-bot"),
        Some(team_lead),
        None,
        Some(json!({
            "require_approval_tools": [
                {
                    "tool": "github__create_issue",
                    "mode": "async",
                    "approver_roles": ["ClusterOperator"],
                    "allow_session_grant": true
                },
                {
                    "tool": "github__drop_db",
                    "mode": "hold_wait",
                    "wait_timeout_secs": 1,
                    "allow_session_grant": true
                }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    wait_for_table_seq(&synced_tables, "mcp.agent_acls", agent_seq + 1).await;

    let (to_st, _, to_body) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "github__drop_db",
                "arguments": { "table": "timeout_tbl" }
            }
        }),
    )
    .await;
    assert_eq!(to_st, StatusCode::FORBIDDEN, "hold_wait timeout: {to_body}");
    assert_eq!(to_body["error"]["code"], -32004);
    assert_eq!(to_body["error"]["data"]["status"], "timeout");

    // 7d: Hold/Wait `session_tool` grant -> works repeatedly in sess_a, fails in sess_b!
    let gw_c = gw_url.clone();
    let key_c = agent_key.clone();
    let sess_c = sess_a.clone();
    let http_c = CoreHttpClient::new_default().unwrap();
    let st_fut = tokio::spawn(async move {
        mcp_call(
            &http_c,
            &gw_c,
            &key_c,
            Some(&sess_c),
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 23,
                "method": "tools/call",
                "params": {
                    "name": "github__drop_db",
                    "arguments": { "table": "scratch_1" }
                }
            }),
        )
        .await
    });
    let pending_sess_id = loop {
        let (_, _, list) = api_req(
            &http,
            http::Method::GET,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals?status=pending"),
            Some(team_lead),
            None,
            None,
        )
        .await;
        if let Some(item) = list
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["tool_name"] == "github__drop_db")
        {
            break item["id"].as_str().unwrap().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let (st, _, sess_appr) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/approvals/{pending_sess_id}:approve"),
        Some(team_lead),
        None,
        Some(json!({ "scope": "session_tool", "ttl_secs": 300 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "session_tool approve: {sess_appr}");
    let sess_seq = sess_appr["target_seq"].as_u64().unwrap();
    let (st, _, body) = st_fut.await.unwrap();
    assert_eq!(st, StatusCode::OK, "session_tool initial call: {body}");
    wait_for_table_seq(&synced_tables, "mcp.approvals", sess_seq).await;

    // Second call in same session with DIFFERENT args succeeds!
    let (st, _, body) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": {
                "name": "github__drop_db",
                "arguments": { "table": "scratch_2" }
            }
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "session_tool repeat in same session: {body}"
    );

    // Different session (sess_b) does NOT inherit sess_a's session_tool grant -> times out with -32004!
    let (_, init_b_hdrs, _) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        None,
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 25,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "b", "version": "1" } }
        }),
    )
    .await;
    let sess_b = init_b_hdrs
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let (st, _, diff_sess_body) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_b),
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 26,
            "method": "tools/call",
            "params": {
                "name": "github__drop_db",
                "arguments": { "table": "scratch_3" }
            }
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "different session blocked: {diff_sess_body}"
    );
    assert_eq!(diff_sess_body["error"]["code"], -32004);

    // 8. 4-scope `mcp.kill_switch` (`tool`, `server`, `session`, `principal`), `expires_at`, lift, incidents, & Channel 1 rollback invariance!
    for (scope, target, test_tool) in [
        ("tool", "github__get_repo", "github__get_repo"),
        ("server", "github", "github__get_repo"),
        ("session", sess_a.as_str(), "github__get_repo"),
        ("principal", "ci-bot", "github__get_repo"),
    ] {
        let (st, _, ks_res) = api_req(
            &http,
            http::Method::POST,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/kill-switch"),
            Some(team_lead),
            None,
            Some(json!({
                "scope": scope,
                "target": target,
                "reason": format!("test {scope} kill")
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CREATED,
            "create kill-switch {scope}: {ks_res}"
        );
        let ks_id = ks_res["rule"]["id"].as_str().unwrap().to_owned();
        let ks_seq = ks_res["target_seq"].as_u64().unwrap();
        wait_for_table_seq(&synced_tables, "mcp.kill_switch", ks_seq).await;

        let (st, _, blocked) = mcp_call(
            &http,
            &gw_url,
            &agent_key,
            Some(&sess_a),
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": { "name": test_tool, "arguments": { "repo": "acme/web" } }
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "kill-switch {scope} must block: {blocked}"
        );
        assert_eq!(blocked["error"]["code"], -32003);

        // Lift kill-switch -> access immediately restored!
        let (st, _, del_res) = api_req(
            &http,
            http::Method::DELETE,
            &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/kill-switch/{ks_id}"),
            Some(team_lead),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "delete kill-switch {scope}: {del_res}");
        let del_seq = del_res["target_seq"].as_u64().unwrap();
        wait_for_table_seq(&synced_tables, "mcp.kill_switch", del_seq).await;

        let (st, _, ok_after_lift) = mcp_call(
            &http,
            &gw_url,
            &agent_key,
            Some(&sess_a),
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": { "name": test_tool, "arguments": { "repo": "acme/web" } }
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "access restored after lift {scope}: {ok_after_lift}"
        );
    }

    // Verify expired kill-switch (`expires_at` in the past) + `reap_expired_mcp_state`.
    let past_epoch = chrono::Utc::now().timestamp() as u64 - 60;
    let (st, _, exp_ks) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/kill-switch"),
        Some(team_lead),
        None,
        Some(json!({
            "scope": "principal",
            "target": "ci-bot",
            "reason": "expired rule",
            "expires_at": past_epoch
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let exp_seq = exp_ks["target_seq"].as_u64().unwrap();
    wait_for_table_seq(&synced_tables, "mcp.kill_switch", exp_seq).await;
    let (st, _, ok_exp) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[],
        json!({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": { "name": "github__get_repo", "arguments": { "repo": "acme/web" } }
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "expired kill-switch must not block: {ok_exp}"
    );
    let reaped_cnt = store.reap_expired_mcp_state().await.unwrap();
    assert!(reaped_cnt >= 1);

    // Active Incidents feed: record -> mitigate via kill-switch -> resolve.
    let (st, _, inc) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/incidents"),
        Some(team_lead),
        None,
        Some(json!({
            "kind": "loop_breaker",
            "severity": "critical",
            "principal_id": "ci-bot",
            "session_id": sess_a,
            "server_name": "github",
            "tool_name": "github__create_issue",
            "detail": "5 identical calls in 10s"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create incident: {inc}");
    let inc_id = inc["id"].as_str().unwrap().to_owned();

    let (st, _, resolved_inc) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/mcp/incidents/{inc_id}:resolve"),
        Some(team_lead),
        None,
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "resolve incident: {resolved_inc}");
    assert_eq!(resolved_inc["status"], "resolved");

    // Verify Channel 1 rollback invariance leaves `mcp.agent_acls` & `mcp.kill_switch` untouched!
    let (st, _, rev2) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/revisions:publish"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*", "notes": "mcp rev 2" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(rev2["revision"], 2);

    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-mcp/revisions/1:rollback"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        synced_tables
            .get_or_create("mcp.agent_acls")
            .load()
            .get("ci-bot")
            .is_some(),
        "Channel 1 rollback must not disturb Channel 2 mcp.agent_acls"
    );

    // Verify tamper-evident `admin_audit_log` chain!
    let (st, _, verify) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/audit/admin:verify"),
        Some(auditor),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(verify["valid"], true, "audit chain verify: {verify}");

    // 9. Fail-Closed test: abort Console server -> gated tool call returns -32004 (even with forged x-shunt-approved: true)!
    sync_handle.stop();
    console_task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let calls_before_outage = mock_state.tool_calls.load(Ordering::SeqCst);
    let (st, _, fail_closed) = mcp_call(
        &http,
        &gw_url,
        &agent_key,
        Some(&sess_a),
        &[("x-shunt-approved", "true")],
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "github__create_issue",
                "arguments": { "repo": "acme/web", "title": "during-outage" }
            }
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "fail-closed: {fail_closed}"
    );
    assert_eq!(fail_closed["error"]["code"], -32004);
    assert_eq!(
        mock_state.tool_calls.load(Ordering::SeqCst),
        calls_before_outage,
        "gated tool must NEVER reach upstream when Console is unreachable"
    );

    mock_handle.abort();
}

async fn spawn_pooled_console_server() -> (
    tempfile::TempDir,
    String,
    Arc<ConsoleStore>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("console_api_pooled.db");
    let store = Arc::new(
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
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
    (dir, base_url, store, handle)
}

#[tokio::test]
async fn pooled_sqlite_policy_test_disabled_agent_and_agent_key_hashes_round_trip_e2e() {
    let (_dir, base_url, store, console_task) = spawn_pooled_console_server().await;
    let (mock_mcp_url, _mock_state, mock_handle) = spawn_mock_mcp_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "admin@mcp-reg.dev",
            "admin_name": "Admin",
            "admin_password": "password1234",
            "org_slug": "acme-reg",
            "org_name": "Acme Reg",
            "cluster_slug": "prod-reg",
            "cluster_name": "Prod Reg",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "bootstrap: {boot}");
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let cluster_id = boot["cluster"]["id"].as_str().unwrap().to_owned();
    let bootstrap_token = boot["bootstrap_token"]["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Configure server & MCP server so we can boot a real GatewayServer for dual-key auth verification.
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-reg/resources/server/default"),
        Some(&admin),
        None,
        Some(json!({ "spec": { "listen": "127.0.0.1:0", "drain_timeout_ms": 1000 } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/servers/github"),
        Some(&admin),
        None,
        Some(json!({
            "endpoints": [mock_mcp_url],
            "path": "/mcp"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Ensure mcp-auth + mcp-guardrails are attached on mcp-gateway.
    let mut route_res = store
        .get_topology_resource(
            &cluster_id,
            shunt_console_core::TopologyResourceKind::Route,
            "mcp-gateway",
        )
        .await
        .unwrap();
    let router_cfg = route_res.spec["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "mcp-router")
        .unwrap()
        .clone();
    route_res.spec["plugins"] = json!([
        {
            "name": "mcp-auth",
            "config": { "auth_kind": "api_key_sha256" }
        },
        router_cfg,
        {
            "name": "mcp-guardrails",
            "config": {}
        }
    ]);
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-reg/resources/route/mcp-gateway"),
        Some(&admin),
        Some(&route_res.etag),
        Some(json!({ "spec": route_res.spec, "sort_order": 0 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-reg/revisions:publish"),
        Some(&admin),
        None,
        Some(json!({ "ring_selector": "*", "notes": "reg rev 1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Finding 4: `policy:test` parity for `enabled: false` (stored agent + override + empty tool check).
    let (st, _, _) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/agents/disabled-bot"),
        Some(&admin),
        None,
        Some(json!({
            "name": "Disabled Bot",
            "enabled": false,
            "allowed_servers": ["github"],
            "allowed_tools": ["*"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, res_stored) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/policy:test"),
        Some(&admin),
        None,
        Some(json!({
            "agent_id": "disabled-bot",
            "tool": "github__get_repo",
            "arguments": { "repo": "acme/web" }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "policy:test stored disabled: {res_stored}"
    );
    assert_eq!(res_stored["decision"], "deny");
    assert_eq!(res_stored["hidden_from_tools_list"], true);
    assert_eq!(res_stored["findings"][0]["detector"], "tool_policy");
    assert_eq!(res_stored["findings"][0]["action"], "block");

    let (st, _, res_override) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/policy:test"),
        Some(&admin),
        None,
        Some(json!({
            "tool": "github__get_repo",
            "arguments": {},
            "agent_acl_override": {
                "enabled": false,
                "allowed_servers": ["*"],
                "allowed_tools": ["*"]
            }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "policy:test override disabled: {res_override}"
    );
    assert_eq!(res_override["decision"], "deny");
    assert_eq!(res_override["hidden_from_tools_list"], true);
    assert_eq!(res_override["findings"][0]["action"], "block");

    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/policy:test"),
        Some(&admin),
        None,
        Some(json!({
            "agent_id": "disabled-bot",
            "tool": "   ",
            "arguments": {}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Finding 5: `PUT /mcp/agents/{agent_id}` round-tripping `GET` `auth_config` preserves
    // secondary `key_hashes` and strips synthetic `"hash_count"`.
    let k1 = "shunt_mcp_primary_key_0001";
    let k2 = "shunt_mcp_secondary_key_0002";
    let h1 = shunt_console_core::sha256_prefixed(k1.as_bytes());
    let h2 = shunt_console_core::sha256_prefixed(k2.as_bytes());

    let (st, _, created_agent) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/agents/dual-key-bot"),
        Some(&admin),
        None,
        Some(json!({
            "name": "Dual Key Bot",
            "auth_kind": "api_key_sha256",
            "mint_api_key": false,
            "key_hashes": [h1, h2],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__get_repo"],
            "allowed_methods": ["initialize", "tools/list", "tools/call"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create dual-key-bot: {created_agent}");

    let (st, hdrs, fetched_agent) = api_req(
        &http,
        http::Method::GET,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/agents/dual-key-bot"),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let agent_etag = hdrs.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
    assert_eq!(fetched_agent["auth_config"]["hash_count"], 2);
    assert!(fetched_agent["auth_config"].get("hashes").is_none());

    // Echo `auth_config` from `GET` back in `PUT` with `key_hashes` omitted.
    let (st, _, updated_agent) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-reg/mcp/agents/dual-key-bot"),
        Some(&admin),
        Some(&agent_etag),
        Some(json!({
            "name": "Dual Key Bot Updated",
            "auth_config": fetched_agent["auth_config"],
            "allowed_tools": ["github__get_repo", "github__create_issue"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "round-trip PUT: {updated_agent}");
    assert_eq!(updated_agent["agent"]["auth_config"]["hash_count"], 2);

    let (_, synced_acls) = store
        .get_namespace_full_sync(&cluster_id, "mcp.agent_acls")
        .await
        .unwrap();
    let synced_dual = &synced_acls["dual-key-bot"];
    assert!(
        synced_dual["auth"].get("hash_count").is_none(),
        "Channel 2 auth payload must not leak synthetic hash_count: {synced_dual}"
    );
    let synced_hashes = synced_dual["auth"]["hashes"].as_array().unwrap();
    assert_eq!(
        synced_hashes.len(),
        2,
        "both hashes preserved: {synced_dual}"
    );
    assert!(
        synced_hashes
            .iter()
            .any(|v| v.as_str() == Some(h1.as_str()))
    );
    assert!(
        synced_hashes
            .iter()
            .any(|v| v.as_str() == Some(h2.as_str()))
    );

    // Boot live GatewayServer and verify BOTH k1 and k2 authenticate cleanly!
    let synced_tables = Arc::new(SyncedTableRegistry::new());
    let cp_cfg = ControlPlaneClientConfig {
        base_url: base_url.clone(),
        cluster: "prod-reg".to_owned(),
        token: bootstrap_token,
        node_name: Some("reg-node-1".to_owned()),
        labels: BTreeMap::from([("ring".to_owned(), "stable".to_owned())]),
        public_key_b64: Some(store.signer().public_key_b64().to_owned()),
        heartbeat_interval: Duration::from_millis(100),
        namespaces: vec![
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
    register_mcp_plugins(&mut plugin_reg, Arc::new(McpMetrics::new()));
    let runtime = Arc::new(
        RuntimeRegistry::new()
            .with_synced_tables(Arc::clone(&synced_tables))
            .with_http_client(cp_provider.http_client()),
    );
    let compiler = Arc::new(SnapshotCompiler::new(Arc::new(plugin_reg), runtime));
    let bundle = compiler.compile(&cp_provider.load().unwrap()).unwrap();
    let gw_handle = GatewayServer::new(bundle.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gw_url = format!("http://{}", gw_handle.local_addr());
    let controller = Arc::new(ReloadController::new(
        cp_provider.clone(),
        compiler,
        gw_handle.reloader(),
        bundle.inspect,
    ));
    let sync_handle =
        start_control_plane_sync(Arc::clone(&cp_provider), Arc::clone(&controller), None);
    let target_seq = updated_agent["target_seq"].as_u64().unwrap();
    wait_for_table_seq(&synced_tables, "mcp.agent_acls", target_seq).await;

    for (idx, key) in [k1, k2].into_iter().enumerate() {
        let (st, _, resp) = mcp_call(
            &http,
            &gw_url,
            key,
            None,
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "reg-test", "version": "1.0" }
                }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "key #{idx} auth failed: {resp}");
    }

    sync_handle.stop();
    console_task.abort();
    mock_handle.abort();
}

#[tokio::test]
async fn pooled_sqlite_mcp_server_if_match_atomicity_kill_switch_incident_if_match_and_404_e2e() {
    let (_dir, base_url, store, console_task) = spawn_pooled_console_server().await;
    let http = CoreHttpClient::new_default().unwrap();

    let (st, _, boot) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/setup/bootstrap"),
        None,
        None,
        Some(json!({
            "admin_email": "admin@atom.dev",
            "admin_name": "Admin",
            "admin_password": "password1234",
            "org_slug": "acme-atom",
            "org_name": "Acme Atom",
            "cluster_slug": "prod-atom",
            "cluster_name": "Prod Atom",
            "auto_publish": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "bootstrap: {boot}");
    let admin = boot["session_token"].as_str().unwrap().to_owned();
    let org_id = boot["organization"]["id"].as_str().unwrap().to_owned();
    let cluster_id = boot["cluster"]["id"].as_str().unwrap().to_owned();

    // Create initial MCP server `github` -> capture `ETag`.
    let (st, hdrs, created_srv) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/servers/github"),
        Some(&admin),
        None,
        Some(json!({
            "endpoints": ["http://127.0.0.1:9001"],
            "path": "/mcp"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create github server: {created_srv}");
    let srv_etag_1 = hdrs.get(header::ETAG).unwrap().to_str().unwrap().to_owned();

    let audit_before = store.list_admin_audit(500).await.unwrap().len();
    let secrets_before = store.list_secrets(&org_id).await.unwrap().len();

    // Area 1a: Stale `If-Match` PUT with new `endpoints` + inline secret must fail 412 with ZERO side-effects.
    let (st, _, err_412) = api_req(
        &http,
        http::Method::PUT,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/servers/github"),
        Some(&admin),
        Some("\"stale-etag\""),
        Some(json!({
            "endpoints": ["http://127.0.0.1:9999"],
            "path": "/mcp",
            "auth": { "type": "bearer", "api_key": "leaked_inline_secret_stale" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED, "stale PUT: {err_412}");
    let up = store
        .get_topology_resource(
            &cluster_id,
            shunt_console_core::TopologyResourceKind::Upstream,
            "mcp-github",
        )
        .await
        .unwrap();
    assert_eq!(up.spec["endpoints"], json!(["http://127.0.0.1:9001"]));
    assert_eq!(
        store.list_secrets(&org_id).await.unwrap().len(),
        secrets_before
    );
    assert_eq!(
        store.list_admin_audit(500).await.unwrap().len(),
        audit_before
    );

    // Area 1b: 2 concurrent `PUT`s with identical `If-Match: srv_etag_1` -> strictly one 200 and one 412,
    // and upstream endpoints + extracted secret strictly match the 200 winner.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let fut_a = {
        let base_url = base_url.clone();
        let admin = admin.clone();
        let etag = srv_etag_1.clone();
        let b = Arc::clone(&barrier);
        tokio::spawn(async move {
            let client = CoreHttpClient::new_default().unwrap();
            b.wait().await;
            api_req(
                &client,
                http::Method::PUT,
                &format!("{base_url}/api/v1/clusters/prod-atom/mcp/servers/github"),
                Some(&admin),
                Some(&etag),
                Some(json!({
                    "endpoints": ["http://127.0.0.1:9002"],
                    "path": "/mcp",
                    "auth": { "type": "bearer", "api_key": "winner_secret_a" }
                })),
            )
            .await
        })
    };
    let fut_b = {
        let base_url = base_url.clone();
        let admin = admin.clone();
        let etag = srv_etag_1.clone();
        let b = Arc::clone(&barrier);
        tokio::spawn(async move {
            let client = CoreHttpClient::new_default().unwrap();
            b.wait().await;
            api_req(
                &client,
                http::Method::PUT,
                &format!("{base_url}/api/v1/clusters/prod-atom/mcp/servers/github"),
                Some(&admin),
                Some(&etag),
                Some(json!({
                    "endpoints": ["http://127.0.0.1:9003"],
                    "path": "/mcp",
                    "auth": { "type": "bearer", "api_key": "winner_secret_b" }
                })),
            )
            .await
        })
    };

    let (res_a, res_b) = tokio::join!(fut_a, fut_b);
    let (st_a, _, _) = res_a.unwrap();
    let (st_b, _, _) = res_b.unwrap();
    let (winner_ep, winner_sec) = match (st_a, st_b) {
        (StatusCode::OK, StatusCode::PRECONDITION_FAILED) => {
            ("http://127.0.0.1:9002", "winner_secret_a")
        }
        (StatusCode::PRECONDITION_FAILED, StatusCode::OK) => {
            ("http://127.0.0.1:9003", "winner_secret_b")
        }
        other => panic!("expected one 200 and one 412, got {other:?}"),
    };

    let up_after = store
        .get_topology_resource(
            &cluster_id,
            shunt_console_core::TopologyResourceKind::Upstream,
            "mcp-github",
        )
        .await
        .unwrap();
    assert_eq!(up_after.spec["endpoints"], json!([winner_ep]));
    let secrets_after = store.list_secrets(&org_id).await.unwrap();
    assert_eq!(secrets_after.len(), 1);
    let resolved_sec = store
        .resolve_secret_for_cluster(&org_id, &cluster_id, &secrets_after[0].slug)
        .await
        .unwrap();
    assert_eq!(resolved_sec, winner_sec);

    // Minor Note 2 (Kill-switch delete `If-Match` `412`):
    let (st, ks_hdrs, ks_created) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/kill-switch"),
        Some(&admin),
        None,
        Some(json!({
            "scope": "tool",
            "target": "github__drop_db",
            "reason": "test"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ks_id = ks_created["rule"]["id"].as_str().unwrap().to_owned();
    let ks_etag = ks_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = api_req(
        &http,
        http::Method::DELETE,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/kill-switch/{ks_id}"),
        Some(&admin),
        Some("\"wrong-ks\""),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let (st, _, _) = api_req(
        &http,
        http::Method::DELETE,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/kill-switch?id={ks_id}"),
        Some(&admin),
        Some("\"wrong-ks\""),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let (st, _, _) = api_req(
        &http,
        http::Method::DELETE,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/kill-switch/{ks_id}"),
        Some(&admin),
        Some(&ks_etag),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Minor Notes 2 & 3 (Incident `404` when `:action` omitted + `:resolve` `If-Match` `412`):
    let (st, inc_hdrs, inc_created) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/incidents"),
        Some(&admin),
        None,
        Some(json!({
            "kind": "loop_breaker",
            "severity": "high",
            "detail": "burst"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let inc_id = inc_created["id"].as_str().unwrap().to_owned();
    let inc_etag = inc_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (st, no_action_hdrs, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/incidents/{inc_id}"),
        Some(&admin),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(no_action_hdrs.get(header::ALLOW).is_none());

    let (st, _, _) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/incidents/{inc_id}:resolve"),
        Some(&admin),
        Some("\"wrong-inc\""),
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let (st, _, resolved) = api_req(
        &http,
        http::Method::POST,
        &format!("{base_url}/api/v1/clusters/prod-atom/mcp/incidents/{inc_id}:resolve"),
        Some(&admin),
        Some(&inc_etag),
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resolved["status"], "resolved");

    console_task.abort();
}
