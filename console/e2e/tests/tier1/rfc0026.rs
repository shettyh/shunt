use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};
use shunt_console_e2e::client::{ConsoleClient, McpClient, McpRpcResponse};
use shunt_console_e2e::fixtures::{canonical_args_sha256, count_table_rows, sha256_prefixed};
use shunt_console_e2e::harness::{BootstrappedCluster, ShuntNodeOpts, poll_until};
use shunt_console_e2e::mocks::{McpMockConfig, McpMockServer};

fn mcp_governed_toml(
    mcp_github_url: &str,
    extra_upstreams_toml: &str,
    extra_servers_toml: &str,
    extra_guardrails_toml: &str,
    loop_breaker_toml: &str,
) -> String {
    format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "mcp_github"
endpoints = ["{mcp_github_url}"]
{extra_upstreams_toml}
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
endpoint = "{mcp_github_url}/mcp"
path = "/mcp"
{extra_servers_toml}
[[routes.plugins]]
name = "mcp-guardrails"
[routes.plugins.config]
sync_namespace = "mcp.agent_acls"
approvals_namespace = "mcp.approvals"
kill_switch_namespace = "mcp.kill_switch"
console_managed = true
{extra_guardrails_toml}
[[routes.plugins]]
name = "mcp-rate-limit"
[routes.plugins.config]
{loop_breaker_toml}
[[routes.plugins]]
name = "mcp-telemetry"
[routes.plugins.config]
log_calls = true
inspect_tool_errors = true
"#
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
        .expect("create api token");
    resp.assert_status(StatusCode::CREATED);
    resp.value()["plaintext_token"]
        .as_str()
        .expect("plaintext_token")
        .to_owned()
}

async fn upsert_agent_acl(
    client: &ConsoleClient,
    cluster: &str,
    agent_id: &str,
    body: Value,
) -> Value {
    let resp = client
        .put_json(
            &format!("/api/v1/clusters/{cluster}/mcp/agents/{agent_id}"),
            &body,
        )
        .await
        .expect("upsert agent acl");
    assert!(
        resp.status == StatusCode::OK || resp.status == StatusCode::CREATED,
        "expected 200/201 for agent upsert, got {}: {}",
        resp.status,
        resp.text()
    );
    resp.value()
}

async fn wait_for_mcp_ready(proxy_url: &str, agent_token: &str) -> McpClient {
    poll_until(Duration::from_secs(12), || async {
        let mut client = McpClient::new(format!("{proxy_url}/mcp")).with_bearer(agent_token);
        match client.initialize().await {
            Ok(resp) if resp.is_ok() => Some(client),
            _ => None,
        }
    })
    .await
}

fn extract_echo_json(resp: &McpRpcResponse) -> Value {
    let text = resp
        .result()
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .expect("MCP mock echo text content");
    serde_json::from_str(text).expect("parse MCP mock echo JSON")
}

fn extract_catalog_tools(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    if let Some(arr) = val.get("tools").and_then(Value::as_array) {
        return arr.clone();
    }
    if let Some(arr) = val.get("entries").and_then(Value::as_array) {
        return arr.clone();
    }
    if let Some(arr) = val.get("items").and_then(Value::as_array) {
        return arr.clone();
    }
    Vec::new()
}

fn find_catalog_tool<'a>(entries: &'a [Value], server: &str, tool: &str) -> Option<&'a Value> {
    let namespaced = format!("{server}__{tool}");
    entries.iter().find(|item| {
        let name = item
            .get("item_name")
            .or_else(|| item.get("namespaced_name"))
            .or_else(|| item.get("name"))
            .or_else(|| item.get("tool_name"))
            .or_else(|| item.get("tool"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let srv = item
            .get("server_name")
            .or_else(|| item.get("server"))
            .or_else(|| item.get("server_slug"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        name == namespaced || (name == tool && (srv.is_empty() || srv == server))
    })
}

fn extract_items(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    for key in ["items", "approvals", "rules", "events", "incidents"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            return arr.clone();
        }
    }
    Vec::new()
}

// =============================================================================
// Feature #12: MCP Server Registry & Node Live Catalog Discovery (5 Tier 1)
// =============================================================================

#[tokio::test]
async fn t1_f12_mcp_server_registry_crud_and_etag() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let cluster = BootstrappedCluster::start(None).await;

    let secret_plaintext = "ghp_super_secret_123";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/mcp-gh-tok",
            &json!({
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "vault",
                "value": secret_plaintext,
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let put1 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/servers/github",
            &json!({
                "endpoints": [mock.base_url()],
                "path": "/mcp",
                "auth": { "type": "bearer", "api_key": "secret:mcp-gh-tok" },
                "stateful": true,
                "resource_prefixes": ["github://"],
                "description": "GitHub MCP server",
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    assert!(
        put1.status == StatusCode::OK || put1.status == StatusCode::CREATED,
        "expected 200/201, got {}: {}",
        put1.status,
        put1.text()
    );
    let etag1 = put1.etag().expect("ETag header on MCP server upsert");

    let get1 = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/servers/github")
        .await
        .unwrap();
    get1.assert_status(StatusCode::OK);
    let get1_val = get1.value();
    assert_eq!(get1_val["config"]["auth"]["api_key"], "secret:mcp-gh-tok");
    assert_eq!(get1_val["config"]["stateful"], true);
    assert!(!get1.text().contains(secret_plaintext));
    assert_eq!(get1.etag().as_deref(), Some(etag1.as_str()));

    let put2 = cluster
        .client
        .put_json_if_match(
            "/api/v1/clusters/prod/mcp/servers/github",
            &etag1,
            &json!({
                "endpoints": [mock.base_url()],
                "path": "/mcp",
                "auth": { "type": "bearer", "api_key": "secret:mcp-gh-tok" },
                "stateful": false,
                "resource_prefixes": ["github://"],
                "description": "Updated GitHub MCP server",
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    put2.assert_status(StatusCode::OK);
    let etag2 = put2.etag().expect("updated ETag header");
    assert_ne!(etag1, etag2);

    cluster
        .client
        .delete_if_match("/api/v1/clusters/prod/mcp/servers/github", &etag2)
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    cluster
        .client
        .get("/api/v1/clusters/prod/mcp/servers/github")
        .await
        .unwrap()
        .assert_status(StatusCode::NOT_FOUND);

    let audit = cluster
        .client
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .value();
    let audit_text = audit.to_string();
    assert!(audit_text.contains("github"));
    assert!(!audit_text.contains(secret_plaintext));
}

#[tokio::test]
async fn t1_f12_live_node_catalog_discovery_and_catalog_browser_api() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-f12-discovery";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-discovery",
        json!({
            "name": "agent-discovery",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "allowed_resources": ["file:///docs/*"],
            "allowed_prompts": ["github__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mcp-catalog-node".to_owned());
    let node = cluster.spawn_node(opts).await;

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "mcp-catalog-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let tools_resp = mcp.tools_list().await.unwrap();
    assert!(tools_resp.is_ok());

    let catalog = poll_until(Duration::from_secs(12), || async {
        let resp = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/catalog")
            .await
            .ok()?;
        if resp.status != StatusCode::OK {
            return None;
        }
        let val = resp.value();
        let tools = extract_catalog_tools(&val);
        if find_catalog_tool(&tools, "github", "list_issues").is_some()
            && find_catalog_tool(&tools, "github", "delete_repo").is_some()
        {
            Some(val)
        } else {
            None
        }
    })
    .await;

    let tools = extract_catalog_tools(&catalog);
    let list_issues =
        find_catalog_tool(&tools, "github", "list_issues").expect("github__list_issues in catalog");
    assert!(list_issues.to_string().contains("\"repo\""));
    let catalog_text = catalog.to_string();
    assert!(catalog_text.contains("file:///docs/readme.md"));
    assert!(catalog_text.contains("triage"));

    assert!(
        count_table_rows(cluster.console.db_path(), "mcp_catalog_entries").unwrap() >= 2,
        "expected mcp_catalog_entries rows populated"
    );
}

#[tokio::test]
async fn t1_f12_channel3_catalog_sync_hash_dedup() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "cat-dedup-node",
                "shunt_version": "0.1.0",
                "labels": {},
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let reg_val = reg.value();
    let node_id = reg_val["node_id"].as_str().unwrap().to_owned();
    let node_token = reg_val["node_token"].as_str().unwrap().to_owned();
    let node_client = cluster.client.with_bearer(&node_token);

    let h1 = sha256_prefixed(b"catalog-v1");
    let v1_payload = json!({
        "catalog_hash": h1,
        "servers": [{
            "server": "github",
            "tools": [{
                "name": "list_issues",
                "description": "List issues",
                "inputSchema": { "type": "object", "properties": { "repo": { "type": "string" } } }
            }],
            "resources": [],
            "prompts": []
        }]
    });

    let post1 = node_client
        .post_json(&format!("/cp/v1/nodes/{node_id}/mcp-catalog"), &v1_payload)
        .await
        .unwrap();
    assert!(
        post1.status == StatusCode::OK || post1.status == StatusCode::NO_CONTENT,
        "expected 200/204, got {}: {}",
        post1.status,
        post1.text()
    );
    let count1 = count_table_rows(cluster.console.db_path(), "mcp_catalog_entries").unwrap();
    assert!(count1 >= 1);

    let post2 = node_client
        .post_json(&format!("/cp/v1/nodes/{node_id}/mcp-catalog"), &v1_payload)
        .await
        .unwrap();
    assert!(post2.status == StatusCode::OK || post2.status == StatusCode::NO_CONTENT);
    if !post2.body.is_empty()
        && let Ok(v) = serde_json::from_slice::<Value>(&post2.body)
        && let Some(dedup) = v.get("deduplicated").and_then(Value::as_bool)
    {
        assert!(dedup, "expected deduplicated=true on unchanged hash");
    }
    let count2 = count_table_rows(cluster.console.db_path(), "mcp_catalog_entries").unwrap();
    assert_eq!(count1, count2);

    let h2 = sha256_prefixed(b"catalog-v2");
    let v2_payload = json!({
        "catalog_hash": h2,
        "servers": [{
            "server": "github",
            "tools": [
                {
                    "name": "list_issues",
                    "description": "List issues",
                    "inputSchema": { "type": "object", "properties": { "repo": { "type": "string" } } }
                },
                {
                    "name": "create_issue",
                    "description": "Create issue",
                    "inputSchema": { "type": "object", "properties": { "repo": { "type": "string" }, "title": { "type": "string" } } }
                }
            ],
            "resources": [],
            "prompts": []
        }]
    });

    let post3 = node_client
        .post_json(&format!("/cp/v1/nodes/{node_id}/mcp-catalog"), &v2_payload)
        .await
        .unwrap();
    assert!(post3.status == StatusCode::OK || post3.status == StatusCode::NO_CONTENT);

    let cat = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/catalog")
        .await
        .unwrap();
    cat.assert_status(StatusCode::OK);
    let tools = extract_catalog_tools(&cat.value());
    assert!(find_catalog_tool(&tools, "github", "create_issue").is_some());
}

#[tokio::test]
async fn t1_f12_catalog_risk_tagging_heuristic_and_override() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "risk-tag-node",
                "shunt_version": "0.1.0",
                "labels": {},
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let reg_val = reg.value();
    let node_id = reg_val["node_id"].as_str().unwrap().to_owned();
    let node_token = reg_val["node_token"].as_str().unwrap().to_owned();

    let tool_names = [
        "get_user",
        "list_issues",
        "create_issue",
        "write_config",
        "delete_repo",
        "drop_table",
        "exec_shell",
        "transfer_funds",
    ];
    let tools: Vec<Value> = tool_names
        .iter()
        .map(|name| json!({ "name": name, "description": name, "inputSchema": { "type": "object" } }))
        .collect();

    cluster
        .client
        .with_bearer(&node_token)
        .post_json(
            &format!("/cp/v1/nodes/{node_id}/mcp-catalog"),
            &json!({
                "catalog_hash": sha256_prefixed(b"risk-catalog-v1"),
                "servers": [{
                    "server": "github",
                    "tools": tools,
                    "resources": [],
                    "prompts": [],
                }]
            }),
        )
        .await
        .unwrap();

    let cat = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/catalog")
        .await
        .unwrap();
    cat.assert_status(StatusCode::OK);
    let entries = extract_catalog_tools(&cat.value());

    let risk_of = |tool: &str| -> String {
        let entry = find_catalog_tool(&entries, "github", tool)
            .unwrap_or_else(|| panic!("missing tool {tool} in catalog: {entries:?}"));
        entry["risk_level"]
            .as_str()
            .expect("risk_level field")
            .to_owned()
    };

    assert_eq!(risk_of("get_user"), "read_only");
    assert_eq!(risk_of("list_issues"), "read_only");
    assert_eq!(risk_of("create_issue"), "write");
    assert_eq!(risk_of("write_config"), "write");
    assert_eq!(risk_of("delete_repo"), "destructive");
    assert_eq!(risk_of("drop_table"), "destructive");
    assert_eq!(risk_of("exec_shell"), "destructive");
    assert_eq!(risk_of("transfer_funds"), "destructive");

    let get_user_id = find_catalog_tool(&entries, "github", "get_user").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ovr = cluster
        .client
        .put_json(
            &format!("/api/v1/clusters/prod/mcp/catalog/{get_user_id}"),
            &json!({ "risk_level": "write" }),
        )
        .await
        .unwrap();
    ovr.assert_status(StatusCode::OK);

    let cat2 = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/catalog")
        .await
        .unwrap();
    cat2.assert_status(StatusCode::OK);
    let entries2 = extract_catalog_tools(&cat2.value());
    let updated = find_catalog_tool(&entries2, "github", "get_user").unwrap();
    let updated_risk = updated["risk_level"].as_str().unwrap();
    assert_eq!(updated_risk, "write");
}

#[tokio::test]
async fn t1_f12_stateful_upstream_mcp_server_registration_and_multiplexing() {
    let gh_mock = McpMockServer::start(McpMockConfig::default()).await;
    let pg_mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({
                "name": "query",
                "description": "Run read query",
                "inputSchema": { "type": "object", "properties": { "sql": { "type": "string" } } }
            }),
            json!({
                "name": "drop_table",
                "description": "Drop table",
                "inputSchema": { "type": "object", "properties": { "table": { "type": "string" } } }
            }),
        ],
        resources: vec![],
        prompts: vec![],
        stateful: true,
        session_id: "pg-sess-99".to_owned(),
        ..Default::default()
    })
    .await;

    let extra_upstreams = format!(
        r#"
[[upstreams]]
name = "mcp_postgres"
endpoints = ["{}"]
"#,
        pg_mock.base_url()
    );
    let extra_servers = format!(
        r#"
[routes.plugins.config.servers.postgres]
upstream = "mcp_postgres"
endpoint = "{}/mcp"
path = "/mcp"
stateful = true
"#,
        pg_mock.base_url()
    );
    let toml_cfg = mcp_governed_toml(
        &gh_mock.base_url(),
        &extra_upstreams,
        &extra_servers,
        "",
        "",
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-multiplex";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-mux",
        json!({
            "name": "agent-mux",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github", "postgres"],
            "allowed_tools": ["github__*", "postgres__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("mux-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "mux-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let listed = mcp.tools_list().await.unwrap();
    assert!(listed.is_ok());
    let tool_names: Vec<&str> = listed.result().unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"github__list_issues"));
    assert!(tool_names.contains(&"postgres__query"));

    let pg_call = mcp
        .tools_call("postgres__query", json!({ "sql": "SELECT 1" }))
        .await
        .unwrap();
    assert!(
        pg_call.is_ok(),
        "postgres__query failed: {:?}",
        pg_call.json
    );

    let gh_call = mcp
        .tools_call("github__list_issues", json!({ "repo": "acme/x" }))
        .await
        .unwrap();
    assert!(
        gh_call.is_ok(),
        "github__list_issues failed: {:?}",
        gh_call.json
    );

    let pg_reqs = pg_mock.requests();
    assert!(
        pg_reqs
            .iter()
            .any(|r| r.body.get("method").and_then(Value::as_str) == Some("initialize")),
        "expected upstream initialize on stateful postgres server"
    );
    let pg_tool_call = pg_reqs
        .iter()
        .find(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
        .expect("recorded postgres tools/call");
    assert_eq!(
        pg_tool_call
            .headers
            .get("mcp-session-id")
            .map(String::as_str),
        Some("pg-sess-99")
    );
}

// =============================================================================
// Feature #13: Agent ACL Matrix, Arg Rule Builder & tools/list Filter (5 Tier 1)
// =============================================================================

#[tokio::test]
async fn t1_f13_agent_acl_crud_and_channel2_sync_only_hashes_stored() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    for team in ["platform", "security"] {
        cluster
            .client
            .put_json(
                &format!("/api/v1/orgs/acme/teams/{team}"),
                &json!({ "name": team }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    }

    let raw_key = "sk-agent-ci-triage-secret";
    let key_hash = sha256_prefixed(raw_key.as_bytes());
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "ci-triage",
        json!({
            "name": "ci-triage",
            "team": "platform",
            "enabled": true,
            "key_hashes": [key_hash],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__list_*"],
        }),
    )
    .await;

    let get_agent = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/agents/ci-triage")
        .await
        .unwrap();
    get_agent.assert_status(StatusCode::OK);
    assert!(!get_agent.text().contains(raw_key));
    assert!(!get_agent.text().contains(&key_hash));
    assert_eq!(get_agent.value()["auth_config"]["hash_count"], 1);

    let state = cluster
        .client
        .get("/api/v1/clusters/prod/state/mcp.agent_acls")
        .await
        .unwrap();
    state.assert_status(StatusCode::OK);
    let state_text = state.text();
    assert!(state_text.contains("ci-triage"));
    assert!(state_text.contains(&key_hash));
    assert!(!state_text.contains(raw_key));

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("acl-crud-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "acl-crud-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), raw_key).await;
    let list_resp = mcp.tools_list().await.unwrap();
    assert!(list_resp.is_ok());

    upsert_agent_acl(
        &cluster.client,
        "prod",
        "ci-triage",
        json!({
            "name": "ci-triage",
            "team": "security",
            "enabled": true,
            "key_hashes": [key_hash],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__list_*"],
        }),
    )
    .await;

    cluster
        .client
        .delete("/api/v1/clusters/prod/mcp/agents/ci-triage")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let state_after = cluster
        .client
        .get("/api/v1/clusters/prod/state/mcp.agent_acls")
        .await
        .unwrap();
    state_after.assert_status(StatusCode::OK);
    let state_after_json = state_after.value();
    let items_after = state_after_json["items"]
        .as_array()
        .expect("items array in mcp.agent_acls state");
    assert!(
        !items_after.iter().any(|i| i["item_key"] == "ci-triage"),
        "deleted ci-triage must be absent from state items: {items_after:?}"
    );
}

#[tokio::test]
async fn t1_f13_least_privilege_tools_resources_prompts_list_filtering() {
    let gh_mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({ "name": "list_issues", "inputSchema": { "type": "object" } }),
            json!({ "name": "delete_repo", "inputSchema": { "type": "object" } }),
        ],
        resources: vec![json!({
            "uri": "file:///docs/readme.md",
            "name": "readme",
            "mimeType": "text/markdown"
        })],
        prompts: vec![json!({ "name": "triage", "description": "Triage" })],
        ..Default::default()
    })
    .await;
    let pg_mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({ "name": "query", "inputSchema": { "type": "object" } }),
            json!({ "name": "drop_table", "inputSchema": { "type": "object" } }),
        ],
        resources: vec![json!({
            "uri": "postgres://db/users",
            "name": "users",
            "mimeType": "application/json"
        })],
        prompts: vec![json!({ "name": "explain", "description": "Explain SQL" })],
        ..Default::default()
    })
    .await;

    let extra_upstreams = format!(
        r#"
[[upstreams]]
name = "mcp_postgres"
endpoints = ["{}"]
"#,
        pg_mock.base_url()
    );
    let extra_servers = format!(
        r#"
[routes.plugins.config.servers.postgres]
upstream = "mcp_postgres"
endpoint = "{}/mcp"
path = "/mcp"
"#,
        pg_mock.base_url()
    );
    let toml_cfg = mcp_governed_toml(
        &gh_mock.base_url(),
        &extra_upstreams,
        &extra_servers,
        "",
        "",
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-least-priv";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-ro",
        json!({
            "name": "agent-ro",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "denied_tools": ["*delete*"],
            "allowed_resources": ["file:///docs/*"],
            "allowed_prompts": ["github__triage"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("least-priv-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "least-priv-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;

    let tools = mcp.tools_list().await.unwrap();
    assert!(tools.is_ok());
    let tool_names: Vec<&str> = tools.result().unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tool_names, vec!["github__list_issues"]);

    let resources = mcp.resources_list().await.unwrap();
    assert!(resources.is_ok());
    let res_uris: Vec<&str> = resources.result().unwrap()["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    assert_eq!(res_uris, vec!["file:///docs/readme.md"]);

    let prompts = mcp.prompts_list().await.unwrap();
    assert!(prompts.is_ok());
    let prompt_names: Vec<&str> = prompts.result().unwrap()["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(prompt_names, vec!["github__triage"]);

    // Live Channel 2 update with zero topology reload: revoke all tools.
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-ro",
        json!({
            "name": "agent-ro",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": [],
            "denied_tools": ["*"],
            "allowed_resources": ["file:///docs/*"],
            "allowed_prompts": ["github__triage"],
        }),
    )
    .await;

    poll_until(Duration::from_secs(2), || {
        let mut c = mcp.clone();
        async move {
            let resp = c.tools_list().await.ok()?;
            let arr = resp.result()?.get("tools")?.as_array()?;
            if arr.is_empty() { Some(()) } else { None }
        }
    })
    .await;
}

#[tokio::test]
async fn t1_f13_tool_arg_rules_enforcement_on_live_data_plane() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![json!({
            "name": "create_issue",
            "description": "Create issue",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string" },
                    "title": { "type": "string" },
                    "admin_override": { "type": "boolean" }
                }
            }
        })],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-arg-rules";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "arg-bot",
        json!({
            "name": "arg-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__create_issue"],
            "tool_arg_rules": {
                "github__create_issue": {
                    "required_args": ["repo", "title"],
                    "forbidden_args": ["admin_override"],
                    "allow_patterns": { "repo": "^acme-org/[a-z0-9-]+$" },
                    "deny_patterns": { "title": "(?i)drop table" },
                    "max_arg_bytes": 256
                }
            }
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("arg-rules-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "arg-rules-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;

    let ok_call = mcp
        .tools_call(
            "github__create_issue",
            json!({ "repo": "acme-org/shunt", "title": "Safe title" }),
        )
        .await
        .unwrap();
    assert!(ok_call.is_ok(), "valid call rejected: {:?}", ok_call.json);

    let baseline_calls = mock
        .requests()
        .iter()
        .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
        .count();
    assert_eq!(baseline_calls, 1);

    let invalid_cases = [
        json!({ "repo": "acme-org/shunt" }),
        json!({ "repo": "acme-org/shunt", "title": "Ok", "admin_override": true }),
        json!({ "repo": "other/repo", "title": "Ok" }),
        json!({ "repo": "acme-org/shunt", "title": "DROP TABLE users" }),
        json!({ "repo": "acme-org/shunt", "title": "x".repeat(300) }),
    ];

    for bad_args in invalid_cases {
        let resp = mcp
            .tools_call("github__create_issue", bad_args.clone())
            .await
            .unwrap();
        assert!(
            !resp.is_ok(),
            "expected block for bad args {bad_args}, got {:?}",
            resp.json
        );
        let code = resp.error_code().expect("error code");
        assert!(
            code == -32030 || code == -32003,
            "expected -32030 or -32003, got {code}"
        );
    }

    let after_calls = mock
        .requests()
        .iter()
        .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
        .count();
    assert_eq!(after_calls, 1, "blocked calls must never reach upstream");
}

#[tokio::test]
async fn t1_f13_mcp_policy_test_clean_break_colon_endpoint() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({ "name": "list_issues", "inputSchema": { "type": "object" } }),
            json!({ "name": "create_issue", "inputSchema": { "type": "object" } }),
            json!({ "name": "delete_repo", "inputSchema": { "type": "object" } }),
        ],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-policy-test";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "policy-bot",
        json!({
            "name": "policy-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__list_*", "github__create_issue", "github__delete_repo"],
            "denied_tools": ["github__delete_repo"],
            "require_approval_tools": [{ "tool": "github__create_issue", "mode": "async" }],
            "tool_arg_rules": {
                "github__create_issue": {
                    "required_args": ["repo"],
                    "allow_patterns": { "repo": "^acme/.*" }
                }
            }
        }),
    )
    .await;

    let run_case = |tool: &'static str, args: Value| {
        let client = cluster.client.clone();
        async move {
            let resp = client
                .post_json(
                    "/api/v1/clusters/prod/mcp/policy:test",
                    &json!({
                        "agent_id": "policy-bot",
                        "tool": tool,
                        "arguments": args,
                    }),
                )
                .await
                .unwrap();
            resp.assert_status(StatusCode::OK);
            resp.value()
        }
    };

    let d_allow = run_case("github__list_issues", json!({})).await;
    assert_eq!(d_allow["decision"], "allow");

    let d_appr = run_case("github__create_issue", json!({ "repo": "acme/app" })).await;
    assert_eq!(d_appr["decision"], "require_approval");

    let d_arg_deny = run_case("github__create_issue", json!({ "repo": "bad/app" })).await;
    assert_eq!(d_arg_deny["decision"], "deny");

    let d_denied = run_case("github__delete_repo", json!({})).await;
    assert_eq!(d_denied["decision"], "deny");

    let d_hidden = run_case("postgres__query", json!({})).await;
    assert!(
        d_hidden["decision"] == "hidden"
            || (d_hidden["decision"] == "deny" && d_hidden["hidden_from_tools_list"] == true)
    );

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("policy-parity-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "policy-parity-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    assert!(
        mcp.tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );

    let appr_call = mcp
        .tools_call("github__create_issue", json!({ "repo": "acme/app" }))
        .await
        .unwrap();
    assert_eq!(appr_call.error_code(), Some(-32004));

    let deny_call = mcp
        .tools_call("github__delete_repo", json!({}))
        .await
        .unwrap();
    assert_eq!(deny_call.error_code(), Some(-32003));
}

#[tokio::test]
async fn t1_f13_agent_acl_rbac_team_lead_allowed_developer_forbidden() {
    let cluster = BootstrappedCluster::start(None).await;
    let tl_tok = create_role_token(&cluster, "tl-mcp", "team_lead").await;
    let dev_tok = create_role_token(&cluster, "dev-mcp", "developer").await;

    let tl_client = cluster.client.with_bearer(&tl_tok);
    let dev_client = cluster.client.with_bearer(&dev_tok);

    upsert_agent_acl(
        &tl_client,
        "prod",
        "tl-agent",
        json!({
            "name": "tl-agent",
            "enabled": true,
            "key_hashes": [sha256_prefixed(b"sk-tl-agent")],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    tl_client
        .get("/api/v1/clusters/prod/mcp/agents/tl-agent")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    tl_client
        .post_json(
            "/api/v1/clusters/prod/mcp/policy:test",
            &json!({
                "agent_id": "tl-agent",
                "tool": "github__list_issues",
                "arguments": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    dev_client
        .get("/api/v1/clusters/prod/mcp/agents")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    dev_client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/dev-agent",
            &json!({
                "name": "dev-agent",
                "enabled": true,
                "key_hashes": [sha256_prefixed(b"sk-dev-agent")],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__*"],
            }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");

    dev_client
        .delete("/api/v1/clusters/prod/mcp/agents/tl-agent")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");

    tl_client
        .delete("/api/v1/clusters/prod/mcp/agents/tl-agent")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
}

// =============================================================================
// Feature #14: Human-in-the-Loop Approval Inbox (Async + Hold/Wait) (5 Tier 1)
// =============================================================================

#[tokio::test]
async fn t1_f14_async_approval_flow_canonical_args_reordered_keys_and_single_use() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-async-appr";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "async-bot",
        json!({
            "name": "async-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{
                "tool": "github__delete_repo",
                "mode": "async",
                "allow_session_grant": false
            }]
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("async-appr-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "async-appr-node" && n["status"] == "synced")
        })
        .await;

    let mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let sid = mcp.session_id().map(ToOwned::to_owned);

    // Send initial request with key order `"repo"` then `"force"` on the wire.
    let raw_http = reqwest::Client::new();
    let mut req1 = raw_http
        .post(format!("{}/mcp", node.proxy_url()))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {agent_tok}"));
    if let Some(ref s) = sid {
        req1 = req1.header("mcp-session-id", s);
    }
    let resp1: Value = req1
        .body(r#"{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"github__delete_repo","arguments":{"repo":"acme/tmp","force":true}}}"#)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp1["error"]["code"], -32004);
    let approval_id = resp1["error"]["data"]["approval_id"]
        .as_str()
        .expect("approval_id in -32004 error.data")
        .to_owned();
    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );

    let pending = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/approvals?status=pending")
        .await
        .unwrap();
    pending.assert_status(StatusCode::OK);
    let items = extract_items(&pending.value());
    let record = items
        .iter()
        .find(|a| a["id"] == approval_id)
        .expect("pending approval record present");
    let expected_sha = canonical_args_sha256(&json!({ "force": true, "repo": "acme/tmp" }));
    assert_eq!(record["canonical_args_sha256"], expected_sha);
    assert!(count_table_rows(cluster.console.db_path(), "mcp_approvals").unwrap() >= 1);

    let approve = cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{approval_id}:approve"),
            &json!({ "rationale": "approved for cleanup", "scope": "single_use" }),
        )
        .await
        .unwrap();
    approve.assert_status(StatusCode::OK);

    // Retry with REVERSED key insertion order (`"force"` then `"repo"`) on the wire.
    let retry_ok = poll_until(Duration::from_secs(6), || async {
        let mut req2 = raw_http
            .post(format!("{}/mcp", node.proxy_url()))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {agent_tok}"));
        if let Some(ref s) = sid {
            req2 = req2.header("mcp-session-id", s);
        }
        let body: Value = req2
            .body(r#"{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"github__delete_repo","arguments":{"force":true,"repo":"acme/tmp"}}}"#)
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        if body.get("result").is_some() {
            Some(body)
        } else {
            None
        }
    })
    .await;
    assert!(retry_ok.get("result").is_some());
    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );

    poll_until(Duration::from_secs(6), || async {
        let state = cluster
            .client
            .get("/api/v1/clusters/prod/state/mcp.approvals")
            .await
            .ok()?;
        let state_json = state.value();
        let items = state_json["items"].as_array()?;
        if !items.iter().any(|i| i["item_key"] == approval_id) {
            Some(())
        } else {
            None
        }
    })
    .await;
}

#[tokio::test]
async fn t1_f14_hold_wait_approval_unblocks_in_flight_call() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![json!({
            "name": "create_issue",
            "inputSchema": { "type": "object", "properties": { "repo": { "type": "string" }, "title": { "type": "string" } } }
        })],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-hold-wait";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "hold-bot",
        json!({
            "name": "hold-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{
                "tool": "github__create_issue",
                "mode": "hold_wait",
                "wait_timeout_secs": 15,
                "allow_session_grant": false
            }]
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("hold-wait-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "hold-wait-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let inflight = tokio::spawn(async move {
        mcp.tools_call(
            "github__create_issue",
            json!({ "repo": "acme/app", "title": "Hotfix" }),
        )
        .await
        .unwrap()
    });

    let approval_id = poll_until(Duration::from_secs(8), || async {
        let resp = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/approvals?status=pending")
            .await
            .ok()?;
        let items = extract_items(&resp.value());
        items
            .iter()
            .find(|a| a["tool_name"] == "github__create_issue")
            .and_then(|a| a["id"].as_str().map(ToOwned::to_owned))
    })
    .await;

    tokio::time::sleep(Duration::from_millis(150)).await;
    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{approval_id}:approve"),
            &json!({ "rationale": "unblock hold_wait", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let call_resp = inflight.await.unwrap();
    assert!(
        call_resp.is_ok(),
        "hold_wait call did not succeed in single HTTP round-trip: {:?}",
        call_resp.json
    );
    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );
}

#[tokio::test]
async fn t1_f14_approval_inbox_sse_stream_and_deny_with_rationale() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({ "name": "delete_repo", "inputSchema": { "type": "object" } }),
            json!({ "name": "create_issue", "inputSchema": { "type": "object" } }),
        ],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-sse-deny";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "sse-deny-bot",
        json!({
            "name": "sse-deny-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [
                { "tool": "github__delete_repo", "mode": "async" },
                { "tool": "github__create_issue", "mode": "hold_wait", "wait_timeout_secs": 15 }
            ]
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("sse-deny-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "sse-deny-node" && n["status"] == "synced")
        })
        .await;

    let mut sse = cluster
        .client
        .sse("/api/v1/clusters/prod/mcp/approvals/stream", &[], None)
        .await
        .expect("connect approvals SSE stream");

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let async_resp = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/critical" }))
        .await
        .unwrap();
    assert_eq!(async_resp.error_code(), Some(-32004));
    let appr_id = async_resp.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let pending_ev = sse
        .wait_for(Duration::from_secs(6), |ev| ev.data.contains(&appr_id))
        .await
        .expect("SSE pending event");
    assert!(pending_ev.data.contains("pending"));

    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{appr_id}:deny"),
            &json!({ "rationale": "destructive op denied" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let denied_ev = sse
        .wait_for(Duration::from_secs(6), |ev| {
            ev.data.contains(&appr_id) && ev.data.contains("denied")
        })
        .await
        .expect("SSE denied event");
    assert!(denied_ev.data.contains("destructive op denied"));

    let denied_list = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/approvals?status=denied")
        .await
        .unwrap();
    denied_list.assert_status(StatusCode::OK);
    let denied_items = extract_items(&denied_list.value());
    let rec = denied_items.iter().find(|a| a["id"] == appr_id).unwrap();
    assert_eq!(rec["rationale"], "destructive op denied");

    // Hold/Wait denial unblocks immediately with -32003.
    let mut mcp_hw = mcp.clone();
    let hw_task = tokio::spawn(async move {
        mcp_hw
            .tools_call("github__create_issue", json!({ "title": "Blocked" }))
            .await
            .unwrap()
    });
    let hw_id = poll_until(Duration::from_secs(8), || async {
        let resp = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/approvals?status=pending")
            .await
            .ok()?;
        let items = extract_items(&resp.value());
        items
            .iter()
            .find(|a| a["tool_name"] == "github__create_issue")
            .and_then(|a| a["id"].as_str().map(ToOwned::to_owned))
    })
    .await;

    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{hw_id}:deny"),
            &json!({ "rationale": "denied hold_wait" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let hw_resp = hw_task.await.unwrap();
    assert_eq!(hw_resp.error_code(), Some(-32003));
    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );
}

#[tokio::test]
async fn t1_f14_time_boxed_session_tool_grant_reuse_across_calls() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![json!({ "name": "create_issue", "inputSchema": { "type": "object" } })],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-sess-grant";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "sess-grant-bot",
        json!({
            "name": "sess-grant-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{
                "tool": "github__create_issue",
                "mode": "async",
                "allow_session_grant": true
            }]
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("sess-grant-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "sess-grant-node" && n["status"] == "synced")
        })
        .await;

    let mut client_s1 = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let first = client_s1
        .tools_call("github__create_issue", json!({ "title": "A" }))
        .await
        .unwrap();
    assert_eq!(first.error_code(), Some(-32004));
    let appr_id = first.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{appr_id}:approve"),
            &json!({
                "scope": "session_tool",
                "ttl_secs": 300,
                "rationale": "5m dev session"
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let retry_a = poll_until(Duration::from_secs(6), || {
        let mut c = client_s1.clone();
        async move {
            let r = c
                .tools_call("github__create_issue", json!({ "title": "A" }))
                .await
                .ok()?;
            if r.is_ok() { Some(r) } else { None }
        }
    })
    .await;
    assert!(retry_a.is_ok());

    let call_b = client_s1
        .tools_call("github__create_issue", json!({ "title": "B" }))
        .await
        .unwrap();
    assert!(
        call_b.is_ok(),
        "session_tool grant should permit different args in same session: {:?}",
        call_b.json
    );

    let mut client_s2 = McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(agent_tok);
    assert!(client_s2.initialize().await.unwrap().is_ok());
    assert_ne!(client_s1.session_id(), client_s2.session_id());

    let call_c = client_s2
        .tools_call("github__create_issue", json!({ "title": "C" }))
        .await
        .unwrap();
    assert_eq!(
        call_c.error_code(),
        Some(-32004),
        "session_tool grant must not leak across sessions"
    );
}

#[tokio::test]
async fn t1_f14_internal_approval_and_auth_headers_stripped_before_upstream() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-secret-hdr-check";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "hdr-strip-bot",
        json!({
            "name": "hdr-strip-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__list_issues"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("hdr-strip-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "hdr-strip-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let resp = mcp
        .tools_call_with_headers(
            "github__list_issues",
            json!({ "repo": "acme/x" }),
            &[
                ("x-shunt-approved", "true"),
                ("x-shunt-approval-id", "forged-appr-99"),
                ("x-mcp-api-key", agent_tok),
            ],
        )
        .await
        .unwrap();
    assert!(resp.is_ok());

    let echo = extract_echo_json(&resp);
    let echo_headers = echo["received_headers"].as_object().unwrap();
    assert!(!echo_headers.contains_key("x-shunt-approved"));
    assert!(!echo_headers.contains_key("x-shunt-approval-id"));
    assert!(!echo_headers.contains_key("x-mcp-api-key"));
    assert!(!echo_headers.contains_key("mcp-session-id"));
    if let Some(auth) = echo_headers.get("authorization").and_then(Value::as_str) {
        assert!(!auth.contains(agent_tok));
    }

    let recorded = mock
        .requests()
        .into_iter()
        .find(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
        .expect("recorded upstream tools/call");
    assert!(!recorded.headers.contains_key("x-shunt-approved"));
    assert!(!recorded.headers.contains_key("x-shunt-approval-id"));
    assert!(!recorded.headers.contains_key("x-mcp-api-key"));
    assert!(!recorded.headers.contains_key("mcp-session-id"));
}

// =============================================================================
// Feature #15: Sub-second Emergency Kill-Switch & Loop-Breaker Incidents (5 T1)
// =============================================================================

#[tokio::test]
async fn t1_f15_kill_switch_all_four_scopes_subsecond_containment() {
    let gh_mock = McpMockServer::start(McpMockConfig::default()).await;
    let pg_mock = McpMockServer::start(McpMockConfig {
        tools: vec![json!({ "name": "query", "inputSchema": { "type": "object" } })],
        ..Default::default()
    })
    .await;
    let extra_upstreams = format!(
        r#"
[[upstreams]]
name = "mcp_postgres"
endpoints = ["{}"]
"#,
        pg_mock.base_url()
    );
    let extra_servers = format!(
        r#"
[routes.plugins.config.servers.postgres]
upstream = "mcp_postgres"
endpoint = "{}/mcp"
path = "/mcp"
"#,
        pg_mock.base_url()
    );
    let toml_cfg = mcp_governed_toml(
        &gh_mock.base_url(),
        &extra_upstreams,
        &extra_servers,
        "",
        "",
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-ks-a";
    let tok_b = "sk-agent-ks-b";
    for (id, tok) in [("agent-a", tok_a), ("agent-b", tok_b)] {
        upsert_agent_acl(
            &cluster.client,
            "prod",
            id,
            json!({
                "name": id,
                "enabled": true,
                "key_hashes": [sha256_prefixed(tok.as_bytes())],
                "allowed_servers": ["github", "postgres"],
                "allowed_tools": ["github__*", "postgres__*"],
            }),
        )
        .await;
    }

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-4scopes-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-4scopes-node" && n["status"] == "synced")
        })
        .await;

    let mut client_a = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;
    let mut client_a2 = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;
    let mut client_b = wait_for_mcp_ready(&node.proxy_url(), tok_b).await;
    let sid_a = client_a.session_id().unwrap().to_owned();

    // Helper closure for activating and lifting a kill-switch rule.
    let create_ks = |scope: &'static str, target: String| {
        let client = cluster.client.clone();
        async move {
            let resp = client
                .post_json(
                    "/api/v1/clusters/prod/mcp/kill-switch",
                    &json!({
                        "scope": scope,
                        "target": target,
                        "reason": format!("test {scope}"),
                        "expires_at": Value::Null,
                    }),
                )
                .await
                .unwrap();
            resp.assert_status(StatusCode::CREATED);
            resp.value()["rule"]["id"].as_str().unwrap().to_owned()
        }
    };

    // 1) principal scope
    let ks1 = create_ks("principal", "agent-a".to_owned()).await;
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            let r = c.tools_call("github__list_issues", json!({})).await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
    gh_mock.clear_requests();
    assert_eq!(
        client_a2
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .error_code(),
        Some(-32003)
    );
    assert!(
        client_b
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        gh_mock
            .requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );
    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks1}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            c.tools_call("github__list_issues", json!({}))
                .await
                .ok()
                .filter(McpRpcResponse::is_ok)
        }
    })
    .await;

    // 2) session scope
    let ks2 = create_ks("session", sid_a).await;
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            let r = c.tools_call("github__list_issues", json!({})).await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
    gh_mock.clear_requests();
    assert_eq!(
        client_a
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .error_code(),
        Some(-32003)
    );
    assert!(
        client_a2
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        gh_mock
            .requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );
    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks2}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            c.tools_call("github__list_issues", json!({}))
                .await
                .ok()
                .filter(McpRpcResponse::is_ok)
        }
    })
    .await;

    // 3) server scope
    let ks3 = create_ks("server", "github".to_owned()).await;
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            let r = c.tools_call("github__list_issues", json!({})).await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
    gh_mock.clear_requests();
    pg_mock.clear_requests();
    assert_eq!(
        client_a
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .error_code(),
        Some(-32003)
    );
    assert!(
        client_a
            .tools_call("postgres__query", json!({ "sql": "SELECT 1" }))
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        gh_mock
            .requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );
    assert_eq!(
        pg_mock
            .requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );
    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks3}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            c.tools_call("github__list_issues", json!({}))
                .await
                .ok()
                .filter(McpRpcResponse::is_ok)
        }
    })
    .await;

    // 4) tool scope
    let ks4 = create_ks("tool", "github__delete_repo".to_owned()).await;
    poll_until(Duration::from_secs(1), || {
        let mut c = client_a.clone();
        async move {
            let r = c
                .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
                .await
                .ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
    gh_mock.clear_requests();
    assert_eq!(
        client_a
            .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
            .await
            .unwrap()
            .error_code(),
        Some(-32003)
    );
    assert!(
        client_a
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        gh_mock
            .requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );
    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks4}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn t1_f15_kill_switch_expires_at_auto_expiry_vs_null_manual_lift() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-ks-expiry";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-a",
        json!({
            "name": "agent-a",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok_a.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-expiry-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-expiry-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;

    let exp = (Utc::now() + ChronoDuration::seconds(2)).to_rfc3339();
    let ks_exp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "short cooldown",
                "expires_at": exp,
            }),
        )
        .await
        .unwrap();
    ks_exp.assert_status(StatusCode::CREATED);

    poll_until(Duration::from_secs(1), || {
        let mut c = mcp.clone();
        async move {
            let r = c.tools_call("github__list_issues", json!({})).await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;

    // Auto-expires without DELETE.
    poll_until(Duration::from_secs(6), || {
        let mut c = mcp.clone();
        async move {
            c.tools_call("github__list_issues", json!({}))
                .await
                .ok()
                .filter(McpRpcResponse::is_ok)
        }
    })
    .await;

    // Permanent rule (`expires_at: null`) remains blocked until explicitly deleted.
    let ks_perm = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "manual containment",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    ks_perm.assert_status(StatusCode::CREATED);
    let perm_id = ks_perm.value()["rule"]["id"].as_str().unwrap().to_owned();

    poll_until(Duration::from_secs(1), || {
        let mut c = mcp.clone();
        async move {
            let r = c.tools_call("github__list_issues", json!({})).await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        mcp.tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .error_code(),
        Some(-32003)
    );

    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{perm_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    poll_until(Duration::from_secs(2), || {
        let mut c = mcp.clone();
        async move {
            c.tools_call("github__list_issues", json!({}))
                .await
                .ok()
                .filter(McpRpcResponse::is_ok)
        }
    })
    .await;
}

#[tokio::test]
async fn t1_f15_kill_switch_survives_channel1_topology_rollback() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-ks-rollback";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-a",
        json!({
            "name": "agent-a",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok_a.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-rollback-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-rollback-node" && n["active_revision"] == 1)
        })
        .await;

    // Publish Rev #2 with a benign route.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/health_v2",
            &json!({
                "spec": { "id": "health_v2", "path_exact": "/health-v2", "upstream": "mcp_github" },
                "sort_order": 50
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "rev2" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-rollback-node" && n["active_revision"] == 2)
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "must survive rollback",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    poll_until(Duration::from_secs(1), || {
        let mut c = mcp.clone();
        async move {
            let r = c.tools_call("github__list_issues", json!({})).await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;

    // Clean-break colon rollback to Rev #1.
    cluster
        .client
        .post_json("/api/v1/clusters/prod/revisions/1:rollback", &json!({}))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-rollback-node" && n["active_revision"] == 1)
        })
        .await;

    let state = cluster
        .client
        .get("/api/v1/clusters/prod/state/mcp.kill_switch")
        .await
        .unwrap();
    state.assert_status(StatusCode::OK);
    assert!(state.text().contains("agent-a"));

    assert_eq!(
        mcp.tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .error_code(),
        Some(-32003)
    );
}

#[tokio::test]
async fn t1_f15_loop_breaker_incident_ingested_and_one_click_kill_halts_agent() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let loop_breaker = "loop_breaker = { max_repeats = 2, window_secs = 60 }\n";
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", loop_breaker);
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-loop-breaker";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-a",
        json!({
            "name": "agent-a",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok_a.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("loop-breaker-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "loop-breaker-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;
    assert!(
        mcp.tools_call("github__list_issues", json!({ "repo": "acme/shunt" }))
            .await
            .unwrap()
            .is_ok()
    );
    assert!(
        mcp.tools_call("github__list_issues", json!({ "repo": "acme/shunt" }))
            .await
            .unwrap()
            .is_ok()
    );

    let tripped = mcp
        .tools_call("github__list_issues", json!({ "repo": "acme/shunt" }))
        .await
        .unwrap();
    assert_eq!(tripped.error_code(), Some(-32029));

    // Poll Active Incidents feed for loop-breaker event.
    let incident = poll_until(Duration::from_secs(8), || async {
        if let Ok(resp) = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/incidents")
            .await
            && resp.status == StatusCode::OK
        {
            let txt = resp.text();
            if txt.contains("agent-a") && txt.contains("github__list_issues") {
                return Some(resp.value());
            }
        }
        if let Ok(resp) = cluster
            .client
            .get("/api/v1/audit/security?cluster=prod")
            .await
            && resp.status == StatusCode::OK
        {
            let txt = resp.text();
            if txt.contains("agent-a") && txt.contains("github__list_issues") {
                return Some(resp.value());
            }
        }
        None
    })
    .await;
    assert!(incident.to_string().contains("agent-a"));

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "loop breaker containment",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    poll_until(Duration::from_secs(1), || {
        let mut c = mcp.clone();
        async move {
            let r = c
                .tools_call("github__list_issues", json!({ "repo": "acme/other" }))
                .await
                .ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
}

#[tokio::test]
async fn t1_f15_kill_switch_enforced_in_mcp_auth_and_mcp_guardrails_and_audited() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-ks-layers";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-a",
        json!({
            "name": "agent-a",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok_a.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-layers-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-layers-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;

    // 1) Tool kill-switch enforced in mcp-guardrails: tools/list & other tools continue working.
    let ks_tool = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "tool",
                "target": "github__delete_repo",
                "reason": "freeze destructive tool",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    ks_tool.assert_status(StatusCode::CREATED);
    let ks_tool_id = ks_tool.value()["rule"]["id"].as_str().unwrap().to_owned();

    poll_until(Duration::from_secs(1), || {
        let mut c = mcp.clone();
        async move {
            let r = c
                .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
                .await
                .ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;
    assert!(mcp.tools_list().await.unwrap().is_ok());
    assert!(
        mcp.tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );

    // 2) Principal kill-switch enforced at mcp-auth: even tools/list is blocked before mcp-router.
    let ks_principal = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "freeze agent",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    ks_principal.assert_status(StatusCode::CREATED);
    let ks_principal_id = ks_principal.value()["rule"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    poll_until(Duration::from_secs(1), || {
        let mut c = mcp.clone();
        async move {
            let r = c.tools_list().await.ok()?;
            (r.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;

    cluster
        .client
        .delete(&format!(
            "/api/v1/clusters/prod/mcp/kill-switch/{ks_tool_id}"
        ))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .delete(&format!(
            "/api/v1/clusters/prod/mcp/kill-switch/{ks_principal_id}"
        ))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let audit = cluster
        .client
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .value();
    let audit_txt = audit.to_string();
    assert!(audit_txt.contains(&ks_tool_id) || audit_txt.contains("github__delete_repo"));
    assert!(audit_txt.contains(&ks_principal_id) || audit_txt.contains("agent-a"));

    let verify = cluster
        .client
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap();
    verify.assert_status(StatusCode::OK);
    assert_eq!(verify.value()["valid"], true);
}
