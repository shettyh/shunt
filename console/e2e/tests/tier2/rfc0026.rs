use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};
use shunt_console_e2e::client::{ConsoleClient, McpClient};
use shunt_console_e2e::fixtures::sha256_prefixed;
use shunt_console_e2e::harness::{
    BootstrappedCluster, ShuntNodeOpts, ShuntNodeProcess, alloc_port, poll_until,
};
use shunt_console_e2e::mocks::{McpMockConfig, McpMockServer};
use tokio::task::JoinSet;

fn mcp_governed_toml(
    mcp_github_url: &str,
    extra_upstreams_toml: &str,
    extra_servers_toml: &str,
    extra_router_toml: &str,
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
{extra_router_toml}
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

[[routes.plugins]]
name = "mcp-rate-limit"
[routes.plugins.config]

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

/// Deterministic Channel 2 sync barrier: upserts a canary agent in `mcp.agent_acls`
/// (which enters the single ordered `control_events` stream at a strictly higher `seq`
/// than prior mutations across `mcp.approvals` / `mcp.kill_switch` / `mcp.agent_acls`)
/// and waits until the node authenticates it via Channel 2 SSE.
async fn wait_for_channel2_barrier(
    client: &ConsoleClient,
    cluster: &str,
    proxy_url: &str,
    barrier_id: &str,
    barrier_token: &str,
) {
    upsert_agent_acl(
        client,
        cluster,
        barrier_id,
        json!({
            "name": barrier_id,
            "enabled": true,
            "key_hashes": [sha256_prefixed(barrier_token.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__list_issues"],
        }),
    )
    .await;
    let _ = wait_for_mcp_ready(proxy_url, barrier_token).await;
}

fn extract_items(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    for key in ["items", "approvals", "rules", "tools", "entries"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            return arr.clone();
        }
    }
    Vec::new()
}

// =============================================================================
// Feature #12: MCP Server Registry & Node Live Catalog Discovery (5 Tier 2)
// =============================================================================

#[tokio::test]
async fn t2_f12_mcp_server_etag_conflict_412_and_missing_delete_404() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let cluster = BootstrappedCluster::start(None).await;

    let put1 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/servers/github",
            &json!({
                "endpoints": [mock.base_url()],
                "path": "/mcp",
                "stateful": false,
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    assert!(put1.status == StatusCode::OK || put1.status == StatusCode::CREATED);
    let _etag1 = put1.etag().expect("ETag header");

    let stale_put = cluster
        .client
        .put_json_if_match(
            "/api/v1/clusters/prod/mcp/servers/github",
            "\"stale-etag-v0\"",
            &json!({
                "endpoints": [mock.base_url()],
                "path": "/mcp",
                "stateful": true,
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    stale_put.assert_problem(StatusCode::PRECONDITION_FAILED, "");

    let stale_del = cluster
        .client
        .delete_if_match(
            "/api/v1/clusters/prod/mcp/servers/github",
            "\"stale-etag-v0\"",
        )
        .await
        .unwrap();
    stale_del.assert_problem(StatusCode::PRECONDITION_FAILED, "");

    cluster
        .client
        .get("/api/v1/clusters/prod/mcp/servers/nonexistent")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");

    cluster
        .client
        .delete("/api/v1/clusters/prod/mcp/servers/nonexistent")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");
}

#[tokio::test]
async fn t2_f12_channel3_catalog_node_id_spoofing_403_and_invalid_token_401() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg_a = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "node-a", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap();
    reg_a.assert_status(StatusCode::CREATED);
    let node_a = reg_a.value()["node_id"].as_str().unwrap().to_owned();
    let tok_a = reg_a.value()["node_token"].as_str().unwrap().to_owned();

    let reg_b = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "node-b", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap();
    reg_b.assert_status(StatusCode::CREATED);
    let node_b = reg_b.value()["node_id"].as_str().unwrap().to_owned();

    let valid_payload = json!({
        "catalog_hash": sha256_prefixed(b"cat-spoof-check"),
        "servers": []
    });

    // Node A token cannot push catalog for Node B.
    cluster
        .client
        .with_bearer(&tok_a)
        .post_json(
            &format!("/cp/v1/nodes/{node_b}/mcp-catalog"),
            &valid_payload,
        )
        .await
        .unwrap()
        .assert_status(StatusCode::FORBIDDEN);

    // Unauthenticated & invalid bearer token rejected with 401.
    cluster
        .client
        .without_auth()
        .post_json(
            &format!("/cp/v1/nodes/{node_a}/mcp-catalog"),
            &valid_payload,
        )
        .await
        .unwrap()
        .assert_status(StatusCode::UNAUTHORIZED);

    cluster
        .client
        .with_bearer("shunt_node_bogus_invalid")
        .post_json(
            &format!("/cp/v1/nodes/{node_a}/mcp-catalog"),
            &valid_payload,
        )
        .await
        .unwrap()
        .assert_status(StatusCode::UNAUTHORIZED);

    // Malformed JSON rejected with 400 or 422.
    let bad_json = cluster
        .client
        .with_bearer(&tok_a)
        .post_raw(
            &format!("/cp/v1/nodes/{node_a}/mcp-catalog"),
            "application/json",
            "{not-json",
        )
        .await
        .unwrap();
    assert!(
        bad_json.status == StatusCode::BAD_REQUEST
            || bad_json.status == StatusCode::UNPROCESSABLE_ENTITY,
        "expected 400/422, got {}",
        bad_json.status
    );
}

#[tokio::test]
async fn t2_f12_mcp_server_rbac_developer_and_auditor_forbidden_403() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let cluster = BootstrappedCluster::start(None).await;

    let dev_tok = create_role_token(&cluster, "dev-mcp-srv", "developer").await;
    let aud_tok = create_role_token(&cluster, "aud-mcp-srv", "auditor").await;

    for tok in [&dev_tok, &aud_tok] {
        let c = cluster.client.with_bearer(tok);
        c.get("/api/v1/clusters/prod/mcp/servers")
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
        c.get("/api/v1/clusters/prod/mcp/catalog")
            .await
            .unwrap()
            .assert_status(StatusCode::OK);

        c.put_json(
            "/api/v1/clusters/prod/mcp/servers/github",
            &json!({
                "base_url": mock.base_url(),
                "path": "/mcp",
                "auth_type": "none",
                "enabled": true,
            }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");

        c.delete("/api/v1/clusters/prod/mcp/servers/github")
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "");
    }
}

#[tokio::test]
async fn t2_f12_mcp_server_invalid_spec_validation_422() {
    let cluster = BootstrappedCluster::start(None).await;

    let bad_url = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/servers/bad-srv",
            &json!({
                "base_url": "not-a-valid-url",
                "path": "/mcp",
                "auth_type": "none",
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    assert!(
        bad_url.status == StatusCode::BAD_REQUEST
            || bad_url.status == StatusCode::UNPROCESSABLE_ENTITY,
        "expected 400/422 for invalid base_url, got {}: {}",
        bad_url.status,
        bad_url.text()
    );
    assert!(
        bad_url
            .header("content-type")
            .unwrap_or_default()
            .contains("application/problem+json")
    );

    let missing_ref = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/servers/bad-auth-srv",
            &json!({
                "base_url": "http://127.0.0.1:9999",
                "path": "/mcp",
                "auth_type": "bearer",
                "auth_key_ref": "secret:does-not-exist",
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    if missing_ref.status.is_success() {
        let val = cluster
            .client
            .post_empty("/api/v1/clusters/prod/validate")
            .await
            .unwrap();
        let pub_resp = cluster
            .client
            .post_json(
                "/api/v1/clusters/prod/revisions:publish",
                &json!({ "ring_selector": "*", "notes": "invalid secret ref" }),
            )
            .await
            .unwrap();
        assert!(
            val.value()["valid"] == false || !pub_resp.status.is_success(),
            "missing secret ref must be rejected during validate/publish"
        );
    } else {
        assert!(
            missing_ref.status == StatusCode::BAD_REQUEST
                || missing_ref.status == StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    let bad_slug = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/servers/..%2Fevil",
            &json!({
                "base_url": "http://127.0.0.1:9999",
                "path": "/mcp",
                "auth_type": "none",
                "enabled": true,
            }),
        )
        .await
        .unwrap();
    assert!(
        bad_slug.status == StatusCode::BAD_REQUEST
            || bad_slug.status == StatusCode::NOT_FOUND
            || bad_slug.status == StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn t2_f12_partial_discovery_when_one_mcp_upstream_unreachable() {
    let gh_mock = McpMockServer::start(McpMockConfig::default()).await;
    let dead_port = alloc_port();

    let extra_upstreams = format!(
        r#"
[[upstreams]]
name = "mcp_dead"
endpoints = ["http://127.0.0.1:{dead_port}"]
"#
    );
    let extra_servers = format!(
        r#"
[routes.plugins.config.servers.dead_srv]
upstream = "mcp_dead"
endpoint = "http://127.0.0.1:{dead_port}/mcp"
path = "/mcp"
"#
    );
    let extra_router = "partial_discovery_ok = true\ndiscovery_timeout_ms = 500\n";
    let toml_cfg = mcp_governed_toml(
        &gh_mock.base_url(),
        &extra_upstreams,
        &extra_servers,
        extra_router,
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-partial-disc";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "partial-bot",
        json!({
            "name": "partial-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github", "dead_srv"],
            "allowed_tools": ["github__*", "dead_srv__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("partial-disc-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "partial-disc-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;
    let list_resp = mcp.tools_list().await.unwrap();
    assert!(list_resp.is_ok(), "partial discovery should return 200 OK");
    let tool_names: Vec<&str> = list_resp.result().unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"github__list_issues"));

    let catalog = poll_until(Duration::from_secs(8), || async {
        let resp = cluster
            .client
            .get("/api/v1/clusters/prod/mcp/catalog")
            .await
            .ok()?;
        if resp.status == StatusCode::OK && resp.text().contains("list_issues") {
            Some(resp.value())
        } else {
            None
        }
    })
    .await;
    assert!(catalog.to_string().contains("list_issues"));
}

// =============================================================================
// Feature #13: Agent ACL Matrix, Arg Rule Builder & tools/list Filter (5 Tier 2)
// =============================================================================

#[tokio::test]
async fn t2_f13_denied_tools_precedence_over_allowed_tools_and_wildcard() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({ "name": "list_issues", "inputSchema": { "type": "object" } }),
            json!({ "name": "delete_repo", "inputSchema": { "type": "object" } }),
            json!({ "name": "merge_pr", "inputSchema": { "type": "object" } }),
        ],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-deny-prec";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "deny-prec-bot",
        json!({
            "name": "deny-prec-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["*"],
            "allowed_tools": ["github__*", "*"],
            "denied_tools": ["*delete*", "github__merge_*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("deny-prec-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "deny-prec-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;
    let listed = mcp.tools_list().await.unwrap();
    assert!(listed.is_ok());
    let names: Vec<&str> = listed.result().unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["github__list_issues"]);

    let d1 = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/x" }))
        .await
        .unwrap();
    assert_eq!(d1.status, StatusCode::FORBIDDEN);
    assert_eq!(d1.error_code(), Some(-32003));

    let d2 = mcp.tools_call("github__merge_pr", json!({})).await.unwrap();
    assert_eq!(d2.status, StatusCode::FORBIDDEN);
    assert_eq!(d2.error_code(), Some(-32003));

    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );
}

#[tokio::test]
async fn t2_f13_disabled_agent_and_invalid_credentials_rejected() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-toggle-enabled";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "toggle-bot",
        json!({
            "name": "toggle-bot",
            "enabled": false,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("toggle-enabled-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "toggle-enabled-node" && n["status"] == "synced")
        })
        .await;

    let mut unauth = McpClient::new(format!("{}/mcp", node.proxy_url()));
    let r_unauth = unauth.tools_list().await.unwrap();
    assert_eq!(r_unauth.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r_unauth.error_code(), Some(-32001));

    let mut bogus =
        McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer("sk-invalid-agent-key");
    let r_bogus = bogus.tools_list().await.unwrap();
    assert_eq!(r_bogus.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r_bogus.error_code(), Some(-32001));

    let disabled = McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(tok);
    let r_dis = poll_until(Duration::from_secs(6), || {
        let mut c = disabled.clone();
        async move {
            let r = c.tools_list().await.ok()?;
            (r.status == StatusCode::FORBIDDEN && r.error_code() == Some(-32003)).then_some(r)
        }
    })
    .await;
    assert_eq!(r_dis.error_code(), Some(-32003));

    upsert_agent_acl(
        &cluster.client,
        "prod",
        "toggle-bot",
        json!({
            "name": "toggle-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
        }),
    )
    .await;

    let mut disabled = poll_until(Duration::from_secs(6), || {
        let mut c = disabled.clone();
        async move {
            let r = c.initialize().await.ok()?;
            r.is_ok().then_some(c)
        }
    })
    .await;
    assert!(disabled.tools_list().await.unwrap().is_ok());
}

#[tokio::test]
async fn t2_f13_invalid_regex_in_tool_arg_rules_rejected_and_policy_test_errors() {
    let cluster = BootstrappedCluster::start(None).await;

    let bad_regex = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/mcp/agents/bad-regex",
            &json!({
                "name": "bad-regex",
                "enabled": true,
                "key_hashes": [sha256_prefixed(b"sk-bad-regex")],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__*"],
                "tool_arg_rules": {
                    "github__create_issue": {
                        "allow_patterns": { "repo": "[unclosed(" }
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert!(
        bad_regex.status == StatusCode::BAD_REQUEST
            || bad_regex.status == StatusCode::UNPROCESSABLE_ENTITY,
        "expected 400/422 for invalid regex, got {}: {}",
        bad_regex.status,
        bad_regex.text()
    );
    assert!(
        bad_regex
            .header("content-type")
            .unwrap_or_default()
            .contains("application/problem+json")
    );

    let state = cluster
        .client
        .get("/api/v1/clusters/prod/state/mcp.agent_acls")
        .await
        .unwrap();
    state.assert_status(StatusCode::OK);
    assert!(!state.text().contains("bad-regex"));

    let missing_principal = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/policy:test",
            &json!({
                "agent_id": "nonexistent-agent",
                "tool": "github__list_issues",
                "arguments": {}
            }),
        )
        .await
        .unwrap();
    assert!(
        missing_principal.status == StatusCode::NOT_FOUND
            || missing_principal.status == StatusCode::BAD_REQUEST
            || missing_principal.status == StatusCode::UNPROCESSABLE_ENTITY
    );

    let empty_tool = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/policy:test",
            &json!({
                "agent_id": "nonexistent-agent",
                "tool": "",
                "arguments": {}
            }),
        )
        .await
        .unwrap();
    assert!(
        empty_tool.status == StatusCode::BAD_REQUEST
            || empty_tool.status == StatusCode::UNPROCESSABLE_ENTITY
            || empty_tool.status == StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn t2_f13_cross_principal_mcp_session_hijacking_blocked() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-hijack-a";
    let tok_b = "sk-agent-hijack-b";
    for (id, tok) in [("agent-a", tok_a), ("agent-b", tok_b)] {
        upsert_agent_acl(
            &cluster.client,
            "prod",
            id,
            json!({
                "name": id,
                "enabled": true,
                "key_hashes": [sha256_prefixed(tok.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__*"],
            }),
        )
        .await;
    }

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("session-hijack-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "session-hijack-node" && n["status"] == "synced")
        })
        .await;

    let client_a = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;
    let sid_a = client_a
        .session_id()
        .expect("mcp-session-id from initialize")
        .to_owned();

    let mut client_b = McpClient::new(format!("{}/mcp", node.proxy_url())).with_bearer(tok_b);
    client_b.set_session_id(Some(sid_a));

    let hijack_list = client_b.tools_list().await.unwrap();
    assert_eq!(hijack_list.status, StatusCode::FORBIDDEN);
    assert_eq!(hijack_list.error_code(), Some(-32003));

    let hijack_call = client_b
        .tools_call("github__list_issues", json!({}))
        .await
        .unwrap();
    assert_eq!(hijack_call.status, StatusCode::FORBIDDEN);
    assert_eq!(hijack_call.error_code(), Some(-32003));

    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );
}

#[tokio::test]
async fn t2_f13_delete_agent_acl_revokes_access_and_unlisted_resource_prompt_blocked() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(
        &mock.base_url(),
        "",
        "resource_prefixes = [\"file:///\"]\n",
        "",
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-limited-delete";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "agent-limited",
        json!({
            "name": "agent-limited",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__list_issues"],
            "allowed_resources": ["file:///docs/*"],
            "allowed_prompts": ["github__triage"],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("del-agent-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "del-agent-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;

    let bad_res = mcp
        .raw(
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "resources/read",
                "params": { "uri": "file:///etc/passwd" }
            }),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(bad_res.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_res.error_code(), Some(-32003));

    let bad_prompt = mcp
        .raw(
            &json!({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "prompts/get",
                "params": { "name": "github__secret_prompt" }
            }),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(bad_prompt.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_prompt.error_code(), Some(-32003));

    cluster
        .client
        .delete("/api/v1/clusters/prod/mcp/agents/agent-limited")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    poll_until(Duration::from_secs(6), || {
        let mut c = mcp.clone();
        async move {
            let r = c.tools_list().await.ok()?;
            let code = r.error_code()?;
            if code == -32001 || code == -32003 {
                Some(())
            } else {
                None
            }
        }
    })
    .await;

    cluster
        .client
        .delete("/api/v1/clusters/prod/mcp/agents/agent-limited")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");
}

// =============================================================================
// Feature #14: Human-in-the-Loop Approval Inbox (Async + Hold/Wait) (5 Tier 2)
// =============================================================================

#[tokio::test]
async fn t2_f14_args_sha256_tampering_rejected_with_minus_32003() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-tamper-args";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "tamper-bot",
        json!({
            "name": "tamper-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{ "tool": "github__delete_repo", "mode": "async" }],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("tamper-args-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "tamper-args-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;
    let first = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/sandbox" }))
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
            &json!({ "rationale": "sandbox only", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Deterministic Channel 2 sync barrier ensuring the approval grant is applied
    // on the node before sending the tampered-arguments call.
    wait_for_channel2_barrier(
        &cluster.client,
        "prod",
        &node.proxy_url(),
        "sync-barrier-tamper",
        "sk-sync-barrier-tamper",
    )
    .await;
    let mutated = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/production" }))
        .await
        .unwrap();
    assert_eq!(mutated.error_code(), Some(-32003));

    // Also test injecting an extra key.
    let injected = mcp
        .tools_call(
            "github__delete_repo",
            json!({ "repo": "acme/sandbox", "force": true }),
        )
        .await
        .unwrap();
    assert!(!injected.is_ok());
    let code = injected.error_code().unwrap();
    assert!(code == -32003 || code == -32004);

    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );
}

#[tokio::test]
async fn t2_f14_single_use_grant_replay_prevented_sequential_and_concurrent() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-replay-lock";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "replay-bot",
        json!({
            "name": "replay-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{
                "tool": "github__delete_repo",
                "mode": "async",
                "allow_session_grant": false
            }],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("replay-lock-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "replay-lock-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;

    // 1) Sequential replay check
    let r1 = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/a" }))
        .await
        .unwrap();
    assert_eq!(r1.error_code(), Some(-32004));
    let id_a = r1.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id_a}:approve"),
            &json!({ "rationale": "once", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let exec1 = poll_until(Duration::from_secs(6), || {
        let mut c = mcp.clone();
        async move {
            let r = c
                .tools_call("github__delete_repo", json!({ "repo": "acme/a" }))
                .await
                .ok()?;
            r.is_ok().then_some(r)
        }
    })
    .await;
    assert!(exec1.is_ok());

    let replay_seq = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/a" }))
        .await
        .unwrap();
    assert!(!replay_seq.is_ok());
    assert!(matches!(replay_seq.error_code(), Some(-32003 | -32004)));
    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        1
    );

    // 2) Concurrent replay race check
    let r2 = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/b" }))
        .await
        .unwrap();
    assert_eq!(r2.error_code(), Some(-32004));
    let id_b = r2.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id_b}:approve"),
            &json!({ "rationale": "race test", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    wait_for_channel2_barrier(
        &cluster.client,
        "prod",
        &node.proxy_url(),
        "sync-barrier-replay",
        "sk-sync-barrier-replay",
    )
    .await;

    let mut set = JoinSet::new();
    for _ in 0..5 {
        let mut c = mcp.clone();
        set.spawn(async move {
            c.tools_call("github__delete_repo", json!({ "repo": "acme/b" }))
                .await
                .unwrap()
        });
    }
    let mut ok_count = 0usize;
    while let Some(res) = set.join_next().await {
        if res.unwrap().is_ok() {
            ok_count += 1;
        }
    }
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent caller may consume grant"
    );
    let acme_b_calls = mock
        .requests()
        .iter()
        .filter(|r| {
            r.body.get("method").and_then(Value::as_str) == Some("tools/call")
                && r.body["params"]["arguments"]["repo"] == "acme/b"
        })
        .count();
    assert_eq!(acme_b_calls, 1);

    // 3) Channel 3 /consume idempotency / replay guard
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "consume-check", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_tok = reg.value()["node_token"].as_str().unwrap().to_owned();
    let node_client = cluster.client.with_bearer(&node_tok);

    let r3 = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/c" }))
        .await
        .unwrap();
    let id_c = r3.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id_c}:approve"),
            &json!({ "rationale": "consume api check", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let c1 = node_client
        .post_empty(&format!("/cp/v1/mcp/approvals/{id_c}/consume"))
        .await
        .unwrap();
    assert!(c1.status.is_success());

    let c2 = node_client
        .post_empty(&format!("/cp/v1/mcp/approvals/{id_c}/consume"))
        .await
        .unwrap();
    assert!(
        c2.status == StatusCode::NOT_FOUND
            || c2.status == StatusCode::CONFLICT
            || c2.status == StatusCode::GONE,
        "second /consume must be rejected, got {}",
        c2.status
    );
}

#[tokio::test]
async fn t2_f14_fail_closed_when_console_unreachable_returns_minus_32004() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let mut cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-fail-closed";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "fail-closed-bot",
        json!({
            "name": "fail-closed-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{ "tool": "github__delete_repo", "mode": "async" }],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("fail-closed-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "fail-closed-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;
    assert!(
        mcp.tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );

    cluster.console.kill();

    let blocked = mcp
        .tools_call_with_headers(
            "github__delete_repo",
            json!({ "repo": "acme/prod" }),
            &[("x-shunt-approved", "true")],
        )
        .await
        .unwrap();
    assert_eq!(blocked.error_code(), Some(-32004));

    let blocked_meta = mcp
        .raw(
            &json!({
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {
                    "name": "github__delete_repo",
                    "arguments": { "repo": "acme/prod" },
                    "_meta": { "approved": true }
                }
            }),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(blocked_meta.error_code(), Some(-32004));

    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| {
                r.body.get("method").and_then(Value::as_str) == Some("tools/call")
                    && r.body["params"]["name"] == "delete_repo"
            })
            .count(),
        0
    );
}

#[tokio::test]
async fn t2_f14_spoofed_header_ignored_hold_wait_timeout_and_session_grant_disallowed() {
    let mock = McpMockServer::start(McpMockConfig {
        tools: vec![
            json!({ "name": "delete_repo", "inputSchema": { "type": "object" } }),
            json!({ "name": "create_issue", "inputSchema": { "type": "object" } }),
        ],
        ..Default::default()
    })
    .await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok = "sk-agent-spoof-timeout";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "spoof-bot",
        json!({
            "name": "spoof-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [
                {
                    "tool": "github__delete_repo",
                    "mode": "async",
                    "allow_session_grant": false
                },
                {
                    "tool": "github__create_issue",
                    "mode": "hold_wait",
                    "wait_timeout_secs": 1,
                    "allow_session_grant": false
                }
            ],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("spoof-timeout-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "spoof-timeout-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok).await;

    // 1) Spoofed client-asserted approval header & _meta.approved ignored in Console-managed mode.
    let spoof = mcp
        .tools_call_with_headers(
            "github__delete_repo",
            json!({ "repo": "acme/x" }),
            &[("x-shunt-approved", "true")],
        )
        .await
        .unwrap();
    assert_eq!(spoof.error_code(), Some(-32004));
    let appr_id = spoof.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2) Attempting session_tool grant when allow_session_grant == false is rejected.
    let bad_scope = cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{appr_id}:approve"),
            &json!({ "scope": "session_tool", "ttl_secs": 60, "rationale": "not allowed" }),
        )
        .await
        .unwrap();
    assert!(
        bad_scope.status == StatusCode::BAD_REQUEST
            || bad_scope.status == StatusCode::UNPROCESSABLE_ENTITY,
        "expected 400/422 when session_tool disallowed, got {}",
        bad_scope.status
    );
    assert!(
        bad_scope
            .header("content-type")
            .unwrap_or_default()
            .contains("application/problem+json")
    );

    // 3) Hold/Wait timeout returns -32004 without calling upstream.
    let hw_timeout = mcp
        .tools_call("github__create_issue", json!({ "title": "timeout test" }))
        .await
        .unwrap();
    assert_eq!(hw_timeout.error_code(), Some(-32004));

    assert_eq!(
        mock.requests()
            .iter()
            .filter(|r| r.body.get("method").and_then(Value::as_str) == Some("tools/call"))
            .count(),
        0
    );
}

#[tokio::test]
async fn t2_f14_approval_rbac_developer_forbidden_and_double_decision_409() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let agent_tok = "sk-agent-appr-rbac";
    upsert_agent_acl(
        &cluster.client,
        "prod",
        "appr-rbac-bot",
        json!({
            "name": "appr-rbac-bot",
            "enabled": true,
            "key_hashes": [sha256_prefixed(agent_tok.as_bytes())],
            "allowed_servers": ["github"],
            "allowed_tools": ["github__*"],
            "require_approval_tools": [{
                "tool": "github__delete_repo",
                "mode": "async",
                "approver_roles": ["team_lead", "cluster_operator", "org_admin", "super_admin"]
            }],
        }),
    )
    .await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("appr-rbac-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "appr-rbac-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), agent_tok).await;
    let req_resp = mcp
        .tools_call("github__delete_repo", json!({ "repo": "acme/rbac" }))
        .await
        .unwrap();
    assert_eq!(req_resp.error_code(), Some(-32004));
    let id1 = req_resp.error_data().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let dev_tok = create_role_token(&cluster, "dev-appr", "developer").await;
    let aud_tok = create_role_token(&cluster, "aud-appr", "auditor").await;
    let tl_tok = create_role_token(&cluster, "tl-appr", "team_lead").await;

    for tok in [&dev_tok, &aud_tok] {
        let c = cluster.client.with_bearer(tok);
        c.post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id1}:approve"),
            &json!({ "rationale": "forbidden", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");
        c.post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id1}:deny"),
            &json!({ "rationale": "forbidden" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");
    }

    cluster
        .client
        .with_bearer(&tl_tok)
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id1}:approve"),
            &json!({ "rationale": "team lead approved", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Double decision -> 409 Conflict.
    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id1}:approve"),
            &json!({ "rationale": "repeat", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::CONFLICT, "");

    cluster
        .client
        .post_json(
            &format!("/api/v1/clusters/prod/mcp/approvals/{id1}:deny"),
            &json!({ "rationale": "too late" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::CONFLICT, "");

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/approvals/appr_missing:approve",
            &json!({ "rationale": "missing", "scope": "single_use" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");
}

// =============================================================================
// Feature #15: Sub-second Emergency Kill-Switch & Loop-Breaker Incidents (5 T2)
// =============================================================================

#[tokio::test]
async fn t2_f15_kill_switch_already_expired_on_creation_does_not_block() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-ks-past-exp";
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
    opts.node_name = Some("ks-past-exp-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-past-exp-node" && n["status"] == "synced")
        })
        .await;

    let mut mcp = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;

    let past = (Utc::now() - ChronoDuration::seconds(60)).to_rfc3339();
    let resp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "stale rule",
                "expires_at": past,
            }),
        )
        .await
        .unwrap();
    assert!(
        resp.status == StatusCode::CREATED
            || resp.status == StatusCode::BAD_REQUEST
            || resp.status == StatusCode::UNPROCESSABLE_ENTITY,
        "unexpected status: {}",
        resp.status
    );

    if resp.status == StatusCode::CREATED {
        wait_for_channel2_barrier(
            &cluster.client,
            "prod",
            &node.proxy_url(),
            "sync-barrier-ks-past-exp",
            "sk-barrier-ks-past-exp",
        )
        .await;
    }
    let call = mcp
        .tools_call("github__list_issues", json!({}))
        .await
        .unwrap();
    assert!(
        call.is_ok(),
        "already-expired kill-switch rule must not block requests: {:?}",
        call.json
    );
}

#[tokio::test]
async fn t2_f15_kill_switch_invalid_scope_or_empty_target_422() {
    let cluster = BootstrappedCluster::start(None).await;

    let bad_scope = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "cluster",
                "target": "prod",
                "reason": "invalid scope",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    assert!(
        bad_scope.status == StatusCode::BAD_REQUEST
            || bad_scope.status == StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(
        bad_scope
            .header("content-type")
            .unwrap_or_default()
            .contains("application/problem+json")
    );

    let empty_target = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "   ",
                "reason": "empty target",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    assert!(
        empty_target.status == StatusCode::BAD_REQUEST
            || empty_target.status == StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(
        empty_target
            .header("content-type")
            .unwrap_or_default()
            .contains("application/problem+json")
    );

    let list = cluster
        .client
        .get("/api/v1/clusters/prod/mcp/kill-switch")
        .await
        .unwrap();
    list.assert_status(StatusCode::OK);
    assert!(extract_items(&list.value()).is_empty());
}

#[tokio::test]
async fn t2_f15_kill_switch_rbac_developer_and_auditor_forbidden_403() {
    let cluster = BootstrappedCluster::start(None).await;

    let ks_create = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-x",
                "reason": "rbac test",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    ks_create.assert_status(StatusCode::CREATED);
    let ks_val = ks_create.value();
    let ks_id = ks_val["rule"]["id"]
        .as_str()
        .or_else(|| ks_val["id"].as_str())
        .unwrap()
        .to_owned();

    let dev_tok = create_role_token(&cluster, "dev-ks", "developer").await;
    let aud_tok = create_role_token(&cluster, "aud-ks", "auditor").await;
    let tl_tok = create_role_token(&cluster, "tl-ks", "team_lead").await;

    for tok in [&dev_tok, &aud_tok] {
        let c = cluster.client.with_bearer(tok);
        c.get("/api/v1/clusters/prod/mcp/kill-switch")
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
        c.post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-y",
                "reason": "forbidden",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "");
        c.delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks_id}"))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "");
    }

    let tl = cluster.client.with_bearer(&tl_tok);
    let tl_ks = tl
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-tl",
                "reason": "team lead containment",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap();
    tl_ks.assert_status(StatusCode::CREATED);
    let tl_val = tl_ks.value();
    let tl_id = tl_val["rule"]["id"]
        .as_str()
        .or_else(|| tl_val["id"].as_str())
        .unwrap()
        .to_owned();
    tl.delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{tl_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn t2_f15_kill_switch_delete_nonexistent_404_and_wildcard_target_blocking() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    cluster
        .client
        .delete("/api/v1/clusters/prod/mcp/kill-switch/ks-nonexistent")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "");

    let tok_a = "sk-agent-wild-a";
    let tok_b = "sk-agent-wild-b";
    for (id, tok) in [("agent-a", tok_a), ("agent-b", tok_b)] {
        upsert_agent_acl(
            &cluster.client,
            "prod",
            id,
            json!({
                "name": id,
                "enabled": true,
                "key_hashes": [sha256_prefixed(tok.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__*"],
            }),
        )
        .await;
    }

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-wildcard-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-wildcard-node" && n["status"] == "synced")
        })
        .await;

    let client_a = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;
    let client_b = wait_for_mcp_ready(&node.proxy_url(), tok_b).await;

    let ks = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "*",
                "reason": "freeze all agents",
                "expires_at": Value::Null,
            }),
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

    poll_until(Duration::from_secs(2), || {
        let mut ca = client_a.clone();
        let mut cb = client_b.clone();
        async move {
            let ra = ca.tools_call("github__list_issues", json!({})).await.ok()?;
            let rb = cb.tools_call("github__list_issues", json!({})).await.ok()?;
            (ra.error_code() == Some(-32003) && rb.error_code() == Some(-32003)).then_some(())
        }
    })
    .await;

    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/mcp/kill-switch/{ks_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    poll_until(Duration::from_secs(2), || {
        let mut ca = client_a.clone();
        let mut cb = client_b.clone();
        async move {
            let ra = ca.tools_call("github__list_issues", json!({})).await.ok()?;
            let rb = cb.tools_call("github__list_issues", json!({})).await.ok()?;
            (ra.is_ok() && rb.is_ok()).then_some(())
        }
    })
    .await;
}

#[tokio::test]
async fn t2_f15_kill_switch_persists_across_node_lkg_restart_during_console_outage() {
    let mock = McpMockServer::start(McpMockConfig::default()).await;
    let toml_cfg = mcp_governed_toml(&mock.base_url(), "", "", "");
    let mut cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let tok_a = "sk-agent-lkg-a";
    let tok_b = "sk-agent-lkg-b";
    for (id, tok) in [("agent-a", tok_a), ("agent-b", tok_b)] {
        upsert_agent_acl(
            &cluster.client,
            "prod",
            id,
            json!({
                "name": id,
                "enabled": true,
                "key_hashes": [sha256_prefixed(tok.as_bytes())],
                "allowed_servers": ["github"],
                "allowed_tools": ["github__*"],
            }),
        )
        .await;
    }

    let cache_dir = cluster.workspace.cache_dir("ks-lkg");
    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("ks-lkg-node".to_owned());
    opts.cache_dir = Some(cache_dir.clone());
    let mut node = cluster.spawn_node(opts.clone()).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "ks-lkg-node" && n["status"] == "synced")
        })
        .await;

    let client_a = wait_for_mcp_ready(&node.proxy_url(), tok_a).await;
    let client_b = wait_for_mcp_ready(&node.proxy_url(), tok_b).await;

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/mcp/kill-switch",
            &json!({
                "scope": "principal",
                "target": "agent-a",
                "reason": "lkg persistence",
                "expires_at": Value::Null,
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    poll_until(Duration::from_secs(2), || {
        let mut ca = client_a.clone();
        let mut cb = client_b.clone();
        async move {
            let ra = ca.tools_call("github__list_issues", json!({})).await.ok()?;
            let rb = cb.tools_call("github__list_issues", json!({})).await.ok()?;
            (ra.error_code() == Some(-32003) && rb.is_ok()).then_some(())
        }
    })
    .await;

    poll_until(Duration::from_secs(3), || async {
        cache_dir
            .join("state.mcp.kill_switch.lkg")
            .exists()
            .then_some(())
    })
    .await;

    node.stop_gracefully();
    cluster.console.kill();

    let mut lkg_opts = opts;
    lkg_opts.token = String::new();
    let recovered = ShuntNodeProcess::spawn(lkg_opts).await;

    let rec_a = McpClient::new(format!("{}/mcp", recovered.proxy_url())).with_bearer(tok_a);
    let ra_init = poll_until(Duration::from_secs(8), || {
        let mut c = rec_a.clone();
        async move { c.initialize().await.ok() }
    })
    .await;
    assert_eq!(ra_init.error_code(), Some(-32003));

    let mut rec_b = wait_for_mcp_ready(&recovered.proxy_url(), tok_b).await;
    assert!(
        rec_b
            .tools_call("github__list_issues", json!({}))
            .await
            .unwrap()
            .is_ok()
    );
}
