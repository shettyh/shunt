// RFC 0025 Tier 2: AI Governance, Virtual Keys & FinOps Boundary & Negative Tests (30 tests).
// Exclusive M-E2E-2 opaque-box test suite: zero crate dependencies on `crates/*` or `console/crates/*`,
// zero `#[ignore]`, clean-break colon actions only, no Redis spend bridge or external webhooks.

use std::convert::Infallible;
use std::time::Duration;

use axum::Router;
use axum::response::sse::{Event, Sse};
use axum::routing::post;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::future::join_all;
use futures_util::stream;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use shunt_console_e2e::client::{ConsoleClient, OtlpSpanInput, OtlpTraceBuilder};
use shunt_console_e2e::fixtures::count_table_rows;
use shunt_console_e2e::harness::{
    BootstrappedCluster, ShuntNodeOpts, ShuntNodeProcess, poll_until,
};
use shunt_console_e2e::mocks::{LlmMockRule, LlmMockServer};
use tokio::net::TcpListener;

// =============================================================================
// Local Helpers (Opaque-Box)
// =============================================================================

async fn spawn_synced_node(cluster: &BootstrappedCluster, name: &str) -> ShuntNodeProcess {
    let mut opts = ShuntNodeOpts::new(
        cluster.console.base_url(),
        &cluster.cluster_slug,
        &cluster.bootstrap_token,
    );
    opts.node_name = Some(name.to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching(&cluster.cluster_slug, Duration::from_secs(12), |nodes| {
            nodes.iter().find(|n| n["name"] == name).is_some_and(|n| {
                n["status"] == "synced" && n["active_revision"].as_u64().unwrap_or(0) >= 1
            })
        })
        .await;
    node
}

async fn create_role_token(cluster: &BootstrappedCluster, role: &str, name: &str) -> String {
    let resp = cluster
        .client
        .post_json(
            &format!("/api/v1/orgs/{}/api-tokens", cluster.org_slug),
            &json!({ "name": name, "role": role }),
        )
        .await
        .unwrap();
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
        .unwrap();
    resp.assert_status(StatusCode::CREATED);

    let client = cluster.client.without_auth();
    client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": email, "password": password }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    client
}

async fn register_node_token(cluster: &BootstrappedCluster, node_name: &str) -> (String, String) {
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": cluster.cluster_slug,
                "node_name": node_name,
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let val = reg.value();
    (
        val["node_id"].as_str().unwrap().to_owned(),
        val["node_token"].as_str().unwrap().to_owned(),
    )
}

fn vk_id(val: &Value) -> String {
    val["key"]["id"]
        .as_str()
        .or_else(|| val["id"].as_str())
        .expect("virtual key id")
        .to_owned()
}

fn vk_plaintext(val: &Value) -> String {
    val["plaintext_key"]
        .as_str()
        .expect("plaintext_key")
        .to_owned()
}

fn vk_etag(resp: &shunt_console_e2e::client::ApiResponse) -> String {
    resp.etag()
        .or_else(|| {
            let v = resp.value();
            v["key"]["etag"]
                .as_str()
                .or_else(|| v["etag"].as_str())
                .map(ToOwned::to_owned)
        })
        .expect("virtual key etag")
}

async fn proxy_post(
    http: &reqwest::Client,
    proxy_url: &str,
    path: &str,
    auth_header: Option<(&str, &str)>,
    body: &Value,
) -> reqwest::Response {
    let mut req = http
        .post(format!("{proxy_url}{path}"))
        .header("content-type", "application/json")
        .json(body);
    if let Some((hk, hv)) = auth_header {
        req = req.header(hk, hv);
    }
    req.send().await.expect("proxy HTTP request")
}

// =============================================================================
// Feature #6: Channel 2 `ai.virtual_keys` Boundaries & Negative Cases (5 Tests)
// =============================================================================

#[tokio::test]
async fn t2_f06_virtual_key_negative_auth_401_403_and_openai_anthropic_envelopes() {
    let mock = LlmMockServer::start().await;
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_openai"
endpoints = ["{mock_url}"]

[[routes]]
id = "ai_all"
path_prefix = "/v1"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-virtual-keys"
[routes.plugins.config]
sync_namespace = "ai.virtual_keys"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}
"#,
        mock_url = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "vk-neg-node").await;

    let past_epoch = (Utc::now() - ChronoDuration::hours(1)).timestamp();
    let exp_vk = vk_plaintext(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "expired-k", "cluster": "prod", "expires_at": past_epoch }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );
    let dis_vk = vk_plaintext(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "disabled-k", "cluster": "prod", "enabled": false }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );
    // Also mint one active key to wait until Channel 2 sync reaches the node.
    let active_vk = vk_plaintext(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "active-k", "cluster": "prod" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );

    let http = reqwest::Client::new();
    let oa_body =
        json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] });
    poll_until(Duration::from_secs(6), || async {
        let r = proxy_post(
            &http,
            &node.proxy_url(),
            "/v1/chat/completions",
            Some(("authorization", &format!("Bearer {active_vk}"))),
            &oa_body,
        )
        .await;
        (r.status() == StatusCode::OK).then_some(())
    })
    .await;
    mock.clear_requests();

    // OpenAI /v1/chat/completions envelope assertions.
    let r_missing = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &oa_body,
    )
    .await;
    assert_eq!(r_missing.status(), StatusCode::UNAUTHORIZED);
    let j_missing: Value = r_missing.json().await.unwrap();
    assert_eq!(j_missing["error"]["type"], "authentication_error");
    assert_eq!(j_missing["error"]["code"], "missing_api_key");

    let r_bogus = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        Some(("authorization", "Bearer sk-shunt-bogus-nonexistent")),
        &oa_body,
    )
    .await;
    assert_eq!(r_bogus.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r_bogus.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_api_key"
    );

    let r_exp = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        Some(("authorization", &format!("Bearer {exp_vk}"))),
        &oa_body,
    )
    .await;
    assert_eq!(r_exp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r_exp.json::<Value>().await.unwrap()["error"]["code"],
        "api_key_expired"
    );

    let r_dis = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        Some(("authorization", &format!("Bearer {dis_vk}"))),
        &oa_body,
    )
    .await;
    assert_eq!(r_dis.status(), StatusCode::FORBIDDEN);
    let j_dis: Value = r_dis.json().await.unwrap();
    assert_eq!(j_dis["error"]["type"], "permission_error");
    assert_eq!(j_dis["error"]["code"], "api_key_disabled");

    // Anthropic /v1/messages envelope assertions (`{"type":"error","error":{"type":...,"message":...}}`).
    let anth_body = json!({ "model": "gpt-4o-mini", "max_tokens": 16, "messages": [{ "role": "user", "content": "hi" }] });
    let a_missing = proxy_post(&http, &node.proxy_url(), "/v1/messages", None, &anth_body).await;
    assert_eq!(a_missing.status(), StatusCode::UNAUTHORIZED);
    let aj_missing: Value = a_missing.json().await.unwrap();
    assert_eq!(aj_missing["type"], "error");
    assert_eq!(aj_missing["error"]["type"], "authentication_error");

    let a_dis = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/messages",
        Some(("x-api-key", &dis_vk)),
        &anth_body,
    )
    .await;
    assert_eq!(a_dis.status(), StatusCode::FORBIDDEN);
    let aj_dis: Value = a_dis.json().await.unwrap();
    assert_eq!(aj_dis["type"], "error");
    assert_eq!(aj_dis["error"]["type"], "permission_error");

    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn t2_f06_virtual_key_etag_412_404_and_duplicate_409() {
    let cluster = BootstrappedCluster::start(None).await;

    let c1 = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "id": "vk-fixed-slug", "name": "dup-test", "cluster": "prod" }),
        )
        .await
        .unwrap();
    c1.assert_status(StatusCode::CREATED);
    let key_id = vk_id(&c1.value());
    let valid_etag = vk_etag(&c1);

    // Duplicate ID -> 409 Conflict.
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "id": "vk-fixed-slug", "name": "dup-test", "cluster": "prod" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::CONFLICT, "conflict");

    // Stale If-Match on PATCH and DELETE -> 412 Precondition Failed.
    cluster
        .client
        .request(
            Method::PATCH,
            &format!("/api/v1/orgs/acme/virtual-keys/{key_id}"),
            &[("if-match", "\"stale-etag-999\"")],
            Some((
                "application/json".to_owned(),
                serde_json::to_vec(&json!({ "enabled": false }))
                    .unwrap()
                    .into(),
            )),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");

    cluster
        .client
        .delete_if_match(
            &format!("/api/v1/orgs/acme/virtual-keys/{key_id}"),
            "\"stale-etag-999\"",
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");

    // Valid ETag still intact and missing keys -> 404.
    let got = cluster
        .client
        .get(&format!("/api/v1/orgs/acme/virtual-keys/{key_id}"))
        .await
        .unwrap();
    got.assert_status(StatusCode::OK);
    assert_eq!(vk_etag(&got), valid_etag);

    for (method, path) in [
        (Method::GET, "/api/v1/orgs/acme/virtual-keys/vk_nonexistent"),
        (
            Method::PATCH,
            "/api/v1/orgs/acme/virtual-keys/vk_nonexistent",
        ),
        (
            Method::DELETE,
            "/api/v1/orgs/acme/virtual-keys/vk_nonexistent",
        ),
        (
            Method::POST,
            "/api/v1/orgs/acme/virtual-keys/vk_nonexistent:rotate",
        ),
        (
            Method::POST,
            "/api/v1/orgs/acme/virtual-keys/vk_nonexistent:revoke",
        ),
    ] {
        let body = if method == Method::PATCH || method == Method::POST {
            Some(("application/json".to_owned(), b"{}".to_vec().into()))
        } else {
            None
        };
        cluster
            .client
            .request(method, path, &[], body)
            .await
            .unwrap()
            .assert_problem(StatusCode::NOT_FOUND, "not-found");
    }
}

#[tokio::test]
async fn t2_f06_virtual_key_revoked_cannot_rotate_and_invalid_inputs_400() {
    let cluster = BootstrappedCluster::start(None).await;

    // Invalid inputs -> 400 Bad Request.
    for bad_payload in [
        json!({ "name": "bad-rpm", "cluster": "prod", "rpm": 0 }),
        json!({ "name": "bad-tpm", "cluster": "prod", "tpm": 0 }),
        json!({ "name": "bad-budget", "cluster": "prod", "budget_usd": -5.0 }),
        json!({ "name": "bad-exp", "cluster": "prod", "expires_at": "not-a-timestamp" }),
    ] {
        cluster
            .client
            .post_json("/api/v1/orgs/acme/virtual-keys", &bad_payload)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }

    let c = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "to-revoke", "cluster": "prod" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED)
        .value();
    let key_id = vk_id(&c);

    // Negative grace_window_secs -> 400.
    cluster
        .client
        .post_json(
            &format!("/api/v1/orgs/acme/virtual-keys/{key_id}:rotate"),
            &json!({ "grace_window_secs": -10 }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .post_empty(&format!("/api/v1/orgs/acme/virtual-keys/{key_id}:revoke"))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Rotating a revoked key must fail (404 / 409 / 400 Problem Details).
    let rot_after_rev = cluster
        .client
        .post_json(
            &format!("/api/v1/orgs/acme/virtual-keys/{key_id}:rotate"),
            &json!({ "grace_window_secs": 10 }),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            rot_after_rev.status,
            StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::BAD_REQUEST
        ),
        "unexpected status {} for :rotate after :revoke: {}",
        rot_after_rev.status,
        rot_after_rev.text()
    );
}

#[tokio::test]
async fn t2_f06_virtual_key_rbac_401_auditor_403_and_cross_org_403() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_json("/api/v1/orgs", &json!({ "slug": "beta", "name": "Beta" }))
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    cluster
        .client
        .post_json(
            "/api/v1/orgs/beta/clusters",
            &json!({ "slug": "beta-prod", "name": "Beta Prod" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let key_id = vk_id(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "rbac-vk", "cluster": "prod" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );

    // Unauthenticated -> 401.
    let anon = cluster.client.without_auth();
    anon.get("/api/v1/orgs/acme/virtual-keys")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    anon.post_json(
        "/api/v1/orgs/acme/virtual-keys",
        &json!({ "name": "x", "cluster": "prod" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Auditor -> GET 200 (redacted), all mutations -> 403.
    let aud_tok = create_role_token(&cluster, "auditor", "aud-vk").await;
    let aud = cluster.client.with_bearer(&aud_tok);
    aud.get("/api/v1/orgs/acme/virtual-keys")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    aud.post_json(
        "/api/v1/orgs/acme/virtual-keys",
        &json!({ "name": "nope", "cluster": "prod" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    aud.post_empty(&format!("/api/v1/orgs/acme/virtual-keys/{key_id}:revoke"))
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    aud.post_json(
        &format!("/api/v1/orgs/acme/virtual-keys/{key_id}:rotate"),
        &json!({ "grace_window_secs": 10 }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    aud.delete(&format!("/api/v1/orgs/acme/virtual-keys/{key_id}"))
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Cross-org org_admin isolation -> 403.
    let acme_admin_tok = create_role_token(&cluster, "org_admin", "oa-acme").await;
    let acme_admin = cluster.client.with_bearer(&acme_admin_tok);
    acme_admin
        .get("/api/v1/orgs/beta/virtual-keys")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    acme_admin
        .post_json(
            "/api/v1/orgs/beta/virtual-keys",
            &json!({ "name": "cross", "cluster": "beta-prod" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn t2_f06_virtual_key_custom_header_failover_strip_and_cross_cluster_isolation() {
    let mock_a = LlmMockServer::start().await;
    mock_a.enqueue_rule(LlmMockRule {
        status: 503,
        ..Default::default()
    });
    let mock_b = LlmMockServer::start().await;

    let prod_toml = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "up_a"
endpoints = ["{a_url}"]

[[upstreams]]
name = "up_b"
endpoints = ["{b_url}"]

[[routes]]
id = "ai_custom_hdr"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "up_a"
max_attempts = 2

[[routes.plugins]]
name = "ai-virtual-keys"
[routes.plugins.config]
sync_namespace = "ai.virtual_keys"
custom_header = "x-shunt-key"
accept_bearer = false
accept_x_api_key = false
strip_key_header = true

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
auto_max_attempts = true
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "prov_a", upstream = "up_a" }}, {{ provider = "prov_b", upstream = "up_b" }}]

[[routes.plugins]]
name = "ai-failover"
[routes.plugins.config]
retry_statuses = [503]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
response_headers = true
[routes.plugins.config.providers.prov_a]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-up-a" }}
[routes.plugins.config.providers.prov_b]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-up-b" }}
"#,
        a_url = mock_a.base_url(),
        b_url = mock_b.base_url()
    );

    let staging_mock = LlmMockServer::start().await;
    let staging_toml = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "up_stg"
endpoints = ["{s_url}"]

[[routes]]
id = "ai_stg"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "up_stg"

[[routes.plugins]]
name = "ai-virtual-keys"
[routes.plugins.config]
sync_namespace = "ai.virtual_keys"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "prov_s", upstream = "up_stg" }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.prov_s]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-up-s" }}
"#,
        s_url = staging_mock.base_url()
    );

    let cluster = BootstrappedCluster::start(Some(&prod_toml)).await;
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({
                "slug": "staging",
                "name": "Staging",
                "import_toml": staging_toml
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/staging/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "init staging" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let prod_node = spawn_synced_node(&cluster, "prod-custom-hdr").await;
    let bt_stg = cluster
        .create_bootstrap_token("staging", "stg-bt", Default::default(), Some(2), Some(24))
        .await["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut stg_opts = ShuntNodeOpts::new(cluster.console.base_url(), "staging", bt_stg);
    stg_opts.node_name = Some("stg-iso-node".to_owned());
    let stg_node = cluster.spawn_node(stg_opts).await;
    cluster
        .wait_for_nodes_matching("staging", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .any(|n| n["name"] == "stg-iso-node" && n["status"] == "synced")
        })
        .await;

    let k_prod = vk_plaintext(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "prod-only", "cluster": "prod" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );

    let http = reqwest::Client::new();
    let body = json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] });

    // Bearer rejected on prod because accept_bearer=false -> 401 missing_api_key.
    let r_bearer = proxy_post(
        &http,
        &prod_node.proxy_url(),
        "/v1/chat/completions",
        Some(("authorization", &format!("Bearer {k_prod}"))),
        &body,
    )
    .await;
    assert_eq!(r_bearer.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r_bearer.json::<Value>().await.unwrap()["error"]["code"],
        "missing_api_key"
    );

    // Custom header succeeds via failover mock_b, and x-shunt-key is stripped on both mock_a & mock_b!
    let r_custom = poll_until(Duration::from_secs(6), || async {
        let r = proxy_post(
            &http,
            &prod_node.proxy_url(),
            "/v1/chat/completions",
            Some(("x-shunt-key", &k_prod)),
            &body,
        )
        .await;
        (r.status() == StatusCode::OK).then_some(r)
    })
    .await;
    assert_eq!(
        r_custom
            .headers()
            .get("x-shunt-provider")
            .and_then(|v| v.to_str().ok()),
        Some("prov_b")
    );
    for req in mock_a.requests().iter().chain(mock_b.requests().iter()) {
        assert!(!req.headers.contains_key("x-shunt-key"));
    }

    // Staging cluster rejects prod-scoped virtual key -> 401 invalid_api_key.
    let r_stg = proxy_post(
        &http,
        &stg_node.proxy_url(),
        "/v1/chat/completions",
        Some(("authorization", &format!("Bearer {k_prod}"))),
        &body,
    )
    .await;
    assert_eq!(r_stg.status(), StatusCode::UNAUTHORIZED);
}

// =============================================================================
// Feature #7: Channel 2 `ai.budgets` & `ai.pricing` Boundaries & Negative (5 Tests)
// =============================================================================

#[tokio::test]
async fn t2_f07_budget_zero_and_exact_spent_equals_limit_boundary() {
    let mock = LlmMockServer::start().await;
    mock.set_default_rule(LlmMockRule {
        prompt_tokens: 1000,
        completion_tokens: 0,
        ..Default::default()
    });
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_openai"
endpoints = ["{mock_url}"]

[[routes]]
id = "r_zero"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 0.0
mode = "hard"

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"

[[routes]]
id = "r_exact"
path_exact = "/v1/responses"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 0.01
mode = "hard"
use_builtin_pricing = false

[routes.plugins.config.pricing."exact-m"]
input_per_million_usd = 10.0
output_per_million_usd = 0.0

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"
"#,
        mock_url = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "budget-boundary-node").await;
    let http = reqwest::Client::new();

    // limit_usd = 0.0 -> immediate 429 on first call.
    let zero_r = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] }),
    )
    .await;
    assert_eq!(zero_r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        zero_r.json::<Value>().await.unwrap()["error"]["code"],
        "budget_exceeded"
    );

    // Exact boundary: Call 1 costs exactly $0.010000 == limit_usd (0.01). Call 1 -> 200, Call 2 -> 429!
    let ex1 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "exact-m", "input": "hi" }),
    )
    .await;
    assert_eq!(ex1.status(), StatusCode::OK);

    let ex2 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "exact-m", "input": "hi" }),
    )
    .await;
    assert_eq!(ex2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        ex2.headers()
            .get("x-shunt-budget-spent-usd")
            .and_then(|v| v.to_str().ok()),
        Some("0.010000")
    );
}

#[tokio::test]
async fn t2_f07_budget_preflight_reserve_concurrent_burst_and_error_refund() {
    let burst_mock = LlmMockServer::start().await;
    burst_mock.set_default_rule(LlmMockRule {
        delay: Duration::from_millis(180),
        prompt_tokens: 100,
        completion_tokens: 10,
        ..Default::default()
    });
    let refund_mock = LlmMockServer::start().await;
    refund_mock.enqueue_rule(LlmMockRule {
        status: 500,
        response_text: "upstream boom".to_owned(),
        ..Default::default()
    });

    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "up_burst"
endpoints = ["{b_url}"]

[[upstreams]]
name = "up_refund"
endpoints = ["{r_url}"]

[[routes]]
id = "r_burst"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "up_burst"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "up_burst" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 0.03
preflight_reserve = true
reserve_output_tokens_cap = 1000
use_builtin_pricing = false

[routes.plugins.config.pricing."burst-m"]
input_per_million_usd = 10.0
output_per_million_usd = 20.0

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"

[[routes]]
id = "r_refund"
path_exact = "/v1/responses"
methods = ["POST"]
upstream = "up_refund"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "up_refund" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 0.03
preflight_reserve = true
reserve_output_tokens_cap = 1000
use_builtin_pricing = false

[routes.plugins.config.pricing."refund-m"]
input_per_million_usd = 10.0
output_per_million_usd = 20.0

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"
"#,
        b_url = burst_mock.base_url(),
        r_url = refund_mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "preflight-node").await;
    let http = reqwest::Client::new();

    // Fire 6 concurrent burst requests (~$0.0201 reserved each against $0.03 limit -> at most 1 succeeds!).
    let futs = (0..6).map(|_| {
        let h = http.clone();
        let url = node.proxy_url();
        async move {
            proxy_post(
                &h,
                &url,
                "/v1/chat/completions",
                None,
                &json!({ "model": "burst-m", "messages": [{ "role": "user", "content": "burst" }] }),
            )
            .await
            .status()
        }
    });
    let statuses = join_all(futs).await;
    let ok_count = statuses.iter().filter(|&&s| s == StatusCode::OK).count();
    let denied_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(ok_count, 1);
    assert_eq!(denied_count, 5);
    assert_eq!(burst_mock.requests().len(), 1);

    // Upstream 500 error refunds preflight reservation (zero leaked phantom spend).
    let err_r = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "refund-m", "input": "err" }),
    )
    .await;
    assert_eq!(err_r.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // If the 500 error had NOT refunded the ~$0.020080 preflight hold, this next call
    // would exceed $0.03 and reject 429; instead it succeeds (200) seeing only its own hold!
    let after_err = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "refund-m", "input": "ok" }),
    )
    .await;
    assert_eq!(after_err.status(), StatusCode::OK);
    assert_eq!(
        after_err
            .headers()
            .get("x-shunt-budget-spent-usd")
            .and_then(|v| v.to_str().ok()),
        Some("0.020080")
    );
}

#[tokio::test]
async fn t2_f07_budget_custom_seconds_window_rollover() {
    let mock = LlmMockServer::start().await;
    mock.set_default_rule(LlmMockRule {
        prompt_tokens: 1000,
        completion_tokens: 0,
        ..Default::default()
    });
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_openai"
endpoints = ["{mock_url}"]

[[routes]]
id = "r_win"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 0.01
window = {{ seconds = 2 }}
use_builtin_pricing = false

[routes.plugins.config.pricing."win-m"]
input_per_million_usd = 10.0
output_per_million_usd = 0.0

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"
"#,
        mock_url = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "window-rollover-node").await;
    let http = reqwest::Client::new();
    let body = json!({ "model": "win-m", "messages": [{ "role": "user", "content": "w" }] });

    // Align cleanly away from a 2s window boundary so Call 1 & Call 2 fall in the same window.
    let now_ms = Utc::now().timestamp_millis() as u64;
    let rem = now_ms % 2000;
    if rem > 1400 {
        tokio::time::sleep(Duration::from_millis(2050 - rem)).await;
    }

    let c1 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &body,
    )
    .await;
    assert_eq!(c1.status(), StatusCode::OK);
    let c2 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &body,
    )
    .await;
    assert_eq!(c2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Wait for window rollover -> next request succeeds with reset spent == $0.000000!
    let c3 = poll_until(Duration::from_secs(4), || async {
        let r = proxy_post(
            &http,
            &node.proxy_url(),
            "/v1/chat/completions",
            None,
            &body,
        )
        .await;
        (r.status() == StatusCode::OK).then_some(r)
    })
    .await;
    assert_eq!(
        c3.headers()
            .get("x-shunt-budget-spent-usd")
            .and_then(|v| v.to_str().ok()),
        Some("0.000000")
    );
}

#[tokio::test]
async fn t2_f07_budget_pricing_invalid_400_and_cached_gt_prompt_underflow_clamp() {
    let mock = LlmMockServer::start().await;
    // Adversarial upstream returning cached_tokens (500) > prompt_tokens (100)!
    mock.set_default_rule(LlmMockRule {
        prompt_tokens: 100,
        cached_tokens: 500,
        completion_tokens: 0,
        ..Default::default()
    });
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_openai"
endpoints = ["{mock_url}"]

[[routes]]
id = "r_clamp"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 1.0
use_builtin_pricing = false

[routes.plugins.config.pricing."clamp-m"]
input_per_million_usd = 100.0
cached_input_per_million_usd = 10.0
output_per_million_usd = 0.0

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"
"#,
        mock_url = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Invalid budgets -> 400 Bad Request.
    for bad_budget in [
        json!({ "limit_usd": -1.0, "window": "daily", "mode": "hard" }),
        json!({ "limit_usd": 10.0, "soft_limit_usd": 20.0, "window": "daily", "mode": "hard" }),
        json!({ "limit_usd": 10.0, "window": "century", "mode": "hard" }),
        json!({ "limit_usd": 10.0, "window": "daily", "mode": "warn_only" }),
    ] {
        cluster
            .client
            .put_json("/api/v1/clusters/prod/ai/budgets/org/acme", &bad_budget)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }

    // Invalid pricing -> 400 Bad Request.
    for bad_pricing in [
        json!({ "entries": { "gpt-4o": { "input_per_million_usd": -1.0, "output_per_million_usd": 0.0 } } }),
        json!({ "entries": { "": { "input_per_million_usd": 1.0, "output_per_million_usd": 0.0 } } }),
    ] {
        cluster
            .client
            .put_json("/api/v1/clusters/prod/ai/pricing", &bad_pricing)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }
    cluster
        .client
        .request(
            Method::PUT,
            "/api/v1/clusters/prod/ai/pricing",
            &[],
            Some(("application/json".to_owned(), b"{not-json".to_vec().into())),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    // Live proxy clamps cached=500 to prompt=100 -> 100 * $10/1M = $0.001000 (never underflows!).
    let node = spawn_synced_node(&cluster, "clamp-node").await;
    let http = reqwest::Client::new();
    let body = json!({ "model": "clamp-m", "messages": [{ "role": "user", "content": "c" }] });
    let r1 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &body,
    )
    .await;
    assert_eq!(r1.status(), StatusCode::OK);
    let r2 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &body,
    )
    .await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.headers()
            .get("x-shunt-budget-spent-usd")
            .and_then(|v| v.to_str().ok()),
        Some("0.001000")
    );
}

#[tokio::test]
async fn t2_f07_budget_pricing_rbac_403_etag_412_404_and_unknown_model_default_pricing() {
    let mock = LlmMockServer::start().await;
    mock.set_default_rule(LlmMockRule {
        prompt_tokens: 1000,
        completion_tokens: 0,
        ..Default::default()
    });
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_openai"
endpoints = ["{mock_url}"]

[[routes]]
id = "r_unk"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 1.0
use_builtin_pricing = false

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"

[[routes]]
id = "r_def"
path_exact = "/v1/responses"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-budget"
[routes.plugins.config]
scope = "global"
default_limit_usd = 1.0
use_builtin_pricing = false

[routes.plugins.config.default_pricing]
input_per_million_usd = 5.0
output_per_million_usd = 0.0

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes.plugins]]
name = "ai-usage-tracker"
"#,
        mock_url = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // RBAC 401/403 on budgets and pricing.
    cluster
        .client
        .without_auth()
        .put_json(
            "/api/v1/clusters/prod/ai/budgets/org/acme",
            &json!({ "limit_usd": 10.0, "window": "daily", "mode": "hard" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    for role in ["developer", "auditor"] {
        let tok = create_role_token(&cluster, role, &format!("bp-{role}")).await;
        let c = cluster.client.with_bearer(&tok);
        c.put_json(
            "/api/v1/clusters/prod/ai/budgets/org/acme",
            &json!({ "limit_usd": 10.0, "window": "daily", "mode": "hard" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        c.put_json(
            "/api/v1/clusters/prod/ai/pricing",
            &json!({ "entries": { "m": { "input_per_million_usd": 1.0, "output_per_million_usd": 1.0 } } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }

    // ETag 412 & 404.
    cluster
        .client
        .put_json("/api/v1/orgs/acme/teams/t1", &json!({ "name": "T1" }))
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json_if_match(
            "/api/v1/orgs/acme/teams/t1",
            "\"wrong-etag\"",
            &json!({ "name": "T1", "budget_usd": 5.0 }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");
    cluster
        .client
        .get("/api/v1/clusters/nonexistent-cluster/ai/budgets")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");
    cluster
        .client
        .get("/api/v1/clusters/nonexistent-cluster/ai/pricing")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");

    // Unknown model without default_pricing -> $0.000000; with default_pricing -> $0.005000.
    let node = spawn_synced_node(&cluster, "unk-price-node").await;
    let http = reqwest::Client::new();
    for _ in 0..2 {
        let u = proxy_post(
            &http,
            &node.proxy_url(),
            "/v1/chat/completions",
            None,
            &json!({ "model": "local-llama-7b", "messages": [{ "role": "user", "content": "x" }] }),
        )
        .await;
        assert_eq!(u.status(), StatusCode::OK);
        assert_eq!(
            u.headers()
                .get("x-shunt-budget-spent-usd")
                .and_then(|v| v.to_str().ok()),
            Some("0.000000")
        );
    }

    let d1 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "local-llama-7b", "input": "x" }),
    )
    .await;
    assert_eq!(d1.status(), StatusCode::OK);
    let d2 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "local-llama-7b", "input": "x" }),
    )
    .await;
    assert_eq!(d2.status(), StatusCode::OK);
    assert_eq!(
        d2.headers()
            .get("x-shunt-budget-spent-usd")
            .and_then(|v| v.to_str().ok()),
        Some("0.005000")
    );
}

// =============================================================================
// Feature #8: Hierarchical Org/Team/Key RBAC Bounds Negative Cases (5 Tests)
// =============================================================================

#[tokio::test]
async fn t2_f08_developer_exceeding_max_key_budget_or_unbounded_null_403() {
    let cluster = BootstrappedCluster::start(None).await;
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/ml",
            &json!({ "name": "ML", "max_key_budget_usd": 20.0 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let dev =
        create_team_member_client(&cluster, "dev-cap@acme.test", "pw-12345", "developer", "ml")
            .await;

    // Exceeds ceiling (20.01 > 20.0) -> 403.
    dev.post_json(
        "/api/v1/orgs/acme/virtual-keys",
        &json!({ "name": "over", "cluster": "prod", "team": "ml", "budget_usd": 20.01 }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Unbounded null budget when team caps max_key_budget_usd -> 403.
    dev.post_json(
        "/api/v1/orgs/acme/virtual-keys",
        &json!({ "name": "unbounded", "cluster": "prod", "team": "ml", "budget_usd": Value::Null }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Valid key (10.0), then PATCH trying to raise to 25.0 -> 403.
    let valid = dev
        .post_json(
            "/api/v1/orgs/acme/virtual-keys",
            &json!({ "name": "ok-k", "cluster": "prod", "team": "ml", "budget_usd": 10.0 }),
        )
        .await
        .unwrap();
    valid.assert_status(StatusCode::CREATED);
    let etag = vk_etag(&valid);
    let key_id = vk_id(&valid.value());

    dev.request(
        Method::PATCH,
        &format!("/api/v1/orgs/acme/virtual-keys/{key_id}"),
        &[("if-match", &etag)],
        Some((
            "application/json".to_owned(),
            serde_json::to_vec(&json!({ "budget_usd": 25.0 }))
                .unwrap()
                .into(),
        )),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    let got = dev
        .get(&format!("/api/v1/orgs/acme/virtual-keys/{key_id}"))
        .await
        .unwrap()
        .value();
    let stored_budget = got["budget_usd"]
        .as_f64()
        .or_else(|| got["key"]["budget_usd"].as_f64());
    assert_eq!(stored_budget, Some(10.0));
}

#[tokio::test]
async fn t2_f08_developer_exceeding_allowed_models_or_providers_wildcard_empty_403() {
    let cluster = BootstrappedCluster::start(None).await;
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/ml",
            &json!({
                "name": "ML",
                "max_key_budget_usd": 50.0,
                "allowed_models": ["gpt-4o-mini"],
                "allowed_providers": ["openai"]
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let dev =
        create_team_member_client(&cluster, "dev-acl@acme.test", "pw-12345", "developer", "ml")
            .await;

    for bad_req in [
        json!({ "name": "m1", "cluster": "prod", "team": "ml", "budget_usd": 10.0, "allowed_models": ["gpt-4o"], "allowed_providers": ["openai"] }),
        json!({ "name": "m2", "cluster": "prod", "team": "ml", "budget_usd": 10.0, "allowed_models": ["*"], "allowed_providers": ["openai"] }),
        json!({ "name": "m3", "cluster": "prod", "team": "ml", "budget_usd": 10.0, "allowed_models": [], "allowed_providers": ["openai"] }),
        json!({ "name": "p1", "cluster": "prod", "team": "ml", "budget_usd": 10.0, "allowed_models": ["gpt-4o-mini"], "allowed_providers": ["anthropic"] }),
        json!({ "name": "p2", "cluster": "prod", "team": "ml", "budget_usd": 10.0, "allowed_models": ["gpt-4o-mini"], "allowed_providers": [] }),
    ] {
        dev.post_json("/api/v1/orgs/acme/virtual-keys", &bad_req)
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }
}

#[tokio::test]
async fn t2_f08_developer_cannot_access_other_user_or_other_team_keys_403() {
    let cluster = BootstrappedCluster::start(None).await;
    for t in ["alpha", "beta"] {
        cluster
            .client
            .put_json(
                &format!("/api/v1/orgs/acme/teams/{t}"),
                &json!({ "name": t, "max_key_budget_usd": 50.0 }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    }

    let dev_a = create_team_member_client(
        &cluster,
        "deva2@acme.test",
        "pw-12345",
        "developer",
        "alpha",
    )
    .await;
    let dev_b = create_team_member_client(
        &cluster,
        "devb2@acme.test",
        "pw-12345",
        "developer",
        "alpha",
    )
    .await;

    let vk_b = vk_id(
        &dev_b
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "b-key", "cluster": "prod", "team": "alpha", "budget_usd": 10.0 }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );
    let vk_beta = vk_id(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({ "name": "beta-key", "cluster": "prod", "team": "beta" }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );

    for target in [&vk_b, &vk_beta] {
        dev_a
            .get(&format!("/api/v1/orgs/acme/virtual-keys/{target}"))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        dev_a
            .patch_json(
                &format!("/api/v1/orgs/acme/virtual-keys/{target}"),
                &json!({ "enabled": false }),
            )
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        dev_a
            .post_json(
                &format!("/api/v1/orgs/acme/virtual-keys/{target}:rotate"),
                &json!({ "grace_seconds": 10 }),
            )
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        dev_a
            .post_empty(&format!("/api/v1/orgs/acme/virtual-keys/{target}:revoke"))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        dev_a
            .delete(&format!("/api/v1/orgs/acme/virtual-keys/{target}"))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }
}

#[tokio::test]
async fn t2_f08_team_lead_cannot_exceed_org_ceilings_or_touch_other_team_403() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/budgets/org/acme",
            &json!({ "limit_usd": 100.0, "window": "daily", "mode": "hard" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    for t in ["alpha", "beta"] {
        cluster
            .client
            .put_json(
                &format!("/api/v1/orgs/acme/teams/{t}"),
                &json!({ "name": t, "budget_usd": 50.0, "allowed_providers": ["openai"] }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    }

    let tl =
        create_team_member_client(&cluster, "tl-a@acme.test", "pw-12345", "team_lead", "alpha")
            .await;

    // Exceeds org budget (150 > 100) or org allowed_providers -> 403.
    tl.put_json(
        "/api/v1/orgs/acme/teams/alpha",
        &json!({ "name": "alpha", "budget_usd": 150.0 }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    tl.put_json(
        "/api/v1/orgs/acme/teams/alpha",
        &json!({ "name": "alpha", "allowed_providers": ["bedrock"] }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Touching another team -> 403.
    tl.put_json(
        "/api/v1/orgs/acme/teams/beta",
        &json!({ "name": "beta", "budget_usd": 10.0 }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    tl.post_json(
        "/api/v1/orgs/acme/virtual-keys",
        &json!({ "name": "cross-team", "cluster": "prod", "team": "beta", "budget_usd": 5.0 }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn t2_f08_team_unauthenticated_401_invalid_ceilings_400_etag_412_and_404() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .without_auth()
        .get("/api/v1/orgs/acme/teams")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    for bad_team in [
        json!({ "name": "Bad", "max_key_budget_usd": -1.0 }),
        json!({ "name": "Bad", "budget_usd": -10.0 }),
        json!({ "name": "Bad", "budget_window": "decade" }),
    ] {
        cluster
            .client
            .put_json("/api/v1/orgs/acme/teams/bad-team", &bad_team)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }

    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/teams/good-team",
            &json!({ "name": "Good" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json_if_match(
            "/api/v1/orgs/acme/teams/good-team",
            "\"wrong-etag\"",
            &json!({ "name": "Good 2" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");

    cluster
        .client
        .get("/api/v1/orgs/acme/teams/missing-team")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");
    cluster
        .client
        .delete("/api/v1/orgs/acme/teams/missing-team")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");
}

// =============================================================================
// Feature #9: AI Provider, Model Alias & Smart-Routing Boundaries (5 Tests)
// =============================================================================

#[tokio::test]
async fn t2_f09_ai_catalog_unknown_dialect_unresolved_secret_and_invalid_routing_400_422() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/providers/bad-dialect",
            &json!({ "dialect": "telepathy", "endpoint": "https://example.com" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/models/bad-strat",
            &json!({ "strategy": "magic_random", "targets": [{ "provider": "p", "model": "m" }] }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/models/zero-wt",
            &json!({ "strategy": "weighted", "targets": [{ "provider": "p", "model": "m", "weight": 0 }] }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/models/empty-targets",
            &json!({ "strategy": "priority", "targets": [] }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    // Unresolved Vault secret ref + unknown provider in target -> validate/publish fails 422.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/providers/unresolved",
            &json!({
                "preset": "openai",
                "dialect": "openai_compatible",
                "auth": { "type": "bearer", "api_key": "secret:does-not-exist" }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/models/dangling",
            &json!({ "strategy": "priority", "targets": [{ "provider": "ghost", "upstream": "ghost-up", "model": "m" }] }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation-failed");
}

#[tokio::test]
async fn t2_f09_pricing_import_malformed_negative_and_studio_etag_412_404() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_raw(
            "/api/v1/clusters/prod/ai/pricing:import",
            "application/json",
            "{malformed",
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/pricing:import",
            &json!([{ "model": "x" }]),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/pricing:import",
            &json!({ "neg": { "input_cost_per_token": -0.001, "output_cost_per_token": 0.001 } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    for sub in ["providers", "models"] {
        cluster
            .client
            .get(&format!("/api/v1/clusters/prod/ai/{sub}/missing-slug"))
            .await
            .unwrap()
            .assert_problem(StatusCode::NOT_FOUND, "not-found");
    }
    for sub in ["providers", "models", "guardrails", "cache"] {
        cluster
            .client
            .delete(&format!("/api/v1/clusters/prod/ai/{sub}/missing-slug"))
            .await
            .unwrap()
            .assert_problem(StatusCode::NOT_FOUND, "not-found");
    }

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/ai/cache/default",
            &json!({ "ttl_secs": 120 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json_if_match(
            "/api/v1/clusters/prod/ai/cache/default",
            "\"wrong-etag\"",
            &json!({ "ttl_secs": 240 }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");
}

#[tokio::test]
async fn t2_f09_ai_studio_rbac_403_and_allow_request_routing_overrides_acl_clamping() {
    let mock_oa = LlmMockServer::start().await;
    let mock_anth = LlmMockServer::start().await;
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "up_oa"
endpoints = ["{oa}"]

[[upstreams]]
name = "up_anth"
endpoints = ["{anth}"]

[[routes]]
id = "r_ovr"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "up_oa"
max_attempts = 2

[[routes.plugins]]
name = "ai-virtual-keys"
[routes.plugins.config]
sync_namespace = "ai.virtual_keys"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
allow_request_routing_overrides = true
[[routes.plugins.config.rules]]
pattern = "gpt-*"
targets = [{{ provider = "openai", upstream = "up_oa" }}, {{ provider = "anthropic", upstream = "up_anth" }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-oa" }}
[routes.plugins.config.providers.anthropic]
dialect = "anthropic"
auth = {{ type = "header", header = "x-api-key", api_key = "sk-anth" }}
"#,
        oa = mock_oa.base_url(),
        anth = mock_anth.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    cluster
        .client
        .without_auth()
        .put_json(
            "/api/v1/clusters/prod/ai/cache/default",
            &json!({ "ttl_secs": 60 }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    for role in ["developer", "auditor"] {
        let tok = create_role_token(&cluster, role, &format!("ai-studio-{role}")).await;
        let c = cluster.client.with_bearer(&tok);
        c.put_json(
            "/api/v1/clusters/prod/ai/providers/p1",
            &json!({ "preset": "openai", "dialect": "openai_compatible", "endpoint": "https://api.openai.com" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        c.post_json(
            "/api/v1/clusters/prod/ai/pricing:import",
            &json!({ "m": { "input_per_million_usd": 1.0, "output_per_million_usd": 1.0 } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }

    // Virtual key allows ONLY `openai`. Client tries OpenRouter override `provider: { only: ["anthropic"] }`.
    let node = spawn_synced_node(&cluster, "acl-clamp-node").await;
    let vk = vk_plaintext(
        &cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/virtual-keys",
                &json!({
                    "name": "oa-only-vk",
                    "cluster": "prod",
                    "allowed_providers": ["openai"]
                }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::CREATED)
            .value(),
    );

    let http = reqwest::Client::new();
    // Wait for Channel 2 sync on a valid request first.
    poll_until(Duration::from_secs(6), || async {
        let r = proxy_post(
            &http,
            &node.proxy_url(),
            "/v1/chat/completions",
            Some(("authorization", &format!("Bearer {vk}"))),
            &json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "ok" }] }),
        )
        .await;
        (r.status() == StatusCode::OK).then_some(())
    })
    .await;

    let escalated = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        Some(("authorization", &format!("Bearer {vk}"))),
        &json!({
            "model": "gpt-4o-mini",
            "provider": { "only": ["anthropic"] },
            "messages": [{ "role": "user", "content": "escape acl" }]
        }),
    )
    .await;
    assert!(
        matches!(
            escalated.status(),
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
        ),
        "expected 400 or 403, got {}",
        escalated.status()
    );
    assert!(mock_anth.requests().is_empty());
}

#[tokio::test]
async fn t2_f09_ai_router_unknown_model_exhausted_targets_and_context_window_guard() {
    let mock = LlmMockServer::start().await;
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "up_a"
endpoints = ["{m}"]

[[upstreams]]
name = "up_b"
endpoints = ["{m}"]

[[routes]]
id = "r_guard"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "up_a"
max_attempts = 2

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
auto_max_attempts = true
enforce_context_window = true

[[routes.plugins.config.rules]]
pattern = "small-ctx"
targets = [{{ provider = "openai", upstream = "up_a", context_window = 20 }}]

[[routes.plugins.config.rules]]
pattern = "two-target"
targets = [{{ provider = "openai", upstream = "up_a" }}, {{ provider = "openai", upstream = "up_b" }}]

[[routes.plugins]]
name = "ai-failover"
[routes.plugins.config]
retry_statuses = [503]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}
"#,
        m = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "router-neg-node").await;
    let http = reqwest::Client::new();

    // 1. Unknown model -> 404 model_not_found.
    let unk = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "nonexistent-model", "messages": [{ "role": "user", "content": "hi" }] }),
    )
    .await;
    assert_eq!(unk.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        unk.json::<Value>().await.unwrap()["error"]["code"],
        "model_not_found"
    );

    // 2. Context-window guard rejects oversized prompt before hitting upstream.
    let huge_prompt = "token ".repeat(200);
    let ctx_rej = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "small-ctx", "messages": [{ "role": "user", "content": huge_prompt }] }),
    )
    .await;
    assert_eq!(ctx_rej.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        ctx_rej.json::<Value>().await.unwrap()["error"]["code"],
        "context_length_exceeded"
    );
    assert!(mock.requests().is_empty());

    // 3. All fallback targets return 503 -> 503 propagated after max_attempts exhausted.
    mock.enqueue_rule(LlmMockRule {
        status: 503,
        ..Default::default()
    });
    mock.enqueue_rule(LlmMockRule {
        status: 503,
        ..Default::default()
    });
    let exh = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "two-target", "messages": [{ "role": "user", "content": "fail" }] }),
    )
    .await;
    assert_eq!(exh.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mock.requests().len(), 2);
}

#[tokio::test]
async fn t2_f09_key_pool_all_cooled_down_no_deadlock_and_cache_bypass_nondeterministic_500() {
    let mock = LlmMockServer::start().await;
    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "up_oa"
endpoints = ["{m}"]

[[routes]]
id = "r_pool_cache"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "up_oa"
max_attempts = 2

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
auto_max_attempts = true
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "up_oa" }}]

[[routes.plugins]]
name = "ai-cache"
[routes.plugins.config]
ttl_secs = 300
require_deterministic = true
emit_headers = true

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
response_headers = true
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
api_keys = ["sk-pool-a", "sk-pool-b"]
key_cooldown_ms = 5000
"#,
        m = mock.base_url()
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "pool-cache-neg-node").await;
    let http = reqwest::Client::new();

    // Cool down BOTH pooled keys with 429s -> next request when all cooled down must NOT deadlock.
    mock.enqueue_rule(LlmMockRule {
        status: 429,
        ..Default::default()
    });
    mock.enqueue_rule(LlmMockRule {
        status: 429,
        ..Default::default()
    });
    let r_429 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "gpt-4o-mini", "temperature": 0.7, "messages": [{ "role": "user", "content": "cool" }] }),
    )
    .await;
    assert_eq!(r_429.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3rd call when both keys are in 5000ms cooldown selects earliest-expiring key and succeeds (200).
    // Also temperature: 0.7 -> x-shunt-cache: bypass.
    let r_ok = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "gpt-4o-mini", "temperature": 0.7, "messages": [{ "role": "user", "content": "cool" }] }),
    )
    .await;
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_eq!(
        r_ok.headers()
            .get("x-shunt-cache")
            .and_then(|v| v.to_str().ok()),
        Some("bypass")
    );

    // Upstream 500 on deterministic temperature: 0 is NOT cached!
    mock.enqueue_rule(LlmMockRule {
        status: 500,
        ..Default::default()
    });
    let det_req = json!({ "model": "gpt-4o-mini", "temperature": 0, "messages": [{ "role": "user", "content": "err-no-cache" }] });
    let err500 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &det_req,
    )
    .await;
    assert_eq!(err500.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let after500 = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &det_req,
    )
    .await;
    assert_eq!(after500.status(), StatusCode::OK);
    assert_eq!(
        after500
            .headers()
            .get("x-shunt-cache")
            .and_then(|v| v.to_str().ok()),
        Some("miss")
    );
}

// =============================================================================
// Feature #10: Durable FinOps Spend Ledger & Exports Negative Cases (5 Tests)
// =============================================================================

#[tokio::test]
async fn t2_f10_finops_empty_period_zero_ledger_and_valid_header_only_csv() {
    let cluster = BootstrappedCluster::start(None).await;

    let s = cluster
        .client
        .get("/api/v1/orgs/acme/finops/summary")
        .await
        .unwrap();
    s.assert_status(StatusCode::OK);
    let sv = s.value();
    assert_eq!(sv["cost_nano_usd"].as_i64(), Some(0));
    assert_eq!(sv["saved_cost_nano_usd"].as_i64(), Some(0));
    assert_eq!(sv["total_requests"].as_u64(), Some(0));

    cluster
        .client
        .get("/api/v1/orgs/acme/finops/timeseries?granularity=hourly")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .get("/api/v1/orgs/acme/finops/breakdown?group_by=model")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let csv = cluster
        .client
        .get("/api/v1/orgs/acme/finops/export.csv")
        .await
        .unwrap();
    csv.assert_status(StatusCode::OK);
    assert!(
        csv.header("content-type")
            .unwrap_or_default()
            .contains("text/csv")
    );
    let csv_txt = csv.text();
    let lines: Vec<&str> = csv_txt.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("cost_nano_usd"));
}

#[tokio::test]
async fn t2_f10_finops_invalid_date_range_group_by_and_granularity_400() {
    let cluster = BootstrappedCluster::start(None).await;

    for path in [
        "/api/v1/orgs/acme/finops/summary?from=2026-12-01T00:00:00Z&to=2026-11-01T00:00:00Z",
        "/api/v1/orgs/acme/finops/summary?from=not-a-timestamp",
        "/api/v1/orgs/acme/finops/breakdown?group_by=bogus_dimension",
        "/api/v1/orgs/acme/finops/timeseries?granularity=yearly",
    ] {
        cluster
            .client
            .get(path)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }
}

#[tokio::test]
async fn t2_f10_finops_rbac_cross_org_and_cross_team_isolation_403() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_json("/api/v1/orgs", &json!({ "slug": "beta", "name": "Beta" }))
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    for t in ["team-a", "team-b"] {
        cluster
            .client
            .put_json(
                &format!("/api/v1/orgs/acme/teams/{t}"),
                &json!({ "name": t }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    }

    let acme_admin_tok = create_role_token(&cluster, "org_admin", "oa-fin").await;
    cluster
        .client
        .with_bearer(&acme_admin_tok)
        .get("/api/v1/orgs/beta/finops/summary")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    let dev_a = create_team_member_client(
        &cluster,
        "deva-fin@acme.test",
        "pw-12345",
        "developer",
        "team-a",
    )
    .await;
    for path in [
        "/api/v1/orgs/acme/finops/summary?team=team-b",
        "/api/v1/orgs/acme/finops/breakdown?group_by=model&team=team-b",
        "/api/v1/orgs/acme/finops/export.csv?team=team-b",
    ] {
        dev_a
            .get(path)
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }
}

#[tokio::test]
async fn t2_f10_finops_unauthenticated_401_and_ingest_bad_token_malformed_400() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_node_id, node_tok) = register_node_token(&cluster, "ingest-neg-node").await;

    cluster
        .client
        .without_auth()
        .get("/api/v1/orgs/acme/finops/summary")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Ingest without token or invalid token -> 401.
    for path in ["/ingest/v1/traces", "/ingest/v1/audit"] {
        cluster
            .client
            .without_auth()
            .post_json(path, &json!({}))
            .await
            .unwrap()
            .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
        cluster
            .client
            .with_bearer("shunt_nt_invalid_token")
            .post_json(path, &json!({}))
            .await
            .unwrap()
            .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    // Valid node token + malformed JSON -> 400 Bad Request, zero corrupted rows.
    let node_client = cluster.client.with_bearer(&node_tok);
    for path in ["/ingest/v1/traces", "/ingest/v1/audit"] {
        node_client
            .post_raw(path, "application/json", "{not-json")
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }
    assert_eq!(
        count_table_rows(cluster.console.db_path(), "ai_usage_events").unwrap(),
        0
    );
}

#[tokio::test]
async fn t2_f10_finops_high_volume_sub_cent_nano_usd_exact_integer_precision() {
    let cluster = BootstrappedCluster::start(None).await;
    let (_node_id, node_tok) = register_node_token(&cluster, "precision-node").await;
    let node_client = cluster.client.with_bearer(&node_tok);

    let base_ns = Utc::now().timestamp_nanos_opt().unwrap() as u64;
    let mut builder = OtlpTraceBuilder::new("shunt")
        .resource_attr("shunt.cluster", "prod")
        .resource_attr("shunt.org", "acme");

    for i in 0..1000u64 {
        let cost = if i < 983 { 333 } else { 334 }; // 983*333 + 17*334 = 333_017
        builder = builder.add_span(OtlpSpanInput {
            trace_id: OtlpTraceBuilder::random_trace_id(),
            span_id: OtlpTraceBuilder::random_span_id(),
            parent_span_id: None,
            name: "chat gpt-4o-mini".to_owned(),
            kind: 2,
            start_ns: base_ns + i * 1_000,
            end_ns: base_ns + i * 1_000 + 500,
            status_code: 1,
            status_message: None,
            attributes: vec![
                ("gen_ai.operation.name".to_owned(), json!("chat")),
                ("gen_ai.provider.name".to_owned(), json!("openai")),
                ("gen_ai.request.model".to_owned(), json!("gpt-4o-mini")),
                ("gen_ai.response.model".to_owned(), json!("gpt-4o-mini")),
                ("shunt.ai.team".to_owned(), json!("precision")),
                ("shunt.ai.cost_nano_usd".to_owned(), json!(cost)),
            ],
        });
    }

    node_client
        .post_json("/ingest/v1/traces", &builder.build())
        .await
        .unwrap()
        .assert_status(StatusCode::ACCEPTED);

    poll_until(Duration::from_secs(10), || async {
        (count_table_rows(cluster.console.db_path(), "ai_usage_events").unwrap_or(0) >= 1000)
            .then_some(())
    })
    .await;

    let expected: i64 = 333_017;
    let s = cluster
        .client
        .get("/api/v1/orgs/acme/finops/summary")
        .await
        .unwrap()
        .assert_status(StatusCode::OK)
        .value();
    assert_eq!(s["cost_nano_usd"].as_i64(), Some(expected));

    let ts = cluster
        .client
        .get("/api/v1/orgs/acme/finops/timeseries?granularity=daily")
        .await
        .unwrap()
        .assert_status(StatusCode::OK)
        .value();
    let ts_rows = ts["items"]
        .as_array()
        .or_else(|| ts.as_array())
        .expect("timeseries rows");
    let ts_sum: i64 = ts_rows
        .iter()
        .map(|r| r["cost_nano_usd"].as_i64().unwrap())
        .sum();
    assert_eq!(ts_sum, expected);

    let json_exp = cluster
        .client
        .get("/api/v1/orgs/acme/finops/export.json")
        .await
        .unwrap()
        .assert_status(StatusCode::OK)
        .value();
    let exp_rows = json_exp["events"]
        .as_array()
        .or_else(|| json_exp["items"].as_array())
        .or_else(|| json_exp.as_array())
        .expect("export rows");
    let exp_sum: i64 = exp_rows
        .iter()
        .map(|r| r["cost_nano_usd"].as_i64().unwrap())
        .sum();
    assert_eq!(exp_sum, expected);
}

// =============================================================================
// Feature #11: AI Playground & Guardrails Studio Boundaries & Negative (5 Tests)
// =============================================================================

#[tokio::test]
async fn t2_f11_guardrails_test_invalid_regex_unknown_preset_bad_status_400_422() {
    let cluster = BootstrappedCluster::start(None).await;

    for bad_cfg in [
        json!({
            "direction": "request",
            "text": "hello",
            "config": { "regex_rules": [{ "name": "bad", "pattern": "[unclosed", "action": "block" }] }
        }),
        json!({
            "direction": "request",
            "text": "hello",
            "config": { "presets": ["bogus_preset"] }
        }),
        json!({
            "direction": "request",
            "text": "hello",
            "config": { "presets": ["pii"], "redaction_mode": "scramble" }
        }),
        json!({
            "direction": "request",
            "text": "hello",
            "config": { "presets": ["pii"], "block_status": 200 }
        }),
    ] {
        let resp = cluster
            .client
            .post_json("/api/v1/clusters/prod/ai/guardrails:test", &bad_cfg)
            .await
            .unwrap();
        assert!(
            matches!(
                resp.status,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "expected 400 or 422, got {}: {}",
            resp.status,
            resp.text()
        );
    }
}

#[tokio::test]
async fn t2_f11_guardrails_luhn_ssn_ipv4_false_positive_rejection() {
    let cluster = BootstrappedCluster::start(None).await;

    let safe_samples = [
        "What is 2 + 2?",
        "Invalid Luhn card 4532 0151 1283 0367",
        "Zero card 0000-0000-0000-0000",
        "Invalid SSNs 000-45-6789, 666-45-6789, 900-45-6789",
        "Invalid IPv4 999.1.2.3",
    ];

    for text in safe_samples {
        let resp = cluster
            .client
            .post_json(
                "/api/v1/clusters/prod/ai/guardrails:test",
                &json!({
                    "direction": "request",
                    "text": text,
                    "config": { "presets": ["pii", "secrets"], "action": "redact" }
                }),
            )
            .await
            .unwrap();
        resp.assert_status(StatusCode::OK);
        let v = resp.value();
        assert_eq!(
            v["effective_action"], "allow",
            "false positive on `{text}`: {v}"
        );
        assert_eq!(v["blocked"], false);
        assert_eq!(v["redacted"], false);
        assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    }
}

#[tokio::test]
async fn t2_f11_guardrails_policy_filters_and_stream_violation_modes() {
    let cluster = BootstrappedCluster::start(None).await;

    // Policy: max_messages = 2 -> 3 messages blocks.
    let r_msgs = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/guardrails:test",
            &json!({
                "stage": "pre_request",
                "payload": {
                    "messages": [
                        { "role": "user", "content": "1" },
                        { "role": "assistant", "content": "2" },
                        { "role": "user", "content": "3" }
                    ]
                },
                "config": { "policy": { "max_messages": 2 } }
            }),
        )
        .await
        .unwrap();
    r_msgs.assert_status(StatusCode::OK);
    assert_eq!(r_msgs.value()["effective_action"], "block");

    // Policy: blocked_roles = ["system"] -> blocks.
    let r_role = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/guardrails:test",
            &json!({
                "stage": "pre_request",
                "payload": {
                    "messages": [{ "role": "system", "content": "be helpful" }]
                },
                "config": { "policy": { "blocked_roles": ["system"] } }
            }),
        )
        .await
        .unwrap();
    r_role.assert_status(StatusCode::OK);
    assert_eq!(r_role.value()["effective_action"], "block");

    // Policy: skip_models = ["trusted-*"] -> skips PII detection on trusted-v1.
    let r_skip = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/ai/guardrails:test",
            &json!({
                "stage": "pre_request",
                "model": "trusted-v1",
                "text": "Email alice@acme.com",
                "config": { "presets": ["pii"], "action": "redact", "policy": { "skip_models": ["trusted-*"] } }
            }),
        )
        .await
        .unwrap();
    r_skip.assert_status(StatusCode::OK);
    assert_eq!(r_skip.value()["effective_action"], "allow");
    assert_eq!(r_skip.value()["redacted"], false);

    // Live SSE stream violation modes: `redact_and_stop` vs `abort`.
    let sse_mock = LlmMockServer::start().await;
    sse_mock.set_default_rule(LlmMockRule {
        response_text: "Safe prefix before forbidden_leak_secret".to_owned(),
        ..Default::default()
    });
    let stream_toml = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_openai"
endpoints = ["{m}"]

[[routes]]
id = "r_redact_stop"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-guardrails"
[routes.plugins.config]
direction = "response"
on_stream_violation = "redact_and_stop"
keyword_rules = [{{ name = "leak_kw", keywords = ["forbidden_leak_secret"], direction = "response", action = "block" }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}

[[routes]]
id = "r_abort"
path_exact = "/v1/responses"
methods = ["POST"]
upstream = "ai_openai"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_openai" }}]

[[routes.plugins]]
name = "ai-guardrails"
[routes.plugins.config]
direction = "response"
on_stream_violation = "abort"
keyword_rules = [{{ name = "leak_kw", keywords = ["forbidden_leak_secret"], direction = "response", action = "block" }}]

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}
"#,
        m = sse_mock.base_url()
    );
    let stream_cluster = BootstrappedCluster::start(Some(&stream_toml)).await;
    let stream_node = spawn_synced_node(&stream_cluster, "stream-viol-node").await;
    let http = reqwest::Client::new();

    let rs_resp = proxy_post(
        &http,
        &stream_node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "gpt-4o-mini", "stream": true, "messages": [{ "role": "user", "content": "hi" }] }),
    )
    .await;
    assert_eq!(rs_resp.status(), StatusCode::OK);
    let rs_body = rs_resp.text().await.unwrap();
    assert!(!rs_body.contains("forbidden_leak_secret"));
    assert!(rs_body.contains("content_filter") || rs_body.contains("[DONE]"));

    let ab_resp = proxy_post(
        &http,
        &stream_node.proxy_url(),
        "/v1/responses",
        None,
        &json!({ "model": "gpt-4o-mini", "stream": true, "input": "hi" }),
    )
    .await;
    let ab_body = ab_resp.text().await.unwrap_or_default();
    assert!(!ab_body.contains("forbidden_leak_secret"));
}

#[tokio::test]
async fn t2_f11_playground_and_guardrails_rbac_401_403_and_zero_nodes_error() {
    let cluster = BootstrappedCluster::start(None).await;

    // Unauthenticated -> 401.
    let anon = cluster.client.without_auth();
    anon.post_json(
        "/api/v1/clusters/prod/ai/guardrails:test",
        &json!({ "direction": "request", "text": "hi" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    anon.post_json(
        "/api/v1/clusters/prod/ai/playground:run",
        &json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Auditor cannot mutate guardrails or execute playground:run -> 403.
    let aud_tok = create_role_token(&cluster, "auditor", "aud-pg").await;
    let aud = cluster.client.with_bearer(&aud_tok);
    aud.put_json(
        "/api/v1/clusters/prod/ai/guardrails/default",
        &json!({ "presets": ["pii"] }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    aud.post_json(
        "/api/v1/clusters/prod/ai/playground:run",
        &json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Developer cannot mutate cluster guardrails (403), CAN call guardrails:test (200).
    let dev_tok = create_role_token(&cluster, "developer", "dev-pg").await;
    let dev = cluster.client.with_bearer(&dev_tok);
    dev.put_json(
        "/api/v1/clusters/prod/ai/guardrails/default",
        &json!({ "presets": ["pii"] }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    dev.post_json(
        "/api/v1/clusters/prod/ai/guardrails:test",
        &json!({ "direction": "request", "text": "hello", "config": { "presets": ["pii"] } }),
    )
    .await
    .unwrap()
    .assert_status(StatusCode::OK);

    // Zero online nodes -> structured non-500 Problem Details on playground:run.
    let no_nodes = dev
        .post_json(
            "/api/v1/clusters/prod/ai/playground:run",
            &json!({ "model": "gpt-4o-mini", "messages": [{ "role": "user", "content": "hi" }] }),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            no_nodes.status,
            StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::UNPROCESSABLE_ENTITY
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
        ),
        "expected structured error when 0 nodes online, got {}: {}",
        no_nodes.status,
        no_nodes.text()
    );
}

#[tokio::test]
async fn t2_f11_guardrails_streaming_split_secret_across_sse_chunks_redacted() {
    // Spawn local axum SSE server splitting an OpenAI API key across two consecutive SSE chunks.
    async fn handle_split_sse() -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>
    {
        let c1 = json!({
            "id": "chatcmpl-split-1",
            "object": "chat.completion.chunk",
            "model": "gpt-4o-mini",
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant", "content": "Token: sk-proj-1234567890" },
                "finish_reason": Value::Null
            }]
        });
        let c2 = json!({
            "id": "chatcmpl-split-1",
            "object": "chat.completion.chunk",
            "model": "gpt-4o-mini",
            "choices": [{
                "index": 0,
                "delta": { "content": "abcdefghij1234 done" },
                "finish_reason": Value::Null
            }]
        });
        let c3 = json!({
            "id": "chatcmpl-split-1",
            "object": "chat.completion.chunk",
            "model": "gpt-4o-mini",
            "choices": [{
                "index": 0,
                "delta": {},
                "finish_reason": "stop"
            }]
        });
        let events = vec![
            Ok(Event::default().data(c1.to_string())),
            Ok(Event::default().data(c2.to_string())),
            Ok(Event::default().data(c3.to_string())),
            Ok(Event::default().data("[DONE]")),
        ];
        Sse::new(stream::iter(events))
    }

    let app = Router::new().route("/v1/chat/completions", post(handle_split_sse));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let toml_cfg = format!(
        r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 2000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[[upstreams]]
name = "ai_split"
endpoints = ["http://{addr}"]

[[routes]]
id = "r_split"
path_exact = "/v1/chat/completions"
methods = ["POST"]
upstream = "ai_split"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
[[routes.plugins.config.rules]]
pattern = "*"
targets = [{{ provider = "openai", upstream = "ai_split" }}]

[[routes.plugins]]
name = "ai-guardrails"
[routes.plugins.config]
presets = ["secrets"]
direction = "both"
action = "redact"
redaction_mode = "mask"
stream_holdback_chars = 64

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config]
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
auth = {{ type = "bearer", api_key = "sk-mock" }}
"#
    );
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;
    let node = spawn_synced_node(&cluster, "split-secret-node").await;

    let http = reqwest::Client::new();
    let resp = proxy_post(
        &http,
        &node.proxy_url(),
        "/v1/chat/completions",
        None,
        &json!({ "model": "gpt-4o-mini", "stream": true, "messages": [{ "role": "user", "content": "hi" }] }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert!(!body.contains("sk-proj-1234567890"));
    assert!(!body.contains("abcdefghij1234"));
    assert!(body.contains("[REDACTED:OPENAI_API_KEY]"));

    mock_task.abort();
}
