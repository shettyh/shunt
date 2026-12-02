use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Value, json};
use shunt_console_e2e::client::ConsoleClient;
use shunt_console_e2e::fixtures::{
    minimal_http_toml, minimal_http_toml_with_health, rich_roundtrip_toml,
};
use shunt_console_e2e::harness::{
    BootstrappedCluster, ConsoleProcess, ShuntNodeOpts, ShuntNodeProcess, TestWorkspace,
    poll_until, run_console_audit_verify, run_console_bootstrap, run_console_export,
    run_console_migrate,
};
use shunt_console_e2e::mocks::{HttpEchoMock, HttpMockBehavior};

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

fn hook_mask_is_empty_or_sync_only(val: &Value) -> bool {
    !hook_mask_has(val, "request_body_buffered")
        && !hook_mask_has(val, "request_body_stream")
        && !hook_mask_has(val, "response_body_inspected")
        && !hook_mask_has(val, "response_body_stream")
}

// =============================================================================
// Feature #1: Multi-cluster fleet inventory & heartbeats (5 Baseline Runnable)
// =============================================================================

#[tokio::test]
async fn t1_f01_multi_cluster_inventory_and_node_enrollment() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Create second cluster `staging` in the same org and publish Rev #1.
    let c2_resp = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({
                "slug": "staging",
                "name": "Staging",
                "environment": "staging",
                "import_toml": toml_cfg,
            }),
        )
        .await
        .unwrap();
    c2_resp.assert_status(StatusCode::CREATED);

    let pub_c2 = cluster
        .client
        .post_json(
            "/api/v1/clusters/staging/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "initial staging" }),
        )
        .await
        .unwrap();
    pub_c2.assert_status(StatusCode::CREATED);

    // Create cluster-scoped bootstrap tokens with default_labels.
    let mut prod_defaults = BTreeMap::new();
    prod_defaults.insert("region".to_owned(), "us-east-1".to_owned());
    prod_defaults.insert("tier".to_owned(), "edge".to_owned());
    let bt_prod = cluster
        .create_bootstrap_token("prod", "prod-edge", prod_defaults, Some(2), Some(24))
        .await;
    let bt_prod_tok = bt_prod["plaintext_token"].as_str().unwrap().to_owned();

    let mut stg_defaults = BTreeMap::new();
    stg_defaults.insert("region".to_owned(), "eu-west-1".to_owned());
    let bt_stg = cluster
        .create_bootstrap_token("staging", "stg-edge", stg_defaults, Some(2), Some(24))
        .await;
    let bt_stg_tok = bt_stg["plaintext_token"].as_str().unwrap().to_owned();

    // Verify bootstrap-token `default_labels` merge + explicit override precedence
    // deterministically via `POST /cp/v1/nodes/register` + `GET .../nodes` prior
    // to live heartbeat overwrite (`record_node_heartbeat` persists `--node-labels`).
    let prod_reg = cluster
        .client
        .with_bearer(&bt_prod_tok)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "reg-prod-check",
                "shunt_version": "0.1.0",
                "labels": { "ring": "stable", "tier": "override" }
            }),
        )
        .await
        .unwrap();
    prod_reg.assert_status(StatusCode::CREATED);
    let prod_reg_id = prod_reg.value()["node_id"].as_str().unwrap().to_owned();

    let prod_reg_nodes = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    let prod_reg_node = prod_reg_nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == prod_reg_id)
        .expect("registered prod node present");
    assert_eq!(prod_reg_node["labels"]["region"], "us-east-1");
    assert_eq!(prod_reg_node["labels"]["tier"], "override");
    assert_eq!(prod_reg_node["labels"]["ring"], "stable");

    let stg_reg = cluster
        .client
        .with_bearer(&bt_stg_tok)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "staging",
                "node_name": "reg-stg-check",
                "shunt_version": "0.1.0",
                "labels": { "ring": "stable" }
            }),
        )
        .await
        .unwrap();
    stg_reg.assert_status(StatusCode::CREATED);
    let stg_reg_id = stg_reg.value()["node_id"].as_str().unwrap().to_owned();

    let stg_reg_nodes = cluster
        .client
        .get("/api/v1/clusters/staging/nodes")
        .await
        .unwrap()
        .value();
    let stg_reg_node = stg_reg_nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == stg_reg_id)
        .expect("registered staging node present");
    assert_eq!(stg_reg_node["labels"]["region"], "eu-west-1");
    assert_eq!(stg_reg_node["labels"]["ring"], "stable");

    // Spawn 1 live `shunt` node per cluster; prod node passes `--node-labels` with `tier=override`.
    let mut n1_opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", bt_prod_tok);
    n1_opts.node_name = Some("edge-prod-1".to_owned());
    n1_opts.node_labels = Some("ring=stable,tier=override".to_owned());
    let _node1 = cluster.spawn_node(n1_opts).await;

    let mut n2_opts = ShuntNodeOpts::new(cluster.console.base_url(), "staging", bt_stg_tok);
    n2_opts.node_name = Some("edge-stg-1".to_owned());
    n2_opts.node_labels = Some("ring=stable".to_owned());
    let _node2 = cluster.spawn_node(n2_opts).await;

    let prod_nodes = cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.iter().any(|n| {
                n["name"] == "edge-prod-1" && n["status"] == "synced" && n["active_revision"] == 1
            })
        })
        .await;
    assert!(
        prod_nodes
            .iter()
            .all(|n| n["name"] != "edge-stg-1" && n["name"] != "reg-stg-check"),
        "staging nodes leaked into prod inventory: {prod_nodes:?}"
    );
    let prod_live = prod_nodes
        .iter()
        .find(|n| n["name"] == "edge-prod-1")
        .unwrap();
    assert_eq!(prod_live["labels"]["ring"], "stable");
    assert_eq!(prod_live["labels"]["tier"], "override");
    assert_eq!(prod_live["active_revision"], 1);
    assert!(
        prod_live["active_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    let stg_nodes = cluster
        .wait_for_nodes_matching("staging", Duration::from_secs(12), |nodes| {
            nodes.iter().any(|n| {
                n["name"] == "edge-stg-1" && n["status"] == "synced" && n["active_revision"] == 1
            })
        })
        .await;
    assert!(
        stg_nodes
            .iter()
            .all(|n| n["name"] != "edge-prod-1" && n["name"] != "reg-prod-check"),
        "prod nodes leaked into staging inventory: {stg_nodes:?}"
    );
    let stg_live = stg_nodes
        .iter()
        .find(|n| n["name"] == "edge-stg-1")
        .unwrap();
    assert_eq!(stg_live["labels"]["ring"], "stable");
    assert_eq!(stg_live["active_revision"], 1);
    assert!(
        stg_live["active_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
}

#[tokio::test]
async fn t1_f01_heartbeat_runtime_status_and_upstream_health() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml_with_health("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("health-node".to_owned());
    let node = cluster.spawn_node(opts).await;

    // Issue a proxy request to verify data plane + upstream health are live.
    let http = reqwest::Client::new();
    let proxy_resp = http
        .get(format!("{}/api/ping", node.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_resp.status(), StatusCode::OK);

    let nodes = cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1
                && nodes[0]["status"] == "synced"
                && nodes[0]["runtime_status"]["upstreams"]
                    .as_array()
                    .is_some_and(|u| !u.is_empty())
        })
        .await;

    let n = &nodes[0];
    assert!(n["last_reload_error"].is_null());
    assert!(
        !n["last_heartbeat_at"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    let upstreams = n["runtime_status"]["upstreams"].as_array().unwrap();
    assert_eq!(upstreams[0]["id"], "backend");
    assert_eq!(upstreams[0]["healthy_endpoints"], 1);
    assert_eq!(upstreams[0]["total_endpoints"], 1);
}

#[tokio::test]
async fn t1_f01_node_label_patch_triggers_topology_reassignment() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Add a canary route and publish Rev #2 to ring=canary.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/canary_r",
            &json!({
                "spec": { "id": "canary_r", "path_prefix": "/canary", "upstream": "backend" }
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

    // Enroll a node directly over Channel 1 so no competing heartbeat overwrites labels_json.
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "sse-label-node",
                "shunt_version": "0.1.0",
                "labels": { "ring": "stable" }
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let reg_json = reg.value();
    let node_id = reg_json["node_id"].as_str().unwrap().to_owned();
    let node_token = reg_json["node_token"].as_str().unwrap().to_owned();

    let node_client = cluster.client.with_bearer(&node_token);
    let mut sse = node_client
        .sse(
            &format!("/cp/v1/clusters/prod/topology/watch?node_id={node_id}"),
            &[],
            None,
        )
        .await
        .unwrap();

    let ev1 = sse
        .wait_for(Duration::from_secs(5), |e| {
            e.event.as_deref() == Some("revision")
        })
        .await
        .unwrap();
    let p1: Value = serde_json::from_str(&ev1.data).unwrap();
    assert_eq!(p1["revision"], 1);

    // Patch labels to `ring=canary`.
    cluster
        .client
        .patch_json(
            &format!("/api/v1/clusters/prod/nodes/{node_id}/labels"),
            &json!({ "labels": { "ring": "canary" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    let ev2 = sse
        .wait_for(Duration::from_secs(5), |e| {
            e.event.as_deref() == Some("revision")
        })
        .await
        .unwrap();
    let p2: Value = serde_json::from_str(&ev2.data).unwrap();
    assert_eq!(p2["revision"], 2);

    let nodes = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    let found = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == node_id)
        .unwrap();
    assert_eq!(found["labels"]["ring"], "canary");
    assert_eq!(found["target_revision"], 2);

    let audit = cluster
        .client
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .value();
    assert!(audit.as_array().unwrap().iter().any(|entry| {
        entry["action"] == "node.labels.update" && entry["resource_id"] == node_id
    }));
}

#[tokio::test]
async fn t1_f01_node_state_transitions_converging_lagging_synced() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let rev1 = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1")
        .await
        .unwrap()
        .value();
    let rev1_digest = rev1["digest"].as_str().unwrap().to_owned();

    // Register node.
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "state-machine-node",
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_id = reg.value()["node_id"].as_str().unwrap().to_owned();
    let node_token = reg.value()["node_token"].as_str().unwrap().to_owned();
    let node_client = cluster.client.with_bearer(&node_token);

    // Publish Rev #2 to `*`.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/r2",
            &json!({ "spec": { "id": "r2", "path_prefix": "/r2", "upstream": "backend" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let rev2 = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "rev2" }),
        )
        .await
        .unwrap()
        .value();
    let rev2_digest = rev2["digest"].as_str().unwrap().to_owned();

    // Heartbeat reporting Rev #1 within 30s -> `converging`.
    node_client
        .post_json(
            &format!("/cp/v1/nodes/{node_id}/heartbeat"),
            &json!({
                "node_id": node_id,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 1,
                "active_digest": rev1_digest,
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    let n = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert_eq!(n[0]["status"], "converging");

    // Mutate Channel 2 state -> head_seq > 0.
    let ev = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k1",
            &json!({ "value": { "enabled": true } }),
        )
        .await
        .unwrap()
        .value();
    let head_seq = ev["seq"].as_u64().unwrap();

    // Heartbeat with Rev #2 but empty synced_seqs -> `lagging`.
    node_client
        .post_json(
            &format!("/cp/v1/nodes/{node_id}/heartbeat"),
            &json!({
                "node_id": node_id,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 2,
                "active_digest": rev2_digest,
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    let n = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert_eq!(n[0]["status"], "lagging");

    // Heartbeat with matching synced_seqs -> `synced`.
    node_client
        .post_json(
            &format!("/cp/v1/nodes/{node_id}/heartbeat"),
            &json!({
                "node_id": node_id,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 2,
                "active_digest": rev2_digest,
                "synced_seqs": { "ai.virtual_keys": head_seq },
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    let n = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert_eq!(n[0]["status"], "synced");
}

#[tokio::test]
async fn t1_f01_delete_node_removes_from_inventory_and_revokes_token() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "ephemeral-node",
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_id = reg.value()["node_id"].as_str().unwrap().to_owned();
    let node_token = reg.value()["node_token"].as_str().unwrap().to_owned();

    let list_before = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert_eq!(list_before.as_array().unwrap().len(), 1);

    cluster
        .client
        .delete(&format!("/api/v1/clusters/prod/nodes/{node_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    let list_after = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert!(list_after.as_array().unwrap().is_empty());

    // Deleted node's token must be rejected with 401.
    let hb = cluster
        .client
        .with_bearer(&node_token)
        .post_json(
            &format!("/cp/v1/nodes/{node_id}/heartbeat"),
            &json!({
                "node_id": node_id,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 1,
                "active_digest": "sha256:00",
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap();
    hb.assert_status(StatusCode::UNAUTHORIZED);

    let audit = cluster
        .client
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .value();
    assert!(
        audit
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "node.delete" && e["resource_id"] == node_id)
    );
}

// =============================================================================
// Feature #2: Canary rollouts, promotion, rollback & diff (2 Baseline + 3 M1)
// =============================================================================

#[tokio::test]
async fn t1_f02_canary_ring_targeted_publish_isolates_stable_nodes() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut canary_opts =
        ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    canary_opts.node_name = Some("canary-1".to_owned());
    canary_opts.node_labels = Some("ring=canary".to_owned());
    let canary = cluster.spawn_node(canary_opts).await;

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

    // Add /canary-only route and publish Rev #2 strictly to ring=canary.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/canary_only",
            &json!({
                "spec": { "id": "canary_only", "path_prefix": "/canary-only", "upstream": "backend" }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "ring=canary", "notes": "canary test" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let nodes = cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes
                .iter()
                .find(|n| n["name"] == "canary-1")
                .is_some_and(|n| n["active_revision"] == 2 && n["status"] == "synced")
        })
        .await;
    let stable_rec = nodes.iter().find(|n| n["name"] == "stable-1").unwrap();
    assert_eq!(stable_rec["active_revision"], 1);

    let http = reqwest::Client::new();
    let canary_hit = http
        .get(format!("{}/canary-only/check", canary.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(canary_hit.status(), StatusCode::OK);

    let stable_miss = http
        .get(format!("{}/canary-only/check", stable.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(stable_miss.status(), StatusCode::NOT_FOUND);

    let stable_base = http
        .get(format!("{}/api/health", stable.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(stable_base.status(), StatusCode::OK);
}

#[tokio::test]
async fn t1_f02_export_revision_toml_matches_compiled_and_cli_export() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let plaintext = "super-secret-plaintext-12345";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/upstream-api-key",
            &json!({
                "description": "Upstream key",
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "vault",
                "value": plaintext
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/global_plugin/hdr",
            &json!({
                "spec": {
                    "name": "header-rewrite",
                    "config": {
                        "request_set": { "x-api-key": "secret:upstream-api-key" }
                    }
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "with secret ref" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let export_resp = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/2/export.toml")
        .await
        .unwrap();
    export_resp.assert_status(StatusCode::OK);
    let ct = export_resp.header("content-type").unwrap_or_default();
    assert!(ct.contains("application/toml"), "content-type={ct}");
    let cd = export_resp
        .header("content-disposition")
        .unwrap_or_default();
    assert!(cd.contains("filename=\"shunt.toml\""), "cd={cd}");

    let http_toml = export_resp.text();
    assert!(http_toml.contains("secret:upstream-api-key"));
    assert!(!http_toml.contains(plaintext));

    let cli_out = run_console_export(
        cluster.console.db_url(),
        cluster.console.master_key(),
        "prod",
        Some(2),
    );
    assert!(cli_out.status.success(), "stderr={}", cli_out.stderr);
    assert_eq!(cli_out.stdout, http_toml);
}

#[tokio::test]
async fn t1_f02_promote_canary_revision_to_all_nodes() {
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

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/canary_only",
            &json!({ "spec": { "id": "canary_only", "path_prefix": "/canary-only", "upstream": "backend" } }),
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
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes
                .iter()
                .find(|n| n["name"] == "canary-1")
                .is_some_and(|n| n["active_revision"] == 2)
        })
        .await;

    let promote = cluster
        .client
        .post_json("/api/v1/clusters/prod/revisions/2:promote", &json!({}))
        .await
        .unwrap();
    promote.assert_status(StatusCode::OK);
    let cls = promote.value();
    assert_eq!(cls["ring_assignments"]["*"], 2);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes
                .iter()
                .all(|n| n["active_revision"] == 2 && n["status"] == "synced")
        })
        .await;

    let http = reqwest::Client::new();
    let stable_hit = http
        .get(format!("{}/canary-only/ok", stable.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(stable_hit.status(), StatusCode::OK);
}

#[tokio::test]
async fn t1_f02_rollback_reverts_channel1_leaving_channel2_untouched() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("canary-rb".to_owned());
    opts.node_labels = Some("ring=canary".to_owned());
    let node = cluster.spawn_node(opts).await;

    // Publish Rev #2 (`*`), then Rev #3 (`ring=canary`).
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/r2",
            &json!({ "spec": { "id": "r2", "path_prefix": "/v2-route", "upstream": "backend" } }),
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
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/r3",
            &json!({ "spec": { "id": "r3", "path_prefix": "/v3-route", "upstream": "backend" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "ring=canary", "notes": "rev3 canary" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes.len() == 1 && nodes[0]["active_revision"] == 3 && nodes[0]["status"] == "synced"
        })
        .await;

    // Mutate Channel 2 state (`ai.virtual_keys`).
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/vk_keep",
            &json!({ "value": { "id": "vk_keep", "active": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/vk_revoke",
            &json!({ "value": { "id": "vk_revoke", "active": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .delete("/api/v1/clusters/prod/state/ai.virtual_keys/vk_revoke")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Rollback to Rev #2 via canonical `:rollback`.
    let rb = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions/2:rollback",
            &json!({ "ring_selector": "*" }),
        )
        .await
        .unwrap();
    rb.assert_status(StatusCode::OK);
    let cls = rb.value();
    assert_eq!(cls["ring_assignments"]["*"], 2);
    assert!(cls["ring_assignments"].get("ring=canary").is_none());

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(20), |nodes| {
            nodes.len() == 1 && nodes[0]["active_revision"] == 2
        })
        .await;

    let http = reqwest::Client::new();
    let v3_resp = http
        .get(format!("{}/v3-route/x", node.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(v3_resp.status(), StatusCode::NOT_FOUND);
    let v2_resp = http
        .get(format!("{}/v2-route/x", node.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(v2_resp.status(), StatusCode::OK);

    // Channel 2 state must be completely untouched by Channel 1 rollback.
    let state = cluster
        .client
        .get("/api/v1/clusters/prod/state/ai.virtual_keys")
        .await
        .unwrap()
        .value();
    let items = state["items"].as_array().unwrap();
    assert!(items.iter().any(|i| i["item_key"] == "vk_keep"));
    assert!(!items.iter().any(|i| i["item_key"] == "vk_revoke"));
}

#[tokio::test]
async fn t1_f02_revision_diff_structured_and_unified_toml() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let secret_plain = "diff-secret-value-never-exposed";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/my-tok",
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
            "/api/v1/clusters/prod/resources/upstream/svc2",
            &json!({ "spec": { "name": "svc2", "endpoints": [mock.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/v2_route",
            &json!({
                "spec": {
                    "id": "v2_route",
                    "path_prefix": "/v2",
                    "upstream": "svc2",
                    "plugins": [{
                        "name": "header-rewrite",
                        "config": { "request_set": { "x-tok": "secret:my-tok" } }
                    }]
                }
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

    let diff_resp = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/2/diff?against=1")
        .await
        .unwrap();
    diff_resp.assert_status(StatusCode::OK);
    let body_text = diff_resp.text();
    assert!(!body_text.contains(secret_plain));
    let val = diff_resp.value();
    assert!(body_text.contains("v2_route") || body_text.contains("svc2"));
    assert!(
        val.as_object().is_some_and(|obj| !obj.is_empty()),
        "diff response should be a non-empty JSON object: {val}"
    );
}

// =============================================================================
// Feature #3: PluginSchemaRegistry (5 M1 Target)
// =============================================================================

#[tokio::test]
async fn t1_f03_plugin_schemas_lists_all_three_packs_and_canonical_plugins() {
    let cluster = BootstrappedCluster::start(None).await;
    let resp = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    resp.assert_status(StatusCode::OK);
    let list = resp.value();
    let arr = list.as_array().expect("schemas array");
    assert!(
        arr.len() >= 25,
        "expected canonical plugin catalog, got {}",
        arr.len()
    );

    let packs: HashSet<&str> = arr.iter().filter_map(|p| p["pack"].as_str()).collect();
    assert!(packs.contains("core"));
    assert!(packs.contains("ai"));
    assert!(packs.contains("mcp"));

    let names: HashSet<&str> = arr.iter().filter_map(|p| p["name"].as_str()).collect();
    for expected in [
        "request-id",
        "jwt-auth",
        "rate-limit",
        "header-rewrite",
        "ai-virtual-keys",
        "ai-model-router",
        "ai-guardrails",
        "mcp-auth",
        "mcp-router",
        "mcp-guardrails",
    ] {
        assert!(names.contains(expected), "missing plugin `{expected}`");
    }
}

#[tokio::test]
async fn t1_f03_plugin_schemas_valid_json_schema_2020_12() {
    let cluster = BootstrappedCluster::start(None).await;
    let resp = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    resp.assert_status(StatusCode::OK);
    let arr = resp.value().as_array().unwrap().clone();

    for item in &arr {
        let name = item["name"].as_str().unwrap();
        let schema = &item["config_schema"];
        assert!(
            schema.is_object(),
            "plugin `{name}` config_schema not object"
        );
        assert_eq!(
            schema["type"], "object",
            "plugin `{name}` config_schema.type must be object"
        );
    }

    let hdr = arr.iter().find(|p| p["name"] == "header-rewrite").unwrap();
    assert!(hdr["config_schema"]["properties"].is_object());
    let rl = arr.iter().find(|p| p["name"] == "rate-limit").unwrap();
    assert!(rl["config_schema"]["properties"].is_object());
    let gr = arr.iter().find(|p| p["name"] == "ai-guardrails").unwrap();
    assert!(gr["config_schema"]["properties"].is_object());
}

#[tokio::test]
async fn t1_f03_plugin_schemas_hook_mask_and_fast_path_accuracy() {
    let cluster = BootstrappedCluster::start(None).await;
    let resp = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    resp.assert_status(StatusCode::OK);
    let arr = resp.value().as_array().unwrap().clone();

    for sync_name in ["request-id", "ip-filter", "header-rewrite"] {
        let p = arr.iter().find(|d| d["name"] == sync_name).unwrap();
        assert_eq!(
            p["fast_path_sync"], true,
            "expected `{sync_name}` fast_path_sync == true"
        );
        assert!(
            hook_mask_is_empty_or_sync_only(&p["hook_mask"]),
            "sync plugin `{sync_name}` should not buffer bodies: {}",
            p["hook_mask"]
        );
    }

    let ai_router = arr.iter().find(|d| d["name"] == "ai-model-router").unwrap();
    assert_eq!(ai_router["fast_path_sync"], true);
    assert!(hook_mask_has(
        &ai_router["hook_mask"],
        "request_body_buffered"
    ));
    assert!(!hook_mask_is_empty_or_sync_only(&ai_router["hook_mask"]));

    let mcp_router = arr.iter().find(|d| d["name"] == "mcp-router").unwrap();
    assert_eq!(mcp_router["fast_path_sync"], true);
    assert!(hook_mask_has(
        &mcp_router["hook_mask"],
        "request_body_buffered"
    ));
    assert!(!hook_mask_is_empty_or_sync_only(&mcp_router["hook_mask"]));

    let compression = arr.iter().find(|d| d["name"] == "compression").unwrap();
    assert_eq!(compression["fast_path_sync"], true);
    assert!(hook_mask_has(
        &compression["hook_mask"],
        "response_body_stream"
    ));
    assert!(!hook_mask_is_empty_or_sync_only(&compression["hook_mask"]));
}

#[tokio::test]
async fn t1_f03_plugin_schemas_secret_fields_and_ordering_hints() {
    let cluster = BootstrappedCluster::start(None).await;
    let resp = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    resp.assert_status(StatusCode::OK);
    let arr = resp.value().as_array().unwrap().clone();

    let jwt = arr.iter().find(|d| d["name"] == "jwt-auth").unwrap();
    assert!(jwt["secret_fields"].is_array());
    assert!(
        !jwt["secret_fields"].as_array().unwrap().is_empty(),
        "jwt-auth should advertise secret_fields"
    );

    let ai_vk = arr.iter().find(|d| d["name"] == "ai-virtual-keys").unwrap();
    let ai_budget = arr.iter().find(|d| d["name"] == "ai-budget").unwrap();
    let vk_before = ai_vk["recommended_before"].as_array().unwrap();
    let budget_after = ai_budget["recommended_after"].as_array().unwrap();
    assert!(
        vk_before.iter().any(|v| v == "ai-model-router")
            || arr.iter().find(|d| d["name"] == "ai-model-router").unwrap()["recommended_after"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "ai-virtual-keys")
    );
    assert!(budget_after.iter().any(|v| v == "ai-model-router"));

    let mcp_guard = arr.iter().find(|d| d["name"] == "mcp-guardrails").unwrap();
    assert!(
        mcp_guard["recommended_after"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "mcp-router")
    );
}

#[tokio::test]
async fn t1_f03_plugin_schemas_accessible_to_readonly_roles_and_deterministic() {
    let cluster = BootstrappedCluster::start(None).await;

    let dev_tok = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/api-tokens",
            &json!({ "name": "dev-ro", "role": "developer" }),
        )
        .await
        .unwrap()
        .value()["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let aud_tok = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/api-tokens",
            &json!({ "name": "aud-ro", "role": "auditor" }),
        )
        .await
        .unwrap()
        .value()["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let r1 = cluster
        .client
        .with_bearer(&dev_tok)
        .get("/api/v1/plugins/schemas")
        .await
        .unwrap();
    r1.assert_status(StatusCode::OK);

    let r2 = cluster
        .client
        .with_bearer(&aud_tok)
        .get("/api/v1/plugins/schemas")
        .await
        .unwrap();
    r2.assert_status(StatusCode::OK);

    assert_eq!(r1.value(), r2.value());
    let arr = r1.value().as_array().unwrap().clone();
    let names: HashSet<&str> = arr.iter().filter_map(|p| p["name"].as_str()).collect();
    assert_eq!(names.len(), arr.len());
}

// =============================================================================
// Feature #4: Visual Config Studio & lossless import-toml (3 Baseline + 2 M1)
// =============================================================================

#[tokio::test]
async fn t1_f04_import_toml_compile_export_round_trip_equivalence() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;
    let rich_toml = rich_roundtrip_toml("127.0.0.1:0", &mock.base_url());

    let imp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/import-toml",
            &json!({ "toml": rich_toml }),
        )
        .await
        .unwrap();
    imp.assert_status(StatusCode::OK);
    let imp_val = imp.value();
    assert_eq!(
        imp_val["valid"], true,
        "diagnostics={}",
        imp_val["diagnostics"]
    );
    assert_eq!(imp_val["errors"], 0);
    assert_eq!(imp_val["route_count"], 4);
    assert_eq!(imp_val["upstream_count"], 1);
    let digest1 = imp_val["digest"].as_str().unwrap().to_owned();

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "roundtrip" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let exported = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/2/export.toml")
        .await
        .unwrap();
    exported.assert_status(StatusCode::OK);
    let exported_toml = exported.text();

    // Create second cluster and import the exported TOML -> must produce identical digest & counts.
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "prod-mirror", "name": "Prod Mirror" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let imp2 = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod-mirror/import-toml",
            &json!({ "toml": exported_toml }),
        )
        .await
        .unwrap();
    imp2.assert_status(StatusCode::OK);
    let imp2_val = imp2.value();
    assert_eq!(imp2_val["valid"], true);
    assert_eq!(imp2_val["digest"], digest1);
    assert_eq!(imp2_val["route_count"], 4);
    assert_eq!(imp2_val["upstream_count"], 1);
}

#[tokio::test]
async fn t1_f04_resource_crud_validate_and_auto_publish() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Create route with ?auto_publish=true.
    let put1 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/extra?auto_publish=true",
            &json!({
                "spec": { "id": "extra", "path_prefix": "/extra", "upstream": "backend" },
                "sort_order": 5
            }),
        )
        .await
        .unwrap();
    put1.assert_status(StatusCode::OK);
    let etag1 = put1.etag().expect("ETag header");
    assert_eq!(put1.value()["version"], 1);

    let revs = cluster
        .client
        .get("/api/v1/clusters/prod/revisions")
        .await
        .unwrap()
        .value();
    assert!(revs.as_array().unwrap().iter().any(|r| r["revision"] == 2));

    // Update with If-Match.
    let put2 = cluster
        .client
        .put_json_if_match(
            "/api/v1/clusters/prod/resources/route/extra",
            &etag1,
            &json!({
                "spec": { "id": "extra", "path_prefix": "/extra-v2", "upstream": "backend" },
                "sort_order": 5
            }),
        )
        .await
        .unwrap();
    put2.assert_status(StatusCode::OK);
    let etag2 = put2.etag().expect("updated ETag");
    assert_ne!(etag1, etag2);
    assert_eq!(put2.value()["version"], 2);

    let list_routes = cluster
        .client
        .get("/api/v1/clusters/prod/resources?kind=route")
        .await
        .unwrap()
        .value();
    assert!(
        list_routes
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["slug"] == "extra")
    );

    let val = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap();
    val.assert_status(StatusCode::OK);
    let val_json = val.value();
    assert_eq!(val_json["valid"], true);
    assert!(
        val_json["compiled_toml"]
            .as_str()
            .unwrap()
            .contains("/extra-v2")
    );

    cluster
        .client
        .delete_if_match("/api/v1/clusters/prod/resources/route/extra", &etag2)
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn t1_f04_secret_redaction_across_draft_revisions_export_and_audit() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let plaintext = "vault-secret-xyz-998877";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/api-tok",
            &json!({
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "vault",
                "value": plaintext
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/global_plugin/hdr",
            &json!({
                "spec": {
                    "name": "header-rewrite",
                    "config": { "request_set": { "x-secret": "secret:api-tok" } }
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "secret ref rev" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    for path in [
        "/api/v1/orgs/acme/secrets",
        "/api/v1/clusters/prod/resources",
        "/api/v1/clusters/prod/revisions/2",
        "/api/v1/clusters/prod/revisions/2/export.toml",
        "/api/v1/audit/admin",
    ] {
        let body = cluster.client.get(path).await.unwrap().text();
        assert!(
            !body.contains(plaintext),
            "plaintext secret leaked in `{path}`"
        );
    }

    // Channel 1 node bundle delivery resolves `secret:api-tok` to plaintext.
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "cp-secret-node",
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_token = reg.value()["node_token"].as_str().unwrap().to_owned();

    let bundle = cluster
        .client
        .with_bearer(&node_token)
        .get("/cp/v1/clusters/prod/topology/revisions/2")
        .await
        .unwrap();
    bundle.assert_status(StatusCode::OK);
    let compiled_toml = bundle.value()["compiled_toml"].as_str().unwrap().to_owned();
    assert!(compiled_toml.contains(plaintext));
}

#[tokio::test]
async fn t1_f04_canonical_shorthand_resource_endpoints_crud() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    let l_resp = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/listeners/default",
            &json!({ "spec": { "listen": "127.0.0.1:0", "drain_timeout_ms": 2000 } }),
        )
        .await
        .unwrap();
    l_resp.assert_status(StatusCode::OK);
    let l_get = cluster
        .client
        .get("/api/v1/clusters/prod/listeners/default")
        .await
        .unwrap();
    l_get.assert_status(StatusCode::OK);

    let u_resp = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/upstreams/svc_a",
            &json!({ "spec": { "name": "svc_a", "endpoints": [mock.base_url()] } }),
        )
        .await
        .unwrap();
    u_resp.assert_status(StatusCode::OK);
    let u_etag = u_resp.etag().unwrap();
    cluster
        .client
        .get("/api/v1/clusters/prod/upstreams/svc_a")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let rg_resp = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/route-groups/api_grp",
            &json!({ "spec": { "id": "api_grp", "path_prefix": "/v1", "upstream": "svc_a" } }),
        )
        .await
        .unwrap();
    rg_resp.assert_status(StatusCode::OK);

    let r_resp = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes/items",
            &json!({ "spec": { "id": "items", "group": "api_grp", "path_prefix": "/items" } }),
        )
        .await
        .unwrap();
    r_resp.assert_status(StatusCode::OK);
    let r_etag = r_resp.etag().unwrap();

    let gp_resp = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/global-plugins/req_id",
            &json!({ "spec": { "name": "request-id", "config": {} } }),
        )
        .await
        .unwrap();
    gp_resp.assert_status(StatusCode::OK);

    let val = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap();
    val.assert_status(StatusCode::OK);
    assert_eq!(val.value()["valid"], true);

    cluster
        .client
        .delete_if_match("/api/v1/clusters/prod/routes/items", &r_etag)
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
    cluster
        .client
        .delete("/api/v1/clusters/prod/route-groups/api_grp")
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
    cluster
        .client
        .delete_if_match("/api/v1/clusters/prod/upstreams/svc_a", &u_etag)
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn t1_f04_routes_reorder_updates_precedence_and_clears_shadowing() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/upstream/backend",
            &json!({ "spec": { "name": "backend", "endpoints": [mock.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // Broad route first (`sort_order: 1`), exact route second (`sort_order: 2`) -> shadowed!
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/broad_api",
            &json!({
                "spec": { "id": "broad_api", "path_prefix": "/api", "upstream": "backend" },
                "sort_order": 1
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/exact_health",
            &json!({
                "spec": { "id": "exact_health", "path_exact": "/api/health", "upstream": "backend" },
                "sort_order": 2
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let bad = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap()
        .value();
    assert_eq!(bad["valid"], false);
    assert!(
        bad["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "route.shadowed")
    );

    // Reorder so exact_health precedes broad_api.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes:reorder",
            &json!({ "order": ["exact_health", "broad_api"] }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let good = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap()
        .value();
    assert_eq!(good["valid"], true);
    assert_eq!(good["errors"], 0);
}

// =============================================================================
// Feature #5: Route & Policy Simulator (5 M1 Target)
// =============================================================================

#[tokio::test]
async fn t1_f05_simulate_parity_across_exact_prefix_template_and_regex() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = rich_roundtrip_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("sim-parity".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |n| {
            n.len() == 1 && n[0]["status"] == "synced"
        })
        .await;

    struct Case<'a> {
        method: &'a str,
        host: &'a str,
        path: &'a str,
        headers: &'a [(&'a str, &'a str)],
        expected_route: &'a str,
        expected_kind: &'a str,
    }

    let cases = [
        Case {
            method: "GET",
            host: "localhost",
            path: "/healthz",
            headers: &[],
            expected_route: "exact_health",
            expected_kind: "exact",
        },
        Case {
            method: "GET",
            host: "localhost",
            path: "/public/docs",
            headers: &[],
            expected_route: "prefix_catchall",
            expected_kind: "prefix",
        },
        Case {
            method: "GET",
            host: "api.example.com",
            path: "/v2/orders/94821/status",
            headers: &[("x-group", "v2")],
            expected_route: "order_status_tpl",
            expected_kind: "path_template",
        },
        Case {
            method: "GET",
            host: "localhost",
            path: "/legacy/orders/12345",
            headers: &[],
            expected_route: "order_id_regex",
            expected_kind: "path_regex",
        },
    ];

    let http = reqwest::Client::new();
    for case in cases {
        let headers_map: BTreeMap<&str, &str> = case.headers.iter().copied().collect();
        let sim = cluster
            .client
            .post_json(
                "/api/v1/clusters/prod/simulate",
                &json!({
                    "target": "draft",
                    "method": case.method,
                    "host": case.host,
                    "path": case.path,
                    "headers": headers_map
                }),
            )
            .await
            .unwrap();
        sim.assert_status(StatusCode::OK);
        let sv = sim.value();
        assert_eq!(sv["matched_route_id"], case.expected_route);
        assert_eq!(sv["effective_upstream"], "orders_svc");
        let mk = sv["match_kind"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            mk.contains(&case.expected_kind.replace("path_", "")),
            "unexpected match_kind `{mk}` for `{}`",
            case.expected_route
        );
        if case.expected_route == "order_status_tpl" {
            assert_eq!(sv["captured_path_params"]["order_id"], "94821");
        }

        // Compare with live shunt proxy.
        let mut live_req = http
            .get(format!("{}{}", node.proxy_url(), case.path))
            .header("host", case.host);
        for &(k, v) in case.headers {
            live_req = live_req.header(k, v);
        }
        let live = live_req.send().await.unwrap();
        assert_eq!(live.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn t1_f05_simulate_route_group_inheritance_headers_and_plugin_chain() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = rich_roundtrip_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let sim = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "GET",
                "host": "api.example.com",
                "path": "/v2/orders/94821/status",
                "headers": { "x-group": "v2" }
            }),
        )
        .await
        .unwrap();
    sim.assert_status(StatusCode::OK);
    let sv = sim.value();
    assert_eq!(sv["matched_route_id"], "order_status_tpl");
    assert_eq!(sv["route_group_id"], "api_v2");
    assert_eq!(sv["effective_upstream"], "orders_svc");
    let chain = sv["plugin_chain"].as_array().unwrap();
    assert!(chain.iter().any(|p| p["name"] == "request-id"));
    assert!(chain.iter().any(|p| p["name"] == "header-rewrite"));
}

#[tokio::test]
async fn t1_f05_simulate_hook_mask_and_fast_path_eligible_reporting() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Header-only route -> fast_path_eligible == true.
    let sim_fast = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "GET",
                "host": "localhost",
                "path": "/api/fast",
                "headers": {}
            }),
        )
        .await
        .unwrap();
    sim_fast.assert_status(StatusCode::OK);
    assert_eq!(sim_fast.value()["fast_path_eligible"], true);

    // Add a body-buffering route using `mcp-router` (sets `REQUEST_BODY_BUFFERED`).
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/buffered",
            &json!({
                "spec": {
                    "id": "buffered",
                    "path_exact": "/buffered",
                    "upstream": "backend",
                    "plugins": [{
                        "name": "mcp-router",
                        "config": {
                            "servers": {
                                "srv": { "upstream": "backend" }
                            }
                        }
                    }]
                },
                "sort_order": 0
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let sim_buf = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "POST",
                "host": "localhost",
                "path": "/buffered",
                "headers": {}
            }),
        )
        .await
        .unwrap();
    sim_buf.assert_status(StatusCode::OK);
    let bv = sim_buf.value();
    assert_eq!(bv["matched_route_id"], "buffered");
    assert_eq!(bv["fast_path_eligible"], false);
    assert!(hook_mask_has(
        &bv["compiled_hook_mask"],
        "request_body_buffered"
    ));
}

#[tokio::test]
async fn t1_f05_simulate_targets_draft_vs_published_revision_independently() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Add second upstream and switch draft route to it WITHOUT publishing.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/upstream/backend_v2",
            &json!({ "spec": { "name": "backend_v2", "endpoints": [mock.base_url()] } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/api_root",
            &json!({
                "spec": { "id": "api_root", "path_prefix": "/api", "upstream": "backend_v2" }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let sim_draft = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "draft", "method": "GET", "host": "localhost", "path": "/api/x", "headers": {} }),
        )
        .await
        .unwrap();
    sim_draft.assert_status(StatusCode::OK);
    assert_eq!(sim_draft.value()["effective_upstream"], "backend_v2");

    let sim_rev1 = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "1", "method": "GET", "host": "localhost", "path": "/api/x", "headers": {} }),
        )
        .await
        .unwrap();
    sim_rev1.assert_status(StatusCode::OK);
    assert_eq!(sim_rev1.value()["effective_upstream"], "backend");
}

#[tokio::test]
async fn t1_f05_simulate_host_wildcard_and_method_precedence_first_match_wins() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    let toml_src = format!(
        r#"[server]
listen = "127.0.0.1:0"

[admin]
enabled = false

[verify]
forbid_shadowed_routes = false

[[upstreams]]
name = "up_get"
endpoints = ["{}"]

[[upstreams]]
name = "up_post"
endpoints = ["{}"]

[[routes]]
id = "r_get"
hosts = ["*.example.com"]
methods = ["GET"]
path_prefix = "/items"
upstream = "up_get"

[[routes]]
id = "r_any"
hosts = ["*.example.com"]
path_prefix = "/items"
upstream = "up_post"
"#,
        mock.base_url(),
        mock.base_url()
    );
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/import-toml",
            &json!({ "toml": toml_src }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let sim_get = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "draft", "method": "GET", "host": "sub.example.com", "path": "/items/1", "headers": {} }),
        )
        .await
        .unwrap();
    sim_get.assert_status(StatusCode::OK);
    assert_eq!(sim_get.value()["matched_route_id"], "r_get");

    let sim_post = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "draft", "method": "POST", "host": "sub.example.com", "path": "/items/1", "headers": {} }),
        )
        .await
        .unwrap();
    sim_post.assert_status(StatusCode::OK);
    assert_eq!(sim_post.value()["matched_route_id"], "r_any");
}

// =============================================================================
// Feature #20: Onboarding, RBAC, Vault/LKG, Audit & SPA Headers (5 Baseline)
// =============================================================================

#[tokio::test]
async fn t1_f20_cli_bootstrap_login_logout_session_cookie_and_me() {
    let ws = TestWorkspace::new();
    let master_key = ConsoleProcess::default_master_key();

    let mig = run_console_migrate(&ws.db_url(), Some(&master_key));
    assert!(mig.status.success(), "migrate failed: {}", mig.stderr);

    let boot = run_console_bootstrap(
        &ws.db_url(),
        Some(&master_key),
        "cli-admin@acme.test",
        "cli-secret-pw",
        "acme",
        "prod",
        None,
    );
    assert!(boot.bootstrap_token.starts_with("shunt_bt_"));

    let console = ConsoleProcess::spawn_with_db(ws.db_path(), Some(master_key), &[]).await;
    let client = ConsoleClient::new(console.base_url());

    let status = client.get("/api/v1/system/status").await.unwrap();
    status.assert_status(StatusCode::OK);
    let st_val = status.value();
    assert_eq!(st_val["initialized"], true);
    assert_eq!(st_val["ephemeral_dev_key"], false);

    let login = client
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "cli-admin@acme.test", "password": "cli-secret-pw" }),
        )
        .await
        .unwrap();
    login.assert_status(StatusCode::OK);
    let set_cookies = client.last_set_cookie_headers();
    assert!(set_cookies.iter().any(|c| {
        c.contains("shunt_console_session=") && c.contains("HttpOnly") && c.contains("SameSite=Lax")
    }));
    let saved_cookie = client.session_cookie().unwrap();

    let me = client.get("/api/v1/auth/me").await.unwrap();
    me.assert_status(StatusCode::OK);
    let me_val = me.value();
    assert_eq!(me_val["user"]["email"], "cli-admin@acme.test");
    assert_eq!(me_val["roles_catalog"].as_array().unwrap().len(), 6);

    client
        .post_empty("/api/v1/auth/logout")
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    // Reusing the revoked session cookie must fail with 401.
    let reused = client.without_auth();
    reused.set_session_cookie(Some(saved_cookie));
    reused
        .get("/api/v1/auth/me")
        .await
        .unwrap()
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn t1_f20_six_role_rbac_and_scoped_api_tokens() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let roles = [
        "super_admin",
        "org_admin",
        "cluster_operator",
        "team_lead",
        "developer",
        "auditor",
    ];
    let mut tokens: BTreeMap<String, String> = BTreeMap::new();
    for role in roles {
        let resp = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("tok-{role}"), "role": role }),
            )
            .await
            .unwrap();
        resp.assert_status(StatusCode::CREATED);
        let tok = resp.value()["plaintext_token"].as_str().unwrap().to_owned();
        assert!(tok.starts_with("shunt_ct_"));
        tokens.insert(role.to_owned(), tok);
    }

    // Create user & binding as org_admin.
    let oa = cluster.client.with_bearer(&tokens["org_admin"]);
    let usr = oa
        .post_json(
            "/api/v1/orgs/acme/users",
            &json!({
                "email": "dev1@acme.test",
                "display_name": "Dev 1",
                "password": "dev-password-123",
                "role": "developer"
            }),
        )
        .await
        .unwrap();
    usr.assert_status(StatusCode::CREATED);
    let user_id = usr.value()["user"]["id"].as_str().unwrap().to_owned();
    let rb = oa
        .post_json(
            "/api/v1/orgs/acme/role-bindings",
            &json!({ "user_id": user_id, "role": "team_lead" }),
        )
        .await
        .unwrap();
    rb.assert_status(StatusCode::CREATED);

    // super_admin can create second org.
    cluster
        .client
        .with_bearer(&tokens["super_admin"])
        .post_json(
            "/api/v1/orgs",
            &json!({ "slug": "beta", "name": "Beta Inc" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    // cluster_operator can write resources & publish revisions.
    let co = cluster.client.with_bearer(&tokens["cluster_operator"]);
    co.put_json(
        "/api/v1/clusters/prod/resources/route/co_route",
        &json!({ "spec": { "id": "co_route", "path_prefix": "/co", "upstream": "backend" } }),
    )
    .await
    .unwrap()
    .assert_status(StatusCode::OK);
    co.post_json(
        "/api/v1/clusters/prod/revisions:publish",
        &json!({ "ring_selector": "*", "notes": "co publish" }),
    )
    .await
    .unwrap()
    .assert_status(StatusCode::CREATED);

    // team_lead can write Channel 2 synced state.
    cluster
        .client
        .with_bearer(&tokens["team_lead"])
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/tl_k1",
            &json!({ "value": { "team": "core" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // developer can read resources & state.
    let dev = cluster.client.with_bearer(&tokens["developer"]);
    dev.get("/api/v1/clusters/prod/resources")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    dev.get("/api/v1/clusters/prod/state/ai.virtual_keys")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // auditor can read audit log & secrets metadata.
    let aud = cluster.client.with_bearer(&tokens["auditor"]);
    aud.get("/api/v1/audit/admin")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    aud.get("/api/v1/orgs/acme/secrets")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn t1_f20_vault_and_env_ref_secrets_delivery_over_channel1() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let vault_secret_val = "vault-delivered-token-999";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/vault-hdr",
            &json!({
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "vault",
                "value": vault_secret_val
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/env-hdr",
            &json!({
                "scope_type": "org",
                "scope_id": cluster.org_id,
                "delivery_mode": "env_ref",
                "env_var_name": "E2E_ENV_HEADER_SECRET"
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/global_plugin/hdr",
            &json!({
                "spec": {
                    "name": "header-rewrite",
                    "config": {
                        "request_set": {
                            "x-vault-tok": "secret:vault-hdr",
                            "x-env-ref": "secret:env-hdr"
                        }
                    }
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "vault + env_ref" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let export_toml = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/2/export.toml")
        .await
        .unwrap()
        .text();
    assert!(!export_toml.contains(vault_secret_val));

    // Register node & fetch delivery bundle -> vault secret resolved, env_ref resolved to `env:E2E_ENV_HEADER_SECRET`.
    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({
                "cluster": "prod",
                "node_name": "secret-check",
                "shunt_version": "0.1.0",
                "labels": {}
            }),
        )
        .await
        .unwrap();
    let node_token = reg.value()["node_token"].as_str().unwrap().to_owned();
    let bundle = cluster
        .client
        .with_bearer(&node_token)
        .get("/cp/v1/clusters/prod/topology/revisions/2")
        .await
        .unwrap()
        .value();
    let delivered_toml = bundle["compiled_toml"].as_str().unwrap();
    assert!(delivered_toml.contains(vault_secret_val));
    assert!(delivered_toml.contains("env:E2E_ENV_HEADER_SECRET"));

    // Spawn real shunt node -> verify upstream echo receives decrypted vault header!
    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("vault-live-node".to_owned());
    let node = cluster.spawn_node(opts).await;
    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes
                .iter()
                .find(|n| n["name"] == "vault-live-node")
                .is_some_and(|n| n["active_revision"] == 2 && n["last_reload_error"].is_null())
        })
        .await;

    let http = reqwest::Client::new();
    let resp = http
        .get(format!("{}/api/check", node.proxy_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echo: Value = resp.json().await.unwrap();
    assert_eq!(echo["headers"]["x-vault-tok"], vault_secret_val);
}

#[tokio::test]
async fn t1_f20_admin_audit_log_hash_chain_and_cli_verify() {
    let cluster = BootstrappedCluster::start(None).await;

    // Perform several mutations.
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "dev", "name": "Dev" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k1",
            &json!({ "value": { "enabled": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let audit = cluster
        .client
        .get("/api/v1/audit/admin")
        .await
        .unwrap()
        .value();
    let entries = audit.as_array().unwrap();
    assert!(entries.len() >= 3);
    // Ordered newest-first; genesis entry has seq == 1 and prev_hash == 64 zeros.
    let genesis = entries.iter().find(|e| e["seq"] == 1).unwrap();
    assert_eq!(genesis["prev_hash"], "0".repeat(64));

    let verify = cluster
        .client
        .get("/api/v1/audit/admin:verify")
        .await
        .unwrap();
    verify.assert_status(StatusCode::OK);
    let v_json = verify.value();
    assert_eq!(v_json["valid"], true);
    assert!(v_json["checked_entries"].as_u64().unwrap() >= 3);

    let cli_verify =
        run_console_audit_verify(cluster.console.db_url(), cluster.console.master_key());
    assert!(
        cli_verify.status.success(),
        "cli audit verify failed: {}",
        cli_verify.stderr
    );
    let cli_json: Value = serde_json::from_str(&cli_verify.stdout).unwrap();
    assert_eq!(cli_json["valid"], true);
}

#[tokio::test]
async fn t1_f20_lkg_encrypted_cache_outage_survival_and_spa_security_headers() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let mut cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // Verify SPA security headers and API/CP 404 non-HTML fallback.
    let spa_root = cluster.client.get("/").await.unwrap();
    spa_root.assert_status(StatusCode::OK);
    assert_eq!(spa_root.header("x-frame-options"), Some("DENY"));
    assert_eq!(spa_root.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(spa_root.header("referrer-policy"), Some("no-referrer"));

    let missing_api = cluster.client.get("/api/v1/nonexistent").await.unwrap();
    missing_api.assert_status(StatusCode::NOT_FOUND);
    assert!(!missing_api.text().contains("<!doctype html"));

    let missing_cp = cluster.client.get("/cp/v1/nonexistent").await.unwrap();
    missing_cp.assert_status(StatusCode::NOT_FOUND);

    // Spawn node with encrypted LKG cache dir.
    let cache_dir = cluster.workspace.cache_dir("lkg-node");
    let lkg_key = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let mut opts = ShuntNodeOpts::new(cluster.console.base_url(), "prod", &cluster.bootstrap_token);
    opts.node_name = Some("lkg-survivor".to_owned());
    opts.cache_dir = Some(cache_dir.clone());
    opts.cache_key = Some(lkg_key.to_owned());
    let mut node = cluster.spawn_node(opts.clone()).await;

    cluster
        .wait_for_nodes_matching("prod", Duration::from_secs(12), |nodes| {
            nodes.len() == 1 && nodes[0]["status"] == "synced"
        })
        .await;

    let topo_lkg = std::fs::read(cache_dir.join("topology.lkg")).expect("topology.lkg written");
    assert!(topo_lkg.starts_with(b"SHUNT_ENC_V1:"));

    // Stop node and kill Console completely.
    node.stop_gracefully();
    cluster.console.kill();

    // Restart node from LKG while Console is unreachable!
    let mut lkg_opts = opts;
    lkg_opts.token = String::new();
    let recovered_node = ShuntNodeProcess::spawn(lkg_opts).await;

    let http = reqwest::Client::new();
    let resp = poll_until(Duration::from_secs(8), || async {
        match http
            .get(format!("{}/api/lkg", recovered_node.proxy_url()))
            .send()
            .await
        {
            Ok(r) if r.status() == StatusCode::OK => Some(r),
            _ => None,
        }
    })
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // Silence unused behavior warning if any.
    mock.set_behavior(HttpMockBehavior::default());
}
