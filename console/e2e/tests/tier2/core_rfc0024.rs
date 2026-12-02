use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use shunt_console_e2e::fixtures::{
    backdate_cluster_updated_at, backdate_node_heartbeat, compact_control_events_before,
    delete_admin_audit_row, expire_bootstrap_token, minimal_http_toml, tamper_admin_audit_row,
};
use shunt_console_e2e::harness::{BootstrappedCluster, run_console_audit_verify};
use shunt_console_e2e::mocks::HttpEchoMock;

// =============================================================================
// Feature #1: Multi-cluster fleet inventory & heartbeats (5 Baseline)
// =============================================================================

#[tokio::test]
async fn t2_f01_node_drifted_on_reload_error_and_convergence_timeout() {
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

    // Node A: reports explicit `last_reload_error` -> `drifted`.
    let reg_a = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "node-reload-err", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .value();
    let id_a = reg_a["node_id"].as_str().unwrap().to_owned();
    let tok_a = reg_a["node_token"].as_str().unwrap().to_owned();

    cluster
        .client
        .with_bearer(&tok_a)
        .post_json(
            &format!("/cp/v1/nodes/{id_a}/heartbeat"),
            &json!({
                "node_id": id_a,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 1,
                "active_digest": rev1_digest,
                "last_reload_error": "invalid TLS cert PEM",
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    // Node B: on Rev #1 when Rev #2 is published, and cluster.updated_at backdated > 30s -> `drifted`.
    let reg_b = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "node-timeout", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .value();
    let id_b = reg_b["node_id"].as_str().unwrap().to_owned();
    let tok_b = reg_b["node_token"].as_str().unwrap().to_owned();

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/r2",
            &json!({ "spec": { "id": "r2", "path_prefix": "/r2", "upstream": "backend" } }),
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
        .with_bearer(&tok_b)
        .post_json(
            &format!("/cp/v1/nodes/{id_b}/heartbeat"),
            &json!({
                "node_id": id_b,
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

    // Within 30s window -> converging; once backdated 35s -> drifted.
    let before = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    let nb_before = before
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == id_b)
        .unwrap();
    assert_eq!(nb_before["status"], "converging");

    backdate_cluster_updated_at(cluster.console.db_path(), "prod", 35).unwrap();

    let after = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    let na = after
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == id_a)
        .unwrap();
    let nb = after
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == id_b)
        .unwrap();
    assert_eq!(na["status"], "drifted");
    assert_eq!(na["last_reload_error"], "invalid TLS cert PEM");
    assert_eq!(nb["status"], "drifted");
}

#[tokio::test]
async fn t2_f01_node_offline_after_60s_heartbeat_ttl() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "stale-node", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .value();
    let node_id = reg["node_id"].as_str().unwrap().to_owned();
    let node_tok = reg["node_token"].as_str().unwrap().to_owned();

    // Even with a reload error, >60s heartbeat TTL must take precedence -> `offline`.
    let rev1 = cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1")
        .await
        .unwrap()
        .value();
    cluster
        .client
        .with_bearer(&node_tok)
        .post_json(
            &format!("/cp/v1/nodes/{node_id}/heartbeat"),
            &json!({
                "node_id": node_id,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 1,
                "active_digest": rev1["digest"],
                "last_reload_error": "some error",
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    // At 59s -> NOT offline yet (`drifted` due to reload error).
    backdate_node_heartbeat(cluster.console.db_path(), &node_id, 59).unwrap();
    let at_59 = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert_eq!(at_59[0]["status"], "drifted");

    // At 62s -> `offline`.
    backdate_node_heartbeat(cluster.console.db_path(), &node_id, 62).unwrap();
    let at_62 = cluster
        .client
        .get("/api/v1/clusters/prod/nodes")
        .await
        .unwrap()
        .value();
    assert_eq!(at_62[0]["status"], "offline");
}

#[tokio::test]
async fn t2_f01_bootstrap_token_revoked_expired_maxed_and_wrong_cluster() {
    let cluster = BootstrappedCluster::start(None).await;

    // Second cluster `other`.
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "other", "name": "Other" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    // 1. Revoked token -> 401.
    let bt_rev = cluster
        .create_bootstrap_token("prod", "to-revoke", BTreeMap::new(), None, Some(24))
        .await;
    let bt_rev_id = bt_rev["token"]["id"].as_str().unwrap().to_owned();
    let bt_rev_tok = bt_rev["plaintext_token"].as_str().unwrap().to_owned();
    cluster
        .client
        .delete(&format!(
            "/api/v1/clusters/prod/bootstrap-tokens/{bt_rev_id}"
        ))
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
    cluster
        .client
        .with_bearer(&bt_rev_tok)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // 2. Expired token -> 401.
    let bt_exp = cluster
        .create_bootstrap_token("prod", "to-expire", BTreeMap::new(), None, Some(24))
        .await;
    let bt_exp_id = bt_exp["token"]["id"].as_str().unwrap().to_owned();
    let bt_exp_tok = bt_exp["plaintext_token"].as_str().unwrap().to_owned();
    expire_bootstrap_token(cluster.console.db_path(), &bt_exp_id).unwrap();
    cluster
        .client
        .with_bearer(&bt_exp_tok)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // 3. Maxed token (max_uses = 1) -> 1st succeeds, 2nd -> 401.
    let bt_max = cluster
        .create_bootstrap_token("prod", "max-1", BTreeMap::new(), Some(1), Some(24))
        .await;
    let bt_max_tok = bt_max["plaintext_token"].as_str().unwrap().to_owned();
    cluster
        .client
        .with_bearer(&bt_max_tok)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    cluster
        .client
        .with_bearer(&bt_max_tok)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // 4. Wrong cluster (`prod` token used for `other`) -> 403.
    cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "other", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn t2_f01_node_impersonation_and_cross_cluster_cp_rejected() {
    let cluster = BootstrappedCluster::start(None).await;
    cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/clusters",
            &json!({ "slug": "other", "name": "Other" }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    let reg_a = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "node-a", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .value();
    let tok_a = reg_a["node_token"].as_str().unwrap().to_owned();

    let reg_b = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "node-b", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .value();
    let id_b = reg_b["node_id"].as_str().unwrap().to_owned();

    // Node A cannot heartbeat on behalf of Node B -> 403.
    cluster
        .client
        .with_bearer(&tok_a)
        .post_json(
            &format!("/cp/v1/nodes/{id_b}/heartbeat"),
            &json!({
                "node_id": id_b,
                "shunt_version": "0.1.0",
                "labels": {},
                "active_revision": 1,
                "active_digest": "",
                "synced_seqs": {},
                "status": {}
            }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Node A cannot pull `other` cluster topology -> 403.
    cluster
        .client
        .with_bearer(&tok_a)
        .get("/cp/v1/clusters/other/topology/revisions/assigned")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Missing/bad node token -> 401.
    cluster
        .client
        .without_auth()
        .get("/cp/v1/clusters/prod/topology/revisions/assigned")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    cluster
        .client
        .with_bearer("shunt_nt_bogus")
        .get("/cp/v1/clusters/prod/topology/revisions/assigned")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn t2_f01_node_rbac_and_nonexistent_node_404() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "n1", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap()
        .value();
    let node_id = reg["node_id"].as_str().unwrap().to_owned();

    for role in ["developer", "auditor"] {
        let tok = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("t-{role}"), "role": role }),
            )
            .await
            .unwrap()
            .value()["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let cli = cluster.client.with_bearer(&tok);

        cli.patch_json(
            &format!("/api/v1/clusters/prod/nodes/{node_id}/labels"),
            &json!({ "labels": { "ring": "canary" } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

        cli.delete(&format!("/api/v1/clusters/prod/nodes/{node_id}"))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }

    cluster
        .client
        .delete("/api/v1/clusters/prod/nodes/node_does_not_exist")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");
}

// =============================================================================
// Feature #2: Canary rollouts, promotion, rollback & diff (2 Baseline + 3 M1)
// =============================================================================

#[tokio::test]
async fn t2_f02_publish_blocked_by_shunt_verify_errors_and_strict_warnings() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // 1. Add shadowed route (`/api/sub` after `/api`) -> 422 validation-failed.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/shadowed_r",
            &json!({
                "spec": { "id": "shadowed_r", "path_exact": "/api/sub", "upstream": "backend" },
                "sort_order": 99
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let err_pub = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "should fail" }),
        )
        .await
        .unwrap();
    let prob = err_pub.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation-failed");
    assert!(
        prob["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "route.shadowed")
    );

    // Clean up shadowed route; add unused route_group (triggers Warning `route_group.unused`).
    cluster
        .client
        .delete("/api/v1/clusters/prod/resources/route/shadowed_r")
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route_group/unused_grp",
            &json!({ "spec": { "id": "unused_grp", "path_prefix": "/unused", "upstream": "backend" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    // `strict: true` blocks on warning -> 422.
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "strict fail", "strict": true }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation-failed");

    // `strict: false` allows warning -> 201.
    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/revisions:publish",
            &json!({ "ring_selector": "*", "notes": "non-strict pass", "strict": false }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn t2_f02_publish_rbac_forbidden_for_developer_and_auditor() {
    let cluster = BootstrappedCluster::start(None).await;

    for role in ["developer", "auditor"] {
        let tok = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("pub-{role}"), "role": role }),
            )
            .await
            .unwrap()
            .value()["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned();
        cluster
            .client
            .with_bearer(&tok)
            .post_json(
                "/api/v1/clusters/prod/revisions:publish",
                &json!({ "ring_selector": "*", "notes": "unauth" }),
            )
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }

    let revs = cluster
        .client
        .get("/api/v1/clusters/prod/revisions")
        .await
        .unwrap()
        .value();
    assert_eq!(revs.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn t2_f02_promote_and_rollback_nonexistent_revision_404() {
    let cluster = BootstrappedCluster::start(None).await;
    let before = cluster
        .client
        .get("/api/v1/clusters/prod")
        .await
        .unwrap()
        .value();

    cluster
        .client
        .post_json("/api/v1/clusters/prod/revisions/999:promote", &json!({}))
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");

    cluster
        .client
        .post_json("/api/v1/clusters/prod/revisions/999:rollback", &json!({}))
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");

    let after = cluster
        .client
        .get("/api/v1/clusters/prod")
        .await
        .unwrap()
        .value();
    assert_eq!(before["ring_assignments"], after["ring_assignments"]);
}

#[tokio::test]
async fn t2_f02_promote_and_rollback_rbac_forbidden_for_developer() {
    let cluster = BootstrappedCluster::start(None).await;
    let before = cluster
        .client
        .get("/api/v1/clusters/prod")
        .await
        .unwrap()
        .value();

    for role in ["developer", "team_lead"] {
        let tok = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("pr-{role}"), "role": role }),
            )
            .await
            .unwrap()
            .value()["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let cli = cluster.client.with_bearer(&tok);

        cli.post_json("/api/v1/clusters/prod/revisions/1:promote", &json!({}))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
        cli.post_json("/api/v1/clusters/prod/revisions/1:rollback", &json!({}))
            .await
            .unwrap()
            .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }

    let after = cluster
        .client
        .get("/api/v1/clusters/prod")
        .await
        .unwrap()
        .value();
    assert_eq!(before["ring_assignments"], after["ring_assignments"]);
}

#[tokio::test]
async fn t2_f02_revision_diff_missing_or_invalid_against_param() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .get("/api/v1/clusters/prod/revisions/999/diff?against=1")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");

    cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1/diff?against=999")
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");

    cluster
        .client
        .get("/api/v1/clusters/prod/revisions/1/diff?against=abc")
        .await
        .unwrap()
        .assert_status(StatusCode::BAD_REQUEST);
}

// =============================================================================
// Feature #3: PluginSchemaRegistry (5 M1 Target)
// =============================================================================

#[tokio::test]
async fn t2_f03_plugin_schemas_requires_authentication() {
    let cluster = BootstrappedCluster::start(None).await;
    cluster
        .client
        .without_auth()
        .get("/api/v1/plugins/schemas")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn t2_f03_plugin_schemas_invalid_bearer_rejected() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .with_bearer("shunt_ct_bogus_invalid_token")
        .get("/api/v1/plugins/schemas")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    let created = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/api-tokens",
            &json!({ "name": "schema-rev", "role": "developer" }),
        )
        .await
        .unwrap()
        .value();
    let id = created["token"]["id"].as_str().unwrap();
    let tok = created["plaintext_token"].as_str().unwrap();

    cluster
        .client
        .delete(&format!("/api/v1/orgs/acme/api-tokens/{id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    cluster
        .client
        .with_bearer(tok)
        .get("/api/v1/plugins/schemas")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn t2_f03_plugin_schemas_rejects_mutations_405() {
    let cluster = BootstrappedCluster::start(None).await;
    for method in [Method::POST, Method::PUT, Method::DELETE] {
        let resp = cluster
            .client
            .request(method, "/api/v1/plugins/schemas", &[], None)
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::METHOD_NOT_ALLOWED);
    }
}

#[tokio::test]
async fn t2_f03_plugin_schemas_zero_secret_values_leaked() {
    let cluster = BootstrappedCluster::start(None).await;
    let secret_val = "super-sensitive-vault-secret-value-42";
    cluster
        .client
        .put_json(
            "/api/v1/orgs/acme/secrets/jwt-signing-key",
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

    let schemas = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    schemas.assert_status(StatusCode::OK);
    let raw = schemas.text();
    assert!(!raw.contains(secret_val));
}

#[tokio::test]
async fn t2_f03_plugin_schemas_all_descriptors_have_unique_names_and_valid_pack() {
    let cluster = BootstrappedCluster::start(None).await;
    let schemas = cluster.client.get("/api/v1/plugins/schemas").await.unwrap();
    schemas.assert_status(StatusCode::OK);
    let arr = schemas.value().as_array().unwrap().clone();

    let mut seen = HashSet::new();
    for item in &arr {
        let name = item["name"].as_str().unwrap();
        assert!(!name.is_empty());
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "non-kebab-case plugin name `{name}`"
        );
        assert!(seen.insert(name.to_owned()), "duplicate plugin `{name}`");

        let pack = item["pack"].as_str().unwrap();
        assert!(matches!(pack, "core" | "ai" | "mcp"), "bad pack `{pack}`");
    }

    for item in &arr {
        for field in ["recommended_before", "recommended_after"] {
            if let Some(refs) = item[field].as_array() {
                for r in refs {
                    let target = r.as_str().unwrap();
                    assert!(
                        seen.contains(target),
                        "plugin `{}` `{field}` references unknown plugin `{target}`",
                        item["name"]
                    );
                }
            }
        }
    }
}

// =============================================================================
// Feature #4: Visual Config Studio & lossless import-toml (3 Baseline + 2 M1)
// =============================================================================

#[tokio::test]
async fn t2_f04_optimistic_concurrency_etag_412_and_wildcard_if_match() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let r1 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/r_etag",
            &json!({ "spec": { "id": "r_etag", "path_prefix": "/v1", "upstream": "backend" } }),
        )
        .await
        .unwrap();
    r1.assert_status(StatusCode::OK);

    // Stale If-Match on PUT -> 412.
    cluster
        .client
        .put_json_if_match(
            "/api/v1/clusters/prod/resources/route/r_etag",
            "\"0000000000000000\"",
            &json!({ "spec": { "id": "r_etag", "path_prefix": "/v2", "upstream": "backend" } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");

    // Resource remains unchanged at /v1.
    let list = cluster
        .client
        .get("/api/v1/clusters/prod/resources?kind=route")
        .await
        .unwrap()
        .value();
    let rec = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["slug"] == "r_etag")
        .unwrap();
    assert_eq!(rec["spec"]["path_prefix"], "/v1");

    // Stale If-Match on DELETE -> 412.
    cluster
        .client
        .delete_if_match(
            "/api/v1/clusters/prod/resources/route/r_etag",
            "\"0000000000000000\"",
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::PRECONDITION_FAILED, "etag-mismatch");

    // Wildcard `If-Match: *` succeeds.
    cluster
        .client
        .delete_if_match("/api/v1/clusters/prod/resources/route/r_etag", "*")
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn t2_f04_import_toml_malformed_and_unknown_resource_kind_400() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    let before = cluster
        .client
        .get("/api/v1/clusters/prod/resources")
        .await
        .unwrap()
        .value();

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/import-toml",
            &json!({ "toml": "this is [not valid == toml" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    // Prior draft resources must be untouched.
    let after = cluster
        .client
        .get("/api/v1/clusters/prod/resources")
        .await
        .unwrap()
        .value();
    assert_eq!(before, after);

    // Unknown resource kind -> 400.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/bogus_kind/slug1",
            &json!({ "spec": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    // Invalid slug -> 400.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/Bad%20Slug!",
            &json!({ "spec": { "id": "bad", "path_prefix": "/bad", "upstream": "backend" } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
}

#[tokio::test]
async fn t2_f04_validate_catches_bad_plugin_order_and_unknown_upstream() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    // 1. Unknown upstream -> ir.validate error.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/bad_up",
            &json!({ "spec": { "id": "bad_up", "path_prefix": "/bad", "upstream": "ghost" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let v1 = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap()
        .value();
    assert_eq!(v1["valid"], false);
    assert!(
        v1["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "ir.validate")
    );
    cluster
        .client
        .delete("/api/v1/clusters/prod/resources/route/bad_up")
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    // 2. ai-budget before ai-model-router -> ai.plugin_order error.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/bad_ai_order",
            &json!({
                "spec": {
                    "id": "bad_ai_order",
                    "path_prefix": "/ai",
                    "upstream": "backend",
                    "plugins": [
                        { "name": "ai-budget", "config": {} },
                        {
                            "name": "ai-model-router",
                            "config": {
                                "rules": [{
                                    "pattern": "gpt-*",
                                    "targets": [{ "provider": "openai", "upstream": "backend" }]
                                }]
                            }
                        }
                    ]
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let v2 = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap()
        .value();
    assert_eq!(v2["valid"], false);
    assert!(
        v2["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "ai.plugin_order")
    );
    cluster
        .client
        .delete("/api/v1/clusters/prod/resources/route/bad_ai_order")
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    // 3. mcp-guardrails before mcp-router -> mcp.plugin_order error.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/bad_mcp_order",
            &json!({
                "spec": {
                    "id": "bad_mcp_order",
                    "path_prefix": "/mcp",
                    "upstream": "backend",
                    "plugins": [
                        { "name": "mcp-guardrails", "config": {} },
                        {
                            "name": "mcp-router",
                            "config": {
                                "servers": { "github": { "upstream": "backend" } }
                            }
                        }
                    ]
                }
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);
    let v3 = cluster
        .client
        .post_empty("/api/v1/clusters/prod/validate")
        .await
        .unwrap()
        .value();
    assert_eq!(v3["valid"], false);
    assert!(
        v3["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "mcp.plugin_order")
    );
}

#[tokio::test]
async fn t2_f04_routes_reorder_rejects_unknown_missing_or_duplicate_routes() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/r2",
            &json!({ "spec": { "id": "r2", "path_prefix": "/v2", "upstream": "backend" }, "sort_order": 2 }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let before = cluster
        .client
        .get("/api/v1/clusters/prod/resources?kind=route")
        .await
        .unwrap()
        .value();

    // Unknown slug.
    let unk = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes:reorder",
            &json!({ "order": ["api_root", "r2", "does_not_exist"] }),
        )
        .await
        .unwrap();
    assert!(
        unk.status == StatusCode::BAD_REQUEST || unk.status == StatusCode::NOT_FOUND,
        "unexpected status {}",
        unk.status
    );

    // Duplicate slug.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes:reorder",
            &json!({ "order": ["api_root", "api_root"] }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    // Omitted existing route `r2`.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/routes:reorder",
            &json!({ "order": ["api_root"] }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    let after = cluster
        .client
        .get("/api/v1/clusters/prod/resources?kind=route")
        .await
        .unwrap()
        .value();
    assert_eq!(before, after);
}

#[tokio::test]
async fn t2_f04_routes_reorder_rbac_forbidden_for_developer_and_auditor() {
    let mock = HttpEchoMock::start().await;
    let toml_cfg = minimal_http_toml("127.0.0.1:0", &mock.base_url());
    let cluster = BootstrappedCluster::start(Some(&toml_cfg)).await;

    for role in ["developer", "auditor"] {
        let tok = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("ro-{role}"), "role": role }),
            )
            .await
            .unwrap()
            .value()["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let cli = cluster.client.with_bearer(&tok);

        cli.put_json(
            "/api/v1/clusters/prod/routes:reorder",
            &json!({ "order": ["api_root"] }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

        cli.put_json(
            "/api/v1/clusters/prod/routes/api_root",
            &json!({ "spec": { "id": "api_root", "path_prefix": "/hack", "upstream": "backend" } }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }
}

// =============================================================================
// Feature #5: Route & Policy Simulator (5 M1 Target)
// =============================================================================

#[tokio::test]
async fn t2_f05_simulate_unmatched_request_returns_no_match() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    let toml_src = format!(
        r#"[server]
listen = "127.0.0.1:0"

[admin]
enabled = false

[[upstreams]]
name = "backend"
endpoints = ["{}"]

[[routes]]
id = "strict_route"
hosts = ["api.acme.test"]
methods = ["POST"]
path_exact = "/v1/submit"
headers = {{ "x-api-version" = "2" }}
upstream = "backend"
"#,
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

    let cases = [
        (
            "POST",
            "api.acme.test",
            "/unknown",
            json!({ "x-api-version": "2" }),
        ),
        (
            "POST",
            "wrong.host",
            "/v1/submit",
            json!({ "x-api-version": "2" }),
        ),
        (
            "GET",
            "api.acme.test",
            "/v1/submit",
            json!({ "x-api-version": "2" }),
        ),
        ("POST", "api.acme.test", "/v1/submit", json!({})),
    ];

    for (method, host, path, headers) in cases {
        let resp = cluster
            .client
            .post_json(
                "/api/v1/clusters/prod/simulate",
                &json!({ "target": "draft", "method": method, "host": host, "path": path, "headers": headers }),
            )
            .await
            .unwrap();
        resp.assert_status(StatusCode::OK);
        assert!(resp.value()["matched_route_id"].is_null());
    }
}

#[tokio::test]
async fn t2_f05_simulate_invalid_target_revision_or_malformed_input() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "999", "method": "GET", "host": "localhost", "path": "/", "headers": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::NOT_FOUND, "not-found");

    for payload in [
        json!({ "target": "bad_target", "method": "GET", "host": "localhost", "path": "/", "headers": {} }),
        json!({ "target": "draft", "method": "BAD METHOD", "host": "localhost", "path": "/", "headers": {} }),
        json!({ "target": "draft", "method": "GET", "host": "localhost", "path": "no-leading-slash", "headers": {} }),
    ] {
        cluster
            .client
            .post_json("/api/v1/clusters/prod/simulate", &payload)
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }
}

#[tokio::test]
async fn t2_f05_simulate_invalid_draft_returns_422_with_diagnostics() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/resources/route/broken_regex",
            &json!({ "spec": { "id": "broken_regex", "path_regex": "[unclosed", "upstream": "missing_up" } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    let resp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "draft", "method": "GET", "host": "localhost", "path": "/x", "headers": {} }),
        )
        .await
        .unwrap();
    let prob = resp.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation-failed");
    assert!(!prob["diagnostics"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn t2_f05_simulate_rbac_unauthenticated_401_and_cross_org_403() {
    let cluster = BootstrappedCluster::start(None).await;

    cluster
        .client
        .without_auth()
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "draft", "method": "GET", "host": "localhost", "path": "/", "headers": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Create Org B and an org_admin token scoped to Org B.
    cluster
        .client
        .post_json("/api/v1/orgs", &json!({ "slug": "org-b", "name": "Org B" }))
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);
    let org_b_tok = cluster
        .client
        .post_json(
            "/api/v1/orgs/org-b/api-tokens",
            &json!({ "name": "org-b-admin", "role": "org_admin" }),
        )
        .await
        .unwrap()
        .value()["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Org B token simulating Org A's `prod` cluster -> 403.
    cluster
        .client
        .with_bearer(&org_b_tok)
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({ "target": "draft", "method": "GET", "host": "localhost", "path": "/", "headers": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Same-org developer & auditor -> 200.
    for role in ["developer", "auditor"] {
        let tok = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("sim-{role}"), "role": role }),
            )
            .await
            .unwrap()
            .value()["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned();
        cluster
            .client
            .with_bearer(&tok)
            .post_json(
                "/api/v1/clusters/prod/simulate",
                &json!({ "target": "draft", "method": "GET", "host": "localhost", "path": "/", "headers": {} }),
            )
            .await
            .unwrap()
            .assert_status(StatusCode::OK);
    }
}

#[tokio::test]
async fn t2_f05_simulate_header_case_insensitivity_and_query_string_stripping() {
    let mock = HttpEchoMock::start().await;
    let cluster = BootstrappedCluster::start(None).await;

    let toml_src = format!(
        r#"[server]
listen = "127.0.0.1:0"

[admin]
enabled = false

[[upstreams]]
name = "backend"
endpoints = ["{}"]

[[routes]]
id = "tpl_hdr"
path_template = "/v2/orders/{{order_id}}/status"
headers = {{ "x-env" = "beta" }}
upstream = "backend"
"#,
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

    let resp = cluster
        .client
        .post_json(
            "/api/v1/clusters/prod/simulate",
            &json!({
                "target": "draft",
                "method": "GET",
                "host": "localhost",
                "path": "/v2/orders/42/status?foo=bar",
                "headers": { "X-Env": "beta" }
            }),
        )
        .await
        .unwrap();
    resp.assert_status(StatusCode::OK);
    let sv = resp.value();
    assert_eq!(sv["matched_route_id"], "tpl_hdr");
    assert_eq!(sv["captured_path_params"]["order_id"], "42");
}

// =============================================================================
// Feature #20: Onboarding, RBAC, Vault/LKG, Audit & Channel 1/2 Edge Cases (5 Baseline)
// =============================================================================

#[tokio::test]
async fn t2_f20_bootstrap_idempotency_409_and_input_validation_400() {
    let ws = shunt_console_e2e::harness::TestWorkspace::new();
    let console = shunt_console_e2e::harness::ConsoleProcess::spawn_uninitialized(
        ws.db_path(),
        Some(shunt_console_e2e::harness::ConsoleProcess::default_master_key()),
    )
    .await;
    let client = shunt_console_e2e::client::ConsoleClient::new(console.base_url());

    // Invalid inputs -> 400.
    for (email, password, org, cluster) in [
        ("not-an-email", "validpass1", "acme", "prod"),
        ("admin@acme.test", "short", "acme", "prod"),
        ("admin@acme.test", "validpass1", "-bad-slug", "prod"),
        ("admin@acme.test", "validpass1", "acme", "BadUpper"),
    ] {
        client
            .post_json(
                "/api/v1/setup/bootstrap",
                &json!({
                    "admin_email": email,
                    "admin_name": "Admin",
                    "admin_password": password,
                    "org_slug": org,
                    "org_name": "Acme",
                    "cluster_slug": cluster,
                    "cluster_name": "Prod",
                    "auto_publish": true
                }),
            )
            .await
            .unwrap()
            .assert_problem(StatusCode::BAD_REQUEST, "bad-request");
    }

    // Valid bootstrap -> 201.
    client
        .post_json(
            "/api/v1/setup/bootstrap",
            &json!({
                "admin_email": "admin@acme.test",
                "admin_name": "Admin",
                "admin_password": "valid-password-123",
                "org_slug": "acme",
                "org_name": "Acme",
                "cluster_slug": "prod",
                "cluster_name": "Prod",
                "auto_publish": true
            }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::CREATED);

    // Second bootstrap -> 409 Conflict.
    client
        .without_auth()
        .post_json(
            "/api/v1/setup/bootstrap",
            &json!({
                "admin_email": "admin2@acme.test",
                "admin_name": "Admin 2",
                "admin_password": "valid-password-123",
                "org_slug": "acme2",
                "org_name": "Acme 2",
                "cluster_slug": "prod2",
                "cluster_name": "Prod 2",
                "auto_publish": true
            }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn t2_f20_auth_failures_and_revoked_api_token_401() {
    let cluster = BootstrappedCluster::start(None).await;

    // Wrong password -> 401.
    cluster
        .client
        .without_auth()
        .post_json(
            "/api/v1/auth/login",
            &json!({ "email": "admin@acme.test", "password": "wrong-password" }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Unauthenticated -> 401.
    cluster
        .client
        .without_auth()
        .get("/api/v1/orgs")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Create + revoke API token -> 401 after revocation.
    let tok_resp = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/api-tokens",
            &json!({ "name": "temp-tok", "role": "org_admin" }),
        )
        .await
        .unwrap()
        .value();
    let tok_id = tok_resp["token"]["id"].as_str().unwrap();
    let tok_plain = tok_resp["plaintext_token"].as_str().unwrap();

    cluster
        .client
        .with_bearer(tok_plain)
        .get("/api/v1/orgs")
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    cluster
        .client
        .delete(&format!("/api/v1/orgs/acme/api-tokens/{tok_id}"))
        .await
        .unwrap()
        .assert_status(StatusCode::NO_CONTENT);

    cluster
        .client
        .with_bearer(tok_plain)
        .get("/api/v1/orgs")
        .await
        .unwrap()
        .assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn t2_f20_rbac_negative_matrix_and_cross_org_isolation_403() {
    let cluster = BootstrappedCluster::start(None).await;

    // Create second org `beta` + cluster `beta-prod`.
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

    let mut toks = BTreeMap::new();
    for role in ["auditor", "developer", "team_lead", "cluster_operator"] {
        let t = cluster
            .client
            .post_json(
                "/api/v1/orgs/acme/api-tokens",
                &json!({ "name": format!("neg-{role}"), "role": role }),
            )
            .await
            .unwrap()
            .value()["plaintext_token"]
            .as_str()
            .unwrap()
            .to_owned();
        toks.insert(role, t);
    }

    // auditor: zero mutations.
    cluster
        .client
        .with_bearer(&toks["auditor"])
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k",
            &json!({ "value": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // developer: cannot write secrets, resources, or publish.
    let dev = cluster.client.with_bearer(&toks["developer"]);
    dev.put_json(
        "/api/v1/orgs/acme/secrets/s1",
        &json!({ "scope_type": "org", "scope_id": cluster.org_id, "delivery_mode": "vault", "value": "x" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    dev.post_json(
        "/api/v1/clusters/prod/revisions:publish",
        &json!({ "ring_selector": "*" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // team_lead: cannot publish or manage RBAC.
    let tl = cluster.client.with_bearer(&toks["team_lead"]);
    tl.post_json(
        "/api/v1/clusters/prod/revisions:publish",
        &json!({ "ring_selector": "*" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    tl.post_json(
        "/api/v1/orgs/acme/api-tokens",
        &json!({ "name": "nope", "role": "auditor" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // cluster_operator: cannot manage orgs, users, or api-tokens.
    let co = cluster.client.with_bearer(&toks["cluster_operator"]);
    co.post_json("/api/v1/orgs", &json!({ "slug": "gamma", "name": "Gamma" }))
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
    co.post_json(
        "/api/v1/orgs/acme/api-tokens",
        &json!({ "name": "nope", "role": "auditor" }),
    )
    .await
    .unwrap()
    .assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Cross-org isolation: acme `org_admin` cannot read `beta-prod`.
    let acme_admin = cluster
        .client
        .post_json(
            "/api/v1/orgs/acme/api-tokens",
            &json!({ "name": "acme-oa", "role": "org_admin" }),
        )
        .await
        .unwrap()
        .value()["plaintext_token"]
        .as_str()
        .unwrap()
        .to_owned();
    cluster
        .client
        .with_bearer(&acme_admin)
        .get("/api/v1/clusters/beta-prod")
        .await
        .unwrap()
        .assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn t2_f20_admin_audit_log_tamper_and_gap_detection() {
    // Cluster 1: test row mutation tampering on seq = 2.
    let c1 = BootstrappedCluster::start(None).await;
    c1.client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k1",
            &json!({ "value": { "active": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    tamper_admin_audit_row(c1.console.db_path(), 2, "tampered.action").unwrap();

    let v1 = c1.client.get("/api/v1/audit/admin:verify").await.unwrap();
    v1.assert_status(StatusCode::OK);
    let j1 = v1.value();
    assert_eq!(j1["valid"], false);
    assert_eq!(j1["first_tampered_seq"], 2);

    let cli1 = run_console_audit_verify(c1.console.db_url(), c1.console.master_key());
    assert!(!cli1.status.success());

    // Cluster 2: test seq gap detection by deleting seq = 2.
    let c2 = BootstrappedCluster::start(None).await;
    c2.client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k1",
            &json!({ "value": { "active": true } }),
        )
        .await
        .unwrap()
        .assert_status(StatusCode::OK);

    delete_admin_audit_row(c2.console.db_path(), 2).unwrap();

    let v2 = c2.client.get("/api/v1/audit/admin:verify").await.unwrap();
    v2.assert_status(StatusCode::OK);
    let j2 = v2.value();
    assert_eq!(j2["valid"], false);
    assert_eq!(j2["first_tampered_seq"], 2);

    let cli2 = run_console_audit_verify(c2.console.db_url(), c2.console.master_key());
    assert!(!cli2.status.success());
}

#[tokio::test]
async fn t2_f20_channel1_304_not_modified_and_channel2_compaction_full_sync() {
    let cluster = BootstrappedCluster::start(None).await;

    let reg = cluster
        .client
        .with_bearer(&cluster.bootstrap_token)
        .post_json(
            "/cp/v1/nodes/register",
            &json!({ "cluster": "prod", "node_name": "cp-cache-node", "shunt_version": "0.1.0", "labels": {} }),
        )
        .await
        .unwrap();
    reg.assert_status(StatusCode::CREATED);
    let node_token = reg.value()["node_token"].as_str().unwrap().to_owned();
    let node_client = cluster.client.with_bearer(&node_token);

    // Channel 1 `If-None-Match` -> 304 Not Modified.
    let b1 = node_client
        .get("/cp/v1/clusters/prod/topology/revisions/1")
        .await
        .unwrap();
    b1.assert_status(StatusCode::OK);
    let etag = b1.etag().expect("bundle ETag");

    let b304 = node_client
        .get_with_headers(
            "/cp/v1/clusters/prod/topology/revisions/1",
            &[("if-none-match", &etag)],
        )
        .await
        .unwrap();
    b304.assert_status(StatusCode::NOT_MODIFIED);

    // Invalid Channel 2 namespace -> 400 Bad Request.
    cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/BAD%20NS!/k1",
            &json!({ "value": {} }),
        )
        .await
        .unwrap()
        .assert_problem(StatusCode::BAD_REQUEST, "bad-request");

    // Emit 3 deltas, compact the first 2 directly in SQLite, then connect with cursor=1 -> must receive `full_sync`.
    let e1 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k1",
            &json!({ "value": { "v": 1 } }),
        )
        .await
        .unwrap()
        .value();
    let e2 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k2",
            &json!({ "value": { "v": 2 } }),
        )
        .await
        .unwrap()
        .value();
    let e3 = cluster
        .client
        .put_json(
            "/api/v1/clusters/prod/state/ai.virtual_keys/k3",
            &json!({ "value": { "v": 3 } }),
        )
        .await
        .unwrap()
        .value();
    let seq1 = e1["seq"].as_u64().unwrap();
    let seq2 = e2["seq"].as_u64().unwrap();
    let seq3 = e3["seq"].as_u64().unwrap();

    let deleted =
        compact_control_events_before(cluster.console.db_path(), "prod", "ai.virtual_keys", seq2)
            .unwrap();
    assert_eq!(deleted, 2);

    let mut sse = node_client
        .sse(
            &format!(
                "/cp/v1/clusters/prod/state/stream?namespaces=ai.virtual_keys&cursors=ai.virtual_keys:{seq1}"
            ),
            &[],
            None,
        )
        .await
        .unwrap();

    let fs_ev = sse
        .wait_for(Duration::from_secs(5), |ev| {
            ev.event.as_deref() == Some("full_sync")
        })
        .await
        .unwrap();
    let fs: Value = serde_json::from_str(&fs_ev.data).unwrap();
    assert_eq!(fs["ns"], "ai.virtual_keys");
    assert_eq!(fs["seq"], seq3);
    assert_eq!(fs["entries"]["k1"]["v"], 1);
    assert_eq!(fs["entries"]["k2"]["v"], 2);
    assert_eq!(fs["entries"]["k3"]["v"], 3);
}
