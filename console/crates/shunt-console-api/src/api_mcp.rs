use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use shunt_console_core::{
    Cluster, ClusterBusEvent, ConsoleCompiler, ConsoleError, ConvergenceStatus,
    CreateMcpKillSwitchInput, McpAgentAcl, McpAgentMutationResult, McpApprovalDecisionInput,
    McpApprovalDecisionResult, McpApprovalRecord, McpCatalogEntry, McpIncidentRecord,
    McpKillSwitchMutationResult, McpKillSwitchRecord, McpPolicyFindingDto, McpPolicyTestRequest,
    McpPolicyTestResponse, McpServerDto, Permission, RecordMcpIncidentInput,
    ResolveMcpIncidentInput, Role, SecretDeliveryMode, SecretScopeType, TopologyResource,
    TopologyResourceKind, UpdateMcpCatalogRiskInput, UpsertMcpAgentInput, UpsertResourceInput,
    UpsertSecretInput, authorize, build_validation_registry, validate_slug,
};
use shunt_mcp::{
    ApprovalRuleEntry, KillSwitchRule, KillSwitchScope, McpGuardrailsConfig, McpPolicyDryRunInput,
    evaluate_mcp_policy_dry_run, glob_match,
};
use shunt_plugin_sdk::{BuildContext, PluginConfig, StateStore};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::{AuthPrincipal, extract_if_match};
use crate::problem::{ApiError, ProblemDetails};

#[derive(Debug, Default, Deserialize)]
pub struct McpStudioTargetQuery {
    #[serde(default)]
    pub route_group: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct McpCatalogQuery {
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub risk: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct McpApprovalsQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct McpKillSwitchQuery {
    #[serde(default)]
    pub include_inactive: bool,
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct McpKillSwitchDeleteBody {
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct McpIncidentsQuery {
    #[serde(default)]
    pub status: Option<String>,
}

fn etag_headers(etag: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, v);
    }
    headers
}

fn mcp_plugin_rank(name: &str) -> usize {
    match name {
        "mcp-auth" => 10,
        "mcp-router" => 20,
        "mcp-guardrails" => 30,
        "mcp-rate-limit" => 40,
        "mcp-telemetry" => 50,
        _ => 100,
    }
}

fn canonicalize_mcp_plugin_chain(plugins: &mut [Value]) {
    plugins.sort_by_key(|p| {
        p.get("name")
            .and_then(Value::as_str)
            .map(mcp_plugin_rank)
            .unwrap_or(999)
    });
}

fn find_mcp_plugin_container<'a>(
    resources: &'a [TopologyResource],
    plugin_name: &str,
    q: &McpStudioTargetQuery,
) -> Option<&'a TopologyResource> {
    if let Some(ref rg) = q.route_group {
        return resources
            .iter()
            .find(|r| r.kind == TopologyResourceKind::RouteGroup && r.slug == *rg);
    }
    if let Some(ref rt) = q.route {
        return resources
            .iter()
            .find(|r| r.kind == TopologyResourceKind::Route && r.slug == *rt);
    }
    resources
        .iter()
        .find(|r| {
            matches!(
                r.kind,
                TopologyResourceKind::RouteGroup
                    | TopologyResourceKind::Route
                    | TopologyResourceKind::GlobalPlugin
            ) && r
                .spec
                .get("plugins")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|p| p.get("name").and_then(Value::as_str) == Some(plugin_name))
                })
        })
        .or_else(|| {
            resources.iter().find(|r| {
                matches!(
                    r.kind,
                    TopologyResourceKind::RouteGroup | TopologyResourceKind::Route
                ) && (r.slug == "mcp-gateway" || r.slug == "mcp")
            })
        })
}

fn extract_plugin_config<'a>(res: &'a TopologyResource, plugin_name: &str) -> Option<&'a Value> {
    res.spec
        .get("plugins")
        .and_then(Value::as_array)?
        .iter()
        .find(|p| p.get("name").and_then(Value::as_str) == Some(plugin_name))
        .and_then(|p| p.get("config"))
}

async fn save_mcp_studio_resource_atomic(
    state: &AppState,
    cluster: &Cluster,
    mut all_resources: Vec<TopologyResource>,
    mut sidecars: Vec<(TopologyResourceKind, String, UpsertResourceInput)>,
    mut target: TopologyResource,
    if_match: Option<&str>,
    actor: &shunt_console_core::AuditActor,
) -> Result<TopologyResource, ApiError> {
    if let Some(arr) = target.spec.get_mut("plugins").and_then(Value::as_array_mut) {
        canonicalize_mcp_plugin_chain(arr);
    }

    if let Some(slot) = all_resources
        .iter_mut()
        .find(|r| r.kind == target.kind && r.slug == target.slug)
    {
        *slot = target.clone();
    } else {
        all_resources.push(target.clone());
    }

    let cfg = ConsoleCompiler::assemble_gateway_config(&all_resources)?;
    let existing_secrets = state.store.list_secrets(&cluster.org_id).await?;
    let existing_slugs: HashSet<String> = existing_secrets
        .into_iter()
        .filter(|s| s.scope_type == SecretScopeType::Cluster && s.scope_id == cluster.id)
        .map(|s| s.slug)
        .collect();

    let (rewritten_cfg, extracted_pairs) =
        ConsoleCompiler::extract_inline_secrets(&cfg, &existing_slugs)?;

    let mut upserted_slugs = HashSet::new();
    let mut secrets_to_upsert = Vec::new();
    for (ref_meta, plaintext) in &extracted_pairs {
        if upserted_slugs.insert(ref_meta.slug.clone()) {
            secrets_to_upsert.push((
                ref_meta.slug.clone(),
                UpsertSecretInput {
                    description: format!("Extracted by MCP Studio ({})", ref_meta.path),
                    scope_type: SecretScopeType::Cluster,
                    scope_id: cluster.id.clone(),
                    delivery_mode: SecretDeliveryMode::Vault,
                    value: Some(plaintext.clone()),
                    env_var_name: None,
                    metadata: None,
                },
            ));
        }
    }

    let decomposed = ConsoleCompiler::decompose_gateway_config(&rewritten_cfg)?;
    for (k, s, _, redacted_spec) in decomposed {
        if k == target.kind && s == target.slug {
            target.spec = redacted_spec.clone();
        }
        if let Some((_, _, sidecar_input)) =
            sidecars.iter_mut().find(|(sk, ss, _)| *sk == k && *ss == s)
        {
            sidecar_input.spec = redacted_spec;
        }
    }

    let saved = state
        .store
        .commit_topology_resources_and_secrets_atomic(
            &cluster.id,
            &sidecars,
            target.kind,
            &target.slug,
            UpsertResourceInput {
                spec: target.spec,
                sort_order: Some(target.sort_order),
            },
            if_match,
            &secrets_to_upsert,
            actor,
        )
        .await?;
    Ok(saved)
}

fn upsert_plugin_in_spec(spec: &mut Value, plugin_name: &str, plugin_config: Value) {
    if let Some(map) = spec.as_object_mut() {
        if !map.get("plugins").is_some_and(Value::is_array) {
            map.insert("plugins".to_owned(), Value::Array(Vec::new()));
        }
        if let Some(arr) = map.get_mut("plugins").and_then(Value::as_array_mut) {
            if let Some(existing) = arr
                .iter_mut()
                .find(|p| p.get("name").and_then(Value::as_str) == Some(plugin_name))
            {
                if let Some(pobj) = existing.as_object_mut() {
                    pobj.insert("config".to_owned(), plugin_config);
                }
            } else {
                arr.push(json!({
                    "name": plugin_name,
                    "config": plugin_config
                }));
            }
            canonicalize_mcp_plugin_chain(arr);
        }
    }
}

fn validate_mcp_router_config(router_cfg: &Value) -> Result<(), ApiError> {
    let reg = build_validation_registry();
    let factory = reg.get("mcp-router").ok_or_else(|| {
        ApiError(ConsoleError::Internal(
            "mcp-router plugin missing from validation registry".to_owned(),
        ))
    })?;
    let ctx = BuildContext::new(
        "mcp-router-validate",
        Arc::new(StateStore::new()),
        Arc::new(RwLock::new(HashSet::new())),
    );
    factory
        .build(&PluginConfig::new(router_cfg.clone()), &ctx)
        .map(|_| ())
        .map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "invalid mcp-router config: {e}"
            )))
        })
}

fn count_catalog_by_server(entries: &[McpCatalogEntry]) -> BTreeMap<String, (usize, usize, usize)> {
    let mut counts: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for entry in entries {
        let slot = counts.entry(entry.server_name.clone()).or_default();
        match entry.item_kind.as_str() {
            "tool" => slot.0 += 1,
            "resource" => slot.1 += 1,
            "prompt" => slot.2 += 1,
            _ => {}
        }
    }
    counts
}

fn caller_roles_in_scope(
    bindings: &[shunt_console_core::RoleBinding],
    org_id: &str,
    cluster_id: &str,
) -> Vec<Role> {
    let mut roles = Vec::new();
    for b in bindings {
        if b.role == Role::SuperAdmin {
            if !roles.contains(&b.role) {
                roles.push(b.role);
            }
            continue;
        }
        let org_ok = b.org_id.as_deref().is_none_or(|o| o == org_id);
        let cluster_ok = b.cluster_id.as_deref().is_none_or(|c| c == cluster_id);
        if org_ok && cluster_ok && !roles.contains(&b.role) {
            roles.push(b.role);
        }
    }
    roles
}

fn tool_is_governed(
    entry: &McpCatalogEntry,
    guardrails_cfg: &McpGuardrailsConfig,
    agent_acls: &[McpAgentAcl],
) -> bool {
    let ns = entry.namespaced_name.as_str();
    let raw = Some(entry.item_name.as_str());

    let matches_any = |patterns: &[String]| {
        patterns
            .iter()
            .any(|pat| glob_match(pat, ns) || raw.is_some_and(|r| glob_match(pat, r)))
    };

    if matches_any(&guardrails_cfg.denied_tools) {
        return true;
    }
    if guardrails_cfg.require_approval_tools.iter().any(|rule| {
        let pat = match rule {
            ApprovalRuleEntry::Glob(g) => g.as_str(),
            ApprovalRuleEntry::Rule(r) => r.tool.as_str(),
        };
        glob_match(pat, ns) || raw.is_some_and(|r| glob_match(pat, r))
    }) {
        return true;
    }
    for acl in agent_acls {
        if matches_any(&acl.denied_tools) || matches_any(&acl.hidden_tools) {
            return true;
        }
        for raw_rule in &acl.require_approval_tools {
            if let Ok(rule) = serde_json::from_value::<ApprovalRuleEntry>(raw_rule.clone()) {
                let pat = match &rule {
                    ApprovalRuleEntry::Glob(g) => g.as_str(),
                    ApprovalRuleEntry::Rule(r) => r.tool.as_str(),
                };
                if glob_match(pat, ns) || raw.is_some_and(|r| glob_match(pat, r)) {
                    return true;
                }
            }
        }
    }
    false
}

// =============================================================================
// MCP Servers Studio (`/api/v1/clusters/{cluster}/mcp/servers`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/servers",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = [McpServerDto]))
)]
pub async fn list_mcp_servers(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpStudioTargetQuery>,
) -> Result<Json<Vec<McpServerDto>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let Some(container) = find_mcp_plugin_container(&resources, "mcp-router", &q) else {
        return Ok(Json(Vec::new()));
    };
    let Some(cfg) = extract_plugin_config(container, "mcp-router") else {
        return Ok(Json(Vec::new()));
    };
    let Some(servers) = cfg.get("servers").and_then(Value::as_object) else {
        return Ok(Json(Vec::new()));
    };

    let catalog = state
        .store
        .list_mcp_catalog(&cluster.id, None, None, None, None)
        .await?;
    let counts = count_catalog_by_server(&catalog);

    let mut out: Vec<McpServerDto> = servers
        .iter()
        .map(|(slug, val)| {
            let (t_cnt, r_cnt, p_cnt) = counts.get(slug).copied().unwrap_or((0, 0, 0));
            McpServerDto {
                slug: slug.clone(),
                config: val.clone(),
                etag: container.etag.clone(),
                target_resource_kind: Some(container.kind),
                target_resource_slug: Some(container.slug.clone()),
                discovered_tool_count: t_cnt,
                discovered_resource_count: r_cnt,
                discovered_prompt_count: p_cnt,
            }
        })
        .collect();
    out.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(Json(out))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/servers/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "MCP server slug")
    ),
    responses((status = 200, body = McpServerDto), (status = 404, body = ProblemDetails))
)]
pub async fn get_mcp_server(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<McpStudioTargetQuery>,
) -> Result<(HeaderMap, Json<McpServerDto>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let container = find_mcp_plugin_container(&resources, "mcp-router", &q).ok_or_else(|| {
        ApiError(ConsoleError::NotFound(format!(
            "MCP server `{slug}` not found"
        )))
    })?;
    let srv_cfg = extract_plugin_config(container, "mcp-router")
        .and_then(|c| c.get("servers"))
        .and_then(|s| s.get(&slug))
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "MCP server `{slug}` not found"
            )))
        })?;
    let catalog = state
        .store
        .list_mcp_catalog(&cluster.id, Some(&slug), None, None, None)
        .await?;
    let counts = count_catalog_by_server(&catalog);
    let (t_cnt, r_cnt, p_cnt) = counts.get(&slug).copied().unwrap_or((0, 0, 0));

    Ok((
        etag_headers(&container.etag),
        Json(McpServerDto {
            slug,
            config: srv_cfg,
            etag: container.etag.clone(),
            target_resource_kind: Some(container.kind),
            target_resource_slug: Some(container.slug.clone()),
            discovered_tool_count: t_cnt,
            discovered_resource_count: r_cnt,
            discovered_prompt_count: p_cnt,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/mcp/servers/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "MCP server slug")
    ),
    request_body = Value,
    responses(
        (status = 200, body = McpServerDto),
        (status = 400, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_mcp_server(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<McpStudioTargetQuery>,
    Json(raw_body): Json<Value>,
) -> Result<(HeaderMap, Json<McpServerDto>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    validate_slug(&slug, "server")?;
    let if_match = extract_if_match(&headers);

    let mut srv_val = raw_body
        .get("config")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| raw_body.clone());

    let mut pending_upstream: Option<(String, Vec<Value>)> = None;
    if let Some(obj) = srv_val.as_object_mut() {
        let eps = obj
            .remove("upstream_endpoints")
            .or_else(|| obj.remove("endpoints"));
        let explicit_up = obj
            .get("upstream")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        obj.remove("slug");
        obj.remove("name");
        if let Some(Value::Array(arr)) = eps
            && !arr.is_empty()
        {
            let up_slug = explicit_up.unwrap_or_else(|| format!("mcp-{slug}"));
            validate_slug(&up_slug, "upstream")?;
            obj.insert("upstream".to_owned(), Value::String(up_slug.clone()));
            if !obj.contains_key("endpoint")
                && let Some(first_ep) = arr.first().and_then(Value::as_str)
            {
                let path = obj.get("path").and_then(Value::as_str).unwrap_or("/mcp");
                let joined = if first_ep.ends_with('/') || path.starts_with('/') {
                    format!("{}{}", first_ep.trim_end_matches('/'), path)
                } else {
                    format!("{first_ep}/{path}")
                };
                obj.insert("endpoint".to_owned(), Value::String(joined));
            }
            pending_upstream = Some((up_slug, arr));
        }
        if obj
            .get("upstream")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            return Err(ApiError(ConsoleError::BadRequest(format!(
                "MCP server `{slug}` requires `upstream` or `endpoints`"
            ))));
        }
    } else {
        return Err(ApiError(ConsoleError::BadRequest(
            "MCP server body must be a JSON object".to_owned(),
        )));
    }

    // Check target container and `If-Match` precondition before creating convenience upstreams.
    let existing_resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    if let Some(existing_container) =
        find_mcp_plugin_container(&existing_resources, "mcp-router", &q)
    {
        if let Some(expected) = if_match.as_deref().map(str::trim)
            && expected != "*"
            && expected != existing_container.etag
        {
            return Err(ApiError(ConsoleError::PreconditionFailed {
                expected: expected.to_owned(),
                actual: existing_container.etag.clone(),
            }));
        }
    } else {
        if let Some(ref rg_slug) = q.route_group {
            return Err(ApiError(ConsoleError::NotFound(format!(
                "route_group `{rg_slug}` not found"
            ))));
        }
        if let Some(ref r_slug) = q.route {
            return Err(ApiError(ConsoleError::NotFound(format!(
                "route `{r_slug}` not found"
            ))));
        }
        if let Some(expected) = if_match.as_deref().map(str::trim)
            && expected != "*"
        {
            return Err(ApiError(ConsoleError::PreconditionFailed {
                expected: expected.to_owned(),
                actual: String::new(),
            }));
        }
    }

    // Validate candidate `mcp-router` plugin config before mutating any DB state.
    let candidate_router_cfg = existing_resources
        .iter()
        .find(|r| find_mcp_plugin_container(std::slice::from_ref(*r), "mcp-router", &q).is_some())
        .and_then(|c| extract_plugin_config(c, "mcp-router"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut validated_router_cfg = candidate_router_cfg;
    if let Some(obj) = validated_router_cfg.as_object_mut() {
        if !obj.get("servers").is_some_and(Value::is_object) {
            obj.insert("servers".to_owned(), Value::Object(serde_json::Map::new()));
        }
        if let Some(servers) = obj.get_mut("servers").and_then(Value::as_object_mut) {
            servers.insert(slug.clone(), srv_val.clone());
        }
    }
    validate_mcp_router_config(&validated_router_cfg)?;

    // Stage convenience upstreams & default gateway route in memory without DB mutations so
    // the authoritative `If-Match` check inside `commit_topology_resources_and_secrets_atomic`
    // aborts cleanly with zero side-effects on 412.
    let mut all_resources = existing_resources;
    let mut sidecars: Vec<(TopologyResourceKind, String, UpsertResourceInput)> = Vec::new();
    let mut created_upstream = None;
    if let Some((up_slug, arr)) = pending_upstream {
        let up_spec = json!({
            "name": up_slug,
            "endpoints": arr
        });
        if let Some(slot) = all_resources
            .iter_mut()
            .find(|r| r.kind == TopologyResourceKind::Upstream && r.slug == up_slug)
        {
            slot.spec = up_spec.clone();
        } else {
            all_resources.push(TopologyResource {
                id: format!("staged_{up_slug}"),
                cluster_id: cluster.id.clone(),
                kind: TopologyResourceKind::Upstream,
                slug: up_slug.clone(),
                sort_order: 0,
                version: 1,
                etag: String::new(),
                spec: up_spec.clone(),
                draft_state: "active".to_owned(),
                updated_by: p.actor.actor_id.clone(),
                created_at: String::new(),
                updated_at: String::new(),
            });
        }
        sidecars.push((
            TopologyResourceKind::Upstream,
            up_slug.clone(),
            UpsertResourceInput {
                spec: up_spec,
                sort_order: None,
            },
        ));
        created_upstream = Some(up_slug);
    }

    let mut target =
        if let Some(existing) = find_mcp_plugin_container(&all_resources, "mcp-router", &q) {
            existing.clone()
        } else {
            let upstream_name = if let Some(u) = created_upstream {
                u
            } else if let Some(first_up) = all_resources
                .iter()
                .find(|r| r.kind == TopologyResourceKind::Upstream)
            {
                first_up.slug.clone()
            } else {
                let def_spec = json!({
                    "name": "mcp-default",
                    "endpoints": ["http://127.0.0.1:8090"]
                });
                all_resources.push(TopologyResource {
                    id: "staged_mcp_default".to_owned(),
                    cluster_id: cluster.id.clone(),
                    kind: TopologyResourceKind::Upstream,
                    slug: "mcp-default".to_owned(),
                    sort_order: 0,
                    version: 1,
                    etag: String::new(),
                    spec: def_spec.clone(),
                    draft_state: "active".to_owned(),
                    updated_by: p.actor.actor_id.clone(),
                    created_at: String::new(),
                    updated_at: String::new(),
                });
                sidecars.push((
                    TopologyResourceKind::Upstream,
                    "mcp-default".to_owned(),
                    UpsertResourceInput {
                        spec: def_spec,
                        sort_order: Some(0),
                    },
                ));
                "mcp-default".to_owned()
            };

            TopologyResource {
                id: "staged_mcp_gateway".to_owned(),
                cluster_id: cluster.id.clone(),
                kind: TopologyResourceKind::Route,
                slug: "mcp-gateway".to_owned(),
                sort_order: 0,
                version: 1,
                etag: String::new(),
                spec: json!({
                    "id": "mcp-gateway",
                    "path_prefix": "/mcp",
                    "upstream": upstream_name,
                    "plugins": []
                }),
                draft_state: "active".to_owned(),
                updated_by: p.actor.actor_id.clone(),
                created_at: String::new(),
                updated_at: String::new(),
            }
        };

    let mut router_cfg = extract_plugin_config(&target, "mcp-router")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(obj) = router_cfg.as_object_mut() {
        if !obj.get("servers").is_some_and(Value::is_object) {
            obj.insert("servers".to_owned(), Value::Object(serde_json::Map::new()));
        }
        if let Some(servers) = obj.get_mut("servers").and_then(Value::as_object_mut) {
            servers.insert(slug.clone(), srv_val);
        }
    }
    upsert_plugin_in_spec(&mut target.spec, "mcp-router", router_cfg);

    let saved = save_mcp_studio_resource_atomic(
        &state,
        &cluster,
        all_resources,
        sidecars,
        target,
        if_match.as_deref(),
        &p.actor,
    )
    .await?;
    let stored_cfg = extract_plugin_config(&saved, "mcp-router")
        .and_then(|c| c.get("servers"))
        .and_then(|s| s.get(&slug))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let catalog = state
        .store
        .list_mcp_catalog(&cluster.id, Some(&slug), None, None, None)
        .await?;
    let counts = count_catalog_by_server(&catalog);
    let (t_cnt, r_cnt, p_cnt) = counts.get(&slug).copied().unwrap_or((0, 0, 0));

    Ok((
        etag_headers(&saved.etag),
        Json(McpServerDto {
            slug,
            config: stored_cfg,
            etag: saved.etag,
            target_resource_kind: Some(saved.kind),
            target_resource_slug: Some(saved.slug),
            discovered_tool_count: t_cnt,
            discovered_resource_count: r_cnt,
            discovered_prompt_count: p_cnt,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/mcp/servers/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "MCP server slug")
    ),
    responses((status = 204), (status = 404, body = ProblemDetails), (status = 412, body = ProblemDetails))
)]
pub async fn delete_mcp_server(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<McpStudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    let if_match = extract_if_match(&headers);
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let mut target = find_mcp_plugin_container(&resources, "mcp-router", &q)
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "MCP server `{slug}` not found"
            )))
        })?;
    let mut router_cfg = extract_plugin_config(&target, "mcp-router")
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "MCP server `{slug}` not found"
            )))
        })?;
    let removed = router_cfg
        .get_mut("servers")
        .and_then(Value::as_object_mut)
        .and_then(|s| s.remove(&slug))
        .is_some();
    if !removed {
        return Err(ApiError(ConsoleError::NotFound(format!(
            "MCP server `{slug}` not found"
        ))));
    }
    upsert_plugin_in_spec(&mut target.spec, "mcp-router", router_cfg);
    save_mcp_studio_resource_atomic(
        &state,
        &cluster,
        resources,
        Vec::new(),
        target,
        if_match.as_deref(),
        &p.actor,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// =============================================================================
// MCP Catalog & Risk Tagging (`/api/v1/clusters/{cluster}/mcp/catalog`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/catalog",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("server" = Option<String>, Query, description = "Filter by server slug"),
        ("kind" = Option<String>, Query, description = "Filter by item kind (tool|resource|prompt)"),
        ("risk" = Option<String>, Query, description = "Filter by risk level (read_only|write|destructive)"),
        ("search" = Option<String>, Query, description = "Substring filter")
    ),
    responses((status = 200, body = [McpCatalogEntry]))
)]
pub async fn list_mcp_catalog(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpCatalogQuery>,
) -> Result<Json<Vec<McpCatalogEntry>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;

    let mut entries = state
        .store
        .list_mcp_catalog(
            &cluster.id,
            q.server.as_deref(),
            q.kind.as_deref(),
            q.risk.as_deref(),
            q.search.as_deref(),
        )
        .await?;

    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let guardrails_cfg: McpGuardrailsConfig = find_mcp_plugin_container(
        &resources,
        "mcp-guardrails",
        &McpStudioTargetQuery::default(),
    )
    .and_then(|c| extract_plugin_config(c, "mcp-guardrails"))
    .and_then(|raw| serde_json::from_value(raw.clone()).ok())
    .unwrap_or_default();
    let agent_acls = state.store.list_mcp_agents(&cluster.id).await?;

    for entry in &mut entries {
        if entry.item_kind == "tool" && entry.risk_level == "destructive" {
            entry.ungoverned = !tool_is_governed(entry, &guardrails_cfg, &agent_acls);
        }
    }

    Ok(Json(entries))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/mcp/catalog/{id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = String, Path, description = "Catalog entry ID")
    ),
    request_body = UpdateMcpCatalogRiskInput,
    responses(
        (status = 200, body = McpCatalogEntry),
        (status = 400, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn update_mcp_catalog_risk(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, entry_id)): Path<(String, String)>,
    Json(input): Json<UpdateMcpCatalogRiskInput>,
) -> Result<(HeaderMap, Json<McpCatalogEntry>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let updated = state
        .store
        .update_mcp_catalog_risk(
            &cluster.id,
            &entry_id,
            &input.risk_level,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&updated.etag), Json(updated)))
}

// =============================================================================
// Agent ACLs (`mcp.agent_acls`, `/api/v1/clusters/{cluster}/mcp/agents`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/agents",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = [McpAgentAcl]))
)]
pub async fn list_mcp_agents(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
) -> Result<Json<Vec<McpAgentAcl>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    let list = state.store.list_mcp_agents(&cluster.id).await?;
    Ok(Json(list))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/agents/{agent_id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("agent_id" = String, Path, description = "Agent slug / ID")
    ),
    responses((status = 200, body = McpAgentAcl), (status = 404, body = ProblemDetails))
)]
pub async fn get_mcp_agent(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, agent_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<McpAgentAcl>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    let agent = state.store.get_mcp_agent(&cluster.id, &agent_id).await?;
    Ok((etag_headers(&agent.etag), Json(agent)))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/mcp/agents/{agent_id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("agent_id" = String, Path, description = "Agent slug / ID")
    ),
    request_body = UpsertMcpAgentInput,
    responses(
        (status = 200, body = McpAgentMutationResult),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_mcp_agent(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, agent_id)): Path<(String, String)>,
    Json(input): Json<UpsertMcpAgentInput>,
) -> Result<(HeaderMap, Json<McpAgentMutationResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let res = state
        .store
        .upsert_mcp_agent(
            &cluster.id,
            &agent_id,
            input,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.agent.etag), Json(res)))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/mcp/agents/{agent_id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("agent_id" = String, Path, description = "Agent slug / ID")
    ),
    responses(
        (status = 200, body = ConvergenceStatus),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn delete_mcp_agent(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, agent_id)): Path<(String, String)>,
) -> Result<Json<ConvergenceStatus>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let conv = state
        .store
        .delete_mcp_agent(
            &cluster.id,
            &agent_id,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok(Json(conv))
}

// =============================================================================
// Policy Dry-Run (`POST /api/v1/clusters/{cluster}/mcp/policy:test`)
// =============================================================================

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/mcp/policy:test",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = McpPolicyTestRequest,
    responses(
        (status = 200, body = McpPolicyTestResponse),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn test_mcp_policy(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpStudioTargetQuery>,
    Json(req): Json<McpPolicyTestRequest>,
) -> Result<Json<McpPolicyTestResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;

    if req.tool.trim().is_empty() {
        return Err(ApiError(ConsoleError::BadRequest(
            "`tool` must not be empty".to_owned(),
        )));
    }

    let guardrails_cfg: McpGuardrailsConfig = if let Some(raw_cfg) = req.guardrails_config_override
    {
        serde_json::from_value(raw_cfg).map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "invalid mcp-guardrails config: {e}"
            )))
        })?
    } else {
        let resources = state
            .store
            .list_topology_resources(&cluster.id, None)
            .await?;
        if let Some(container) = find_mcp_plugin_container(&resources, "mcp-guardrails", &q)
            && let Some(raw) = extract_plugin_config(container, "mcp-guardrails")
        {
            serde_json::from_value(raw.clone()).map_err(|e| {
                ApiError(ConsoleError::Internal(format!(
                    "stored mcp-guardrails config is invalid: {e}"
                )))
            })?
        } else {
            McpGuardrailsConfig::default()
        }
    };

    let (agent_enabled, principal, agent_require_approval_tools, agent_argument_rules) =
        if let Some(ref ov) = req.agent_acl_override {
            let synthetic_acl = McpAgentAcl {
                id: "dry_run".to_owned(),
                org_id: cluster.org_id.clone(),
                cluster_id: cluster.id.clone(),
                agent_id: req
                    .agent_id
                    .clone()
                    .unwrap_or_else(|| "dry-run-agent".to_owned()),
                name: "dry-run".to_owned(),
                team_id: None,
                team_slug: ov.team.clone(),
                auth_kind: ov
                    .auth_kind
                    .clone()
                    .unwrap_or_else(|| "api_key_sha256".to_owned()),
                key_prefix: None,
                auth_config: json!({}),
                enabled: ov.enabled.unwrap_or(true),
                allowed_servers: ov.allowed_servers.clone().unwrap_or_default(),
                allowed_tools: ov.allowed_tools.clone().unwrap_or_default(),
                denied_tools: ov.denied_tools.clone().unwrap_or_default(),
                hidden_tools: ov.hidden_tools.clone().unwrap_or_default(),
                allowed_resources: ov.allowed_resources.clone().unwrap_or_default(),
                allowed_prompts: ov.allowed_prompts.clone().unwrap_or_default(),
                allowed_methods: ov.allowed_methods.clone().unwrap_or_default(),
                require_approval_tools: ov.require_approval_tools.clone().unwrap_or_default(),
                tool_arg_rules: ov.tool_arg_rules.clone().unwrap_or_default(),
                rate_limits: ov.rate_limits.clone().unwrap_or_else(|| json!({})),
                metadata: ov.metadata.clone().unwrap_or_default(),
                etag: String::new(),
                updated_by: String::new(),
                created_at: String::new(),
                updated_at: String::new(),
            };
            let inputs = shunt_console_core::ConsoleStore::acl_to_policy_inputs(&synthetic_acl)?;
            (
                inputs.enabled,
                Some(inputs.principal),
                inputs.require_approval_tools,
                inputs.argument_rules,
            )
        } else if let Some(ref agent_id) = req.agent_id {
            let inputs = state
                .store
                .load_mcp_agent_for_policy_test(&cluster.id, agent_id)
                .await?;
            (
                inputs.enabled,
                Some(inputs.principal),
                inputs.require_approval_tools,
                inputs.argument_rules,
            )
        } else {
            (true, None, Vec::new(), Vec::new())
        };

    if !agent_enabled {
        let agent_label = principal
            .as_ref()
            .map(|pr| pr.id.as_str())
            .unwrap_or("unknown");
        return Ok(Json(McpPolicyTestResponse {
            decision: "deny".to_owned(),
            hidden_from_tools_list: true,
            approval_mode: None,
            reason: Some(format!("MCP agent `{agent_label}` is disabled")),
            findings: vec![McpPolicyFindingDto {
                direction: "request".to_owned(),
                detector: "tool_policy".to_owned(),
                action: "block".to_owned(),
                detail: "agent policy is disabled".to_owned(),
            }],
            redacted_arguments: None,
        }));
    }

    let kill_switches = if req.include_active_kill_switches {
        state
            .store
            .list_mcp_kill_switches(&cluster.id, false)
            .await?
            .into_iter()
            .filter_map(|ks| {
                let scope = match ks.scope.as_str() {
                    "principal" => KillSwitchScope::Principal,
                    "session" => KillSwitchScope::Session,
                    "server" => KillSwitchScope::Server,
                    "tool" => KillSwitchScope::Tool,
                    _ => return None,
                };
                Some(KillSwitchRule {
                    id: Some(ks.id),
                    scope,
                    target: ks.target,
                    reason: Some(ks.reason),
                    created_by: Some(ks.created_by),
                    expires_at: ks.expires_epoch,
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let dry_run = evaluate_mcp_policy_dry_run(
        &guardrails_cfg,
        &McpPolicyDryRunInput {
            tool: req.tool,
            arguments: req.arguments,
            principal,
            session_id: req.session_id,
            kill_switches,
            agent_require_approval_tools,
            agent_argument_rules,
            now_unix_secs: None,
        },
    )
    .map_err(ConsoleError::BadRequest)?;

    let decision = serde_json::to_value(dry_run.decision)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "allow".to_owned());
    let approval_mode = dry_run.approval_mode.and_then(|m| {
        serde_json::to_value(m)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
    });
    let findings = dry_run
        .findings
        .into_iter()
        .map(|f| McpPolicyFindingDto {
            direction: f.direction,
            detector: f.detector,
            action: f.action,
            detail: f.detail,
        })
        .collect();

    Ok(Json(McpPolicyTestResponse {
        decision,
        hidden_from_tools_list: dry_run.hidden_from_tools_list,
        approval_mode,
        reason: dry_run.reason,
        findings,
        redacted_arguments: dry_run.redacted_arguments,
    }))
}

// =============================================================================
// Approval Inbox & SSE (`/api/v1/clusters/{cluster}/mcp/approvals...`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/approvals",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("status" = Option<String>, Query, description = "Filter by status (pending|approved|denied|consumed|expired)"),
        ("principal_id" = Option<String>, Query, description = "Filter by agent principal_id")
    ),
    responses((status = 200, body = [McpApprovalRecord]))
)]
pub async fn list_mcp_approvals(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpApprovalsQuery>,
) -> Result<Json<Vec<McpApprovalRecord>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    let list = state
        .store
        .list_mcp_approvals(&cluster.id, q.status.as_deref(), q.principal_id.as_deref())
        .await?;
    Ok(Json(list))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/approvals/stream",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, description = "SSE stream of MCP approval events"))
)]
pub async fn stream_mcp_approvals(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;

    // Subscribe BEFORE querying initial pending approvals so zero transitions are missed.
    let mut rx = state.store.subscribe_events();
    let (tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    let store = state.store.clone();
    let cluster_id = cluster.id.clone();

    tokio::spawn(async move {
        if let Ok(pending) = store
            .list_mcp_approvals(&cluster_id, Some("pending"), None)
            .await
        {
            for item in pending {
                if let Ok(json) = serde_json::to_string(&item)
                    && tx
                        .send(Ok(Event::default().event("approval").data(json)))
                        .await
                        .is_err()
                {
                    return;
                }
            }
        }

        loop {
            match rx.recv().await {
                Ok(ClusterBusEvent::McpApprovalUpdated {
                    cluster_id: ev_cid,
                    approval_id,
                    ..
                }) if ev_cid == cluster_id => {
                    if let Ok(rec) = store.get_mcp_approval(&cluster_id, &approval_id).await
                        && let Ok(json) = serde_json::to_string(&rec)
                        && tx
                            .send(Ok(Event::default().event("approval").data(json)))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if let Ok(pending) = store
                        .list_mcp_approvals(&cluster_id, Some("pending"), None)
                        .await
                    {
                        for item in pending {
                            if let Ok(json) = serde_json::to_string(&item)
                                && tx
                                    .send(Ok(Event::default().event("approval").data(json)))
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(out_rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/approvals/{id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = String, Path, description = "Approval ID")
    ),
    responses((status = 200, body = McpApprovalRecord), (status = 404, body = ProblemDetails))
)]
pub async fn get_mcp_approval(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, approval_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if approval_id.contains(':') {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response());
    }
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    let rec = state
        .store
        .get_mcp_approval(&cluster.id, &approval_id)
        .await?;
    Ok((etag_headers(&rec.etag), Json(rec)).into_response())
}

/// Dispatches `POST /api/v1/clusters/{cluster}/mcp/approvals/{id}:approve` and `:deny`.
pub async fn dispatch_mcp_approval_action(
    state: State<AppState>,
    auth: AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, id_action)): Path<(String, String)>,
    body: Option<Json<McpApprovalDecisionInput>>,
) -> Result<Response, ApiError> {
    let Some((approval_id, action)) = id_action.split_once(':') else {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]).into_response());
    };
    match action {
        "approve" => Ok(approve_mcp_approval(
            state,
            auth,
            headers,
            Path((cluster_slug, approval_id.to_owned())),
            body,
        )
        .await?
        .into_response()),
        "deny" => Ok(deny_mcp_approval(
            state,
            auth,
            headers,
            Path((cluster_slug, approval_id.to_owned())),
            body,
        )
        .await?
        .into_response()),
        _ => Err(ApiError(ConsoleError::NotFound(format!(
            "unknown MCP approval action `:{action}`"
        )))),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/mcp/approvals/{id}:approve",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = String, Path, description = "Approval ID")
    ),
    request_body = McpApprovalDecisionInput,
    responses(
        (status = 200, body = McpApprovalDecisionResult),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 409, body = ProblemDetails),
        (status = 410, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn approve_mcp_approval(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, approval_id)): Path<(String, String)>,
    body: Option<Json<McpApprovalDecisionInput>>,
) -> Result<(HeaderMap, Json<McpApprovalDecisionResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let roles = caller_roles_in_scope(&p.bindings, &cluster.org_id, &cluster.id);
    let res = state
        .store
        .decide_mcp_approval(
            &cluster.id,
            &approval_id,
            true,
            body.map(|b| b.0).unwrap_or_default(),
            &roles,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.approval.etag), Json(res)))
}

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/mcp/approvals/{id}:deny",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = String, Path, description = "Approval ID")
    ),
    request_body = McpApprovalDecisionInput,
    responses(
        (status = 200, body = McpApprovalDecisionResult),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 409, body = ProblemDetails),
        (status = 410, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn deny_mcp_approval(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, approval_id)): Path<(String, String)>,
    body: Option<Json<McpApprovalDecisionInput>>,
) -> Result<(HeaderMap, Json<McpApprovalDecisionResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let roles = caller_roles_in_scope(&p.bindings, &cluster.org_id, &cluster.id);
    let res = state
        .store
        .decide_mcp_approval(
            &cluster.id,
            &approval_id,
            false,
            body.map(|b| b.0).unwrap_or_default(),
            &roles,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.approval.etag), Json(res)))
}

// =============================================================================
// Kill-Switch & Active Incidents (`/api/v1/clusters/{cluster}/mcp/kill-switch`, `/incidents`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/kill-switch",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("include_inactive" = Option<bool>, Query, description = "Include lifted or expired rules")
    ),
    responses((status = 200, body = [McpKillSwitchRecord]))
)]
pub async fn list_mcp_kill_switches(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpKillSwitchQuery>,
) -> Result<Json<Vec<McpKillSwitchRecord>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    let items = state
        .store
        .list_mcp_kill_switches(&cluster.id, q.include_inactive)
        .await?;
    Ok(Json(items))
}

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/mcp/kill-switch",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = CreateMcpKillSwitchInput,
    responses(
        (status = 201, body = McpKillSwitchMutationResult),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn create_mcp_kill_switch(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Json(input): Json<CreateMcpKillSwitchInput>,
) -> Result<(StatusCode, HeaderMap, Json<McpKillSwitchMutationResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let res = state
        .store
        .create_mcp_kill_switch(&cluster.id, input, &p.actor)
        .await?;
    let hdrs = etag_headers(&res.rule.etag);
    Ok((StatusCode::CREATED, hdrs, Json(res)))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/mcp/kill-switch/{id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = String, Path, description = "Kill-switch rule ID")
    ),
    responses(
        (status = 200, body = ConvergenceStatus),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn delete_mcp_kill_switch(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, id)): Path<(String, String)>,
) -> Result<Json<ConvergenceStatus>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let conv = state
        .store
        .delete_mcp_kill_switch(
            &cluster.id,
            &id,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok(Json(conv))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/mcp/kill-switch",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = Option<String>, Query, description = "Kill-switch rule ID")
    ),
    responses(
        (status = 200, body = ConvergenceStatus),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn delete_mcp_kill_switch_query(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpKillSwitchQuery>,
    body: Option<Json<McpKillSwitchDeleteBody>>,
) -> Result<Json<ConvergenceStatus>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let id =
        q.id.or_else(|| body.and_then(|b| b.0.id))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError(ConsoleError::BadRequest(
                    "kill-switch `id` query parameter or JSON body field is required".to_owned(),
                ))
            })?;
    let conv = state
        .store
        .delete_mcp_kill_switch(
            &cluster.id,
            &id,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok(Json(conv))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/mcp/incidents",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("status" = Option<String>, Query, description = "Filter by status (active|mitigated|resolved)")
    ),
    responses((status = 200, body = [McpIncidentRecord]))
)]
pub async fn list_mcp_incidents(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<McpIncidentsQuery>,
) -> Result<Json<Vec<McpIncidentRecord>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    let items = state
        .store
        .list_mcp_incidents(&cluster.id, q.status.as_deref())
        .await?;
    Ok(Json(items))
}

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/mcp/incidents",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = RecordMcpIncidentInput,
    responses(
        (status = 201, body = McpIncidentRecord),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn create_mcp_incident(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Json(input): Json<RecordMcpIncidentInput>,
) -> Result<(StatusCode, HeaderMap, Json<McpIncidentRecord>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let rec = state
        .store
        .record_mcp_incident(&cluster.id, input, &p.actor)
        .await?;
    let hdrs = etag_headers(&rec.etag);
    Ok((StatusCode::CREATED, hdrs, Json(rec)))
}

/// Dispatches `POST /api/v1/clusters/{cluster}/mcp/incidents/{id}:resolve`.
pub async fn dispatch_mcp_incident_action(
    state: State<AppState>,
    auth: AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, id_action)): Path<(String, String)>,
    body: Option<Json<ResolveMcpIncidentInput>>,
) -> Result<Response, ApiError> {
    let Some((incident_id, action)) = id_action.split_once(':') else {
        return Err(ApiError(ConsoleError::NotFound(format!(
            "unknown MCP incident endpoint `{id_action}`"
        ))));
    };
    match action {
        "resolve" => Ok(resolve_mcp_incident(
            state,
            auth,
            headers,
            Path((cluster_slug, incident_id.to_owned())),
            body,
        )
        .await?
        .into_response()),
        _ => Err(ApiError(ConsoleError::NotFound(format!(
            "unknown MCP incident action `:{action}`"
        )))),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/mcp/incidents/{id}:resolve",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("id" = String, Path, description = "Incident ID")
    ),
    request_body = ResolveMcpIncidentInput,
    responses(
        (status = 200, body = McpIncidentRecord),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn resolve_mcp_incident(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, incident_id)): Path<(String, String)>,
    body: Option<Json<ResolveMcpIncidentInput>>,
) -> Result<(HeaderMap, Json<McpIncidentRecord>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateWrite,
    )?;
    let updated = state
        .store
        .resolve_mcp_incident(
            &cluster.id,
            &incident_id,
            body.map(|b| b.0).unwrap_or_default(),
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&updated.etag), Json(updated)))
}
