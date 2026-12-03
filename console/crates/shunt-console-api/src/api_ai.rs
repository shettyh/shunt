use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shunt_console_core::shunt_ai::{
    AiGuardrailsConfig, GuardrailDryRunInput, GuardrailStage, ModelEntryConfig,
    ProviderInstanceConfig, evaluate_guardrails_dry_run,
};
use shunt_console_core::{
    AiBudgetMutationResult, AiBudgetRecord, AiModelAliasDto, AiModelsListResponse,
    AiPricingMutationResult, AiPricingOverride, AiProviderDto, AiStudioPluginResponse,
    AiUsageEventRecord, AiVirtualKey, AuthenticatedPrincipal, BulkUpsertPricingInput, Cluster,
    ConsoleCompiler, ConsoleError, ConvergenceStatus, CreateVirtualKeyInput, CreatedVirtualKey,
    FinopsBreakdownRow, FinopsExportJson, FinopsFilter, FinopsSummary, FinopsTimeseriesBucket,
    GuardrailTestRequest, GuardrailTestResponse, ImportPricingInput, ImportPricingResult,
    NodeStatus, Organization, Permission, PlaygroundExecutionInspector, PlaygroundRunRequest,
    PlaygroundRunResponse, PlaygroundSingleResult, PricingCatalogResponse, RevokeVirtualKeyResult,
    Role, RoleBinding, RotateVirtualKeyInput, RotateVirtualKeyResult, SecretDeliveryMode,
    SecretScopeType, TopologyResource, TopologyResourceKind, UpdateVirtualKeyInput,
    UpsertAiBudgetInput, UpsertResourceInput, UpsertSecretInput, authorize,
    enforce_team_key_ceilings, role_allows,
};
use shunt_plugin_sdk::{HttpClient, HttpRequest};
use utoipa::ToSchema;

use crate::AppState;
use crate::api::etag_headers;
use crate::auth::{AuthPrincipal, extract_if_match};
use crate::problem::{ApiError, ProblemDetails};

const AI_PLUGIN_ORDER: &[&str] = &[
    "ai-virtual-keys",
    "ai-model-router",
    "ai-guardrails",
    "ai-cache",
    "ai-token-rate-limit",
    "ai-budget",
    "ai-provider-adapter",
    "ai-failover",
    "ai-usage-tracker",
    "ai-audit",
    "ai-alerts",
];

// =============================================================================
// RBAC Helpers for Hierarchical Org / Team / Virtual Key Governance
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrgScopeRole {
    UnrestrictedAdmin, // SuperAdmin, OrgAdmin, or org-wide ClusterOperator
    ClusterOperator(usize),
    TeamLead,
    Developer,
    Auditor,
}

fn ensure_any_org_binding(bindings: &[RoleBinding], org_id: &str) -> Result<(), ConsoleError> {
    let has_binding = bindings
        .iter()
        .any(|b| b.role == Role::SuperAdmin || b.org_id.as_deref().is_none_or(|o| o == org_id));
    if has_binding {
        Ok(())
    } else {
        Err(ConsoleError::Forbidden(
            "no role binding grants access to this organization".to_owned(),
        ))
    }
}

fn ensure_any_non_auditor_org_binding(
    bindings: &[RoleBinding],
    org_id: &str,
) -> Result<(), ConsoleError> {
    ensure_any_org_binding(bindings, org_id)?;
    let has_non_auditor = bindings.iter().any(|b| {
        (b.role == Role::SuperAdmin || b.org_id.as_deref().is_none_or(|o| o == org_id))
            && b.role != Role::Auditor
    });
    if has_non_auditor {
        Ok(())
    } else {
        Err(ConsoleError::Forbidden(
            "Auditor role is read-only and cannot mutate virtual keys".to_owned(),
        ))
    }
}

fn clean_opt(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|v| !v.is_empty())
}

fn has_org_wide_vk_read(bindings: &[RoleBinding], org_id: &str) -> bool {
    matches!(
        classify_org_role_exact(bindings, org_id, None),
        Ok((OrgScopeRole::UnrestrictedAdmin | OrgScopeRole::Auditor, _))
    )
}

fn has_org_wide_vk_write(bindings: &[RoleBinding], org_id: &str) -> bool {
    matches!(
        classify_org_role_exact(bindings, org_id, None),
        Ok((OrgScopeRole::UnrestrictedAdmin, _))
    )
}

async fn load_vk_for_caller(
    state: &AppState,
    org_id: &str,
    key_id: &str,
    allow_not_found: bool,
) -> Result<AiVirtualKey, ApiError> {
    match state.store.get_virtual_key(org_id, key_id).await {
        Ok(vk) => Ok(vk),
        Err(ConsoleError::NotFound(_)) if !allow_not_found => Err(ApiError(
            ConsoleError::Forbidden("no role binding grants access to this virtual key".to_owned()),
        )),
        Err(e) => Err(ApiError(e)),
    }
}

fn classify_org_role_exact(
    bindings: &[RoleBinding],
    org_id: &str,
    cluster_id: Option<&str>,
) -> Result<(OrgScopeRole, Vec<RoleBinding>), ConsoleError> {
    let matching: Vec<RoleBinding> = bindings
        .iter()
        .filter(|b| {
            if b.role == Role::SuperAdmin {
                return true;
            }
            let org_ok = b.org_id.as_deref().is_none_or(|o| o == org_id);
            let cluster_ok = match (&b.cluster_id, cluster_id) {
                (None, _) => true,
                (Some(bound), Some(req)) => bound == req,
                (Some(_), None) => false,
            };
            org_ok && cluster_ok
        })
        .cloned()
        .collect();

    if matching.is_empty() {
        return Err(ConsoleError::Forbidden(if cluster_id.is_none() {
            "cluster-scoped role binding cannot access org-wide resources".to_owned()
        } else {
            "no role binding grants access to this scope".to_owned()
        }));
    }
    if matching
        .iter()
        .any(|b| matches!(b.role, Role::SuperAdmin | Role::OrgAdmin))
    {
        return Ok((OrgScopeRole::UnrestrictedAdmin, matching));
    }
    if matching
        .iter()
        .any(|b| b.role == Role::ClusterOperator && b.cluster_id.is_none())
    {
        return Ok((OrgScopeRole::UnrestrictedAdmin, matching));
    }
    if let Some(idx) = matching
        .iter()
        .position(|b| b.role == Role::ClusterOperator)
    {
        return Ok((OrgScopeRole::ClusterOperator(idx), matching));
    }
    if matching.iter().any(|b| b.role == Role::TeamLead) {
        return Ok((OrgScopeRole::TeamLead, matching));
    }
    if matching.iter().any(|b| b.role == Role::Developer) {
        return Ok((OrgScopeRole::Developer, matching));
    }
    Ok((OrgScopeRole::Auditor, matching))
}

fn team_lead_bound_team_ids(bindings: &[RoleBinding]) -> Option<HashSet<String>> {
    let lead_bindings: Vec<&RoleBinding> = bindings
        .iter()
        .filter(|b| b.role == Role::TeamLead)
        .collect();
    if lead_bindings.iter().any(|b| b.team_id.is_none()) {
        return None;
    }
    Some(
        lead_bindings
            .into_iter()
            .filter_map(|b| b.team_id.clone())
            .collect(),
    )
}

fn developer_bound_team_id(bindings: &[RoleBinding]) -> Option<String> {
    bindings
        .iter()
        .filter(|b| b.role == Role::Developer)
        .find_map(|b| b.team_id.clone())
}

fn principal_user_id(p: &AuthenticatedPrincipal) -> Result<&str, ConsoleError> {
    p.user.as_ref().map(|u| u.id.as_str()).ok_or_else(|| {
        ConsoleError::Forbidden(
            "developer self-service virtual key operations require a user session".to_owned(),
        )
    })
}

// =============================================================================
// Virtual Keys API (`/api/v1/orgs/{org}/virtual-keys...`)
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct ListVirtualKeysQuery {
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UpdateVirtualKeyResponse {
    pub key: AiVirtualKey,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/virtual-keys",
    params(
        ("org" = String, Path, description = "Organization slug"),
        ("cluster" = Option<String>, Query, description = "Optional cluster ID or slug filter"),
        ("team_id" = Option<String>, Query, description = "Optional team ID filter"),
        ("team" = Option<String>, Query, description = "Optional team slug filter"),
        ("owner_user_id" = Option<String>, Query, description = "Optional owner user ID filter")
    ),
    responses(
        (status = 200, body = [AiVirtualKey]),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn list_virtual_keys(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(q): Query<ListVirtualKeysQuery>,
) -> Result<Json<Vec<AiVirtualKey>>, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_org_binding(&p.bindings, &org.id)?;
    let cluster_id = resolve_vk_cluster_id(&state, &org.id, q.cluster.as_deref()).await?;
    authorize(
        &p.bindings,
        Some(&org.id),
        cluster_id.as_deref(),
        Permission::OrgRead,
    )?;
    let (scope_role, matching) =
        classify_org_role_exact(&p.bindings, &org.id, cluster_id.as_deref())?;

    let requested_team_id =
        resolve_requested_team(&state, &org.id, q.team_id.as_deref(), q.team.as_deref())
            .await?
            .map(|t| t.id);
    let requested_owner = clean_opt(q.owner_user_id.as_deref()).map(ToOwned::to_owned);

    let (multi_teams, eff_team, eff_owner) = match scope_role {
        OrgScopeRole::UnrestrictedAdmin
        | OrgScopeRole::ClusterOperator(_)
        | OrgScopeRole::Auditor => (None, requested_team_id, requested_owner),
        OrgScopeRole::TeamLead => {
            if let Some(allowed_teams) = team_lead_bound_team_ids(&matching) {
                if let Some(ref req_t) = requested_team_id {
                    if !allowed_teams.contains(req_t) {
                        return Err(ApiError(ConsoleError::Forbidden(
                            "TeamLead cannot query virtual keys outside assigned team".to_owned(),
                        )));
                    }
                    (None, Some(req_t.clone()), requested_owner)
                } else if allowed_teams.len() == 1 {
                    (None, allowed_teams.into_iter().next(), requested_owner)
                } else {
                    (Some(allowed_teams), None, requested_owner)
                }
            } else {
                (None, requested_team_id, requested_owner)
            }
        }
        OrgScopeRole::Developer => {
            let uid = principal_user_id(&p)?;
            if let Some(ref req_owner) = requested_owner
                && req_owner != uid
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot query another user's virtual keys".to_owned(),
                )));
            }
            let bound_t = developer_bound_team_id(&matching);
            if let Some(ref req_t) = requested_team_id
                && bound_t.as_deref() != Some(req_t.as_str())
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot query another team's virtual keys".to_owned(),
                )));
            }
            (None, requested_team_id.or(bound_t), Some(uid.to_owned()))
        }
    };

    let mut keys = match multi_teams {
        Some(allowed_teams) => state
            .store
            .list_virtual_keys(&org.id, None, eff_owner.as_deref())
            .await?
            .into_iter()
            .filter(|k| {
                k.team_id
                    .as_deref()
                    .is_some_and(|tid| allowed_teams.contains(tid))
            })
            .collect(),
        None => {
            state
                .store
                .list_virtual_keys(&org.id, eff_team.as_deref(), eff_owner.as_deref())
                .await?
        }
    };
    if let Some(ref cid) = cluster_id {
        keys.retain(|k| k.cluster_id.as_deref() == Some(cid.as_str()));
    }
    Ok(Json(keys))
}

#[utoipa::path(
    post,
    path = "/api/v1/orgs/{org}/virtual-keys",
    params(("org" = String, Path, description = "Organization slug")),
    request_body = CreateVirtualKeyInput,
    responses(
        (status = 201, body = CreatedVirtualKey),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn create_virtual_key(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Json(mut input): Json<CreateVirtualKeyInput>,
) -> Result<(StatusCode, HeaderMap, Json<CreatedVirtualKey>), ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_org_binding(&p.bindings, &org.id)?;
    input.owner_user_id = clean_opt(input.owner_user_id.as_deref()).map(ToOwned::to_owned);
    let target_cluster_id =
        resolve_vk_cluster_id(&state, &org.id, input.cluster.as_deref()).await?;
    let (scope_role, matching) =
        classify_org_role_exact(&p.bindings, &org.id, target_cluster_id.as_deref())?;

    match scope_role {
        OrgScopeRole::UnrestrictedAdmin => {}
        OrgScopeRole::ClusterOperator(_) => {
            let has_matching_cluster = target_cluster_id.as_deref().is_some_and(|cid| {
                matching.iter().any(|b| {
                    b.role == Role::ClusterOperator
                        && b.cluster_id.as_deref().is_none_or(|bc| bc == cid)
                })
            });
            if !has_matching_cluster {
                return Err(ApiError(ConsoleError::Forbidden(
                    "cluster-scoped operator must target their assigned cluster".to_owned(),
                )));
            }
        }
        OrgScopeRole::TeamLead => {
            if let Some(allowed_teams) = team_lead_bound_team_ids(&matching) {
                let requested_team = resolve_requested_team(
                    &state,
                    &org.id,
                    input.team_id.as_deref(),
                    input.team.as_deref(),
                )
                .await?;
                match requested_team {
                    Some(t) if allowed_teams.contains(&t.id) => {
                        input.team_id = Some(t.id);
                    }
                    Some(_) => {
                        return Err(ApiError(ConsoleError::Forbidden(
                            "TeamLead cannot issue virtual keys for another team".to_owned(),
                        )));
                    }
                    None if allowed_teams.len() == 1 => {
                        input.team_id = allowed_teams.into_iter().next();
                    }
                    None => {
                        return Err(ApiError(ConsoleError::Forbidden(
                            "TeamLead must specify their assigned team_id".to_owned(),
                        )));
                    }
                }
            }
        }
        OrgScopeRole::Developer => {
            let uid = principal_user_id(&p)?;
            let bound_tid = developer_bound_team_id(&matching).ok_or_else(|| {
                ApiError(ConsoleError::Forbidden(
                    "Developer must be assigned to a team before issuing virtual keys".to_owned(),
                ))
            })?;
            let team = state.store.get_team_by_id(&bound_tid).await.map_err(|_| {
                ApiError(ConsoleError::Forbidden(
                    "assigned team does not exist".to_owned(),
                ))
            })?;
            if team.org_id != org.id {
                return Err(ApiError(ConsoleError::Forbidden(
                    "assigned team does not belong to this organization".to_owned(),
                )));
            }

            if let Some(ref req_owner) = input.owner_user_id
                && req_owner != uid
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer can only issue personal virtual keys (owner_user_id == self)"
                        .to_owned(),
                )));
            }
            input.owner_user_id = Some(uid.to_owned());

            if let Some(req_team) = resolve_requested_team(
                &state,
                &org.id,
                input.team_id.as_deref(),
                input.team.as_deref(),
            )
            .await?
                && req_team.id != team.id
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot issue virtual keys for a different team".to_owned(),
                )));
            }
            input.team_id = Some(team.id.clone());
            input.team = None;

            enforce_team_key_ceilings(
                &team,
                input.budget_usd,
                &input.allowed_models,
                &input.allowed_providers,
            )?;
        }
        OrgScopeRole::Auditor => {
            return Err(ApiError(ConsoleError::Forbidden(
                "Auditor role is read-only and cannot create virtual keys".to_owned(),
            )));
        }
    }

    let created = state
        .store
        .create_virtual_key(&org.id, input, &p.actor)
        .await?;
    Ok((
        StatusCode::CREATED,
        etag_headers(&created.key.etag),
        Json(created),
    ))
}

async fn resolve_vk_cluster_id(
    state: &AppState,
    org_id: &str,
    cluster_ref: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(c_ref) = cluster_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let cls = match state.store.get_cluster_by_id(c_ref).await {
        Ok(c) => c,
        Err(_) => state.store.get_cluster_by_slug(c_ref).await?,
    };
    if cls.org_id != org_id {
        return Err(ApiError(ConsoleError::Forbidden(
            "cluster does not belong to organization".to_owned(),
        )));
    }
    Ok(Some(cls.id))
}

async fn resolve_requested_team(
    state: &AppState,
    org_id: &str,
    team_id: Option<&str>,
    team_slug: Option<&str>,
) -> Result<Option<shunt_console_core::Team>, ApiError> {
    let tid = clean_opt(team_id);
    let tslug = clean_opt(team_slug);
    match (tid, tslug) {
        (None, None) => Ok(None),
        (Some(raw), None) | (None, Some(raw)) => {
            let team = match state.store.get_team_by_id(raw).await {
                Ok(t) if t.org_id == org_id => t,
                _ => state.store.get_team_by_slug(org_id, raw).await?,
            };
            Ok(Some(team))
        }
        (Some(id_raw), Some(slug_raw)) => {
            let t_by_id = match state.store.get_team_by_id(id_raw).await {
                Ok(t) if t.org_id == org_id => t,
                _ => state.store.get_team_by_slug(org_id, id_raw).await?,
            };
            let t_by_slug = match state.store.get_team_by_id(slug_raw).await {
                Ok(t) if t.org_id == org_id => t,
                _ => state.store.get_team_by_slug(org_id, slug_raw).await?,
            };
            if t_by_id.id != t_by_slug.id {
                return Err(ApiError(ConsoleError::BadRequest(
                    "conflicting `team_id` and `team` parameters".to_owned(),
                )));
            }
            Ok(Some(t_by_id))
        }
    }
}

async fn authorize_vk_mutation(
    _state: &AppState,
    p: &AuthenticatedPrincipal,
    org: &Organization,
    existing: &AiVirtualKey,
) -> Result<(OrgScopeRole, Vec<RoleBinding>), ApiError> {
    let (scope_role, matching) =
        classify_org_role_exact(&p.bindings, &org.id, existing.cluster_id.as_deref())?;
    match scope_role {
        OrgScopeRole::UnrestrictedAdmin => Ok((scope_role, matching)),
        OrgScopeRole::ClusterOperator(_) => {
            let ok = existing.cluster_id.as_deref().is_some_and(|cid| {
                matching.iter().any(|b| {
                    b.role == Role::ClusterOperator
                        && b.cluster_id.as_deref().is_none_or(|bc| bc == cid)
                })
            });
            if !ok {
                return Err(ApiError(ConsoleError::Forbidden(
                    "ClusterOperator cannot mutate org-wide virtual key".to_owned(),
                )));
            }
            Ok((scope_role, matching))
        }
        OrgScopeRole::TeamLead => {
            if let Some(allowed) = team_lead_bound_team_ids(&matching)
                && !existing
                    .team_id
                    .as_deref()
                    .is_some_and(|tid| allowed.contains(tid))
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "TeamLead cannot modify virtual keys outside assigned team".to_owned(),
                )));
            }
            Ok((scope_role, matching))
        }
        OrgScopeRole::Developer => {
            let uid = principal_user_id(p)?;
            let bound_tid = developer_bound_team_id(&matching).ok_or_else(|| {
                ApiError(ConsoleError::Forbidden(
                    "Developer must be assigned to a team".to_owned(),
                ))
            })?;
            if existing.owner_user_id.as_deref() != Some(uid)
                || existing.team_id.as_deref() != Some(bound_tid.as_str())
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer can only manage their own virtual keys within their assigned team"
                        .to_owned(),
                )));
            }
            Ok((scope_role, matching))
        }
        OrgScopeRole::Auditor => Err(ApiError(ConsoleError::Forbidden(
            "Auditor role is read-only".to_owned(),
        ))),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/virtual-keys/{key_id}",
    params(
        ("org" = String, Path, description = "Organization slug"),
        ("key_id" = String, Path, description = "Virtual key ID")
    ),
    responses(
        (status = 200, body = AiVirtualKey),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails)
    )
)]
pub async fn get_virtual_key(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((org_slug, key_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if key_id.contains(':') {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response());
    }
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_org_binding(&p.bindings, &org.id)?;
    let vk = load_vk_for_caller(
        &state,
        &org.id,
        &key_id,
        has_org_wide_vk_read(&p.bindings, &org.id),
    )
    .await?;
    authorize(
        &p.bindings,
        Some(&org.id),
        vk.cluster_id.as_deref(),
        Permission::OrgRead,
    )?;
    let (scope_role, matching) =
        classify_org_role_exact(&p.bindings, &org.id, vk.cluster_id.as_deref())?;

    match scope_role {
        OrgScopeRole::TeamLead => {
            if let Some(allowed) = team_lead_bound_team_ids(&matching)
                && !vk
                    .team_id
                    .as_deref()
                    .is_some_and(|tid| allowed.contains(tid))
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "TeamLead cannot inspect virtual keys outside assigned team".to_owned(),
                )));
            }
        }
        OrgScopeRole::Developer => {
            let uid = principal_user_id(&p)?;
            if vk.owner_user_id.as_deref() != Some(uid) {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot inspect another user's virtual key".to_owned(),
                )));
            }
        }
        _ => {}
    }

    Ok((etag_headers(&vk.etag), Json(vk)).into_response())
}

#[utoipa::path(
    put,
    path = "/api/v1/orgs/{org}/virtual-keys/{key_id}",
    params(
        ("org" = String, Path, description = "Organization slug"),
        ("key_id" = String, Path, description = "Virtual key ID")
    ),
    request_body = UpdateVirtualKeyInput,
    responses(
        (status = 200, body = UpdateVirtualKeyResponse),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn update_virtual_key(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((org_slug, key_id)): Path<(String, String)>,
    Json(mut input): Json<UpdateVirtualKeyInput>,
) -> Result<Response, ApiError> {
    if key_id.contains(':') {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response());
    }
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_non_auditor_org_binding(&p.bindings, &org.id)?;
    let existing = load_vk_for_caller(
        &state,
        &org.id,
        &key_id,
        has_org_wide_vk_write(&p.bindings, &org.id),
    )
    .await?;
    let (scope_role, matching) = authorize_vk_mutation(&state, &p, &org, &existing).await?;

    if scope_role == OrgScopeRole::TeamLead
        && let Some(allowed) = team_lead_bound_team_ids(&matching)
    {
        for raw in [input.team_id.as_deref(), input.team.as_deref()]
            .into_iter()
            .flatten()
        {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError(ConsoleError::Forbidden(
                    "TeamLead cannot clear virtual key team assignment".to_owned(),
                )));
            }
            let t = match state.store.get_team_by_id(trimmed).await {
                Ok(t) if t.org_id == org.id => t,
                _ => state.store.get_team_by_slug(&org.id, trimmed).await?,
            };
            if !allowed.contains(&t.id) {
                return Err(ApiError(ConsoleError::Forbidden(
                    "TeamLead cannot reassign virtual key to another team".to_owned(),
                )));
            }
        }
    }

    if scope_role == OrgScopeRole::Developer {
        let tid = existing.team_id.as_deref().ok_or_else(|| {
            ApiError(ConsoleError::Forbidden(
                "Developer virtual key must belong to a team".to_owned(),
            ))
        })?;
        let team = state.store.get_team_by_id(tid).await?;
        for raw in [input.team_id.as_deref(), input.team.as_deref()]
            .into_iter()
            .flatten()
        {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot clear virtual key team assignment".to_owned(),
                )));
            }
            let req_team = match state.store.get_team_by_id(trimmed).await {
                Ok(t) if t.org_id == org.id => t,
                _ => state.store.get_team_by_slug(&org.id, trimmed).await?,
            };
            if req_team.id != team.id {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot reassign virtual key to another team".to_owned(),
                )));
            }
        }
        input.team_id = Some(team.id.clone());
        input.team = None;
        let eff_budget = input.budget_usd.or(existing.budget_usd);
        let eff_models = input
            .allowed_models
            .as_deref()
            .unwrap_or(&existing.allowed_models);
        let eff_providers = input
            .allowed_providers
            .as_deref()
            .unwrap_or(&existing.allowed_providers);
        enforce_team_key_ceilings(&team, eff_budget, eff_models, eff_providers)?;
    }

    let (key, convergence) = state
        .store
        .update_virtual_key(
            &org.id,
            &key_id,
            input,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    let etag = key.etag.clone();
    Ok((
        etag_headers(&etag),
        Json(UpdateVirtualKeyResponse { key, convergence }),
    )
        .into_response())
}

#[utoipa::path(
    delete,
    path = "/api/v1/orgs/{org}/virtual-keys/{key_id}",
    params(
        ("org" = String, Path, description = "Organization slug"),
        ("key_id" = String, Path, description = "Virtual key ID")
    ),
    responses(
        (status = 200, body = RevokeVirtualKeyResult),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn delete_virtual_key(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((org_slug, key_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if key_id.contains(':') {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response());
    }
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_non_auditor_org_binding(&p.bindings, &org.id)?;
    let existing = load_vk_for_caller(
        &state,
        &org.id,
        &key_id,
        has_org_wide_vk_write(&p.bindings, &org.id),
    )
    .await?;
    authorize_vk_mutation(&state, &p, &org, &existing).await?;
    let res = state
        .store
        .revoke_virtual_key(
            &org.id,
            &key_id,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.key.etag), Json(res)).into_response())
}

/// Dispatches `POST /api/v1/orgs/{org}/virtual-keys/{key_id}:rotate` and `:revoke`.
pub async fn dispatch_virtual_key_action(
    state: State<AppState>,
    auth: AuthPrincipal,
    headers: HeaderMap,
    Path((org_slug, key_action)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Some((key_id, action)) = key_action.split_once(':') else {
        return Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, PUT, PATCH, DELETE")],
        )
            .into_response());
    };
    match action {
        "rotate" => Ok(rotate_virtual_key(
            state,
            auth,
            headers,
            Path((org_slug, key_id.to_owned())),
            body,
        )
        .await?
        .into_response()),
        "revoke" => {
            Ok(
                revoke_virtual_key(state, auth, headers, Path((org_slug, key_id.to_owned())))
                    .await?
                    .into_response(),
            )
        }
        _ => Err(ApiError(ConsoleError::NotFound(format!(
            "unknown virtual key action `:{action}`"
        )))),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/orgs/{org}/virtual-keys/{key_id}:rotate",
    params(
        ("org" = String, Path, description = "Organization slug"),
        ("key_id" = String, Path, description = "Virtual key ID")
    ),
    request_body = RotateVirtualKeyInput,
    responses(
        (status = 200, body = RotateVirtualKeyResult),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn rotate_virtual_key(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((org_slug, key_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<(HeaderMap, Json<RotateVirtualKeyResult>), ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_non_auditor_org_binding(&p.bindings, &org.id)?;
    let existing = load_vk_for_caller(
        &state,
        &org.id,
        &key_id,
        has_org_wide_vk_write(&p.bindings, &org.id),
    )
    .await?;
    authorize_vk_mutation(&state, &p, &org, &existing).await?;
    let parsed_body: RotateVirtualKeyInput = if body.iter().all(u8::is_ascii_whitespace) {
        RotateVirtualKeyInput::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "invalid rotate virtual key payload: {e}"
            )))
        })?
    };
    let grace = parsed_body.grace_window_secs.unwrap_or(86_400);
    let res = state
        .store
        .rotate_virtual_key(
            &org.id,
            &key_id,
            grace,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.key.etag), Json(res)))
}

#[utoipa::path(
    post,
    path = "/api/v1/orgs/{org}/virtual-keys/{key_id}:revoke",
    params(
        ("org" = String, Path, description = "Organization slug"),
        ("key_id" = String, Path, description = "Virtual key ID")
    ),
    responses(
        (status = 200, body = RevokeVirtualKeyResult),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn revoke_virtual_key(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((org_slug, key_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<RevokeVirtualKeyResult>), ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    ensure_any_non_auditor_org_binding(&p.bindings, &org.id)?;
    let existing = load_vk_for_caller(
        &state,
        &org.id,
        &key_id,
        has_org_wide_vk_write(&p.bindings, &org.id),
    )
    .await?;
    authorize_vk_mutation(&state, &p, &org, &existing).await?;
    let res = state
        .store
        .revoke_virtual_key(
            &org.id,
            &key_id,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.key.etag), Json(res)))
}

// =============================================================================
// Channel 2 Budgets (`/api/v1/clusters/{cluster}/ai/budgets...`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/budgets",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = [AiBudgetRecord]))
)]
pub async fn list_ai_budgets(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
) -> Result<Json<Vec<AiBudgetRecord>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    Ok(Json(state.store.list_ai_budgets(&cluster.id).await?))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/budgets/org/{org_slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("org_slug" = String, Path, description = "Organization slug")
    ),
    request_body = UpsertAiBudgetInput,
    responses(
        (status = 200, body = AiBudgetMutationResult),
        (status = 403, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_org_ai_budget(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, org_slug)): Path<(String, String)>,
    Json(input): Json<UpsertAiBudgetInput>,
) -> Result<(HeaderMap, Json<AiBudgetMutationResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    let can_manage = authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::OrgWrite,
    )
    .is_ok()
        || authorize(
            &p.bindings,
            Some(&cluster.org_id),
            Some(&cluster.id),
            Permission::ClusterManage,
        )
        .is_ok();
    if !can_manage {
        return Err(ApiError(ConsoleError::Forbidden(
            "OrgWrite or ClusterManage permission required for org budgets".to_owned(),
        )));
    }
    let res = state
        .store
        .upsert_ai_budget(
            &cluster.id,
            "org",
            &org_slug,
            input,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.budget.etag), Json(res)))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/budgets/org/{org_slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("org_slug" = String, Path, description = "Organization slug")
    ),
    responses((status = 200, body = ConvergenceStatus), (status = 403, body = ProblemDetails))
)]
pub async fn delete_org_ai_budget(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, org_slug)): Path<(String, String)>,
) -> Result<Json<ConvergenceStatus>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    let can_manage = authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::OrgWrite,
    )
    .is_ok()
        || authorize(
            &p.bindings,
            Some(&cluster.org_id),
            Some(&cluster.id),
            Permission::ClusterManage,
        )
        .is_ok();
    if !can_manage {
        return Err(ApiError(ConsoleError::Forbidden(
            "OrgWrite or ClusterManage permission required for org budgets".to_owned(),
        )));
    }
    Ok(Json(
        state
            .store
            .delete_ai_budget(&cluster.id, "org", &org_slug, &p.actor)
            .await?,
    ))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/budgets/team/{team_slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("team_slug" = String, Path, description = "Team slug")
    ),
    request_body = UpsertAiBudgetInput,
    responses(
        (status = 200, body = AiBudgetMutationResult),
        (status = 403, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_team_ai_budget(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, team_slug)): Path<(String, String)>,
    Json(input): Json<UpsertAiBudgetInput>,
) -> Result<(HeaderMap, Json<AiBudgetMutationResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize_team_budget_write(&state, &p, &cluster, &team_slug).await?;
    let res = state
        .store
        .upsert_ai_budget(
            &cluster.id,
            "team",
            &team_slug,
            input,
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.budget.etag), Json(res)))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/budgets/team/{team_slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("team_slug" = String, Path, description = "Team slug")
    ),
    responses((status = 200, body = ConvergenceStatus), (status = 403, body = ProblemDetails))
)]
pub async fn delete_team_ai_budget(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, team_slug)): Path<(String, String)>,
) -> Result<Json<ConvergenceStatus>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize_team_budget_write(&state, &p, &cluster, &team_slug).await?;
    Ok(Json(
        state
            .store
            .delete_ai_budget(&cluster.id, "team", &team_slug, &p.actor)
            .await?,
    ))
}

async fn authorize_team_budget_write(
    state: &AppState,
    p: &AuthenticatedPrincipal,
    cluster: &Cluster,
    team_slug: &str,
) -> Result<(), ApiError> {
    let (scope_role, matching) =
        classify_org_role_exact(&p.bindings, &cluster.org_id, Some(&cluster.id))?;
    match scope_role {
        OrgScopeRole::UnrestrictedAdmin | OrgScopeRole::ClusterOperator(_) => Ok(()),
        OrgScopeRole::TeamLead => {
            let team = state
                .store
                .get_team_by_slug(&cluster.org_id, team_slug)
                .await?;
            if let Some(allowed) = team_lead_bound_team_ids(&matching)
                && !allowed.contains(&team.id)
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "TeamLead cannot modify another team's budget".to_owned(),
                )));
            }
            Ok(())
        }
        OrgScopeRole::Developer | OrgScopeRole::Auditor => Err(ApiError(ConsoleError::Forbidden(
            "insufficient permissions to modify team budget".to_owned(),
        ))),
    }
}

// =============================================================================
// Channel 2 Pricing (`/api/v1/clusters/{cluster}/ai/pricing...`)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/pricing",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = PricingCatalogResponse))
)]
pub async fn list_ai_pricing(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
) -> Result<Json<PricingCatalogResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::SyncedStateRead,
    )?;
    Ok(Json(state.store.list_ai_pricing(&cluster.id).await?))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BulkUpsertPricingResponse {
    pub overrides: Vec<AiPricingOverride>,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/pricing",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = BulkUpsertPricingInput,
    responses((status = 200, body = BulkUpsertPricingResponse), (status = 403, body = ProblemDetails))
)]
pub async fn bulk_upsert_ai_pricing(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    body: Bytes,
) -> Result<Json<BulkUpsertPricingResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize_pricing_write(&p, &cluster)?;
    let input: BulkUpsertPricingInput = serde_json::from_slice(&body).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid bulk pricing JSON payload: {e}"
        )))
    })?;
    let (overrides, convergence) = state
        .store
        .bulk_upsert_ai_pricing_overrides(&cluster.id, input.entries, "custom", &p.actor)
        .await?;
    Ok(Json(BulkUpsertPricingResponse {
        overrides,
        convergence,
    }))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/pricing/{model}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("model" = String, Path, description = "Model name or wildcard pattern")
    ),
    request_body = Value,
    responses(
        (status = 200, body = AiPricingMutationResult),
        (status = 403, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_ai_pricing_model(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, model)): Path<(String, String)>,
    Json(pricing_val): Json<Value>,
) -> Result<(HeaderMap, Json<AiPricingMutationResult>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize_pricing_write(&p, &cluster)?;
    let res = state
        .store
        .upsert_ai_pricing_override(
            &cluster.id,
            &model,
            pricing_val,
            "custom",
            extract_if_match(&headers).as_deref(),
            &p.actor,
        )
        .await?;
    Ok((etag_headers(&res.pricing.etag), Json(res)))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/pricing/{model}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("model" = String, Path, description = "Model name or wildcard pattern")
    ),
    responses((status = 200, body = ConvergenceStatus), (status = 403, body = ProblemDetails))
)]
pub async fn delete_ai_pricing_model(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, model)): Path<(String, String)>,
) -> Result<Json<ConvergenceStatus>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize_pricing_write(&p, &cluster)?;
    Ok(Json(
        state
            .store
            .delete_ai_pricing_override(&cluster.id, &model, &p.actor)
            .await?,
    ))
}

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/ai/pricing:import",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = ImportPricingInput,
    responses((status = 200, body = ImportPricingResult), (status = 400, body = ProblemDetails))
)]
pub async fn import_ai_pricing(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    body: Bytes,
) -> Result<Json<ImportPricingResult>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize_pricing_write(&p, &cluster)?;

    let raw_body: Value = serde_json::from_slice(&body).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid pricing import JSON payload: {e}"
        )))
    })?;

    let raw_json = if let Some(s) = raw_body.get("json").and_then(Value::as_str) {
        s.to_owned()
    } else if let Some(cat) = raw_body.get("catalog") {
        serde_json::to_string(cat).map_err(|e| ApiError(ConsoleError::Internal(e.to_string())))?
    } else {
        serde_json::to_string(&raw_body)
            .map_err(|e| ApiError(ConsoleError::Internal(e.to_string())))?
    };

    Ok(Json(
        state
            .store
            .import_ai_pricing_json(&cluster.id, &raw_json, &p.actor)
            .await?,
    ))
}

fn authorize_pricing_write(p: &AuthenticatedPrincipal, cluster: &Cluster) -> Result<(), ApiError> {
    let ok = authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::ClusterManage,
    )
    .is_ok()
        || authorize(
            &p.bindings,
            Some(&cluster.org_id),
            Some(&cluster.id),
            Permission::OrgWrite,
        )
        .is_ok();
    if !ok {
        return Err(ApiError(ConsoleError::Forbidden(
            "ClusterManage or OrgWrite permission required to modify pricing".to_owned(),
        )));
    }
    Ok(())
}

// =============================================================================
// Typed AI Studio (`/api/v1/clusters/{cluster}/ai/{providers,models,routing,cache,guardrails}`)
// =============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct StudioTargetQuery {
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub route_group: Option<String>,
}

fn ai_plugin_sort_rank(name: &str) -> Option<usize> {
    AI_PLUGIN_ORDER.iter().position(|&n| n == name)
}

fn canonicalize_plugin_chain(plugins: &mut Vec<Value>) {
    let mut indexed: Vec<(u8, usize, Value)> = Vec::with_capacity(plugins.len());
    let first_ai_pos = plugins
        .iter()
        .position(|p| {
            p.get("name")
                .and_then(Value::as_str)
                .and_then(ai_plugin_sort_rank)
                .is_some()
        })
        .unwrap_or(plugins.len());

    for (idx, p) in plugins.drain(..).enumerate() {
        let rank = p
            .get("name")
            .and_then(Value::as_str)
            .and_then(ai_plugin_sort_rank);
        match rank {
            Some(ai_rank) => indexed.push((1, ai_rank, p)),
            None if idx <= first_ai_pos => indexed.push((0, idx, p)),
            None => indexed.push((2, idx, p)),
        }
    }
    indexed.sort_by_key(|(bucket, order, _)| (*bucket, *order));
    plugins.extend(indexed.into_iter().map(|(_, _, p)| p));
}

fn find_plugin_container<'a>(
    resources: &'a [TopologyResource],
    plugin_name: &str,
    q: &StudioTargetQuery,
) -> Option<&'a TopologyResource> {
    if let Some(ref rg_slug) = q.route_group {
        return resources
            .iter()
            .find(|r| r.kind == TopologyResourceKind::RouteGroup && r.slug == *rg_slug);
    }
    if let Some(ref r_slug) = q.route {
        return resources
            .iter()
            .find(|r| r.kind == TopologyResourceKind::Route && r.slug == *r_slug);
    }

    let has_plugin = |r: &TopologyResource, target: &str| {
        r.spec
            .get("plugins")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|p| p.get("name").and_then(Value::as_str) == Some(target))
            })
    };

    // Prefer resource already owning the requested plugin, then any resource owning any AI plugin,
    // then `ai-gateway` route/route_group.
    resources
        .iter()
        .find(|r| {
            matches!(
                r.kind,
                TopologyResourceKind::RouteGroup | TopologyResourceKind::Route
            ) && has_plugin(r, plugin_name)
        })
        .or_else(|| {
            resources.iter().find(|r| {
                matches!(
                    r.kind,
                    TopologyResourceKind::RouteGroup | TopologyResourceKind::Route
                ) && (has_plugin(r, "ai-provider-adapter")
                    || has_plugin(r, "ai-model-router")
                    || has_plugin(r, "ai-guardrails")
                    || has_plugin(r, "ai-cache"))
            })
        })
        .or_else(|| {
            resources.iter().find(|r| {
                matches!(
                    r.kind,
                    TopologyResourceKind::RouteGroup | TopologyResourceKind::Route
                ) && (r.slug == "ai-gateway" || r.slug == "ai")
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

async fn ensure_studio_target_resource(
    state: &AppState,
    cluster: &Cluster,
    plugin_name: &str,
    q: &StudioTargetQuery,
    preferred_upstream: Option<&str>,
    actor: &shunt_console_core::AuditActor,
) -> Result<TopologyResource, ApiError> {
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    if let Some(existing) = find_plugin_container(&resources, plugin_name, q) {
        return Ok(existing.clone());
    }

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

    // Bootstrap canonical AI gateway upstream (if needed) + route `ai-gateway`
    let upstream_name = if let Some(u) = preferred_upstream {
        u.to_owned()
    } else if let Some(first_up) = resources
        .iter()
        .find(|r| r.kind == TopologyResourceKind::Upstream)
    {
        first_up.slug.clone()
    } else {
        state
            .store
            .upsert_topology_resource(
                &cluster.id,
                TopologyResourceKind::Upstream,
                "ai-default",
                UpsertResourceInput {
                    spec: json!({
                        "name": "ai-default",
                        "endpoints": ["https://api.openai.com"]
                    }),
                    sort_order: Some(0),
                },
                None,
                actor,
            )
            .await?;
        "ai-default".to_owned()
    };

    let route = state
        .store
        .upsert_topology_resource(
            &cluster.id,
            TopologyResourceKind::Route,
            "ai-gateway",
            UpsertResourceInput {
                spec: json!({
                    "id": "ai-gateway",
                    "path_prefix": "/v1",
                    "upstream": upstream_name,
                    "plugins": []
                }),
                sort_order: Some(0),
            },
            None,
            actor,
        )
        .await?;
    Ok(route)
}

async fn save_ai_studio_resource_atomic(
    state: &AppState,
    cluster: &Cluster,
    mut all_resources: Vec<TopologyResource>,
    mut sidecars: Vec<(TopologyResourceKind, String, UpsertResourceInput)>,
    mut target: TopologyResource,
    if_match: Option<&str>,
    actor: &shunt_console_core::AuditActor,
) -> Result<TopologyResource, ApiError> {
    if let Some(arr) = target.spec.get_mut("plugins").and_then(Value::as_array_mut) {
        canonicalize_plugin_chain(arr);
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
                    description: format!("Extracted by AI Studio ({})", ref_meta.path),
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

async fn save_studio_resource_with_secret_extraction(
    state: &AppState,
    cluster: &Cluster,
    mut target: TopologyResource,
    if_match: Option<&str>,
    actor: &shunt_console_core::AuditActor,
) -> Result<TopologyResource, ApiError> {
    if let Some(arr) = target.spec.get_mut("plugins").and_then(Value::as_array_mut) {
        canonicalize_plugin_chain(arr);
    }

    // Assemble full cluster config with this updated resource so `ConsoleCompiler::extract_inline_secrets`
    // extracts every secret field into Vault (`secret:<slug>`) before persisting `topology_resources`.
    let mut all_resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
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
    for (ref_meta, plaintext) in &extracted_pairs {
        if upserted_slugs.insert(ref_meta.slug.clone()) {
            state
                .store
                .upsert_secret(
                    &cluster.org_id,
                    &ref_meta.slug,
                    UpsertSecretInput {
                        description: format!("Extracted by AI Studio ({})", ref_meta.path),
                        scope_type: SecretScopeType::Cluster,
                        scope_id: cluster.id.clone(),
                        delivery_mode: SecretDeliveryMode::Vault,
                        value: Some(plaintext.clone()),
                        env_var_name: None,
                        metadata: None,
                    },
                    None,
                    actor,
                )
                .await?;
        }
    }

    // Project the redacted spec back onto `target.spec`
    let decomposed = ConsoleCompiler::decompose_gateway_config(&rewritten_cfg)?;
    if let Some((_, _, _, redacted_spec)) = decomposed
        .into_iter()
        .find(|(k, s, _, _)| *k == target.kind && *s == target.slug)
    {
        target.spec = redacted_spec;
    }

    let saved = state
        .store
        .upsert_topology_resource(
            &cluster.id,
            target.kind,
            &target.slug,
            UpsertResourceInput {
                spec: target.spec,
                sort_order: Some(target.sort_order),
            },
            if_match,
            actor,
        )
        .await?;
    Ok(saved)
}

fn upsert_plugin_in_spec(spec: &mut Value, plugin_name: &str, plugin_config: Value) {
    let obj = spec.as_object_mut();
    if let Some(map) = obj {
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
            canonicalize_plugin_chain(arr);
        }
    }
}

fn remove_plugin_from_spec(spec: &mut Value, plugin_name: &str) -> bool {
    let Some(arr) = spec.get_mut("plugins").and_then(Value::as_array_mut) else {
        return false;
    };
    let before = arr.len();
    arr.retain(|p| p.get("name").and_then(Value::as_str) != Some(plugin_name));
    arr.len() != before
}

// ---- Providers Studio ----

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/providers",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = [AiProviderDto]))
)]
pub async fn list_ai_providers(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<Json<Vec<AiProviderDto>>, ApiError> {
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
    let Some(container) = find_plugin_container(&resources, "ai-provider-adapter", &q) else {
        return Ok(Json(Vec::new()));
    };
    let Some(cfg) = extract_plugin_config(container, "ai-provider-adapter") else {
        return Ok(Json(Vec::new()));
    };
    let Some(provs) = cfg.get("providers").and_then(Value::as_object) else {
        return Ok(Json(Vec::new()));
    };
    let mut out: Vec<AiProviderDto> = provs
        .iter()
        .map(|(slug, val)| AiProviderDto {
            slug: slug.clone(),
            config: val.clone(),
            etag: container.etag.clone(),
            target_resource_kind: Some(container.kind),
            target_resource_slug: Some(container.slug.clone()),
        })
        .collect();
    out.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(Json(out))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/providers/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "Provider slug")
    ),
    responses((status = 200, body = AiProviderDto), (status = 404, body = ProblemDetails))
)]
pub async fn get_ai_provider(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiProviderDto>), ApiError> {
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
    let container =
        find_plugin_container(&resources, "ai-provider-adapter", &q).ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "provider `{slug}` not found"
            )))
        })?;
    let prov = extract_plugin_config(container, "ai-provider-adapter")
        .and_then(|c| c.get("providers"))
        .and_then(|p| p.get(&slug))
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "provider `{slug}` not found"
            )))
        })?;
    Ok((
        etag_headers(&container.etag),
        Json(AiProviderDto {
            slug,
            config: prov,
            etag: container.etag.clone(),
            target_resource_kind: Some(container.kind),
            target_resource_slug: Some(container.slug.clone()),
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/providers/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "Provider slug")
    ),
    request_body = Value,
    responses(
        (status = 200, body = AiProviderDto),
        (status = 400, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_ai_provider(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<StudioTargetQuery>,
    Json(raw_body): Json<Value>,
) -> Result<(HeaderMap, Json<AiProviderDto>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    shunt_console_core::validate_slug(&slug, "provider")?;
    let if_match = extract_if_match(&headers);

    let mut provider_val = raw_body
        .get("config")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| raw_body.clone());

    // Optional studio convenience: `endpoints` / `upstream_endpoints` / `upstream` creates/links upstream.
    // Validate convenience fields eagerly BEFORE any DB mutation so invalid payloads leave zero side effects.
    let mut pending_upstream: Option<(String, Vec<Value>)> = None;
    if let Some(obj) = provider_val.as_object_mut() {
        let eps = obj
            .remove("upstream_endpoints")
            .or_else(|| obj.remove("endpoints"));
        let up_val = obj
            .remove("upstream")
            .or_else(|| obj.remove("upstream_name"));
        let up_slug = match up_val {
            None | Some(Value::Null) => format!("ai-{slug}"),
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    format!("ai-{slug}")
                } else {
                    trimmed.to_owned()
                }
            }
            Some(_) => {
                return Err(ApiError(ConsoleError::BadRequest(
                    "AI provider `upstream` / `upstream_name` must be a string".to_owned(),
                )));
            }
        };
        obj.remove("slug");
        obj.remove("name");
        if let Some(ep_val) = eps
            && !ep_val.is_null()
        {
            let Value::Array(arr) = ep_val else {
                return Err(ApiError(ConsoleError::BadRequest(
                    "AI provider `endpoints` / `upstream_endpoints` must be an array".to_owned(),
                )));
            };
            if !arr.is_empty() {
                shunt_console_core::validate_slug(&up_slug, "upstream")?;
                let parsed: Vec<shunt_config::UpstreamEndpointIr> =
                    serde_json::from_value(Value::Array(arr.clone())).map_err(|e| {
                        ApiError(ConsoleError::BadRequest(format!(
                            "invalid AI provider upstream endpoint entry: {e}"
                        )))
                    })?;
                for ep in &parsed {
                    if ep.weight() == 0 {
                        return Err(ApiError(ConsoleError::BadRequest(format!(
                            "invalid AI provider upstream endpoint `{}`: weight must be >= 1",
                            ep.url()
                        ))));
                    }
                    let uri = ep.url().parse::<Uri>().map_err(|e| {
                        ApiError(ConsoleError::BadRequest(format!(
                            "invalid AI provider upstream endpoint URI `{}`: {e}",
                            ep.url()
                        )))
                    })?;
                    let scheme = uri.scheme_str().unwrap_or("");
                    if scheme != "http" && scheme != "https" {
                        return Err(ApiError(ConsoleError::BadRequest(format!(
                            "invalid AI provider upstream endpoint `{}`: must use http:// or https://",
                            ep.url()
                        ))));
                    }
                    if uri.host().is_none_or(str::is_empty) {
                        return Err(ApiError(ConsoleError::BadRequest(format!(
                            "invalid AI provider upstream endpoint `{}`: missing host",
                            ep.url()
                        ))));
                    }
                }
                pending_upstream = Some((up_slug, arr));
            }
        }
    }

    // Strict validation against `ProviderInstanceConfig` (`#[serde(deny_unknown_fields)]`) BEFORE mutating any resource!
    serde_json::from_value::<ProviderInstanceConfig>(provider_val.clone()).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid AI provider config for `{slug}`: {e}"
        )))
    })?;

    // Validate target container existence and `If-Match` precondition BEFORE staging/committing!
    let existing_resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    if let Some(existing_container) =
        find_plugin_container(&existing_resources, "ai-provider-adapter", &q)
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

    // Stage convenience upstream, bootstrap resources, and target container in memory so
    // `commit_topology_resources_and_secrets_atomic` commits everything atomically (or leaves zero partial mutations).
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

    let mut container =
        if let Some(existing) = find_plugin_container(&all_resources, "ai-provider-adapter", &q) {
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
                    "name": "ai-default",
                    "endpoints": ["https://api.openai.com"]
                });
                all_resources.push(TopologyResource {
                    id: "staged_ai_default".to_owned(),
                    cluster_id: cluster.id.clone(),
                    kind: TopologyResourceKind::Upstream,
                    slug: "ai-default".to_owned(),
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
                    "ai-default".to_owned(),
                    UpsertResourceInput {
                        spec: def_spec,
                        sort_order: Some(0),
                    },
                ));
                "ai-default".to_owned()
            };

            TopologyResource {
                id: "staged_ai_gateway".to_owned(),
                cluster_id: cluster.id.clone(),
                kind: TopologyResourceKind::Route,
                slug: "ai-gateway".to_owned(),
                sort_order: 0,
                version: 1,
                etag: String::new(),
                spec: json!({
                    "id": "ai-gateway",
                    "path_prefix": "/v1",
                    "upstream": upstream_name,
                    "plugins": []
                }),
                draft_state: "active".to_owned(),
                updated_by: p.actor.actor_id.clone(),
                created_at: String::new(),
                updated_at: String::new(),
            }
        };

    let mut adapter_cfg = extract_plugin_config(&container, "ai-provider-adapter")
        .cloned()
        .unwrap_or_else(|| json!({ "providers": {} }));
    if !adapter_cfg.is_object() {
        adapter_cfg = json!({ "providers": {} });
    }
    if !adapter_cfg.get("providers").is_some_and(Value::is_object) {
        adapter_cfg["providers"] = json!({});
    }
    adapter_cfg["providers"][&slug] = provider_val;

    upsert_plugin_in_spec(&mut container.spec, "ai-provider-adapter", adapter_cfg);
    let saved = save_ai_studio_resource_atomic(
        &state,
        &cluster,
        all_resources,
        sidecars,
        container,
        if_match.as_deref(),
        &p.actor,
    )
    .await?;

    let redacted_prov = extract_plugin_config(&saved, "ai-provider-adapter")
        .and_then(|c| c.get("providers"))
        .and_then(|m| m.get(&slug))
        .cloned()
        .unwrap_or(Value::Null);

    Ok((
        etag_headers(&saved.etag),
        Json(AiProviderDto {
            slug,
            config: redacted_prov,
            etag: saved.etag,
            target_resource_kind: Some(saved.kind),
            target_resource_slug: Some(saved.slug),
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/providers/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "Provider slug")
    ),
    responses((status = 204), (status = 404, body = ProblemDetails), (status = 412, body = ProblemDetails))
)]
pub async fn delete_ai_provider(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let mut container = find_plugin_container(&resources, "ai-provider-adapter", &q)
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "provider `{slug}` not found"
            )))
        })?;
    let mut adapter_cfg = extract_plugin_config(&container, "ai-provider-adapter")
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "provider `{slug}` not found"
            )))
        })?;
    let removed = adapter_cfg
        .get_mut("providers")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.remove(&slug))
        .is_some();
    if !removed {
        return Err(ApiError(ConsoleError::NotFound(format!(
            "provider `{slug}` not found"
        ))));
    }
    upsert_plugin_in_spec(&mut container.spec, "ai-provider-adapter", adapter_cfg);
    save_studio_resource_with_secret_extraction(
        &state,
        &cluster,
        container,
        extract_if_match(&headers).as_deref(),
        &p.actor,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Models Studio ----

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/models",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = AiModelsListResponse))
)]
pub async fn list_ai_models(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<Json<AiModelsListResponse>, ApiError> {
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
    let Some(container) = find_plugin_container(&resources, "ai-model-router", &q) else {
        return Ok(Json(AiModelsListResponse {
            models: Vec::new(),
            rules: Vec::new(),
            default_targets: Vec::new(),
            exposed_models: Vec::new(),
            etag: String::new(),
        }));
    };
    let Some(cfg) = extract_plugin_config(container, "ai-model-router") else {
        return Ok(Json(AiModelsListResponse {
            models: Vec::new(),
            rules: Vec::new(),
            default_targets: Vec::new(),
            exposed_models: Vec::new(),
            etag: container.etag.clone(),
        }));
    };
    let mut models: Vec<AiModelAliasDto> = cfg
        .get("models")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| AiModelAliasDto {
                    slug: k.clone(),
                    config: v.clone(),
                    etag: container.etag.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    models.sort_by(|a, b| a.slug.cmp(&b.slug));
    let rules = cfg
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let default_targets = cfg
        .get("default_targets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let exposed_models: Vec<String> = cfg
        .get("exposed_models")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(AiModelsListResponse {
        models,
        rules,
        default_targets,
        exposed_models,
        etag: container.etag.clone(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/models/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "Model alias slug")
    ),
    responses((status = 200, body = AiModelAliasDto), (status = 404, body = ProblemDetails))
)]
pub async fn get_ai_model(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiModelAliasDto>), ApiError> {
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
    let container = find_plugin_container(&resources, "ai-model-router", &q).ok_or_else(|| {
        ApiError(ConsoleError::NotFound(format!(
            "model alias `{slug}` not found"
        )))
    })?;
    let entry = extract_plugin_config(container, "ai-model-router")
        .and_then(|c| c.get("models"))
        .and_then(|m| m.get(&slug))
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "model alias `{slug}` not found"
            )))
        })?;
    Ok((
        etag_headers(&container.etag),
        Json(AiModelAliasDto {
            slug,
            config: entry,
            etag: container.etag.clone(),
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/models/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "Model alias slug")
    ),
    request_body = Value,
    responses(
        (status = 200, body = AiModelAliasDto),
        (status = 400, body = ProblemDetails),
        (status = 412, body = ProblemDetails)
    )
)]
pub async fn upsert_ai_model(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<StudioTargetQuery>,
    Json(raw_body): Json<Value>,
) -> Result<(HeaderMap, Json<AiModelAliasDto>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    let entry_val = if raw_body.is_object() && raw_body.get("config").is_some() {
        raw_body.get("config").cloned().unwrap_or(raw_body)
    } else {
        raw_body
    };
    let parsed = serde_json::from_value::<ModelEntryConfig>(entry_val.clone()).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid AI model alias `{slug}`: {e}"
        )))
    })?;
    let is_empty_targets = match &parsed {
        ModelEntryConfig::Targets(t) => t.is_empty(),
        ModelEntryConfig::Detailed { targets, .. } => targets.is_empty(),
    };
    if is_empty_targets {
        return Err(ApiError(ConsoleError::BadRequest(format!(
            "AI model alias `{slug}` requires at least one target"
        ))));
    }

    let mut container =
        ensure_studio_target_resource(&state, &cluster, "ai-model-router", &q, None, &p.actor)
            .await?;
    let mut router_cfg = extract_plugin_config(&container, "ai-model-router")
        .cloned()
        .unwrap_or_else(|| json!({ "models": {} }));
    if !router_cfg.is_object() {
        router_cfg = json!({ "models": {} });
    }
    if !router_cfg.get("models").is_some_and(Value::is_object) {
        router_cfg["models"] = json!({});
    }
    router_cfg["models"][&slug] = entry_val.clone();

    upsert_plugin_in_spec(&mut container.spec, "ai-model-router", router_cfg);
    let saved = save_studio_resource_with_secret_extraction(
        &state,
        &cluster,
        container,
        extract_if_match(&headers).as_deref(),
        &p.actor,
    )
    .await?;

    Ok((
        etag_headers(&saved.etag),
        Json(AiModelAliasDto {
            slug,
            config: entry_val,
            etag: saved.etag,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/models/{slug}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("slug" = String, Path, description = "Model alias slug")
    ),
    responses((status = 204), (status = 404, body = ProblemDetails), (status = 412, body = ProblemDetails))
)]
pub async fn delete_ai_model(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let mut container = find_plugin_container(&resources, "ai-model-router", &q)
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "model alias `{slug}` not found"
            )))
        })?;
    let mut router_cfg = extract_plugin_config(&container, "ai-model-router")
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "model alias `{slug}` not found"
            )))
        })?;
    let removed = router_cfg
        .get_mut("models")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.remove(&slug))
        .is_some();
    if !removed {
        return Err(ApiError(ConsoleError::NotFound(format!(
            "model alias `{slug}` not found"
        ))));
    }
    upsert_plugin_in_spec(&mut container.spec, "ai-model-router", router_cfg);
    save_studio_resource_with_secret_extraction(
        &state,
        &cluster,
        container,
        extract_if_match(&headers).as_deref(),
        &p.actor,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Routing, Cache & Guardrails Studio ----

async fn get_studio_plugin(
    state: AppState,
    p: AuthenticatedPrincipal,
    cluster_slug: String,
    plugin_name: &str,
    default_cfg: Value,
    q: StudioTargetQuery,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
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
    if let Some(container) = find_plugin_container(&resources, plugin_name, &q)
        && let Some(cfg) = extract_plugin_config(container, plugin_name)
    {
        return Ok((
            etag_headers(&container.etag),
            Json(AiStudioPluginResponse {
                configured: true,
                plugin: plugin_name.to_owned(),
                config: cfg.clone(),
                etag: container.etag.clone(),
                target_resource_kind: Some(container.kind),
                target_resource_slug: Some(container.slug.clone()),
            }),
        ));
    }
    Ok((
        HeaderMap::new(),
        Json(AiStudioPluginResponse {
            configured: false,
            plugin: plugin_name.to_owned(),
            config: default_cfg,
            etag: String::new(),
            target_resource_kind: None,
            target_resource_slug: None,
        }),
    ))
}

async fn upsert_studio_plugin(
    state: AppState,
    p: AuthenticatedPrincipal,
    headers: HeaderMap,
    cluster_slug: String,
    plugin_name: &str,
    q: StudioTargetQuery,
    config_val: Value,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    let normalized = if config_val.get("config").is_some_and(Value::is_object)
        && config_val.as_object().is_some_and(|m| m.len() == 1)
    {
        config_val.get("config").cloned().unwrap_or(config_val)
    } else {
        config_val
    };
    if !normalized.is_object() {
        return Err(ApiError(ConsoleError::BadRequest(format!(
            "`{plugin_name}` config must be a JSON object"
        ))));
    }

    if plugin_name == "ai-guardrails" {
        let parsed: AiGuardrailsConfig =
            serde_json::from_value(normalized.clone()).map_err(|e| {
                ApiError(ConsoleError::BadRequest(format!(
                    "invalid ai-guardrails config: {e}"
                )))
            })?;
        // Compile local regex/keyword rules eagerly
        let _ = evaluate_guardrails_dry_run(
            &parsed,
            &GuardrailDryRunInput {
                stage: GuardrailStage::PreRequest,
                text: Some("probe".to_owned()),
                payload: None,
                model: None,
            },
        )
        .map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "invalid ai-guardrails rules: {e}"
            )))
        })?;
    }

    let mut container =
        ensure_studio_target_resource(&state, &cluster, plugin_name, &q, None, &p.actor).await?;
    upsert_plugin_in_spec(&mut container.spec, plugin_name, normalized);
    let saved = save_studio_resource_with_secret_extraction(
        &state,
        &cluster,
        container,
        extract_if_match(&headers).as_deref(),
        &p.actor,
    )
    .await?;
    let redacted = extract_plugin_config(&saved, plugin_name)
        .cloned()
        .unwrap_or_else(|| json!({}));

    Ok((
        etag_headers(&saved.etag),
        Json(AiStudioPluginResponse {
            configured: true,
            plugin: plugin_name.to_owned(),
            config: redacted,
            etag: saved.etag,
            target_resource_kind: Some(saved.kind),
            target_resource_slug: Some(saved.slug),
        }),
    ))
}

async fn delete_studio_plugin(
    state: AppState,
    p: AuthenticatedPrincipal,
    headers: HeaderMap,
    cluster_slug: String,
    plugin_name: &str,
    q: StudioTargetQuery,
) -> Result<StatusCode, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyWrite,
    )?;
    let resources = state
        .store
        .list_topology_resources(&cluster.id, None)
        .await?;
    let mut container = find_plugin_container(&resources, plugin_name, &q)
        .cloned()
        .ok_or_else(|| {
            ApiError(ConsoleError::NotFound(format!(
                "plugin `{plugin_name}` not configured"
            )))
        })?;
    if !remove_plugin_from_spec(&mut container.spec, plugin_name) {
        return Err(ApiError(ConsoleError::NotFound(format!(
            "plugin `{plugin_name}` not configured"
        ))));
    }
    save_studio_resource_with_secret_extraction(
        &state,
        &cluster,
        container,
        extract_if_match(&headers).as_deref(),
        &p.actor,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/routing",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = AiStudioPluginResponse))
)]
pub async fn get_ai_routing(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    get_studio_plugin(
        state,
        p,
        cluster_slug,
        "ai-model-router",
        json!({ "strategy": "priority", "models": {}, "rules": [], "default_targets": [] }),
        q,
    )
    .await
}

pub async fn get_ai_routing_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    get_studio_plugin(
        state,
        p,
        cluster_slug,
        "ai-model-router",
        json!({ "strategy": "priority", "models": {}, "rules": [], "default_targets": [] }),
        q.0,
    )
    .await
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/routing",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = Value,
    responses((status = 200, body = AiStudioPluginResponse), (status = 412, body = ProblemDetails))
)]
pub async fn upsert_ai_routing(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
    Json(val): Json<Value>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    upsert_studio_plugin(state, p, headers, cluster_slug, "ai-model-router", q, val).await
}

pub async fn upsert_ai_routing_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
    Json(val): Json<Value>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    upsert_studio_plugin(state, p, headers, cluster_slug, "ai-model-router", q.0, val).await
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/cache",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = AiStudioPluginResponse))
)]
pub async fn get_ai_cache(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    get_studio_plugin(state, p, cluster_slug, "ai-cache", json!({}), q).await
}

pub async fn get_ai_cache_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    get_studio_plugin(state, p, cluster_slug, "ai-cache", json!({}), q.0).await
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/cache",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = Value,
    responses((status = 200, body = AiStudioPluginResponse), (status = 412, body = ProblemDetails))
)]
pub async fn upsert_ai_cache(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
    Json(val): Json<Value>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    upsert_studio_plugin(state, p, headers, cluster_slug, "ai-cache", q, val).await
}

pub async fn upsert_ai_cache_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
    Json(val): Json<Value>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    upsert_studio_plugin(state, p, headers, cluster_slug, "ai-cache", q.0, val).await
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/cache",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 204), (status = 404, body = ProblemDetails))
)]
pub async fn delete_ai_cache(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    delete_studio_plugin(state, p, headers, cluster_slug, "ai-cache", q).await
}

pub async fn delete_ai_cache_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    delete_studio_plugin(state, p, headers, cluster_slug, "ai-cache", q.0).await
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/ai/guardrails",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 200, body = AiStudioPluginResponse))
)]
pub async fn get_ai_guardrails(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    get_studio_plugin(state, p, cluster_slug, "ai-guardrails", json!({}), q).await
}

pub async fn get_ai_guardrails_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    get_studio_plugin(state, p, cluster_slug, "ai-guardrails", json!({}), q.0).await
}

#[utoipa::path(
    put,
    path = "/api/v1/clusters/{cluster}/ai/guardrails",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = Value,
    responses((status = 200, body = AiStudioPluginResponse), (status = 400, body = ProblemDetails), (status = 412, body = ProblemDetails))
)]
pub async fn upsert_ai_guardrails(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
    Json(val): Json<Value>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    upsert_studio_plugin(state, p, headers, cluster_slug, "ai-guardrails", q, val).await
}

pub async fn upsert_ai_guardrails_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
    Json(val): Json<Value>,
) -> Result<(HeaderMap, Json<AiStudioPluginResponse>), ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    upsert_studio_plugin(state, p, headers, cluster_slug, "ai-guardrails", q.0, val).await
}

#[utoipa::path(
    delete,
    path = "/api/v1/clusters/{cluster}/ai/guardrails",
    params(("cluster" = String, Path, description = "Cluster slug")),
    responses((status = 204), (status = 404, body = ProblemDetails))
)]
pub async fn delete_ai_guardrails(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    delete_studio_plugin(state, p, headers, cluster_slug, "ai-guardrails", q).await
}

pub async fn delete_ai_guardrails_by_slug(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path((cluster_slug, slug)): Path<(String, String)>,
    mut q: Query<StudioTargetQuery>,
) -> Result<StatusCode, ApiError> {
    if q.route.is_none() && q.route_group.is_none() && slug != "default" {
        q.route = Some(slug);
    }
    delete_studio_plugin(state, p, headers, cluster_slug, "ai-guardrails", q.0).await
}

// =============================================================================
// Guardrails Dry-Run Sandbox (`POST /api/v1/clusters/{cluster}/ai/guardrails:test`)
// =============================================================================

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/ai/guardrails:test",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = GuardrailTestRequest,
    responses(
        (status = 200, body = GuardrailTestResponse),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn test_ai_guardrails(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<StudioTargetQuery>,
    Json(req): Json<GuardrailTestRequest>,
) -> Result<Json<GuardrailTestResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;

    let stage = match req.stage.trim() {
        "" | "pre_request" => GuardrailStage::PreRequest,
        "post_response" => GuardrailStage::PostResponse,
        "stream" => GuardrailStage::Stream,
        other => {
            return Err(ApiError(ConsoleError::BadRequest(format!(
                "unsupported guardrail stage `{other}`; expected `pre_request`, `post_response`, or `stream`"
            ))));
        }
    };

    let cfg: AiGuardrailsConfig = if let Some(raw_cfg) = req.config {
        serde_json::from_value(raw_cfg).map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "invalid ai-guardrails config: {e}"
            )))
        })?
    } else {
        let resources = state
            .store
            .list_topology_resources(&cluster.id, None)
            .await?;
        if let Some(container) = find_plugin_container(&resources, "ai-guardrails", &q)
            && let Some(raw) = extract_plugin_config(container, "ai-guardrails")
        {
            serde_json::from_value(raw.clone()).map_err(|e| {
                ApiError(ConsoleError::Internal(format!(
                    "stored ai-guardrails config is invalid: {e}"
                )))
            })?
        } else {
            AiGuardrailsConfig::default()
        }
    };

    let external_callouts_skipped = !cfg.external.is_empty();
    let res = evaluate_guardrails_dry_run(
        &cfg,
        &GuardrailDryRunInput {
            stage,
            text: req.text,
            payload: req.payload,
            model: req.model,
        },
    )
    .map_err(ConsoleError::BadRequest)?;

    let effective_action = serde_json::to_value(res.effective_action)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "allow".to_owned());
    let findings = res
        .findings
        .into_iter()
        .filter_map(|f| serde_json::to_value(f).ok())
        .collect();

    Ok(Json(GuardrailTestResponse {
        effective_action,
        blocked: res.blocked,
        redacted: res.redacted,
        redacted_text: res.redacted_text,
        redacted_payload: res.redacted_payload,
        findings,
        block_status: res.block_status,
        block_message: res.block_message,
        external_callouts_skipped,
    }))
}

// =============================================================================
// AI Playground (`POST /api/v1/clusters/{cluster}/ai/playground:run`)
// =============================================================================

#[utoipa::path(
    post,
    path = "/api/v1/clusters/{cluster}/ai/playground:run",
    params(("cluster" = String, Path, description = "Cluster slug")),
    request_body = PlaygroundRunRequest,
    responses(
        (status = 200, body = PlaygroundRunResponse),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails)
    )
)]
pub async fn run_ai_playground(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Json(req): Json<PlaygroundRunRequest>,
) -> Result<Json<PlaygroundRunResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::PlaygroundRun,
    )?;

    let endpoint_path = match req.endpoint.trim() {
        "" | "chat_completions" => "/v1/chat/completions",
        "responses" | "openai_responses" => "/v1/responses",
        "embeddings" => "/v1/embeddings",
        "anthropic_messages" | "messages" => "/v1/messages",
        other => {
            return Err(ApiError(ConsoleError::BadRequest(format!(
                "unsupported playground endpoint `{other}`"
            ))));
        }
    };

    let fallback_base =
        resolve_playground_base_url(&state, &cluster, req.target_url.as_deref()).await?;
    let pricing_catalog = state.store.cluster_pricing_catalog(&cluster.id).await?;

    let targets = if req.targets.is_empty() {
        vec![shunt_console_core::PlaygroundTargetInput {
            label: Some(req.model.clone().unwrap_or_else(|| "primary".to_owned())),
            model: req.model.clone(),
            provider: None,
            target_url: req.target_url.clone(),
            virtual_key: req.virtual_key.clone(),
            headers: BTreeMap::new(),
        }]
    } else {
        req.targets.clone()
    };

    let mut runs = Vec::with_capacity(targets.len());
    for (idx, target) in targets.into_iter().enumerate() {
        let base_url = target
            .target_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| fallback_base.clone())
            .ok_or_else(|| {
                ApiError(ConsoleError::BadRequest(
                    "no reachable cluster node URL; pass `target_url` or enroll an online node"
                        .to_owned(),
                ))
            })?;

        let full_url = format!("{}{}", base_url.trim_end_matches('/'), endpoint_path);
        let uri: Uri = full_url.parse().map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "invalid playground target URL `{full_url}`: {e}"
            )))
        })?;

        let model_name = target.model.clone().or_else(|| req.model.clone());
        let mut payload = if let Some(ref b) = req.body {
            b.clone()
        } else if endpoint_path == "/v1/embeddings" {
            json!({
                "model": model_name.clone().unwrap_or_else(|| "text-embedding-3-small".to_owned()),
                "input": req.input.clone().unwrap_or_else(|| json!("hello"))
            })
        } else if endpoint_path == "/v1/responses" {
            let mut obj = json!({
                "model": model_name.clone().unwrap_or_else(|| "gpt-4o".to_owned()),
                "input": req.input.clone().unwrap_or_else(|| Value::Array(req.messages.clone()))
            });
            if let Some(t) = req.temperature {
                obj["temperature"] = json!(t);
            }
            if let Some(m) = req.max_tokens {
                obj["max_output_tokens"] = json!(m);
            }
            obj
        } else {
            let mut obj = json!({
                "model": model_name.clone().unwrap_or_else(|| "gpt-4o".to_owned()),
                "messages": if req.messages.is_empty() {
                    vec![json!({ "role": "user", "content": "Hello" })]
                } else {
                    req.messages.clone()
                }
            });
            if let Some(t) = req.temperature {
                obj["temperature"] = json!(t);
            }
            if let Some(m) = req.max_tokens {
                obj["max_tokens"] = json!(m);
            }
            obj
        };
        if let Some(ref m) = target.model
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("model".to_owned(), Value::String(m.clone()));
        }

        let body_bytes = serde_json::to_vec(&payload)
            .map_err(|e| ApiError(ConsoleError::Internal(e.to_string())))?;
        let mut http_req = HttpRequest::new(Method::POST, uri)
            .with_header(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )
            .with_body(body_bytes);

        let vkey = target
            .virtual_key
            .as_deref()
            .or(req.virtual_key.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(vk) = vkey
            && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {vk}"))
        {
            http_req = http_req.with_header(header::AUTHORIZATION, hv);
        }
        if let Some(ref prov) = target.provider
            && let Ok(hv) = HeaderValue::from_str(prov)
        {
            http_req = http_req.with_header(HeaderName::from_static("x-shunt-provider"), hv);
        }
        for (hk, hv_str) in req.headers.iter().chain(target.headers.iter()) {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(hk.trim().as_bytes()),
                HeaderValue::from_str(hv_str),
            ) {
                http_req = http_req.with_header(hn, hv);
            }
        }

        let started = Instant::now();
        let resp = state.http_client.send(http_req).await.map_err(|e| {
            ApiError(ConsoleError::BadRequest(format!(
                "playground upstream call to `{full_url}` failed: {e}"
            )))
        })?;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        let resp_body: Value = serde_json::from_slice(&resp.body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&resp.body).into_owned()));

        let mut shunt_headers = BTreeMap::new();
        for (name, val) in &resp.headers {
            let lname = name.as_str().to_ascii_lowercase();
            if lname.starts_with("x-shunt-")
                && let Ok(s) = val.to_str()
            {
                shunt_headers.insert(lname, s.to_owned());
            }
        }

        let (input_tokens, output_tokens, cached_tokens) = extract_usage_tokens(&resp_body);
        let served_model = shunt_headers
            .get("x-shunt-model")
            .or_else(|| shunt_headers.get("x-shunt-selected-model"))
            .cloned()
            .or_else(|| {
                resp_body
                    .get("model")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .or_else(|| model_name.clone())
            .unwrap_or_default();

        let cost_nano_usd = match (input_tokens, output_tokens) {
            (Some(inp), Some(out)) => pricing_catalog
                .lookup(
                    &served_model,
                    model_name.as_deref().unwrap_or(&served_model),
                )
                .map(|mp| mp.cost_nano_usd(inp, cached_tokens.unwrap_or(0), out)),
            _ => None,
        };
        let tokens_per_sec = output_tokens
            .filter(|&o| o > 0 && elapsed_ms > 0)
            .map(|o| (o as f64) / ((elapsed_ms as f64) / 1000.0));

        let inspector = PlaygroundExecutionInspector {
            provider: shunt_headers
                .get("x-shunt-provider")
                .or_else(|| shunt_headers.get("x-shunt-selected-provider"))
                .cloned(),
            model: if served_model.is_empty() {
                None
            } else {
                Some(served_model)
            },
            routing_strategy: shunt_headers.get("x-shunt-routing-strategy").cloned(),
            attempt: shunt_headers
                .get("x-shunt-attempt")
                .and_then(|s| s.parse().ok()),
            key_index: shunt_headers
                .get("x-shunt-key-index")
                .and_then(|s| s.parse().ok()),
            cache_status: shunt_headers.get("x-shunt-cache").cloned(),
            cache_similarity: shunt_headers
                .get("x-shunt-cache-similarity")
                .and_then(|s| s.parse().ok()),
            guardrail_action: shunt_headers.get("x-shunt-guardrail-action").cloned(),
            guardrail_rules: shunt_headers.get("x-shunt-guardrail-rules").cloned(),
            budget_limit_usd: shunt_headers.get("x-shunt-budget-limit-usd").cloned(),
            budget_spent_usd: shunt_headers.get("x-shunt-budget-spent-usd").cloned(),
            budget_remaining_usd: shunt_headers.get("x-shunt-budget-remaining-usd").cloned(),
            budget_warning: shunt_headers.get("x-shunt-budget-warning").cloned(),
            generation_id: shunt_headers.get("x-shunt-generation-id").cloned(),
            total_ms: elapsed_ms,
            input_tokens,
            output_tokens,
            cached_tokens,
            tokens_per_sec,
            cost_nano_usd,
            shunt_headers,
        };

        runs.push(PlaygroundSingleResult {
            label: target
                .label
                .unwrap_or_else(|| format!("target-{}", idx + 1)),
            target_url: full_url,
            status: resp.status.as_u16(),
            body: resp_body,
            inspector,
        });
    }

    let _ = state
        .store
        .append_audit(
            &p.actor,
            Some(&cluster.org_id),
            Some(&cluster.id),
            "playground.run",
            "cluster",
            &cluster.slug,
            Some(json!({
                "endpoint": endpoint_path,
                "runs": runs.len()
            })),
        )
        .await;

    let first = &runs[0];
    Ok(Json(PlaygroundRunResponse {
        status: first.status,
        body: first.body.clone(),
        inspector: first.inspector.clone(),
        runs,
    }))
}

async fn resolve_playground_base_url(
    state: &AppState,
    cluster: &Cluster,
    explicit_url: Option<&str>,
) -> Result<Option<String>, ApiError> {
    if let Some(u) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(u.to_owned()));
    }
    let nodes = state.store.list_cluster_nodes(&cluster.id).await?;
    for n in nodes
        .into_iter()
        .filter(|n| n.status != NodeStatus::Offline)
    {
        for key in ["http_url", "public_url", "listen_url"] {
            if let Some(s) = n.runtime_status.get(key).and_then(Value::as_str)
                && (s.starts_with("http://") || s.starts_with("https://"))
            {
                return Ok(Some(s.replace("0.0.0.0:", "127.0.0.1:")));
            }
        }
        if let Some(listen) = n.runtime_status.get("listen").and_then(Value::as_str)
            && !listen.ends_with(":0")
        {
            let normalized = listen.replace("0.0.0.0:", "127.0.0.1:");
            let url = if normalized.starts_with("http://") || normalized.starts_with("https://") {
                normalized
            } else {
                format!("http://{normalized}")
            };
            return Ok(Some(url));
        }
    }
    if let Ok(srv) = state
        .store
        .get_topology_resource(&cluster.id, TopologyResourceKind::Server, "default")
        .await
        && let Some(listen) = srv.spec.get("listen").and_then(Value::as_str)
        && !listen.ends_with(":0")
    {
        let normalized = listen.replace("0.0.0.0:", "127.0.0.1:");
        return Ok(Some(format!("http://{normalized}")));
    }
    Ok(None)
}

fn extract_usage_tokens(body: &Value) -> (Option<u64>, Option<u64>, Option<u64>) {
    let Some(usage) = body.get("usage").and_then(Value::as_object) else {
        return (None, None, None);
    };
    let inp = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64);
    let out = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64);
    let cached = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .or_else(|| usage.get("cache_read_input_tokens"))
        .and_then(Value::as_u64);
    (inp, out, cached)
}

// =============================================================================
// FinOps Spend Ledger & Exports (`/api/v1/orgs/{org}/finops/...`)
// =============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct FinopsQuery {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub tag_key: Option<String>,
    #[serde(default)]
    pub tag_value: Option<String>,
    #[serde(default = "default_finops_granularity")]
    pub granularity: String,
    #[serde(default = "default_finops_group_by")]
    pub group_by: String,
    #[serde(default = "default_finops_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_finops_granularity() -> String {
    "hourly".to_owned()
}
fn default_finops_group_by() -> String {
    "model".to_owned()
}
fn default_finops_limit() -> i64 {
    100
}

fn parse_epoch_param(raw: Option<&str>) -> Result<Option<i64>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(sec) = s.parse::<i64>() {
        return Ok(Some(sec));
    }
    let dt = DateTime::parse_from_rfc3339(s).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid timestamp filter `{s}`: {e}"
        )))
    })?;
    Ok(Some(dt.timestamp()))
}

async fn build_scoped_finops_filter(
    state: &AppState,
    p: &AuthenticatedPrincipal,
    org: &Organization,
    q: &FinopsQuery,
) -> Result<FinopsFilter, ApiError> {
    ensure_any_org_binding(&p.bindings, &org.id)?;
    let cluster_id = match q
        .cluster
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c_ref) => {
            let c = match state.store.get_cluster_by_id(c_ref).await {
                Ok(c) => c,
                Err(_) => state.store.get_cluster_by_slug(c_ref).await?,
            };
            if c.org_id != org.id {
                return Err(ApiError(ConsoleError::Forbidden(
                    "cluster does not belong to organization".to_owned(),
                )));
            }
            Some(c.id)
        }
        None => None,
    };
    authorize(
        &p.bindings,
        Some(&org.id),
        cluster_id.as_deref(),
        Permission::OrgRead,
    )?;
    let (scope_role, matching) =
        classify_org_role_exact(&p.bindings, &org.id, cluster_id.as_deref())?;

    let requested_team_id = if let Some(t) =
        resolve_requested_team(state, &org.id, q.team_id.as_deref(), q.team.as_deref()).await?
    {
        Some(t.id)
    } else {
        None
    };

    let from_epoch = parse_epoch_param(q.from.as_deref())?;
    let to_epoch = parse_epoch_param(q.to.as_deref())?;
    if let (Some(f), Some(t)) = (from_epoch, to_epoch)
        && f > t
    {
        return Err(ApiError(ConsoleError::BadRequest(
            "`from` cannot be greater than `to`".to_owned(),
        )));
    }

    let mut filter = FinopsFilter {
        org_id: org.id.clone(),
        from_epoch,
        to_epoch,
        from_ts: q.from.clone(),
        to_ts: q.to.clone(),
        cluster_id,
        team_id: requested_team_id.clone(),
        key_id: q.key_id.clone(),
        model_served: q.model.clone(),
        provider_id: q.provider.clone(),
        tag_key: q.tag_key.clone(),
        tag_value: q.tag_value.clone(),
        developer_team_id: None,
        developer_key_ids: None,
        limit: q.limit,
        offset: q.offset,
    };

    match scope_role {
        OrgScopeRole::UnrestrictedAdmin
        | OrgScopeRole::ClusterOperator(_)
        | OrgScopeRole::Auditor => {}
        OrgScopeRole::TeamLead => {
            if let Some(allowed) = team_lead_bound_team_ids(&matching) {
                if let Some(ref req_tid) = requested_team_id {
                    if !allowed.contains(req_tid) {
                        return Err(ApiError(ConsoleError::Forbidden(
                            "TeamLead cannot query FinOps outside assigned team".to_owned(),
                        )));
                    }
                } else if allowed.len() == 1 {
                    filter.team_id = allowed.into_iter().next();
                } else {
                    return Err(ApiError(ConsoleError::Forbidden(
                        "TeamLead must specify one of their assigned teams".to_owned(),
                    )));
                }
                if let Some(ref kid) = q.key_id {
                    let vk = state.store.get_virtual_key(&org.id, kid).await?;
                    if vk.team_id.as_deref() != filter.team_id.as_deref() {
                        return Err(ApiError(ConsoleError::Forbidden(
                            "TeamLead cannot query FinOps for key outside assigned team".to_owned(),
                        )));
                    }
                }
            }
        }
        OrgScopeRole::Developer => {
            let uid = principal_user_id(p)?;
            let bound_tid = developer_bound_team_id(&matching);
            if let Some(ref req_tid) = requested_team_id
                && bound_tid.as_deref() != Some(req_tid.as_str())
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "Developer cannot query another team's FinOps spend".to_owned(),
                )));
            }
            if let Some(ref kid) = q.key_id {
                let vk = state.store.get_virtual_key(&org.id, kid).await?;
                if vk.owner_user_id.as_deref() != Some(uid) {
                    return Err(ApiError(ConsoleError::Forbidden(
                        "Developer cannot query another user's virtual key spend".to_owned(),
                    )));
                }
            }
            let own_keys = state.store.list_user_virtual_key_ids(&org.id, uid).await?;
            filter.developer_team_id = bound_tid;
            filter.developer_key_ids = Some(own_keys);
        }
    }

    Ok(filter)
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/finops/summary",
    params(("org" = String, Path, description = "Organization slug")),
    responses((status = 200, body = FinopsSummary), (status = 403, body = ProblemDetails))
)]
pub async fn get_finops_summary(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(q): Query<FinopsQuery>,
) -> Result<Json<FinopsSummary>, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    let filter = build_scoped_finops_filter(&state, &p, &org, &q).await?;
    Ok(Json(state.store.query_finops_summary(&filter).await?))
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/finops/timeseries",
    params(("org" = String, Path, description = "Organization slug")),
    responses((status = 200, body = [FinopsTimeseriesBucket]), (status = 403, body = ProblemDetails))
)]
pub async fn get_finops_timeseries(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(q): Query<FinopsQuery>,
) -> Result<Json<Vec<FinopsTimeseriesBucket>>, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    let filter = build_scoped_finops_filter(&state, &p, &org, &q).await?;
    Ok(Json(
        state
            .store
            .query_finops_timeseries(&filter, &q.granularity)
            .await?,
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/finops/breakdown",
    params(("org" = String, Path, description = "Organization slug")),
    responses((status = 200, body = [FinopsBreakdownRow]), (status = 403, body = ProblemDetails))
)]
pub async fn get_finops_breakdown(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(q): Query<FinopsQuery>,
) -> Result<Json<Vec<FinopsBreakdownRow>>, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    let filter = build_scoped_finops_filter(&state, &p, &org, &q).await?;
    Ok(Json(
        state
            .store
            .query_finops_breakdown(&filter, &q.group_by)
            .await?,
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/finops/events",
    params(("org" = String, Path, description = "Organization slug")),
    responses((status = 200, body = [AiUsageEventRecord]), (status = 403, body = ProblemDetails))
)]
pub async fn get_finops_events(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(q): Query<FinopsQuery>,
) -> Result<Json<Vec<AiUsageEventRecord>>, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    let filter = build_scoped_finops_filter(&state, &p, &org, &q).await?;
    Ok(Json(state.store.query_finops_events(&filter).await?))
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/finops/export.csv",
    params(("org" = String, Path, description = "Organization slug")),
    responses((status = 200, content_type = "text/csv"), (status = 403, body = ProblemDetails))
)]
pub async fn export_finops_csv(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(mut q): Query<FinopsQuery>,
) -> Result<Response, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    if q.limit == default_finops_limit() {
        q.limit = 5000;
    }
    let filter = build_scoped_finops_filter(&state, &p, &org, &q).await?;
    let events = state.store.query_finops_events(&filter).await?;

    let mut csv = String::from(
        "id,ts,org_id,cluster_id,team_id,key_id,end_user,endpoint_kind,model_requested,model_served,provider_id,status_code,input_tokens,output_tokens,cached_tokens,reasoning_tokens,cost_nano_usd,saved_cost_nano_usd,cost_usd,saved_cost_usd,ttft_ms,total_ms,cache_status,failover_count,guardrail_action,tags_json\n",
    );
    for ev in events {
        let tags_str = serde_json::to_string(&ev.tags).unwrap_or_else(|_| "{}".to_owned());
        let cost_usd = (ev.cost_nano_usd as f64) / 1_000_000_000.0;
        let saved_usd = (ev.saved_cost_nano_usd as f64) / 1_000_000_000.0;
        let ttft = ev.ttft_ms.map(|v| v.to_string()).unwrap_or_default();
        use std::fmt::Write as _;
        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.9},{:.9},{},{},{},{},{},{}",
            csv_cell(&ev.id),
            csv_cell(&ev.ts),
            csv_cell(&ev.org_id),
            csv_cell(&ev.cluster_id),
            csv_cell(&ev.team_id),
            csv_cell(&ev.key_id),
            csv_cell(&ev.end_user),
            csv_cell(&ev.endpoint_kind),
            csv_cell(&ev.model_requested),
            csv_cell(&ev.model_served),
            csv_cell(&ev.provider_id),
            ev.status_code,
            ev.input_tokens,
            ev.output_tokens,
            ev.cached_tokens,
            ev.reasoning_tokens,
            ev.cost_nano_usd,
            ev.saved_cost_nano_usd,
            cost_usd,
            saved_usd,
            ttft,
            ev.total_ms,
            csv_cell(&ev.cache_status),
            ev.failover_count,
            csv_cell(&ev.guardrail_action),
            csv_cell(&tags_str),
        );
    }

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"finops-usage.csv\"",
            ),
        ],
        csv,
    )
        .into_response())
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/{org}/finops/export.json",
    params(("org" = String, Path, description = "Organization slug")),
    responses((status = 200, body = FinopsExportJson), (status = 403, body = ProblemDetails))
)]
pub async fn export_finops_json(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(org_slug): Path<String>,
    Query(mut q): Query<FinopsQuery>,
) -> Result<Response, ApiError> {
    let org = state.store.get_org_by_slug(&org_slug).await?;
    if q.limit == default_finops_limit() {
        q.limit = 5000;
    }
    let filter = build_scoped_finops_filter(&state, &p, &org, &q).await?;
    let summary = state.store.query_finops_summary(&filter).await?;
    let breakdown = state
        .store
        .query_finops_breakdown(&filter, &q.group_by)
        .await?;
    let events = state.store.query_finops_events(&filter).await?;
    let payload = FinopsExportJson {
        summary,
        breakdown,
        events,
    };
    let json_bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| ApiError(ConsoleError::Internal(e.to_string())))?;

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"finops-usage.json\"",
            ),
        ],
        json_bytes,
    )
        .into_response())
}

fn csv_cell(raw: &str) -> String {
    // Protect against spreadsheet CSV formula injection while quoting RFC 4180 cells safely.
    let safe = if raw.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{raw}")
    } else {
        raw.to_owned()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

/// Checks if a principal has at least one non-Auditor role in `org_id` (used for permission checks).
pub(crate) fn _has_role_permission(
    bindings: &[RoleBinding],
    org_id: &str,
    perm: Permission,
) -> bool {
    bindings.iter().any(|b| {
        (b.role == Role::SuperAdmin || b.org_id.as_deref().is_none_or(|o| o == org_id))
            && role_allows(b.role, perm)
    })
}
