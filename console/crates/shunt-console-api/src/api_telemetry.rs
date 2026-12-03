use std::collections::HashSet;
use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Sse;
use axum::response::sse::{Event, KeepAlive};
use chrono::{DateTime, Utc};
use futures_util::Stream;
use serde::Deserialize;
use serde_json::json;
use shunt_console_core::{
    AuthenticatedPrincipal, Cluster, ConsoleError, MetricsFilter, MetricsSummaryDto,
    MetricsTimeseriesResponse, Permission, Role, SecurityAuditFilter, SecurityAuditPage,
    TraceCorrelationResponse, TraceRecordDto, TraceSearchFilter, TraceSearchPage, authorize,
    normalize_guardrail_action, role_allows,
};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::IntoParams;

use crate::AppState;
use crate::auth::AuthPrincipal;
use crate::problem::{ApiError, ProblemDetails};

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct TraceSearchQuery {
    #[serde(default)]
    pub pillar: Option<String>,
    #[serde(default)]
    pub status_min: Option<i64>,
    #[serde(default)]
    pub status_max: Option<i64>,
    #[serde(default)]
    pub status_code: Option<i64>,
    #[serde(default)]
    pub min_duration_us: Option<i64>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub mcp_server: Option<String>,
    #[serde(default)]
    pub mcp_tool: Option<String>,
    #[serde(default)]
    pub guardrail_action: Option<String>,
    #[serde(default)]
    pub guardrail_triggered: Option<bool>,
    #[serde(default)]
    pub cache_status: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
pub struct TraceStreamQuery {
    #[serde(default)]
    pub pillar: Option<String>,
    #[serde(default)]
    pub status_min: Option<i64>,
    #[serde(default)]
    pub status_max: Option<i64>,
    #[serde(default)]
    pub status_code: Option<i64>,
    #[serde(default)]
    pub min_duration_us: Option<i64>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub mcp_server: Option<String>,
    #[serde(default)]
    pub mcp_tool: Option<String>,
    #[serde(default)]
    pub guardrail_action: Option<String>,
    #[serde(default)]
    pub guardrail_triggered: Option<bool>,
    #[serde(default)]
    pub cache_status: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub route_id: Option<String>,
}

impl TraceStreamQuery {
    fn matches(&self, dto: &TraceRecordDto) -> bool {
        if let Some(ref p) = clean_opt(self.pillar.as_deref())
            && &dto.pillar != p
        {
            return false;
        }
        if let Some(s_min) = self.status_min
            && dto.status_code < s_min
        {
            return false;
        }
        if let Some(s_max) = self.status_max
            && dto.status_code > s_max
        {
            return false;
        }
        if let Some(sc) = self.status_code
            && dto.status_code != sc
        {
            return false;
        }
        if let Some(min_dur) = self.min_duration_us
            && dto.duration_us < min_dur
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.key_id.as_deref())
            && dto.key_id.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.team_id.as_deref())
            && dto.team_id.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.model.as_deref())
            && dto.model.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.provider.as_deref())
            && dto.provider_id.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.mcp_server.as_deref())
            && dto.mcp_server.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.mcp_tool.as_deref())
            && dto.mcp_tool.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.guardrail_action.as_deref()) {
            let norm = normalize_guardrail_action(v);
            if dto.guardrail_action.as_deref() != Some(norm.as_str()) {
                return false;
            }
        }
        if let Some(gt) = self.guardrail_triggered
            && dto.guardrail_triggered != gt
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.cache_status.as_deref())
            && dto.cache_status.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.trace_id.as_deref())
            && &dto.trace_id != v
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.session_id.as_deref())
            && dto.session_id.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.request_id.as_deref())
            && dto.request_id.as_deref() != Some(v.as_str())
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.node_id.as_deref())
            && &dto.node_id != v
        {
            return false;
        }
        if let Some(ref v) = clean_opt(self.route_id.as_deref())
            && dto.route_id.as_deref() != Some(v.as_str())
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct TraceDetailQuery {
    #[serde(default)]
    pub include_session: Option<bool>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct MetricsQuery {
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub mcp_server: Option<String>,
    #[serde(default)]
    pub mcp_tool: Option<String>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct SecurityAuditQuery {
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub pillar: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/traces",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        TraceSearchQuery,
    ),
    responses(
        (status = 200, body = TraceSearchPage),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
    )
)]
pub async fn search_traces(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<TraceSearchQuery>,
) -> Result<Json<TraceSearchPage>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;

    let pillar = validate_pillar_opt(q.pillar.as_deref())?;
    let from_epoch = parse_epoch_param(q.from.as_deref())?;
    let to_epoch = parse_epoch_param(q.to.as_deref())?;
    if let (Some(f), Some(t)) = (from_epoch, to_epoch)
        && f > t
    {
        return Err(ApiError(ConsoleError::BadRequest(
            "`from` cannot be greater than `to`".to_owned(),
        )));
    }
    if let Some(s) = q.status_min
        && !(100..=599).contains(&s)
    {
        return Err(ApiError(ConsoleError::BadRequest(format!(
            "invalid `status_min` ({s}); expected 100..=599"
        ))));
    }
    if let Some(s) = q.status_max
        && !(100..=599).contains(&s)
    {
        return Err(ApiError(ConsoleError::BadRequest(format!(
            "invalid `status_max` ({s}); expected 100..=599"
        ))));
    }
    if let (Some(lo), Some(hi)) = (q.status_min, q.status_max)
        && lo > hi
    {
        return Err(ApiError(ConsoleError::BadRequest(
            "`status_min` cannot be greater than `status_max`".to_owned(),
        )));
    }
    if let Some(d) = q.min_duration_us
        && d < 0
    {
        return Err(ApiError(ConsoleError::BadRequest(
            "`min_duration_us` cannot be negative".to_owned(),
        )));
    }
    let dev_scope = resolve_developer_trace_scope(&state, &p, &cluster).await?;

    let req_team_id = clean_opt(q.team_id.as_deref());
    let req_key_id = clean_opt(q.key_id.as_deref());
    let (developer_team_ids, developer_key_ids) = if let Some((bound_tids, own_keys)) = dev_scope {
        if let Some(ref tid) = req_team_id
            && !bound_tids.iter().any(|t| t == tid)
        {
            return Err(ApiError(ConsoleError::Forbidden(
                "Developer cannot query another team's traces".to_owned(),
            )));
        }
        if let Some(ref kid) = req_key_id
            && !own_keys.iter().any(|k| k == kid)
        {
            return Err(ApiError(ConsoleError::Forbidden(
                "Developer cannot query another user's virtual key traces".to_owned(),
            )));
        }
        (Some(bound_tids), Some(own_keys))
    } else {
        (None, None)
    };

    let filter = TraceSearchFilter {
        cluster_id: cluster.id,
        pillar,
        status_min: q.status_min,
        status_max: q.status_max,
        status_code: q.status_code,
        min_duration_us: q.min_duration_us,
        key_id: req_key_id,
        team_id: req_team_id,
        model: clean_opt(q.model.as_deref()),
        provider_id: clean_opt(q.provider.as_deref()),
        mcp_server: clean_opt(q.mcp_server.as_deref()),
        mcp_tool: clean_opt(q.mcp_tool.as_deref()),
        guardrail_action: clean_opt(q.guardrail_action.as_deref()),
        guardrail_triggered: q.guardrail_triggered,
        cache_status: clean_opt(q.cache_status.as_deref()),
        trace_id: clean_opt(q.trace_id.as_deref()),
        session_id: clean_opt(q.session_id.as_deref()),
        request_id: clean_opt(q.request_id.as_deref()),
        node_id: clean_opt(q.node_id.as_deref()),
        route_id: clean_opt(q.route_id.as_deref()),
        from_epoch,
        to_epoch,
        developer_team_ids,
        developer_key_ids,
        limit: q.limit.unwrap_or(50),
        cursor: clean_opt(q.cursor.as_deref()),
    };

    Ok(Json(state.telemetry.search_traces(&filter).await?))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/traces/stream",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        TraceStreamQuery,
    ),
    responses(
        (status = 200, description = "Live SSE stream of filtered traces (event: trace / event: lagged)"),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
    )
)]
pub async fn stream_traces(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    headers: HeaderMap,
    Path(cluster_slug): Path<String>,
    Query(mut q): Query<TraceStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;
    q.pillar = validate_pillar_opt(q.pillar.as_deref())?;
    let dev_scope = resolve_developer_trace_scope(&state, &p, &cluster).await?;
    if let Some((ref bound_tids, ref own_keys)) = dev_scope {
        if let Some(ref tid) = clean_opt(q.team_id.as_deref())
            && !bound_tids.iter().any(|t| t == tid)
        {
            return Err(ApiError(ConsoleError::Forbidden(
                "Developer cannot stream another team's traces".to_owned(),
            )));
        }
        if let Some(ref kid) = clean_opt(q.key_id.as_deref())
            && !own_keys.iter().any(|k| k == kid)
        {
            return Err(ApiError(ConsoleError::Forbidden(
                "Developer cannot stream another user's virtual key traces".to_owned(),
            )));
        }
    }

    let cluster_id = cluster.id;
    let replay_filter = TraceSearchFilter {
        cluster_id: cluster_id.clone(),
        pillar: clean_opt(q.pillar.as_deref()),
        status_min: q.status_min,
        status_max: q.status_max,
        status_code: q.status_code,
        min_duration_us: q.min_duration_us,
        key_id: clean_opt(q.key_id.as_deref()),
        team_id: clean_opt(q.team_id.as_deref()),
        model: clean_opt(q.model.as_deref()),
        provider_id: clean_opt(q.provider.as_deref()),
        mcp_server: clean_opt(q.mcp_server.as_deref()),
        mcp_tool: clean_opt(q.mcp_tool.as_deref()),
        guardrail_action: clean_opt(q.guardrail_action.as_deref()),
        guardrail_triggered: q.guardrail_triggered,
        cache_status: clean_opt(q.cache_status.as_deref()),
        trace_id: clean_opt(q.trace_id.as_deref()),
        session_id: clean_opt(q.session_id.as_deref()),
        request_id: clean_opt(q.request_id.as_deref()),
        node_id: clean_opt(q.node_id.as_deref()),
        route_id: clean_opt(q.route_id.as_deref()),
        from_epoch: None,
        to_epoch: None,
        developer_team_ids: dev_scope.as_ref().map(|(tids, _)| tids.clone()),
        developer_key_ids: dev_scope.as_ref().map(|(_, keys)| keys.clone()),
        limit: 200,
        cursor: None,
    };
    let dev_scope_sets = dev_scope.map(|(tids, keys)| {
        (
            tids.into_iter().collect::<HashSet<_>>(),
            keys.into_iter().collect::<HashSet<_>>(),
        )
    });

    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut rx = state.trace_bus.subscribe();

    let mut seen_ids = HashSet::new();
    let replay = if let Some(ref after_id) = last_event_id {
        seen_ids.insert(after_id.clone());
        state
            .telemetry
            .list_traces_after_id(&replay_filter, after_id, 200)
            .await?
    } else {
        Vec::new()
    };

    let (tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(32);

    tokio::spawn(async move {
        let trace_allowed = |dto: &TraceRecordDto| -> bool {
            if dto.cluster_id != cluster_id || !q.matches(dto) {
                return false;
            }
            if let Some((ref tids, ref keys)) = dev_scope_sets {
                return dev_matches_trace(tids, keys, dto);
            }
            true
        };

        for dto in replay {
            if !seen_ids.insert(dto.id.clone()) || !trace_allowed(&dto) {
                continue;
            }
            if let Ok(json) = serde_json::to_string(&dto)
                && tx
                    .send(Ok(Event::default().event("trace").id(dto.id).data(json)))
                    .await
                    .is_err()
            {
                return;
            }
        }

        loop {
            match rx.recv().await {
                Ok(dto) => {
                    if !seen_ids.insert(dto.id.clone()) || !trace_allowed(&dto) {
                        continue;
                    }
                    if let Ok(json) = serde_json::to_string(&dto)
                        && tx
                            .send(Ok(Event::default().event("trace").id(dto.id).data(json)))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                Err(RecvError::Lagged(dropped)) => {
                    if tx
                        .send(Ok(Event::default()
                            .event("lagged")
                            .data(json!({ "dropped": dropped }).to_string())))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(RecvError::Closed) => break,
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
    path = "/api/v1/clusters/{cluster}/traces/{trace_id}",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        ("trace_id" = String, Path, description = "W3C trace ID"),
        TraceDetailQuery,
    ),
    responses(
        (status = 200, body = TraceCorrelationResponse),
        (status = 403, body = ProblemDetails),
        (status = 404, body = ProblemDetails),
    )
)]
pub async fn get_trace_detail(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path((cluster_slug, trace_id)): Path<(String, String)>,
    Query(q): Query<TraceDetailQuery>,
) -> Result<Json<TraceCorrelationResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::TopologyRead,
    )?;
    let dev_scope = resolve_developer_trace_scope(&state, &p, &cluster).await?;
    let include_session = q.include_session.unwrap_or(true);
    let resp = state
        .telemetry
        .get_trace_correlation(
            &cluster.id,
            &trace_id,
            include_session,
            dev_scope
                .as_ref()
                .map(|(tids, keys)| (tids.as_slice(), keys.as_slice())),
        )
        .await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/metrics/summary",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        MetricsQuery,
    ),
    responses(
        (status = 200, body = MetricsSummaryDto),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
    )
)]
pub async fn get_metrics_summary(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<MetricsSummaryDto>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::ClusterRead,
    )?;
    let filter = build_metrics_filter(cluster.id, q)?;
    Ok(Json(state.telemetry.get_metrics_summary(&filter).await?))
}

#[utoipa::path(
    get,
    path = "/api/v1/clusters/{cluster}/metrics/timeseries",
    params(
        ("cluster" = String, Path, description = "Cluster slug"),
        MetricsQuery,
    ),
    responses(
        (status = 200, body = MetricsTimeseriesResponse),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
    )
)]
pub async fn get_metrics_timeseries(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Path(cluster_slug): Path<String>,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<MetricsTimeseriesResponse>, ApiError> {
    let cluster = state.store.get_cluster_by_slug(&cluster_slug).await?;
    authorize(
        &p.bindings,
        Some(&cluster.org_id),
        Some(&cluster.id),
        Permission::ClusterRead,
    )?;
    let filter = build_metrics_filter(cluster.id, q)?;
    Ok(Json(state.telemetry.get_metrics_timeseries(&filter).await?))
}

#[utoipa::path(
    get,
    path = "/api/v1/audit/security",
    params(SecurityAuditQuery),
    responses(
        (status = 200, body = SecurityAuditPage),
        (status = 400, body = ProblemDetails),
        (status = 403, body = ProblemDetails),
    )
)]
pub async fn list_security_audit(
    State(state): State<AppState>,
    AuthPrincipal(p): AuthPrincipal,
    Query(q): Query<SecurityAuditQuery>,
) -> Result<Json<SecurityAuditPage>, ApiError> {
    let audit_bindings: Vec<_> = p
        .bindings
        .iter()
        .filter(|b| role_allows(b.role, Permission::AuditRead))
        .collect();
    if audit_bindings.is_empty() {
        return Err(ApiError(ConsoleError::Forbidden(
            "AuditRead permission required".to_owned(),
        )));
    }

    let org_filter = match clean_opt(q.org.as_deref()) {
        Some(org_ref) => {
            let org = match state.store.get_org_by_id(&org_ref).await {
                Ok(o) => o,
                Err(_) => state.store.get_org_by_slug(&org_ref).await?,
            };
            authorize(&p.bindings, Some(&org.id), None, Permission::AuditRead)?;
            Some(org.id)
        }
        None => None,
    };

    let cluster_filter = match clean_opt(q.cluster.as_deref()) {
        Some(cls_ref) => {
            let cls = match state.store.get_cluster_by_id(&cls_ref).await {
                Ok(c) => c,
                Err(_) => state.store.get_cluster_by_slug(&cls_ref).await?,
            };
            if let Some(ref oid) = org_filter
                && &cls.org_id != oid
            {
                return Err(ApiError(ConsoleError::Forbidden(
                    "cluster does not belong to specified organization".to_owned(),
                )));
            }
            authorize(
                &p.bindings,
                Some(&cls.org_id),
                Some(&cls.id),
                Permission::AuditRead,
            )?;
            Some(cls.id)
        }
        None => None,
    };

    let has_global_audit = audit_bindings
        .iter()
        .any(|b| b.org_id.is_none() && b.cluster_id.is_none());
    let allowed_scopes = if has_global_audit || org_filter.is_some() || cluster_filter.is_some() {
        None
    } else {
        Some(
            audit_bindings
                .iter()
                .map(|b| (b.org_id.clone(), b.cluster_id.clone()))
                .collect(),
        )
    };

    let pillar = validate_pillar_opt(q.pillar.as_deref())?;
    let from_epoch = parse_epoch_param(q.from.as_deref())?;
    let to_epoch = parse_epoch_param(q.to.as_deref())?;
    if let (Some(f), Some(t)) = (from_epoch, to_epoch)
        && f > t
    {
        return Err(ApiError(ConsoleError::BadRequest(
            "`from` cannot be greater than `to`".to_owned(),
        )));
    }
    let severity = match clean_opt(q.severity.as_deref()) {
        None => None,
        Some(s)
            if matches!(
                s.as_str(),
                "info" | "low" | "warn" | "medium" | "high" | "critical"
            ) =>
        {
            Some(s)
        }
        Some(other) => {
            return Err(ApiError(ConsoleError::BadRequest(format!(
                "unsupported severity `{other}`; expected info, low, warn, medium, high, or critical"
            ))));
        }
    };

    let filter = SecurityAuditFilter {
        allowed_scopes,
        org_id: org_filter,
        cluster_id: cluster_filter,
        pillar,
        category: clean_opt(q.category.as_deref()),
        severity,
        principal_id: clean_opt(q.principal_id.as_deref()),
        trace_id: clean_opt(q.trace_id.as_deref()),
        session_id: clean_opt(q.session_id.as_deref()),
        search: clean_opt(q.search.as_deref()),
        from_epoch,
        to_epoch,
        limit: q.limit.unwrap_or(50),
        cursor: clean_opt(q.cursor.as_deref()),
    };

    Ok(Json(state.telemetry.list_security_audit(&filter).await?))
}

fn build_metrics_filter(cluster_id: String, q: MetricsQuery) -> Result<MetricsFilter, ApiError> {
    let window = q
        .window
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1h")
        .to_owned();
    let window_secs = match window.as_str() {
        "15m" => 15 * 60,
        "1h" => 3600,
        "24h" => 24 * 3600,
        "7d" => 7 * 86_400,
        "30d" => 30 * 86_400,
        other => {
            return Err(ApiError(ConsoleError::BadRequest(format!(
                "unsupported metrics window `{other}`; expected 15m, 1h, 24h, 7d, or 30d"
            ))));
        }
    };
    let to_epoch = parse_epoch_param(q.to.as_deref())?.unwrap_or_else(|| Utc::now().timestamp());
    let from_epoch = parse_epoch_param(q.from.as_deref())?.unwrap_or(to_epoch - window_secs);
    if from_epoch > to_epoch {
        return Err(ApiError(ConsoleError::BadRequest(
            "`from` cannot be greater than `to`".to_owned(),
        )));
    }
    Ok(MetricsFilter {
        cluster_id,
        window,
        from_epoch,
        to_epoch,
        route_id: clean_opt(q.route_id.as_deref()),
        model: clean_opt(q.model.as_deref()),
        provider_id: clean_opt(q.provider.as_deref()),
        mcp_server: clean_opt(q.mcp_server.as_deref()),
        mcp_tool: clean_opt(q.mcp_tool.as_deref()),
    })
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn validate_pillar_opt(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(p) = clean_opt(raw) else {
        return Ok(None);
    };
    match p.as_str() {
        "http" | "ai" | "mcp" => Ok(Some(p)),
        other => Err(ApiError(ConsoleError::BadRequest(format!(
            "unsupported pillar `{other}`; expected http, ai, or mcp"
        )))),
    }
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

async fn resolve_developer_trace_scope(
    state: &AppState,
    p: &AuthenticatedPrincipal,
    cluster: &Cluster,
) -> Result<Option<(Vec<String>, Vec<String>)>, ApiError> {
    let matching: Vec<_> = p
        .bindings
        .iter()
        .filter(|b| {
            if b.role == Role::SuperAdmin {
                return true;
            }
            let org_ok = b.org_id.as_deref().is_none_or(|o| o == cluster.org_id);
            let cls_ok = b.cluster_id.as_deref().is_none_or(|c| c == cluster.id);
            org_ok && cls_ok && role_allows(b.role, Permission::TopologyRead)
        })
        .collect();

    if matching.iter().any(|b| b.role != Role::Developer) {
        return Ok(None);
    }

    let mut bound_tids: Vec<String> = matching
        .iter()
        .filter(|b| b.role == Role::Developer)
        .filter_map(|b| b.team_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    bound_tids.sort();
    bound_tids.dedup();
    let own_keys = if let Some(ref u) = p.user {
        state
            .store
            .list_user_virtual_key_ids(&cluster.org_id, &u.id)
            .await?
    } else {
        Vec::new()
    };
    Ok(Some((bound_tids, own_keys)))
}

fn dev_matches_trace(
    dev_team_ids: &HashSet<String>,
    dev_keys: &HashSet<String>,
    dto: &TraceRecordDto,
) -> bool {
    if let Some(ref tid) = dto.team_id
        && dev_team_ids.contains(tid)
    {
        return true;
    }
    if let Some(ref kid) = dto.key_id
        && dev_keys.contains(kid)
    {
        return true;
    }
    false
}
