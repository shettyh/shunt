//! Axum HTTP router for `shunt-console`:
//! - `/cp/v1/...`: Outbound data-plane protocol (Node registration, Channel 1 topology SSE/pull,
//!   Channel 2 `SyncedTable` SSE deltas/full_sync, Heartbeats).
//! - `/api/v1/...`: Terraform-ready REST/OpenAPI 3.1 management API with RBAC, `ETag` concurrency,
//!   and RFC 9457 `application/problem+json` error envelopes.
//! - `/*`: Embedded React SPA assets via `rust-embed`.

pub mod api;
pub mod api_ai;
pub mod api_mcp;
pub mod api_telemetry;
pub mod auth;
pub mod cp;
pub mod ingest;
pub mod problem;
pub mod spa;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::Method;
use axum::routing::{delete, get, patch, post, put};
use shunt_console_core::{ConsoleStore, TelemetryStore, TraceRecordDto};
use shunt_engine::CoreHttpClient;
use tokio::sync::{broadcast, mpsc};
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use crate::ingest::{IngestJob, MAX_INGEST_BODY_BYTES, spawn_ingest_worker_pool};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<ConsoleStore>,
    pub telemetry: Arc<TelemetryStore>,
    pub ingest_tx: mpsc::Sender<IngestJob>,
    pub trace_bus: broadcast::Sender<TraceRecordDto>,
    pub http_client: Arc<CoreHttpClient>,
    pub public_url: String,
    pub secure_cookies: bool,
}

impl AppState {
    pub fn new(store: Arc<ConsoleStore>, public_url: String, secure_cookies: bool) -> Self {
        let telemetry = Arc::new(TelemetryStore::from_store_lazy(Arc::clone(&store)));
        let (ingest_tx, ingest_rx) = mpsc::channel(4096);
        let (trace_bus, _) = broadcast::channel(2048);
        let _workers =
            spawn_ingest_worker_pool(1, ingest_rx, Arc::clone(&telemetry), trace_bus.clone());
        Self::with_telemetry(
            store,
            telemetry,
            ingest_tx,
            trace_bus,
            public_url,
            secure_cookies,
        )
    }

    pub fn with_telemetry(
        store: Arc<ConsoleStore>,
        telemetry: Arc<TelemetryStore>,
        ingest_tx: mpsc::Sender<IngestJob>,
        trace_bus: broadcast::Sender<TraceRecordDto>,
        public_url: String,
        secure_cookies: bool,
    ) -> Self {
        let http_client =
            Arc::new(CoreHttpClient::new_default().expect("failed to initialize CoreHttpClient"));
        Self {
            store,
            telemetry,
            ingest_tx,
            trace_bus,
            http_client,
            public_url,
            secure_cookies,
        }
    }
}

/// Builds the complete `shunt-console` Axum [`Router`].
pub fn build_router(state: AppState, allow_dev_cors: bool) -> Router {
    let cp_routes = Router::new()
        .route("/cp/v1/nodes/register", post(cp::register_node))
        .route("/cp/v1/nodes/{node_id}/heartbeat", post(cp::node_heartbeat))
        .route(
            "/cp/v1/clusters/{cluster}/topology/watch",
            get(cp::watch_topology),
        )
        .route(
            "/cp/v1/clusters/{cluster}/topology/revisions/assigned",
            get(cp::get_assigned_revision_bundle),
        )
        .route(
            "/cp/v1/clusters/{cluster}/topology/revisions/{rev}",
            get(cp::get_revision_bundle),
        )
        .route(
            "/cp/v1/clusters/{cluster}/state/stream",
            get(cp::stream_synced_state),
        )
        // Channel 3: MCP Catalog Discovery & Approval RPCs
        .route(
            "/cp/v1/nodes/{node_id}/mcp-catalog",
            post(cp::report_mcp_catalog),
        )
        .route("/cp/v1/mcp/approvals", post(cp::request_mcp_approval))
        .route(
            "/cp/v1/mcp/approvals/{id}/consume",
            post(cp::consume_mcp_approval),
        );

    let api_routes = Router::new()
        // OpenAPI, System & Discovery
        .route("/api/v1/openapi.json", get(api::get_openapi_json))
        .route("/api/v1/system/status", get(api::get_system_status))
        .route("/api/v1/setup/bootstrap", post(api::setup_bootstrap))
        .route("/api/v1/plugins/schemas", get(api::list_plugin_schemas))
        // Auth & OIDC
        .route("/api/v1/auth/login", post(api::login))
        .route("/api/v1/auth/logout", post(api::logout))
        .route("/api/v1/auth/me", get(api::get_me))
        .route("/api/v1/auth/oidc/{slug}/start", get(api::oidc_start))
        .route("/api/v1/auth/oidc/{slug}/callback", get(api::oidc_callback))
        // Orgs & Teams
        .route("/api/v1/orgs", get(api::list_orgs).post(api::create_org))
        .route("/api/v1/orgs/{org}/teams", get(api::list_teams))
        .route(
            "/api/v1/orgs/{org}/teams/{team}",
            get(api::get_team)
                .put(api::upsert_team)
                .delete(api::delete_team),
        )
        // Virtual Keys (RFC 0025, matchit-safe `{key_id}` colon-action dispatch)
        .route(
            "/api/v1/orgs/{org}/virtual-keys",
            get(api_ai::list_virtual_keys).post(api_ai::create_virtual_key),
        )
        .route(
            "/api/v1/orgs/{org}/virtual-keys/{key_id}",
            get(api_ai::get_virtual_key)
                .put(api_ai::update_virtual_key)
                .patch(api_ai::update_virtual_key)
                .delete(api_ai::delete_virtual_key)
                .post(api_ai::dispatch_virtual_key_action),
        )
        // FinOps Spend Ledger & Exports (RFC 0025)
        .route(
            "/api/v1/orgs/{org}/finops/summary",
            get(api_ai::get_finops_summary),
        )
        .route(
            "/api/v1/orgs/{org}/finops/timeseries",
            get(api_ai::get_finops_timeseries),
        )
        .route(
            "/api/v1/orgs/{org}/finops/breakdown",
            get(api_ai::get_finops_breakdown),
        )
        .route(
            "/api/v1/orgs/{org}/finops/events",
            get(api_ai::get_finops_events),
        )
        .route(
            "/api/v1/orgs/{org}/finops/export.csv",
            get(api_ai::export_finops_csv),
        )
        .route(
            "/api/v1/orgs/{org}/finops/export.json",
            get(api_ai::export_finops_json),
        )
        // Clusters, Nodes & Bootstrap Tokens
        .route(
            "/api/v1/orgs/{org}/clusters",
            get(api::list_org_clusters).post(api::create_cluster),
        )
        .route(
            "/api/v1/clusters/{cluster}",
            get(api::get_cluster).put(api::update_cluster),
        )
        .route(
            "/api/v1/clusters/{cluster}/nodes",
            get(api::list_cluster_nodes),
        )
        .route(
            "/api/v1/clusters/{cluster}/nodes/{node_id}",
            delete(api::delete_node),
        )
        .route(
            "/api/v1/clusters/{cluster}/nodes/{node_id}/labels",
            patch(api::update_node_labels),
        )
        .route(
            "/api/v1/clusters/{cluster}/bootstrap-tokens",
            get(api::list_bootstrap_tokens).post(api::create_bootstrap_token),
        )
        .route(
            "/api/v1/clusters/{cluster}/bootstrap-tokens/{id}",
            delete(api::revoke_bootstrap_token),
        )
        // Channel 1 Topology Resources, Typed Studio Endpoints, Simulation, Revisions & Diff
        .route(
            "/api/v1/clusters/{cluster}/resources",
            get(api::list_topology_resources),
        )
        .route(
            "/api/v1/clusters/{cluster}/resources/{kind}/{slug}",
            get(api::get_topology_resource)
                .put(api::upsert_topology_resource)
                .delete(api::delete_topology_resource),
        )
        .route(
            "/api/v1/clusters/{cluster}/listeners",
            get(api::list_listeners),
        )
        .route(
            "/api/v1/clusters/{cluster}/listeners/{slug}",
            get(api::get_listener)
                .put(api::upsert_listener)
                .delete(api::delete_listener),
        )
        .route(
            "/api/v1/clusters/{cluster}/upstreams",
            get(api::list_upstreams),
        )
        .route(
            "/api/v1/clusters/{cluster}/upstreams/{slug}",
            get(api::get_upstream)
                .put(api::upsert_upstream)
                .delete(api::delete_upstream),
        )
        .route(
            "/api/v1/clusters/{cluster}/route-groups",
            get(api::list_route_groups),
        )
        .route(
            "/api/v1/clusters/{cluster}/route-groups/{slug}",
            get(api::get_route_group)
                .put(api::upsert_route_group)
                .delete(api::delete_route_group),
        )
        .route("/api/v1/clusters/{cluster}/routes", get(api::list_routes))
        .route(
            "/api/v1/clusters/{cluster}/routes/{slug}",
            get(api::get_route)
                .put(api::upsert_route)
                .delete(api::delete_route),
        )
        .route(
            "/api/v1/clusters/{cluster}/routes:reorder",
            put(api::reorder_routes),
        )
        .route(
            "/api/v1/clusters/{cluster}/global-plugins",
            get(api::list_global_plugins),
        )
        .route(
            "/api/v1/clusters/{cluster}/global-plugins/{slug}",
            get(api::get_global_plugin)
                .put(api::upsert_global_plugin)
                .delete(api::delete_global_plugin),
        )
        .route(
            "/api/v1/clusters/{cluster}/validate",
            post(api::validate_cluster_draft),
        )
        .route(
            "/api/v1/clusters/{cluster}/import-toml",
            post(api::import_cluster_toml),
        )
        .route(
            "/api/v1/clusters/{cluster}/simulate",
            post(api::simulate_cluster),
        )
        .route(
            "/api/v1/clusters/{cluster}/revisions",
            get(api::list_revisions),
        )
        .route(
            "/api/v1/clusters/{cluster}/revisions:publish",
            post(api::publish_revision),
        )
        .route(
            "/api/v1/clusters/{cluster}/revisions/{rev}",
            get(api::get_revision).post(api::dispatch_revision_action),
        )
        .route(
            "/api/v1/clusters/{cluster}/revisions/{rev}/diff",
            get(api::diff_revisions),
        )
        .route(
            "/api/v1/clusters/{cluster}/revisions/{rev}/export.toml",
            get(api::export_revision_toml),
        )
        // Channel 2 Synced State Management
        .route(
            "/api/v1/clusters/{cluster}/state",
            get(api::list_state_namespaces),
        )
        .route(
            "/api/v1/clusters/{cluster}/state/{namespace}",
            get(api::get_namespace_state),
        )
        .route(
            "/api/v1/clusters/{cluster}/state/{namespace}/{key}",
            put(api::upsert_state_item).delete(api::delete_state_item),
        )
        // Secrets Vault
        .route("/api/v1/orgs/{org}/secrets", get(api::list_secrets))
        .route(
            "/api/v1/orgs/{org}/secrets/{slug}",
            put(api::upsert_secret).delete(api::delete_secret),
        )
        // Users, RBAC, API Tokens & OIDC
        .route(
            "/api/v1/orgs/{org}/users",
            get(api::list_org_users).post(api::create_org_user),
        )
        .route(
            "/api/v1/orgs/{org}/role-bindings",
            post(api::create_role_binding),
        )
        .route(
            "/api/v1/orgs/{org}/role-bindings/{id}",
            delete(api::delete_role_binding),
        )
        .route(
            "/api/v1/orgs/{org}/api-tokens",
            get(api::list_api_tokens).post(api::create_api_token),
        )
        .route(
            "/api/v1/orgs/{org}/api-tokens/{id}",
            delete(api::revoke_api_token),
        )
        .route(
            "/api/v1/orgs/{org}/oidc-providers",
            get(api::list_oidc_providers),
        )
        .route(
            "/api/v1/orgs/{org}/oidc-providers/{slug}",
            put(api::upsert_oidc_provider).delete(api::delete_oidc_provider),
        )
        // Tamper-Evident Admin Audit Log
        .route("/api/v1/audit/admin", get(api::list_admin_audit))
        .route("/api/v1/audit/admin:verify", get(api::verify_admin_audit))
        // RFC 0025 AI Governance: Budgets, Pricing, Typed AI Studio, Playground & Guardrails
        .route(
            "/api/v1/clusters/{cluster}/ai/budgets",
            get(api_ai::list_ai_budgets),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/budgets/org/{org_slug}",
            put(api_ai::upsert_org_ai_budget).delete(api_ai::delete_org_ai_budget),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/budgets/team/{team_slug}",
            put(api_ai::upsert_team_ai_budget).delete(api_ai::delete_team_ai_budget),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/pricing",
            get(api_ai::list_ai_pricing).put(api_ai::bulk_upsert_ai_pricing),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/pricing/{model}",
            put(api_ai::upsert_ai_pricing_model).delete(api_ai::delete_ai_pricing_model),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/pricing:import",
            post(api_ai::import_ai_pricing),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/providers",
            get(api_ai::list_ai_providers),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/providers/{slug}",
            get(api_ai::get_ai_provider)
                .put(api_ai::upsert_ai_provider)
                .delete(api_ai::delete_ai_provider),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/models",
            get(api_ai::list_ai_models),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/models/{slug}",
            get(api_ai::get_ai_model)
                .put(api_ai::upsert_ai_model)
                .delete(api_ai::delete_ai_model),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/routing",
            get(api_ai::get_ai_routing).put(api_ai::upsert_ai_routing),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/routing/{slug}",
            get(api_ai::get_ai_routing_by_slug).put(api_ai::upsert_ai_routing_by_slug),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/cache",
            get(api_ai::get_ai_cache)
                .put(api_ai::upsert_ai_cache)
                .delete(api_ai::delete_ai_cache),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/cache/{slug}",
            get(api_ai::get_ai_cache_by_slug)
                .put(api_ai::upsert_ai_cache_by_slug)
                .delete(api_ai::delete_ai_cache_by_slug),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/guardrails",
            get(api_ai::get_ai_guardrails)
                .put(api_ai::upsert_ai_guardrails)
                .delete(api_ai::delete_ai_guardrails),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/guardrails/{slug}",
            get(api_ai::get_ai_guardrails_by_slug)
                .put(api_ai::upsert_ai_guardrails_by_slug)
                .delete(api_ai::delete_ai_guardrails_by_slug),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/guardrails:test",
            post(api_ai::test_ai_guardrails),
        )
        .route(
            "/api/v1/clusters/{cluster}/ai/playground:run",
            post(api_ai::run_ai_playground),
        )
        // RFC 0026 MCP Governance: Servers Studio, Catalog, Agent ACLs, Policy Test, Approvals, Kill-Switch & Incidents
        .route(
            "/api/v1/clusters/{cluster}/mcp/servers",
            get(api_mcp::list_mcp_servers),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/servers/{slug}",
            get(api_mcp::get_mcp_server)
                .put(api_mcp::upsert_mcp_server)
                .delete(api_mcp::delete_mcp_server),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/catalog",
            get(api_mcp::list_mcp_catalog),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/catalog/{id}",
            put(api_mcp::update_mcp_catalog_risk).patch(api_mcp::update_mcp_catalog_risk),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/agents",
            get(api_mcp::list_mcp_agents),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/agents/{agent_id}",
            get(api_mcp::get_mcp_agent)
                .put(api_mcp::upsert_mcp_agent)
                .delete(api_mcp::delete_mcp_agent),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/policy:test",
            post(api_mcp::test_mcp_policy),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/approvals",
            get(api_mcp::list_mcp_approvals),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/approvals/stream",
            get(api_mcp::stream_mcp_approvals),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/approvals/{id}",
            get(api_mcp::get_mcp_approval).post(api_mcp::dispatch_mcp_approval_action),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/kill-switch",
            get(api_mcp::list_mcp_kill_switches)
                .post(api_mcp::create_mcp_kill_switch)
                .delete(api_mcp::delete_mcp_kill_switch_query),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/kill-switch/{id}",
            delete(api_mcp::delete_mcp_kill_switch),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/incidents",
            get(api_mcp::list_mcp_incidents).post(api_mcp::create_mcp_incident),
        )
        .route(
            "/api/v1/clusters/{cluster}/mcp/incidents/{id}",
            post(api_mcp::dispatch_mcp_incident_action),
        )
        // RFC 0027 Observability, Trace Explorer, Security Audit & Golden-Signal Metrics
        .route(
            "/api/v1/clusters/{cluster}/traces",
            get(api_telemetry::search_traces),
        )
        .route(
            "/api/v1/clusters/{cluster}/traces/stream",
            get(api_telemetry::stream_traces),
        )
        .route(
            "/api/v1/clusters/{cluster}/traces/{trace_id}",
            get(api_telemetry::get_trace_detail),
        )
        .route(
            "/api/v1/clusters/{cluster}/metrics/summary",
            get(api_telemetry::get_metrics_summary),
        )
        .route(
            "/api/v1/clusters/{cluster}/metrics/timeseries",
            get(api_telemetry::get_metrics_timeseries),
        )
        .route(
            "/api/v1/audit/security",
            get(api_telemetry::list_security_audit),
        );

    let ingest_routes = Router::new()
        .route("/ingest/v1/traces", post(ingest::ingest_traces))
        .route("/ingest/v1/audit", post(ingest::ingest_audit));

    let mut router = Router::new()
        .merge(cp_routes)
        .merge(ingest_routes)
        .merge(api_routes)
        .fallback(spa::serve_spa)
        .layer(DefaultBodyLimit::max(MAX_INGEST_BODY_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_INGEST_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    if allow_dev_cors {
        router = router.layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers(Any),
        );
    }

    router
}
