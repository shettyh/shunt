use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::DiagnosticItem;
use crate::rbac::Role;

/// High-level deployment & initialization status returned by `GET /api/v1/system/status`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SystemStatus {
    pub initialized: bool,
    pub version: String,
    pub db_kind: String,
    pub public_key_b64: String,
    pub ephemeral_dev_key: bool,
    pub oidc_providers: Vec<PublicOidcProvider>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PublicOidcProvider {
    pub slug: String,
    pub display_name: String,
    pub org_slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Organization {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Team {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soft_limit_usd: Option<f64>,
    pub budget_window: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_key_budget_usd: Option<f64>,
    pub allowed_models: Vec<String>,
    pub allowed_providers: Vec<String>,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertTeamInput {
    pub name: String,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub soft_limit_usd: Option<f64>,
    #[serde(default)]
    pub budget_window: Option<String>,
    #[serde(default)]
    pub max_key_budget_usd: Option<f64>,
    #[serde(default)]
    pub allowed_models: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_providers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserSummary {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub auth_provider: String,
    pub active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiTokenMeta {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub prefix: String,
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    pub created_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    pub created_at: String,
}

/// Returned once at API token creation time; plaintext secret is never stored.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatedApiToken {
    pub token: ApiTokenMeta,
    pub plaintext_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OidcProviderRecord {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    pub scopes: String,
    pub group_claim: String,
    pub role_mappings: BTreeMap<String, Role>,
    pub enabled: bool,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Cluster {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub environment: String,
    /// Map of label selector (e.g. `"ring=canary"`, `"*"`) -> assigned revision number.
    pub ring_assignments: BTreeMap<String, u64>,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BootstrapTokenMeta {
    pub id: String,
    pub cluster_id: String,
    pub name: String,
    pub prefix: String,
    pub default_labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<i64>,
    pub uses_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatedBootstrapToken {
    pub token: BootstrapTokenMeta,
    pub plaintext_token: String,
}

/// Derived fleet convergence status for an enrolled `shunt` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Synced,
    Converging,
    Drifted,
    Lagging,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NodeRecord {
    pub id: String,
    pub cluster_id: String,
    pub name: String,
    pub shunt_version: String,
    pub labels: BTreeMap<String, String>,
    pub active_revision: u64,
    pub target_revision: Option<u64>,
    pub active_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reload_error: Option<String>,
    pub synced_seqs: BTreeMap<String, u64>,
    pub status: NodeStatus,
    pub runtime_status: serde_json::Value,
    pub last_heartbeat_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretDeliveryMode {
    Vault,
    EnvRef,
}

impl SecretDeliveryMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::EnvRef => "env_ref",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vault" => Some(Self::Vault),
            "env_ref" => Some(Self::EnvRef),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretScopeType {
    Org,
    Cluster,
}

impl SecretScopeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Org => "org",
            Self::Cluster => "cluster",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "org" => Some(Self::Org),
            "cluster" => Some(Self::Cluster),
            _ => None,
        }
    }
}

/// Redacted secret metadata (never exposes plaintext secret values).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SecretMeta {
    pub id: String,
    pub org_id: String,
    pub scope_type: SecretScopeType,
    pub scope_id: String,
    pub slug: String,
    pub description: String,
    pub delivery_mode: SecretDeliveryMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_var_name: Option<String>,
    pub key_version: i64,
    pub metadata: serde_json::Value,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TopologyResourceKind {
    Server,
    Admin,
    State,
    Telemetry,
    GlobalPlugin,
    Upstream,
    RouteGroup,
    Route,
}

impl TopologyResourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Admin => "admin",
            Self::State => "state",
            Self::Telemetry => "telemetry",
            Self::GlobalPlugin => "global_plugin",
            Self::Upstream => "upstream",
            Self::RouteGroup => "route_group",
            Self::Route => "route",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "server" | "listeners" | "listener" => Some(Self::Server),
            "admin" => Some(Self::Admin),
            "state" => Some(Self::State),
            "telemetry" => Some(Self::Telemetry),
            "global_plugin" | "global-plugins" | "global_plugins" => Some(Self::GlobalPlugin),
            "upstream" | "upstreams" => Some(Self::Upstream),
            "route_group" | "route-groups" | "route_groups" => Some(Self::RouteGroup),
            "route" | "routes" => Some(Self::Route),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TopologyResource {
    pub id: String,
    pub cluster_id: String,
    pub kind: TopologyResourceKind,
    pub slug: String,
    pub sort_order: i64,
    pub version: i64,
    pub etag: String,
    pub spec: serde_json::Value,
    pub draft_state: String,
    pub updated_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TopologyRevision {
    pub id: String,
    pub cluster_id: String,
    pub revision: u64,
    pub digest: String,
    /// Redacted canonical `shunt.toml` (secrets replaced with `secret:<slug>` or `env:<VAR>`).
    pub compiled_toml: String,
    pub verify_report: serde_json::Value,
    pub signature_b64: String,
    pub ring_assignments: BTreeMap<String, u64>,
    pub notes: String,
    pub published_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ValidateDraftResult {
    pub valid: bool,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub digest: String,
    pub compiled_toml: String,
    pub diagnostics: Vec<DiagnosticItem>,
    pub route_count: usize,
    pub upstream_count: usize,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportTomlInput {
    pub toml: String,
    #[serde(default)]
    pub extract_secrets: bool,
    #[serde(default)]
    pub preview_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ExtractedSecretRef {
    pub path: String,
    pub slug: String,
    pub env_or_secret_ref: String,
    pub created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImportTomlResult {
    #[serde(flatten)]
    pub validation: ValidateDraftResult,
    pub extracted_secrets: Vec<ExtractedSecretRef>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SimulateClusterInput {
    pub target: String,
    pub method: String,
    #[serde(default)]
    pub host: Option<String>,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SimulatedPluginStepDto {
    pub layer: String,
    pub name: String,
    pub hook_mask: Vec<String>,
    pub fast_path_sync: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SimulateShadowWarningDto {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SimulateOutputDto {
    pub matched_route_id: Option<String>,
    pub route_group_id: Option<String>,
    pub match_kind: Option<String>,
    pub captured_path_params: BTreeMap<String, String>,
    pub effective_upstream: Option<String>,
    pub compiled_hook_mask: Option<String>,
    pub compiled_hook_flags: Vec<String>,
    pub fast_path_eligible: bool,
    pub plugin_chain: Vec<SimulatedPluginStepDto>,
    pub shadowing_warnings: Vec<SimulateShadowWarningDto>,
}

impl From<shunt_config::SimulateOutput> for SimulateOutputDto {
    fn from(v: shunt_config::SimulateOutput) -> Self {
        Self {
            matched_route_id: v.matched_route_id,
            route_group_id: v.route_group_id,
            match_kind: v.match_kind,
            captured_path_params: v.captured_path_params,
            effective_upstream: v.effective_upstream,
            compiled_hook_mask: v.compiled_hook_mask,
            compiled_hook_flags: v.compiled_hook_flags,
            fast_path_eligible: v.fast_path_eligible,
            plugin_chain: v
                .plugin_chain
                .into_iter()
                .map(|s| SimulatedPluginStepDto {
                    layer: s.layer,
                    name: s.name,
                    hook_mask: s.hook_mask,
                    fast_path_sync: s.fast_path_sync,
                })
                .collect(),
            shadowing_warnings: v
                .shadowing_warnings
                .into_iter()
                .map(|w| SimulateShadowWarningDto {
                    code: w.code,
                    message: w.message,
                    route_id: w.route_id,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiffChangeKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
pub struct ResourceDiffItem {
    pub kind: TopologyResourceKind,
    pub slug: String,
    pub change: DiffChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
pub struct StructuredDiff {
    pub summary: DiffSummary,
    pub changes: Vec<ResourceDiffItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
pub struct RevisionDiffResult {
    pub revision: String,
    pub against: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_digest: Option<String>,
    pub unified_toml_diff: String,
    pub structured: StructuredDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ControlEvent {
    pub seq: u64,
    pub cluster_id: String,
    pub namespace: String,
    pub item_key: String,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ControlStateItem {
    pub cluster_id: String,
    pub namespace: String,
    pub item_key: String,
    pub seq: u64,
    pub payload: serde_json::Value,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NamespaceStateSummary {
    pub namespace: String,
    pub head_seq: u64,
    pub item_count: usize,
    pub converged_nodes: usize,
    pub total_online_nodes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminAuditEntry {
    pub seq: u64,
    pub ts: String,
    pub actor_type: String,
    pub actor_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<serde_json::Value>,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub checked_entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_tampered_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Actor metadata captured on every authenticated request for RBAC & audit logging.
#[derive(Debug, Clone)]
pub struct AuditActor {
    pub actor_type: String,
    pub actor_id: String,
    pub actor_ip: Option<String>,
}

impl AuditActor {
    pub fn system(id: impl Into<String>) -> Self {
        Self {
            actor_type: "system".to_owned(),
            actor_id: id.into(),
            actor_ip: None,
        }
    }
}

/// Real-time cluster notification broadcast across in-process SSE subscribers (and Postgres NOTIFY).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClusterBusEvent {
    TopologyChanged {
        cluster_id: String,
        revision: u64,
        digest: String,
    },
    StateDelta {
        cluster_id: String,
        seq: u64,
        namespace: String,
        item_key: String,
        op: String,
        payload: Option<serde_json::Value>,
    },
    McpApprovalUpdated {
        cluster_id: String,
        approval_id: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rationale: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
    },
    McpIncidentRecorded {
        cluster_id: String,
        incident_id: String,
        status: String,
    },
}

// =============================================================================
// RFC 0025: AI Governance, Virtual Keys, Budgets, Pricing, FinOps & Studio
// =============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ConvergenceStatus {
    pub converged_nodes: usize,
    pub total_online_nodes: usize,
    pub target_seq: u64,
}

/// Safe public view of a virtual API key (never contains plaintext secret or key hashes).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiVirtualKey {
    pub id: String,
    pub org_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    pub name: String,
    pub key_prefix: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub in_grace_rotation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_expires_at: Option<String>,
    pub allowed_models: Vec<String>,
    pub allowed_providers: Vec<String>,
    pub provider_overrides: BTreeMap<String, Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpm: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_parallel_requests: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_soft_limit_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_window: Option<serde_json::Value>,
    pub model_limits: BTreeMap<String, serde_json::Value>,
    pub metadata: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    pub etag: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatedVirtualKey {
    pub key: AiVirtualKey,
    pub plaintext_key: String,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateVirtualKeyInput {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, alias = "cluster_id")]
    pub cluster: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
    #[serde(default = "default_true_vk")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<serde_json::Value>,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    #[serde(default)]
    pub allowed_providers: Vec<String>,
    #[serde(default)]
    pub provider_overrides: BTreeMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub rpm: Option<u64>,
    #[serde(default)]
    pub tpm: Option<u64>,
    #[serde(default)]
    pub max_parallel_requests: Option<u64>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub budget_soft_limit_usd: Option<f64>,
    #[serde(default)]
    pub budget_window: Option<serde_json::Value>,
    #[serde(default)]
    pub model_limits: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

fn default_true_vk() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateVirtualKeyInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub expires_at: Option<serde_json::Value>,
    #[serde(default)]
    pub allowed_models: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_providers: Option<Vec<String>>,
    #[serde(default)]
    pub provider_overrides: Option<BTreeMap<String, Vec<serde_json::Value>>>,
    #[serde(default)]
    pub rpm: Option<u64>,
    #[serde(default)]
    pub tpm: Option<u64>,
    #[serde(default)]
    pub max_parallel_requests: Option<u64>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub budget_soft_limit_usd: Option<f64>,
    #[serde(default)]
    pub budget_window: Option<serde_json::Value>,
    #[serde(default)]
    pub model_limits: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateVirtualKeyInput {
    #[serde(default)]
    pub grace_window_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateVirtualKeyResult {
    pub key: AiVirtualKey,
    pub plaintext_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_expires_at: Option<String>,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeVirtualKeyResult {
    pub key: AiVirtualKey,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiBudgetRecord {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    pub scope_type: String,
    pub scope_slug: String,
    pub item_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub limit_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soft_limit_usd: Option<f64>,
    pub budget_window: serde_json::Value,
    pub mode: String,
    pub enabled: bool,
    pub etag: String,
    pub updated_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertAiBudgetInput {
    pub limit_usd: f64,
    #[serde(default)]
    pub soft_limit_usd: Option<f64>,
    #[serde(default)]
    pub window: Option<serde_json::Value>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default = "default_true_vk")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiBudgetMutationResult {
    pub budget: AiBudgetRecord,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiPricingOverride {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    pub model_pattern: String,
    pub pricing: serde_json::Value,
    pub source: String,
    pub etag: String,
    pub updated_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CatalogPricingEntry {
    pub model_pattern: String,
    pub pricing: serde_json::Value,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PricingCatalogResponse {
    pub overrides: Vec<AiPricingOverride>,
    pub builtin: Vec<CatalogPricingEntry>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct BulkUpsertPricingInput {
    pub entries: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportPricingInput {
    #[serde(default)]
    pub json: Option<String>,
    #[serde(default)]
    pub catalog: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImportPricingResult {
    pub imported_count: usize,
    pub models: Vec<String>,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiPricingMutationResult {
    pub pricing: AiPricingOverride,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

/// Canonical FinOps ingestion record shared between M2 (FinOps Ledger) and M4 (Telemetry Ingest).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiUsageEventInput {
    pub id: String,
    pub ts: String,
    pub org_id: String,
    pub cluster_id: String,
    #[serde(default)]
    pub trace_id: String,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub end_user: String,
    #[serde(default = "default_endpoint_kind")]
    pub endpoint_kind: String,
    #[serde(default)]
    pub model_requested: String,
    #[serde(default)]
    pub model_served: String,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default = "default_status_200")]
    pub status_code: i64,
    #[serde(default)]
    pub input_tokens: i64,
    #[serde(default)]
    pub output_tokens: i64,
    #[serde(default)]
    pub cached_tokens: i64,
    #[serde(default)]
    pub reasoning_tokens: i64,
    #[serde(default)]
    pub cost_nano_usd: i64,
    #[serde(default)]
    pub saved_cost_nano_usd: i64,
    #[serde(default)]
    pub ttft_ms: Option<i64>,
    #[serde(default)]
    pub total_ms: i64,
    #[serde(default = "default_cache_miss")]
    pub cache_status: String,
    #[serde(default)]
    pub failover_count: i64,
    #[serde(default = "default_guardrail_allow")]
    pub guardrail_action: String,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

fn default_endpoint_kind() -> String {
    "chat_completions".to_owned()
}
fn default_status_200() -> i64 {
    200
}
fn default_cache_miss() -> String {
    "miss".to_owned()
}
fn default_guardrail_allow() -> String {
    "allow".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiUsageEventRecord {
    pub id: String,
    pub ts: String,
    pub ts_epoch: i64,
    pub org_id: String,
    pub cluster_id: String,
    pub trace_id: String,
    pub request_id: String,
    pub team_id: String,
    pub key_id: String,
    pub end_user: String,
    pub endpoint_kind: String,
    pub model_requested: String,
    pub model_served: String,
    pub provider_id: String,
    pub status_code: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost_nano_usd: i64,
    pub saved_cost_nano_usd: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<i64>,
    pub total_ms: i64,
    pub cache_status: String,
    pub failover_count: i64,
    pub guardrail_action: String,
    pub tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct FinopsFilter {
    pub org_id: String,
    pub from_epoch: Option<i64>,
    pub to_epoch: Option<i64>,
    pub from_ts: Option<String>,
    pub to_ts: Option<String>,
    pub cluster_id: Option<String>,
    pub team_id: Option<String>,
    pub key_id: Option<String>,
    pub model_served: Option<String>,
    pub provider_id: Option<String>,
    pub tag_key: Option<String>,
    pub tag_value: Option<String>,
    /// When set for `Developer` scope without explicit team/key filter, restricts to `team_id == dev_team_id OR key_id IN dev_key_ids`.
    pub developer_team_id: Option<String>,
    pub developer_key_ids: Option<Vec<String>>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FinopsSummary {
    pub org_id: String,
    pub total_requests: i64,
    pub error_count: i64,
    pub cache_hits: i64,
    pub cache_hit_rate: f64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub cost_nano_usd: i64,
    pub saved_cost_nano_usd: i64,
    pub cost_usd: f64,
    pub saved_cost_usd: f64,
    pub avg_latency_ms: f64,
    pub projected_monthly_cost_nano_usd: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FinopsTimeseriesBucket {
    pub bucket_ts: String,
    pub request_count: i64,
    pub error_count: i64,
    pub cache_hits: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub cost_nano_usd: i64,
    pub saved_cost_nano_usd: i64,
    pub cost_usd: f64,
    pub saved_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FinopsBreakdownRow {
    pub key: String,
    pub request_count: i64,
    pub error_count: i64,
    pub cache_hits: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub cost_nano_usd: i64,
    pub saved_cost_nano_usd: i64,
    pub cost_usd: f64,
    pub saved_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FinopsExportJson {
    pub summary: FinopsSummary,
    pub breakdown: Vec<FinopsBreakdownRow>,
    pub events: Vec<AiUsageEventRecord>,
}

// =============================================================================
// Typed AI Studio, Guardrails Sandbox & Playground DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiProviderDto {
    pub slug: String,
    pub config: serde_json::Value,
    pub etag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_resource_kind: Option<TopologyResourceKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_resource_slug: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiModelAliasDto {
    pub slug: String,
    pub config: serde_json::Value,
    pub etag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiModelsListResponse {
    pub models: Vec<AiModelAliasDto>,
    pub rules: Vec<serde_json::Value>,
    pub default_targets: Vec<serde_json::Value>,
    pub exposed_models: Vec<String>,
    pub etag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiStudioPluginResponse {
    pub configured: bool,
    pub plugin: String,
    pub config: serde_json::Value,
    pub etag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_resource_kind: Option<TopologyResourceKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_resource_slug: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct GuardrailTestRequest {
    #[serde(default)]
    pub config: Option<serde_json::Value>,
    #[serde(default = "default_guardrail_stage")]
    pub stage: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub payload: Option<serde_json::Value>,
    #[serde(default)]
    pub model: Option<String>,
}

fn default_guardrail_stage() -> String {
    "pre_request".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GuardrailTestResponse {
    pub effective_action: String,
    pub blocked: bool,
    pub redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_payload: Option<serde_json::Value>,
    pub findings: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_message: Option<String>,
    pub external_callouts_skipped: bool,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PlaygroundTargetInput {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default)]
    pub virtual_key: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PlaygroundRunRequest {
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default = "default_playground_endpoint")]
    pub endpoint: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub messages: Vec<serde_json::Value>,
    #[serde(default)]
    pub input: Option<serde_json::Value>,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    #[serde(default)]
    pub virtual_key: Option<String>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<u64>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub targets: Vec<PlaygroundTargetInput>,
}

fn default_playground_endpoint() -> String {
    "chat_completions".to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PlaygroundExecutionInspector {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_strategy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_similarity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardrail_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardrail_rules: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_limit_usd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_spent_usd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_remaining_usd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    pub total_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_per_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_nano_usd: Option<u64>,
    pub shunt_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PlaygroundSingleResult {
    pub label: String,
    pub target_url: String,
    pub status: u16,
    pub body: serde_json::Value,
    pub inspector: PlaygroundExecutionInspector,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PlaygroundRunResponse {
    pub status: u16,
    pub body: serde_json::Value,
    pub inspector: PlaygroundExecutionInspector,
    pub runs: Vec<PlaygroundSingleResult>,
}

// =============================================================================
// RFC 0026: MCP Governance, Catalog, Agent ACLs, Approvals & Kill-Switch
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpRiskLevel {
    ReadOnly,
    Write,
    Destructive,
}

impl McpRiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "read_only" | "readonly" => Some(Self::ReadOnly),
            "write" => Some(Self::Write),
            "destructive" => Some(Self::Destructive),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpCatalogItemKind {
    Tool,
    Resource,
    Prompt,
}

impl McpCatalogItemKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tool => "tool",
            Self::Resource => "resource",
            Self::Prompt => "prompt",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tool" => Some(Self::Tool),
            "resource" => Some(Self::Resource),
            "prompt" => Some(Self::Prompt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpServerDto {
    pub slug: String,
    pub config: serde_json::Value,
    pub etag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_resource_kind: Option<TopologyResourceKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_resource_slug: Option<String>,
    pub discovered_tool_count: usize,
    pub discovered_resource_count: usize,
    pub discovered_prompt_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpCatalogEntry {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    pub server_name: String,
    pub item_kind: String,
    pub item_name: String,
    pub namespaced_name: String,
    pub description: String,
    pub schema: serde_json::Value,
    pub risk_level: String,
    pub risk_source: String,
    #[serde(default)]
    pub ungoverned: bool,
    pub etag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reported_by_node_id: Option<String>,
    pub last_catalog_hash: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpCatalogReportServer {
    pub server: String,
    #[serde(default)]
    pub tools: Vec<serde_json::Value>,
    #[serde(default)]
    pub resources: Vec<serde_json::Value>,
    #[serde(default)]
    pub prompts: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpCatalogReportRequest {
    pub catalog_hash: String,
    #[serde(default)]
    pub servers: Vec<McpCatalogReportServer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpCatalogReportResponse {
    pub deduplicated: bool,
    pub updated_entries: usize,
    pub catalog_hash: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateMcpCatalogRiskInput {
    pub risk_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpAgentAcl {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    pub agent_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_slug: Option<String>,
    pub auth_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_prefix: Option<String>,
    pub auth_config: serde_json::Value,
    pub enabled: bool,
    pub allowed_servers: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub denied_tools: Vec<String>,
    pub hidden_tools: Vec<String>,
    pub allowed_resources: Vec<String>,
    pub allowed_prompts: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub require_approval_tools: Vec<serde_json::Value>,
    pub tool_arg_rules: BTreeMap<String, serde_json::Value>,
    pub rate_limits: serde_json::Value,
    pub metadata: BTreeMap<String, String>,
    pub etag: String,
    pub updated_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpsertMcpAgentInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub auth_kind: Option<String>,
    #[serde(default)]
    pub auth_config: Option<serde_json::Value>,
    #[serde(default)]
    pub mint_api_key: Option<bool>,
    #[serde(default)]
    pub rotate_api_key: Option<bool>,
    #[serde(default)]
    pub key_hashes: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allowed_servers: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub denied_tools: Option<Vec<String>>,
    #[serde(default)]
    pub hidden_tools: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_resources: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_prompts: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default)]
    pub require_approval_tools: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub tool_arg_rules: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub rate_limits: Option<serde_json::Value>,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpAgentMutationResult {
    pub agent: McpAgentAcl,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_key: Option<String>,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct McpPolicyTestRequest {
    #[serde(default)]
    pub agent_id: Option<String>,
    pub tool: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default = "default_true_vk")]
    pub include_active_kill_switches: bool,
    #[serde(default)]
    pub guardrails_config_override: Option<serde_json::Value>,
    #[serde(default)]
    pub agent_acl_override: Option<UpsertMcpAgentInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpPolicyFindingDto {
    pub direction: String,
    pub detector: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpPolicyTestResponse {
    pub decision: String,
    pub hidden_from_tools_list: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub findings: Vec<McpPolicyFindingDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_arguments: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpApprovalRecord {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    pub principal_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub canonical_args_sha256: String,
    pub arguments_redacted: serde_json::Value,
    pub mode: String,
    pub wait_timeout_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub approver_roles: Vec<String>,
    pub allow_session_grant: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_epoch: Option<u64>,
    pub max_uses: u64,
    pub uses_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_by_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_by_node_id: Option<String>,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateMcpApprovalRpcInput {
    pub principal_id: String,
    #[serde(default)]
    pub server: Option<String>,
    pub tool: String,
    pub canonical_args_sha256: String,
    #[serde(default)]
    pub arguments_redacted: serde_json::Value,
    #[serde(default = "default_approval_mode")]
    pub mode: String,
    #[serde(default = "default_approval_wait_secs")]
    pub wait_timeout_secs: u64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub approver_roles: Vec<String>,
    #[serde(default)]
    pub allow_session_grant: bool,
}

fn default_approval_mode() -> String {
    "async".to_owned()
}

fn default_approval_wait_secs() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpApprovalRpcResponse {
    pub id: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct McpApprovalDecisionInput {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub rationale: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpApprovalDecisionResult {
    pub approval: McpApprovalRecord,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpApprovalConsumeResponse {
    pub consumed: bool,
    pub id: String,
    pub uses_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpKillSwitchRecord {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    pub scope: String,
    pub target: String,
    pub reason: String,
    pub created_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_epoch: Option<u64>,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifted_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifted_at: Option<String>,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateMcpKillSwitchInput {
    pub scope: String,
    pub target: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<serde_json::Value>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub incident_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpKillSwitchMutationResult {
    pub rule: McpKillSwitchRecord,
    #[serde(flatten)]
    pub convergence: ConvergenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpIncidentRecord {
    pub id: String,
    pub org_id: String,
    pub cluster_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub kind: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub detail: String,
    pub metadata: serde_json::Value,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kill_switch_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    pub etag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct RecordMcpIncidentInput {
    #[serde(default)]
    pub node_id: Option<String>,
    pub kind: String,
    #[serde(default = "default_incident_severity")]
    pub severity: String,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

fn default_incident_severity() -> String {
    "high".to_owned()
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct ResolveMcpIncidentInput {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub kill_switch_id: Option<String>,
}

// =============================================================================
// RFC 0027: Observability, Trace Explorer, Security Audit & Golden-Signal Metrics
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct TraceHookSpanDto {
    pub plugin: String,
    pub hook: String,
    pub duration_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunks: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
pub struct TraceSpanEventDto {
    pub time_unix_nano: u64,
    pub name: String,
    pub attributes: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TraceRecordDto {
    pub id: String,
    pub cluster_id: String,
    pub org_id: String,
    pub node_id: String,
    pub trace_id: String,
    pub span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub span_name: String,
    pub span_kind: i64,
    pub ts: String,
    pub ts_epoch: i64,
    pub start_time_ns: i64,
    pub end_time_ns: i64,
    pub pillar: String,
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_endpoint: Option<String>,
    pub status_code: i64,
    pub duration_us: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfb_us: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardrail_action: Option<String>,
    pub guardrail_triggered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_status: Option<String>,
    pub cost_nano_usd: i64,
    pub saved_cost_nano_usd: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_mask: Option<String>,
    pub hooks: Vec<TraceHookSpanDto>,
    pub attributes: serde_json::Value,
    pub events: Vec<TraceSpanEventDto>,
    pub status_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TraceSearchFilter {
    pub cluster_id: String,
    pub pillar: Option<String>,
    pub status_min: Option<i64>,
    pub status_max: Option<i64>,
    pub status_code: Option<i64>,
    pub min_duration_us: Option<i64>,
    pub key_id: Option<String>,
    pub team_id: Option<String>,
    pub model: Option<String>,
    pub provider_id: Option<String>,
    pub mcp_server: Option<String>,
    pub mcp_tool: Option<String>,
    pub guardrail_action: Option<String>,
    pub guardrail_triggered: Option<bool>,
    pub cache_status: Option<String>,
    pub trace_id: Option<String>,
    pub session_id: Option<String>,
    pub request_id: Option<String>,
    pub node_id: Option<String>,
    pub route_id: Option<String>,
    pub from_epoch: Option<i64>,
    pub to_epoch: Option<i64>,
    /// When set for `Developer` scope, restricts to `team_id IN dev_team_ids OR key_id IN dev_key_ids`.
    pub developer_team_ids: Option<Vec<String>>,
    pub developer_key_ids: Option<Vec<String>>,
    pub limit: i64,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TraceSearchPage {
    pub items: Vec<TraceRecordDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TraceSessionTotalsDto {
    pub total_spans: usize,
    pub trace_duration_us: i64,
    pub session_wall_clock_us: i64,
    pub llm_turns: usize,
    pub mcp_tool_calls: usize,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub total_cost_nano_usd: i64,
    pub total_saved_cost_nano_usd: i64,
    pub guardrail_interventions: usize,
    pub approval_interventions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TraceCorrelationResponse {
    pub trace_id: String,
    pub session_ids: Vec<String>,
    pub spans: Vec<TraceRecordDto>,
    pub session_spans: Vec<TraceRecordDto>,
    pub ai_usage_events: Vec<AiUsageEventRecord>,
    pub security_audit_events: Vec<SecurityAuditEventRecord>,
    pub mcp_approvals: Vec<McpApprovalRecord>,
    pub session_totals: TraceSessionTotalsDto,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SecurityAuditEventRecord {
    pub id: String,
    pub cluster_id: String,
    pub org_id: String,
    pub node_id: String,
    pub ts: String,
    pub ts_epoch: i64,
    pub source: String,
    pub pillar: String,
    pub category: String,
    pub severity: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    pub status_code: i64,
    pub redactions_applied: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    pub detail: String,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Default)]
pub struct SecurityAuditFilter {
    /// Allowed `(org_id, cluster_id)` scopes derived from RBAC bindings (`None` = unrestricted SuperAdmin).
    pub allowed_scopes: Option<Vec<(Option<String>, Option<String>)>>,
    pub org_id: Option<String>,
    pub cluster_id: Option<String>,
    pub pillar: Option<String>,
    pub category: Option<String>,
    pub severity: Option<String>,
    pub principal_id: Option<String>,
    pub trace_id: Option<String>,
    pub session_id: Option<String>,
    pub search: Option<String>,
    pub from_epoch: Option<i64>,
    pub to_epoch: Option<i64>,
    pub limit: i64,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SecurityAuditPage {
    pub items: Vec<SecurityAuditEventRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MetricsFilter {
    pub cluster_id: String,
    pub window: String,
    pub from_epoch: i64,
    pub to_epoch: i64,
    pub route_id: Option<String>,
    pub model: Option<String>,
    pub provider_id: Option<String>,
    pub mcp_server: Option<String>,
    pub mcp_tool: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SlowRouteDto {
    pub route_id: String,
    pub request_count: i64,
    pub avg_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub max_latency_ms: f64,
    pub error_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HttpGoldenSignalsDto {
    pub total_requests: i64,
    pub rps: f64,
    pub error_4xx_count: i64,
    pub error_5xx_count: i64,
    pub error_rate: f64,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub avg_ttfb_ms: f64,
    pub top_slow_routes: Vec<SlowRouteDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AiGoldenSignalsDto {
    pub total_requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub tokens_per_sec: f64,
    pub ttft_p95_ms: f64,
    pub failover_count: i64,
    pub failover_rate: f64,
    pub cache_hits: i64,
    pub cache_hit_rate: f64,
    pub cost_nano_usd: i64,
    pub saved_cost_nano_usd: i64,
    pub cost_usd: f64,
    pub saved_cost_usd: f64,
    pub guardrail_blocks: i64,
    pub guardrail_redactions: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct McpGoldenSignalsDto {
    pub total_requests: i64,
    pub tool_calls: i64,
    pub tool_calls_rps: f64,
    pub tool_errors: i64,
    pub tool_error_rate: f64,
    pub pending_approvals: i64,
    pub approved_approvals: i64,
    pub denied_approvals: i64,
    pub loop_breaker_trips: i64,
    pub active_kill_switches: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MetricsSummaryDto {
    pub cluster_id: String,
    pub window: String,
    pub from: String,
    pub to: String,
    pub window_secs: i64,
    pub http: HttpGoldenSignalsDto,
    pub ai: AiGoldenSignalsDto,
    pub mcp: McpGoldenSignalsDto,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MetricsTimeseriesPointDto {
    pub bucket_ts: String,
    pub bucket_epoch: i64,
    pub http_requests: i64,
    pub http_4xx: i64,
    pub http_5xx: i64,
    pub http_p50_ms: f64,
    pub http_p95_ms: f64,
    pub http_p99_ms: f64,
    pub avg_ttfb_ms: f64,
    pub ai_requests: i64,
    pub ai_input_tokens: i64,
    pub ai_output_tokens: i64,
    pub ai_cached_tokens: i64,
    pub ai_cost_nano_usd: i64,
    pub ai_saved_cost_nano_usd: i64,
    pub ai_cache_hits: i64,
    pub ai_failovers: i64,
    pub mcp_tool_calls: i64,
    pub mcp_tool_errors: i64,
    pub guardrail_blocks: i64,
    pub guardrail_redactions: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MetricsTimeseriesResponse {
    pub cluster_id: String,
    pub window: String,
    pub granularity: String,
    pub from: String,
    pub to: String,
    pub points: Vec<MetricsTimeseriesPointDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryRetentionConfig {
    pub trace_retention_days: u64,
    pub trace_max_rows: u64,
    pub audit_retention_days: u64,
    pub rollup_1m_retention_days: u64,
    pub batch_size: u64,
    pub max_batches_per_tick: usize,
}

impl Default for TelemetryRetentionConfig {
    fn default() -> Self {
        Self {
            trace_retention_days: 7,
            trace_max_rows: 500_000,
            audit_retention_days: 90,
            rollup_1m_retention_days: 7,
            batch_size: 500,
            max_batches_per_tick: 20,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompactionReport {
    pub deleted_traces_ttl: u64,
    pub deleted_traces_cap: u64,
    pub deleted_security_audit: u64,
    pub deleted_rollups_1m: u64,
}
