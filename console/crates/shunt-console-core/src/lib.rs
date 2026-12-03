//! Core domain models, SQLite/PostgreSQL storage, envelope-encrypted Secrets Vault,
//! RBAC, OIDC, hash-chained Admin Audit Log, and `ConsoleCompiler` for `shunt-console`.

pub mod compiler;
pub mod crypto;
pub mod db;
pub mod db_finops;
pub mod db_mcp;
pub mod db_telemetry;
pub mod diff;
pub mod error;
pub mod models;
pub mod rbac;
pub mod telemetry_compactor;
pub mod vault;
pub mod x509;

pub use compiler::{
    CompiledTopology, ConsoleCompiler, build_validation_registry, inject_ai_sync_defaults_in_value,
    inject_mcp_sync_defaults_in_value, inject_telemetry_defaults_in_value,
    prepare_config_for_simulation, resolve_target_revision, selector_matches_labels,
    toml_may_need_ai_sync_defaults, toml_may_need_mcp_sync_defaults,
    toml_may_need_telemetry_defaults,
};
pub use crypto::{
    compute_etag, constant_time_eq, generate_secret_token, hash_password, new_id, sha256_hex,
    sha256_prefixed, validate_slug, verify_password,
};
pub use db::{
    AuthenticatedPrincipal, ConsoleStore, ConsoleStoreConfig, CreateApiTokenInput,
    CreateBootstrapTokenInput, CreateClusterInput, CreateOidcProviderInput, CreateOrgInput,
    CreateUserInput, DbKind, InitialBootstrapInput, InitialBootstrapResult, PublishRevisionInput,
    UpdateClusterInput, UpsertResourceInput, UpsertSecretInput, compute_routes_collection_etag,
};
pub use db_finops::{enforce_team_key_ceilings, is_pattern_covered};
pub use db_telemetry::{
    AiAuditRecordInput, AuditIngestEnvelope, LATENCY_HIST_BOUNDS_US, McpAuditEventInput,
    OtlpExportTraceRequest, TTFT_HIST_BOUNDS_MS, TelemetryStore, normalize_guardrail_action,
    quantile_from_hist,
};
pub use diff::{
    compute_structured_diff, redact_inline_secrets_preserving_refs, redact_resource_spec,
    unified_toml_diff,
};
pub use error::{ConsoleError, DiagnosticItem};
pub use models::{
    AdminAuditEntry, AiBudgetMutationResult, AiBudgetRecord, AiGoldenSignalsDto, AiModelAliasDto,
    AiModelsListResponse, AiPricingMutationResult, AiPricingOverride, AiProviderDto,
    AiStudioPluginResponse, AiUsageEventInput, AiUsageEventRecord, AiVirtualKey, ApiTokenMeta,
    AuditActor, AuditChainVerification, BootstrapTokenMeta, BulkUpsertPricingInput,
    CatalogPricingEntry, Cluster, ClusterBusEvent, CompactionReport, ControlEvent,
    ControlStateItem, ConvergenceStatus, CreateMcpApprovalRpcInput, CreateMcpKillSwitchInput,
    CreateVirtualKeyInput, CreatedApiToken, CreatedBootstrapToken, CreatedVirtualKey,
    DiffChangeKind, DiffSummary, ExtractedSecretRef, FinopsBreakdownRow, FinopsExportJson,
    FinopsFilter, FinopsSummary, FinopsTimeseriesBucket, GuardrailTestRequest,
    GuardrailTestResponse, HttpGoldenSignalsDto, ImportPricingInput, ImportPricingResult,
    ImportTomlInput, ImportTomlResult, McpAgentAcl, McpAgentMutationResult,
    McpApprovalConsumeResponse, McpApprovalDecisionInput, McpApprovalDecisionResult,
    McpApprovalRecord, McpApprovalRpcResponse, McpCatalogEntry, McpCatalogItemKind,
    McpCatalogReportRequest, McpCatalogReportResponse, McpCatalogReportServer, McpGoldenSignalsDto,
    McpIncidentRecord, McpKillSwitchMutationResult, McpKillSwitchRecord, McpPolicyFindingDto,
    McpPolicyTestRequest, McpPolicyTestResponse, McpRiskLevel, McpServerDto, MetricsFilter,
    MetricsSummaryDto, MetricsTimeseriesPointDto, MetricsTimeseriesResponse, NamespaceStateSummary,
    NodeRecord, NodeStatus, OidcProviderRecord, Organization, PlaygroundExecutionInspector,
    PlaygroundRunRequest, PlaygroundRunResponse, PlaygroundSingleResult, PlaygroundTargetInput,
    PricingCatalogResponse, PublicOidcProvider, RecordMcpIncidentInput, ResolveMcpIncidentInput,
    ResourceDiffItem, RevisionDiffResult, RevokeVirtualKeyResult, RotateVirtualKeyInput,
    RotateVirtualKeyResult, SecretDeliveryMode, SecretMeta, SecretScopeType,
    SecurityAuditEventRecord, SecurityAuditFilter, SecurityAuditPage, SimulateClusterInput,
    SimulateOutputDto, SimulateShadowWarningDto, SimulatedPluginStepDto, SlowRouteDto,
    StructuredDiff, SystemStatus, Team, TelemetryRetentionConfig, TopologyResource,
    TopologyResourceKind, TopologyRevision, TraceCorrelationResponse, TraceHookSpanDto,
    TraceRecordDto, TraceSearchFilter, TraceSearchPage, TraceSessionTotalsDto, TraceSpanEventDto,
    UpdateMcpCatalogRiskInput, UpdateVirtualKeyInput, UpsertAiBudgetInput, UpsertMcpAgentInput,
    UpsertTeamInput, UserSummary, ValidateDraftResult,
};
pub use rbac::{Permission, Role, RoleBinding, authorize, role_allows};
pub use shunt_ai;
pub use shunt_mcp;
pub use vault::{BundleSigner, EncryptedEnvelope, SecretsVault};
pub use x509::{X509CertMetadata, parse_pem_x509_metadata, refresh_x509_metadata};
