export type Role =
  | 'super_admin'
  | 'cluster_operator'
  | 'org_admin'
  | 'team_lead'
  | 'developer'
  | 'auditor';

export interface PublicOidcProvider {
  slug: string;
  display_name: string;
  org_slug: string;
}

export interface SystemStatus {
  initialized: boolean;
  version: string;
  db_kind: string;
  public_key_b64: string;
  ephemeral_dev_key: boolean;
  oidc_providers: PublicOidcProvider[];
}

export interface UserSummary {
  id: string;
  email: string;
  display_name: string;
  auth_provider: string;
  active: boolean;
  created_at: string;
}

export interface RoleBinding {
  id: string;
  user_id: string;
  org_id?: string | null;
  cluster_id?: string | null;
  team_id?: string | null;
  role: Role;
  created_at: string;
}

export type TeamBudgetWindow = 'hourly' | 'daily' | 'monthly';

export interface Team {
  id: string;
  org_id: string;
  slug: string;
  name: string;
  budget_usd?: number | null;
  soft_limit_usd?: number | null;
  budget_window: TeamBudgetWindow | string;
  max_key_budget_usd?: number | null;
  allowed_models: string[];
  allowed_providers: string[];
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface UpsertTeamInput {
  name: string;
  budget_usd?: number | null;
  soft_limit_usd?: number | null;
  budget_window?: TeamBudgetWindow | null;
  max_key_budget_usd?: number | null;
  allowed_models?: string[] | null;
  allowed_providers?: string[] | null;
}

export interface MeResponse {
  actor_type: string;
  actor_id: string;
  user?: UserSummary;
  bindings: RoleBinding[];
  roles_catalog: { role: Role; description: string }[];
}

export interface Organization {
  id: string;
  slug: string;
  name: string;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface Cluster {
  id: string;
  org_id: string;
  slug: string;
  name: string;
  description: string;
  environment: string;
  ring_assignments: Record<string, number>;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface UpdateClusterInput {
  name?: string;
  description?: string;
  environment?: string;
}

export type NodeStatus = 'synced' | 'converging' | 'drifted' | 'lagging' | 'offline';

export interface NodeRuntimeEndpointHealth {
  url: string;
  weight: number;
  healthy: boolean;
  active_healthy: boolean;
  passive_healthy: boolean;
  passive_failures: number;
  last_probe_latency_us: number;
}

export interface NodeRuntimeUpstream {
  id: string;
  healthy_endpoints: number;
  total_endpoints: number;
  active_probe_ms?: number | null;
  endpoints?: NodeRuntimeEndpointHealth[];
}

export interface NodeRuntimeAiCooldown {
  scope: string;
  target: string;
  consecutive_failures: number;
  in_cooldown: boolean;
  remaining_ms: number;
}

export interface NodeRuntimeAiLatencyTarget {
  scope: string;
  target: string;
  ewma_latency_ms: number;
  ewma_error_rate: number;
  samples: number;
  age_ms: number;
}

export interface NodeRuntimeAiThroughputTarget {
  scope: string;
  target: string;
  ewma_tps: number;
  ewma_error_rate: number;
  samples: number;
  age_ms: number;
}

export interface NodeRuntimeAiHeadroomTarget {
  scope: string;
  target: string;
  local_requests: number;
  local_tokens: number;
  header_rpm_remaining?: number | null;
  header_tpm_remaining?: number | null;
}

export interface NodeRuntimeAiCache {
  scope: string;
  entries: number;
  total_bytes: number;
}

export interface NodeRuntimeAiModelBreakdown {
  provider: string;
  model: string;
  requests: number;
  error_requests: number;
  prompt_tokens: number;
  completion_tokens: number;
  cost_usd: number;
  avg_ttft_ms?: number | null;
  avg_duration_ms?: number | null;
}

export interface NodeRuntimeAiKeyPool {
  scope: string;
  provider: string;
  total_keys: number;
  healthy_keys: number;
  cooled_down_keys: number;
  min_cooldown_remaining_ms: number;
}

export interface NodeRuntimeAiCloudToken {
  scope: string;
  provider: string;
  auth_kind: string;
  cached: boolean;
  expires_in_ms: number;
  refresh_count: number;
  error_count: number;
  last_error?: string | null;
}

export interface NodeRuntimeAiShadowStat {
  scope: string;
  sent: number;
  dropped: number;
  errors: number;
}

export interface NodeRuntimeAiExtension {
  totals?: {
    total_requests: number;
    total_prompt_tokens: number;
    total_completion_tokens: number;
    total_failovers: number;
    total_cost_usd: number;
    total_cache_hits: number;
    total_cache_misses: number;
  };
  models?: NodeRuntimeAiModelBreakdown[];
  cooldowns?: NodeRuntimeAiCooldown[];
  key_pools?: NodeRuntimeAiKeyPool[];
  cloud_tokens?: NodeRuntimeAiCloudToken[];
  latency_targets?: NodeRuntimeAiLatencyTarget[];
  throughput_targets?: NodeRuntimeAiThroughputTarget[];
  headroom_targets?: NodeRuntimeAiHeadroomTarget[];
  caches?: NodeRuntimeAiCache[];
  semantic_caches?: Array<{ scope: string; [key: string]: unknown }>;
  shadow_stats?: NodeRuntimeAiShadowStat[];
  guardrails?: Array<{ scope: string; [key: string]: unknown }>;
  generation_stores?: Array<{ scope: string; [key: string]: unknown }>;
  audit_sinks?: Array<{ scope: string; [key: string]: unknown }>;
  alert_sinks?: Array<{ scope: string; [key: string]: unknown }>;
}

export interface NodeRuntimeMcpExtension {
  metrics?: {
    total_requests: number;
    total_tool_calls: number;
    total_tool_errors: number;
    total_guardrail_triggers: number;
    total_loop_breaks: number;
  };
  sessions?: {
    active_sessions: number;
    upstream_session_links: number;
    active_session_bindings: number;
  };
  catalogs?: {
    cached_catalogs: number;
    cached_items: number;
  };
  guardrails?: Array<{ scope: string; stats: Record<string, unknown> }>;
  rate_limits?: Array<{ scope: string; stats: Record<string, unknown> }>;
}

export interface NodeRuntimeStatus {
  upstreams?: NodeRuntimeUpstream[];
  extensions?: {
    ai?: NodeRuntimeAiExtension;
    mcp?: NodeRuntimeMcpExtension;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface NodeRecord {
  id: string;
  cluster_id: string;
  name: string;
  shunt_version: string;
  labels: Record<string, string>;
  active_revision: number;
  target_revision?: number | null;
  active_digest: string;
  last_reload_error?: string | null;
  synced_seqs: Record<string, number>;
  status: NodeStatus;
  runtime_status: NodeRuntimeStatus;
  last_heartbeat_at: string;
  created_at: string;
}

export interface BootstrapTokenMeta {
  id: string;
  cluster_id: string;
  name: string;
  prefix: string;
  default_labels: Record<string, string>;
  max_uses?: number | null;
  uses_count: number;
  expires_at?: string | null;
  revoked_at?: string | null;
  created_by: string;
  created_at: string;
}

export interface CreatedBootstrapToken {
  token: BootstrapTokenMeta;
  plaintext_token: string;
}

export interface InitialBootstrapResult {
  user: UserSummary;
  organization: Organization;
  cluster: Cluster;
  initial_revision?: TopologyRevision | null;
  bootstrap_token: CreatedBootstrapToken;
  session_token: string;
}

export type TopologyResourceKind =
  | 'server'
  | 'admin'
  | 'state'
  | 'telemetry'
  | 'global_plugin'
  | 'upstream'
  | 'route_group'
  | 'route';

export type TypedResourceEndpoint =
  | 'listeners'
  | 'upstreams'
  | 'route-groups'
  | 'routes'
  | 'global-plugins';

export interface TopologyResource {
  id: string;
  cluster_id: string;
  kind: TopologyResourceKind;
  slug: string;
  sort_order: number;
  version: number;
  etag: string;
  spec: unknown;
  draft_state: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

export interface DiagnosticItem {
  severity: 'error' | 'warning' | 'info' | string;
  rule: string;
  subject?: string | null;
  message: string;
}

export interface ValidateDraftResult {
  valid: boolean;
  errors: number;
  warnings: number;
  infos: number;
  digest: string;
  compiled_toml: string;
  diagnostics: DiagnosticItem[];
  route_count: number;
  upstream_count: number;
}

export interface ImportTomlInput {
  toml: string;
  extract_secrets?: boolean;
  preview_only?: boolean;
}

export interface ExtractedSecretRef {
  path: string;
  slug: string;
  env_or_secret_ref: string;
  created: boolean;
}

export interface ImportTomlResult extends ValidateDraftResult {
  extracted_secrets: ExtractedSecretRef[];
}

export interface TopologyRevision {
  id: string;
  cluster_id: string;
  revision: number;
  digest: string;
  compiled_toml: string;
  verify_report: Record<string, unknown>;
  signature_b64: string;
  ring_assignments: Record<string, number>;
  notes: string;
  published_by: string;
  created_at: string;
}

export type PluginPack = 'core' | 'ai' | 'mcp';

export interface PluginDescriptorDto {
  name: string;
  pack: PluginPack;
  summary: string;
  hook_mask: string[];
  fast_path_sync: boolean;
  config_schema: Record<string, unknown>;
  secret_fields: string[];
  recommended_before: string[];
  recommended_after: string[];
}

export interface SimulateClusterInput {
  target: string;
  method: string;
  host?: string | null;
  path: string;
  headers?: Record<string, string>;
}

export interface SimulatedPluginStepDto {
  layer: 'global' | 'group' | 'route' | string;
  name: string;
  hook_mask: string[];
  fast_path_sync: boolean;
}

export interface SimulateShadowWarningDto {
  code: string;
  message: string;
  route_id?: string | null;
}

export interface SimulateOutputDto {
  matched_route_id: string | null;
  route_group_id: string | null;
  match_kind: 'any' | 'exact' | 'prefix' | 'path_template' | 'path_regex' | string | null;
  captured_path_params: Record<string, string>;
  effective_upstream: string | null;
  compiled_hook_mask: string | null;
  compiled_hook_flags: string[];
  fast_path_eligible: boolean;
  plugin_chain: SimulatedPluginStepDto[];
  shadowing_warnings: SimulateShadowWarningDto[];
}

export type DiffChangeKind = 'added' | 'removed' | 'modified';

export interface ResourceDiffItem {
  kind: TopologyResourceKind;
  slug: string;
  change: DiffChangeKind;
  before?: unknown;
  after?: unknown;
}

export interface DiffSummary {
  added: number;
  removed: number;
  modified: number;
}

export interface StructuredDiff {
  summary: DiffSummary;
  changes: ResourceDiffItem[];
}

export interface RevisionDiffResult {
  revision: string;
  against: string;
  base_digest?: string | null;
  target_digest?: string | null;
  unified_toml_diff: string;
  structured: StructuredDiff;
}

export interface NamespaceStateSummary {
  namespace: string;
  head_seq: number;
  item_count: number;
  converged_nodes: number;
  total_online_nodes: number;
}

export interface ControlStateItem {
  cluster_id: string;
  namespace: string;
  item_key: string;
  seq: number;
  payload: unknown;
  updated_at: string;
}

export interface ControlEvent {
  seq: number;
  cluster_id: string;
  namespace: string;
  item_key: string;
  op: 'upsert' | 'delete' | string;
  payload?: unknown;
  created_at: string;
}

export interface NamespaceStateResponse {
  namespace: string;
  head_seq: number;
  items: ControlStateItem[];
  recent_events: ControlEvent[];
}

export type SecretDeliveryMode = 'vault' | 'env_ref';
export type SecretScopeType = 'org' | 'cluster';

export interface X509CertMetadata {
  subject: string;
  issuer: string;
  san: string[];
  not_before: string;
  not_after: string;
  days_remaining: number;
  fingerprint_sha256: string;
  expiring_soon: boolean;
}

export interface SecretMetaMetadata {
  x509?: X509CertMetadata;
  [key: string]: unknown;
}

export interface SecretMeta {
  id: string;
  org_id: string;
  scope_type: SecretScopeType;
  scope_id: string;
  slug: string;
  description: string;
  delivery_mode: SecretDeliveryMode;
  env_var_name?: string | null;
  key_version: number;
  metadata: SecretMetaMetadata;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface UserWithRoles {
  user: UserSummary;
  bindings: RoleBinding[];
}

export interface ApiTokenMeta {
  id: string;
  org_id: string;
  name: string;
  prefix: string;
  role: Role;
  cluster_id?: string | null;
  created_by: string;
  expires_at?: string | null;
  last_used_at?: string | null;
  revoked_at?: string | null;
  created_at: string;
}

export interface CreatedApiToken {
  token: ApiTokenMeta;
  plaintext_token: string;
}

export interface OidcProviderRecord {
  id: string;
  org_id: string;
  slug: string;
  display_name: string;
  issuer_url: string;
  client_id: string;
  client_secret_ref?: string | null;
  scopes: string;
  group_claim: string;
  role_mappings: Record<string, Role>;
  enabled: boolean;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface AdminAuditEntry {
  seq: number;
  ts: string;
  actor_type: string;
  actor_id: string;
  actor_ip?: string | null;
  org_id?: string | null;
  cluster_id?: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  diff?: unknown;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checked_entries: number;
  first_tampered_seq?: number | null;
  message?: string | null;
}

export type ConnectCommandMode = 'binary' | 'cargo' | 'docker';


// ============================================================================
// Shunt AI Canonical Enums & Config Shapes (RFC 0025)
// ============================================================================

export type BudgetWindow = 'hourly' | 'daily' | 'monthly' | { seconds: number };
export type BudgetScope = 'virtual_key' | 'team' | 'org' | 'end_user' | 'global';
export type BudgetMode = 'hard' | 'soft';

export type RoutingStrategy =
  | 'priority'
  | 'weighted'
  | 'latency'
  | 'cost'
  | 'throughput'
  | 'headroom';

export type UnknownCostPolicy = 'last' | 'free';

export type ProviderDialect =
  | 'openai_compatible'
  | 'anthropic'
  | 'azure_openai'
  | 'gemini'
  | 'bedrock';

export type ProviderPreset =
  | 'openai'
  | 'anthropic'
  | 'gemini'
  | 'azure_openai'
  | 'bedrock'
  | 'groq'
  | 'deepseek'
  | 'fireworks'
  | 'together'
  | 'mistral'
  | 'cohere'
  | 'jina'
  | 'voyage'
  | 'xai'
  | 'openrouter'
  | 'ollama'
  | 'vllm';

export type AiCapability =
  | 'chat'
  | 'streaming'
  | 'tools'
  | 'vision'
  | 'json_schema'
  | 'reasoning'
  | 'embeddings'
  | 'completions'
  | 'rerank'
  | 'moderations'
  | 'images'
  | 'audio'
  | 'realtime'
  | 'files'
  | 'batches';

// NOTE: In ai-cache.endpoints JSON, OpenAiResponses serializes as 'open_ai_responses'
export type AiEndpointKind =
  | 'chat_completions'
  | 'anthropic_messages'
  | 'anthropic_count_tokens'
  | 'open_ai_responses'
  | 'embeddings'
  | 'completions'
  | 'rerank'
  | 'moderations'
  | 'images_generations'
  | 'images_edits'
  | 'images_variations'
  | 'audio_speech'
  | 'audio_transcriptions'
  | 'audio_translations'
  | 'realtime'
  | 'files'
  | 'batches'
  | 'models_list'
  | 'model_retrieve'
  | 'generation_retrieve';

export type AwsIamMode = 'auto' | 'env' | 'imds' | 'ecs' | 'web_identity';
export type GcpIamMode = 'auto' | 'metadata' | 'service_account' | 'authorized_user';
export type AzureAdMode = 'auto' | 'managed_identity' | 'client_credentials' | 'workload_identity';

export type ProviderAuthConfig =
  | { type: 'none' }
  | { type: 'bearer'; api_key?: string | null; api_keys?: string[] }
  | { type: 'header'; header: string; api_key?: string | null; api_keys?: string[]; prefix?: string | null }
  | {
      type: 'aws_sigv4';
      access_key_id: string;
      secret_access_key: string;
      session_token?: string | null;
      service?: string | null;
    }
  | {
      type: 'client_passthrough';
      source_header?: string | null;
      header?: string | null;
      prefix?: string | null;
    }
  | {
      type: 'aws_iam';
      mode?: AwsIamMode;
      service?: string | null;
      role_arn?: string | null;
      role_session_name?: string | null;
      external_id?: string | null;
      session_duration_secs?: number | null;
      web_identity_token_file?: string | null;
      imds_endpoint?: string | null;
      ecs_credentials_uri?: string | null;
      ecs_auth_token?: string | null;
      sts_endpoint?: string | null;
      refresh_margin_secs?: number;
      max_cache_ttl_secs?: number | null;
      timeout_ms?: number;
    }
  | {
      type: 'gcp_iam';
      mode?: GcpIamMode;
      credentials_file?: string | null;
      credentials_json?: string | null;
      scopes?: string[];
      metadata_endpoint?: string | null;
      token_uri?: string | null;
      service_account_email?: string | null;
      refresh_margin_secs?: number;
      max_cache_ttl_secs?: number | null;
      timeout_ms?: number;
    }
  | {
      type: 'azure_ad';
      mode?: AzureAdMode;
      tenant_id?: string | null;
      client_id?: string | null;
      client_secret?: string | null;
      federated_token_file?: string | null;
      scope?: string;
      resource?: string | null;
      authority_host?: string | null;
      imds_endpoint?: string | null;
      refresh_margin_secs?: number;
      max_cache_ttl_secs?: number | null;
      timeout_ms?: number;
    };

export type DropParamsConfig = boolean | string[];

export interface ProviderInstanceConfig {
  preset?: ProviderPreset | null;
  dialect?: ProviderDialect | null;
  auth?: ProviderAuthConfig;
  api_key?: string | null;
  api_keys?: string[];
  key_cooldown_ms?: number;
  key_rotate_statuses?: number[];
  chat_path?: string | null;
  embeddings_path?: string | null;
  responses_path?: string | null;
  completions_path?: string | null;
  rerank_path?: string | null;
  moderations_path?: string | null;
  images_base_path?: string | null;
  audio_base_path?: string | null;
  realtime_path?: string | null;
  files_path?: string | null;
  batches_path?: string | null;
  include_stream_usage?: boolean | null;
  organization?: string | null;
  project?: string | null;
  anthropic_version?: string | null;
  default_max_tokens?: number | null;
  api_version?: string | null;
  vertex_project?: string | null;
  vertex_location?: string | null;
  region?: string | null;
  drop_params?: DropParamsConfig;
  default_params?: Record<string, unknown>;
  override_params?: Record<string, unknown>;
  extra_headers?: Record<string, string>;
}

export interface TargetSpec {
  provider: string;
  upstream: string;
  model?: string | null;
  endpoint_override?: string | null;
  capabilities?: AiCapability[];
  weight?: number;
  default_params?: Record<string, unknown>;
  override_params?: Record<string, unknown>;
  context_window?: number | null;
  max_output_tokens?: number | null;
  zdr?: boolean;
  regions?: string[];
  tags?: string[];
  upstream_rpm?: number | null;
  upstream_tpm?: number | null;
  ttft_timeout_ms?: number | null;
}

export interface ShadowTargetSpec {
  name: string;
  url: string;
  model?: string | null;
  sample_rate?: number;
  timeout_ms?: number;
  max_in_flight?: number;
  headers?: Record<string, string>;
  models?: string[];
}

export type ModelEntryConfig =
  | TargetSpec[]
  | { strategy?: RoutingStrategy | null; targets: TargetSpec[] };

export interface ModelRule {
  pattern: string;
  strategy?: RoutingStrategy | null;
  targets: TargetSpec[];
}

export interface LatencyRoutingConfig {
  ewma_alpha?: number;
  error_penalty_weight?: number;
  min_samples?: number;
  stale_after_ms?: number;
}

export interface ThroughputRoutingConfig {
  ewma_alpha?: number;
  error_penalty_weight?: number;
  min_samples?: number;
  stale_after_ms?: number;
}

export interface ModelPricing {
  input_per_million_usd: number;
  output_per_million_usd?: number;
  cached_input_per_million_usd?: number | null;
  cache_write_per_million_usd?: number | null;
  long_context_threshold_tokens?: number | null;
  long_context_input_per_million_usd?: number | null;
  long_context_output_per_million_usd?: number | null;
  long_context_cached_input_per_million_usd?: number | null;
  long_context_cache_write_per_million_usd?: number | null;
  max_input_tokens?: number | null;
  max_output_tokens?: number | null;
}

export interface AiModelRouterConfig {
  max_body_bytes?: number;
  auto_max_attempts?: boolean;
  serve_models_endpoint?: boolean;
  serve_count_tokens_endpoint?: boolean;
  strategy?: RoutingStrategy;
  default_strategy?: RoutingStrategy | null;
  include_routing_headers?: boolean;
  latency?: LatencyRoutingConfig;
  throughput?: ThroughputRoutingConfig;
  pricing?: Record<string, ModelPricing>;
  pricing_file?: string | null;
  pricing_sync_namespace?: string | null;
  use_builtin_pricing?: boolean;
  default_pricing?: ModelPricing | null;
  unknown_cost_policy?: UnknownCostPolicy;
  cost_estimated_output_tokens?: number;
  allow_request_routing_overrides?: boolean;
  enforce_context_window?: boolean;
  context_window_safety_margin_tokens?: number;
  end_user_header?: string | null;
  shadow_targets?: ShadowTargetSpec[];
  exposed_models?: string[];
  models?: Record<string, ModelEntryConfig>;
  rules?: ModelRule[];
  default_targets?: TargetSpec[];
  files_targets?: TargetSpec[];
  batches_targets?: TargetSpec[];
}

export type CacheScope = 'virtual_key' | 'team' | 'global';
export type SemanticCacheMode = 'embedding_http' | 'webhook';

export interface SemanticCacheConfig {
  mode?: SemanticCacheMode;
  endpoint: string;
  model?: string | null;
  api_key?: string | null;
  similarity_threshold?: number;
  max_entries?: number;
  timeout_ms?: number;
  fail_closed?: boolean;
}

export interface AiCacheConfig {
  ttl_secs?: number;
  max_entries?: number;
  max_total_bytes?: number;
  max_entry_bytes?: number;
  scope?: CacheScope;
  require_deterministic?: boolean;
  cache_streaming?: boolean;
  singleflight?: boolean;
  singleflight_timeout_ms?: number;
  semantic?: SemanticCacheConfig | null;
  endpoints?: AiEndpointKind[];
}

export type GuardrailDirection = 'request' | 'response' | 'both';
export type GuardrailStage = 'pre_request' | 'post_response' | 'stream';
export type GuardrailAction = 'allow' | 'warn' | 'redact' | 'block';
export type RedactionMode = 'mask' | 'hash' | 'partial';
export type StreamViolationMode = 'redact_and_stop' | 'abort';

// Exact serde(rename_all = "snake_case") detector names ('open_ai_api_key', 'git_hub_token')
export type BuiltinDetector =
  | 'email'
  | 'ssn'
  | 'credit_card'
  | 'phone'
  | 'ip_address'
  | 'aws_access_key'
  | 'open_ai_api_key'
  | 'anthropic_api_key'
  | 'git_hub_token'
  | 'stripe_key'
  | 'slack_token'
  | 'gcp_api_key'
  | 'jwt'
  | 'private_key'
  | 'bearer_token'
  | 'prompt_injection';

export type ExternalGuardrailKind =
  | 'webhook'
  | 'opa'
  | 'presidio'
  | 'lakera'
  | 'bedrock_guardrails'
  | 'llama_guard';

export interface RegexRuleConfig {
  name: string;
  pattern: string;
  direction?: GuardrailDirection;
  action?: GuardrailAction;
  replacement?: string | null;
  message?: string | null;
  status_code?: number | null;
}

export interface KeywordRuleConfig {
  name: string;
  keywords: string[];
  case_sensitive?: boolean;
  whole_word?: boolean;
  direction?: GuardrailDirection;
  action?: GuardrailAction;
  replacement?: string | null;
  message?: string | null;
  status_code?: number | null;
}

export interface PolicyFilterConfig {
  max_prompt_chars?: number | null;
  max_messages?: number | null;
  blocked_roles?: string[];
  skip_roles?: string[];
  allowed_models?: string[];
  skip_models?: string[];
}

export interface ExternalGuardrailConfig {
  name: string;
  kind: ExternalGuardrailKind;
  url?: string | null;
  stages?: GuardrailStage[];
  action?: GuardrailAction;
  timeout_ms?: number;
  fail_open?: boolean;
  headers?: Record<string, string>;
  api_key?: string | null;
  language?: string;
  entities?: string[];
  score_threshold?: number;
  anonymizer_url?: string | null;
  project_id?: string | null;
  guardrail_id?: string | null;
  guardrail_version?: string;
  region?: string | null;
  aws_access_key_id?: string | null;
  aws_secret_access_key?: string | null;
  aws_session_token?: string | null;
  model?: string;
}

export interface AiGuardrailsConfig {
  presets?: Array<'pii' | 'secrets' | 'prompt_injection' | 'all' | string>;
  detectors?: BuiltinDetector[];
  direction?: GuardrailDirection;
  action?: GuardrailAction;
  prompt_injection_action?: GuardrailAction | null;
  redaction_mode?: RedactionMode;
  regex_rules?: RegexRuleConfig[];
  keyword_rules?: KeywordRuleConfig[];
  policy?: PolicyFilterConfig;
  external?: ExternalGuardrailConfig[];
  block_status?: number;
  block_message?: string | null;
  response_block_message?: string | null;
  on_stream_violation?: StreamViolationMode;
  stream_window_chars?: number;
  stream_overlap_chars?: number;
  stream_holdback_chars?: number | null;
  max_response_bytes?: number;
}

// ============================================================================
// RFC 0025 API Request / Response DTOs
// ============================================================================

export interface ConvergenceStatus {
  converged_nodes: number;
  total_online_nodes: number;
  target_seq: number;
}

export interface ModelLimitOverride {
  rpm?: number | null;
  tpm?: number | null;
  max_parallel_requests?: number | null;
  budget_usd?: number | null;
  budget_soft_limit_usd?: number | null;
  budget_window?: BudgetWindow | null;
}

export interface AiVirtualKey {
  id: string;
  org_id: string;
  cluster_id?: string | null;
  team_id?: string | null;
  team_slug?: string | null;
  owner_user_id?: string | null;
  name: string;
  key_prefix: string;
  enabled: boolean;
  expires_at?: string | null;
  in_grace_rotation: boolean;
  grace_expires_at?: string | null;
  allowed_models: string[];
  allowed_providers: string[];
  provider_overrides: Record<string, TargetSpec[]>;
  rpm?: number | null;
  tpm?: number | null;
  max_parallel_requests?: number | null;
  budget_usd?: number | null;
  budget_soft_limit_usd?: number | null;
  budget_window?: BudgetWindow | null;
  model_limits: Record<string, ModelLimitOverride>;
  metadata: Record<string, string>;
  revoked_at?: string | null;
  etag: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CreatedVirtualKey extends ConvergenceStatus {
  key: AiVirtualKey;
  plaintext_key: string;
}

export interface CreateVirtualKeyInput {
  name: string;
  cluster?: string | null;
  team_id?: string | null;
  team?: string | null;
  owner_user_id?: string | null;
  enabled?: boolean;
  expires_at?: number | string | null;
  allowed_models?: string[];
  allowed_providers?: string[];
  provider_overrides?: Record<string, TargetSpec[]>;
  rpm?: number | null;
  tpm?: number | null;
  max_parallel_requests?: number | null;
  budget_usd?: number | null;
  budget_soft_limit_usd?: number | null;
  budget_window?: BudgetWindow | null;
  model_limits?: Record<string, ModelLimitOverride>;
  metadata?: Record<string, string>;
}

export interface UpdateVirtualKeyInput {
  name?: string | null;
  team_id?: string | null;
  team?: string | null;
  enabled?: boolean | null;
  expires_at?: number | string | null;
  allowed_models?: string[] | null;
  allowed_providers?: string[] | null;
  provider_overrides?: Record<string, TargetSpec[]> | null;
  rpm?: number | null;
  tpm?: number | null;
  max_parallel_requests?: number | null;
  budget_usd?: number | null;
  budget_soft_limit_usd?: number | null;
  budget_window?: BudgetWindow | null;
  model_limits?: Record<string, ModelLimitOverride> | null;
  metadata?: Record<string, string> | null;
}

export interface UpdateVirtualKeyResponse extends ConvergenceStatus {
  key: AiVirtualKey;
}

export interface RotateVirtualKeyInput {
  grace_window_secs?: number | null;
}

export interface RotateVirtualKeyResult extends ConvergenceStatus {
  key: AiVirtualKey;
  plaintext_key: string;
  grace_expires_at?: string | null;
}

export interface RevokeVirtualKeyResult extends ConvergenceStatus {
  key: AiVirtualKey;
}

export interface AiBudgetRecord {
  id: string;
  org_id: string;
  cluster_id: string;
  scope_type: 'org' | 'team' | string;
  scope_slug: string;
  item_key: string;
  team_id?: string | null;
  limit_usd: number;
  soft_limit_usd?: number | null;
  budget_window: BudgetWindow;
  mode: BudgetMode | string;
  enabled: boolean;
  etag: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

export interface UpsertAiBudgetInput {
  limit_usd: number;
  soft_limit_usd?: number | null;
  window?: BudgetWindow | null;
  mode?: BudgetMode | null;
  enabled?: boolean;
}

export interface AiBudgetMutationResult extends ConvergenceStatus {
  budget: AiBudgetRecord;
}

export interface AiPricingOverride {
  id: string;
  org_id: string;
  cluster_id: string;
  model_pattern: string;
  pricing: ModelPricing;
  source: 'custom' | 'import' | string;
  etag: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

export interface CatalogPricingEntry {
  model_pattern: string;
  pricing: ModelPricing;
  source: string;
}

export interface PricingCatalogResponse {
  overrides: AiPricingOverride[];
  builtin: CatalogPricingEntry[];
}

export interface BulkUpsertPricingInput {
  entries: Record<string, ModelPricing>;
}

export interface BulkUpsertPricingResponse extends ConvergenceStatus {
  overrides: AiPricingOverride[];
}

export type ImportPricingInput =
  | { json: string }
  | { catalog: Record<string, unknown> }
  | Record<string, unknown>;

export interface ImportPricingResult extends ConvergenceStatus {
  imported_count: number;
  models: string[];
}

export interface AiPricingMutationResult extends ConvergenceStatus {
  pricing: AiPricingOverride;
}

export interface AiUsageEventRecord {
  id: string;
  ts: string;
  ts_epoch: number;
  org_id: string;
  cluster_id: string;
  trace_id: string;
  request_id: string;
  team_id: string;
  key_id: string;
  end_user: string;
  endpoint_kind: string;
  model_requested: string;
  model_served: string;
  provider_id: string;
  status_code: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  reasoning_tokens: number;
  cost_nano_usd: number;
  saved_cost_nano_usd: number;
  ttft_ms?: number | null;
  total_ms: number;
  cache_status: string;
  failover_count: number;
  guardrail_action: string;
  tags: Record<string, string>;
}

export interface FinopsSummary {
  org_id: string;
  total_requests: number;
  error_count: number;
  cache_hits: number;
  cache_hit_rate: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  cost_nano_usd: number;
  saved_cost_nano_usd: number;
  cost_usd: number;
  saved_cost_usd: number;
  avg_latency_ms: number;
  projected_monthly_cost_nano_usd: number;
}

export interface FinopsTimeseriesBucket {
  bucket_ts: string;
  request_count: number;
  error_count: number;
  cache_hits: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  cost_nano_usd: number;
  saved_cost_nano_usd: number;
  cost_usd: number;
  saved_cost_usd: number;
}

export interface FinopsBreakdownRow {
  key: string;
  request_count: number;
  error_count: number;
  cache_hits: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  cost_nano_usd: number;
  saved_cost_nano_usd: number;
  cost_usd: number;
  saved_cost_usd: number;
}

export interface FinopsExportJson {
  summary: FinopsSummary;
  breakdown: FinopsBreakdownRow[];
  events: AiUsageEventRecord[];
}

export interface FinopsQueryParams {
  from?: number | string;
  to?: number | string;
  cluster?: string;
  team_id?: string;
  team?: string;
  key_id?: string;
  model?: string;
  provider?: string;
  tag_key?: string;
  tag_value?: string;
  granularity?: 'hourly' | 'daily';
  group_by?: 'team' | 'key' | 'model' | 'provider' | 'cluster';
  limit?: number;
  offset?: number;
}

export interface StudioTargetQuery {
  route?: string;
  route_group?: string;
}

export interface UpsertAiProviderInput extends ProviderInstanceConfig {
  endpoints?: string[];
  upstream_endpoints?: string[];
  upstream?: string;
  upstream_name?: string;
}

export interface AiProviderDto {
  slug: string;
  config: ProviderInstanceConfig;
  etag: string;
  target_resource_kind?: TopologyResourceKind | null;
  target_resource_slug?: string | null;
}

export interface AiModelAliasDto {
  slug: string;
  config: ModelEntryConfig;
  etag: string;
}

export interface AiModelsListResponse {
  models: AiModelAliasDto[];
  rules: ModelRule[];
  default_targets: TargetSpec[];
  exposed_models: string[];
  etag: string;
}

export interface AiStudioPluginResponse<T = Record<string, unknown>> {
  configured: boolean;
  plugin: string;
  config: T;
  etag: string;
  target_resource_kind?: TopologyResourceKind | null;
  target_resource_slug?: string | null;
}

export interface GuardrailFinding {
  stage: GuardrailStage;
  rule: string;
  category: string;
  action: GuardrailAction;
  count: number;
  external: boolean;
  message?: string | null;
}

export interface GuardrailTestRequest {
  config?: AiGuardrailsConfig | null;
  stage?: GuardrailStage;
  text?: string | null;
  payload?: unknown;
  model?: string | null;
}

export interface GuardrailTestResponse {
  effective_action: GuardrailAction;
  blocked: boolean;
  redacted: boolean;
  redacted_text?: string | null;
  redacted_payload?: unknown;
  findings: GuardrailFinding[];
  block_status?: number | null;
  block_message?: string | null;
  external_callouts_skipped: boolean;
}

export type PlaygroundEndpoint =
  | 'chat_completions'
  | 'responses'
  | 'openai_responses'
  | 'embeddings'
  | 'anthropic_messages'
  | 'messages';

export interface PlaygroundTargetInput {
  label?: string | null;
  model?: string | null;
  provider?: string | null;
  target_url?: string | null;
  virtual_key?: string | null;
  headers?: Record<string, string>;
}

export interface PlaygroundRunRequest {
  target_url?: string | null;
  endpoint?: PlaygroundEndpoint;
  model?: string | null;
  messages?: unknown[];
  input?: unknown;
  body?: unknown;
  virtual_key?: string | null;
  temperature?: number | null;
  max_tokens?: number | null;
  headers?: Record<string, string>;
  targets?: PlaygroundTargetInput[];
}

export interface PlaygroundExecutionInspector {
  provider?: string | null;
  model?: string | null;
  routing_strategy?: string | null;
  attempt?: number | null;
  key_index?: number | null;
  cache_status?: string | null;
  cache_similarity?: number | null;
  guardrail_action?: string | null;
  guardrail_rules?: string | null;
  budget_limit_usd?: string | null;
  budget_spent_usd?: string | null;
  budget_remaining_usd?: string | null;
  budget_warning?: string | null;
  generation_id?: string | null;
  total_ms: number;
  input_tokens?: number | null;
  output_tokens?: number | null;
  cached_tokens?: number | null;
  tokens_per_sec?: number | null;
  cost_nano_usd?: number | null;
  shunt_headers: Record<string, string>;
}

export interface PlaygroundSingleResult {
  label: string;
  target_url: string;
  status: number;
  body: unknown;
  inspector: PlaygroundExecutionInspector;
}

export interface PlaygroundRunResponse {
  status: number;
  body: unknown;
  inspector: PlaygroundExecutionInspector;
  runs: PlaygroundSingleResult[];
}

// ============================================================================
// RFC 0026: MCP Governance, Catalog, Agent ACLs, Approvals & Kill-Switch
// ============================================================================

export type McpRiskLevel = 'read_only' | 'write' | 'destructive';
export type McpCatalogItemKind = 'tool' | 'resource' | 'prompt';

export type McpUpstreamAuth =
  | { type: 'none' }
  | { type: 'bearer'; api_key: string }
  | { type: 'header'; header: string; api_key: string };

export interface McpServerConfig {
  upstream?: string;
  endpoint?: string | null;
  path?: string | null;
  auth?: McpUpstreamAuth;
  resource_prefixes?: string[];
  stateful?: boolean;
  static_tools?: Record<string, unknown>[];
  description?: string | null;
  enabled?: boolean;
  [key: string]: unknown;
}

export interface UpsertMcpServerInput extends McpServerConfig {
  endpoints?: string[];
  upstream_endpoints?: string[];
}

export interface McpServerDto {
  slug: string;
  config: McpServerConfig;
  etag: string;
  target_resource_kind?: TopologyResourceKind | null;
  target_resource_slug?: string | null;
  discovered_tool_count: number;
  discovered_resource_count: number;
  discovered_prompt_count: number;
}

export interface McpCatalogEntry {
  id: string;
  org_id: string;
  cluster_id: string;
  server_name: string;
  item_kind: McpCatalogItemKind | string;
  item_name: string;
  namespaced_name: string;
  description: string;
  schema: Record<string, unknown> | unknown[];
  risk_level: McpRiskLevel | string;
  risk_source: 'auto' | 'manual' | string;
  ungoverned: boolean;
  etag: string;
  last_reported_by_node_id?: string | null;
  last_catalog_hash: string;
  created_at: string;
  updated_at: string;
}

export interface UpdateMcpCatalogRiskInput {
  risk_level: McpRiskLevel;
}

export type McpAuthKind =
  | 'api_key_sha256'
  | 'jwt_subject'
  | 'mtls_cn'
  | 'identity_header';

export type McpApprovalMode = 'async' | 'hold_wait';

export interface McpApprovalRuleSpec {
  tool: string;
  mode?: McpApprovalMode;
  wait_timeout_secs?: number;
  approver_roles?: string[];
  allow_session_grant?: boolean;
}

export type McpApprovalRuleEntry = string | McpApprovalRuleSpec;

export interface McpToolArgRule {
  tool?: string;
  max_arg_bytes?: number | null;
  required_args?: string[];
  forbidden_args?: string[];
  allow_patterns?: Record<string, string>;
  deny_patterns?: Record<string, string>;
}

export interface McpAgentRateLimits {
  rpm?: number | null;
  tool_rpm?: number | null;
  tools_call_rpm?: number | null;
  max_calls_per_session?: number | null;
  max_parallel_calls?: number | null;
}

export interface McpAgentAuthConfig {
  hash_count?: number;
  issuer?: string;
  subject?: string;
  cn?: string;
  san?: string;
  header?: string;
  value?: string;
  [key: string]: unknown;
}

export interface McpAgentAcl {
  id: string;
  org_id: string;
  cluster_id: string;
  agent_id: string;
  name: string;
  team_id?: string | null;
  team_slug?: string | null;
  auth_kind: McpAuthKind | string;
  key_prefix?: string | null;
  auth_config: McpAgentAuthConfig;
  enabled: boolean;
  allowed_servers: string[];
  allowed_tools: string[];
  denied_tools: string[];
  hidden_tools: string[];
  allowed_resources: string[];
  allowed_prompts: string[];
  allowed_methods: string[];
  require_approval_tools: McpApprovalRuleEntry[];
  tool_arg_rules: Record<string, McpToolArgRule>;
  rate_limits: McpAgentRateLimits;
  metadata: Record<string, string>;
  etag: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

export interface UpsertMcpAgentInput {
  name?: string | null;
  team_id?: string | null;
  team?: string | null;
  auth_kind?: McpAuthKind | string | null;
  auth_config?: McpAgentAuthConfig | null;
  mint_api_key?: boolean | null;
  rotate_api_key?: boolean | null;
  key_hashes?: string[] | null;
  enabled?: boolean | null;
  allowed_servers?: string[] | null;
  allowed_tools?: string[] | null;
  denied_tools?: string[] | null;
  hidden_tools?: string[] | null;
  allowed_resources?: string[] | null;
  allowed_prompts?: string[] | null;
  allowed_methods?: string[] | null;
  require_approval_tools?: McpApprovalRuleEntry[] | null;
  tool_arg_rules?: Record<string, McpToolArgRule> | null;
  rate_limits?: McpAgentRateLimits | null;
  metadata?: Record<string, string> | null;
}

export interface McpAgentMutationResult extends ConvergenceStatus {
  agent: McpAgentAcl;
  plaintext_key?: string | null;
}

export interface McpPolicyTestRequest {
  agent_id?: string | null;
  tool: string;
  arguments?: Record<string, unknown>;
  session_id?: string | null;
  include_active_kill_switches?: boolean;
  guardrails_config_override?: Record<string, unknown> | null;
  agent_acl_override?: UpsertMcpAgentInput | null;
}

export type McpPolicyDecision = 'allow' | 'deny' | 'require_approval' | 'hidden';

export interface McpPolicyFindingDto {
  direction: string;
  detector: string;
  action: string;
  detail: string;
}

export interface McpPolicyTestResponse {
  decision: McpPolicyDecision;
  hidden_from_tools_list: boolean;
  approval_mode?: McpApprovalMode | null;
  reason?: string | null;
  findings: McpPolicyFindingDto[];
  redacted_arguments?: Record<string, unknown> | null;
}

export type McpApprovalStatus = 'pending' | 'approved' | 'denied' | 'consumed' | 'expired';
export type McpApprovalGrantScope = 'single_use' | 'session_tool';

export interface McpApprovalRecord {
  id: string;
  org_id: string;
  cluster_id: string;
  principal_id: string;
  server_name: string;
  tool_name: string;
  canonical_args_sha256: string;
  arguments_redacted: Record<string, unknown>;
  mode: McpApprovalMode | string;
  wait_timeout_secs: number;
  session_id?: string | null;
  approver_roles: string[];
  allow_session_grant: boolean;
  status: McpApprovalStatus | string;
  grant_scope?: McpApprovalGrantScope | string | null;
  decided_by?: string | null;
  decided_at?: string | null;
  rationale?: string | null;
  expires_at?: string | null;
  expires_epoch?: number | null;
  max_uses: number;
  uses_count: number;
  consumed_at?: string | null;
  consumed_by_node_id?: string | null;
  requested_by_node_id?: string | null;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface McpApprovalDecisionInput {
  scope?: McpApprovalGrantScope | null;
  ttl_secs?: number | null;
  rationale?: string | null;
}

export interface McpApprovalDecisionResult extends ConvergenceStatus {
  approval: McpApprovalRecord;
}

export type McpKillSwitchScope = 'principal' | 'session' | 'server' | 'tool';

export interface McpKillSwitchRecord {
  id: string;
  org_id: string;
  cluster_id: string;
  scope: McpKillSwitchScope | string;
  target: string;
  reason: string;
  created_by: string;
  expires_at?: string | null;
  expires_epoch?: number | null;
  active: boolean;
  lifted_by?: string | null;
  lifted_at?: string | null;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface CreateMcpKillSwitchInput {
  scope: McpKillSwitchScope;
  target: string;
  reason?: string;
  expires_at?: string | number | null;
  ttl_secs?: number | null;
  incident_id?: string | null;
}

export interface McpKillSwitchMutationResult extends ConvergenceStatus {
  rule: McpKillSwitchRecord;
}

export type McpIncidentStatus = 'active' | 'mitigated' | 'resolved';
export type McpIncidentSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface McpIncidentRecord {
  id: string;
  org_id: string;
  cluster_id: string;
  node_id?: string | null;
  kind: string;
  severity: McpIncidentSeverity | string;
  principal_id?: string | null;
  session_id?: string | null;
  server_name?: string | null;
  tool_name?: string | null;
  detail: string;
  metadata: Record<string, unknown>;
  status: McpIncidentStatus | string;
  kill_switch_id?: string | null;
  resolved_by?: string | null;
  resolved_at?: string | null;
  etag: string;
  created_at: string;
  updated_at: string;
}

export interface RecordMcpIncidentInput {
  kind: string;
  severity?: McpIncidentSeverity;
  node_id?: string | null;
  principal_id?: string | null;
  session_id?: string | null;
  server_name?: string | null;
  tool_name?: string | null;
  detail?: string;
  metadata?: Record<string, unknown>;
}

export interface ResolveMcpIncidentInput {
  status?: 'resolved' | 'mitigated';
  kill_switch_id?: string | null;
}

// ============================================================================
// RFC 0027: Observability, Trace Explorer, Security Audit & Golden Signals
// ============================================================================

export type TelemetryPillar = 'http' | 'ai' | 'mcp';
export type TelemetryGuardrailAction = 'block' | 'redact' | 'warn' | 'allow';
export type MetricsWindow = '15m' | '1h' | '24h' | '7d' | '30d';
export type MetricsGranularity = '1m' | '1h' | '1d';

export interface TraceHookSpanDto {
  plugin: string;
  hook: string;
  duration_us: number;
  chunks?: number | null;
}

export interface TraceSpanEventDto {
  time_unix_nano: number;
  name: string;
  attributes: Record<string, unknown>;
}

export interface TraceRecordDto {
  id: string;
  cluster_id: string;
  org_id: string;
  node_id: string;
  trace_id: string;
  span_id: string;
  parent_span_id?: string | null;
  session_id?: string | null;
  request_id?: string | null;
  span_name: string;
  span_kind: number;
  ts: string;
  ts_epoch: number;
  start_time_ns: number;
  end_time_ns: number;
  pillar: TelemetryPillar | string;
  method: string;
  path: string;
  route_id?: string | null;
  upstream?: string | null;
  upstream_endpoint?: string | null;
  status_code: number;
  duration_us: number;
  ttfb_us?: number | null;
  ttft_ms?: number | null;
  key_id?: string | null;
  team_id?: string | null;
  model?: string | null;
  provider_id?: string | null;
  mcp_server?: string | null;
  mcp_tool?: string | null;
  mcp_method?: string | null;
  mcp_outcome?: string | null;
  guardrail_action?: TelemetryGuardrailAction | string | null;
  guardrail_triggered: boolean;
  cache_status?: string | null;
  cost_nano_usd: number;
  saved_cost_nano_usd: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  revision?: string | null;
  hook_mask?: string | null;
  hooks: TraceHookSpanDto[];
  attributes: Record<string, unknown>;
  events: TraceSpanEventDto[];
  status_ok: boolean;
  error_message?: string | null;
}

export interface TraceSearchParams {
  pillar?: TelemetryPillar | string;
  status_min?: number;
  status_max?: number;
  status_code?: number;
  min_duration_us?: number;
  key_id?: string;
  team_id?: string;
  model?: string;
  provider?: string;
  mcp_server?: string;
  mcp_tool?: string;
  guardrail_action?: TelemetryGuardrailAction | 'blocked' | 'redacted' | string;
  guardrail_triggered?: boolean;
  cache_status?: string;
  trace_id?: string;
  session_id?: string;
  request_id?: string;
  node_id?: string;
  route_id?: string;
  from?: number | string;
  to?: number | string;
  limit?: number;
  cursor?: string;
}

export type TraceStreamParams = Omit<TraceSearchParams, 'from' | 'to' | 'limit' | 'cursor'>;

export interface TraceSearchPage {
  items: TraceRecordDto[];
  next_cursor?: string | null;
}

export interface TraceSessionTotalsDto {
  total_spans: number;
  trace_duration_us: number;
  session_wall_clock_us: number;
  llm_turns: number;
  mcp_tool_calls: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  total_cost_nano_usd: number;
  total_saved_cost_nano_usd: number;
  guardrail_interventions: number;
  approval_interventions: number;
}

export interface SecurityAuditEventRecord {
  id: string;
  cluster_id: string;
  org_id: string;
  node_id: string;
  ts: string;
  ts_epoch: number;
  source: string;
  pillar: TelemetryPillar | string;
  category: string;
  severity: string;
  action: string;
  principal_id?: string | null;
  team_id?: string | null;
  key_id?: string | null;
  session_id?: string | null;
  trace_id?: string | null;
  request_id?: string | null;
  route_id?: string | null;
  model?: string | null;
  provider_id?: string | null;
  mcp_server?: string | null;
  mcp_tool?: string | null;
  status_code: number;
  redactions_applied: number;
  reason_code?: string | null;
  detail: string;
  metadata: Record<string, unknown>;
}

export interface TraceCorrelationResponse {
  trace_id: string;
  session_ids: string[];
  spans: TraceRecordDto[];
  session_spans: TraceRecordDto[];
  ai_usage_events: AiUsageEventRecord[];
  security_audit_events: SecurityAuditEventRecord[];
  mcp_approvals: McpApprovalRecord[];
  session_totals: TraceSessionTotalsDto;
}

export interface SecurityAuditQueryParams {
  cluster?: string;
  org?: string;
  pillar?: TelemetryPillar | string;
  category?: string;
  severity?: string;
  principal_id?: string;
  trace_id?: string;
  session_id?: string;
  search?: string;
  from?: number | string;
  to?: number | string;
  limit?: number;
  cursor?: string;
}

export interface SecurityAuditPage {
  items: SecurityAuditEventRecord[];
  next_cursor?: string | null;
}

export interface MetricsQueryParams {
  window?: MetricsWindow;
  from?: number | string;
  to?: number | string;
  route_id?: string;
  model?: string;
  provider?: string;
  mcp_server?: string;
  mcp_tool?: string;
}

export interface SlowRouteDto {
  route_id: string;
  request_count: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  max_latency_ms: number;
  error_rate: number;
}

export interface HttpGoldenSignalsDto {
  total_requests: number;
  rps: number;
  error_4xx_count: number;
  error_5xx_count: number;
  error_rate: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  avg_ttfb_ms: number;
  top_slow_routes: SlowRouteDto[];
}

export interface AiGoldenSignalsDto {
  total_requests: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  tokens_per_sec: number;
  ttft_p95_ms: number;
  failover_count: number;
  failover_rate: number;
  cache_hits: number;
  cache_hit_rate: number;
  cost_nano_usd: number;
  saved_cost_nano_usd: number;
  cost_usd: number;
  saved_cost_usd: number;
  guardrail_blocks: number;
  guardrail_redactions: number;
}

export interface McpGoldenSignalsDto {
  total_requests: number;
  tool_calls: number;
  tool_calls_rps: number;
  tool_errors: number;
  tool_error_rate: number;
  pending_approvals: number;
  approved_approvals: number;
  denied_approvals: number;
  loop_breaker_trips: number;
  active_kill_switches: number;
}

export interface MetricsSummaryDto {
  cluster_id: string;
  window: MetricsWindow | string;
  from: string;
  to: string;
  window_secs: number;
  http: HttpGoldenSignalsDto;
  ai: AiGoldenSignalsDto;
  mcp: McpGoldenSignalsDto;
}

export interface MetricsTimeseriesPointDto {
  bucket_ts: string;
  bucket_epoch: number;
  http_requests: number;
  http_4xx: number;
  http_5xx: number;
  http_p50_ms: number;
  http_p95_ms: number;
  http_p99_ms: number;
  avg_ttfb_ms: number;
  ai_requests: number;
  ai_input_tokens: number;
  ai_output_tokens: number;
  ai_cached_tokens: number;
  ai_cost_nano_usd: number;
  ai_saved_cost_nano_usd: number;
  ai_cache_hits: number;
  ai_failovers: number;
  mcp_tool_calls: number;
  mcp_tool_errors: number;
  guardrail_blocks: number;
  guardrail_redactions: number;
}

export interface MetricsTimeseriesResponse {
  cluster_id: string;
  window: MetricsWindow | string;
  granularity: MetricsGranularity | string;
  from: string;
  to: string;
  points: MetricsTimeseriesPointDto[];
}
