import type {
  AdminAuditEntry,
  AiBudgetMutationResult,
  AiBudgetRecord,
  AiCacheConfig,
  AiGuardrailsConfig,
  AiModelAliasDto,
  AiModelRouterConfig,
  AiModelsListResponse,
  AiPricingMutationResult,
  AiProviderDto,
  AiStudioPluginResponse,
  AiUsageEventRecord,
  AiVirtualKey,
  ApiTokenMeta,
  AuditChainVerification,
  BootstrapTokenMeta,
  BulkUpsertPricingInput,
  BulkUpsertPricingResponse,
  Cluster,
  ConnectCommandMode,
  ControlEvent,
  ConvergenceStatus,
  CreatedApiToken,
  CreatedBootstrapToken,
  CreatedVirtualKey,
  CreateVirtualKeyInput,
  CreateMcpKillSwitchInput,
  DiagnosticItem,
  FinopsBreakdownRow,
  FinopsQueryParams,
  FinopsSummary,
  FinopsTimeseriesBucket,
  GuardrailTestRequest,
  GuardrailTestResponse,
  ImportPricingInput,
  ImportPricingResult,
  ImportTomlInput,
  ImportTomlResult,
  InitialBootstrapResult,
  McpAgentAcl,
  McpAgentMutationResult,
  McpApprovalDecisionInput,
  McpApprovalDecisionResult,
  McpApprovalRecord,
  McpCatalogEntry,
  McpIncidentRecord,
  McpKillSwitchMutationResult,
  McpKillSwitchRecord,
  McpPolicyTestRequest,
  McpPolicyTestResponse,
  McpRiskLevel,
  McpServerDto,
  MeResponse,
  MetricsQueryParams,
  MetricsSummaryDto,
  MetricsTimeseriesResponse,
  ModelEntryConfig,
  ModelPricing,
  NamespaceStateResponse,
  NamespaceStateSummary,
  NodeRecord,
  OidcProviderRecord,
  Organization,
  PlaygroundRunRequest,
  PlaygroundRunResponse,
  PluginDescriptorDto,
  PluginPack,
  PricingCatalogResponse,
  RecordMcpIncidentInput,
  ResolveMcpIncidentInput,
  RevisionDiffResult,
  RevokeVirtualKeyResult,
  Role,
  RoleBinding,
  RotateVirtualKeyInput,
  RotateVirtualKeyResult,
  SecretDeliveryMode,
  SecretMeta,
  SecretScopeType,
  SecurityAuditPage,
  SecurityAuditQueryParams,
  SimulateClusterInput,
  SimulateOutputDto,
  StudioTargetQuery,
  SystemStatus,
  Team,
  TopologyResource,
  TopologyResourceKind,
  TopologyRevision,
  TraceCorrelationResponse,
  TraceSearchPage,
  TraceSearchParams,
  TraceStreamParams,
  TypedResourceEndpoint,
  UpdateClusterInput,
  UpdateVirtualKeyInput,
  UpdateVirtualKeyResponse,
  UpsertAiBudgetInput,
  UpsertAiProviderInput,
  UpsertMcpAgentInput,
  UpsertMcpServerInput,
  UpsertTeamInput,
  UserSummary,
  UserWithRoles,
  ValidateDraftResult,
  X509CertMetadata,
} from './types';
import { stripNullsFromValue } from './hookMask';

export * from './types';

export class ApiProblemError extends Error {
  status: number;
  title: string;
  diagnostics: DiagnosticItem[];

  constructor(status: number, title: string, detail: string, diagnostics: DiagnosticItem[] = []) {
    super(detail || title);
    this.status = status;
    this.title = title;
    this.diagnostics = diagnostics;
  }
}

async function rawFetch(path: string, init?: RequestInit): Promise<Response> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers,
  });

  if (!resp.ok) {
    const contentType = resp.headers.get('content-type') || '';
    if (contentType.includes('json')) {
      const problem = await resp.json().catch(() => ({}));
      throw new ApiProblemError(
        resp.status,
        problem.title || `HTTP ${resp.status}`,
        problem.detail || resp.statusText,
        problem.diagnostics || []
      );
    }
    const text = await resp.text().catch(() => resp.statusText);
    throw new ApiProblemError(resp.status, `HTTP ${resp.status}`, text);
  }

  return resp;
}

async function parseResponseBody<T>(resp: Response): Promise<T> {
  if (resp.status === 204) {
    return undefined as T;
  }
  const contentType = resp.headers.get('content-type') || '';
  if (contentType.includes('json')) {
    return (await resp.json()) as T;
  }
  return (await resp.text()) as unknown as T;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await rawFetch(path, init);
  return parseResponseBody<T>(resp);
}

async function requestWithEtag<T>(
  path: string,
  init?: RequestInit
): Promise<{ data: T; etag: string | null }> {
  const resp = await rawFetch(path, init);
  const etag = resp.headers.get('etag');
  const data = await parseResponseBody<T>(resp);
  return { data, etag };
}

function buildQueryString(params?: Record<string, string | number | boolean | null | undefined>): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null) continue;
    const str = String(v);
    if (str.trim() === '') continue;
    search.set(k, str);
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}

function ifMatchHeaders(etag?: string | null): Record<string, string> {
  const headers: Record<string, string> = {};
  if (etag && etag.trim() !== '') {
    headers['If-Match'] = etag;
  }
  return headers;
}

function studioQuery(target?: StudioTargetQuery): string {
  return buildQueryString({
    route: target?.route,
    route_group: target?.route_group,
  });
}

export const api = {
  getSystemStatus: () => request<SystemStatus>('/api/v1/system/status'),

  bootstrap: (payload: {
    admin_email: string;
    admin_name: string;
    admin_password: string;
    org_slug: string;
    org_name: string;
    cluster_slug: string;
    cluster_name: string;
    environment: string;
    import_toml?: string;
    auto_publish: boolean;
  }) =>
    request<InitialBootstrapResult>('/api/v1/setup/bootstrap', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  login: (email: string, password: string) =>
    request<UserSummary>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  logout: () => request<void>('/api/v1/auth/logout', { method: 'POST' }),
  getMe: () => request<MeResponse>('/api/v1/auth/me'),

  listPluginSchemas: (pack?: PluginPack) =>
    request<PluginDescriptorDto[]>(
      pack ? `/api/v1/plugins/schemas?pack=${encodeURIComponent(pack)}` : '/api/v1/plugins/schemas'
    ),

  listOrgs: () => request<Organization[]>('/api/v1/orgs'),
  createOrg: (slug: string, name: string) =>
    request<Organization>('/api/v1/orgs', {
      method: 'POST',
      body: JSON.stringify({ slug, name }),
    }),

  listClusters: (org: string) => request<Cluster[]>(`/api/v1/orgs/${org}/clusters`),
  createCluster: (
    org: string,
    payload: {
      slug: string;
      name: string;
      description?: string;
      environment: string;
      import_toml?: string;
    }
  ) =>
    request<Cluster>(`/api/v1/orgs/${org}/clusters`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getCluster: (cluster: string) => request<Cluster>(`/api/v1/clusters/${cluster}`),
  updateCluster: (cluster: string, payload: UpdateClusterInput, etag?: string) => {
    const headers: Record<string, string> = {};
    if (etag) headers['If-Match'] = etag;
    return request<Cluster>(`/api/v1/clusters/${cluster}`, {
      method: 'PUT',
      headers,
      body: JSON.stringify(payload),
    });
  },

  listNodes: (cluster: string) => request<NodeRecord[]>(`/api/v1/clusters/${cluster}/nodes`),
  updateNodeLabels: (cluster: string, nodeId: string, labels: Record<string, string>) =>
    request<void>(`/api/v1/clusters/${cluster}/nodes/${nodeId}/labels`, {
      method: 'PATCH',
      body: JSON.stringify({ labels }),
    }),
  deleteNode: (cluster: string, nodeId: string) =>
    request<void>(`/api/v1/clusters/${cluster}/nodes/${nodeId}`, { method: 'DELETE' }),

  listBootstrapTokens: (cluster: string) =>
    request<BootstrapTokenMeta[]>(`/api/v1/clusters/${cluster}/bootstrap-tokens`),
  createBootstrapToken: (
    cluster: string,
    payload: {
      name: string;
      default_labels?: Record<string, string>;
      max_uses?: number | null;
      expires_in_hours?: number | null;
    }
  ) =>
    request<CreatedBootstrapToken>(`/api/v1/clusters/${cluster}/bootstrap-tokens`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeBootstrapToken: (cluster: string, id: string) =>
    request<void>(`/api/v1/clusters/${cluster}/bootstrap-tokens/${id}`, { method: 'DELETE' }),

  listResources: (cluster: string) =>
    request<TopologyResource[]>(`/api/v1/clusters/${cluster}/resources`),
  getResource: (cluster: string, kind: TopologyResourceKind, slug: string) =>
    request<TopologyResource>(`/api/v1/clusters/${cluster}/resources/${kind}/${slug}`),
  upsertResource: (
    cluster: string,
    kind: TopologyResourceKind,
    slug: string,
    spec: unknown,
    opts?: { etag?: string; sortOrder?: number; autoPublish?: boolean }
  ) => {
    const headers: Record<string, string> = {};
    if (opts?.etag) headers['If-Match'] = opts.etag;
    const qs = opts?.autoPublish ? '?auto_publish=true' : '';
    return request<TopologyResource>(`/api/v1/clusters/${cluster}/resources/${kind}/${slug}${qs}`, {
      method: 'PUT',
      headers,
      body: JSON.stringify({ spec, sort_order: opts?.sortOrder }),
    });
  },
  deleteResource: (cluster: string, kind: TopologyResourceKind, slug: string, etag?: string) => {
    const headers: Record<string, string> = {};
    if (etag) headers['If-Match'] = etag;
    return request<void>(`/api/v1/clusters/${cluster}/resources/${kind}/${slug}`, {
      method: 'DELETE',
      headers,
    });
  },

  listTypedResources: (cluster: string, endpoint: TypedResourceEndpoint) =>
    request<TopologyResource[]>(`/api/v1/clusters/${cluster}/${endpoint}`),
  listRoutesWithEtag: (cluster: string) =>
    requestWithEtag<TopologyResource[]>(`/api/v1/clusters/${cluster}/routes`),
  getTypedResource: (cluster: string, endpoint: TypedResourceEndpoint, slug: string) =>
    request<TopologyResource>(`/api/v1/clusters/${cluster}/${endpoint}/${slug}`),
  upsertTypedResource: (
    cluster: string,
    endpoint: TypedResourceEndpoint,
    slug: string,
    spec: unknown,
    opts?: { etag?: string; sortOrder?: number; autoPublish?: boolean }
  ) => {
    const headers: Record<string, string> = {};
    if (opts?.etag) headers['If-Match'] = opts.etag;
    const qs = opts?.autoPublish ? '?auto_publish=true' : '';
    return request<TopologyResource>(`/api/v1/clusters/${cluster}/${endpoint}/${slug}${qs}`, {
      method: 'PUT',
      headers,
      body: JSON.stringify({ spec, sort_order: opts?.sortOrder }),
    });
  },
  deleteTypedResource: (
    cluster: string,
    endpoint: TypedResourceEndpoint,
    slug: string,
    etag?: string
  ) => {
    const headers: Record<string, string> = {};
    if (etag) headers['If-Match'] = etag;
    return request<void>(`/api/v1/clusters/${cluster}/${endpoint}/${slug}`, {
      method: 'DELETE',
      headers,
    });
  },
  reorderRoutes: (cluster: string, order: string[], etag?: string) => {
    const headers: Record<string, string> = {};
    if (etag) headers['If-Match'] = etag;
    return requestWithEtag<TopologyResource[]>(`/api/v1/clusters/${cluster}/routes:reorder`, {
      method: 'PUT',
      headers,
      body: JSON.stringify({ order }),
    });
  },

  validateDraft: (cluster: string) =>
    request<ValidateDraftResult>(`/api/v1/clusters/${cluster}/validate`, { method: 'POST' }),
  importToml: (cluster: string, payload: ImportTomlInput) =>
    request<ImportTomlResult>(`/api/v1/clusters/${cluster}/import-toml`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  simulateCluster: (cluster: string, payload: SimulateClusterInput) =>
    request<SimulateOutputDto>(`/api/v1/clusters/${cluster}/simulate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listRevisions: (cluster: string) =>
    request<TopologyRevision[]>(`/api/v1/clusters/${cluster}/revisions`),
  publishRevision: (
    cluster: string,
    payload: { ring_selector: string; notes: string; strict?: boolean }
  ) =>
    request<TopologyRevision>(`/api/v1/clusters/${cluster}/revisions:publish`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rollbackRevision: (cluster: string, rev: number, ringSelector = '*') =>
    request<Cluster>(`/api/v1/clusters/${cluster}/revisions/${rev}:rollback`, {
      method: 'POST',
      body: JSON.stringify({ ring_selector: ringSelector }),
    }),
  promoteRevision: (cluster: string, rev: number, ringSelector = '*') =>
    request<Cluster>(`/api/v1/clusters/${cluster}/revisions/${rev}:promote`, {
      method: 'POST',
      body: JSON.stringify({ ring_selector: ringSelector }),
    }),
  diffRevisions: (cluster: string, rev: string | number, against?: string | number) => {
    const qs =
      against !== undefined && against !== ''
        ? `?against=${encodeURIComponent(String(against))}`
        : '';
    return request<RevisionDiffResult>(
      `/api/v1/clusters/${cluster}/revisions/${encodeURIComponent(String(rev))}/diff${qs}`
    );
  },

  listStateNamespaces: (cluster: string) =>
    request<NamespaceStateSummary[]>(`/api/v1/clusters/${cluster}/state`),
  getNamespaceState: (cluster: string, namespace: string) =>
    request<NamespaceStateResponse>(
      `/api/v1/clusters/${cluster}/state/${encodeURIComponent(namespace)}`
    ),
  upsertStateItem: (cluster: string, namespace: string, key: string, value: unknown) =>
    request<ControlEvent>(
      `/api/v1/clusters/${cluster}/state/${encodeURIComponent(namespace)}/${encodeURIComponent(key)}`,
      {
        method: 'PUT',
        body: JSON.stringify({ value }),
      }
    ),
  deleteStateItem: (cluster: string, namespace: string, key: string) =>
    request<ControlEvent>(
      `/api/v1/clusters/${cluster}/state/${encodeURIComponent(namespace)}/${encodeURIComponent(key)}`,
      { method: 'DELETE' }
    ),

  listSecrets: (org: string) => request<SecretMeta[]>(`/api/v1/orgs/${org}/secrets`),
  upsertSecret: (
    org: string,
    slug: string,
    payload: {
      description: string;
      scope_type: SecretScopeType;
      scope_id: string;
      delivery_mode: SecretDeliveryMode;
      value?: string;
      env_var_name?: string;
    },
    etag?: string
  ) => {
    const headers: Record<string, string> = {};
    if (etag) headers['If-Match'] = etag;
    return request<SecretMeta>(`/api/v1/orgs/${org}/secrets/${slug}`, {
      method: 'PUT',
      headers,
      body: JSON.stringify(payload),
    });
  },
  deleteSecret: (org: string, slug: string) =>
    request<void>(`/api/v1/orgs/${org}/secrets/${slug}`, { method: 'DELETE' }),

  listUsers: (org: string) => request<UserWithRoles[]>(`/api/v1/orgs/${org}/users`),
  createUser: (
    org: string,
    payload: {
      email: string;
      display_name: string;
      password: string;
      role: Role;
      cluster_id?: string | null;
      team_id?: string | null;
    }
  ) =>
    request<UserWithRoles>(`/api/v1/orgs/${org}/users`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createRoleBinding: (
    org: string,
    payload: { user_id: string; role: Role; cluster_id?: string | null; team_id?: string | null }
  ) =>
    request<RoleBinding>(`/api/v1/orgs/${org}/role-bindings`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteRoleBinding: (org: string, id: string) =>
    request<void>(`/api/v1/orgs/${org}/role-bindings/${id}`, { method: 'DELETE' }),

  // ---------------------------------------------------------------------------
  // RFC 0025: Teams, Virtual Keys, Budgets, Pricing, AI Studio & FinOps
  // ---------------------------------------------------------------------------

  listTeams: (org: string) => request<Team[]>(`/api/v1/orgs/${org}/teams`),
  getTeam: (org: string, team: string) =>
    request<Team>(`/api/v1/orgs/${org}/teams/${encodeURIComponent(team)}`),
  upsertTeam: (org: string, team: string, payload: UpsertTeamInput, etag?: string) =>
    request<Team>(`/api/v1/orgs/${org}/teams/${encodeURIComponent(team)}`, {
      method: 'PUT',
      headers: ifMatchHeaders(etag),
      body: JSON.stringify(payload),
    }),
  deleteTeam: (org: string, team: string, etag?: string) =>
    request<void>(`/api/v1/orgs/${org}/teams/${encodeURIComponent(team)}`, {
      method: 'DELETE',
      headers: ifMatchHeaders(etag),
    }),

  listVirtualKeys: (
    org: string,
    params?: { cluster?: string; team_id?: string; team?: string; owner_user_id?: string }
  ) =>
    request<AiVirtualKey[]>(
      `/api/v1/orgs/${org}/virtual-keys${buildQueryString({
        cluster: params?.cluster,
        team_id: params?.team_id,
        team: params?.team,
        owner_user_id: params?.owner_user_id,
      })}`
    ),
  getVirtualKey: (org: string, keyId: string) =>
    request<AiVirtualKey>(`/api/v1/orgs/${org}/virtual-keys/${encodeURIComponent(keyId)}`),
  createVirtualKey: (org: string, payload: CreateVirtualKeyInput) =>
    request<CreatedVirtualKey>(`/api/v1/orgs/${org}/virtual-keys`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateVirtualKey: (
    org: string,
    keyId: string,
    payload: UpdateVirtualKeyInput,
    etag?: string
  ) =>
    request<UpdateVirtualKeyResponse>(
      `/api/v1/orgs/${org}/virtual-keys/${encodeURIComponent(keyId)}`,
      {
        method: 'PATCH',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload),
      }
    ),
  rotateVirtualKey: (
    org: string,
    keyId: string,
    payload?: RotateVirtualKeyInput,
    etag?: string
  ) =>
    request<RotateVirtualKeyResult>(
      `/api/v1/orgs/${org}/virtual-keys/${encodeURIComponent(keyId)}:rotate`,
      {
        method: 'POST',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload ?? {}),
      }
    ),
  revokeVirtualKey: (org: string, keyId: string, etag?: string) =>
    request<RevokeVirtualKeyResult>(
      `/api/v1/orgs/${org}/virtual-keys/${encodeURIComponent(keyId)}:revoke`,
      {
        method: 'POST',
        headers: ifMatchHeaders(etag),
      }
    ),
  deleteVirtualKey: (org: string, keyId: string, etag?: string) =>
    request<RevokeVirtualKeyResult>(
      `/api/v1/orgs/${org}/virtual-keys/${encodeURIComponent(keyId)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(etag),
      }
    ),

  listAiBudgets: (cluster: string) =>
    request<AiBudgetRecord[]>(`/api/v1/clusters/${cluster}/ai/budgets`),
  upsertOrgAiBudget: (
    cluster: string,
    orgSlug: string,
    payload: UpsertAiBudgetInput,
    etag?: string
  ) =>
    request<AiBudgetMutationResult>(
      `/api/v1/clusters/${cluster}/ai/budgets/org/${encodeURIComponent(orgSlug)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload),
      }
    ),
  deleteOrgAiBudget: (cluster: string, orgSlug: string, etag?: string) =>
    request<ConvergenceStatus>(
      `/api/v1/clusters/${cluster}/ai/budgets/org/${encodeURIComponent(orgSlug)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(etag),
      }
    ),
  upsertTeamAiBudget: (
    cluster: string,
    teamSlug: string,
    payload: UpsertAiBudgetInput,
    etag?: string
  ) =>
    request<AiBudgetMutationResult>(
      `/api/v1/clusters/${cluster}/ai/budgets/team/${encodeURIComponent(teamSlug)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload),
      }
    ),
  deleteTeamAiBudget: (cluster: string, teamSlug: string, etag?: string) =>
    request<ConvergenceStatus>(
      `/api/v1/clusters/${cluster}/ai/budgets/team/${encodeURIComponent(teamSlug)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(etag),
      }
    ),

  getAiPricing: (cluster: string) =>
    request<PricingCatalogResponse>(`/api/v1/clusters/${cluster}/ai/pricing`),
  bulkUpsertAiPricing: (cluster: string, payload: BulkUpsertPricingInput) =>
    request<BulkUpsertPricingResponse>(`/api/v1/clusters/${cluster}/ai/pricing`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  upsertAiModelPricing: (
    cluster: string,
    modelPattern: string,
    pricing: ModelPricing,
    etag?: string
  ) =>
    request<AiPricingMutationResult>(
      `/api/v1/clusters/${cluster}/ai/pricing/${encodeURIComponent(modelPattern)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(pricing),
      }
    ),
  deleteAiModelPricing: (cluster: string, modelPattern: string, etag?: string) =>
    request<ConvergenceStatus>(
      `/api/v1/clusters/${cluster}/ai/pricing/${encodeURIComponent(modelPattern)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(etag),
      }
    ),
  importAiPricing: (cluster: string, payload: ImportPricingInput) =>
    request<ImportPricingResult>(`/api/v1/clusters/${cluster}/ai/pricing:import`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listAiProviders: (cluster: string, target?: StudioTargetQuery) =>
    request<AiProviderDto[]>(`/api/v1/clusters/${cluster}/ai/providers${studioQuery(target)}`),
  getAiProvider: (cluster: string, slug: string, target?: StudioTargetQuery) =>
    request<AiProviderDto>(
      `/api/v1/clusters/${cluster}/ai/providers/${encodeURIComponent(slug)}${studioQuery(target)}`
    ),
  upsertAiProvider: (
    cluster: string,
    slug: string,
    payload: UpsertAiProviderInput,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<AiProviderDto>(
      `/api/v1/clusters/${cluster}/ai/providers/${encodeURIComponent(slug)}${studioQuery(opts?.target)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(opts?.etag),
        body: JSON.stringify(stripNullsFromValue(payload) ?? {}),
      }
    ),
  deleteAiProvider: (
    cluster: string,
    slug: string,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<void>(
      `/api/v1/clusters/${cluster}/ai/providers/${encodeURIComponent(slug)}${studioQuery(opts?.target)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(opts?.etag),
      }
    ),

  listAiModels: (cluster: string, target?: StudioTargetQuery) =>
    request<AiModelsListResponse>(`/api/v1/clusters/${cluster}/ai/models${studioQuery(target)}`),
  getAiModel: (cluster: string, slug: string, target?: StudioTargetQuery) =>
    request<AiModelAliasDto>(
      `/api/v1/clusters/${cluster}/ai/models/${encodeURIComponent(slug)}${studioQuery(target)}`
    ),
  upsertAiModel: (
    cluster: string,
    slug: string,
    payload: ModelEntryConfig,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<AiModelAliasDto>(
      `/api/v1/clusters/${cluster}/ai/models/${encodeURIComponent(slug)}${studioQuery(opts?.target)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(opts?.etag),
        body: JSON.stringify(stripNullsFromValue(payload) ?? payload),
      }
    ),
  deleteAiModel: (
    cluster: string,
    slug: string,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<void>(
      `/api/v1/clusters/${cluster}/ai/models/${encodeURIComponent(slug)}${studioQuery(opts?.target)}`
      ,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(opts?.etag),
      }
    ),

  getAiRouting: (cluster: string, target?: StudioTargetQuery) =>
    request<AiStudioPluginResponse<AiModelRouterConfig>>(
      `/api/v1/clusters/${cluster}/ai/routing${studioQuery(target)}`
    ),
  upsertAiRouting: (
    cluster: string,
    payload: AiModelRouterConfig,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<AiStudioPluginResponse<AiModelRouterConfig>>(
      `/api/v1/clusters/${cluster}/ai/routing${studioQuery(opts?.target)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(opts?.etag),
        body: JSON.stringify(stripNullsFromValue(payload) ?? {}),
      }
    ),

  getAiCache: (cluster: string, target?: StudioTargetQuery) =>
    request<AiStudioPluginResponse<AiCacheConfig>>(
      `/api/v1/clusters/${cluster}/ai/cache${studioQuery(target)}`
    ),
  upsertAiCache: (
    cluster: string,
    payload: AiCacheConfig,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<AiStudioPluginResponse<AiCacheConfig>>(
      `/api/v1/clusters/${cluster}/ai/cache${studioQuery(opts?.target)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(opts?.etag),
        body: JSON.stringify(stripNullsFromValue(payload) ?? {}),
      }
    ),
  deleteAiCache: (cluster: string, opts?: { etag?: string; target?: StudioTargetQuery }) =>
    request<void>(`/api/v1/clusters/${cluster}/ai/cache${studioQuery(opts?.target)}`, {
      method: 'DELETE',
      headers: ifMatchHeaders(opts?.etag),
    }),

  getAiGuardrails: (cluster: string, target?: StudioTargetQuery) =>
    request<AiStudioPluginResponse<AiGuardrailsConfig>>(
      `/api/v1/clusters/${cluster}/ai/guardrails${studioQuery(target)}`
    ),
  upsertAiGuardrails: (
    cluster: string,
    payload: AiGuardrailsConfig,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<AiStudioPluginResponse<AiGuardrailsConfig>>(
      `/api/v1/clusters/${cluster}/ai/guardrails${studioQuery(opts?.target)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(opts?.etag),
        body: JSON.stringify(stripNullsFromValue(payload) ?? {}),
      }
    ),
  deleteAiGuardrails: (cluster: string, opts?: { etag?: string; target?: StudioTargetQuery }) =>
    request<void>(`/api/v1/clusters/${cluster}/ai/guardrails${studioQuery(opts?.target)}`, {
      method: 'DELETE',
      headers: ifMatchHeaders(opts?.etag),
    }),

  testAiGuardrails: (
    cluster: string,
    payload: GuardrailTestRequest,
    target?: StudioTargetQuery
  ) =>
    request<GuardrailTestResponse>(
      `/api/v1/clusters/${cluster}/ai/guardrails:test${studioQuery(target)}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  runAiPlayground: (cluster: string, payload: PlaygroundRunRequest) =>
    request<PlaygroundRunResponse>(`/api/v1/clusters/${cluster}/ai/playground:run`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getFinopsSummary: (org: string, params?: FinopsQueryParams) =>
    request<FinopsSummary>(
      `/api/v1/orgs/${org}/finops/summary${buildQueryString(params as Record<string, string | number | boolean | null | undefined>)}`
    ),
  getFinopsTimeseries: (org: string, params?: FinopsQueryParams) =>
    request<FinopsTimeseriesBucket[]>(
      `/api/v1/orgs/${org}/finops/timeseries${buildQueryString(params as Record<string, string | number | boolean | null | undefined>)}`
    ),
  getFinopsBreakdown: (org: string, params?: FinopsQueryParams) =>
    request<FinopsBreakdownRow[]>(
      `/api/v1/orgs/${org}/finops/breakdown${buildQueryString(params as Record<string, string | number | boolean | null | undefined>)}`
    ),
  getFinopsEvents: (org: string, params?: FinopsQueryParams) =>
    request<AiUsageEventRecord[]>(
      `/api/v1/orgs/${org}/finops/events${buildQueryString(params as Record<string, string | number | boolean | null | undefined>)}`
    ),
  exportFinopsCsv: async (org: string, params?: FinopsQueryParams): Promise<Blob> => {
    const resp = await rawFetch(
      `/api/v1/orgs/${org}/finops/export.csv${buildQueryString(params as Record<string, string | number | boolean | null | undefined>)}`
    );
    return resp.blob();
  },
  exportFinopsJson: async (org: string, params?: FinopsQueryParams): Promise<Blob> => {
    const resp = await rawFetch(
      `/api/v1/orgs/${org}/finops/export.json${buildQueryString(params as Record<string, string | number | boolean | null | undefined>)}`
    );
    return resp.blob();
  },

  listApiTokens: (org: string) => request<ApiTokenMeta[]>(`/api/v1/orgs/${org}/api-tokens`),
  createApiToken: (
    org: string,
    payload: {
      name: string;
      role: Role;
      cluster_id?: string | null;
      expires_in_days?: number | null;
    }
  ) =>
    request<CreatedApiToken>(`/api/v1/orgs/${org}/api-tokens`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeApiToken: (org: string, id: string) =>
    request<void>(`/api/v1/orgs/${org}/api-tokens/${id}`, { method: 'DELETE' }),

  listOidcProviders: (org: string) =>
    request<OidcProviderRecord[]>(`/api/v1/orgs/${org}/oidc-providers`),
  upsertOidcProvider: (
    org: string,
    slug: string,
    payload: {
      display_name: string;
      issuer_url: string;
      client_id: string;
      client_secret_ref?: string;
      scopes?: string;
      group_claim?: string;
      role_mappings?: Record<string, Role>;
      enabled?: boolean;
    }
  ) =>
    request<OidcProviderRecord>(`/api/v1/orgs/${org}/oidc-providers/${slug}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteOidcProvider: (org: string, slug: string) =>
    request<void>(`/api/v1/orgs/${org}/oidc-providers/${slug}`, { method: 'DELETE' }),

  listAdminAudit: (params?: { limit?: number; org?: string; cluster?: string }) =>
    request<AdminAuditEntry[]>(
      `/api/v1/audit/admin${buildQueryString({
        limit: params?.limit ?? 100,
        org: params?.org,
        cluster: params?.cluster,
      })}`
    ),
  verifyAdminAudit: () => request<AuditChainVerification>('/api/v1/audit/admin:verify'),

  // ---------------------------------------------------------------------------
  // RFC 0026: MCP Governance, Catalog, Agent ACLs, Approvals & Kill-Switch
  // ---------------------------------------------------------------------------

  listMcpServers: (cluster: string, target?: StudioTargetQuery) =>
    request<McpServerDto[]>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/servers${studioQuery(target)}`
    ),
  getMcpServer: (cluster: string, slug: string, target?: StudioTargetQuery) =>
    request<McpServerDto>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/servers/${encodeURIComponent(slug)}${studioQuery(target)}`
    ),
  upsertMcpServer: (
    cluster: string,
    slug: string,
    payload: UpsertMcpServerInput,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<McpServerDto>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/servers/${encodeURIComponent(slug)}${studioQuery(opts?.target)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(opts?.etag),
        body: JSON.stringify(payload),
      }
    ),
  deleteMcpServer: (
    cluster: string,
    slug: string,
    opts?: { etag?: string; target?: StudioTargetQuery }
  ) =>
    request<void>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/servers/${encodeURIComponent(slug)}${studioQuery(opts?.target)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(opts?.etag),
      }
    ),

  listMcpCatalog: (
    cluster: string,
    params?: { server?: string; kind?: string; risk?: string; search?: string }
  ) =>
    request<McpCatalogEntry[]>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/catalog${buildQueryString({
        server: params?.server,
        kind: params?.kind,
        risk: params?.risk,
        search: params?.search,
      })}`
    ),
  updateMcpCatalogRisk: (
    cluster: string,
    entryId: string,
    riskLevel: McpRiskLevel,
    etag?: string
  ) =>
    request<McpCatalogEntry>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/catalog/${encodeURIComponent(entryId)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify({ risk_level: riskLevel }),
      }
    ),

  listMcpAgents: (cluster: string) =>
    request<McpAgentAcl[]>(`/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/agents`),
  getMcpAgent: (cluster: string, agentId: string) =>
    request<McpAgentAcl>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/agents/${encodeURIComponent(agentId)}`
    ),
  upsertMcpAgent: (
    cluster: string,
    agentId: string,
    payload: UpsertMcpAgentInput,
    etag?: string
  ) =>
    request<McpAgentMutationResult>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/agents/${encodeURIComponent(agentId)}`,
      {
        method: 'PUT',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload),
      }
    ),
  deleteMcpAgent: (cluster: string, agentId: string, etag?: string) =>
    request<ConvergenceStatus>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/agents/${encodeURIComponent(agentId)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(etag),
      }
    ),

  testMcpPolicy: (
    cluster: string,
    payload: McpPolicyTestRequest,
    target?: StudioTargetQuery
  ) =>
    request<McpPolicyTestResponse>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/policy:test${studioQuery(target)}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  listMcpApprovals: (
    cluster: string,
    params?: { status?: string; principal_id?: string }
  ) =>
    request<McpApprovalRecord[]>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/approvals${buildQueryString({
        status: params?.status,
        principal_id: params?.principal_id,
      })}`
    ),
  getMcpApproval: (cluster: string, id: string) =>
    request<McpApprovalRecord>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/approvals/${encodeURIComponent(id)}`
    ),
  approveMcpApproval: (
    cluster: string,
    id: string,
    payload?: McpApprovalDecisionInput,
    etag?: string
  ) =>
    request<McpApprovalDecisionResult>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/approvals/${encodeURIComponent(id)}:approve`,
      {
        method: 'POST',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload ?? {}),
      }
    ),
  denyMcpApproval: (
    cluster: string,
    id: string,
    payload?: McpApprovalDecisionInput,
    etag?: string
  ) =>
    request<McpApprovalDecisionResult>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/approvals/${encodeURIComponent(id)}:deny`,
      {
        method: 'POST',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload ?? {}),
      }
    ),
  mcpApprovalsStreamUrl: (cluster: string) =>
    `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/approvals/stream`,

  listMcpKillSwitches: (cluster: string, includeInactive = false) =>
    request<McpKillSwitchRecord[]>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/kill-switch${buildQueryString({
        include_inactive: includeInactive ? true : undefined,
      })}`
    ),
  createMcpKillSwitch: (cluster: string, payload: CreateMcpKillSwitchInput) =>
    request<McpKillSwitchMutationResult>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/kill-switch`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),
  deleteMcpKillSwitch: (cluster: string, id: string, etag?: string) =>
    request<ConvergenceStatus>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/kill-switch/${encodeURIComponent(id)}`,
      {
        method: 'DELETE',
        headers: ifMatchHeaders(etag),
      }
    ),

  listMcpIncidents: (cluster: string, status?: string) =>
    request<McpIncidentRecord[]>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/incidents${buildQueryString({
        status,
      })}`
    ),
  createMcpIncident: (cluster: string, payload: RecordMcpIncidentInput) =>
    request<McpIncidentRecord>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/incidents`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),
  resolveMcpIncident: (
    cluster: string,
    id: string,
    payload?: ResolveMcpIncidentInput,
    etag?: string
  ) =>
    request<McpIncidentRecord>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/mcp/incidents/${encodeURIComponent(id)}:resolve`,
      {
        method: 'POST',
        headers: ifMatchHeaders(etag),
        body: JSON.stringify(payload ?? {}),
      }
    ),

  // ---------------------------------------------------------------------------
  // RFC 0027: Observability, Trace Explorer, Security Audit & Golden Signals
  // ---------------------------------------------------------------------------

  searchTraces: (cluster: string, params?: TraceSearchParams) =>
    request<TraceSearchPage>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/traces${buildQueryString(
        params as Record<string, string | number | boolean | null | undefined>
      )}`
    ),

  getTraceCorrelation: (cluster: string, traceId: string, includeSession = true) =>
    request<TraceCorrelationResponse>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/traces/${encodeURIComponent(traceId)}${buildQueryString({
        include_session: includeSession,
      })}`
    ),

  tracesStreamUrl: (cluster: string, params?: TraceStreamParams) =>
    `/api/v1/clusters/${encodeURIComponent(cluster)}/traces/stream${buildQueryString(
      params as Record<string, string | number | boolean | null | undefined>
    )}`,

  getMetricsSummary: (cluster: string, params?: MetricsQueryParams) =>
    request<MetricsSummaryDto>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/metrics/summary${buildQueryString(
        params as Record<string, string | number | boolean | null | undefined>
      )}`
    ),

  getMetricsTimeseries: (cluster: string, params?: MetricsQueryParams) =>
    request<MetricsTimeseriesResponse>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/metrics/timeseries${buildQueryString(
        params as Record<string, string | number | boolean | null | undefined>
      )}`
    ),

  listSecurityAudit: (params?: SecurityAuditQueryParams) =>
    request<SecurityAuditPage>(
      `/api/v1/audit/security${buildQueryString(
        params as Record<string, string | number | boolean | null | undefined>
      )}`
    ),
};

export function getX509Meta(secret: SecretMeta | undefined | null): X509CertMetadata | null {
  const raw = secret?.metadata?.x509;
  if (!raw || typeof raw !== 'object') return null;
  const x = raw as Partial<X509CertMetadata>;
  if (typeof x.subject !== 'string' || typeof x.days_remaining !== 'number') return null;
  return x as X509CertMetadata;
}

export function slugify(input: string): string {
  return input
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-_]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

export function formatRelativeTime(iso: string): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function formatTimeUntil(iso: string): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.floor((ts - Date.now()) / 1000);
  if (diffSec <= 0) return 'expired';
  if (diffSec < 60) return 'in < 1m';
  const mins = Math.ceil(diffSec / 60);
  if (mins < 60) return `in ${mins}m`;
  const hrs = Math.round(diffSec / 3600);
  if (hrs <= 24) return `in ${hrs}h`;
  return `in ${Math.floor(diffSec / 86400)}d`;
}

export function shortDigest(digest: string): string {
  const raw = digest.replace(/^sha256:/, '');
  return raw ? raw.slice(0, 12) : '—';
}

export function buildShuntConnectCommand(opts: {
  controlPlaneUrl: string;
  clusterSlug: string;
  token: string;
  labels?: string;
  cacheDir?: string;
  mode?: ConnectCommandMode;
}): string {
  const mode = opts.mode || 'binary';
  const cacheDir = opts.cacheDir || './.shunt-cache';
  const labels = opts.labels?.trim();

  if (mode === 'docker') {
    const cpUrl = opts.controlPlaneUrl
      .replace('127.0.0.1', 'host.docker.internal')
      .replace('localhost', 'host.docker.internal');
    const lines = [
      `docker run --rm -p 8080:8080 \\`,
      `  -e SHUNT_NODE_TOKEN="${opts.token}" \\`,
      `  ghcr.io/shettyh/shunt:latest run \\`,
      `  --control-plane ${cpUrl} \\`,
      `  --cluster ${opts.clusterSlug} \\`,
      `  --token-env SHUNT_NODE_TOKEN \\`,
      `  --cache-dir /tmp/shunt-cache`,
    ];
    if (labels) {
      lines[lines.length - 1] += ' \\';
      lines.push(`  --node-labels ${labels}`);
    }
    return lines.join('\n');
  }

  const launcher =
    mode === 'cargo'
      ? `SHUNT_NODE_TOKEN="${opts.token}" cargo run -p shunt-cli -- run \\`
      : `SHUNT_NODE_TOKEN="${opts.token}" shunt run \\`;

  const parts = [
    launcher,
    `  --control-plane ${opts.controlPlaneUrl} \\`,
    `  --cluster ${opts.clusterSlug} \\`,
    `  --token-env SHUNT_NODE_TOKEN \\`,
    `  --cache-dir ${cacheDir}`,
  ];
  if (labels) {
    parts[parts.length - 1] += ' \\';
    parts.push(`  --node-labels ${labels}`);
  }
  return parts.join('\n');
}
