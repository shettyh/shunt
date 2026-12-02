import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Cpu,
  DollarSign,
  Gauge,
  KeyRound,
  Plus,
  RefreshCw,
  Shield,
  Sparkles,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  AiCacheConfig,
  AiEndpointKind,
  AiModelRouterConfig,
  api,
  NodeRecord,
  NodeRuntimeAiCloudToken,
  NodeRuntimeAiKeyPool,
  RoutingStrategy,
  SecretMeta,
  SemanticCacheMode,
  TeamBudgetWindow,
  TopologyResource,
  UnknownCostPolicy,
} from '../../lib/api';
import {
  AI_PROVIDER_PRESETS,
  AiGatewayState,
  AiModelAliasView,
  AiProtectionView,
  AiProviderView,
  getPresetMeta,
  ProviderPresetMeta,
  saveAiProtection,
} from '../../lib/gateway';
import { stripNullsFromValue } from '../../lib/hookMask';
import {
  EmptyState,
  FeatureToggleRow,
  StatusIndicator,
  TagPill,
  useToast,
} from '../ui';
import {
  AI_ENDPOINT_OPTIONS,
  ConfirmModal,
  formatError,
  formatUsdPrecise,
  ProblemBanner,
  ProblemState,
  ROUTING_STRATEGIES,
} from './AiShared';
import { ModelRouteDrawer } from './ModelRouteDrawer';
import { ProviderEditorDrawer } from './ProviderEditorDrawer';

export function ProvidersAndRoutingTab({
  mode,
  clusterSlug,
  resources,
  ai,
  nodes,
  secrets,
  search,
  routingConfig,
  routingEtag,
  cacheConfig,
  cacheEtag,
  studioLoading = false,
  openNewProviderSignal,
  openNewModelSignal,
  onConsumeNewProviderSignal,
  onConsumeNewModelSignal,
  onChanged,
  onReloadStudio,
}: {
  mode: 'providers' | 'models';
  clusterSlug: string;
  resources: TopologyResource[];
  ai: AiGatewayState;
  nodes: NodeRecord[];
  secrets: SecretMeta[];
  search: string;
  routingConfig: AiModelRouterConfig;
  routingEtag: string | null;
  cacheConfig: AiCacheConfig;
  cacheEtag: string | null;
  studioLoading?: boolean;
  openNewProviderSignal: number;
  openNewModelSignal: number;
  onConsumeNewProviderSignal?: () => void;
  onConsumeNewModelSignal?: () => void;
  onChanged: () => Promise<void>;
  onReloadStudio: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  // Provider drawer
  const [provDrawerOpen, setProvDrawerOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<AiProviderView | null>(null);
  const [initialPreset, setInitialPreset] = useState<ProviderPresetMeta | undefined>(undefined);
  const [deletingProvider, setDeletingProvider] = useState<AiProviderView | null>(null);

  // Model drawer
  const [modelDrawerOpen, setModelDrawerOpen] = useState(false);
  const [editingModel, setEditingModel] = useState<AiModelAliasView | null>(null);
  const [deletingModel, setDeletingModel] = useState<AiModelAliasView | null>(null);

  // Global Smart-Routing settings draft
  const [rStrategy, setRStrategy] = useState<RoutingStrategy>('priority');
  const [rUnknownCost, setRUnknownCost] = useState<UnknownCostPolicy>('last');
  const [rIncludeHeaders, setRIncludeHeaders] = useState(true);
  const [rAllowOverrides, setRAllowOverrides] = useState(false);
  const [rEnforceCtx, setREnforceCtx] = useState(false);
  const [rSafetyMargin, setRSafetyMargin] = useState('256');
  const [rUseBuiltinPricing, setRUseBuiltinPricing] = useState(true);
  const [rExposed, setRExposed] = useState('');

  useEffect(() => {
    setRStrategy(routingConfig.strategy || routingConfig.default_strategy || 'priority');
    setRUnknownCost(routingConfig.unknown_cost_policy || 'last');
    setRIncludeHeaders(routingConfig.include_routing_headers !== false);
    setRAllowOverrides(Boolean(routingConfig.allow_request_routing_overrides));
    setREnforceCtx(Boolean(routingConfig.enforce_context_window));
    setRSafetyMargin(String(routingConfig.context_window_safety_margin_tokens ?? 256));
    setRUseBuiltinPricing(routingConfig.use_builtin_pricing !== false);
    setRExposed(Array.isArray(routingConfig.exposed_models) ? routingConfig.exposed_models.join(', ') : '');
  }, [routingConfig]);

  // Protection & Cache drafts
  const [prot, setProt] = useState<AiProtectionView>(ai.protection);
  useEffect(() => {
    setProt(ai.protection);
  }, [ai.protection]);

  const [cTtl, setCTtl] = useState('300');
  const [cMaxEntries, setCMaxEntries] = useState('1000');
  const [cSingleflight, setCSingleflight] = useState(true);
  const [cStreaming, setCStreaming] = useState(false);
  const [cDeterministic, setCDeterministic] = useState(true);
  const [cEndpoints, setCEndpoints] = useState<AiEndpointKind[]>([
    'chat_completions',
    'open_ai_responses',
    'anthropic_messages',
    'embeddings',
  ]);
  const [cSemEnabled, setCSemEnabled] = useState(false);
  const [cSemMode, setCSemMode] = useState<SemanticCacheMode>('embedding_http');
  const [cSemEndpoint, setCSemEndpoint] = useState('');
  const [cSemModel, setCSemModel] = useState('text-embedding-3-small');
  const [cSemThreshold, setCSemThreshold] = useState('0.92');
  const [cSemFailClosed, setCSemFailClosed] = useState(false);

  useEffect(() => {
    setCTtl(String(cacheConfig.ttl_secs ?? 300));
    setCMaxEntries(String(cacheConfig.max_entries ?? 1000));
    setCSingleflight(cacheConfig.singleflight !== false);
    setCStreaming(Boolean(cacheConfig.cache_streaming));
    setCDeterministic(cacheConfig.require_deterministic !== false);
    setCEndpoints(
      Array.isArray(cacheConfig.endpoints) && cacheConfig.endpoints.length > 0
        ? cacheConfig.endpoints
        : ['chat_completions', 'open_ai_responses', 'anthropic_messages', 'embeddings']
    );
    if (cacheConfig.semantic) {
      setCSemEnabled(true);
      setCSemMode(cacheConfig.semantic.mode || 'embedding_http');
      setCSemEndpoint(cacheConfig.semantic.endpoint || '');
      setCSemModel(cacheConfig.semantic.model || 'text-embedding-3-small');
      setCSemThreshold(String(cacheConfig.semantic.similarity_threshold ?? 0.92));
      setCSemFailClosed(Boolean(cacheConfig.semantic.fail_closed));
    } else {
      setCSemEnabled(false);
    }
  }, [cacheConfig]);

  // Open drawers from parent PageHeader CTA triggers (and immediately consume signal)
  useEffect(() => {
    if (openNewProviderSignal > 0) {
      setEditingProvider(null);
      setInitialPreset(undefined);
      setProvDrawerOpen(true);
      onConsumeNewProviderSignal?.();
    }
  }, [openNewProviderSignal, onConsumeNewProviderSignal]);

  useEffect(() => {
    if (openNewModelSignal > 0) {
      if (ai.providers.length === 0) {
        toast.push('Add at least one AI provider first.', 'info');
        setEditingProvider(null);
        setInitialPreset(undefined);
        setProvDrawerOpen(true);
      } else {
        setEditingModel(null);
        setModelDrawerOpen(true);
      }
      onConsumeNewModelSignal?.();
    }
  }, [openNewModelSignal, ai.providers.length, toast, onConsumeNewModelSignal]);

  // Aggregate Fleet AI node runtime health
  const fleetHealth = useMemo(() => {
    let totalReq = 0;
    let totalCost = 0;
    let cacheHits = 0;
    let cacheMisses = 0;
    let failovers = 0;
    const keyPools = new Map<string, NodeRuntimeAiKeyPool>();
    const cloudTokens = new Map<string, NodeRuntimeAiCloudToken>();
    let activeCooldowns = 0;
    let shadowSent = 0;
    let shadowErrors = 0;

    for (const node of nodes) {
      if (node.status === 'offline') continue;
      const ext = node.runtime_status?.extensions?.ai;
      if (!ext) continue;
      if (ext.totals) {
        totalReq += ext.totals.total_requests || 0;
        totalCost += ext.totals.total_cost_usd || 0;
        cacheHits += ext.totals.total_cache_hits || 0;
        cacheMisses += ext.totals.total_cache_misses || 0;
        failovers += ext.totals.total_failovers || 0;
      }
      for (const kp of ext.key_pools || []) {
        const cur = keyPools.get(kp.provider);
        if (!cur || kp.cooled_down_keys > cur.cooled_down_keys) {
          keyPools.set(kp.provider, kp);
        }
      }
      for (const ct of ext.cloud_tokens || []) {
        cloudTokens.set(ct.provider, ct);
      }
      for (const cd of ext.cooldowns || []) {
        if (cd.in_cooldown) activeCooldowns += 1;
      }
      for (const sh of ext.shadow_stats || []) {
        shadowSent += sh.sent || 0;
        shadowErrors += sh.errors || 0;
      }
    }

    return {
      onlineNodes: nodes.filter((n) => n.status !== 'offline').length,
      totalReq,
      totalCost,
      cacheHits,
      cacheMisses,
      failovers,
      keyPools,
      cloudTokens,
      activeCooldowns,
      shadowSent,
      shadowErrors,
    };
  }, [nodes]);

  const providerContainerEtag = useMemo(
    () => ai.routeResource?.etag || routingEtag || null,
    [ai.routeResource, routingEtag]
  );

  const confirmDeleteProvider = async () => {
    if (!deletingProvider) return;
    setBusy(true);
    setProblem(null);
    try {
      await api.deleteAiProvider(clusterSlug, deletingProvider.slug, {
        etag: providerContainerEtag || undefined,
      });
      toast.push(`Removed provider "${deletingProvider.slug}" from draft`);
      setDeletingProvider(null);
      await Promise.all([onChanged(), onReloadStudio()]);
    } catch (err) {
      setProblem(formatError(err));
      setDeletingProvider(null);
    } finally {
      setBusy(false);
    }
  };

  const confirmDeleteModel = async () => {
    if (!deletingModel) return;
    setBusy(true);
    setProblem(null);
    try {
      if (deletingModel.kind === 'alias') {
        await api.deleteAiModel(clusterSlug, deletingModel.name, {
          etag: routingEtag || undefined,
        });
      } else {
        const nextRules = (routingConfig.rules || []).filter(
          (r) => r.pattern !== deletingModel.name
        );
        const cleanRouting =
          (stripNullsFromValue({ ...routingConfig, rules: nextRules }) as AiModelRouterConfig) ?? {
            rules: nextRules,
          };
        await api.upsertAiRouting(clusterSlug, cleanRouting, {
          etag: routingEtag || undefined,
        });
      }
      toast.push(`Deleted model route "${deletingModel.name}"`);
      setDeletingModel(null);
      await Promise.all([onChanged(), onReloadStudio()]);
    } catch (err) {
      setProblem(formatError(err));
      setDeletingModel(null);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveGlobalRouting = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      const exposed = rExposed
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const cleanRouting =
        (stripNullsFromValue({
          ...routingConfig,
          strategy: rStrategy,
          default_strategy: rStrategy,
          unknown_cost_policy: rUnknownCost,
          include_routing_headers: rIncludeHeaders,
          allow_request_routing_overrides: rAllowOverrides,
          enforce_context_window: rEnforceCtx,
          context_window_safety_margin_tokens: Math.max(0, Number(rSafetyMargin) || 0),
          pricing_sync_namespace: 'ai.pricing',
          use_builtin_pricing: rUseBuiltinPricing,
          exposed_models: exposed,
        }) as AiModelRouterConfig) ?? {};
      await api.upsertAiRouting(clusterSlug, cleanRouting, {
        etag: routingEtag || undefined,
      });
      toast.push('Saved global smart-routing policy');
      await Promise.all([onChanged(), onReloadStudio()]);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const persistProtection = async (next: AiProtectionView, label: string) => {
    setProt(next);
    setBusy(true);
    setProblem(null);
    try {
      await saveAiProtection(clusterSlug, resources, next);
      toast.push(label);
      await Promise.all([onChanged(), onReloadStudio()]);
    } catch (err) {
      setProt(ai.protection);
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveCacheStudio = async (enabled: boolean) => {
    setBusy(true);
    setProblem(null);
    try {
      if (!enabled) {
        await api.deleteAiCache(clusterSlug, { etag: cacheEtag || undefined });
        toast.push('Disabled AI response cache');
      } else {
        const cfg: AiCacheConfig = {
          scope: cacheConfig.scope || 'virtual_key',
          ttl_secs: Math.max(1, Number(cTtl) || 300),
          max_entries: Math.max(1, Number(cMaxEntries) || 1000),
          singleflight: cSingleflight,
          cache_streaming: cStreaming,
          require_deterministic: cDeterministic,
          endpoints: cEndpoints,
          ...(cSemEnabled && cSemEndpoint.trim()
            ? {
                semantic: {
                  mode: cSemMode,
                  endpoint: cSemEndpoint.trim(),
                  ...(cSemModel.trim() ? { model: cSemModel.trim() } : {}),
                  similarity_threshold: Math.min(1, Math.max(0.1, Number(cSemThreshold) || 0.92)),
                  fail_closed: cSemFailClosed,
                },
              }
            : {}),
        };
        const cleanCfg = (stripNullsFromValue(cfg) as AiCacheConfig) ?? cfg;
        await api.upsertAiCache(clusterSlug, cleanCfg, { etag: cacheEtag || undefined });
        toast.push('Saved AI cache settings');
      }
      await Promise.all([onChanged(), onReloadStudio()]);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const clusterUpstreams = useMemo(() => {
    return resources
      .filter((r) => r.kind === 'upstream')
      .map((r) => {
        const s =
          r.spec && typeof r.spec === 'object' && !Array.isArray(r.spec)
            ? (r.spec as Record<string, unknown>)
            : {};
        const name = typeof s.name === 'string' && s.name ? s.name : r.slug;
        const endpoints = Array.isArray(s.endpoints) ? s.endpoints.map(String) : [];
        return { name, endpoints };
      });
  }, [resources]);

  const existingRulePatterns = useMemo(
    () => (Array.isArray(routingConfig.rules) ? routingConfig.rules.map((r) => r.pattern) : []),
    [routingConfig.rules]
  );

  const q = search.trim().toLowerCase();
  const filteredProviders = ai.providers.filter(
    (p) => !q || p.slug.includes(q) || p.preset.includes(q) || p.baseUrl.toLowerCase().includes(q)
  );
  const filteredModels = ai.models.filter(
    (m) =>
      !q ||
      m.name.toLowerCase().includes(q) ||
      m.targets.some((t) => t.provider.includes(q) || (t.model || '').toLowerCase().includes(q))
  );

  return (
    <div>
      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await Promise.all([onChanged(), onReloadStudio()]);
            }}
          />
        </div>
      )}

      {/* Fleet AI Live Runtime Health Pulse (when online nodes report AI stats) */}
      {fleetHealth.onlineNodes > 0 && (
        <div
          className="px-6 py-2.5 flex flex-wrap items-center gap-x-6 gap-y-2 text-[12.5px] tabular"
          style={{
            background: 'var(--surface-subtle)',
            borderBottom: '1px solid var(--border-row)',
          }}
        >
          <span className="inline-flex items-center gap-1.5 font-medium" style={{ color: 'var(--ink-secondary)' }}>
            <Activity size={13} style={{ color: 'var(--brand)' }} />
            <span>Fleet AI Pulse ({fleetHealth.onlineNodes} online)</span>
          </span>
          <span style={{ color: 'var(--ink-muted)' }}>
            Requests <strong style={{ color: 'var(--ink)' }}>{fleetHealth.totalReq.toLocaleString()}</strong>
          </span>
          <span style={{ color: 'var(--ink-muted)' }}>
            Spend <strong style={{ color: 'var(--ink)' }}>{formatUsdPrecise(fleetHealth.totalCost)}</strong>
          </span>
          <span style={{ color: 'var(--ink-muted)' }}>
            Cache Hits <strong style={{ color: 'var(--ok)' }}>{fleetHealth.cacheHits}</strong> / {fleetHealth.cacheHits + fleetHealth.cacheMisses}
          </span>
          {fleetHealth.failovers > 0 && (
            <span style={{ color: 'var(--warn)' }}>
              Failovers <strong>{fleetHealth.failovers}</strong>
            </span>
          )}
          {fleetHealth.activeCooldowns > 0 && (
            <TagPill dot="warn" mono>
              {fleetHealth.activeCooldowns} target cooldown{fleetHealth.activeCooldowns === 1 ? '' : 's'}
            </TagPill>
          )}
          {fleetHealth.shadowSent > 0 && (
            <TagPill dot={fleetHealth.shadowErrors > 0 ? 'warn' : 'info'} mono>
              shadow {fleetHealth.shadowSent} sent
            </TagPill>
          )}
        </div>
      )}

      {/* =================================================================== */}
      {/* VIEW 1: PROVIDERS                                                   */}
      {/* =================================================================== */}
      {mode === 'providers' && (
        <div>
          {ai.providers.length === 0 ? (
            <div className="px-6 py-10 max-w-3xl mx-auto">
              <div className="text-center mb-8">
                <div className="icon-tile mx-auto mb-3" style={{ width: 40, height: 40, borderRadius: 11 }}>
                  <Sparkles size={18} style={{ color: 'var(--brand)' }} />
                </div>
                <h2 className="m-0 text-[16px] font-semibold tracking-tight">
                  Connect your first AI provider
                </h2>
                <p className="m-0 mt-1 text-[13px]" style={{ color: 'var(--ink-muted)' }}>
                  Shunt auto-wires your unified <code className="mono">/v1</code> endpoint across OpenAI, Anthropic, Gemini, Bedrock, and Azure with multi-key pools and Cloud IAM.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {AI_PROVIDER_PRESETS.slice(0, 6).map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => {
                      setEditingProvider(null);
                      setInitialPreset(preset);
                      setProvDrawerOpen(true);
                    }}
                    className="card-quiet p-3.5 text-left cursor-pointer transition-colors hover:bg-[var(--surface-subtle)] flex items-start gap-3"
                  >
                    <div className="icon-tile mono text-[11px] font-semibold" style={{ color: 'var(--ink)' }}>
                      <span
                        className="inline-block w-2 h-2 rounded-full mr-0.5"
                        style={{ background: preset.accentDot }}
                      />
                      {preset.short}
                    </div>
                    <div className="min-w-0">
                      <div className="text-[13.5px] font-semibold" style={{ color: 'var(--ink)' }}>
                        {preset.name}
                      </div>
                      <div className="text-[12px] mt-0.5 line-clamp-2" style={{ color: 'var(--ink-muted)' }}>
                        {preset.tagline}
                      </div>
                    </div>
                  </button>
                ))}
              </div>

              <div className="mt-5 text-center">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setEditingProvider(null);
                    setInitialPreset(undefined);
                    setProvDrawerOpen(true);
                  }}
                >
                  <Plus size={13} />
                  <span>Browse all {AI_PROVIDER_PRESETS.length} providers (DeepSeek, Mistral, Ollama, vLLM…)</span>
                </button>
              </div>
            </div>
          ) : filteredProviders.length === 0 ? (
            <EmptyState
              icon={<Sparkles size={17} />}
              title="No matching providers"
              description="Try clearing your search query or add a new provider."
            />
          ) : (
            <div>
              {filteredProviders.map((p) => {
                const meta = getPresetMeta(p.preset);
                const kp = fleetHealth.keyPools.get(p.slug);
                const ct = fleetHealth.cloudTokens.get(p.slug);

                return (
                  <div
                    key={p.slug}
                    className="row-item row-item-clickable flex-wrap"
                    onClick={() => {
                      setEditingProvider(p);
                      setInitialPreset(undefined);
                      setProvDrawerOpen(true);
                    }}
                  >
                    <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                      <div className="icon-tile mono text-[11px] font-semibold">
                        <span
                          className="inline-block w-1.5 h-1.5 rounded-full mr-0.5"
                          style={{ background: meta.accentDot }}
                        />
                        {meta.short}
                      </div>
                      <span className="mono text-[12.5px] font-semibold shrink-0">{p.slug}</span>
                      <span className="text-[13.5px] font-medium truncate">{meta.name}</span>
                      {p.dialect && <TagPill mono>{p.dialect}</TagPill>}
                      <TagPill dot={p.authKind === 'none' ? 'neutral' : 'ok'}>
                        {p.authSummary}
                      </TagPill>
                      {kp && (
                        <TagPill dot={kp.cooled_down_keys > 0 ? 'warn' : 'ok'} mono>
                          pool {kp.healthy_keys}/{kp.total_keys} healthy
                        </TagPill>
                      )}
                      {ct && (
                        <TagPill dot={ct.error_count > 0 ? 'danger' : ct.cached ? 'ok' : 'neutral'} mono>
                          {ct.auth_kind}: {ct.cached ? `${Math.round(ct.expires_in_ms / 1000)}s ttl` : 'uncached'}
                        </TagPill>
                      )}
                      {p.region && <TagPill mono>{p.region}</TagPill>}
                      {p.dropParams && <TagPill>drop_params</TagPill>}
                    </div>

                    <div
                      className="flex items-center gap-4 shrink-0"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <span
                        className="hidden lg:inline mono text-[12px] max-w-[240px] truncate"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {p.upstreamResolved && p.baseUrl
                          ? p.baseUrl.replace(/^https?:\/\//, '')
                          : 'No linked upstream'}
                      </span>
                      <StatusIndicator
                        tone={p.upstreamResolved ? 'ok' : 'warn'}
                        label={p.upstreamResolved ? 'Ready' : 'Unlinked upstream'}
                      />
                      <button
                        type="button"
                        className="btn-ghost p-1.5"
                        style={{ color: 'var(--ink-muted)' }}
                        aria-label={`Remove ${p.slug}`}
                        title={`Remove ${p.slug}`}
                        onClick={() => setDeletingProvider(p)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* =================================================================== */}
      {/* VIEW 2: MODELS, SMART-ROUTING & PROTECTION                          */}
      {/* =================================================================== */}
      {mode === 'models' && (
        <div>
          {/* Model Aliases & Wildcard Rules */}
          {filteredModels.length === 0 ? (
            <EmptyState
              icon={<Cpu size={17} />}
              title={
                ai.providers.length === 0
                  ? 'Add a provider first'
                  : ai.models.length > 0
                    ? 'No matching model routes'
                    : 'No model aliases or rules yet'
              }
              description={
                ai.providers.length === 0
                  ? 'Connect OpenAI, Anthropic, Bedrock, or another provider before designing smart-routing chains.'
                  : ai.models.length > 0
                    ? 'Try clearing your search query to view all model aliases and rules.'
                    : 'Create a logical model alias like "smart" with priority, weighted, latency, cost, throughput, or headroom routing.'
              }
              action={
                ai.models.length > 0 ? undefined : (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      if (ai.providers.length === 0) {
                        setEditingProvider(null);
                        setInitialPreset(undefined);
                        setProvDrawerOpen(true);
                      } else {
                        setEditingModel(null);
                        setModelDrawerOpen(true);
                      }
                    }}
                  >
                    <Plus size={14} />
                    <span>{ai.providers.length === 0 ? 'Add Provider' : 'New Model Route'}</span>
                  </button>
                )
              }
            />
          ) : (
            <div style={{ borderBottom: '1px solid var(--border-row)' }}>
              {filteredModels.map((m) => (
                <div
                  key={`${m.kind}:${m.name}`}
                  className="row-item row-item-clickable flex-wrap"
                  onClick={() => {
                    setEditingModel(m);
                    setModelDrawerOpen(true);
                  }}
                >
                  <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                    <div className="icon-tile">
                      <Cpu
                        size={14}
                        style={{ color: m.kind === 'alias' ? 'var(--brand)' : 'var(--ink-secondary)' }}
                      />
                    </div>
                    <span className="mono text-[13.5px] font-semibold shrink-0">{m.name}</span>
                    <TagPill dot={m.kind === 'alias' ? 'brand' : 'info'}>
                      {m.kind === 'alias' ? 'alias' : 'pattern'}
                    </TagPill>
                    <span className="mono text-[12.5px] truncate" style={{ color: 'var(--ink-secondary)' }}>
                      {m.targets
                        .map((t) => `${t.provider}${t.model ? `/${t.model}` : ''}`)
                        .join(' → ')}
                    </span>
                    {m.targets.some((t) => t.zdr) && <TagPill dot="ok">ZDR</TagPill>}
                  </div>
                  <div
                    className="flex items-center gap-3 shrink-0"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <TagPill mono>{m.strategy}</TagPill>
                    <span className="hidden sm:inline text-[12px] tabular" style={{ color: 'var(--ink-muted)' }}>
                      {m.targets.length} target{m.targets.length === 1 ? '' : 's'}
                    </span>
                    <button
                      type="button"
                      className="btn-ghost p-1.5"
                      style={{ color: 'var(--ink-muted)' }}
                      aria-label={`Delete ${m.name}`}
                      title={`Delete ${m.name}`}
                      onClick={() => setDeletingModel(m)}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Global Smart-Routing Policy */}
          {ai.providers.length > 0 && (
            <form noValidate onSubmit={handleSaveGlobalRouting} className="px-4 sm:px-6 py-5 space-y-4" style={{ borderBottom: '1px solid var(--border-row)' }}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-[13.5px] font-semibold">Global Smart-Routing Policy</div>
                  <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                    Controls default routing strategy, cost estimation fallback, context-window safety checks, and /v1/models advertisement.
                  </div>
                </div>
                <button
                  type="submit"
                  className="btn btn-sm btn-primary"
                  disabled={busy || studioLoading}
                >
                  {busy ? 'Saving…' : 'Save Routing Policy'}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div>
                  <label className="block text-[12px] font-medium mb-1">Default Strategy</label>
                  <select
                    className="input-base text-[13px]"
                    value={rStrategy}
                    onChange={(e) => setRStrategy(e.target.value as RoutingStrategy)}
                  >
                    {ROUTING_STRATEGIES.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[12px] font-medium mb-1">Unknown Cost Policy</label>
                  <select
                    className="input-base text-[13px]"
                    value={rUnknownCost}
                    onChange={(e) => setRUnknownCost(e.target.value as UnknownCostPolicy)}
                  >
                    <option value="last">Deprioritize unknown cost (last)</option>
                    <option value="free">Treat unknown cost as $0 (free)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[12px] font-medium mb-1">Context Safety Margin</label>
                  <input
                    type="number"
                    min={0}
                    className="input-base mono text-[13px]"
                    value={rSafetyMargin}
                    onChange={(e) => setRSafetyMargin(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium mb-1">Exposed /v1/models</label>
                  <input
                    className="input-base mono text-[13px]"
                    value={rExposed}
                    onChange={(e) => setRExposed(e.target.value)}
                    placeholder="gpt-4o, smart"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-[13px]">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rIncludeHeaders}
                    onChange={(e) => setRIncludeHeaders(e.target.checked)}
                  />
                  <span>Emit <code className="mono">x-shunt-*</code> routing headers</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rAllowOverrides}
                    onChange={(e) => setRAllowOverrides(e.target.checked)}
                  />
                  <span>Allow per-request routing header overrides</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rEnforceCtx}
                    onChange={(e) => setREnforceCtx(e.target.checked)}
                  />
                  <span>Enforce context window filter</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rUseBuiltinPricing}
                    onChange={(e) => setRUseBuiltinPricing(e.target.checked)}
                  />
                  <span>Use built-in + <code className="mono">ai.pricing</code> catalog</span>
                </label>
              </div>
            </form>
          )}

          {/* Gateway Protection & Cache Pipeline Toggles */}
          {ai.providers.length > 0 && (
            <div>
              <div
                className="px-6 pt-5 pb-2 text-[12px] font-semibold uppercase tracking-wider"
                style={{ color: 'var(--ink-muted)' }}
              >
                Gateway Protection &amp; Caching Pipeline
              </div>

              <FeatureToggleRow
                icon={<KeyRound size={15} />}
                title="Virtual Key Authentication"
                description="Require sk-shunt-… keys on /v1 (Bearer or x-api-key), strip client keys before upstream, and sync live via Channel 2."
                tag="ai.virtual_keys"
                checked={prot.virtualKeysEnabled}
                disabled={busy}
                onToggle={(v) =>
                  persistProtection(
                    { ...prot, virtualKeysEnabled: v },
                    v ? 'Enabled Virtual Key Authentication' : 'Disabled Virtual Key Authentication'
                  )
                }
              />

              <FeatureToggleRow
                icon={<RefreshCw size={15} />}
                title="Automatic Failover & Circuit Breaker"
                description="Retry 429/5xx provider errors across your model fallback chain with automatic cooldowns."
                tag={`${Math.round(prot.failoverCooldownMs / 1000)}s cooldown`}
                checked={prot.failoverEnabled}
                disabled={busy}
                onToggle={(v) =>
                  persistProtection(
                    { ...prot, failoverEnabled: v },
                    v ? 'Enabled automatic failover' : 'Disabled automatic failover'
                  )
                }
              >
                <div className="flex flex-wrap items-end gap-3">
                  <div className="w-44">
                    <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                      Cooldown (ms)
                    </label>
                    <input
                      type="number"
                      className="input-base mono text-[13px]"
                      value={prot.failoverCooldownMs}
                      onChange={(e) => setProt({ ...prot, failoverCooldownMs: Number(e.target.value) })}
                    />
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busy}
                    onClick={() => persistProtection(prot, 'Saved failover settings')}
                  >
                    Save
                  </button>
                </div>
              </FeatureToggleRow>

              <FeatureToggleRow
                icon={<Gauge size={15} />}
                title="Token & Request Rate Limiting"
                description="Enforce RPM and token-aware TPM ceilings per virtual key with post-response usage reconciliation."
                tag={`${prot.rateLimitRpm} rpm`}
                checked={prot.rateLimitEnabled}
                disabled={busy}
                onToggle={(v) =>
                  persistProtection(
                    { ...prot, rateLimitEnabled: v },
                    v ? 'Enabled token rate limiting' : 'Disabled token rate limiting'
                  )
                }
              >
                <div className="flex flex-wrap items-end gap-3">
                  <div className="w-36">
                    <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                      Default RPM
                    </label>
                    <input
                      type="number"
                      className="input-base mono text-[13px]"
                      value={prot.rateLimitRpm}
                      onChange={(e) => setProt({ ...prot, rateLimitRpm: Number(e.target.value) })}
                    />
                  </div>
                  <div className="w-40">
                    <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                      Default TPM
                    </label>
                    <input
                      type="number"
                      className="input-base mono text-[13px]"
                      value={prot.rateLimitTpm}
                      onChange={(e) => setProt({ ...prot, rateLimitTpm: Number(e.target.value) })}
                    />
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busy}
                    onClick={() => persistProtection(prot, 'Saved token rate limits')}
                  >
                    Save
                  </button>
                </div>
              </FeatureToggleRow>

              <FeatureToggleRow
                icon={<DollarSign size={15} />}
                title="Spend Budgets & Live Pricing"
                description="Enforce Org/Team/Virtual-Key rolling spend caps backed by Channel 2 ai.budgets and ai.pricing."
                tag={`$${prot.budgetDefaultUsd}/${prot.budgetWindow}`}
                checked={prot.budgetEnabled}
                disabled={busy}
                onToggle={(v) =>
                  persistProtection(
                    { ...prot, budgetEnabled: v },
                    v ? 'Enabled spend budgets' : 'Disabled spend budgets'
                  )
                }
              >
                <div className="flex flex-wrap items-end gap-3">
                  <div className="w-36">
                    <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                      Default Cap (USD)
                    </label>
                    <input
                      type="number"
                      step="0.5"
                      className="input-base mono text-[13px]"
                      value={prot.budgetDefaultUsd}
                      onChange={(e) => setProt({ ...prot, budgetDefaultUsd: Number(e.target.value) })}
                    />
                  </div>
                  <div className="w-36">
                    <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                      Window
                    </label>
                    <select
                      className="input-base text-[13px]"
                      value={prot.budgetWindow}
                      onChange={(e) =>
                        setProt({ ...prot, budgetWindow: e.target.value as TeamBudgetWindow })
                      }
                    >
                      <option value="hourly">Hourly</option>
                      <option value="daily">Daily</option>
                      <option value="monthly">Monthly</option>
                    </select>
                  </div>
                  <div className="w-32">
                    <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                      Enforcement
                    </label>
                    <select
                      className="input-base text-[13px]"
                      value={prot.budgetMode}
                      onChange={(e) =>
                        setProt({ ...prot, budgetMode: e.target.value as 'hard' | 'soft' })
                      }
                    >
                      <option value="hard">Hard (429)</option>
                      <option value="soft">Soft warn</option>
                    </select>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busy}
                    onClick={() => persistProtection(prot, 'Saved spend budget policy')}
                  >
                    Save
                  </button>
                </div>
              </FeatureToggleRow>

              <FeatureToggleRow
                icon={<Zap size={15} />}
                title="Response & Semantic Caching"
                description="Serve identical or semantically similar prompts & embeddings from Shunt's LRU + singleflight cache."
                tag={`${prot.cacheTtlSecs}s TTL`}
                checked={prot.cacheEnabled}
                disabled={busy}
                onToggle={(v) => handleSaveCacheStudio(v)}
              >
                <div className="space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div>
                      <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                        Cache TTL (sec)
                      </label>
                      <input
                        type="number"
                        min={1}
                        className="input-base mono text-[13px]"
                        value={cTtl}
                        onChange={(e) => setCTtl(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[12px] font-medium mb-1" style={{ color: 'var(--ink-secondary)' }}>
                        Max LRU Entries
                      </label>
                      <input
                        type="number"
                        min={1}
                        className="input-base mono text-[13px]"
                        value={cMaxEntries}
                        onChange={(e) => setCMaxEntries(e.target.value)}
                      />
                    </div>
                    <div className="flex flex-col justify-end gap-1.5 text-[12.5px]">
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={cSingleflight}
                          onChange={(e) => setCSingleflight(e.target.checked)}
                        />
                        <span>Singleflight coalescing</span>
                      </label>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={cStreaming}
                          onChange={(e) => setCStreaming(e.target.checked)}
                        />
                        <span>Cache streaming SSE</span>
                      </label>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={cDeterministic}
                          onChange={(e) => setCDeterministic(e.target.checked)}
                        />
                        <span>Require deterministic (temp ≤ 0)</span>
                      </label>
                    </div>
                  </div>

                  <div>
                    <div className="text-[12px] font-medium mb-1.5" style={{ color: 'var(--ink-secondary)' }}>
                      Cached Endpoints
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {AI_ENDPOINT_OPTIONS.map((ep) => {
                        const active = cEndpoints.includes(ep.id);
                        return (
                          <button
                            key={ep.id}
                            type="button"
                            className="btn btn-sm mono text-[11.5px]"
                            style={{
                              background: active ? 'var(--brand-soft)' : 'var(--sheet)',
                              borderColor: active ? 'var(--brand-border)' : 'var(--border)',
                              color: active ? 'var(--brand)' : 'var(--ink-muted)',
                            }}
                            onClick={() =>
                              setCEndpoints(
                                active
                                  ? cEndpoints.filter((x) => x !== ep.id)
                                  : [...cEndpoints, ep.id]
                              )
                            }
                          >
                            {ep.id}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  <div className="card-subtle p-3 space-y-2.5">
                    <label className="flex items-center gap-2 text-[12.5px] font-medium cursor-pointer">
                      <input
                        type="checkbox"
                        checked={cSemEnabled}
                        onChange={(e) => setCSemEnabled(e.target.checked)}
                      />
                      <span>Enable Semantic Similarity Cache</span>
                    </label>
                    {cSemEnabled && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                        <div>
                          <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                            Mode
                          </label>
                          <select
                            className="input-base mono text-[12px]"
                            value={cSemMode}
                            onChange={(e) => setCSemMode(e.target.value as SemanticCacheMode)}
                          >
                            <option value="embedding_http">embedding_http</option>
                            <option value="webhook">webhook</option>
                          </select>
                        </div>
                        <div className="sm:col-span-2">
                          <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                            Embedding / Webhook Endpoint URL
                          </label>
                          <input
                            className="input-base mono text-[12px]"
                            value={cSemEndpoint}
                            onChange={(e) => setCSemEndpoint(e.target.value)}
                            placeholder="http://127.0.0.1:8080/v1/embeddings"
                          />
                        </div>
                        <div>
                          <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                            Similarity Threshold
                          </label>
                          <input
                            type="number"
                            step="0.01"
                            min="0.1"
                            max="1"
                            className="input-base mono text-[12px]"
                            value={cSemThreshold}
                            onChange={(e) => setCSemThreshold(e.target.value)}
                          />
                        </div>
                        <div>
                          <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                            Embedding Model
                          </label>
                          <input
                            className="input-base mono text-[12px]"
                            value={cSemModel}
                            onChange={(e) => setCSemModel(e.target.value)}
                          />
                        </div>
                        <label className="flex items-center gap-2 text-[12px] cursor-pointer pt-4">
                          <input
                            type="checkbox"
                            checked={cSemFailClosed}
                            onChange={(e) => setCSemFailClosed(e.target.checked)}
                          />
                          <span>Fail-closed</span>
                        </label>
                      </div>
                    )}
                  </div>

                  <div className="flex justify-end">
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={busy || studioLoading}
                      onClick={() => handleSaveCacheStudio(true)}
                    >
                      Save Cache Settings
                    </button>
                  </div>
                </div>
              </FeatureToggleRow>

              <FeatureToggleRow
                icon={<Shield size={15} />}
                title="AI Usage Tracker & Audit Logging"
                description="Record per-request token usage, cost_nano_usd, latency, and security audit events."
                tag={prot.auditEnabled ? 'usage + audit' : 'usage'}
                checked={prot.usageTrackerEnabled}
                disabled={busy}
                onToggle={(v) =>
                  persistProtection(
                    { ...prot, usageTrackerEnabled: v },
                    v ? 'Enabled AI usage tracking' : 'Disabled AI usage tracking'
                  )
                }
              />
            </div>
          )}
        </div>
      )}

      {/* Drawers & Confirmations */}
      <ProviderEditorDrawer
        open={provDrawerOpen}
        onClose={() => setProvDrawerOpen(false)}
        clusterSlug={clusterSlug}
        secrets={secrets}
        upstreams={clusterUpstreams}
        existingRulePatterns={existingRulePatterns}
        existingProvider={editingProvider}
        providerEtag={providerContainerEtag}
        initialPreset={initialPreset}
        hasExistingModels={ai.models.length > 0}
        onSaved={async () => {
          await Promise.all([onChanged(), onReloadStudio()]);
        }}
      />

      <ModelRouteDrawer
        open={modelDrawerOpen}
        onClose={() => setModelDrawerOpen(false)}
        clusterSlug={clusterSlug}
        providers={ai.providers}
        upstreams={clusterUpstreams}
        existingModel={editingModel}
        routingEtag={routingEtag}
        onSaved={async () => {
          await Promise.all([onChanged(), onReloadStudio()]);
        }}
      />

      <ConfirmModal
        open={Boolean(deletingProvider)}
        title={`Remove AI provider "${deletingProvider?.slug}"?`}
        message="This removes the provider adapter entry from the cluster draft. Any referencing model targets should also be updated before publishing."
        confirmLabel="Remove Provider"
        busy={busy}
        onConfirm={confirmDeleteProvider}
        onClose={() => setDeletingProvider(null)}
      />

      <ConfirmModal
        open={Boolean(deletingModel)}
        title={`Delete model route "${deletingModel?.name}"?`}
        message="This removes the model alias or wildcard rule from ai-model-router in the cluster draft."
        confirmLabel="Delete Route"
        busy={busy}
        onConfirm={confirmDeleteModel}
        onClose={() => setDeletingModel(null)}
      />
    </div>
  );
}
