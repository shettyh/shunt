import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import {
  AiBudgetRecord,
  AiCacheConfig,
  AiGuardrailsConfig,
  AiModelRouterConfig,
  AiVirtualKey,
  api,
  Cluster,
  NamespaceStateSummary,
  NodeRecord,
  Organization,
  PricingCatalogResponse,
  SecretMeta,
  Team,
  TopologyResource,
} from '../lib/api';
import { extractAiGatewayState } from '../lib/gateway';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import { SearchField, SegmentedTabs, TagPill } from '../components/ui';
import { formatError, ProblemBanner, ProblemState } from '../components/ai/AiShared';
import { AiPlaygroundTab } from '../components/ai/AiPlaygroundTab';
import { BudgetsAndTeamsTab } from '../components/ai/BudgetsAndTeamsTab';
import { FinopsLedgerTab } from '../components/ai/FinopsLedgerTab';
import { GuardrailsStudioTab } from '../components/ai/GuardrailsStudioTab';
import { ModelPricingTab } from '../components/ai/ModelPricingTab';
import { ProvidersAndRoutingTab } from '../components/ai/ProvidersAndRoutingTab';
import { VirtualKeysTab } from '../components/ai/VirtualKeysTab';

type AiTab =
  | 'providers'
  | 'models'
  | 'keys'
  | 'budgets'
  | 'pricing'
  | 'finops'
  | 'playground'
  | 'guardrails';

export function AiGatewayPage({
  org,
  cluster,
  headerCtx,
  resources,
  onChanged,
  onOpenApiWithKey,
}: {
  org: Organization;
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  resources: TopologyResource[];
  onChanged: () => Promise<void>;
  onOpenApiWithKey: (plaintextKey: string) => void;
}) {
  const ai = useMemo(() => extractAiGatewayState(resources), [resources]);

  const [tab, setTab] = useState<AiTab>('providers');
  const [search, setSearch] = useState('');

  // Shared domain data
  const [secrets, setSecrets] = useState<SecretMeta[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [virtualKeys, setVirtualKeys] = useState<AiVirtualKey[]>([]);
  const [vkClusterFilter, setVkClusterFilter] = useState<'all' | 'cluster'>('cluster');
  const [vkTeamFilter, setVkTeamFilter] = useState('');
  const [sessionPlaintextKeys, setSessionPlaintextKeys] = useState<
    Array<{ name: string; plaintext: string }>
  >([]);

  const [budgets, setBudgets] = useState<AiBudgetRecord[]>([]);
  const [pricingCatalog, setPricingCatalog] = useState<PricingCatalogResponse>({
    overrides: [],
    builtin: [],
  });
  const [namespaces, setNamespaces] = useState<NamespaceStateSummary[]>([]);

  // Typed AI Studio state
  const [routingConfig, setRoutingConfig] = useState<AiModelRouterConfig>({});
  const [routingEtag, setRoutingEtag] = useState<string | null>(null);
  const [cacheConfig, setCacheConfig] = useState<AiCacheConfig>({});
  const [cacheEtag, setCacheEtag] = useState<string | null>(null);
  const [guardrailsConfigured, setGuardrailsConfigured] = useState(false);
  const [guardrailsConfig, setGuardrailsConfig] = useState<AiGuardrailsConfig>({});
  const [guardrailsEtag, setGuardrailsEtag] = useState<string | null>(null);
  const [studioLoading, setStudioLoading] = useState(false);

  // Header CTA signals
  const [newProviderSig, setNewProviderSig] = useState(0);
  const [newModelSig, setNewModelSig] = useState(0);
  const [newKeySig, setNewKeySig] = useState(0);
  const [newTeamSig, setNewTeamSig] = useState(0);
  const [newPricingSig, setNewPricingSig] = useState(0);
  const [loadProblem, setLoadProblem] = useState<ProblemState | null>(null);

  const scopeReqRef = useRef(0);
  const vkReqRef = useRef(0);
  const studioReqRef = useRef(0);
  const budgetsReqRef = useRef(0);
  const pricingReqRef = useRef(0);

  const recordLoadErrors = useCallback((labels: string[], reasons: unknown[]) => {
    const first = reasons[0];
    if (!first) return;
    const prob = formatError(first);
    const labelStr = labels.join(', ');
    setLoadProblem({
      ...prob,
      title:
        prob.status === 403
          ? `Restricted access (${labelStr})`
          : `Failed to load ${labelStr}`,
    });
  }, []);

  // Reset cluster/org scoped state immediately when switching cluster or org
  useEffect(() => {
    scopeReqRef.current += 1;
    setSearch('');
    setSecrets([]);
    setNodes([]);
    setTeams([]);
    setVirtualKeys([]);
    setVkTeamFilter('');
    setSessionPlaintextKeys([]);
    setBudgets([]);
    setPricingCatalog({ overrides: [], builtin: [] });
    setNamespaces([]);
    setRoutingConfig({});
    setRoutingEtag(null);
    setCacheConfig({});
    setCacheEtag(null);
    setGuardrailsConfigured(false);
    setGuardrailsConfig({});
    setGuardrailsEtag(null);
    setLoadProblem(null);
  }, [org.slug, cluster.slug]);

  const loadVirtualKeys = useCallback(async () => {
    const reqId = ++vkReqRef.current;
    const scopeId = scopeReqRef.current;
    try {
      const list = await api.listVirtualKeys(org.slug, {
        ...(vkClusterFilter === 'cluster' ? { cluster: cluster.slug } : {}),
        ...(vkTeamFilter ? { team_id: vkTeamFilter } : {}),
      });
      if (reqId !== vkReqRef.current || scopeId !== scopeReqRef.current) return;
      setVirtualKeys(list);
    } catch (err) {
      if (reqId !== vkReqRef.current || scopeId !== scopeReqRef.current) return;
      setVirtualKeys([]);
      recordLoadErrors(['virtual keys'], [err]);
    }
  }, [org.slug, cluster.slug, vkClusterFilter, vkTeamFilter, recordLoadErrors]);

  const loadStudio = useCallback(async () => {
    const reqId = ++studioReqRef.current;
    const scopeId = scopeReqRef.current;
    setStudioLoading(true);
    try {
      const [rt, ch, gr] = await Promise.allSettled([
        api.getAiRouting(cluster.slug),
        api.getAiCache(cluster.slug),
        api.getAiGuardrails(cluster.slug),
      ]);
      if (reqId !== studioReqRef.current || scopeId !== scopeReqRef.current) return;
      const failedLabels: string[] = [];
      const failedReasons: unknown[] = [];
      if (rt.status === 'fulfilled') {
        setRoutingConfig(rt.value.config || {});
        setRoutingEtag(rt.value.etag || null);
      } else {
        failedLabels.push('routing policy');
        failedReasons.push(rt.reason);
      }
      if (ch.status === 'fulfilled') {
        setCacheConfig(ch.value.config || {});
        setCacheEtag(ch.value.etag || null);
      } else {
        failedLabels.push('semantic cache');
        failedReasons.push(ch.reason);
      }
      if (gr.status === 'fulfilled') {
        setGuardrailsConfigured(gr.value.configured);
        setGuardrailsConfig(gr.value.config || {});
        setGuardrailsEtag(gr.value.etag || null);
      } else {
        failedLabels.push('guardrails');
        failedReasons.push(gr.reason);
      }
      if (failedReasons.length > 0) {
        recordLoadErrors(failedLabels, failedReasons);
      }
    } finally {
      if (reqId === studioReqRef.current && scopeId === scopeReqRef.current) {
        setStudioLoading(false);
      }
    }
  }, [cluster.slug, recordLoadErrors]);

  const loadBudgetsAndTeams = useCallback(async () => {
    const reqId = ++budgetsReqRef.current;
    const scopeId = scopeReqRef.current;
    const [tm, bd, ns] = await Promise.allSettled([
      api.listTeams(org.slug),
      api.listAiBudgets(cluster.slug),
      api.listStateNamespaces(cluster.slug),
    ]);
    if (reqId !== budgetsReqRef.current || scopeId !== scopeReqRef.current) return;
    const failedLabels: string[] = [];
    const failedReasons: unknown[] = [];
    if (tm.status === 'fulfilled') setTeams(tm.value);
    else {
      failedLabels.push('teams');
      failedReasons.push(tm.reason);
    }
    if (bd.status === 'fulfilled') setBudgets(bd.value);
    else {
      failedLabels.push('budgets');
      failedReasons.push(bd.reason);
    }
    if (ns.status === 'fulfilled') setNamespaces(ns.value);
    else {
      failedLabels.push('state namespaces');
      failedReasons.push(ns.reason);
    }
    if (failedReasons.length > 0) {
      recordLoadErrors(failedLabels, failedReasons);
    }
  }, [org.slug, cluster.slug, recordLoadErrors]);

  const loadPricing = useCallback(async () => {
    const reqId = ++pricingReqRef.current;
    const scopeId = scopeReqRef.current;
    const [pc, ns] = await Promise.allSettled([
      api.getAiPricing(cluster.slug),
      api.listStateNamespaces(cluster.slug),
    ]);
    if (reqId !== pricingReqRef.current || scopeId !== scopeReqRef.current) return;
    const failedLabels: string[] = [];
    const failedReasons: unknown[] = [];
    if (pc.status === 'fulfilled') setPricingCatalog(pc.value);
    else {
      failedLabels.push('pricing catalog');
      failedReasons.push(pc.reason);
    }
    if (ns.status === 'fulfilled') setNamespaces(ns.value);
    else {
      failedLabels.push('state namespaces');
      failedReasons.push(ns.reason);
    }
    if (failedReasons.length > 0) {
      recordLoadErrors(failedLabels, failedReasons);
    }
  }, [cluster.slug, recordLoadErrors]);

  const loadClusterCore = useCallback(async () => {
    const scopeId = scopeReqRef.current;
    setLoadProblem(null);
    const [sec, nd] = await Promise.allSettled([
      api.listSecrets(org.slug),
      api.listNodes(cluster.slug),
      loadBudgetsAndTeams(),
      loadPricing(),
      loadStudio(),
    ]);
    if (scopeId !== scopeReqRef.current) return;
    const failedLabels: string[] = [];
    const failedReasons: unknown[] = [];
    if (sec.status === 'fulfilled') setSecrets(sec.value);
    else {
      failedLabels.push('secrets');
      failedReasons.push(sec.reason);
    }
    if (nd.status === 'fulfilled') setNodes(nd.value);
    else {
      failedLabels.push('nodes');
      failedReasons.push(nd.reason);
    }
    if (failedReasons.length > 0) {
      recordLoadErrors(failedLabels, failedReasons);
    }
  }, [
    org.slug,
    cluster.slug,
    loadBudgetsAndTeams,
    loadPricing,
    loadStudio,
    recordLoadErrors,
  ]);

  useEffect(() => {
    void loadClusterCore();
  }, [loadClusterCore]);

  useEffect(() => {
    void loadVirtualKeys();
  }, [loadVirtualKeys]);

  const budgetsNsSummary = useMemo(
    () => namespaces.find((n) => n.namespace === 'ai.budgets') || null,
    [namespaces]
  );
  const pricingNsSummary = useMemo(
    () => namespaces.find((n) => n.namespace === 'ai.pricing') || null,
    [namespaces]
  );

  const primaryAction =
    tab === 'providers' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewProviderSig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>Add provider</span>
      </button>
    ) : tab === 'models' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewModelSig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>New model</span>
      </button>
    ) : tab === 'keys' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewKeySig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>Mint key</span>
      </button>
    ) : tab === 'budgets' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewTeamSig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>New team</span>
      </button>
    ) : tab === 'pricing' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewPricingSig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>Add pricing</span>
      </button>
    ) : null;

  const showSearch =
    tab === 'providers' ||
    tab === 'models' ||
    tab === 'keys' ||
    tab === 'budgets' ||
    tab === 'pricing';

  return (
    <div>
      <PageHeader
        title="AI Gateway"
        badge={
          ai.providers.length > 0 ? (
            <TagPill mono dot="brand">
              {ai.routePath}
            </TagPill>
          ) : undefined
        }
        ctx={headerCtx}
        primaryAction={primaryAction}
        controlsLeft={
          <SegmentedTabs
            value={tab}
            onChange={(next) => {
              setTab(next);
              setSearch('');
            }}
            items={[
              { id: 'providers', label: 'Providers', count: ai.providers.length },
              { id: 'models', label: 'Models & Routing', count: ai.models.length },
              { id: 'keys', label: 'Virtual Keys', count: virtualKeys.length },
              { id: 'budgets', label: 'Budgets & Teams', count: teams.length },
              { id: 'pricing', label: 'Pricing', count: pricingCatalog.overrides.length },
              { id: 'finops', label: 'FinOps' },
              { id: 'playground', label: 'Playground' },
              { id: 'guardrails', label: 'Guardrails' },
            ]}
          />
        }
        controlsRight={
          showSearch ? (
            <SearchField
              value={search}
              onChange={setSearch}
              placeholder={
                tab === 'providers'
                  ? 'Search providers'
                  : tab === 'models'
                    ? 'Search models'
                    : tab === 'keys'
                      ? 'Search keys'
                      : tab === 'budgets'
                        ? 'Search teams'
                        : 'Search pricing patterns'
              }
            />
          ) : undefined
        }
      />

      {loadProblem && (
        <div className="mb-4 space-y-2">
          <ProblemBanner problem={loadProblem} onDismiss={() => setLoadProblem(null)} />
          <div className="flex justify-end">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                void loadClusterCore();
                void loadVirtualKeys();
              }}
            >
              <RefreshCw size={12} />
              <span>Retry AI Gateway fetch</span>
            </button>
          </div>
        </div>
      )}

      {(tab === 'providers' || tab === 'models') && (
        <ProvidersAndRoutingTab
          key={`pr-${cluster.slug}`}
          mode={tab}
          clusterSlug={cluster.slug}
          resources={resources}
          ai={ai}
          nodes={nodes}
          secrets={secrets}
          search={search}
          routingConfig={routingConfig}
          routingEtag={routingEtag}
          cacheConfig={cacheConfig}
          cacheEtag={cacheEtag}
          studioLoading={studioLoading}
          openNewProviderSignal={newProviderSig}
          openNewModelSignal={newModelSig}
          onConsumeNewProviderSignal={() => setNewProviderSig(0)}
          onConsumeNewModelSignal={() => setNewModelSig(0)}
          onChanged={onChanged}
          onReloadStudio={loadStudio}
        />
      )}

      {tab === 'keys' && (
        <VirtualKeysTab
          key={`vk-${org.slug}-${cluster.slug}`}
          orgSlug={org.slug}
          cluster={cluster}
          resources={resources}
          ai={ai}
          teams={teams}
          virtualKeys={virtualKeys}
          clusterFilter={vkClusterFilter}
          teamFilter={vkTeamFilter}
          onChangeClusterFilter={setVkClusterFilter}
          onChangeTeamFilter={setVkTeamFilter}
          search={search}
          openNewKeySignal={newKeySig}
          onConsumeNewKeySignal={() => setNewKeySig(0)}
          onChanged={onChanged}
          onReloadKeys={loadVirtualKeys}
          onOpenApiWithKey={onOpenApiWithKey}
          onRememberPlaintextKey={(name, plaintext) =>
            setSessionPlaintextKeys((prev) => [{ name, plaintext }, ...prev.slice(0, 9)])
          }
        />
      )}

      {tab === 'budgets' && (
        <BudgetsAndTeamsTab
          key={`bt-${org.slug}-${cluster.slug}`}
          orgSlug={org.slug}
          cluster={cluster}
          resources={resources}
          ai={ai}
          teams={teams}
          budgets={budgets}
          budgetsNsSummary={budgetsNsSummary}
          search={search}
          openNewTeamSignal={newTeamSig}
          onConsumeNewTeamSignal={() => setNewTeamSig(0)}
          onChanged={onChanged}
          onReloadBudgetsTeams={loadBudgetsAndTeams}
        />
      )}

      {tab === 'pricing' && (
        <ModelPricingTab
          key={`mp-${cluster.slug}`}
          clusterSlug={cluster.slug}
          catalog={pricingCatalog}
          pricingNsSummary={pricingNsSummary}
          search={search}
          openNewPricingSignal={newPricingSig}
          onConsumeNewPricingSignal={() => setNewPricingSig(0)}
          onReloadPricing={loadPricing}
        />
      )}

      {tab === 'finops' && (
        <FinopsLedgerTab
          key={`fn-${org.slug}-${cluster.slug}`}
          orgSlug={org.slug}
          cluster={cluster}
          teams={teams}
          virtualKeys={virtualKeys}
        />
      )}

      {tab === 'playground' && (
        <AiPlaygroundTab
          key={`pg-${cluster.slug}`}
          cluster={cluster}
          ai={ai}
          virtualKeys={virtualKeys}
          sessionPlaintextKeys={sessionPlaintextKeys}
        />
      )}

      {tab === 'guardrails' && (
        <GuardrailsStudioTab
          key={`gr-${cluster.slug}`}
          clusterSlug={cluster.slug}
          guardrailsConfigured={guardrailsConfigured}
          guardrailsConfig={guardrailsConfig}
          guardrailsEtag={guardrailsEtag}
          studioLoading={studioLoading}
          onChanged={onChanged}
          onReloadGuardrails={loadStudio}
        />
      )}
    </div>
  );
}
