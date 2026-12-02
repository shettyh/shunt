import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertOctagon,
  FlaskConical,
  Plus,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  api,
  Cluster,
  McpAgentAcl,
  McpApprovalRecord,
  McpCatalogEntry,
  McpIncidentRecord,
  McpKillSwitchRecord,
  McpServerDto,
  Organization,
  Team,
  TopologyResource,
} from '../lib/api';
import { extractMcpGatewayState } from '../lib/gateway';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import { SearchField, SegmentedTabs, TagPill, useToast } from '../components/ui';
import { McpServersTab } from '../components/mcp/McpServersTab';
import { McpCatalogTab } from '../components/mcp/McpCatalogTab';
import { McpAgentsTab } from '../components/mcp/McpAgentsTab';
import { McpAclMatrixTab } from '../components/mcp/McpAclMatrixTab';
import { McpApprovalsTab } from '../components/mcp/McpApprovalsTab';
import { McpKillSwitchTab } from '../components/mcp/McpKillSwitchTab';
import { McpProtectionTab } from '../components/mcp/McpProtectionTab';
import { McpPolicyTestModal } from '../components/mcp/McpPolicyTestModal';
import { formatError, ProblemBanner, ProblemState } from '../components/mcp/McpShared';

type McpTab =
  | 'servers'
  | 'catalog'
  | 'agents'
  | 'acl'
  | 'approvals'
  | 'killswitch'
  | 'protection';

function approvalStatusRank(status: string): number {
  switch (status) {
    case 'pending':
      return 0;
    case 'approved':
      return 1;
    case 'consumed':
    case 'denied':
    case 'expired':
      return 2;
    default:
      return 0;
  }
}

function pickNewerApproval(
  fromFetch: McpApprovalRecord,
  fromLive: McpApprovalRecord
): McpApprovalRecord {
  if (fromFetch.etag === fromLive.etag) return fromLive;
  const tFetch = Date.parse(fromFetch.updated_at);
  const tLive = Date.parse(fromLive.updated_at);
  if (Number.isFinite(tFetch) && Number.isFinite(tLive) && tFetch !== tLive) {
    return tLive > tFetch ? fromLive : fromFetch;
  }
  const rFetch = approvalStatusRank(fromFetch.status);
  const rLive = approvalStatusRank(fromLive.status);
  if (rFetch !== rLive) {
    return rLive > rFetch ? fromLive : fromFetch;
  }
  if (fromLive.uses_count !== fromFetch.uses_count) {
    return fromLive.uses_count > fromFetch.uses_count ? fromLive : fromFetch;
  }
  return fromLive;
}

export function McpGatewayPage({
  org,
  cluster,
  headerCtx,
  resources,
  onChanged,
}: {
  org: Organization;
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  resources: TopologyResource[];
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const mcp = useMemo(() => extractMcpGatewayState(resources), [resources]);

  const [tab, setTab] = useState<McpTab>('servers');
  const [search, setSearch] = useState('');

  // Typed M3b state
  const [servers, setServers] = useState<McpServerDto[]>([]);
  const [catalog, setCatalog] = useState<McpCatalogEntry[]>([]);
  const [agents, setAgents] = useState<McpAgentAcl[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [approvals, setApprovals] = useState<McpApprovalRecord[]>([]);
  const [killSwitches, setKillSwitches] = useState<McpKillSwitchRecord[]>([]);
  const [includeInactiveKs, setIncludeInactiveKs] = useState(false);
  const [incidents, setIncidents] = useState<McpIncidentRecord[]>([]);
  const [sseState, setSseState] = useState<'connecting' | 'open' | 'reconnecting'>(
    'connecting'
  );
  const [bannerBusy, setBannerBusy] = useState(false);
  const [loadErrors, setLoadErrors] = useState<Record<string, ProblemState>>({});

  // Cross-tab navigation & signals
  const [newServerSig, setNewServerSig] = useState(0);
  const [newAgentSig, setNewAgentSig] = useState(0);
  const [newKsSig, setNewKsSig] = useState(0);
  const [catalogServerFilter, setCatalogServerFilter] = useState<string | undefined>(
    undefined
  );
  const [matrixAgentId, setMatrixAgentId] = useState<string | undefined>(undefined);

  // Policy Test Modal state
  const [policyTestState, setPolicyTestState] = useState<{
    open: boolean;
    agentId?: string;
    tool?: string;
    schema?: Record<string, unknown> | unknown[];
    draftAgent?: McpAgentAcl | null;
  }>({ open: false });

  const clusterReqIdRef = useRef(0);
  const activeClusterSlugRef = useRef(cluster.slug);
  activeClusterSlugRef.current = cluster.slug;
  const activeClusterIdRef = useRef(cluster.id);
  activeClusterIdRef.current = cluster.id;
  const includeInactiveKsRef = useRef(includeInactiveKs);
  includeInactiveKsRef.current = includeInactiveKs;
  const approvalsFetchIdRef = useRef(0);
  const approvalsMutationSeqRef = useRef(0);
  const sseApprovalsBufferRef = useRef<
    Map<string, { seq: number; rec: McpApprovalRecord }>
  >(new Map());

  const setSectionError = useCallback((key: string, err: unknown | null) => {
    setLoadErrors((prev) => {
      if (err === null) {
        if (!(key in prev)) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      }
      return { ...prev, [key]: formatError(err) };
    });
  }, []);

  const loadServers = useCallback(async () => {
    const reqId = clusterReqIdRef.current;
    const targetSlug = cluster.slug;
    try {
      const list = await api.listMcpServers(targetSlug);
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setServers(list);
      setSectionError('servers', null);
    } catch (err) {
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setServers([]);
      setSectionError('servers', err);
    }
  }, [cluster.slug, setSectionError]);

  const loadCatalog = useCallback(async () => {
    const reqId = clusterReqIdRef.current;
    const targetSlug = cluster.slug;
    try {
      const list = await api.listMcpCatalog(targetSlug);
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setCatalog(list);
      setSectionError('catalog', null);
    } catch (err) {
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setCatalog([]);
      setSectionError('catalog', err);
    }
  }, [cluster.slug, setSectionError]);

  const loadAgents = useCallback(async () => {
    const reqId = clusterReqIdRef.current;
    const targetSlug = cluster.slug;
    try {
      const list = await api.listMcpAgents(targetSlug);
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setAgents(list);
      setSectionError('agents', null);
    } catch (err) {
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setAgents([]);
      setSectionError('agents', err);
    }
  }, [cluster.slug, setSectionError]);

  const loadApprovals = useCallback(async () => {
    const reqId = clusterReqIdRef.current;
    const fetchId = ++approvalsFetchIdRef.current;
    const fetchStartSeq = approvalsMutationSeqRef.current;
    const targetSlug = cluster.slug;
    const targetClusterId = cluster.id;
    let list: McpApprovalRecord[];
    try {
      list = await api.listMcpApprovals(targetSlug);
    } catch (err) {
      if (
        reqId !== clusterReqIdRef.current ||
        activeClusterSlugRef.current !== targetSlug ||
        fetchId !== approvalsFetchIdRef.current
      ) {
        return;
      }
      setSectionError('approvals', err);
      return;
    }
    if (
      reqId !== clusterReqIdRef.current ||
      activeClusterSlugRef.current !== targetSlug ||
      fetchId !== approvalsFetchIdRef.current
    ) {
      return;
    }
    setSectionError('approvals', null);
    const midFlight: McpApprovalRecord[] = [];
    for (const [id, entry] of sseApprovalsBufferRef.current.entries()) {
      if (entry.seq > fetchStartSeq && entry.rec.cluster_id === targetClusterId) {
        midFlight.push(entry.rec);
      } else if (entry.seq <= fetchStartSeq) {
        sseApprovalsBufferRef.current.delete(id);
      }
    }
    setApprovals(() => {
      const merged = new Map<string, McpApprovalRecord>();
      for (const item of list) {
        merged.set(item.id, item);
      }
      for (const rec of midFlight) {
        const existing = merged.get(rec.id);
        merged.set(rec.id, existing ? pickNewerApproval(existing, rec) : rec);
      }
      return Array.from(merged.values()).sort(
        (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)
      );
    });
  }, [cluster.slug, cluster.id, setSectionError]);

  const loadKillSwitches = useCallback(
    async (includeInactive = includeInactiveKsRef.current) => {
      const reqId = clusterReqIdRef.current;
      const targetSlug = cluster.slug;
      try {
        const list = await api.listMcpKillSwitches(targetSlug, includeInactive);
        if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
          return;
        }
        setKillSwitches(list);
        setSectionError('kill-switches', null);
      } catch (err) {
        if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
          return;
        }
        setKillSwitches([]);
        setSectionError('kill-switches', err);
      }
    },
    [cluster.slug, setSectionError]
  );

  const loadIncidents = useCallback(async () => {
    const reqId = clusterReqIdRef.current;
    const targetSlug = cluster.slug;
    try {
      const list = await api.listMcpIncidents(targetSlug);
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setIncidents(list);
      setSectionError('incidents', null);
    } catch (err) {
      if (reqId !== clusterReqIdRef.current || activeClusterSlugRef.current !== targetSlug) {
        return;
      }
      setIncidents([]);
      setSectionError('incidents', err);
    }
  }, [cluster.slug, setSectionError]);

  const loadTeams = useCallback(async () => {
    const reqId = clusterReqIdRef.current;
    const targetOrg = org.slug;
    try {
      const list = await api.listTeams(targetOrg);
      if (reqId !== clusterReqIdRef.current) return;
      setTeams(list);
      setSectionError('teams', null);
    } catch (err) {
      if (reqId !== clusterReqIdRef.current) return;
      setTeams([]);
      setSectionError('teams', err);
    }
  }, [org.slug, setSectionError]);

  const loadAll = useCallback(async () => {
    await Promise.all([
      loadServers(),
      loadCatalog(),
      loadAgents(),
      loadApprovals(),
      loadKillSwitches(),
      loadIncidents(),
      loadTeams(),
    ]);
  }, [
    loadServers,
    loadCatalog,
    loadAgents,
    loadApprovals,
    loadKillSwitches,
    loadIncidents,
    loadTeams,
  ]);

  useEffect(() => {
    clusterReqIdRef.current += 1;
    approvalsFetchIdRef.current += 1;
    approvalsMutationSeqRef.current = 0;
    sseApprovalsBufferRef.current.clear();
    setServers([]);
    setCatalog([]);
    setAgents([]);
    setApprovals([]);
    setKillSwitches([]);
    setIncidents([]);
    setIncludeInactiveKs(false);
    includeInactiveKsRef.current = false;
    setBannerBusy(false);
    setLoadErrors({});
    setCatalogServerFilter(undefined);
    setMatrixAgentId(undefined);
    setNewServerSig(0);
    setNewAgentSig(0);
    setNewKsSig(0);
    setPolicyTestState({ open: false });
    void loadAll();
  }, [cluster.slug, loadAll]);

  // Refresh catalog on switching to the Catalog tab and poll briefly while awaiting initial node discovery
  useEffect(() => {
    if (tab !== 'catalog') return;
    void loadCatalog();
    if (catalog.length > 0 || servers.length === 0) return;
    const timer = window.setInterval(() => {
      void loadCatalog();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [tab, catalog.length, servers.length, loadCatalog]);

  // Live SSE Approval Inbox stream
  const upsertApprovalRecord = useCallback((rec: McpApprovalRecord) => {
    if (rec.cluster_id !== activeClusterIdRef.current) return;
    const seq = ++approvalsMutationSeqRef.current;
    sseApprovalsBufferRef.current.set(rec.id, { seq, rec });
    setApprovals((prev) => {
      const idx = prev.findIndex((x) => x.id === rec.id);
      if (idx === -1) return [rec, ...prev];
      const next = [...prev];
      next[idx] = pickNewerApproval(prev[idx], rec);
      return next;
    });
  }, []);

  useEffect(() => {
    if (typeof EventSource === 'undefined') return;
    const targetClusterId = cluster.id;
    let cancelled = false;
    setSseState('connecting');
    const es = new EventSource(api.mcpApprovalsStreamUrl(cluster.slug));
    es.onopen = () => {
      if (cancelled) return;
      setSseState('open');
      void loadApprovals();
    };
    es.addEventListener('approval', (ev) => {
      if (cancelled) return;
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as McpApprovalRecord;
        if (parsed && parsed.id && parsed.cluster_id === targetClusterId) {
          upsertApprovalRecord(parsed);
        }
      } catch {
        // Ignore malformed SSE keep-alive/event frame
      }
    });
    es.onerror = () => {
      if (cancelled) return;
      setSseState('reconnecting');
    };
    return () => {
      cancelled = true;
      es.close();
    };
  }, [cluster.slug, cluster.id, loadApprovals, upsertApprovalRecord]);

  const handleConsumeInitialAgent = useCallback(() => {
    setMatrixAgentId(undefined);
  }, []);

  const pendingApprovalsCount = useMemo(
    () => approvals.filter((a) => a.status === 'pending').length,
    [approvals]
  );

  const activeKillCount = useMemo(
    () => killSwitches.filter((k) => k.active).length,
    [killSwitches]
  );

  const activeIncidents = useMemo(
    () => incidents.filter((i) => i.status === 'active'),
    [incidents]
  );

  const ungovernedCount = useMemo(
    () => catalog.filter((c) => c.ungoverned).length,
    [catalog]
  );

  const handleBannerOneClickKill = async (inc: McpIncidentRecord) => {
    const scope = inc.principal_id
      ? 'principal'
      : inc.session_id
        ? 'session'
        : inc.tool_name
          ? 'tool'
          : inc.server_name
            ? 'server'
            : null;
    const target =
      inc.principal_id || inc.session_id || inc.tool_name || inc.server_name || '';
    if (!scope || !target) {
      setTab('killswitch');
      return;
    }

    setBannerBusy(true);
    try {
      await api.createMcpKillSwitch(cluster.slug, {
        scope,
        target,
        reason: `Incident ${inc.kind}: ${inc.detail || target}`,
        incident_id: inc.id,
      });
      toast.push(`Kill-switch activated for ${scope}="${target}"`);
      await Promise.all([loadKillSwitches(), loadIncidents()]);
    } catch (err) {
      toast.push(formatError(err).message, 'error');
    } finally {
      setBannerBusy(false);
    }
  };

  const primaryAction =
    tab === 'servers' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewServerSig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>Add server</span>
      </button>
    ) : tab === 'agents' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewAgentSig((n) => n + 1)}
      >
        <Plus size={14} />
        <span>New agent</span>
      </button>
    ) : tab === 'killswitch' ? (
      <button
        type="button"
        className="btn btn-danger h-8"
        onClick={() => setNewKsSig((n) => n + 1)}
      >
        <AlertOctagon size={14} />
        <span>Trigger Kill-Switch</span>
      </button>
    ) : null;

  const secondaryAction =
    tab !== 'acl' ? (
      <button
        type="button"
        className="btn h-8"
        onClick={() =>
          setPolicyTestState({
            open: true,
            agentId: agents[0]?.agent_id,
          })
        }
      >
        <FlaskConical size={13} />
        <span>Policy Sandbox</span>
      </button>
    ) : null;

  return (
    <div className="min-w-0">
      <PageHeader
        title="MCP Gateway"
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            {(servers.length > 0 || mcp.servers.length > 0) && (
              <TagPill mono dot="brand">
                {mcp.routePath}
              </TagPill>
            )}
            {pendingApprovalsCount > 0 && (
              <TagPill dot="warn">
                {pendingApprovalsCount} pending approval{pendingApprovalsCount === 1 ? '' : 's'}
              </TagPill>
            )}
            {activeKillCount > 0 && (
              <TagPill dot="danger">{activeKillCount} kill-switch active</TagPill>
            )}
            {ungovernedCount > 0 && (
              <TagPill dot="danger">{ungovernedCount} ungoverned</TagPill>
            )}
          </div>
        }
        ctx={headerCtx}
        primaryAction={primaryAction}
        secondaryAction={secondaryAction}
        controlsLeft={
          <SegmentedTabs
            value={tab}
            onChange={(next) => {
              setNewServerSig(0);
              setNewAgentSig(0);
              setNewKsSig(0);
              if (next !== 'acl') setMatrixAgentId(undefined);
              if (next !== 'catalog') setCatalogServerFilter(undefined);
              setTab(next);
            }}
            items={[
              { id: 'servers', label: 'Servers', count: servers.length },
              { id: 'catalog', label: 'Catalog', count: catalog.length },
              { id: 'agents', label: 'Agents', count: agents.length },
              { id: 'acl', label: 'ACL Matrix' },
              { id: 'approvals', label: 'Approvals', count: pendingApprovalsCount },
              { id: 'killswitch', label: 'Kill-Switch', count: activeKillCount },
              { id: 'protection', label: 'Protection' },
            ]}
          />
        }
        controlsRight={
          tab !== 'protection' ? (
            <SearchField
              value={search}
              onChange={setSearch}
              placeholder={
                tab === 'servers'
                  ? 'Search MCP servers'
                  : tab === 'catalog'
                    ? 'Search tools, resources, prompts'
                    : tab === 'agents'
                      ? 'Search agents'
                      : tab === 'acl'
                        ? 'Filter matrix tools'
                        : tab === 'approvals'
                          ? 'Search approvals & SHA-256'
                          : 'Search kill-switches & incidents'
              }
            />
          ) : undefined
        }
      />

      {/* Active Loop-Breaker / Guardrail Incidents Alert Banner */}
      {activeIncidents.length > 0 && (
        <div
          role="alert"
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
          style={{
            background: 'var(--danger-soft)',
            borderBottom: '1px solid var(--danger-border)',
          }}
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <ShieldAlert
              size={16}
              className="shrink-0 mt-0.5"
              style={{ color: 'var(--danger)' }}
            />
            <div className="min-w-0">
              <div className="text-[13px] font-semibold" style={{ color: 'var(--danger)' }}>
                {activeIncidents.length} active MCP safety incident
                {activeIncidents.length === 1 ? '' : 's'}
              </div>
              <div className="text-[12.5px] truncate" style={{ color: 'var(--ink)' }}>
                {activeIncidents[0].kind}
                {activeIncidents[0].principal_id
                  ? ` · agent ${activeIncidents[0].principal_id}`
                  : ''}
                {activeIncidents[0].tool_name
                  ? ` · tool ${activeIncidents[0].tool_name}`
                  : ''}
                {activeIncidents[0].detail ? ` — ${activeIncidents[0].detail}` : ''}
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={bannerBusy}
              onClick={() => void handleBannerOneClickKill(activeIncidents[0])}
            >
              <AlertOctagon size={12} />
              <span>
                {activeIncidents[0].principal_id ? 'Kill Agent Now' : 'Mitigate Now'}
              </span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setTab('killswitch')}
            >
              View Incidents
            </button>
          </div>
        </div>
      )}

      {Object.keys(loadErrors).length > 0 && (() => {
        const entries = Object.entries(loadErrors);
        const first = entries[0][1];
        const allForbidden = entries.every(([, p]) => p.status === 403);
        const labels = entries.map(([k]) => k).join(', ');
        return (
          <div className="mb-4 space-y-2">
            <ProblemBanner
              problem={{
                ...first,
                title: allForbidden
                  ? `Restricted access (${labels})`
                  : `Failed to load ${labels}`,
              }}
              onDismiss={() => setLoadErrors({})}
            />
            <div className="flex justify-end">
              <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
                <RefreshCw size={12} />
                <span>Retry MCP Gateway fetch</span>
              </button>
            </div>
          </div>
        );
      })()}

      {/* TAB 1: SERVERS */}
      {tab === 'servers' && (
        <McpServersTab
          key={`servers-${cluster.slug}`}
          cluster={cluster}
          resources={resources}
          servers={servers}
          search={search}
          openNewSignal={newServerSig}
          onChanged={onChanged}
          onReloadAll={loadAll}
          onOpenCatalogForServer={(serverSlug) => {
            setCatalogServerFilter(serverSlug);
            setTab('catalog');
          }}
        />
      )}

      {/* TAB 2: CATALOG */}
      {tab === 'catalog' && (
        <McpCatalogTab
          key={`catalog-${cluster.slug}`}
          cluster={cluster}
          servers={servers}
          catalog={catalog}
          search={search}
          initialServerFilter={catalogServerFilter}
          onReloadCatalog={loadCatalog}
          onOpenPolicyTest={(toolName, schema) =>
            setPolicyTestState({
              open: true,
              agentId: agents[0]?.agent_id,
              tool: toolName,
              schema,
            })
          }
          onOpenAclMatrix={() => {
            setMatrixAgentId(undefined);
            setTab('acl');
          }}
        />
      )}

      {/* TAB 3: AGENTS */}
      {tab === 'agents' && (
        <McpAgentsTab
          key={`agents-${cluster.slug}`}
          cluster={cluster}
          servers={servers}
          agents={agents}
          teams={teams}
          search={search}
          openNewSignal={newAgentSig}
          onReloadAgents={loadAgents}
          onOpenMatrixForAgent={(agentId) => {
            setMatrixAgentId(agentId);
            setTab('acl');
          }}
        />
      )}

      {/* TAB 4: VISUAL ACL MATRIX & SCHEMA-AWARE ARG RULE BUILDER */}
      {tab === 'acl' && (
        <McpAclMatrixTab
          key={`acl-${cluster.slug}`}
          cluster={cluster}
          resources={resources}
          servers={servers}
          catalog={catalog}
          agents={agents}
          search={search}
          initialAgentId={matrixAgentId}
          onConsumeInitialAgent={handleConsumeInitialAgent}
          onReloadAgents={loadAgents}
          onReloadCatalog={loadCatalog}
          onChangedTopology={async () => {
            await Promise.all([onChanged(), loadServers()]);
          }}
          onOpenPolicyTest={(opts) =>
            setPolicyTestState({
              open: true,
              agentId: opts.agentId,
              tool: opts.tool,
              schema: opts.schema,
              draftAgent: opts.draftAgent,
            })
          }
        />
      )}

      {/* TAB 5: HUMAN-IN-THE-LOOP APPROVAL INBOX */}
      {tab === 'approvals' && (
        <McpApprovalsTab
          key={`approvals-${cluster.slug}`}
          cluster={cluster}
          approvals={approvals}
          sseState={sseState}
          search={search}
          onApprovalMutated={upsertApprovalRecord}
          onReloadApprovals={loadApprovals}
        />
      )}

      {/* TAB 6: KILL-SWITCH & LOOP-BREAKER INCIDENTS */}
      {tab === 'killswitch' && (
        <McpKillSwitchTab
          key={`killswitch-${cluster.slug}`}
          cluster={cluster}
          servers={servers}
          catalog={catalog}
          agents={agents}
          killSwitches={killSwitches}
          incidents={incidents}
          includeInactive={includeInactiveKs}
          onToggleIncludeInactive={(next) => {
            setIncludeInactiveKs(next);
            includeInactiveKsRef.current = next;
            void loadKillSwitches(next);
          }}
          search={search}
          openModalSignal={newKsSig}
          onReloadKillSwitches={() => loadKillSwitches()}
          onReloadIncidents={loadIncidents}
        />
      )}

      {/* TAB 7: PROTECTION */}
      {tab === 'protection' && (
        <McpProtectionTab
          key={`protection-${cluster.slug}`}
          cluster={cluster}
          resources={resources}
          onChanged={async () => {
            await Promise.all([onChanged(), loadServers()]);
          }}
          onOpenNewServer={() => {
            setTab('servers');
            setNewServerSig((n) => n + 1);
          }}
        />
      )}

      {/* POLICY DRY-RUN MODAL */}
      <McpPolicyTestModal
        key={`policy-test-${cluster.slug}`}
        open={policyTestState.open}
        onClose={() => setPolicyTestState({ open: false })}
        cluster={cluster}
        agents={agents}
        catalog={catalog}
        initialAgentId={policyTestState.agentId}
        initialTool={policyTestState.tool}
        initialSchema={policyTestState.schema}
        draftAgentOverride={policyTestState.draftAgent}
      />
    </div>
  );
}
