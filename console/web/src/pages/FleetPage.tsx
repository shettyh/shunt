import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cpu,
  KeyRound,
  Plus,
  RefreshCw,
  Server,
  Tag,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  BootstrapTokenMeta,
  Cluster,
  CreatedBootstrapToken,
  formatRelativeTime,
  NodeRecord,
  NodeStatus,
  shortDigest,
} from '../lib/api';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import {
  ConnectCommandBox,
  Drawer,
  EmptyState,
  Modal,
  SearchField,
  SegmentedTabs,
  StatusIndicator,
  TagPill,
  useToast,
} from '../components/ui';
import {
  ConfirmModal,
  formatError,
  ProblemBanner,
  ProblemState,
} from '../components/ai/AiShared';

type FleetTab = 'nodes' | 'tokens';
type FleetFilter = 'all' | 'issues' | 'canary';

function statusTone(status: NodeStatus): { tone: 'ok' | 'warn' | 'danger' | 'neutral'; label: string } {
  switch (status) {
    case 'synced':
      return { tone: 'ok', label: 'Synced' };
    case 'converging':
      return { tone: 'warn', label: 'Converging' };
    case 'lagging':
      return { tone: 'warn', label: 'Lagging' };
    case 'drifted':
      return { tone: 'danger', label: 'Drifted' };
    default:
      return { tone: 'neutral', label: 'Offline' };
  }
}

function formatUsToMs(us: number): string {
  if (!Number.isFinite(us) || us <= 0) return '—';
  if (us < 1000) return `${us} µs`;
  return `${(us / 1000).toFixed(1)} ms`;
}

export function FleetPage({
  cluster,
  headerCtx,
  openConnectModal,
  onConnectModalClose,
  onOpenConnectModal,
}: {
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  openConnectModal: boolean;
  onConnectModalClose: () => void;
  onOpenConnectModal: () => void;
}) {
  const toast = useToast();
  const [tab, setTab] = useState<FleetTab>('nodes');
  const [nodeFilter, setNodeFilter] = useState<FleetFilter>('all');
  const [search, setSearch] = useState('');
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [tokens, setTokens] = useState<BootstrapTokenMeta[]>([]);
  const [loading, setLoading] = useState(true);

  // Connect Node modal
  const [tokenName, setTokenName] = useState('fleet-enrollment');
  const [tokenLabels, setTokenLabels] = useState('ring=stable');
  const [tokenHours, setTokenHours] = useState('720');
  const [tokenMaxUses, setTokenMaxUses] = useState('');
  const [createdToken, setCreatedToken] = useState<CreatedBootstrapToken | null>(null);
  const [creatingToken, setCreatingToken] = useState(false);
  const [tokenFormError, setTokenFormError] = useState<ProblemState | null>(null);

  // Labels modal
  const [editingNode, setEditingNode] = useState<NodeRecord | null>(null);
  const [editLabelsStr, setEditLabelsStr] = useState('');
  const [savingLabels, setSavingLabels] = useState(false);

  // Diagnostics drawer
  const [diagNode, setDiagNode] = useState<NodeRecord | null>(null);
  const [nodesProblem, setNodesProblem] = useState<ProblemState | null>(null);
  const [tokensProblem, setTokensProblem] = useState<ProblemState | null>(null);
  const [confirmAction, setConfirmAction] = useState<
    | { kind: 'delete-node'; node: NodeRecord }
    | { kind: 'revoke-token'; id: string }
    | null
  >(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const reqIdRef = useRef(0);
  const activeClusterRef = useRef(cluster.slug);
  activeClusterRef.current = cluster.slug;

  const load = async (silent = false) => {
    const reqId = ++reqIdRef.current;
    const targetSlug = cluster.slug;
    if (!silent) setLoading(true);
    try {
      const [nRes, tRes] = await Promise.allSettled([
        api.listNodes(targetSlug),
        api.listBootstrapTokens(targetSlug),
      ]);
      if (reqId !== reqIdRef.current || activeClusterRef.current !== targetSlug) return;
      if (nRes.status === 'fulfilled') {
        const n = nRes.value;
        setNodes(n);
        setNodesProblem(null);
        setDiagNode((prev) => (prev ? n.find((x) => x.id === prev.id) || null : null));
      } else {
        setNodes([]);
        setNodesProblem(formatError(nRes.reason));
        if (!silent) toast.push(formatError(nRes.reason).message, 'error');
      }
      if (tRes.status === 'fulfilled') {
        setTokens(tRes.value);
        setTokensProblem(null);
      } else {
        setTokens([]);
        setTokensProblem(formatError(tRes.reason));
      }
    } finally {
      if (!silent && reqId === reqIdRef.current && activeClusterRef.current === targetSlug) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    reqIdRef.current += 1;
    setNodes([]);
    setTokens([]);
    setDiagNode(null);
    setEditingNode(null);
    setEditLabelsStr('');
    setSearch('');
    setNodeFilter('all');
    setCreatedToken(null);
    setTokenFormError(null);
    setNodesProblem(null);
    setTokensProblem(null);
    setConfirmAction(null);
    void load();
    const id = window.setInterval(() => void load(true), 5000);
    return () => window.clearInterval(id);
  }, [cluster.slug]);

  const parseLabels = (raw: string): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const part of raw.split(',').map((s) => s.trim()).filter(Boolean)) {
      const idx = part.indexOf('=');
      if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
    return out;
  };

  const toggleLabelChip = (kv: string) => {
    const [k, v] = kv.split('=');
    const map = parseLabels(editLabelsStr);
    if (map[k] === v) {
      delete map[k];
    } else {
      map[k] = v;
    }
    setEditLabelsStr(
      Object.entries(map)
        .map(([key, val]) => `${key}=${val}`)
        .join(',')
    );
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setTokenFormError(null);
    const cleanName = tokenName.trim();
    if (!cleanName) {
      setTokenFormError({ message: 'Token Name is required.' });
      return;
    }
    const maxUsesRaw = tokenMaxUses.trim();
    const maxUsesNum = maxUsesRaw ? Number(maxUsesRaw) : null;
    if (maxUsesRaw && (!Number.isInteger(maxUsesNum) || (maxUsesNum ?? 0) < 1)) {
      setTokenFormError({ message: 'Max Uses must be a positive integer.' });
      return;
    }
    const hoursNum = tokenHours.trim() ? Number(tokenHours.trim()) : 0;
    if (!Number.isFinite(hoursNum) || hoursNum < 0) {
      setTokenFormError({ message: 'Expiry hours must be 0 or a positive number.' });
      return;
    }
    setCreatingToken(true);
    try {
      const res = await api.createBootstrapToken(cluster.slug, {
        name: cleanName,
        default_labels: parseLabels(tokenLabels),
        max_uses: maxUsesNum && maxUsesNum > 0 ? maxUsesNum : null,
        expires_in_hours: hoursNum > 0 ? hoursNum : null,
      });
      setCreatedToken(res);
      toast.push('Bootstrap token generated');
      void load(true);
    } catch (err) {
      const prob = formatError(err);
      setTokenFormError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setCreatingToken(false);
    }
  };

  const handleSaveLabels = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!editingNode || savingLabels) return;
    setSavingLabels(true);
    try {
      await api.updateNodeLabels(cluster.slug, editingNode.id, parseLabels(editLabelsStr));
      toast.push(`Updated labels for ${editingNode.name}`);
      setEditingNode(null);
      void load(true);
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setSavingLabels(false);
    }
  };

  const handleDeleteNode = (node: NodeRecord) => {
    setConfirmAction({ kind: 'delete-node', node });
  };

  const handleRevokeToken = (id: string) => {
    setConfirmAction({ kind: 'revoke-token', id });
  };

  const handleExecuteConfirm = async () => {
    if (!confirmAction || confirmBusy) return;
    setConfirmBusy(true);
    try {
      if (confirmAction.kind === 'delete-node') {
        await api.deleteNode(cluster.slug, confirmAction.node.id);
        toast.push(`Removed ${confirmAction.node.name}`);
        if (diagNode?.id === confirmAction.node.id) setDiagNode(null);
      } else {
        await api.revokeBootstrapToken(cluster.slug, confirmAction.id);
        toast.push('Enrollment token revoked');
      }
      setConfirmAction(null);
      void load(true);
    } catch (err) {
      toast.push(formatError(err).message, 'error');
    } finally {
      setConfirmBusy(false);
    }
  };

  const q = search.trim().toLowerCase();
  const filteredNodes = nodes.filter((n) => {
    if (nodeFilter === 'issues' && n.status !== 'drifted' && n.status !== 'lagging' && !n.last_reload_error) {
      return false;
    }
    if (nodeFilter === 'canary' && n.labels.ring !== 'canary') {
      return false;
    }
    if (!q) return true;
    const labelStr = Object.entries(n.labels)
      .map(([k, v]) => `${k}=${v}`)
      .join(' ')
      .toLowerCase();
    return n.name.toLowerCase().includes(q) || n.id.toLowerCase().includes(q) || labelStr.includes(q);
  });

  const filteredTokens = tokens.filter(
    (t) => !q || t.name.toLowerCase().includes(q) || t.prefix.toLowerCase().includes(q)
  );

  const ringEntries = Object.entries(cluster.ring_assignments || {});
  const issuesCount = nodes.filter((n) => n.status === 'drifted' || n.status === 'lagging' || Boolean(n.last_reload_error)).length;
  const canaryCount = nodes.filter((n) => n.labels.ring === 'canary').length;

  const diagUpstreams = diagNode?.runtime_status?.upstreams ?? [];
  const diagAi = diagNode?.runtime_status?.extensions?.ai;
  const diagMcp = diagNode?.runtime_status?.extensions?.mcp;
  const parsedEditLabels = parseLabels(editLabelsStr);

  return (
    <div>
      <PageHeader
        title="Fleet"
        ctx={headerCtx}
        secondaryAction={
          <button type="button" className="btn h-8 px-2.5" onClick={() => load()} title="Refresh">
            <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
          </button>
        }
        primaryAction={
          <button
            type="button"
            className="btn btn-primary h-8"
            onClick={() => {
              setCreatedToken(null);
              onOpenConnectModal();
            }}
          >
            <Plus size={14} />
            <span>Connect node</span>
          </button>
        }
        controlsLeft={
          <SegmentedTabs
            value={tab}
            onChange={setTab}
            items={[
              { id: 'nodes', label: 'Nodes', count: nodes.length },
              { id: 'tokens', label: 'Enrollment Tokens', count: tokens.length },
            ]}
          />
        }
        controlsRight={<SearchField value={search} onChange={setSearch} placeholder="Search fleet" />}
      />

      {tab === 'nodes' && (
        <div>
          {nodesProblem && (
            <div className="p-4 sm:px-6 space-y-2" style={{ borderBottom: '1px solid var(--border-row)' }}>
              <ProblemBanner problem={nodesProblem} onDismiss={() => setNodesProblem(null)} />
              <div className="flex justify-end">
                <button type="button" className="btn btn-sm" onClick={() => void load()}>
                  <RefreshCw size={12} />
                  <span>Retry nodes</span>
                </button>
              </div>
            </div>
          )}
          {/* Ring Assignments & Quick Filter Strip */}
          {nodes.length > 0 && (
            <div
              className="px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3 text-[12.5px]"
              style={{ borderBottom: '1px solid var(--border-row)', background: 'var(--surface-subtle)' }}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium" style={{ color: 'var(--ink-muted)' }}>
                  {nodes.length} enrolled
                </span>
                {ringEntries.map(([ring, rev]) => (
                  <TagPill key={ring} mono dot={ring === '*' ? 'ok' : 'brand'}>
                    {ring} → v{rev}
                  </TagPill>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  className={`btn btn-sm ${nodeFilter === 'all' ? 'btn-primary' : ''}`}
                  onClick={() => setNodeFilter('all')}
                >
                  All ({nodes.length})
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${nodeFilter === 'issues' ? 'btn-primary' : ''}`}
                  onClick={() => setNodeFilter('issues')}
                >
                  Drifted / Errors ({issuesCount})
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${nodeFilter === 'canary' ? 'btn-primary' : ''}`}
                  onClick={() => setNodeFilter('canary')}
                >
                  Canary ({canaryCount})
                </button>
              </div>
            </div>
          )}

          {filteredNodes.length === 0 ? (
            <EmptyState
              icon={<Server size={17} />}
              title={nodes.length === 0 ? `No nodes enrolled in ${cluster.slug}` : 'No matching nodes'}
              description={
                nodes.length === 0
                  ? 'Start any stateless shunt binary with --control-plane. Nodes connect outbound-only and pull signed releases automatically.'
                  : 'Clear your search or ring filter to view all enrolled nodes.'
              }
              action={
                nodes.length === 0 ? (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      setCreatedToken(null);
                      onOpenConnectModal();
                    }}
                  >
                    <Terminal size={14} />
                    <span>Connect First Node</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setSearch('');
                      setNodeFilter('all');
                    }}
                  >
                    Reset Filters
                  </button>
                )
              }
            />
          ) : (
            <div>
              {filteredNodes.map((node) => {
                const st = statusTone(node.status);
                const ups = node.runtime_status?.upstreams ?? [];
                const totalEp = ups.reduce((acc, u) => acc + (u.total_endpoints || 0), 0);
                const healthyEp = ups.reduce((acc, u) => acc + (u.healthy_endpoints || 0), 0);
                const activeCooldowns = (node.runtime_status?.extensions?.ai?.cooldowns ?? []).filter(
                  (c) => c.in_cooldown
                ).length;

                return (
                  <div key={node.id} style={{ borderBottom: '1px solid var(--border-row)' }} className="last:border-b-0">
                    <div className="row-item flex-wrap" style={{ borderBottom: 'none' }}>
                      <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                        <div className="icon-tile">
                          <Server size={14} />
                        </div>
                        <span className="text-[14px] font-medium truncate">{node.name}</span>
                        <TagPill mono dot={node.target_revision && node.target_revision !== node.active_revision ? 'warn' : 'ok'}>
                          v{node.active_revision}
                          {node.target_revision != null && node.target_revision !== node.active_revision
                            ? ` → v${node.target_revision}`
                            : ''}
                        </TagPill>
                        <span className="hidden xl:inline mono text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                          {shortDigest(node.active_digest)}
                        </span>
                        {ups.length > 0 && (
                          <TagPill mono dot={healthyEp === totalEp ? 'ok' : 'warn'}>
                            {healthyEp}/{totalEp} ep
                          </TagPill>
                        )}
                        {activeCooldowns > 0 && (
                          <TagPill dot="warn" mono>
                            {activeCooldowns} cooldown{activeCooldowns === 1 ? '' : 's'}
                          </TagPill>
                        )}
                        {Object.entries(node.labels).map(([k, v]) => (
                          <TagPill key={k} mono dot={k === 'ring' && v === 'canary' ? 'brand' : undefined}>
                            {k}={v}
                          </TagPill>
                        ))}
                      </div>

                      <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                        <StatusIndicator tone={st.tone} label={st.label} />
                        <span className="hidden md:inline text-[12px] tabular w-16 text-right" style={{ color: 'var(--ink-muted)' }}>
                          {formatRelativeTime(node.last_heartbeat_at)}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setDiagNode(node)}
                        >
                          <Activity size={12} />
                          <span>Diagnostics</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setEditingNode(node);
                            setEditLabelsStr(
                              Object.entries(node.labels)
                                .map(([k, v]) => `${k}=${v}`)
                                .join(',')
                            );
                          }}
                        >
                          <Tag size={12} />
                          <span>Labels</span>
                        </button>
                        <button
                          type="button"
                          className="btn-ghost p-1.5"
                          style={{ color: 'var(--ink-muted)' }}
                          aria-label={`Remove ${node.name}`}
                          onClick={() => handleDeleteNode(node)}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>

                    {node.last_reload_error && (
                      <div
                        className="mx-6 mb-3 px-3.5 py-2 rounded-lg text-[12.5px] flex flex-wrap items-center justify-between gap-2"
                        style={{
                          background: 'var(--danger-soft)',
                          border: '1px solid var(--danger-border)',
                          color: 'var(--danger)',
                        }}
                      >
                        <div className="flex items-start gap-2 min-w-0 flex-1">
                          <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                          <span className="mono break-all">{node.last_reload_error}</span>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger shrink-0"
                          onClick={() => setDiagNode(node)}
                        >
                          Inspect Error
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'tokens' && (
        <div>
          {tokensProblem && (
            <div className="p-4 sm:px-6 space-y-2" style={{ borderBottom: '1px solid var(--border-row)' }}>
              <ProblemBanner problem={tokensProblem} onDismiss={() => setTokensProblem(null)} />
              <div className="flex justify-end">
                <button type="button" className="btn btn-sm" onClick={() => void load()}>
                  <RefreshCw size={12} />
                  <span>Retry tokens</span>
                </button>
              </div>
            </div>
          )}
          {filteredTokens.length === 0 ? (
            tokensProblem && tokens.length === 0 ? null : (
              <EmptyState
                icon={<KeyRound size={17} />}
                title={tokens.length === 0 ? 'No enrollment tokens' : 'No matching enrollment tokens'}
                description={
                  tokens.length === 0
                    ? 'Generate a scoped bootstrap token to enroll Shunt data-plane instances into this cluster.'
                    : 'Clear your search query to view all enrollment tokens.'
                }
                action={
                  tokens.length === 0 ? (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => {
                        setCreatedToken(null);
                        setTokenFormError(null);
                        onOpenConnectModal();
                      }}
                    >
                      <Plus size={14} />
                      <span>Generate Token</span>
                    </button>
                  ) : (
                    <button type="button" className="btn" onClick={() => setSearch('')}>
                      Clear search
                    </button>
                  )
                }
              />
            )
          ) : (
            <div>
              {filteredTokens.map((t) => (
                <div key={t.id} className="row-item flex-wrap">
                  <div className="flex flex-wrap items-center gap-3 min-w-0">
                    <div className="icon-tile">
                      <KeyRound size={14} />
                    </div>
                    <span className="text-[14px] font-medium truncate">{t.name}</span>
                    <TagPill mono>{t.prefix}</TagPill>
                    <span className="mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      {t.uses_count}
                      {t.max_uses ? `/${t.max_uses}` : ''} uses
                    </span>
                    {Object.entries(t.default_labels || {}).map(([k, v]) => (
                      <TagPill key={k} mono dot={k === 'ring' && v === 'canary' ? 'brand' : undefined}>
                        {k}={v}
                      </TagPill>
                    ))}
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="hidden md:inline text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      {t.expires_at ? `expires ${formatRelativeTime(t.expires_at)}` : `created ${formatRelativeTime(t.created_at)}`}
                    </span>
                    <StatusIndicator
                      tone={t.revoked_at ? 'danger' : 'ok'}
                      label={t.revoked_at ? 'Revoked' : 'Active'}
                    />
                    {!t.revoked_at && (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={() => handleRevokeToken(t.id)}
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Node Runtime Diagnostics Drawer */}
      <Drawer
        open={Boolean(diagNode)}
        onClose={() => setDiagNode(null)}
        title={`Runtime Diagnostics · ${diagNode?.name || ''}`}
        subtitle={
          diagNode
            ? `v${diagNode.active_revision} · ${shortDigest(diagNode.active_digest)} · shunt ${diagNode.shunt_version || 'unknown'}`
            : ''
        }
        widthClass="max-w-2xl"
      >
        {diagNode && (
          <div className="space-y-5">
            {/* Reload Error Panel */}
            {diagNode.last_reload_error && (
              <section
                className="p-3.5 rounded-xl space-y-2"
                style={{
                  background: 'var(--danger-soft)',
                  border: '1px solid var(--danger-border)',
                }}
              >
                <div className="flex items-center gap-2 text-[13px] font-semibold" style={{ color: 'var(--danger)' }}>
                  <AlertTriangle size={15} />
                  <span>Last Config Reload Error</span>
                </div>
                <pre
                  className="m-0 text-[12px] mono whitespace-pre-wrap break-all"
                  style={{ color: 'var(--ink)' }}
                >
                  {diagNode.last_reload_error}
                </pre>
                <div className="text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                  Active revision: <span className="mono">v{diagNode.active_revision}</span>
                  {diagNode.target_revision != null && (
                    <>
                      {' '}· Target revision: <span className="mono">v{diagNode.target_revision}</span>
                    </>
                  )}
                </div>
              </section>
            )}

            {/* Upstreams Health & Active Probes */}
            <section className="space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="m-0 text-[13px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                  Upstream Pools
                </h3>
                <span className="text-[12px] tabular" style={{ color: 'var(--ink-muted)' }}>
                  {diagUpstreams.length} pool{diagUpstreams.length === 1 ? '' : 's'}
                </span>
              </div>
              {diagUpstreams.length === 0 ? (
                <div className="card-subtle p-3.5 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                  No upstream pools reported in latest heartbeat.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {diagUpstreams.map((up) => (
                    <div key={up.id} className="card-quiet p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="mono text-[13px] font-semibold">{up.id}</span>
                        <div className="flex items-center gap-2">
                          <TagPill
                            dot={up.healthy_endpoints === up.total_endpoints ? 'ok' : up.healthy_endpoints === 0 ? 'danger' : 'warn'}
                            mono
                          >
                            {up.healthy_endpoints}/{up.total_endpoints} healthy
                          </TagPill>
                          {typeof up.active_probe_ms === 'number' && (
                            <TagPill mono>probe {up.active_probe_ms.toFixed(1)} ms</TagPill>
                          )}
                        </div>
                      </div>
                      {up.endpoints && up.endpoints.length > 0 && (
                        <div className="overflow-x-auto">
                          <table className="w-full text-[12px] border-collapse">
                            <thead>
                              <tr style={{ color: 'var(--ink-muted)', borderBottom: '1px solid var(--border-row)' }}>
                                <th className="text-left py-1.5 font-medium">Endpoint</th>
                                <th className="text-left py-1.5 font-medium">Status</th>
                                <th className="text-right py-1.5 font-medium">Weight</th>
                                <th className="text-right py-1.5 font-medium">Failures</th>
                                <th className="text-right py-1.5 font-medium">Probe Latency</th>
                              </tr>
                            </thead>
                            <tbody>
                              {up.endpoints.map((ep, idx) => (
                                <tr key={`${ep.url}-${idx}`} style={{ borderBottom: '1px solid var(--border-row)' }}>
                                  <td className="py-1.5 pr-2 mono">{ep.url}</td>
                                  <td className="py-1.5 pr-2">
                                    <div className="flex items-center gap-1.5">
                                      <TagPill dot={ep.healthy ? 'ok' : 'danger'} mono>
                                        {ep.healthy ? 'UP' : 'DOWN'}
                                      </TagPill>
                                      {!ep.active_healthy && <TagPill dot="warn">active fail</TagPill>}
                                      {!ep.passive_healthy && <TagPill dot="warn">passive tripped</TagPill>}
                                    </div>
                                  </td>
                                  <td className="py-1.5 text-right mono tabular">{ep.weight}</td>
                                  <td className="py-1.5 text-right mono tabular">{ep.passive_failures}</td>
                                  <td className="py-1.5 text-right mono tabular">{formatUsToMs(ep.last_probe_latency_us)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* AI Runtime Diagnostics */}
            {diagAi && (
              <section className="space-y-2.5">
                <div className="flex items-center gap-2">
                  <Cpu size={14} style={{ color: 'var(--brand)' }} />
                  <h3 className="m-0 text-[13px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                    AI Runtime
                  </h3>
                </div>
                {diagAi.totals && (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    <div className="card-subtle p-2.5">
                      <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Requests</div>
                      <div className="mono text-[14px] font-semibold tabular">{diagAi.totals.total_requests}</div>
                    </div>
                    <div className="card-subtle p-2.5">
                      <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Failovers</div>
                      <div className="mono text-[14px] font-semibold tabular">{diagAi.totals.total_failovers}</div>
                    </div>
                    <div className="card-subtle p-2.5">
                      <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Cache Hits/Misses</div>
                      <div className="mono text-[14px] font-semibold tabular">
                        {diagAi.totals.total_cache_hits}/{diagAi.totals.total_cache_misses}
                      </div>
                    </div>
                    <div className="card-subtle p-2.5">
                      <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Est. Cost</div>
                      <div className="mono text-[14px] font-semibold tabular">${diagAi.totals.total_cost_usd.toFixed(4)}</div>
                    </div>
                  </div>
                )}

                {diagAi.cooldowns && diagAi.cooldowns.length > 0 && (
                  <div className="card-quiet p-3 space-y-1.5">
                    <div className="text-[12px] font-medium">Failover Cooldowns</div>
                    {diagAi.cooldowns.map((c, idx) => (
                      <div key={idx} className="flex items-center justify-between text-[12px]">
                        <span className="mono">{c.scope} · {c.target}</span>
                        <TagPill dot={c.in_cooldown ? 'danger' : 'ok'} mono>
                          {c.in_cooldown ? `cooldown ${c.remaining_ms}ms (${c.consecutive_failures} fails)` : 'ready'}
                        </TagPill>
                      </div>
                    ))}
                  </div>
                )}

                {diagAi.latency_targets && diagAi.latency_targets.length > 0 && (
                  <div className="card-quiet p-3 space-y-1.5">
                    <div className="text-[12px] font-medium">EWMA Latency Routing</div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-[12px]">
                        <thead>
                          <tr style={{ color: 'var(--ink-muted)' }}>
                            <th className="text-left py-1">Target</th>
                            <th className="text-right py-1">EWMA</th>
                            <th className="text-right py-1">Err %</th>
                            <th className="text-right py-1">Samples</th>
                          </tr>
                        </thead>
                        <tbody>
                          {diagAi.latency_targets.map((lt, idx) => (
                            <tr key={idx}>
                              <td className="py-1 mono">{lt.target}</td>
                              <td className="py-1 text-right mono tabular">{lt.ewma_latency_ms.toFixed(1)} ms</td>
                              <td className="py-1 text-right mono tabular">{(lt.ewma_error_rate * 100).toFixed(1)}%</td>
                              <td className="py-1 text-right mono tabular">{lt.samples}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {diagAi.caches && diagAi.caches.length > 0 && (
                  <div className="card-quiet p-3 space-y-1">
                    <div className="text-[12px] font-medium">Response Caches</div>
                    {diagAi.caches.map((c, idx) => (
                      <div key={idx} className="flex items-center justify-between text-[12px]">
                        <span className="mono">{c.scope}</span>
                        <span className="mono tabular" style={{ color: 'var(--ink-muted)' }}>
                          {c.entries} entries · {c.total_bytes} B
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {diagAi.models && diagAi.models.length > 0 && (
                  <div className="card-quiet p-3 space-y-1.5">
                    <div className="text-[12px] font-medium">Model Breakdown</div>
                    {diagAi.models.map((m, idx) => (
                      <div key={idx} className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                        <span className="mono font-medium">{m.provider}/{m.model}</span>
                        <span className="mono tabular" style={{ color: 'var(--ink-muted)' }}>
                          {m.requests} reqs · {m.error_requests} err · {m.prompt_tokens + m.completion_tokens} tok
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {/* MCP Runtime Diagnostics */}
            {diagMcp && (
              <section className="space-y-2.5">
                <h3 className="m-0 text-[13px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                  MCP Runtime
                </h3>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {diagMcp.metrics && (
                    <>
                      <div className="card-subtle p-2.5">
                        <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Tool Calls</div>
                        <div className="mono text-[14px] font-semibold tabular">{diagMcp.metrics.total_tool_calls}</div>
                      </div>
                      <div className="card-subtle p-2.5">
                        <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Tool Errors</div>
                        <div className="mono text-[14px] font-semibold tabular">{diagMcp.metrics.total_tool_errors}</div>
                      </div>
                      <div className="card-subtle p-2.5">
                        <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Loop Breaks</div>
                        <div className="mono text-[14px] font-semibold tabular">{diagMcp.metrics.total_loop_breaks}</div>
                      </div>
                    </>
                  )}
                  {diagMcp.sessions && (
                    <div className="card-subtle p-2.5">
                      <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Active Sessions</div>
                      <div className="mono text-[14px] font-semibold tabular">{diagMcp.sessions.active_sessions}</div>
                    </div>
                  )}
                  {diagMcp.catalogs && (
                    <div className="card-subtle p-2.5">
                      <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>Cached Tools</div>
                      <div className="mono text-[14px] font-semibold tabular">
                        {diagMcp.catalogs.cached_items} ({diagMcp.catalogs.cached_catalogs} catalogs)
                      </div>
                    </div>
                  )}
                </div>
              </section>
            )}

            {/* Channel 2 State Cursors & Labels (note: avoid word "synced" to keep FleetPage count invariant) */}
            <section className="space-y-2">
              <h3 className="m-0 text-[13px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                Channel 2 State Cursors
              </h3>
              {Object.keys(diagNode.synced_seqs || {}).length === 0 ? (
                <div className="card-subtle p-3 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                  No Channel 2 namespaces replicated yet.
                </div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {Object.entries(diagNode.synced_seqs).map(([ns, seq]) => (
                    <TagPill key={ns} mono>
                      {ns}: seq #{seq}
                    </TagPill>
                  ))}
                </div>
              )}
            </section>
          </div>
        )}
      </Drawer>

      {/* Connect Node Modal */}
      <Modal
        open={openConnectModal}
        onClose={() => {
          setCreatedToken(null);
          onConnectModalClose();
        }}
        title={`Connect a Shunt node to ${cluster.slug}`}
        subtitle="Generate an enrollment token and copy the ready-to-run command."
        maxWidth="max-w-2xl"
      >
        {!createdToken ? (
          <form noValidate onSubmit={handleCreateToken} className="space-y-4">
            {tokenFormError && (
              <ProblemBanner problem={tokenFormError} onDismiss={() => setTokenFormError(null)} />
            )}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Token Name</label>
                <input
                  className="input-base"
                  value={tokenName}
                  onChange={(e) => setTokenName(e.target.value)}
                  required
                />
              </div>
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Expiry (hours, 0 = none)</label>
                <input
                  type="number"
                  className="input-base mono"
                  value={tokenHours}
                  onChange={(e) => setTokenHours(e.target.value)}
                />
              </div>
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Max Uses (optional)</label>
                <input
                  type="number"
                  min={1}
                  className="input-base mono"
                  value={tokenMaxUses}
                  onChange={(e) => setTokenMaxUses(e.target.value)}
                  placeholder="Unlimited"
                />
              </div>
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Default Node Labels</label>
              <input
                className="input-base mono"
                value={tokenLabels}
                onChange={(e) => setTokenLabels(e.target.value)}
                placeholder="ring=stable,region=us-east-1"
              />
              <div className="flex gap-2 mt-2">
                <button type="button" className="btn btn-sm" onClick={() => setTokenLabels('ring=stable')}>
                  ring=stable
                </button>
                <button type="button" className="btn btn-sm" onClick={() => setTokenLabels('ring=canary')}>
                  ring=canary
                </button>
              </div>
            </div>
            <div className="flex justify-end gap-2.5 pt-2">
              <button type="button" className="btn" onClick={onConnectModalClose}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={creatingToken}>
                <Terminal size={14} />
                <span>{creatingToken ? 'Generating…' : 'Generate Command'}</span>
              </button>
            </div>
          </form>
        ) : (
          <div className="space-y-4">
            <ConnectCommandBox
              controlPlaneUrl={window.location.origin}
              clusterSlug={cluster.slug}
              token={createdToken.plaintext_token}
              labels={tokenLabels}
            />
            <div className="flex justify-end">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setCreatedToken(null);
                  onConnectModalClose();
                }}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Edit Node Labels Modal */}
      <Modal
        open={Boolean(editingNode)}
        onClose={() => setEditingNode(null)}
        title={`Edit labels · ${editingNode?.name || ''}`}
        subtitle="Changing labels immediately re-evaluates canary ring assignments."
      >
        <form noValidate onSubmit={handleSaveLabels} className="space-y-4">
          <input
            className="input-base mono"
            value={editLabelsStr}
            onChange={(e) => setEditLabelsStr(e.target.value)}
            placeholder="ring=canary,region=us-east-1"
            autoFocus
          />
          <div className="flex flex-wrap gap-1.5">
            {['ring=canary', 'ring=stable', 'region=us-east-1'].map((chip) => (
              <button
                key={chip}
                type="button"
                className="btn btn-sm"
                onClick={() => toggleLabelChip(chip)}
              >
                {chip}
              </button>
            ))}
          </div>
          {Object.keys(parsedEditLabels).length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {Object.entries(parsedEditLabels).map(([k, v]) => (
                <TagPill key={k} mono dot={k === 'ring' && v === 'canary' ? 'brand' : 'neutral'}>
                  {k}={v}
                </TagPill>
              ))}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn" onClick={() => setEditingNode(null)} disabled={savingLabels}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={savingLabels}>
              {savingLabels ? 'Saving…' : 'Save Labels'}
            </button>
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={Boolean(confirmAction)}
        title={
          confirmAction?.kind === 'delete-node'
            ? `Deregister node "${confirmAction.node.name}"?`
            : 'Revoke enrollment token?'
        }
        message={
          confirmAction?.kind === 'delete-node'
            ? `Node "${confirmAction.node.name}" will be removed from ${cluster.slug}. Active instances will need to re-enroll.`
            : 'This enrollment token will immediately stop accepting new node registrations.'
        }
        confirmLabel={confirmAction?.kind === 'delete-node' ? 'Deregister node' : 'Revoke token'}
        danger
        busy={confirmBusy}
        onConfirm={handleExecuteConfirm}
        onClose={() => !confirmBusy && setConfirmAction(null)}
      />
    </div>
  );
}
