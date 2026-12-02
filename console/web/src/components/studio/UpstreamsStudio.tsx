import React, { useMemo, useState } from 'react';
import {
  Activity,
  Globe,
  Plus,
  Server,
  Shield,
  Trash2,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  NodeRecord,
  NodeRuntimeEndpointHealth,
  NodeRuntimeUpstream,
  slugify,
  TopologyResource,
} from '../../lib/api';
import {
  Drawer,
  EmptyState,
  SegmentedTabs,
  TagPill,
  ToggleSwitch,
  useToast,
} from '../ui';
import { ConfirmModal, formatError, ProblemBanner, ProblemState } from '../ai/AiShared';

interface EndpointDraft {
  url: string;
  weight: string;
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function parseEndpoints(raw: unknown): EndpointDraft[] {
  if (!Array.isArray(raw)) return [{ url: 'http://127.0.0.1:3000', weight: '1' }];
  const out: EndpointDraft[] = [];
  for (const item of raw) {
    if (typeof item === 'string') {
      out.push({ url: item, weight: '1' });
    } else if (item && typeof item === 'object') {
      const o = item as Record<string, unknown>;
      out.push({
        url: String(o.url || ''),
        weight: typeof o.weight === 'number' ? String(o.weight) : '1',
      });
    }
  }
  return out.length > 0 ? out : [{ url: 'http://127.0.0.1:3000', weight: '1' }];
}

function formatProbeLatency(us: number): string {
  if (!Number.isFinite(us) || us <= 0) return '—';
  if (us < 1000) return `${us}µs`;
  return `${(us / 1000).toFixed(1)}ms`;
}

function MiniSparkline({ samples }: { samples: number[] }) {
  if (samples.length < 2) return null;
  const max = Math.max(...samples, 1);
  const w = 56;
  const h = 16;
  const pts = samples
    .map((v, i) => {
      const x = (i / (samples.length - 1)) * w;
      const y = h - Math.max(1, (v / max) * (h - 2));
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} className="shrink-0" aria-hidden="true">
      <polyline
        fill="none"
        stroke="var(--brand)"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={pts}
      />
    </svg>
  );
}

export function UpstreamsStudio({
  clusterSlug,
  upstreams,
  nodes,
  latencyHistory,
  search,
  openNewTrigger,
  editTriggerSlug,
  onClearTriggers,
  onChanged,
}: {
  clusterSlug: string;
  upstreams: TopologyResource[];
  nodes: NodeRecord[];
  latencyHistory: Record<string, number[]>;
  search: string;
  openNewTrigger: number;
  editTriggerSlug: string | null;
  onClearTriggers: () => void;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  const [upOpen, setUpOpen] = useState(false);
  const [editingUp, setEditingUp] = useState<TopologyResource | null>(null);
  const [upMode, setUpMode] = useState<'form' | 'json'>('form');

  // Form fields
  const [uSlug, setUSlug] = useState('');
  const [endpoints, setEndpoints] = useState<EndpointDraft[]>([
    { url: 'http://127.0.0.1:3000', weight: '1' },
  ]);
  const [http2Only, setHttp2Only] = useState(false);
  const [connectTimeoutMs, setConnectTimeoutMs] = useState('5000');
  const [poolIdleTimeoutMs, setPoolIdleTimeoutMs] = useState('90000');
  const [poolMaxIdle, setPoolMaxIdle] = useState('64');
  const [unhealthyThreshold, setUnhealthyThreshold] = useState('3');
  const [unhealthyCooldownMs, setUnhealthyCooldownMs] = useState('10000');
  const [tlsInsecure, setTlsInsecure] = useState(false);
  const [tlsCaCert, setTlsCaCert] = useState('');
  const [tlsAlpn, setTlsAlpn] = useState('');

  // Active health check
  const [hcEnabled, setHcEnabled] = useState(false);
  const [hcKind, setHcKind] = useState<'http' | 'tcp'>('http');
  const [hcPath, setHcPath] = useState('/health');
  const [hcMethod, setHcMethod] = useState('GET');
  const [hcStatuses, setHcStatuses] = useState('200');
  const [hcIntervalMs, setHcIntervalMs] = useState('10000');
  const [hcTimeoutMs, setHcTimeoutMs] = useState('2000');
  const [hcUnhealthy, setHcUnhealthy] = useState('2');
  const [hcHealthy, setHcHealthy] = useState('1');
  const [hcInitialHealthy, setHcInitialHealthy] = useState(true);

  const [uRawJson, setURawJson] = useState('');
  const [upFormError, setUpFormError] = useState<ProblemState | null>(null);
  const [confirmDeleteUp, setConfirmDeleteUp] = useState<TopologyResource | null>(null);
  const [deletingUp, setDeletingUp] = useState(false);

  React.useEffect(() => {
    setUpOpen(false);
    setEditingUp(null);
    setUpFormError(null);
    setConfirmDeleteUp(null);
  }, [clusterSlug]);

  const hydrateUpstreamForm = (slugVal: string, s: Record<string, unknown>) => {
    setUSlug(slugVal);
    setEndpoints(parseEndpoints(s.endpoints));
    setHttp2Only(Boolean(s.http2_only));
    setConnectTimeoutMs(
      typeof s.connect_timeout_ms === 'number' ? String(s.connect_timeout_ms) : '5000'
    );
    setPoolIdleTimeoutMs(
      typeof s.pool_idle_timeout_ms === 'number' ? String(s.pool_idle_timeout_ms) : '90000'
    );
    setPoolMaxIdle(
      typeof s.pool_max_idle_per_host === 'number' ? String(s.pool_max_idle_per_host) : '64'
    );
    setUnhealthyThreshold(
      typeof s.unhealthy_threshold === 'number' ? String(s.unhealthy_threshold) : '3'
    );
    setUnhealthyCooldownMs(
      typeof s.unhealthy_cooldown_ms === 'number' ? String(s.unhealthy_cooldown_ms) : '10000'
    );

    const tls = asObj(s.tls);
    setTlsInsecure(Boolean(tls.insecure_skip_verify));
    setTlsCaCert(typeof tls.ca_cert === 'string' ? tls.ca_cert : '');
    setTlsAlpn(Array.isArray(tls.alpn) ? tls.alpn.join(', ') : '');

    const hc = s.health_check ? asObj(s.health_check) : null;
    setHcEnabled(Boolean(hc));
    setHcKind(hc?.kind === 'tcp' ? 'tcp' : 'http');
    setHcPath(typeof hc?.path === 'string' ? hc.path : '/health');
    setHcMethod(typeof hc?.method === 'string' ? hc.method : 'GET');
    setHcStatuses(
      Array.isArray(hc?.expected_statuses) ? hc.expected_statuses.join(', ') : '200'
    );
    setHcIntervalMs(typeof hc?.interval_ms === 'number' ? String(hc.interval_ms) : '10000');
    setHcTimeoutMs(typeof hc?.timeout_ms === 'number' ? String(hc.timeout_ms) : '2000');
    setHcUnhealthy(
      typeof hc?.unhealthy_threshold === 'number' ? String(hc.unhealthy_threshold) : '2'
    );
    setHcHealthy(
      typeof hc?.healthy_threshold === 'number' ? String(hc.healthy_threshold) : '1'
    );
    setHcInitialHealthy(hc?.initial_healthy !== false);
  };

  const openNewUpstream = () => {
    setEditingUp(null);
    setUpMode('form');
    setUpFormError(null);
    setUSlug('');
    setEndpoints([{ url: 'http://127.0.0.1:3000', weight: '1' }]);
    setHttp2Only(false);
    setConnectTimeoutMs('5000');
    setPoolIdleTimeoutMs('90000');
    setPoolMaxIdle('64');
    setUnhealthyThreshold('3');
    setUnhealthyCooldownMs('10000');
    setTlsInsecure(false);
    setTlsCaCert('');
    setTlsAlpn('');
    setHcEnabled(false);
    setHcKind('http');
    setHcPath('/health');
    setHcMethod('GET');
    setHcStatuses('200');
    setHcIntervalMs('10000');
    setHcTimeoutMs('2000');
    setHcUnhealthy('2');
    setHcHealthy('1');
    setHcInitialHealthy(true);
    setURawJson(
      JSON.stringify(
        { name: 'api-backend', endpoints: ['http://127.0.0.1:3000'], connect_timeout_ms: 5000 },
        null,
        2
      )
    );
    setUpOpen(true);
  };

  const openEditUpstream = (u: TopologyResource) => {
    const s = asObj(u.spec);
    setEditingUp(u);
    setUpMode('form');
    setUpFormError(null);
    hydrateUpstreamForm(u.slug, s);
    setURawJson(JSON.stringify(u.spec, null, 2));
    setUpOpen(true);
  };

  // Trigger open from parent header button or Topology deep-link
  React.useEffect(() => {
    if (openNewTrigger > 0) {
      openNewUpstream();
      onClearTriggers();
    }
  }, [openNewTrigger]);

  React.useEffect(() => {
    if (editTriggerSlug) {
      const hit = upstreams.find((u) => u.slug === editTriggerSlug);
      if (hit) openEditUpstream(hit);
      onClearTriggers();
    }
  }, [editTriggerSlug, upstreams]);

  const buildUpstreamSpecFromForm = (cleanSlug: string): Record<string, unknown> => {
    const serializedEps = endpoints
      .filter((ep) => ep.url.trim())
      .map((ep) => {
        const w = Math.max(1, Number(ep.weight) || 1);
        return w === 1 ? ep.url.trim() : { url: ep.url.trim(), weight: w };
      });

    const base = editingUp ? { ...asObj(editingUp.spec) } : {};
    const spec: Record<string, unknown> = {
      ...base,
      name: cleanSlug,
      endpoints: serializedEps,
      http2_only: http2Only,
      connect_timeout_ms: Math.max(100, Number(connectTimeoutMs) || 5000),
      pool_idle_timeout_ms: Math.max(1000, Number(poolIdleTimeoutMs) || 90000),
      pool_max_idle_per_host: Math.max(1, Number(poolMaxIdle) || 64),
      unhealthy_threshold: Math.max(1, Number(unhealthyThreshold) || 3),
      unhealthy_cooldown_ms: Math.max(100, Number(unhealthyCooldownMs) || 10000),
    };

    const tlsObj: Record<string, unknown> = {
      insecure_skip_verify: tlsInsecure,
    };
    if (tlsCaCert.trim()) tlsObj.ca_cert = tlsCaCert.trim();
    const alpnList = tlsAlpn
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);
    if (alpnList.length > 0) tlsObj.alpn = alpnList;
    spec.tls = tlsObj;

    if (hcEnabled) {
      const statuses = hcStatuses
        .split(',')
        .map((x) => parseInt(x.trim(), 10))
        .filter((n) => Number.isFinite(n) && n >= 100);
      spec.health_check = {
        kind: hcKind,
        path: hcPath.trim() || '/health',
        method: hcMethod.trim().toUpperCase() || 'GET',
        expected_statuses: statuses.length > 0 ? statuses : [200],
        interval_ms: Math.max(250, Number(hcIntervalMs) || 10000),
        timeout_ms: Math.max(100, Number(hcTimeoutMs) || 2000),
        unhealthy_threshold: Math.max(1, Number(hcUnhealthy) || 2),
        healthy_threshold: Math.max(1, Number(hcHealthy) || 1),
        initial_healthy: hcInitialHealthy,
      };
    } else {
      delete spec.health_check;
    }
    return spec;
  };

  const handleSaveUpstream = async (e: React.FormEvent) => {
    e.preventDefault();
    setUpFormError(null);
    const cleanSlug = editingUp ? editingUp.slug : slugify(uSlug);
    if (!cleanSlug) {
      setUpFormError({ message: 'Upstream Name is required (lowercase letters, digits, hyphens).' });
      return;
    }
    let spec: Record<string, unknown>;
    if (upMode === 'json') {
      try {
        const parsed = JSON.parse(uRawJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setUpFormError({ message: 'Upstream JSON must be a top-level object.' });
          return;
        }
        spec = parsed as Record<string, unknown>;
      } catch (err) {
        setUpFormError({
          message: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
        });
        return;
      }
    } else {
      const validEndpoints = endpoints.filter((ep) => ep.url.trim());
      if (validEndpoints.length === 0) {
        setUpFormError({ message: 'Provide at least one upstream endpoint URL.' });
        return;
      }
      spec = buildUpstreamSpecFromForm(cleanSlug);
    }

    setBusy(true);
    try {
      await api.upsertTypedResource(clusterSlug, 'upstreams', cleanSlug, spec, {
        etag: editingUp?.etag,
      });
      toast.push(`Saved upstream "${cleanSlug}" to draft`);
      setUpOpen(false);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setUpFormError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = (u: TopologyResource) => {
    setConfirmDeleteUp(u);
  };

  const handleConfirmDelete = async () => {
    if (!confirmDeleteUp || deletingUp) return;
    setDeletingUp(true);
    try {
      await api.deleteTypedResource(clusterSlug, 'upstreams', confirmDeleteUp.slug, confirmDeleteUp.etag);
      toast.push(`Deleted "${confirmDeleteUp.slug}"`);
      setConfirmDeleteUp(null);
      await onChanged();
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setDeletingUp(false);
    }
  };

  // Aggregate node runtime telemetry by upstream id
  const liveHealthByUpstream = useMemo(() => {
    const map = new Map<
      string,
      {
        healthyEndpoints: number;
        totalEndpoints: number;
        probeMs: number | null;
        endpoints: NodeRuntimeEndpointHealth[];
      }
    >();
    for (const node of nodes) {
      const ups: NodeRuntimeUpstream[] = node.runtime_status?.upstreams ?? [];
      for (const u of ups) {
        if (!map.has(u.id)) {
          map.set(u.id, {
            healthyEndpoints: u.healthy_endpoints,
            totalEndpoints: u.total_endpoints,
            probeMs: typeof u.active_probe_ms === 'number' ? u.active_probe_ms : null,
            endpoints: u.endpoints || [],
          });
        }
      }
    }
    return map;
  }, [nodes]);

  const q = search.trim().toLowerCase();
  const filteredUpstreams = upstreams.filter(
    (u) => !q || u.slug.toLowerCase().includes(q) || JSON.stringify(u.spec).toLowerCase().includes(q)
  );

  const editingLive = editingUp ? liveHealthByUpstream.get(editingUp.slug) : undefined;

  return (
    <div>
      {filteredUpstreams.length === 0 ? (
        <EmptyState
          icon={<Globe size={17} />}
          title={upstreams.length === 0 ? 'No upstream pools yet' : 'No matching upstream pools'}
          description={
            upstreams.length === 0
              ? 'Upstreams represent backend HTTP services, AI providers, or MCP server origins with weighted endpoints, health probes, and outlier eviction. Use "New upstream" in the header above to add one.'
              : 'No upstream pool matches your search query.'
          }
        />
      ) : (
        <div>
          {filteredUpstreams.map((u) => {
            const s = asObj(u.spec);
            const eps = parseEndpoints(s.endpoints);
            const live = liveHealthByUpstream.get(u.slug);
            const hasHc = Boolean(s.health_check);
            const samples = latencyHistory[u.slug] || [];
            return (
              <div
                key={u.id}
                className="row-item row-item-clickable flex-wrap"
                onClick={() => openEditUpstream(u)}
              >
                <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                  <div className="icon-tile">
                    <Server size={14} />
                  </div>
                  <span className="mono text-[13.5px] font-semibold shrink-0">{u.slug}</span>
                  <span className="mono text-[12.5px] truncate max-w-[260px]" style={{ color: 'var(--ink-secondary)' }}>
                    {eps[0]?.url || 'no endpoints'}
                  </span>
                  {eps.length > 1 && <TagPill>+{eps.length - 1} more</TagPill>}
                  {Boolean(s.http2_only) && <TagPill mono>HTTP/2</TagPill>}
                  {hasHc && (
                    <TagPill dot="ok" mono>
                      <Activity size={10} />
                      <span>Probe</span>
                    </TagPill>
                  )}
                  {live ? (
                    <TagPill
                      dot={live.healthyEndpoints === live.totalEndpoints ? 'ok' : live.healthyEndpoints === 0 ? 'danger' : 'warn'}
                      mono
                    >
                      {live.healthyEndpoints}/{live.totalEndpoints} live
                    </TagPill>
                  ) : (
                    <span className="hidden xl:inline text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                      No live node telemetry yet
                    </span>
                  )}
                </div>
                <div
                  className="flex items-center gap-3 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  <MiniSparkline samples={samples} />
                  {typeof s.connect_timeout_ms === 'number' && (
                    <span className="hidden sm:inline mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      {s.connect_timeout_ms}ms
                    </span>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => openEditUpstream(u)}
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    className="btn-ghost p-1.5"
                    style={{ color: 'var(--ink-muted)' }}
                    aria-label={`Delete ${u.slug}`}
                    onClick={() => handleDelete(u)}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* UPSTREAM EDITOR DRAWER */}
      <Drawer
        open={upOpen}
        onClose={() => setUpOpen(false)}
        title={editingUp ? `Edit Upstream · ${editingUp.slug}` : 'New Upstream Pool'}
        subtitle="Configure weighted endpoints, active health probes, outlier eviction, and connection pooling."
        widthClass="max-w-2xl"
      >
        <form noValidate onSubmit={handleSaveUpstream} className="space-y-4">
          {upFormError && (
            <ProblemBanner problem={upFormError} onDismiss={() => setUpFormError(null)} />
          )}
          <div className="flex justify-end">
            <SegmentedTabs
              value={upMode}
              onChange={(nextMode) => {
                setUpFormError(null);
                if (nextMode === 'json' && upMode === 'form') {
                  const cleanSlug = editingUp ? editingUp.slug : slugify(uSlug) || 'api-backend';
                  setURawJson(JSON.stringify(buildUpstreamSpecFromForm(cleanSlug), null, 2));
                  setUpMode('json');
                } else if (nextMode === 'form' && upMode === 'json') {
                  try {
                    const parsed = JSON.parse(uRawJson);
                    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                      setUpFormError({ message: 'Fix Raw JSON (must be an object) before switching to Visual Form.' });
                      return;
                    }
                    const s = parsed as Record<string, unknown>;
                    const nextSlug = editingUp ? editingUp.slug : slugify(String(s.name || uSlug || ''));
                    hydrateUpstreamForm(nextSlug, s);
                    setUpMode('form');
                  } catch (err) {
                    setUpFormError({
                      message: `Fix invalid JSON before switching to Visual Form: ${
                        err instanceof Error ? err.message : String(err)
                      }`,
                    });
                  }
                }
              }}
              items={[
                { id: 'form', label: 'Visual Form' },
                { id: 'json', label: 'Raw JSON' },
              ]}
            />
          </div>

          {upMode === 'form' ? (
            <div className="space-y-5">
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Upstream Name</label>
                <input
                  className="input-base mono"
                  value={uSlug}
                  disabled={Boolean(editingUp)}
                  onChange={(e) => setUSlug(slugify(e.target.value))}
                  placeholder="orders-service"
                  required
                />
              </div>

              {/* Weighted Endpoints */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-[12.5px] font-medium">
                    Weighted Endpoints ({endpoints.length})
                  </label>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      setEndpoints((prev) => [...prev, { url: 'http://127.0.0.1:3001', weight: '1' }])
                    }
                  >
                    <Plus size={12} />
                    <span>Add Endpoint</span>
                  </button>
                </div>
                <div className="space-y-2">
                  {endpoints.map((ep, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <input
                        className="input-base mono text-[12.5px] flex-1"
                        value={ep.url}
                        onChange={(e) =>
                          setEndpoints((prev) =>
                            prev.map((x, i) => (i === idx ? { ...x, url: e.target.value } : x))
                          )
                        }
                        placeholder="http://127.0.0.1:3000"
                        required
                      />
                      <input
                        type="number"
                        min={1}
                        className="input-base mono text-[12.5px] w-20"
                        value={ep.weight}
                        onChange={(e) =>
                          setEndpoints((prev) =>
                            prev.map((x, i) => (i === idx ? { ...x, weight: e.target.value } : x))
                          )
                        }
                        title="Endpoint weight"
                      />
                      {endpoints.length > 1 && (
                        <button
                          type="button"
                          className="btn-ghost p-1.5"
                          style={{ color: 'var(--danger)' }}
                          onClick={() => setEndpoints((prev) => prev.filter((_, i) => i !== idx))}
                        >
                          <Trash2 size={13} />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Live Node Telemetry Preview */}
              {editingUp && (
                <div
                  className="p-3.5 rounded-xl space-y-2"
                  style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-semibold">Live Node Endpoint Health</span>
                    {editingLive && typeof editingLive.probeMs === 'number' && (
                      <TagPill mono>Probe {editingLive.probeMs.toFixed(1)} ms</TagPill>
                    )}
                  </div>
                  {!editingLive || editingLive.endpoints.length === 0 ? (
                    <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      No live node telemetry yet for this upstream.
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      {editingLive.endpoints.map((ep, i) => (
                        <div key={i} className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                          <span className="mono">{ep.url}</span>
                          <div className="flex items-center gap-2">
                            <TagPill dot={ep.healthy ? 'ok' : 'danger'} mono>
                              {ep.healthy ? 'healthy' : 'unhealthy'}
                            </TagPill>
                            <span className="mono tabular" style={{ color: 'var(--ink-muted)' }}>
                              {formatProbeLatency(ep.last_probe_latency_us)}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Connection Pool & Protocol */}
              <div className="card-quiet p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[12.5px] font-semibold">Connection Pool & Protocol</span>
                  <div className="flex items-center gap-2">
                    <span className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>HTTP/2 Only</span>
                    <ToggleSwitch checked={http2Only} label="HTTP/2 Only" onChange={setHttp2Only} />
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">Connect Timeout (ms)</label>
                    <input
                      type="number"
                      className="input-base mono text-[12.5px]"
                      value={connectTimeoutMs}
                      onChange={(e) => setConnectTimeoutMs(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">Pool Idle Timeout (ms)</label>
                    <input
                      type="number"
                      className="input-base mono text-[12.5px]"
                      value={poolIdleTimeoutMs}
                      onChange={(e) => setPoolIdleTimeoutMs(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">Max Idle / Host</label>
                    <input
                      type="number"
                      className="input-base mono text-[12.5px]"
                      value={poolMaxIdle}
                      onChange={(e) => setPoolMaxIdle(e.target.value)}
                    />
                  </div>
                </div>
                <div className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  Note: `response_headers_timeout_ms` and `idle_chunk_timeout_ms` are configured per Route or Route Group.
                </div>
              </div>

              {/* Active Health Probes & Passive Outlier Eviction */}
              <div className="card-quiet p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[12.5px] font-semibold">Active Health Probe</span>
                  <ToggleSwitch checked={hcEnabled} label="Enable health probe" onChange={setHcEnabled} />
                </div>

                {hcEnabled && (
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Kind</label>
                      <select
                        className="input-base text-[12.5px]"
                        value={hcKind}
                        onChange={(e) => setHcKind(e.target.value as 'http' | 'tcp')}
                      >
                        <option value="http">http</option>
                        <option value="tcp">tcp</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Probe Path</label>
                      <input
                        className="input-base mono text-[12.5px]"
                        value={hcPath}
                        onChange={(e) => setHcPath(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Method</label>
                      <input
                        className="input-base mono text-[12.5px]"
                        value={hcMethod}
                        onChange={(e) => setHcMethod(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Expected Statuses</label>
                      <input
                        className="input-base mono text-[12.5px]"
                        value={hcStatuses}
                        onChange={(e) => setHcStatuses(e.target.value)}
                        placeholder="200, 204"
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Interval (ms)</label>
                      <input
                        type="number"
                        className="input-base mono text-[12.5px]"
                        value={hcIntervalMs}
                        onChange={(e) => setHcIntervalMs(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Timeout (ms)</label>
                      <input
                        type="number"
                        className="input-base mono text-[12.5px]"
                        value={hcTimeoutMs}
                        onChange={(e) => setHcTimeoutMs(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Unhealthy Thresh</label>
                      <input
                        type="number"
                        className="input-base mono text-[12.5px]"
                        value={hcUnhealthy}
                        onChange={(e) => setHcUnhealthy(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] font-medium mb-1">Healthy Thresh</label>
                      <input
                        type="number"
                        className="input-base mono text-[12.5px]"
                        value={hcHealthy}
                        onChange={(e) => setHcHealthy(e.target.value)}
                      />
                    </div>
                    <div className="flex items-center gap-2 pt-4">
                      <ToggleSwitch
                        checked={hcInitialHealthy}
                        label="Initial healthy"
                        onChange={setHcInitialHealthy}
                      />
                      <span className="text-[12px]">Initial healthy</span>
                    </div>
                  </div>
                )}

                <div
                  className="pt-3 grid grid-cols-1 sm:grid-cols-2 gap-3"
                  style={{ borderTop: '1px solid var(--border-row)' }}
                >
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">
                      Passive Outlier Unhealthy Threshold
                    </label>
                    <input
                      type="number"
                      className="input-base mono text-[12.5px]"
                      value={unhealthyThreshold}
                      onChange={(e) => setUnhealthyThreshold(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">
                      Passive Cooldown (ms)
                    </label>
                    <input
                      type="number"
                      className="input-base mono text-[12.5px]"
                      value={unhealthyCooldownMs}
                      onChange={(e) => setUnhealthyCooldownMs(e.target.value)}
                    />
                  </div>
                </div>
              </div>

              {/* Upstream TLS Verification */}
              <div className="card-quiet p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    <Shield size={13} style={{ color: 'var(--ink-muted)' }} />
                    <span className="text-[12.5px] font-semibold">Upstream TLS Verification</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      Skip Verify
                    </span>
                    <ToggleSwitch
                      checked={tlsInsecure}
                      label="Insecure skip verify"
                      onChange={setTlsInsecure}
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">CA Cert Path / Ref</label>
                    <input
                      className="input-base mono text-[12px]"
                      value={tlsCaCert}
                      onChange={(e) => setTlsCaCert(e.target.value)}
                      placeholder="/etc/ssl/certs/ca.pem"
                    />
                  </div>
                  <div>
                    <label className="block text-[11.5px] font-medium mb-1">ALPN Protocols</label>
                    <input
                      className="input-base mono text-[12px]"
                      value={tlsAlpn}
                      onChange={(e) => setTlsAlpn(e.target.value)}
                      placeholder="h2, http/1.1"
                    />
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <textarea
              className="input-base mono text-[12.5px] min-h-[340px]"
              value={uRawJson}
              onChange={(e) => setURawJson(e.target.value)}
              spellCheck={false}
            />
          )}

          <div className="flex justify-end gap-2.5 pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
            <button type="button" className="btn" onClick={() => setUpOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : 'Save Upstream'}
            </button>
          </div>
        </form>
      </Drawer>

      <ConfirmModal
        open={Boolean(confirmDeleteUp)}
        title={`Delete upstream "${confirmDeleteUp?.slug || ''}"?`}
        message="This removes the upstream pool from your cluster draft. Routes referencing it will fail validation until updated."
        confirmLabel="Delete upstream"
        danger
        busy={deletingUp}
        onConfirm={handleConfirmDelete}
        onClose={() => !deletingUp && setConfirmDeleteUp(null)}
      />
    </div>
  );
}
