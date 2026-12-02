import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Filter,
  Radio,
  RefreshCw,
  RotateCcw,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  Cluster,
  formatRelativeTime,
  TraceRecordDto,
  TraceSearchParams,
  TraceStreamParams,
} from '../lib/api';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import { EmptyState, SearchField, SegmentedTabs, TagPill } from '../components/ui';
import { formatCompactNum, formatNanoUsd } from '../components/ai/AiShared';
import { TraceWaterfallDrawer } from '../components/traces/TraceWaterfallDrawer';
import {
  formatDurationUs,
  guardrailDotColor,
  pillarDotColor,
  shortId,
  statusDotColor,
} from '../components/traces/traceFormat';

type PillarFilter = 'all' | 'http' | 'ai' | 'mcp';
type StatusPreset = 'all' | '2xx' | '4xx' | '5xx' | 'custom';
type TimeWindowPreset = 'all' | '15m' | '1h' | '24h' | '7d' | 'custom';

interface TraceFilterState {
  pillar: PillarFilter;
  statusPreset: StatusPreset;
  customStatus: string;
  minDurationMs: string;
  guardrailFilter: '' | 'triggered' | 'block' | 'redact' | 'warn' | 'allow';
  cacheStatus: string;
  timeWindow: TimeWindowPreset;
  fromInput: string;
  toInput: string;
  quickQuery: string;
  traceId: string;
  sessionId: string;
  requestId: string;
  model: string;
  provider: string;
  keyId: string;
  teamId: string;
  mcpServer: string;
  mcpTool: string;
  nodeId: string;
  routeId: string;
}

const DEFAULT_FILTERS: TraceFilterState = {
  pillar: 'all',
  statusPreset: 'all',
  customStatus: '',
  minDurationMs: '',
  guardrailFilter: '',
  cacheStatus: '',
  timeWindow: 'all',
  fromInput: '',
  toInput: '',
  quickQuery: '',
  traceId: '',
  sessionId: '',
  requestId: '',
  model: '',
  provider: '',
  keyId: '',
  teamId: '',
  mcpServer: '',
  mcpTool: '',
  nodeId: '',
  routeId: '',
};

function computeWindowEpochRange(preset: TimeWindowPreset): { from?: number; to?: number } {
  const nowSec = Math.floor(Date.now() / 1000);
  if (preset === '15m') return { from: nowSec - 15 * 60 };
  if (preset === '1h') return { from: nowSec - 3600 };
  if (preset === '24h') return { from: nowSec - 86400 };
  if (preset === '7d') return { from: nowSec - 7 * 86400 };
  return {};
}

function buildSearchParams(
  f: TraceFilterState,
  limit: number,
  cursor?: string
): TraceSearchParams {
  const params: TraceSearchParams = { limit };
  if (cursor) params.cursor = cursor;
  if (f.pillar !== 'all') params.pillar = f.pillar;

  if (f.statusPreset === '2xx') {
    params.status_min = 200;
    params.status_max = 299;
  } else if (f.statusPreset === '4xx') {
    params.status_min = 400;
    params.status_max = 499;
  } else if (f.statusPreset === '5xx') {
    params.status_min = 500;
    params.status_max = 599;
  } else if (f.statusPreset === 'custom' && f.customStatus.trim()) {
    const code = Number(f.customStatus.trim());
    if (Number.isInteger(code) && code >= 100 && code <= 599) {
      params.status_code = code;
    }
  }

  if (f.minDurationMs.trim()) {
    const ms = Number(f.minDurationMs.trim());
    if (Number.isFinite(ms) && ms > 0) {
      params.min_duration_us = Math.round(ms * 1000);
    }
  }

  if (f.guardrailFilter === 'triggered') {
    params.guardrail_triggered = true;
  } else if (f.guardrailFilter) {
    params.guardrail_action = f.guardrailFilter;
  }

  if (f.cacheStatus.trim()) params.cache_status = f.cacheStatus.trim();

  if (f.timeWindow === 'custom') {
    if (f.fromInput.trim()) params.from = f.fromInput.trim();
    if (f.toInput.trim()) params.to = f.toInput.trim();
  } else if (f.timeWindow !== 'all') {
    const range = computeWindowEpochRange(f.timeWindow);
    if (range.from !== undefined) params.from = range.from;
  }

  // Quick search smart mapping unless explicit trace/session/request filter already set
  const q = f.quickQuery.trim();
  if (q && !f.traceId.trim() && !f.sessionId.trim() && !f.requestId.trim()) {
    if (q.startsWith('sess')) {
      params.session_id = q;
    } else if (q.startsWith('req')) {
      params.request_id = q;
    } else {
      params.trace_id = q;
    }
  }

  if (f.traceId.trim()) params.trace_id = f.traceId.trim();
  if (f.sessionId.trim()) params.session_id = f.sessionId.trim();
  if (f.requestId.trim()) params.request_id = f.requestId.trim();
  if (f.model.trim()) params.model = f.model.trim();
  if (f.provider.trim()) params.provider = f.provider.trim();
  if (f.keyId.trim()) params.key_id = f.keyId.trim();
  if (f.teamId.trim()) params.team_id = f.teamId.trim();
  if (f.mcpServer.trim()) params.mcp_server = f.mcpServer.trim();
  if (f.mcpTool.trim()) params.mcp_tool = f.mcpTool.trim();
  if (f.nodeId.trim()) params.node_id = f.nodeId.trim();
  if (f.routeId.trim()) params.route_id = f.routeId.trim();

  return params;
}

function buildStreamParams(f: TraceFilterState): TraceStreamParams {
  const full = buildSearchParams(f, 50);
  const { from: _f, to: _t, limit: _l, cursor: _c, ...rest } = full;
  return rest;
}

export function TracesPage({
  cluster,
  headerCtx,
  initialTraceId,
  initialClusterId,
  initialRouteId,
  deepLinkNonce,
  onConsumeDeepLink,
  onJumpToSecurityAudit,
}: {
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  initialTraceId?: string;
  initialClusterId?: string;
  initialRouteId?: string;
  deepLinkNonce?: number;
  onConsumeDeepLink?: () => void;
  onJumpToSecurityAudit?: (traceId: string) => void;
}) {
  const [filters, setFilters] = useState<TraceFilterState>(DEFAULT_FILTERS);
  const [showMoreFacets, setShowMoreFacets] = useState(false);
  const [limit, setLimit] = useState<number>(50);
  const [cursorHistory, setCursorHistory] = useState<(string | undefined)[]>([undefined]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [items, setItems] = useState<TraceRecordDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Live Tail SSE
  const [liveTail, setLiveTail] = useState(false);
  const [sseState, setSseState] = useState<'connecting' | 'open' | 'reconnecting'>('connecting');
  const [laggedDropped, setLaggedDropped] = useState(0);
  const [pendingLiveCount, setPendingLiveCount] = useState(0);

  // Waterfall Drawer
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);

  const clusterReqIdRef = useRef(0);
  const activeClusterSlugRef = useRef(cluster.slug);
  const activeClusterIdRef = useRef(cluster.id);
  activeClusterSlugRef.current = cluster.slug;
  activeClusterIdRef.current = cluster.id;

  const currentCursor = cursorHistory[cursorHistory.length - 1];
  const isFirstPage = cursorHistory.length === 1;

  const activeFacetCount = useMemo(() => {
    let n = 0;
    if (filters.pillar !== 'all') n++;
    if (filters.statusPreset !== 'all') n++;
    if (filters.minDurationMs.trim()) n++;
    if (filters.guardrailFilter) n++;
    if (filters.cacheStatus) n++;
    if (filters.timeWindow !== 'all') n++;
    if (filters.quickQuery.trim()) n++;
    for (const k of [
      filters.traceId,
      filters.sessionId,
      filters.requestId,
      filters.model,
      filters.provider,
      filters.keyId,
      filters.teamId,
      filters.mcpServer,
      filters.mcpTool,
      filters.nodeId,
      filters.routeId,
    ]) {
      if (k.trim()) n++;
    }
    return n;
  }, [filters]);

  const loadTraces = useCallback(
    async (cursorOverride?: string) => {
      const slug = cluster.slug;
      const reqId = ++clusterReqIdRef.current;
      setLoading(true);
      setErrorMsg(null);
      try {
        const params = buildSearchParams(filters, limit, cursorOverride);
        const page = await api.searchTraces(slug, params);
        if (reqId !== clusterReqIdRef.current || slug !== activeClusterSlugRef.current) return;
        setItems(page.items);
        setNextCursor(page.next_cursor ?? null);
        setPendingLiveCount(0);
      } catch (err) {
        if (reqId !== clusterReqIdRef.current || slug !== activeClusterSlugRef.current) return;
        setErrorMsg(err instanceof ApiProblemError ? err.message : String(err));
      } finally {
        if (reqId === clusterReqIdRef.current) {
          setLoading(false);
        }
      }
    },
    [cluster.slug, filters, limit]
  );

  // Reset pagination & close drawer on cluster switch (unless deep link targets this cluster)
  const prevClusterRef = useRef(cluster.slug);
  useEffect(() => {
    if (prevClusterRef.current !== cluster.slug) {
      prevClusterRef.current = cluster.slug;
      setCursorHistory([undefined]);
      setItems([]);
      setNextCursor(null);
      setLaggedDropped(0);
      setPendingLiveCount(0);
      const targetsThisCluster =
        Boolean(initialTraceId) &&
        (!initialClusterId || cluster.id === initialClusterId || cluster.slug === initialClusterId);
      if (!targetsThisCluster) {
        setSelectedTraceId(null);
        setSelectedSpanId(null);
      }
    }
  }, [cluster.slug, cluster.id, initialTraceId, initialClusterId]);

  // Consume deep-link trace or route filter
  useEffect(() => {
    if (!deepLinkNonce) return;
    if (initialRouteId) {
      setFilters({ ...DEFAULT_FILTERS, routeId: initialRouteId });
      setShowMoreFacets(true);
      setCursorHistory([undefined]);
      onConsumeDeepLink?.();
      return;
    }
    if (
      initialTraceId &&
      (!initialClusterId || cluster.id === initialClusterId || cluster.slug === initialClusterId)
    ) {
      setSelectedTraceId(initialTraceId);
      setSelectedSpanId(null);
      onConsumeDeepLink?.();
    }
  }, [deepLinkNonce, initialTraceId, initialClusterId, initialRouteId, cluster.id, cluster.slug, onConsumeDeepLink]);

  useEffect(() => {
    void loadTraces(currentCursor);
  }, [loadTraces, currentCursor]);

  const streamParams = useMemo(() => buildStreamParams(filters), [filters]);
  const streamUrl = useMemo(
    () => api.tracesStreamUrl(cluster.slug, streamParams),
    [cluster.slug, streamParams]
  );

  // SSE Live Tail subscription
  useEffect(() => {
    if (!liveTail || typeof EventSource === 'undefined') return;
    const targetClusterId = cluster.id;
    let cancelled = false;
    setSseState('connecting');
    const es = new EventSource(streamUrl);

    es.onopen = () => {
      if (cancelled) return;
      setSseState('open');
    };

    es.addEventListener('trace', (ev) => {
      if (cancelled) return;
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as TraceRecordDto;
        if (!parsed || !parsed.id || parsed.cluster_id !== targetClusterId) return;
        if (isFirstPage) {
          setItems((prev) => {
            if (prev.some((x) => x.id === parsed.id)) return prev;
            return [parsed, ...prev].slice(0, 200);
          });
        } else {
          setPendingLiveCount((c) => c + 1);
        }
      } catch {
        // Ignore malformed SSE event payload
      }
    });

    es.addEventListener('lagged', (ev) => {
      if (cancelled) return;
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { dropped?: number };
        const dropped = typeof payload.dropped === 'number' ? payload.dropped : 1;
        setLaggedDropped((prev) => prev + dropped);
      } catch {
        setLaggedDropped((prev) => prev + 1);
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
  }, [liveTail, streamUrl, cluster.id, isFirstPage]);

  const updateFilter = <K extends keyof TraceFilterState>(key: K, val: TraceFilterState[K]) => {
    setCursorHistory([undefined]);
    setFilters((prev) => ({ ...prev, [key]: val }));
  };

  const resetFilters = () => {
    setCursorHistory([undefined]);
    setFilters(DEFAULT_FILTERS);
  };

  return (
    <div>
      <PageHeader
        title="Traces"
        badge={
          liveTail ? (
            <TagPill dot={sseState === 'open' ? 'ok' : 'warn'}>
              <Radio size={11} className={sseState === 'open' ? 'animate-pulse' : ''} />
              <span>
                {sseState === 'open'
                  ? 'Live tail connected'
                  : sseState === 'connecting'
                    ? 'Connecting…'
                    : 'Reconnecting…'}
              </span>
            </TagPill>
          ) : (
            <TagPill mono>{items.length} shown</TagPill>
          )
        }
        ctx={headerCtx}
        secondaryAction={
          <button
            type="button"
            className="btn h-8"
            onClick={() => void loadTraces(currentCursor)}
            disabled={loading}
          >
            <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            <span className="hidden sm:inline">Refresh</span>
          </button>
        }
        primaryAction={
          <button
            type="button"
            className={`btn h-8 ${liveTail ? 'btn-brand' : ''}`}
            onClick={() => {
              setLiveTail((v) => !v);
              setLaggedDropped(0);
            }}
          >
            <Radio size={13} />
            <span>{liveTail ? 'Live Tail: ON' : 'Live Tail'}</span>
          </button>
        }
        controlsLeft={
          <SegmentedTabs
            value={filters.pillar}
            onChange={(val) => updateFilter('pillar', val)}
            items={[
              { id: 'all', label: 'All Pillars' },
              { id: 'http', label: 'HTTP' },
              { id: 'ai', label: 'AI' },
              { id: 'mcp', label: 'MCP' },
            ]}
          />
        }
        controlsRight={
          <SearchField
            value={filters.quickQuery}
            onChange={(v) => updateFilter('quickQuery', v)}
            placeholder="trace_id / session_id / req…"
            className="w-56 sm:w-64"
          />
        }
      />

      {/* Faceted Filter Bar */}
      <div
        className="px-4 sm:px-6 py-3 space-y-2.5"
        style={{ background: 'var(--surface-subtle)', borderBottom: '1px solid var(--border-row)' }}
      >
        <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
          <div className="flex items-center gap-1.5 mr-1" style={{ color: 'var(--ink-muted)' }}>
            <Filter size={13} />
            <span className="font-medium">Facets</span>
          </div>

          <select
            aria-label="Status filter"
            className="input-base w-auto py-1 text-[12.5px]"
            value={filters.statusPreset}
            onChange={(e) => updateFilter('statusPreset', e.target.value as StatusPreset)}
          >
            <option value="all">Status: All</option>
            <option value="2xx">2xx OK</option>
            <option value="4xx">4xx Client</option>
            <option value="5xx">5xx Server</option>
            <option value="custom">Exact code…</option>
          </select>

          {filters.statusPreset === 'custom' && (
            <input
              aria-label="Exact status code"
              type="number"
              min={100}
              max={599}
              className="input-base mono w-24 py-1 text-[12.5px]"
              placeholder="e.g. 429"
              value={filters.customStatus}
              onChange={(e) => updateFilter('customStatus', e.target.value)}
            />
          )}

          <select
            aria-label="Minimum duration filter"
            className="input-base w-auto py-1 text-[12.5px]"
            value={
              ['', '100', '500', '1000'].includes(filters.minDurationMs)
                ? filters.minDurationMs
                : 'custom'
            }
            onChange={(e) => {
              const v = e.target.value;
              updateFilter('minDurationMs', v === 'custom' ? '250' : v);
            }}
          >
            <option value="">Latency: Any</option>
            <option value="100">&gt;= 100ms</option>
            <option value="500">&gt;= 500ms</option>
            <option value="1000">&gt;= 1s</option>
            <option value="custom">Custom ms…</option>
          </select>

          {!['', '100', '500', '1000'].includes(filters.minDurationMs) && (
            <input
              aria-label="Custom min duration ms"
              type="number"
              min={1}
              className="input-base mono w-24 py-1 text-[12.5px]"
              placeholder="ms"
              value={filters.minDurationMs}
              onChange={(e) => updateFilter('minDurationMs', e.target.value)}
            />
          )}

          <select
            aria-label="Guardrail filter"
            className="input-base w-auto py-1 text-[12.5px]"
            value={filters.guardrailFilter}
            onChange={(e) =>
              updateFilter(
                'guardrailFilter',
                e.target.value as TraceFilterState['guardrailFilter']
              )
            }
          >
            <option value="">Guardrails: All</option>
            <option value="triggered">Any Triggered</option>
            <option value="block">Block</option>
            <option value="redact">Redact</option>
            <option value="warn">Warn</option>
            <option value="allow">Allow</option>
          </select>

          <select
            aria-label="Cache status filter"
            className="input-base w-auto py-1 text-[12.5px]"
            value={filters.cacheStatus}
            onChange={(e) => updateFilter('cacheStatus', e.target.value)}
          >
            <option value="">Cache: All</option>
            <option value="hit">Cache Hit</option>
            <option value="semantic_hit">Semantic Hit</option>
            <option value="miss">Cache Miss</option>
          </select>

          <select
            aria-label="Time window filter"
            className="input-base w-auto py-1 text-[12.5px]"
            value={filters.timeWindow}
            onChange={(e) => updateFilter('timeWindow', e.target.value as TimeWindowPreset)}
          >
            <option value="all">Window: All time</option>
            <option value="15m">Last 15m</option>
            <option value="1h">Last 1h</option>
            <option value="24h">Last 24h</option>
            <option value="7d">Last 7d</option>
            <option value="custom">Custom range…</option>
          </select>

          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setShowMoreFacets((v) => !v)}
          >
            <SlidersHorizontal size={12} />
            <span>{showMoreFacets ? 'Fewer facets' : 'More facets'}</span>
          </button>

          {activeFacetCount > 0 && (
            <button type="button" className="btn btn-sm" onClick={resetFilters}>
              <RotateCcw size={12} />
              <span>Clear ({activeFacetCount})</span>
            </button>
          )}
        </div>

        {filters.timeWindow === 'custom' && (
          <div className="flex flex-wrap items-center gap-2 text-[12px]">
            <span style={{ color: 'var(--ink-muted)' }}>From (RFC3339 or unix sec):</span>
            <input
              className="input-base mono w-56 py-1 text-[12px]"
              placeholder="2026-12-01T00:00:00Z"
              value={filters.fromInput}
              onChange={(e) => updateFilter('fromInput', e.target.value)}
            />
            <span style={{ color: 'var(--ink-muted)' }}>To:</span>
            <input
              className="input-base mono w-56 py-1 text-[12px]"
              placeholder="2026-12-02T00:00:00Z"
              value={filters.toInput}
              onChange={(e) => updateFilter('toInput', e.target.value)}
            />
          </div>
        )}

        {showMoreFacets && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 pt-1">
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="model (e.g. gpt-4o-mini)"
              value={filters.model}
              onChange={(e) => updateFilter('model', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="provider (e.g. openai)"
              value={filters.provider}
              onChange={(e) => updateFilter('provider', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="key_id"
              value={filters.keyId}
              onChange={(e) => updateFilter('keyId', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="team_id"
              value={filters.teamId}
              onChange={(e) => updateFilter('teamId', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="mcp_server"
              value={filters.mcpServer}
              onChange={(e) => updateFilter('mcpServer', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="mcp_tool"
              value={filters.mcpTool}
              onChange={(e) => updateFilter('mcpTool', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="route_id"
              value={filters.routeId}
              onChange={(e) => updateFilter('routeId', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="node_id"
              value={filters.nodeId}
              onChange={(e) => updateFilter('nodeId', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="trace_id (exact)"
              value={filters.traceId}
              onChange={(e) => updateFilter('traceId', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="session_id"
              value={filters.sessionId}
              onChange={(e) => updateFilter('sessionId', e.target.value)}
            />
            <input
              className="input-base mono py-1 text-[12px]"
              placeholder="request_id"
              value={filters.requestId}
              onChange={(e) => updateFilter('requestId', e.target.value)}
            />
          </div>
        )}
      </div>

      {/* Lagged / Pending / Error Banners */}
      {laggedDropped > 0 && (
        <div
          className="px-4 sm:px-6 py-2.5 flex items-center justify-between gap-3 text-[12.5px]"
          style={{
            background: 'var(--warn-soft)',
            borderBottom: '1px solid var(--warn-border)',
            color: 'var(--warn)',
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle size={14} className="shrink-0" />
            <span>
              Live tail lagged — <strong className="tabular">{laggedDropped}</strong> trace frame
              {laggedDropped === 1 ? '' : 's'} dropped under ingest burst. Refresh to resync.
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                setLaggedDropped(0);
                setCursorHistory([undefined]);
                void loadTraces(undefined);
              }}
            >
              Resync
            </button>
            <button
              type="button"
              className="btn-ghost p-1"
              aria-label="Dismiss lagged warning"
              onClick={() => setLaggedDropped(0)}
            >
              <X size={13} />
            </button>
          </div>
        </div>
      )}

      {pendingLiveCount > 0 && !isFirstPage && (
        <div
          className="px-4 sm:px-6 py-2 flex items-center justify-between gap-2 text-[12.5px]"
          style={{
            background: 'var(--info-soft)',
            borderBottom: '1px solid var(--info-border)',
            color: 'var(--info)',
          }}
        >
          <span>{pendingLiveCount} new trace(s) arrived on page 1</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setCursorHistory([undefined])}
          >
            Jump to latest
          </button>
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-2 text-[13px]"
          style={{
            background: 'var(--danger-soft)',
            borderBottom: '1px solid var(--danger-border)',
            color: 'var(--danger)',
          }}
        >
          <span>{errorMsg}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void loadTraces(currentCursor)}
          >
            <RefreshCw size={12} />
            <span>Retry</span>
          </button>
        </div>
      )}

      {/* Traces Table */}
      {loading && items.length === 0 ? (
        <div className="px-6 py-12 text-center text-[13px]" style={{ color: 'var(--ink-muted)' }}>
          Loading traces…
        </div>
      ) : errorMsg && items.length === 0 ? null : items.length === 0 && !loading ? (
        <EmptyState
          icon={<Activity size={17} />}
          title={activeFacetCount > 0 ? 'No traces match your filters' : 'No traces ingested yet'}
          description={
            activeFacetCount > 0
              ? 'Try widening your time window or clearing one or more trace facets.'
              : 'Send traffic through a connected Shunt node with telemetry enabled or enable Live Tail to stream incoming spans.'
          }
          action={
            activeFacetCount > 0 ? (
              <button type="button" className="btn btn-sm" onClick={resetFilters}>
                Clear filters
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="w-full overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr
                className="text-[11px] font-semibold uppercase tracking-wider"
                style={{
                  color: 'var(--ink-muted)',
                  borderBottom: '1px solid var(--border-row)',
                }}
              >
                <th className="py-2.5 pl-4 sm:pl-6 pr-3">Time</th>
                <th className="py-2.5 px-3">Pillar</th>
                <th className="py-2.5 px-3">Request / Span</th>
                <th className="py-2.5 px-3 hidden md:table-cell">Target / Model / Tool</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Duration</th>
                <th className="py-2.5 px-3 hidden lg:table-cell text-right">Usage / Signals</th>
                <th className="py-2.5 pl-3 pr-4 sm:pr-6 hidden sm:table-cell text-right">Trace</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-row)]">
              {items.map((tr) => (
                <tr
                  key={tr.id}
                  onClick={() => {
                    setSelectedTraceId(tr.trace_id);
                    setSelectedSpanId(tr.id);
                  }}
                  className="hover:bg-[var(--surface-subtle)] cursor-pointer transition-colors"
                >
                  <td className="py-2.5 pl-4 sm:pl-6 pr-3 whitespace-nowrap tabular text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                    {formatRelativeTime(tr.ts)}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <TagPill dot={pillarDotColor(tr.pillar)} mono>
                      {tr.pillar.toUpperCase()}
                    </TagPill>
                  </td>
                  <td className="py-2.5 px-3 min-w-0 max-w-[240px]">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="mono text-[11.5px] font-semibold shrink-0" style={{ color: 'var(--ink-secondary)' }}>
                        {tr.method}
                      </span>
                      <span className="mono text-[12.5px] truncate font-medium">
                        {tr.path || tr.span_name}
                      </span>
                    </div>
                    <div className="md:hidden text-[11.5px] truncate mt-0.5" style={{ color: 'var(--ink-muted)' }}>
                      {tr.model || (tr.mcp_tool ? `${tr.mcp_server}/${tr.mcp_tool}` : tr.route_id || tr.node_id)}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 hidden md:table-cell max-w-[220px]">
                    {tr.model ? (
                      <div className="truncate">
                        <span className="mono text-[12.5px] font-medium">{tr.model}</span>
                        {tr.provider_id && (
                          <span className="text-[11.5px] ml-1.5" style={{ color: 'var(--ink-muted)' }}>
                            ({tr.provider_id})
                          </span>
                        )}
                      </div>
                    ) : tr.mcp_tool ? (
                      <div className="mono text-[12px] truncate">
                        {tr.mcp_server ? `${tr.mcp_server}/` : ''}
                        {tr.mcp_tool}
                      </div>
                    ) : (
                      <div className="mono text-[12px] truncate" style={{ color: 'var(--ink-muted)' }}>
                        {tr.route_id || tr.upstream || tr.node_id}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap tabular">
                    <TagPill dot={statusDotColor(tr.status_code)} mono>
                      {tr.status_code}
                    </TagPill>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap text-right tabular">
                    <div className="mono font-medium">{formatDurationUs(tr.duration_us)}</div>
                    {typeof tr.ttft_ms === 'number' && (
                      <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        TTFT {tr.ttft_ms.toFixed(0)}ms
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-3 hidden lg:table-cell text-right whitespace-nowrap tabular">
                    <div className="flex items-center justify-end gap-1.5">
                      {tr.guardrail_triggered && (
                        <TagPill dot={guardrailDotColor(tr.guardrail_action)} mono>
                          {tr.guardrail_action || 'guardrail'}
                        </TagPill>
                      )}
                      {tr.cache_status && tr.cache_status.includes('hit') && (
                        <TagPill dot="ok" mono>
                          {tr.cache_status}
                        </TagPill>
                      )}
                      {(tr.input_tokens > 0 || tr.output_tokens > 0) && (
                        <span className="mono text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                          {formatCompactNum(tr.input_tokens + tr.output_tokens)}t
                        </span>
                      )}
                      {tr.cost_nano_usd > 0 && (
                        <span className="mono text-[11.5px] font-medium">
                          {formatNanoUsd(tr.cost_nano_usd)}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-2.5 pl-3 pr-4 sm:pr-6 hidden sm:table-cell text-right whitespace-nowrap">
                    <span className="mono text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                      {shortId(tr.trace_id, 10)}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Cursor Pagination Footer */}
      {(items.length > 0 || !isFirstPage) && (
        <div
          className="px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-[12.5px]"
          style={{ borderTop: '1px solid var(--border-row)' }}
        >
          <div className="flex items-center gap-2" style={{ color: 'var(--ink-muted)' }}>
            <span>Page {cursorHistory.length}</span>
            <span>·</span>
            <label className="inline-flex items-center gap-1.5">
              <span>Rows:</span>
              <select
                aria-label="Page size"
                className="input-base w-auto py-0.5 text-[12px]"
                value={limit}
                onChange={(e) => {
                  setCursorHistory([undefined]);
                  setLimit(Number(e.target.value));
                }}
              >
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </label>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn btn-sm"
              disabled={isFirstPage || loading}
              onClick={() => setCursorHistory((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev))}
            >
              <ChevronLeft size={13} />
              <span>Previous</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!nextCursor || loading}
              onClick={() => {
                if (nextCursor) setCursorHistory((prev) => [...prev, nextCursor]);
              }}
            >
              <span>Next</span>
              <ChevronRight size={13} />
            </button>
          </div>
        </div>
      )}

      {/* Trace Waterfall & Correlation Drawer */}
      <TraceWaterfallDrawer
        open={Boolean(selectedTraceId)}
        clusterSlug={cluster.slug}
        traceId={selectedTraceId}
        initialFocusSpanId={selectedSpanId}
        onClose={() => {
          setSelectedTraceId(null);
          setSelectedSpanId(null);
        }}
        onFilterBySession={(sid) => updateFilter('sessionId', sid)}
        onFilterByTrace={(tid) => updateFilter('traceId', tid)}
        onJumpToSecurityAudit={onJumpToSecurityAudit}
      />
    </div>
  );
}
