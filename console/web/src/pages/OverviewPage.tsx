import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Blocks,
  Check,
  Code2,
  GitBranch,
  KeyRound,
  RefreshCw,
  Rocket,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react';
import {
  AdminAuditEntry,
  api,
  ApiProblemError,
  AuditChainVerification,
  Cluster,
  formatRelativeTime,
  MetricsSummaryDto,
  MetricsTimeseriesResponse,
  MetricsWindow,
  NamespaceStateSummary,
  NodeRecord,
  shortDigest,
  TopologyResource,
  TopologyRevision,
  ValidateDraftResult,
} from '../lib/api';
import { extractAiGatewayState, extractMcpGatewayState } from '../lib/gateway';
import { NavSection } from '../components/CommandPalette';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import { SegmentedTabs, StatusIndicator, TagPill } from '../components/ui';
import { formatCompactNum, formatNanoUsd } from '../components/ai/AiShared';
import { SignalChartsGrid } from '../components/charts/SignalCharts';
import { formatPercentRate } from '../components/traces/traceFormat';

export function OverviewPage({
  cluster,
  headerCtx,
  resources,
  validation,
  revisions,
  hasPendingChanges,
  onNavigate,
  onConnectNode,
  onPublish,
  onInspectRouteTraces,
}: {
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  resources: TopologyResource[];
  validation: ValidateDraftResult | null;
  revisions: TopologyRevision[];
  hasPendingChanges: boolean;
  onNavigate: (s: NavSection) => void;
  onConnectNode: () => void;
  onPublish: () => void;
  onInspectRouteTraces?: (routeId: string) => void;
}) {
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [nodesForbidden, setNodesForbidden] = useState(false);
  const [namespaces, setNamespaces] = useState<NamespaceStateSummary[]>([]);
  const [namespacesForbidden, setNamespacesForbidden] = useState(false);
  const [audit, setAudit] = useState<AdminAuditEntry[]>([]);
  const [auditForbidden, setAuditForbidden] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditCheck, setAuditCheck] = useState<AuditChainVerification | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);

  const [windowSel, setWindowSel] = useState<MetricsWindow>('1h');
  const [summary, setSummary] = useState<MetricsSummaryDto | null>(null);
  const [timeseries, setTimeseries] = useState<MetricsTimeseriesResponse | null>(null);
  const [metricsLoading, setMetricsLoading] = useState(false);
  const [metricsError, setMetricsError] = useState<{ message: string; forbidden: boolean } | null>(null);
  const metricsReqIdRef = useRef(0);
  const overviewReqIdRef = useRef(0);

  const loadOverviewData = useCallback(async () => {
    const reqId = ++overviewReqIdRef.current;
    setNodesForbidden(false);
    setNamespacesForbidden(false);
    setAuditForbidden(false);
    setAuditError(null);
    setOverviewError(null);

    const [nodesRes, nsRes, auditRes, verifyRes] = await Promise.allSettled([
      api.listNodes(cluster.slug),
      api.listStateNamespaces(cluster.slug),
      api.listAdminAudit({ limit: 12, cluster: cluster.slug }),
      api.verifyAdminAudit(),
    ]);

    if (reqId !== overviewReqIdRef.current) return;

    const errs: string[] = [];
    if (nodesRes.status === 'fulfilled') {
      setNodes(nodesRes.value);
    } else {
      setNodes([]);
      if (nodesRes.reason instanceof ApiProblemError && nodesRes.reason.status === 403) {
        setNodesForbidden(true);
      } else {
        errs.push(
          nodesRes.reason instanceof ApiProblemError
            ? nodesRes.reason.message
            : 'Failed to load fleet nodes'
        );
      }
    }

    if (nsRes.status === 'fulfilled') {
      setNamespaces(nsRes.value);
    } else {
      setNamespaces([]);
      if (nsRes.reason instanceof ApiProblemError && nsRes.reason.status === 403) {
        setNamespacesForbidden(true);
      } else {
        errs.push(
          nsRes.reason instanceof ApiProblemError
            ? nsRes.reason.message
            : 'Failed to load Channel 2 namespaces'
        );
      }
    }

    if (auditRes.status === 'fulfilled') {
      setAudit(auditRes.value);
    } else {
      setAudit([]);
      if (auditRes.reason instanceof ApiProblemError && auditRes.reason.status === 403) {
        setAuditForbidden(true);
      } else {
        setAuditError(
          auditRes.reason instanceof ApiProblemError
            ? auditRes.reason.message
            : 'Failed to load admin audit log'
        );
      }
    }

    if (verifyRes.status === 'fulfilled') {
      setAuditCheck(verifyRes.value);
    } else {
      setAuditCheck(null);
      if (!(verifyRes.reason instanceof ApiProblemError && verifyRes.reason.status === 403)) {
        errs.push(
          verifyRes.reason instanceof ApiProblemError
            ? verifyRes.reason.message
            : 'Failed to verify admin audit hash chain'
        );
      }
    }

    if (errs.length > 0) {
      setOverviewError(errs[0]);
    }
  }, [cluster.slug]);

  useEffect(() => {
    void loadOverviewData();
  }, [loadOverviewData]);

  const loadMetrics = useCallback(async () => {
    const reqId = ++metricsReqIdRef.current;
    setMetricsLoading(true);
    setMetricsError(null);
    try {
      const [sum, ts] = await Promise.all([
        api.getMetricsSummary(cluster.slug, { window: windowSel }),
        api.getMetricsTimeseries(cluster.slug, { window: windowSel }),
      ]);
      if (reqId !== metricsReqIdRef.current) return;
      setSummary(sum);
      setTimeseries(ts);
    } catch (err) {
      if (reqId !== metricsReqIdRef.current) return;
      setSummary(null);
      setTimeseries(null);
      const isForbidden = err instanceof ApiProblemError && err.status === 403;
      setMetricsError({
        message: err instanceof ApiProblemError ? err.message : String(err),
        forbidden: isForbidden,
      });
    } finally {
      if (reqId === metricsReqIdRef.current) {
        setMetricsLoading(false);
      }
    }
  }, [cluster.slug, windowSel]);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const ai = useMemo(() => extractAiGatewayState(resources), [resources]);
  const mcp = useMemo(() => extractMcpGatewayState(resources), [resources]);
  const httpRouteCount = useMemo(
    () =>
      resources.filter(
        (r) =>
          r.kind === 'route' &&
          r.id !== ai.routeResource?.id &&
          r.id !== mcp.routeResource?.id
      ).length,
    [resources, ai.routeResource, mcp.routeResource]
  );

  const syncedNodes = nodes.filter((n) => n.status === 'synced').length;
  const activeRev = cluster.ring_assignments['*'] ?? revisions[0]?.revision ?? 0;
  const virtualKeysCount =
    namespaces.find((ns) => ns.namespace === 'ai.virtual_keys')?.item_count ?? 0;
  const mcpAgentsCount =
    namespaces.find((ns) => ns.namespace === 'mcp.agent_acls')?.item_count ?? 0;

  const hasGatewayTraffic = ai.providers.length > 0 || mcp.servers.length > 0 || httpRouteCount > 0;
  const isPublished = activeRev > 0 && !hasPendingChanges;
  const hasNodes = nodes.length > 0;
  const showQuickstart = !hasGatewayTraffic || !hasNodes || hasPendingChanges;

  const checklist = [
    {
      id: 'provider',
      done: hasGatewayTraffic,
      title: 'Add an AI provider, MCP server, or HTTP route',
      detail:
        ai.providers.length > 0
          ? `${ai.providers.length} AI provider${ai.providers.length === 1 ? '' : 's'} ready (${ai.providers.map((p) => p.slug).join(', ')})`
          : 'Connect OpenAI, Anthropic, Gemini, Bedrock, Ollama, or any HTTP/MCP service in 30 seconds.',
      cta: 'Configure AI Gateway',
      onClick: () => onNavigate('ai'),
    },
    {
      id: 'publish',
      done: isPublished,
      title: hasPendingChanges ? 'Publish pending configuration changes' : 'Publish your signed gateway release',
      detail:
        activeRev > 0 && !hasPendingChanges
          ? `Release v${activeRev} is live across ring * (${shortDigest(revisions[0]?.digest || '')}).`
          : 'Every release is verified with shunt verify and Ed25519-signed before nodes reload.',
      cta: hasPendingChanges ? 'Publish Release' : 'View Releases',
      onClick: hasPendingChanges ? onPublish : () => onNavigate('releases'),
    },
    {
      id: 'node',
      done: hasNodes,
      title: 'Connect a Shunt data-plane node',
      detail: hasNodes
        ? `${syncedNodes}/${nodes.length} connected node${nodes.length === 1 ? '' : 's'} synced.`
        : 'Start a stateless shunt binary anywhere with one outbound command — zero local config files.',
      cta: 'Connect Node',
      onClick: onConnectNode,
    },
    {
      id: 'call',
      done: hasGatewayTraffic && hasNodes && isPublished,
      title: 'Send your first request via OpenAI SDK, Claude Code, or cURL',
      detail: 'Open ready-to-paste client snippets pre-filled with your models and virtual keys.',
      cta: 'Open API Snippets',
      onClick: headerCtx.onOpenApiDrawer,
    },
  ];

  return (
    <div>
      <PageHeader
        title="Overview"
        badge={
          <TagPill dot={cluster.environment === 'production' ? 'brand' : 'ok'}>
            {cluster.environment}
          </TagPill>
        }
        ctx={headerCtx}
        primaryAction={
          <button type="button" className="btn btn-primary h-8" onClick={() => onNavigate('ai')}>
            <Sparkles size={13} />
            <span>Add AI Provider</span>
          </button>
        }
      />

      {/* Quiet Single-Line Operational Pulse */}
      {overviewError && (
        <div
          role="alert"
          className="px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12.5px]"
          style={{
            background: 'var(--danger-soft)',
            borderBottom: '1px solid var(--danger-border)',
            color: 'var(--danger)',
          }}
        >
          <span>{overviewError}</span>
          <button type="button" className="btn btn-sm" onClick={() => void loadOverviewData()}>
            Retry
          </button>
        </div>
      )}
      <div
        className="px-4 sm:px-6 py-3.5 flex flex-wrap items-center gap-x-7 gap-y-2 tabular text-[13px]"
        style={{ borderBottom: '1px solid var(--border-row)' }}
      >
        <button
          type="button"
          onClick={() => onNavigate('ai')}
          className="btn-ghost px-1.5 py-0.5 -ml-1.5 text-[13px]"
        >
          <span style={{ color: 'var(--ink-muted)' }}>AI Providers</span>
          <span className="font-semibold" style={{ color: 'var(--ink)' }}>
            {ai.providers.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('ai')}
          className="btn-ghost px-1.5 py-0.5 text-[13px]"
        >
          <span style={{ color: 'var(--ink-muted)' }}>Virtual Keys</span>
          <span className="font-semibold" style={{ color: 'var(--ink)' }}>
            {namespacesForbidden ? '—' : virtualKeysCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('mcp')}
          className="btn-ghost px-1.5 py-0.5 text-[13px]"
        >
          <span style={{ color: 'var(--ink-muted)' }}>MCP Servers</span>
          <span className="font-semibold" style={{ color: 'var(--ink)' }}>
            {mcp.servers.length}
          </span>
          {!namespacesForbidden && mcpAgentsCount > 0 && (
            <span style={{ color: 'var(--ink-muted)' }}>· {mcpAgentsCount} agents</span>
          )}
        </button>

        <button
          type="button"
          onClick={() => onNavigate('fleet')}
          className="btn-ghost px-1.5 py-0.5 text-[13px]"
        >
          <span style={{ color: 'var(--ink-muted)' }}>Fleet</span>
          <span className="font-semibold" style={{ color: 'var(--ink)' }}>
            {nodesForbidden ? 'Restricted' : `${syncedNodes}/${nodes.length} synced`}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('releases')}
          className="btn-ghost px-1.5 py-0.5 text-[13px]"
        >
          <span style={{ color: 'var(--ink-muted)' }}>Live Release</span>
          <span className="mono font-semibold" style={{ color: 'var(--ink)' }}>
            {activeRev > 0 ? `v${activeRev}` : 'none'}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('security')}
          className="btn-ghost px-1.5 py-0.5 text-[13px] ml-auto"
        >
          {auditCheck?.valid === false ? (
            <>
              <ShieldAlert size={14} style={{ color: 'var(--danger)' }} />
              <span className="font-semibold" style={{ color: 'var(--danger)' }}>
                Audit tampered
              </span>
            </>
          ) : (
            <>
              <ShieldCheck
                size={14}
                style={{ color: auditCheck?.valid ? 'var(--ok)' : 'var(--ink-muted)' }}
              />
              <span style={{ color: 'var(--ink-muted)' }}>
                {auditCheck?.valid
                  ? `Audit verified (${auditCheck.checked_entries})`
                  : auditForbidden
                    ? 'Security'
                    : 'Audit'}
              </span>
            </>
          )}
        </button>
      </div>

      {/* Golden-Signal Observability Dashboard (RFC 0027) */}
      <section className="px-4 sm:px-6 py-5 space-y-4" style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
              Golden Signals
            </div>
            {timeseries && (
              <TagPill mono>{timeseries.granularity} rollup</TagPill>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 min-w-0 max-w-full">
            <SegmentedTabs
              value={windowSel}
              onChange={setWindowSel}
              items={[
                { id: '15m', label: '15m' },
                { id: '1h', label: '1h' },
                { id: '24h', label: '24h' },
                { id: '7d', label: '7d' },
                { id: '30d', label: '30d' },
              ]}
            />
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void loadMetrics()}
              disabled={metricsLoading}
              title="Refresh golden-signal metrics"
            >
              <RefreshCw size={12} className={metricsLoading ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onNavigate('traces')}
            >
              <Activity size={12} />
              <span>Trace Explorer</span>
            </button>
          </div>
        </div>

        {metricsError ? (
          <div
            role="alert"
            className="p-3 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[12.5px]"
            style={{
              background: metricsError.forbidden ? 'var(--warn-soft)' : 'var(--danger-soft)',
              border: `1px solid ${metricsError.forbidden ? 'var(--warn-border)' : 'var(--danger-border)'}`,
              color: metricsError.forbidden ? 'var(--warn)' : 'var(--danger)',
            }}
          >
            <span>
              {metricsError.forbidden
                ? `Golden-signal telemetry requires read permission (403 Forbidden): ${metricsError.message}`
                : `Failed to load golden-signal metrics: ${metricsError.message}`}
            </span>
            <button type="button" className="btn btn-sm" onClick={() => void loadMetrics()}>
              <RefreshCw size={12} />
              <span>Retry</span>
            </button>
          </div>
        ) : summary ? (
          <div className="space-y-4">
            {/* 3-Pillar KPI Cards */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 tabular">
              {/* HTTP API Card */}
              <div className="card-quiet p-4 space-y-3 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <GitBranch size={14} style={{ color: 'var(--info)' }} />
                    <span className="text-[13.5px] font-semibold">HTTP API</span>
                  </div>
                  <TagPill dot={summary.http.error_5xx_count > 0 ? 'danger' : 'ok'} mono>
                    {formatPercentRate(summary.http.error_rate)} err
                  </TagPill>
                </div>

                <div className="grid grid-cols-3 gap-2 text-[12px]">
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>Requests</div>
                    <div className="text-[16px] font-semibold">
                      {formatCompactNum(summary.http.total_requests)}
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {summary.http.rps.toFixed(2)} rps
                    </div>
                  </div>
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>P95 / P99</div>
                    <div className="text-[16px] font-semibold">
                      {summary.http.p95_latency_ms.toFixed(1)}ms
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      p99 {summary.http.p99_latency_ms.toFixed(1)}ms
                    </div>
                  </div>
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>4xx / 5xx</div>
                    <div className="text-[16px] font-semibold">
                      {summary.http.error_4xx_count} / {summary.http.error_5xx_count}
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      ttfb {summary.http.avg_ttfb_ms.toFixed(1)}ms
                    </div>
                  </div>
                </div>

                {summary.http.top_slow_routes.length > 0 && (
                  <div className="pt-2 space-y-1" style={{ borderTop: '1px solid var(--border-row)' }}>
                    <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                      Top Slow Routes
                    </div>
                    <div className="w-full overflow-x-auto">
                      <div className="space-y-1">
                        {summary.http.top_slow_routes.slice(0, 3).map((r) => (
                          <button
                            key={r.route_id}
                            type="button"
                            onClick={() => {
                              if (onInspectRouteTraces) {
                                onInspectRouteTraces(r.route_id);
                              } else {
                                onNavigate('traces');
                              }
                            }}
                            className="w-full flex items-center justify-between gap-2 px-1.5 py-1 rounded text-left text-[12px] border-0 bg-transparent hover:bg-[var(--surface-subtle)] cursor-pointer"
                            style={{ color: 'var(--ink)' }}
                          >
                            <span className="mono truncate">{r.route_id}</span>
                            <span className="mono shrink-0" style={{ color: 'var(--ink-secondary)' }}>
                              {r.p95_latency_ms.toFixed(1)}ms · {r.request_count} req
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* AI Gateway Card */}
              <div className="card-quiet p-4 space-y-3 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Sparkles size={14} style={{ color: 'var(--brand)' }} />
                    <span className="text-[13.5px] font-semibold">AI Gateway</span>
                  </div>
                  <TagPill dot="brand" mono>
                    {formatNanoUsd(summary.ai.cost_nano_usd)}
                  </TagPill>
                </div>

                <div className="grid grid-cols-3 gap-2 text-[12px]">
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>AI Calls</div>
                    <div className="text-[16px] font-semibold">
                      {formatCompactNum(summary.ai.total_requests)}
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {summary.ai.tokens_per_sec.toFixed(1)} tok/s
                    </div>
                  </div>
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>TTFT P95</div>
                    <div className="text-[16px] font-semibold">
                      {summary.ai.ttft_p95_ms.toFixed(1)}ms
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {formatPercentRate(summary.ai.failover_rate)} failover
                    </div>
                  </div>
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>Cache Hit</div>
                    <div className="text-[16px] font-semibold">
                      {formatPercentRate(summary.ai.cache_hit_rate)}
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ok)' }}>
                      saved {formatNanoUsd(summary.ai.saved_cost_nano_usd)}
                    </div>
                  </div>
                </div>

                <div
                  className="pt-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px]"
                  style={{ borderTop: '1px solid var(--border-row)', color: 'var(--ink-muted)' }}
                >
                  <span className="mono">
                    {formatCompactNum(summary.ai.input_tokens)}in /{' '}
                    {formatCompactNum(summary.ai.output_tokens)}out /{' '}
                    {formatCompactNum(summary.ai.cached_tokens)} cached
                  </span>
                  <span className="mono">
                    {summary.ai.guardrail_blocks} blk · {summary.ai.guardrail_redactions} red
                  </span>
                </div>
              </div>

              {/* MCP Gateway Card */}
              <div className="card-quiet p-4 space-y-3 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Blocks size={14} style={{ color: 'var(--info)' }} />
                    <span className="text-[13.5px] font-semibold">MCP Gateway</span>
                  </div>
                  <TagPill
                    dot={summary.mcp.active_kill_switches > 0 ? 'danger' : 'ok'}
                    mono
                  >
                    {summary.mcp.active_kill_switches} kill-switch
                    {summary.mcp.active_kill_switches === 1 ? '' : 'es'}
                  </TagPill>
                </div>

                <div className="grid grid-cols-3 gap-2 text-[12px]">
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>Tool Calls</div>
                    <div className="text-[16px] font-semibold">
                      {formatCompactNum(summary.mcp.tool_calls)}
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {summary.mcp.tool_calls_rps.toFixed(2)} rps
                    </div>
                  </div>
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>Tool Errors</div>
                    <div className="text-[16px] font-semibold">
                      {summary.mcp.tool_errors}
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {formatPercentRate(summary.mcp.tool_error_rate)} rate
                    </div>
                  </div>
                  <div>
                    <div style={{ color: 'var(--ink-muted)' }}>Approvals</div>
                    <div className="text-[16px] font-semibold">
                      {summary.mcp.pending_approvals} pend
                    </div>
                    <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {summary.mcp.approved_approvals} ok · {summary.mcp.denied_approvals} deny
                    </div>
                  </div>
                </div>

                <div
                  className="pt-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px]"
                  style={{ borderTop: '1px solid var(--border-row)', color: 'var(--ink-muted)' }}
                >
                  <span>Total MCP requests: {formatCompactNum(summary.mcp.total_requests)}</span>
                  <span
                    className="mono"
                    style={{
                      color:
                        summary.mcp.loop_breaker_trips > 0 ? 'var(--warn)' : 'var(--ink-muted)',
                    }}
                  >
                    {summary.mcp.loop_breaker_trips} loop-breaker trips
                  </span>
                </div>
              </div>
            </div>

            {/* Zero-Dependency Inline SVG Timeseries Charts */}
            <SignalChartsGrid
              points={timeseries?.points ?? []}
              granularity={timeseries?.granularity ?? '1m'}
            />
          </div>
        ) : (
          <div className="py-6 text-[13px]" style={{ color: 'var(--ink-muted)' }}>
            Loading golden signals…
          </div>
        )}
      </section>

      {/* Guided Quickstart Checklist */}
      {showQuickstart && (
        <section style={{ borderBottom: '1px solid var(--border-row)' }}>
          <div className="px-4 sm:px-6 pt-5 pb-2 flex items-center justify-between">
            <div className="text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
              Get started with {cluster.name}
            </div>
            <span className="text-[12px] tabular" style={{ color: 'var(--ink-muted)' }}>
              {checklist.filter((c) => c.done).length} of {checklist.length} complete
            </span>
          </div>
          <div>
            {checklist.map((item, idx) => (
              <div key={item.id} className="row-item flex-wrap">
                <div className="flex items-center gap-3.5 min-w-0 flex-1">
                  <div
                    className="icon-tile"
                    style={{
                      background: item.done ? 'var(--ok-soft)' : 'var(--sheet)',
                      borderColor: item.done ? 'var(--ok-border)' : 'var(--border)',
                      color: item.done ? 'var(--ok)' : 'var(--ink-muted)',
                    }}
                  >
                    {item.done ? (
                      <Check size={14} />
                    ) : (
                      <span className="mono text-[12px] font-medium">{idx + 1}</span>
                    )}
                  </div>
                  <div className="min-w-0">
                    <div
                      className="text-[13.5px] font-medium"
                      style={{
                        color: item.done ? 'var(--ink-muted)' : 'var(--ink)',
                        textDecoration: item.done ? 'line-through' : 'none',
                      }}
                    >
                      {item.title}
                    </div>
                    <div className="text-[12.5px] truncate" style={{ color: 'var(--ink-muted)' }}>
                      {item.detail}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={item.onClick}
                  className={item.done ? 'btn btn-sm' : 'btn btn-sm btn-primary'}
                >
                  <span>{item.cta}</span>
                  <ArrowRight size={12} />
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Gateway Surfaces Summary */}
      <section style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div className="px-4 sm:px-6 pt-5 pb-2 text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
          Gateway Surfaces
        </div>

        <div className="row-item row-item-clickable flex-wrap" onClick={() => onNavigate('ai')}>
          <div className="flex items-center gap-3.5 min-w-0">
            <div className="icon-tile">
              <Sparkles size={15} style={{ color: 'var(--brand)' }} />
            </div>
            <div className="min-w-0 flex flex-wrap items-center gap-2">
              <span className="text-[14px] font-medium">AI Gateway</span>
              <span className="mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                {ai.routePath}
              </span>
              <TagPill dot={ai.providers.length > 0 ? 'brand' : 'neutral'}>
                {ai.providers.length} provider{ai.providers.length === 1 ? '' : 's'}
              </TagPill>
              <TagPill dot={ai.models.length > 0 ? 'info' : 'neutral'}>
                {ai.models.length} model{ai.models.length === 1 ? '' : 's'}
              </TagPill>
              {virtualKeysCount > 0 && (
                <TagPill dot="ok">{virtualKeysCount} virtual keys</TagPill>
              )}
            </div>
          </div>
          <div className="flex items-center gap-4 shrink-0">
            <StatusIndicator
              tone={ai.providers.length > 0 ? 'ok' : 'neutral'}
              label={ai.providers.length > 0 ? 'Configured' : 'Not set up'}
            />
            <ArrowRight size={14} style={{ color: 'var(--ink-muted)' }} />
          </div>
        </div>

        <div className="row-item row-item-clickable flex-wrap" onClick={() => onNavigate('mcp')}>
          <div className="flex items-center gap-3.5 min-w-0">
            <div className="icon-tile">
              <Blocks size={15} />
            </div>
            <div className="min-w-0 flex flex-wrap items-center gap-2">
              <span className="text-[14px] font-medium">MCP Gateway</span>
              <span className="mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                {mcp.routePath}
              </span>
              <TagPill dot={mcp.servers.length > 0 ? 'ok' : 'neutral'}>
                {mcp.servers.length} server{mcp.servers.length === 1 ? '' : 's'}
              </TagPill>
              {mcpAgentsCount > 0 && <TagPill dot="info">{mcpAgentsCount} agents</TagPill>}
            </div>
          </div>
          <div className="flex items-center gap-4 shrink-0">
            <StatusIndicator
              tone={mcp.servers.length > 0 ? 'ok' : 'neutral'}
              label={mcp.servers.length > 0 ? 'Configured' : 'Optional'}
            />
            <ArrowRight size={14} style={{ color: 'var(--ink-muted)' }} />
          </div>
        </div>

        <div className="row-item row-item-clickable flex-wrap" onClick={() => onNavigate('routes')}>
          <div className="flex items-center gap-3.5 min-w-0">
            <div className="icon-tile">
              <GitBranch size={15} />
            </div>
            <div className="min-w-0 flex flex-wrap items-center gap-2">
              <span className="text-[14px] font-medium">HTTP API Routes</span>
              <TagPill dot={httpRouteCount > 0 ? 'ok' : 'neutral'}>
                {httpRouteCount} custom route{httpRouteCount === 1 ? '' : 's'}
              </TagPill>
              <TagPill>
                {validation?.upstream_count ?? 0} total upstream{(validation?.upstream_count ?? 0) === 1 ? '' : 's'}
              </TagPill>
            </div>
          </div>
          <div className="flex items-center gap-4 shrink-0">
            <StatusIndicator
              tone={validation?.valid === false ? 'danger' : 'ok'}
              label={validation?.valid === false ? `${validation.errors} verify error` : 'Verified'}
            />
            <ArrowRight size={14} style={{ color: 'var(--ink-muted)' }} />
          </div>
        </div>
      </section>

      {/* Recent Control Plane Activity */}
      <section>
        <div className="px-4 sm:px-6 pt-5 pb-2 flex flex-wrap items-center justify-between gap-2">
          <div className="text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            Recent Activity
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-[12px]"
              onClick={headerCtx.onOpenApiDrawer}
            >
              <Code2 size={13} />
              <span>API Snippets</span>
            </button>
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-[12px]"
              onClick={() => onNavigate('security')}
            >
              <span>Full Audit Log</span>
              <ArrowRight size={12} />
            </button>
          </div>
        </div>

        {auditCheck?.valid === false && (
          <div
            role="alert"
            className="mx-4 sm:mx-6 mb-3 px-3.5 py-2.5 rounded-lg flex items-center gap-2 text-[12.5px]"
            style={{
              background: 'var(--danger-soft)',
              border: '1px solid var(--danger-border)',
              color: 'var(--danger)',
            }}
          >
            <AlertTriangle size={14} className="shrink-0" />
            <span>
              Admin audit hash-chain tampering detected at seq #{auditCheck.first_tampered_seq ?? '?'}. Inspect Security &rarr; Audit Log immediately.
            </span>
          </div>
        )}

        {auditForbidden ? (
          <div className="px-4 sm:px-6 py-8 text-[13px]" style={{ color: 'var(--ink-muted)' }}>
            Admin audit log requires <span className="mono">AuditRead</span> permission.
          </div>
        ) : auditError ? (
          <div
            role="alert"
            className="mx-4 sm:mx-6 my-3 px-3.5 py-2.5 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[12.5px]"
            style={{
              background: 'var(--danger-soft)',
              border: '1px solid var(--danger-border)',
              color: 'var(--danger)',
            }}
          >
            <span>Failed to load recent activity: {auditError}</span>
            <button type="button" className="btn btn-sm" onClick={() => void loadOverviewData()}>
              Retry
            </button>
          </div>
        ) : audit.length === 0 ? (
          <div className="px-4 sm:px-6 py-10 text-[13px]" style={{ color: 'var(--ink-muted)' }}>
            No control-plane events recorded yet.
          </div>
        ) : (
          <div>
            {audit.slice(0, 8).map((entry) => {
              const Icon = entry.action.includes('secret')
                ? KeyRound
                : entry.action.includes('release') || entry.action.includes('revision')
                  ? Rocket
                  : entry.action.includes('node')
                    ? Server
                    : entry.action.includes('token')
                      ? Terminal
                      : Activity;
              return (
                <div key={entry.seq} className="row-item flex-wrap">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="icon-tile">
                      <Icon size={14} />
                    </div>
                    <span className="mono text-[12px] w-10 shrink-0 tabular" style={{ color: 'var(--ink-muted)' }}>
                      #{entry.seq}
                    </span>
                    <span className="text-[13.5px] font-medium truncate">
                      {entry.resource_type}/{entry.resource_id}
                    </span>
                    <TagPill dot="brand" mono>
                      {entry.action}
                    </TagPill>
                  </div>
                  <div className="flex items-center gap-5 shrink-0 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                    <span className="hidden sm:inline truncate max-w-[160px]">{entry.actor_id}</span>
                    <span className="tabular w-16 text-right">{formatRelativeTime(entry.ts)}</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
