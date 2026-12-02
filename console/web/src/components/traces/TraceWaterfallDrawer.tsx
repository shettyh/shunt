import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import {
  AiUsageEventRecord,
  api,
  ApiProblemError,
  formatRelativeTime,
  McpApprovalRecord,
  SecurityAuditEventRecord,
  TraceCorrelationResponse,
  TraceRecordDto,
} from '../../lib/api';
import { normalizeHookFlag } from '../../lib/hookMask';
import { formatCompactNum, formatNanoUsd } from '../ai/AiShared';
import { CopyButton, Drawer, SegmentedTabs, TagPill, ToggleSwitch } from '../ui';
import {
  formatDurationUs,
  guardrailDotColor,
  parseHookMaskList,
  pillarDotColor,
  shortId,
  statusDotColor,
} from './traceFormat';

type DrawerTab = 'waterfall' | 'timeline';

type TimelineEntry =
  | { kind: 'span'; epoch: number; id: string; data: TraceRecordDto }
  | { kind: 'ai_usage'; epoch: number; id: string; data: AiUsageEventRecord }
  | { kind: 'security'; epoch: number; id: string; data: SecurityAuditEventRecord }
  | { kind: 'approval'; epoch: number; id: string; data: McpApprovalRecord };

function parseEpochSeconds(iso: string | undefined | null): number {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? 0 : ms / 1000;
}

function isResponseOrStreamHook(hookName: string): boolean {
  const lower = hookName.toLowerCase();
  return (
    lower.includes('response') ||
    lower.includes('upstream') ||
    lower.includes('complete') ||
    lower.includes('stream')
  );
}

export function TraceWaterfallDrawer({
  open,
  clusterSlug,
  traceId,
  initialFocusSpanId,
  onClose,
  onFilterBySession,
  onFilterByTrace,
  onJumpToSecurityAudit,
}: {
  open: boolean;
  clusterSlug: string;
  traceId: string | null;
  initialFocusSpanId?: string | null;
  onClose: () => void;
  onFilterBySession?: (sessionId: string) => void;
  onFilterByTrace?: (traceId: string) => void;
  onJumpToSecurityAudit?: (traceId: string) => void;
}) {
  const [includeSession, setIncludeSession] = useState(true);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('waterfall');
  const [loading, setLoading] = useState(false);
  const [notFound, setNotFound] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [data, setData] = useState<TraceCorrelationResponse | null>(null);
  const [focusedSpanId, setFocusedSpanId] = useState<string | null>(null);
  const [showAttrs, setShowAttrs] = useState(false);
  const reqIdRef = useRef(0);
  const targetRef = useRef<{ clusterSlug: string; traceId: string } | null>(null);

  useEffect(() => {
    if (!open || !traceId) {
      reqIdRef.current++;
      targetRef.current = null;
      setData(null);
      setFocusedSpanId(null);
      setNotFound(false);
      setErrorMsg(null);
      setLoading(false);
      return;
    }
    const targetChanged =
      targetRef.current?.clusterSlug !== clusterSlug ||
      targetRef.current?.traceId !== traceId;
    if (targetChanged) {
      targetRef.current = { clusterSlug, traceId };
      setData(null);
      setFocusedSpanId(null);
    }
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setNotFound(false);
    setErrorMsg(null);
    api
      .getTraceCorrelation(clusterSlug, traceId, includeSession)
      .then((res) => {
        if (reqId !== reqIdRef.current) return;
        setData(res);
        setFocusedSpanId((prev) => {
          const allSpans = includeSession
            ? [...res.spans, ...res.session_spans]
            : res.spans;
          if (prev && allSpans.some((s) => s.id === prev)) {
            return prev;
          }
          if (initialFocusSpanId && allSpans.some((s) => s.id === initialFocusSpanId)) {
            return initialFocusSpanId;
          }
          return res.spans[0]?.id ?? (includeSession ? res.session_spans[0]?.id : undefined) ?? null;
        });
      })
      .catch((err) => {
        if (reqId !== reqIdRef.current) return;
        setData(null);
        if (err instanceof ApiProblemError && err.status === 404) {
          setNotFound(true);
        } else {
          setErrorMsg(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (reqId === reqIdRef.current) {
          setLoading(false);
        }
      });
  }, [open, clusterSlug, traceId, includeSession, initialFocusSpanId]);

  useEffect(() => {
    if (open) {
      setDrawerTab('waterfall');
      setShowAttrs(false);
    }
  }, [open, traceId]);

  const deduplicatedSpans = useMemo(() => {
    if (!data) return [];
    const seen = new Set<string>();
    const combined: TraceRecordDto[] = [];
    for (const s of [...data.spans, ...(includeSession ? data.session_spans : [])]) {
      if (!seen.has(s.id)) {
        seen.add(s.id);
        combined.push(s);
      }
    }
    return combined;
  }, [data, includeSession]);

  const selectedSpan = useMemo(() => {
    if (deduplicatedSpans.length === 0) return null;
    return deduplicatedSpans.find((s) => s.id === focusedSpanId) ?? deduplicatedSpans[0];
  }, [deduplicatedSpans, focusedSpanId]);

  const spanTimingWindow = useMemo(() => {
    if (deduplicatedSpans.length === 0) return { minStartNs: 0, totalUs: 1 };
    let minStartNs = deduplicatedSpans[0].start_time_ns;
    let maxEndNs = deduplicatedSpans[0].start_time_ns + deduplicatedSpans[0].duration_us * 1000;
    for (const s of deduplicatedSpans) {
      if (s.start_time_ns < minStartNs) minStartNs = s.start_time_ns;
      const approxEnd = s.start_time_ns + s.duration_us * 1000;
      if (approxEnd > maxEndNs) maxEndNs = approxEnd;
    }
    const wallUs = Math.max(
      1,
      Math.round((maxEndNs - minStartNs) / 1000),
      ...deduplicatedSpans.map((s) => s.duration_us)
    );
    return { minStartNs, totalUs: wallUs };
  }, [deduplicatedSpans]);

  const timelineEntries = useMemo<TimelineEntry[]>(() => {
    if (!data) return [];
    const items: TimelineEntry[] = [];
    for (const s of deduplicatedSpans) {
      items.push({ kind: 'span', epoch: s.ts_epoch || parseEpochSeconds(s.ts), id: `span-${s.id}`, data: s });
    }
    for (const u of data.ai_usage_events) {
      items.push({
        kind: 'ai_usage',
        epoch: u.ts_epoch || parseEpochSeconds(u.ts),
        id: `aiu-${u.id}`,
        data: u,
      });
    }
    for (const ev of data.security_audit_events) {
      items.push({
        kind: 'security',
        epoch: ev.ts_epoch || parseEpochSeconds(ev.ts),
        id: `sec-${ev.id}`,
        data: ev,
      });
    }
    for (const ap of data.mcp_approvals) {
      items.push({
        kind: 'approval',
        epoch: parseEpochSeconds(ap.created_at),
        id: `apr-${ap.id}`,
        data: ap,
      });
    }
    items.sort((a, b) => a.epoch - b.epoch);
    return items;
  }, [data, deduplicatedSpans]);

  const earliestEpoch = timelineEntries[0]?.epoch ?? 0;

  const hookBadges = useMemo(
    () => parseHookMaskList(selectedSpan?.hook_mask).map(normalizeHookFlag),
    [selectedSpan?.hook_mask]
  );

  const totalHookUs = useMemo(() => {
    if (!selectedSpan?.hooks?.length) return 0;
    return Math.max(
      1,
      selectedSpan.hooks.reduce((sum, h) => sum + Math.max(0, h.duration_us), 0),
      selectedSpan.duration_us
    );
  }, [selectedSpan]);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={traceId ? `Trace ${shortId(traceId, 20)}` : 'Trace Inspector'}
      subtitle={
        selectedSpan
          ? `${selectedSpan.method} ${selectedSpan.path} · node ${selectedSpan.node_id}${selectedSpan.revision ? ` · rev ${selectedSpan.revision}` : ''}`
          : `Cluster ${clusterSlug}`
      }
      widthClass="max-w-4xl"
    >
      {loading && !data ? (
        <div className="py-12 text-center text-[13px]" style={{ color: 'var(--ink-muted)' }}>
          Loading trace waterfall and cross-pillar correlation…
        </div>
      ) : notFound ? (
        <div className="space-y-4">
          <div
            className="p-4 rounded-xl text-[13px] flex items-start gap-3"
            style={{
              background: 'var(--warn-soft)',
              border: '1px solid var(--warn-border)',
              color: 'var(--ink)',
            }}
          >
            <AlertTriangle size={16} className="shrink-0 mt-0.5" style={{ color: 'var(--warn)' }} />
            <div className="space-y-1.5 min-w-0">
              <div className="font-semibold">No OTLP trace span found for this trace ID</div>
              <p className="m-0 text-[12.5px]" style={{ color: 'var(--ink-secondary)' }}>
                Trace <span className="mono">{traceId}</span> has no recorded spans in cluster{' '}
                <span className="mono">{clusterSlug}</span>. Audit-only events ingested via{' '}
                <span className="mono">/ingest/v1/audit</span> may still exist in Security Events.
              </p>
              <div className="flex flex-wrap gap-2 pt-1.5">
                {traceId && onJumpToSecurityAudit && (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => {
                      onClose();
                      onJumpToSecurityAudit(traceId);
                    }}
                  >
                    <ShieldAlert size={13} />
                    <span>Inspect in Security Events</span>
                  </button>
                )}
                {traceId && onFilterByTrace && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      onClose();
                      onFilterByTrace(traceId);
                    }}
                  >
                    <span>Filter Trace Table</span>
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      ) : errorMsg ? (
        <div
          className="p-4 rounded-xl text-[13px]"
          style={{
            background: 'var(--danger-soft)',
            border: '1px solid var(--danger-border)',
            color: 'var(--danger)',
          }}
        >
          Failed to load trace correlation: {errorMsg}
        </div>
      ) : data ? (
        <div className="space-y-5">
          {/* Header Metadata & Session Controls */}
          <div className="card-subtle p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="text-[12px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  Trace ID
                </span>
                <code className="mono text-[12px] px-2 py-0.5 rounded bg-[var(--sheet)] border border-[var(--border)] break-all">
                  {data.trace_id}
                </code>
                <CopyButton text={data.trace_id} label="" />
                {selectedSpan && (
                  <>
                    <TagPill dot={pillarDotColor(selectedSpan.pillar)} mono>
                      {selectedSpan.pillar.toUpperCase()}
                    </TagPill>
                    <TagPill dot={statusDotColor(selectedSpan.status_code)} mono>
                      {selectedSpan.status_code}
                    </TagPill>
                  </>
                )}
              </div>

              <div className="flex items-center gap-2">
                <span className="text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                  Include session spans
                </span>
                <ToggleSwitch
                  checked={includeSession}
                  onChange={setIncludeSession}
                  label="Include session spans"
                />
              </div>
            </div>

            {/* Session IDs & HookMask */}
            <div className="flex flex-wrap items-center gap-2">
              {data.session_ids.map((sid) => (
                <button
                  key={sid}
                  type="button"
                  className="btn btn-sm"
                  title="Filter Trace Explorer by this session_id"
                  onClick={() => {
                    onFilterBySession?.(sid);
                    onClose();
                  }}
                >
                  <Layers size={12} />
                  <span className="mono">session:{shortId(sid, 18)}</span>
                </button>
              ))}
              {hookBadges.map((h) => (
                <TagPill
                  key={h.constName}
                  dot={h.breaksFastPath ? 'warn' : 'ok'}
                  mono
                  title={h.constName}
                >
                  {h.pill}
                </TagPill>
              ))}
              {selectedSpan?.guardrail_triggered && (
                <TagPill dot={guardrailDotColor(selectedSpan.guardrail_action)} mono>
                  guardrail:{selectedSpan.guardrail_action || 'triggered'}
                </TagPill>
              )}
              {selectedSpan?.cache_status && (
                <TagPill dot={selectedSpan.cache_status.includes('hit') ? 'ok' : 'neutral'} mono>
                  cache:{selectedSpan.cache_status}
                </TagPill>
              )}
            </div>
          </div>

          {/* Session Totals Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 tabular">
            <div className="card-quiet p-2.5">
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                Spans
              </div>
              <div className="text-[15px] font-semibold mt-0.5">
                {data.session_totals.total_spans}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                {data.session_totals.llm_turns} AI · {data.session_totals.mcp_tool_calls} MCP
              </div>
            </div>

            <div className="card-quiet p-2.5">
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                Trace / Session
              </div>
              <div className="text-[15px] font-semibold mt-0.5">
                {formatDurationUs(data.session_totals.trace_duration_us)}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                wall {formatDurationUs(data.session_totals.session_wall_clock_us)}
              </div>
            </div>

            <div className="card-quiet p-2.5">
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                Tokens (In / Out)
              </div>
              <div className="text-[15px] font-semibold mt-0.5">
                {formatCompactNum(data.session_totals.input_tokens)} /{' '}
                {formatCompactNum(data.session_totals.output_tokens)}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                {formatCompactNum(data.session_totals.cached_tokens)} cached
              </div>
            </div>

            <div className="card-quiet p-2.5">
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                Total Cost
              </div>
              <div className="text-[15px] font-semibold mt-0.5">
                {formatNanoUsd(data.session_totals.total_cost_nano_usd)}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--ok)' }}>
                Saved {formatNanoUsd(data.session_totals.total_saved_cost_nano_usd)}
              </div>
            </div>

            <div className="card-quiet p-2.5">
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                Guardrails
              </div>
              <div className="text-[15px] font-semibold mt-0.5">
                {data.session_totals.guardrail_interventions}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                interventions
              </div>
            </div>

            <div className="card-quiet p-2.5">
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                MCP Approvals
              </div>
              <div className="text-[15px] font-semibold mt-0.5">
                {data.session_totals.approval_interventions}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                interventions
              </div>
            </div>
          </div>

          {/* Drawer Tabs */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SegmentedTabs
              value={drawerTab}
              onChange={setDrawerTab}
              items={[
                { id: 'waterfall', label: 'Per-Hook µs Waterfall', count: deduplicatedSpans.length },
                { id: 'timeline', label: 'Cross-Pillar Timeline', count: timelineEntries.length },
              ]}
            />
            {data.security_audit_events.length > 0 && onJumpToSecurityAudit && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  onClose();
                  onJumpToSecurityAudit(data.trace_id);
                }}
              >
                <ShieldCheck size={13} />
                <span>View {data.security_audit_events.length} Security Event(s)</span>
              </button>
            )}
          </div>

          {/* TAB 1: WATERFALL */}
          {drawerTab === 'waterfall' && (
            <div className="space-y-4">
              {/* Span Waterfall List */}
              {deduplicatedSpans.length > 1 && (
                <div className="card-quiet overflow-hidden">
                  <div
                    className="px-4 py-2 text-[11.5px] font-semibold uppercase tracking-wider"
                    style={{
                      background: 'var(--surface-subtle)',
                      borderBottom: '1px solid var(--border-row)',
                      color: 'var(--ink-muted)',
                    }}
                  >
                    Spans in Trace / Session ({deduplicatedSpans.length}) — click to inspect hooks
                  </div>
                  <div className="divide-y divide-[var(--border-row)]">
                    {deduplicatedSpans.map((sp) => {
                      const active = selectedSpan?.id === sp.id;
                      const relStartUs = Math.max(
                        0,
                        Math.round((sp.start_time_ns - spanTimingWindow.minStartNs) / 1000)
                      );
                      const leftPct = Math.min(
                        94,
                        Math.max(0, (relStartUs / spanTimingWindow.totalUs) * 100)
                      );
                      const widthPct = Math.max(
                        2,
                        Math.min(100 - leftPct, (sp.duration_us / spanTimingWindow.totalUs) * 100)
                      );
                      return (
                        <button
                          key={sp.id}
                          type="button"
                          onClick={() => setFocusedSpanId(sp.id)}
                          className="w-full text-left px-4 py-2.5 flex flex-col sm:flex-row sm:items-center gap-2 border-0 cursor-pointer transition-colors"
                          style={{
                            background: active ? 'var(--brand-soft)' : 'transparent',
                            color: 'var(--ink)',
                          }}
                        >
                          <div className="flex items-center gap-2 min-w-0 sm:w-64 shrink-0">
                            <TagPill dot={pillarDotColor(sp.pillar)} mono>
                              {sp.pillar}
                            </TagPill>
                            <span className="mono text-[12px] font-medium truncate">
                              {sp.model || (sp.mcp_tool ? `${sp.mcp_server}/${sp.mcp_tool}` : sp.span_name)}
                            </span>
                          </div>
                          <div className="flex-1 h-4 rounded relative overflow-hidden bg-[var(--surface-subtle)] border border-[var(--border-row)]">
                            <div
                              className="h-full rounded"
                              style={{
                                marginLeft: `${leftPct}%`,
                                width: `${widthPct}%`,
                                background:
                                  sp.status_code >= 500
                                    ? 'var(--danger)'
                                    : sp.pillar === 'ai'
                                      ? 'var(--brand)'
                                      : sp.pillar === 'mcp'
                                        ? 'var(--info)'
                                        : 'var(--ok)',
                              }}
                            />
                          </div>
                          <div className="flex items-center gap-2 shrink-0 tabular text-[12px]">
                            <TagPill dot={statusDotColor(sp.status_code)} mono>
                              {sp.status_code}
                            </TagPill>
                            <span className="mono font-medium w-16 text-right">
                              {formatDurationUs(sp.duration_us)}
                            </span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Selected Span Hook Breakdown */}
              {selectedSpan && (
                <div className="card-quiet p-4 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="text-[13.5px] font-semibold">
                        Per-Hook Execution Breakdown
                      </div>
                      <div className="text-[12px] mono mt-0.5" style={{ color: 'var(--ink-muted)' }}>
                        span {selectedSpan.span_id} · {selectedSpan.method} {selectedSpan.path}
                        {selectedSpan.route_id ? ` · route ${selectedSpan.route_id}` : ''}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 tabular text-[12px]">
                      <TagPill mono>total {formatDurationUs(selectedSpan.duration_us)}</TagPill>
                      {typeof selectedSpan.ttfb_us === 'number' && (
                        <TagPill dot="info" mono>
                          TTFB {formatDurationUs(selectedSpan.ttfb_us)}
                        </TagPill>
                      )}
                      {typeof selectedSpan.ttft_ms === 'number' && (
                        <TagPill dot="brand" mono>
                          TTFT {selectedSpan.ttft_ms.toFixed(1)}ms
                        </TagPill>
                      )}
                    </div>
                  </div>

                  {selectedSpan.error_message && (
                    <div
                      className="p-2.5 rounded-lg text-[12.5px] mono"
                      style={{
                        background: 'var(--danger-soft)',
                        border: '1px solid var(--danger-border)',
                        color: 'var(--danger)',
                      }}
                    >
                      {selectedSpan.error_message}
                    </div>
                  )}

                  {selectedSpan.hooks.length === 0 ? (
                    <div
                      className="p-4 rounded-lg text-[12.5px] text-center"
                      style={{
                        background: 'var(--surface-subtle)',
                        color: 'var(--ink-muted)',
                      }}
                    >
                      No per-hook timings were attached to this span. Total span duration:{' '}
                      <span className="mono font-semibold" style={{ color: 'var(--ink)' }}>
                        {formatDurationUs(selectedSpan.duration_us)}
                      </span>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {selectedSpan.hooks.map((hk, idx) => {
                        const pct = Math.max(2, Math.min(100, (hk.duration_us / totalHookUs) * 100));
                        const dominant = hk.duration_us / totalHookUs > 0.55;
                        const barColor = dominant
                          ? 'var(--warn)'
                          : isResponseOrStreamHook(hk.hook)
                            ? 'var(--info)'
                            : 'var(--brand)';
                        return (
                          <div
                            key={`${hk.plugin}-${hk.hook}-${idx}`}
                            className="grid grid-cols-1 sm:grid-cols-12 items-center gap-2 text-[12.5px]"
                          >
                            <div className="sm:col-span-4 min-w-0">
                              <div className="mono font-medium truncate">{hk.plugin}</div>
                              <div className="mono text-[11px] truncate" style={{ color: 'var(--ink-muted)' }}>
                                {hk.hook}
                                {typeof hk.chunks === 'number' && hk.chunks > 0
                                  ? ` · ${hk.chunks} chunks (${(hk.duration_us / hk.chunks).toFixed(1)}µs/chunk)`
                                  : ''}
                              </div>
                            </div>
                            <div className="sm:col-span-6 h-5 rounded bg-[var(--surface-subtle)] border border-[var(--border-row)] overflow-hidden flex items-center px-1">
                              <div
                                className="h-2.5 rounded-sm transition-all"
                                style={{ width: `${pct}%`, background: barColor }}
                              />
                            </div>
                            <div className="sm:col-span-2 text-right mono font-medium tabular">
                              {formatDurationUs(hk.duration_us)}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {/* Span Events (Redacted prompt/completion hashes preserved) */}
                  {selectedSpan.events.length > 0 && (
                    <div className="pt-3 space-y-2" style={{ borderTop: '1px solid var(--border-row)' }}>
                      <div className="text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                        Span Events ({selectedSpan.events.length})
                      </div>
                      <div className="space-y-2">
                        {selectedSpan.events.map((ev, idx) => (
                          <div
                            key={`${ev.name}-${idx}`}
                            className="p-2.5 rounded-lg text-[12px] space-y-1.5"
                            style={{
                              background: 'var(--surface-subtle)',
                              border: '1px solid var(--border-row)',
                            }}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="mono font-semibold">{ev.name}</span>
                              <span className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                +{Math.max(0, Math.round((ev.time_unix_nano - selectedSpan.start_time_ns) / 1000))}µs
                              </span>
                            </div>
                            {Object.keys(ev.attributes).length > 0 && (
                              <div className="flex flex-wrap gap-1.5">
                                {Object.entries(ev.attributes).map(([k, v]) => (
                                  <span
                                    key={k}
                                    className="mono text-[11px] px-2 py-0.5 rounded bg-[var(--sheet)] border border-[var(--border)] break-all"
                                  >
                                    <span style={{ color: 'var(--ink-muted)' }}>{k}=</span>
                                    <span>{typeof v === 'string' ? v : JSON.stringify(v)}</span>
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Structured Attributes Inspector */}
                  <div className="pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setShowAttrs((v) => !v)}
                    >
                      <span>{showAttrs ? 'Hide' : 'Show'} Span Attributes JSON</span>
                    </button>
                    {showAttrs && (
                      <pre className="code-block mt-2.5 max-h-64 overflow-y-auto">
                        {JSON.stringify(selectedSpan.attributes, null, 2)}
                      </pre>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: CROSS-PILLAR TIMELINE */}
          {drawerTab === 'timeline' && (
            <div className="card-quiet divide-y divide-[var(--border-row)]">
              {timelineEntries.length === 0 ? (
                <div className="p-6 text-center text-[13px]" style={{ color: 'var(--ink-muted)' }}>
                  No correlated events recorded for this trace or session.
                </div>
              ) : (
                timelineEntries.map((entry) => {
                  const deltaMs = Math.max(0, Math.round((entry.epoch - earliestEpoch) * 1000));
                  if (entry.kind === 'span') {
                    const s = entry.data;
                    return (
                      <div
                        key={entry.id}
                        className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 hover:bg-[var(--surface-subtle)] cursor-pointer"
                        onClick={() => {
                          setFocusedSpanId(s.id);
                          setDrawerTab('waterfall');
                        }}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="mono text-[11.5px] w-16 shrink-0 tabular" style={{ color: 'var(--ink-muted)' }}>
                            +{deltaMs}ms
                          </span>
                          <TagPill dot={pillarDotColor(s.pillar)} mono>
                            {s.pillar.toUpperCase()} Span
                          </TagPill>
                          <span className="text-[13px] font-medium truncate">
                            {s.model
                              ? `${s.provider_id || 'ai'} · ${s.model}`
                              : s.mcp_tool
                                ? `${s.mcp_server || 'mcp'}/${s.mcp_tool}`
                                : `${s.method} ${s.path}`}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 tabular">
                          <TagPill dot={statusDotColor(s.status_code)} mono>
                            {s.status_code}
                          </TagPill>
                          <span className="mono text-[12px]">{formatDurationUs(s.duration_us)}</span>
                        </div>
                      </div>
                    );
                  }
                  if (entry.kind === 'ai_usage') {
                    const u = entry.data;
                    return (
                      <div key={entry.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="mono text-[11.5px] w-16 shrink-0 tabular" style={{ color: 'var(--ink-muted)' }}>
                            +{deltaMs}ms
                          </span>
                          <TagPill dot="brand" mono>
                            <Cpu size={11} />
                            <span>FinOps Ledger</span>
                          </TagPill>
                          <span className="text-[13px] truncate">
                            {u.provider_id} / {u.model_served} · {u.input_tokens}in/{u.output_tokens}out
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 tabular text-[12px]">
                          <span className="mono font-medium">{formatNanoUsd(u.cost_nano_usd)}</span>
                          {u.saved_cost_nano_usd > 0 && (
                            <TagPill dot="ok" mono>
                              saved {formatNanoUsd(u.saved_cost_nano_usd)}
                            </TagPill>
                          )}
                        </div>
                      </div>
                    );
                  }
                  if (entry.kind === 'security') {
                    const ev = entry.data;
                    return (
                      <div key={entry.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="mono text-[11.5px] w-16 shrink-0 tabular" style={{ color: 'var(--ink-muted)' }}>
                            +{deltaMs}ms
                          </span>
                          <TagPill
                            dot={
                              ev.severity === 'critical' || ev.severity === 'high'
                                ? 'danger'
                                : ev.severity === 'medium'
                                  ? 'warn'
                                  : 'info'
                            }
                            mono
                          >
                            <ShieldAlert size={11} />
                            <span>Security · {ev.category}</span>
                          </TagPill>
                          <span className="text-[13px] truncate">
                            {ev.action} — {ev.detail}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          {ev.redactions_applied > 0 && (
                            <TagPill dot="warn" mono>
                              {ev.redactions_applied} redactions
                            </TagPill>
                          )}
                          <span className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                            {formatRelativeTime(ev.ts)}
                          </span>
                        </div>
                      </div>
                    );
                  }
                  const ap = entry.data;
                  return (
                    <div key={entry.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="mono text-[11.5px] w-16 shrink-0 tabular" style={{ color: 'var(--ink-muted)' }}>
                          +{deltaMs}ms
                        </span>
                        <TagPill
                          dot={
                            ap.status === 'approved' || ap.status === 'consumed'
                              ? 'ok'
                              : ap.status === 'denied' || ap.status === 'expired'
                                ? 'danger'
                                : 'warn'
                          }
                          mono
                        >
                          <Wrench size={11} />
                          <span>MCP Approval · {ap.status}</span>
                        </TagPill>
                        <span className="text-[13px] mono truncate">
                          {ap.server_name}/{ap.tool_name} ({ap.mode})
                        </span>
                      </div>
                      <div className="flex items-center gap-2 shrink-0 text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                        {ap.decided_by ? (
                          <span className="inline-flex items-center gap-1">
                            <CheckCircle2 size={12} style={{ color: 'var(--ok)' }} />
                            {ap.decided_by}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1">
                            <Clock size={12} />
                            awaiting decision
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>
      ) : null}
    </Drawer>
  );
}
