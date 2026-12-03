import { useCallback, useEffect, useMemo, useState } from 'react';
import { BarChart3, Download, RefreshCw } from 'lucide-react';
import {
  AiUsageEventRecord,
  AiVirtualKey,
  api,
  Cluster,
  FinopsBreakdownRow,
  FinopsQueryParams,
  FinopsSummary,
  FinopsTimeseriesBucket,
  Team,
} from '../../lib/api';
import { EmptyState, SegmentedTabs, TagPill, useToast } from '../ui';
import {
  formatCompactNum,
  formatError,
  formatNanoUsd,
  ProblemBanner,
  ProblemState,
} from './AiShared';

type TimeRangePreset = '1h' | '24h' | '7d' | '30d' | 'all';
type BreakdownDimension = 'model' | 'provider' | 'team' | 'key' | 'cluster' | 'cost_center';

function computeFromIso(range: TimeRangePreset): string | undefined {
  const now = Date.now();
  switch (range) {
    case '1h':
      return new Date(now - 3600_000).toISOString();
    case '24h':
      return new Date(now - 24 * 3600_000).toISOString();
    case '7d':
      return new Date(now - 7 * 24 * 3600_000).toISOString();
    case '30d':
      return new Date(now - 30 * 24 * 3600_000).toISOString();
    default:
      return undefined;
  }
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function FinopsLedgerTab({
  orgSlug,
  cluster,
  teams,
  virtualKeys,
}: {
  orgSlug: string;
  cluster: Cluster;
  teams: Team[];
  virtualKeys: AiVirtualKey[];
}) {
  const toast = useToast();
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  // Filters
  const [range, setRange] = useState<TimeRangePreset>('7d');
  const [clusterFilter, setClusterFilter] = useState<'all' | 'cluster'>('all');
  const [teamFilter, setTeamFilter] = useState('');
  const [keyFilter, setKeyFilter] = useState('');
  const [modelFilter, setModelFilter] = useState('');
  const [providerFilter, setProviderFilter] = useState('');
  const [costCenterFilter, setCostCenterFilter] = useState('');
  const [granularity, setGranularity] = useState<'hourly' | 'daily'>('hourly');
  const [dimension, setDimension] = useState<BreakdownDimension>('model');

  // Data
  const [summary, setSummary] = useState<FinopsSummary | null>(null);
  const [timeseries, setTimeseries] = useState<FinopsTimeseriesBucket[]>([]);
  const [breakdown, setBreakdown] = useState<FinopsBreakdownRow[]>([]);
  const [events, setEvents] = useState<AiUsageEventRecord[]>([]);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const buildParams = useCallback(
    (overrideGroupBy?: FinopsQueryParams['group_by'], limit?: number): FinopsQueryParams => {
      const from = computeFromIso(range);
      const serverGroupBy: FinopsQueryParams['group_by'] =
        overrideGroupBy || (dimension === 'cost_center' ? 'model' : dimension);
      return {
        ...(from ? { from } : {}),
        ...(clusterFilter === 'cluster' ? { cluster: cluster.slug } : {}),
        ...(teamFilter ? { team_id: teamFilter } : {}),
        ...(keyFilter ? { key_id: keyFilter } : {}),
        ...(modelFilter.trim() ? { model: modelFilter.trim() } : {}),
        ...(providerFilter.trim() ? { provider: providerFilter.trim() } : {}),
        ...(costCenterFilter.trim()
          ? { tag_key: 'cost_center', tag_value: costCenterFilter.trim() }
          : {}),
        granularity,
        group_by: serverGroupBy,
        ...(limit ? { limit } : {}),
      };
    },
    [
      range,
      clusterFilter,
      cluster.slug,
      teamFilter,
      keyFilter,
      modelFilter,
      providerFilter,
      costCenterFilter,
      granularity,
      dimension,
    ]
  );

  const loadFinops = useCallback(async () => {
    setLoading(true);
    setProblem(null);
    try {
      const params = buildParams(undefined, 100);
      const [sum, ts, bd, ev] = await Promise.all([
        api.getFinopsSummary(orgSlug, params),
        api.getFinopsTimeseries(orgSlug, params),
        api.getFinopsBreakdown(orgSlug, params),
        api.getFinopsEvents(orgSlug, { ...params, limit: 100 }),
      ]);
      setSummary(sum);
      setTimeseries(ts);
      setBreakdown(bd);
      setEvents(ev);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setLoading(false);
    }
  }, [orgSlug, buildParams]);

  useEffect(() => {
    void loadFinops();
  }, [loadFinops]);

  // Client-side aggregation by tags['cost_center'] when Cost Center tab is active
  const activeBreakdown = useMemo<FinopsBreakdownRow[]>(() => {
    if (dimension !== 'cost_center') return breakdown;
    const map = new Map<string, FinopsBreakdownRow>();
    for (const ev of events) {
      const cc = ev.tags?.cost_center || 'untagged';
      const cur = map.get(cc) || {
        key: cc,
        request_count: 0,
        error_count: 0,
        cache_hits: 0,
        input_tokens: 0,
        output_tokens: 0,
        cached_tokens: 0,
        cost_nano_usd: 0,
        saved_cost_nano_usd: 0,
        cost_usd: 0,
        saved_cost_usd: 0,
      };
      cur.request_count += 1;
      if (ev.status_code >= 400) cur.error_count += 1;
      if (ev.cache_status === 'hit' || ev.cache_status === 'semantic_hit') cur.cache_hits += 1;
      cur.input_tokens += ev.input_tokens;
      cur.output_tokens += ev.output_tokens;
      cur.cached_tokens += ev.cached_tokens;
      cur.cost_nano_usd += ev.cost_nano_usd;
      cur.saved_cost_nano_usd += ev.saved_cost_nano_usd;
      cur.cost_usd = cur.cost_nano_usd / 1_000_000_000;
      cur.saved_cost_usd = cur.saved_cost_nano_usd / 1_000_000_000;
      map.set(cc, cur);
    }
    return Array.from(map.values()).sort((a, b) => b.cost_nano_usd - a.cost_nano_usd);
  }, [dimension, breakdown, events]);

  const maxBreakdownNano = useMemo(
    () => Math.max(1, ...activeBreakdown.map((r) => r.cost_nano_usd)),
    [activeBreakdown]
  );

  const maxBucketNano = useMemo(
    () =>
      Math.max(
        1,
        ...timeseries.map((b) => Math.max(b.cost_nano_usd, b.saved_cost_nano_usd))
      ),
    [timeseries]
  );

  const handleExport = async (kind: 'csv' | 'json') => {
    setExporting(kind);
    setProblem(null);
    try {
      const params = buildParams(undefined, 5000);
      const blob =
        kind === 'csv'
          ? await api.exportFinopsCsv(orgSlug, params)
          : await api.exportFinopsJson(orgSlug, params);
      triggerBlobDownload(blob, `finops-${orgSlug}-${range}.${kind}`);
      toast.push(`Downloaded finops-${orgSlug}-${range}.${kind}`);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setExporting(null);
    }
  };

  const totalTokens =
    (summary?.input_tokens || 0) +
    (summary?.output_tokens || 0) +
    (summary?.cached_tokens || 0);

  return (
    <div>
      {/* Filter & Export Toolbar */}
      <div
        className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
        style={{
          background: 'var(--surface-subtle)',
          borderBottom: '1px solid var(--border-row)',
        }}
      >
        <div className="flex flex-wrap items-center gap-2">
          <SegmentedTabs
            value={range}
            onChange={setRange}
            items={[
              { id: '1h', label: '1h' },
              { id: '24h', label: '24h' },
              { id: '7d', label: '7d' },
              { id: '30d', label: '30d' },
              { id: 'all', label: 'All' },
            ]}
          />

          <select
            aria-label="FinOps cluster filter"
            className="input-base text-[12.5px] py-1 w-40"
            value={clusterFilter}
            onChange={(e) => setClusterFilter(e.target.value as 'all' | 'cluster')}
          >
            <option value="all">All Clusters</option>
            <option value="cluster">{cluster.slug}</option>
          </select>

          <select
            aria-label="FinOps team filter"
            className="input-base text-[12.5px] py-1 w-40"
            value={teamFilter}
            onChange={(e) => setTeamFilter(e.target.value)}
          >
            <option value="">All Teams</option>
            {teams.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>

          <select
            aria-label="FinOps virtual key filter"
            className="input-base text-[12.5px] py-1 w-40"
            value={keyFilter}
            onChange={(e) => setKeyFilter(e.target.value)}
          >
            <option value="">All Keys</option>
            {virtualKeys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.name}
              </option>
            ))}
          </select>

          <input
            className="input-base mono text-[12px] py-1 w-32"
            value={modelFilter}
            onChange={(e) => setModelFilter(e.target.value)}
            placeholder="model…"
            aria-label="Filter by model"
          />

          <input
            className="input-base mono text-[12px] py-1 w-28"
            value={providerFilter}
            onChange={(e) => setProviderFilter(e.target.value)}
            placeholder="provider…"
            aria-label="Filter by provider"
          />

          <input
            className="input-base mono text-[12px] py-1 w-32"
            value={costCenterFilter}
            onChange={(e) => setCostCenterFilter(e.target.value)}
            placeholder="cost_center…"
            aria-label="Filter by cost center tag"
          />
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            className="btn btn-sm"
            disabled={loading}
            onClick={() => loadFinops()}
          >
            <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={exporting !== null}
            onClick={() => handleExport('csv')}
          >
            <Download size={12} />
            <span>{exporting === 'csv' ? 'Exporting…' : 'CSV'}</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={exporting !== null}
            onClick={() => handleExport('json')}
          >
            <Download size={12} />
            <span>{exporting === 'json' ? 'Exporting…' : 'JSON'}</span>
          </button>
        </div>
      </div>

      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />
        </div>
      )}

      {/* KPI Summary Cards */}
      <div
        className="px-6 py-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3"
        style={{ borderBottom: '1px solid var(--border-row)' }}
      >
        <div className="card-quiet p-4">
          <div className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            Total Spend (Exact)
          </div>
          <div className="text-[22px] font-semibold tracking-tight tabular mt-1">
            {formatNanoUsd(summary?.cost_nano_usd)}
          </div>
          <div className="text-[12px] tabular mt-1" style={{ color: 'var(--ink-muted)' }}>
            {(summary?.total_requests || 0).toLocaleString()} requests ·{' '}
            {summary?.error_count || 0} errors
          </div>
        </div>

        <div className="card-quiet p-4">
          <div className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            Cache Savings ROI
          </div>
          <div className="text-[22px] font-semibold tracking-tight tabular mt-1" style={{ color: 'var(--ok)' }}>
            {formatNanoUsd(summary?.saved_cost_nano_usd)}
          </div>
          <div className="text-[12px] tabular mt-1" style={{ color: 'var(--ink-muted)' }}>
            {((summary?.cache_hit_rate || 0) * 100).toFixed(1)}% hit rate ({summary?.cache_hits || 0} hits)
          </div>
        </div>

        <div className="card-quiet p-4">
          <div className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            Total Tokens &amp; Latency
          </div>
          <div className="text-[22px] font-semibold tracking-tight tabular mt-1">
            {formatCompactNum(totalTokens)}
          </div>
          <div className="text-[12px] tabular mt-1" style={{ color: 'var(--ink-muted)' }}>
            {formatCompactNum(summary?.input_tokens)} in · {formatCompactNum(summary?.output_tokens)} out ·{' '}
            {Math.round(summary?.avg_latency_ms || 0)}ms avg
          </div>
        </div>

        <div className="card-quiet p-4">
          <div className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            Projected Monthly Burn
          </div>
          <div className="text-[22px] font-semibold tracking-tight tabular mt-1" style={{ color: 'var(--brand)' }}>
            {formatNanoUsd(summary?.projected_monthly_cost_nano_usd)}
          </div>
          <div className="text-[12px] tabular mt-1" style={{ color: 'var(--ink-muted)' }}>
            Run-rate estimate from window
          </div>
        </div>
      </div>

      {/* Pure-SVG Spend & Cache Savings Timeseries */}
      <section
        className="px-6 py-5 space-y-3"
        style={{ borderBottom: '1px solid var(--border-row)' }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-[13.5px] font-semibold">Spend &amp; Cache Savings Over Time</div>
            <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
              Exact nano-USD ledger rollup ({granularity})
            </div>
          </div>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
              <span className="inline-block w-2.5 h-2.5 rounded-sm" style={{ background: 'var(--brand)' }} />
              Spend
            </span>
            <span className="inline-flex items-center gap-1.5 text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
              <span className="inline-block w-2.5 h-2.5 rounded-sm" style={{ background: 'var(--ok)' }} />
              Saved
            </span>
            <SegmentedTabs
              value={granularity}
              onChange={setGranularity}
              items={[
                { id: 'hourly', label: 'Hourly' },
                { id: 'daily', label: 'Daily' },
              ]}
            />
          </div>
        </div>

        {timeseries.length === 0 ? (
          <div
            className="card-subtle py-10 text-center text-[13px]"
            style={{ color: 'var(--ink-muted)' }}
          >
            No usage buckets recorded for the selected filters yet. Send AI traffic through a node or run Playground requests.
          </div>
        ) : (
          <div className="card-quiet p-4 space-y-2">
            <div className="w-full overflow-x-auto">
              <svg
                viewBox={`0 0 ${Math.max(400, timeseries.length * 32)} 160`}
                className="w-full h-40 min-w-[320px]"
                role="img"
                aria-label="FinOps Spend Timeseries Chart"
              >
                <line x1="0" y1="130" x2="100%" y2="130" stroke="var(--border)" strokeWidth="1" />
                <line x1="0" y1="68" x2="100%" y2="68" stroke="var(--border-row)" strokeDasharray="3 3" strokeWidth="1" />
                {timeseries.map((b, idx) => {
                  const slotW = Math.max(400, timeseries.length * 32) / timeseries.length;
                  const barW = Math.max(6, Math.min(14, slotW * 0.34));
                  const xCenter = idx * slotW + slotW / 2;
                  const spendH = Math.max(2, (b.cost_nano_usd / maxBucketNano) * 116);
                  const savedH =
                    b.saved_cost_nano_usd > 0
                      ? Math.max(2, (b.saved_cost_nano_usd / maxBucketNano) * 116)
                      : 0;
                  return (
                    <g
                      key={b.bucket_ts}
                      onMouseEnter={() => setHoverIdx(idx)}
                      onMouseLeave={() => setHoverIdx(null)}
                      style={{ cursor: 'pointer' }}
                    >
                      <rect
                        x={xCenter - barW - 1}
                        y={130 - spendH}
                        width={barW}
                        height={spendH}
                        rx={2}
                        fill="var(--brand)"
                        opacity={hoverIdx === null || hoverIdx === idx ? 0.92 : 0.45}
                      />
                      {savedH > 0 && (
                        <rect
                          x={xCenter + 1}
                          y={130 - savedH}
                          width={barW}
                          height={savedH}
                          rx={2}
                          fill="var(--ok)"
                          opacity={hoverIdx === null || hoverIdx === idx ? 0.92 : 0.45}
                        />
                      )}
                      {(idx === 0 ||
                        idx === timeseries.length - 1 ||
                        idx % Math.max(1, Math.ceil(timeseries.length / 6)) === 0) && (
                        <text
                          x={xCenter}
                          y={148}
                          textAnchor="middle"
                          fontSize="10"
                          fill="var(--ink-muted)"
                        >
                          {b.bucket_ts.slice(5, 16).replace('T', ' ')}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            </div>
            {hoverIdx !== null && timeseries[hoverIdx] && (
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] mono px-1" style={{ color: 'var(--ink-secondary)' }}>
                <span>{timeseries[hoverIdx].bucket_ts}</span>
                <span>
                  Spend: <strong>{formatNanoUsd(timeseries[hoverIdx].cost_nano_usd)}</strong> · Saved:{' '}
                  <strong style={{ color: 'var(--ok)' }}>
                    {formatNanoUsd(timeseries[hoverIdx].saved_cost_nano_usd)}
                  </strong>{' '}
                  · {timeseries[hoverIdx].request_count} reqs
                </span>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Breakdown Table */}
      <section style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div className="px-6 py-3 flex flex-wrap items-center justify-between gap-2">
          <div className="text-[13.5px] font-semibold">Cost Attribution Breakdown</div>
          <SegmentedTabs
            value={dimension}
            onChange={setDimension}
            items={[
              { id: 'model', label: 'Model' },
              { id: 'provider', label: 'Provider' },
              { id: 'team', label: 'Team' },
              { id: 'key', label: 'Virtual Key' },
              { id: 'cluster', label: 'Cluster' },
              { id: 'cost_center', label: 'Cost Center' },
            ]}
          />
        </div>

        {activeBreakdown.length === 0 ? (
          <EmptyState
            icon={<BarChart3 size={17} />}
            title="No breakdown rows"
            description="No usage events match the active filters."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr
                  className="text-[11.5px] uppercase tracking-wider"
                  style={{
                    color: 'var(--ink-muted)',
                    borderBottom: '1px solid var(--border-row)',
                  }}
                >
                  <th className="py-2.5 px-6 font-semibold">{dimension.replace('_', ' ')}</th>
                  <th className="py-2.5 px-3 font-semibold w-40 hidden md:table-cell">Share</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Requests</th>
                  <th className="py-2.5 px-3 font-semibold text-right hidden sm:table-cell">Cache Hits</th>
                  <th className="py-2.5 px-3 font-semibold text-right hidden lg:table-cell">Tokens (In / Out)</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Saved</th>
                  <th className="py-2.5 px-6 font-semibold text-right">Spend</th>
                </tr>
              </thead>
              <tbody>
                {activeBreakdown.map((row) => {
                  const pct = Math.max(2, Math.round((row.cost_nano_usd / maxBreakdownNano) * 100));
                  return (
                    <tr
                      key={row.key || '(unknown)'}
                      className="hover:bg-[var(--surface-subtle)]"
                      style={{ borderBottom: '1px solid var(--border-row)' }}
                    >
                      <td className="py-2.5 px-6 mono font-semibold">
                        {row.key || '(unattributed)'}
                      </td>
                      <td className="py-2.5 px-3 hidden md:table-cell">
                        <div
                          className="h-2 rounded-full overflow-hidden"
                          style={{ background: 'var(--surface-subtle)' }}
                        >
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${pct}%`, background: 'var(--brand)' }}
                          />
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right tabular">
                        {row.request_count.toLocaleString()}
                        {row.error_count > 0 && (
                          <span className="ml-1 text-[11px]" style={{ color: 'var(--danger)' }}>
                            ({row.error_count} err)
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-right tabular hidden sm:table-cell">
                        {row.cache_hits.toLocaleString()}
                      </td>
                      <td className="py-2.5 px-3 text-right tabular hidden lg:table-cell" style={{ color: 'var(--ink-muted)' }}>
                        {formatCompactNum(row.input_tokens)} / {formatCompactNum(row.output_tokens)}
                      </td>
                      <td className="py-2.5 px-3 text-right mono tabular" style={{ color: 'var(--ok)' }}>
                        {formatNanoUsd(row.saved_cost_nano_usd)}
                      </td>
                      <td className="py-2.5 px-6 text-right mono font-semibold tabular">
                        {formatNanoUsd(row.cost_nano_usd)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Raw Usage Events Ledger */}
      <section>
        <div
          className="px-6 pt-4 pb-2 text-[12px] font-semibold uppercase tracking-wider"
          style={{ color: 'var(--ink-muted)' }}
        >
          Recent Usage Events ({events.length})
        </div>
        {events.length === 0 ? (
          <div className="px-6 py-8 text-[13px]" style={{ color: 'var(--ink-muted)' }}>
            No individual AI usage events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12.5px]">
              <thead>
                <tr
                  className="text-[11px] uppercase tracking-wider"
                  style={{
                    color: 'var(--ink-muted)',
                    borderBottom: '1px solid var(--border-row)',
                  }}
                >
                  <th className="py-2 px-6 font-semibold">Timestamp</th>
                  <th className="py-2 px-3 font-semibold">Model / Provider</th>
                  <th className="py-2 px-3 font-semibold hidden md:table-cell">Team / Key</th>
                  <th className="py-2 px-3 font-semibold">Status</th>
                  <th className="py-2 px-3 font-semibold text-right hidden sm:table-cell">Tokens</th>
                  <th className="py-2 px-3 font-semibold text-right">Latency</th>
                  <th className="py-2 px-6 font-semibold text-right">Cost</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr
                    key={ev.id}
                    className="hover:bg-[var(--surface-subtle)]"
                    style={{ borderBottom: '1px solid var(--border-row)' }}
                  >
                    <td className="py-2.5 px-6 mono whitespace-nowrap" style={{ color: 'var(--ink-muted)' }}>
                      {ev.ts.slice(0, 19).replace('T', ' ')}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="mono font-medium">{ev.model_served || ev.model_requested}</div>
                      <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        {ev.provider_id} · {ev.endpoint_kind}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 hidden md:table-cell">
                      <div className="flex flex-wrap gap-1">
                        {ev.team_id && <TagPill mono>{ev.team_id}</TagPill>}
                        {ev.key_id && <TagPill mono>{ev.key_id}</TagPill>}
                        {ev.tags?.cost_center && (
                          <TagPill dot="info" mono>
                            cc:{ev.tags.cost_center}
                          </TagPill>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex flex-wrap items-center gap-1">
                        <TagPill dot={ev.status_code >= 400 ? 'danger' : 'ok'} mono>
                          {ev.status_code}
                        </TagPill>
                        {ev.cache_status !== 'miss' && (
                          <TagPill dot="ok" mono>
                            {ev.cache_status}
                          </TagPill>
                        )}
                        {ev.guardrail_action !== 'allow' && (
                          <TagPill dot="warn" mono>
                            {ev.guardrail_action}
                          </TagPill>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular hidden sm:table-cell">
                      {ev.input_tokens} → {ev.output_tokens}
                      {ev.cached_tokens > 0 && ` (${ev.cached_tokens} cached)`}
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular">
                      {ev.total_ms}ms
                      {ev.ttft_ms ? ` (${ev.ttft_ms}ms ttft)` : ''}
                    </td>
                    <td className="py-2.5 px-6 text-right mono font-semibold tabular">
                      {formatNanoUsd(ev.cost_nano_usd)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
