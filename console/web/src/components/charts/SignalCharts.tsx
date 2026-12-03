import { useEffect, useState } from 'react';
import type { MetricsTimeseriesPointDto } from '../../lib/api';
import { formatCompactNum, formatNanoUsd } from '../ai/AiShared';

function bucketLabel(ts: string, granularity: string): string {
  if (!ts) return '';
  if (granularity === '1d') {
    return ts.length >= 10 ? ts.slice(5, 10) : ts;
  }
  if (ts.length >= 16) return ts.slice(11, 16);
  return ts;
}

function bucketHoverLabel(ts: string, granularity: string): string {
  if (!ts) return '';
  if (granularity === '1d' && ts.length >= 10) return ts.slice(0, 10);
  if (ts.length >= 16) return `${ts.slice(0, 10)} ${ts.slice(11, 16)} UTC`;
  return ts;
}

export function SignalChartsGrid({
  points,
  granularity,
}: {
  points: MetricsTimeseriesPointDto[];
  granularity: string;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  useEffect(() => {
    setHoverIdx(null);
  }, [points]);

  if (points.length === 0) {
    return (
      <div
        className="card-subtle py-8 px-4 text-center text-[13px]"
        style={{ color: 'var(--ink-muted)' }}
      >
        No telemetry timeseries buckets recorded in this window yet.
      </div>
    );
  }

  const svgWidth = 320;
  const slotW = svgWidth / points.length;
  const labelIndices = new Set<number>();
  if (points.length <= 5) {
    for (let i = 0; i < points.length; i++) labelIndices.add(i);
  } else {
    labelIndices.add(0);
    labelIndices.add(Math.round((points.length - 1) * 0.25));
    labelIndices.add(Math.round((points.length - 1) * 0.5));
    labelIndices.add(Math.round((points.length - 1) * 0.75));
    labelIndices.add(points.length - 1);
  }
  const barW = Math.min(14, Math.max(0.4, slotW * 0.55));
  const aiCacheGap = slotW < 10 ? Math.min(1, slotW * 0.06) : 1;
  const aiGroupBudget = Math.max(0.4, slotW * 0.85 - aiCacheGap);
  const aiInBarW = Math.min(14, Math.max(0.25, aiGroupBudget * 0.62));
  const aiCacheBarW = Math.min(8, Math.max(0.2, aiGroupBudget - aiInBarW));
  const subBarGap = slotW < 10 ? Math.min(1, slotW * 0.05) : 1;
  const subBarW = Math.max(0.2, Math.min(8, (slotW * 0.85 - subBarGap * 2) / 3));
  const xAxisTickProps = (idx: number, xCenter: number) => {
    if (points.length > 1 && idx === 0 && xCenter < 18) {
      return { x: 2, textAnchor: 'start' as const };
    }
    if (points.length > 1 && idx === points.length - 1 && svgWidth - xCenter < 18) {
      return { x: svgWidth - 2, textAnchor: 'end' as const };
    }
    return { x: xCenter, textAnchor: 'middle' as const };
  };
  const maxHttpReq = Math.max(1, ...points.map((p) => p.http_requests));
  const maxP95 = Math.max(1, ...points.map((p) => p.http_p95_ms));
  const maxAiTokens = Math.max(
    1,
    ...points.map((p) => p.ai_input_tokens + p.ai_output_tokens + p.ai_cached_tokens)
  );
  const maxMcpCount = Math.max(
    1,
    ...points.map((p) =>
      Math.max(p.mcp_tool_calls, p.mcp_tool_errors, p.guardrail_blocks + p.guardrail_redactions)
    )
  );

  const p95Coords = points.map((p, idx) => {
    const x = idx * slotW + slotW / 2;
    const y = 112 - Math.min(96, Math.max(0, (p.http_p95_ms / maxP95) * 96));
    return { x, y };
  });

  const hovered = hoverIdx !== null ? points[hoverIdx] : null;

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        {/* Chart 1: HTTP Requests, Errors & p95 Latency */}
        <div className="card-quiet p-3.5 space-y-2 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
            <span className="font-semibold">HTTP Requests &amp; P95 Latency</span>
            <div className="flex items-center gap-2.5 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--info)' }} />
                Reqs
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--warn)' }} />
                4xx
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--danger)' }} />
                5xx
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-0.5 inline-block" style={{ background: 'var(--brand)' }} />
                P95 ms
              </span>
            </div>
          </div>
          <div className="w-full overflow-x-auto">
            <svg
              viewBox={`0 0 ${svgWidth} 136`}
              className="w-full h-36"
              role="img"
              aria-label="HTTP Requests and P95 Latency Timeseries"
            >
              <line x1="0" y1="112" x2={svgWidth} y2="112" stroke="var(--border)" strokeWidth="1" />
              <line
                x1="0"
                y1="64"
                x2={svgWidth}
                y2="64"
                stroke="var(--border-row)"
                strokeDasharray="3 3"
                strokeWidth="1"
              />
              {points.map((p, idx) => {
                const xCenter = idx * slotW + slotW / 2;
                const reqH = p.http_requests > 0 ? Math.max(2, (p.http_requests / maxHttpReq) * 96) : 0;
                const err4H = p.http_4xx > 0 ? Math.max(2, (p.http_4xx / maxHttpReq) * 96) : 0;
                const err5H = p.http_5xx > 0 ? Math.max(2, (p.http_5xx / maxHttpReq) * 96) : 0;
                const active = hoverIdx === null || hoverIdx === idx;
                const tick = labelIndices.has(idx) ? xAxisTickProps(idx, xCenter) : null;
                return (
                  <g
                    key={`http-${p.bucket_ts}`}
                    onMouseEnter={() => setHoverIdx(idx)}
                    onMouseLeave={() => setHoverIdx(null)}
                    onClick={() => setHoverIdx((cur) => (cur === idx ? null : idx))}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x={xCenter - slotW / 2}
                      y={0}
                      width={slotW}
                      height={116}
                      fill="transparent"
                    />
                    {reqH > 0 && (
                      <rect
                        x={xCenter - barW / 2}
                        y={112 - reqH}
                        width={barW}
                        height={reqH}
                        rx={barW >= 4 ? 2 : 0.8}
                        fill="var(--info)"
                        opacity={active ? 0.72 : 0.3}
                      />
                    )}
                    {err4H > 0 && (
                      <rect
                        x={xCenter - barW / 2}
                        y={112 - err4H}
                        width={barW}
                        height={err4H}
                        rx={barW >= 4 ? 1 : 0.5}
                        fill="var(--warn)"
                        opacity={active ? 0.9 : 0.4}
                      />
                    )}
                    {err5H > 0 && (
                      <rect
                        x={xCenter - barW / 2}
                        y={112 - err5H}
                        width={barW}
                        height={err5H}
                        rx={barW >= 4 ? 1 : 0.5}
                        fill="var(--danger)"
                        opacity={active ? 0.95 : 0.45}
                      />
                    )}
                    {tick && (
                      <text
                        x={tick.x}
                        y={128}
                        textAnchor={tick.textAnchor}
                        fontSize="9.5"
                        fill="var(--ink-muted)"
                      >
                        {bucketLabel(p.bucket_ts, granularity)}
                      </text>
                    )}
                  </g>
                );
              })}
              {p95Coords.length > 1 ? (
                <polyline
                  fill="none"
                  stroke="var(--brand)"
                  strokeWidth={points.length > 60 ? '1.5' : '2'}
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  points={p95Coords.map((c) => `${c.x},${c.y}`).join(' ')}
                />
              ) : null}
              {p95Coords.map((c, idx) => (
                <circle
                  key={`p95-pt-${idx}`}
                  cx={c.x}
                  cy={c.y}
                  r={hoverIdx === idx || p95Coords.length === 1 ? 3.5 : points.length > 40 ? 1.2 : 2}
                  fill="var(--brand)"
                />
              ))}
            </svg>
          </div>
        </div>

        {/* Chart 2: AI Token Throughput & Cache */}
        <div className="card-quiet p-3.5 space-y-2 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
            <span className="font-semibold">AI Tokens &amp; Cache Savings</span>
            <div className="flex items-center gap-2.5 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--brand)' }} />
                In
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--info)' }} />
                Out
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--ok)' }} />
                Cached
              </span>
            </div>
          </div>
          <div className="w-full overflow-x-auto">
            <svg
              viewBox={`0 0 ${svgWidth} 136`}
              className="w-full h-36"
              role="img"
              aria-label="AI Token Throughput Timeseries"
            >
              <line x1="0" y1="112" x2={svgWidth} y2="112" stroke="var(--border)" strokeWidth="1" />
              <line
                x1="0"
                y1="64"
                x2={svgWidth}
                y2="64"
                stroke="var(--border-row)"
                strokeDasharray="3 3"
                strokeWidth="1"
              />
              {points.map((p, idx) => {
                const xCenter = idx * slotW + slotW / 2;
                const inH = p.ai_input_tokens > 0 ? Math.max(2, (p.ai_input_tokens / maxAiTokens) * 96) : 0;
                const outH = p.ai_output_tokens > 0 ? Math.max(2, (p.ai_output_tokens / maxAiTokens) * 96) : 0;
                const cacheH = p.ai_cached_tokens > 0 ? Math.max(2, (p.ai_cached_tokens / maxAiTokens) * 96) : 0;
                const inX =
                  cacheH > 0
                    ? xCenter - (aiInBarW + aiCacheGap + aiCacheBarW) / 2
                    : xCenter - aiInBarW / 2;
                const active = hoverIdx === null || hoverIdx === idx;
                const tick = labelIndices.has(idx) ? xAxisTickProps(idx, xCenter) : null;
                return (
                  <g
                    key={`ai-${p.bucket_ts}`}
                    onMouseEnter={() => setHoverIdx(idx)}
                    onMouseLeave={() => setHoverIdx(null)}
                    onClick={() => setHoverIdx((cur) => (cur === idx ? null : idx))}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect x={xCenter - slotW / 2} y={0} width={slotW} height={116} fill="transparent" />
                    {inH > 0 && (
                      <rect
                        x={inX}
                        y={112 - inH}
                        width={aiInBarW}
                        height={inH}
                        rx={aiInBarW >= 3 ? 1.5 : 0.6}
                        fill="var(--brand)"
                        opacity={active ? 0.9 : 0.4}
                      />
                    )}
                    {outH > 0 && (
                      <rect
                        x={inX}
                        y={Math.max(8, 112 - inH - outH)}
                        width={aiInBarW}
                        height={outH}
                        rx={aiInBarW >= 3 ? 1.5 : 0.6}
                        fill="var(--info)"
                        opacity={active ? 0.9 : 0.4}
                      />
                    )}
                    {cacheH > 0 && (
                      <rect
                        x={inX + aiInBarW + aiCacheGap}
                        y={112 - cacheH}
                        width={aiCacheBarW}
                        height={cacheH}
                        rx={aiCacheBarW >= 3 ? 1.5 : 0.5}
                        fill="var(--ok)"
                        opacity={active ? 0.9 : 0.4}
                      />
                    )}
                    {tick && (
                      <text
                        x={tick.x}
                        y={128}
                        textAnchor={tick.textAnchor}
                        fontSize="9.5"
                        fill="var(--ink-muted)"
                      >
                        {bucketLabel(p.bucket_ts, granularity)}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Chart 3: MCP Tool Calls, Errors & Guardrail Interventions */}
        <div className="card-quiet p-3.5 space-y-2 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
            <span className="font-semibold">MCP Tools &amp; Guardrails</span>
            <div className="flex items-center gap-2.5 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--brand)' }} />
                Tools
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--danger)' }} />
                Errors
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-xs inline-block" style={{ background: 'var(--warn)' }} />
                Guardrails
              </span>
            </div>
          </div>
          <div className="w-full overflow-x-auto">
            <svg
              viewBox={`0 0 ${svgWidth} 136`}
              className="w-full h-36"
              role="img"
              aria-label="MCP Tool Calls and Guardrails Timeseries"
            >
              <line x1="0" y1="112" x2={svgWidth} y2="112" stroke="var(--border)" strokeWidth="1" />
              <line
                x1="0"
                y1="64"
                x2={svgWidth}
                y2="64"
                stroke="var(--border-row)"
                strokeDasharray="3 3"
                strokeWidth="1"
              />
              {points.map((p, idx) => {
                const xCenter = idx * slotW + slotW / 2;
                const callsH = p.mcp_tool_calls > 0 ? Math.max(2, (p.mcp_tool_calls / maxMcpCount) * 96) : 0;
                const errsH = p.mcp_tool_errors > 0 ? Math.max(2, (p.mcp_tool_errors / maxMcpCount) * 96) : 0;
                const guardTotal = p.guardrail_blocks + p.guardrail_redactions;
                const guardH = guardTotal > 0 ? Math.max(2, (guardTotal / maxMcpCount) * 96) : 0;
                const active = hoverIdx === null || hoverIdx === idx;
                const tick = labelIndices.has(idx) ? xAxisTickProps(idx, xCenter) : null;
                return (
                  <g
                    key={`mcp-${p.bucket_ts}`}
                    onMouseEnter={() => setHoverIdx(idx)}
                    onMouseLeave={() => setHoverIdx(null)}
                    onClick={() => setHoverIdx((cur) => (cur === idx ? null : idx))}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect x={xCenter - slotW / 2} y={0} width={slotW} height={116} fill="transparent" />
                    {callsH > 0 && (
                      <rect
                        x={xCenter - subBarW * 1.5 - subBarGap}
                        y={112 - callsH}
                        width={subBarW}
                        height={callsH}
                        rx={subBarW >= 2.5 ? 1.5 : 0.4}
                        fill="var(--brand)"
                        opacity={active ? 0.9 : 0.4}
                      />
                    )}
                    {errsH > 0 && (
                      <rect
                        x={xCenter - subBarW * 0.5}
                        y={112 - errsH}
                        width={subBarW}
                        height={errsH}
                        rx={subBarW >= 2.5 ? 1.5 : 0.4}
                        fill="var(--danger)"
                        opacity={active ? 0.95 : 0.4}
                      />
                    )}
                    {guardH > 0 && (
                      <rect
                        x={xCenter + subBarW * 0.5 + subBarGap}
                        y={112 - guardH}
                        width={subBarW}
                        height={guardH}
                        rx={subBarW >= 2.5 ? 1.5 : 0.4}
                        fill="var(--warn)"
                        opacity={active ? 0.9 : 0.4}
                      />
                    )}
                    {tick && (
                      <text
                        x={tick.x}
                        y={128}
                        textAnchor={tick.textAnchor}
                        fontSize="9.5"
                        fill="var(--ink-muted)"
                      >
                        {bucketLabel(p.bucket_ts, granularity)}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      </div>

      {/* Shared Synchronized Hover Readout Bar */}
      <div
        className="px-3.5 py-2 rounded-lg text-[12px] mono flex flex-wrap items-center justify-between gap-2 tabular"
        style={{
          background: 'var(--surface-subtle)',
          border: '1px solid var(--border-row)',
          color: 'var(--ink-secondary)',
        }}
      >
        {hovered ? (
          <>
            <span>
              Bucket <strong>{bucketHoverLabel(hovered.bucket_ts, granularity)}</strong> ({granularity})
            </span>
            <span>
              HTTP {hovered.http_requests} ({hovered.http_4xx} 4xx / {hovered.http_5xx} 5xx · P95{' '}
              {hovered.http_p95_ms.toFixed(1)}ms) · AI {hovered.ai_requests} (
              {formatCompactNum(hovered.ai_input_tokens + hovered.ai_output_tokens)} tok ·{' '}
              {formatNanoUsd(hovered.ai_cost_nano_usd)}) · MCP {hovered.mcp_tool_calls} tools (
              {hovered.mcp_tool_errors} err) · Guardrails{' '}
              {hovered.guardrail_blocks + hovered.guardrail_redactions}
            </span>
          </>
        ) : (
          <span>
            Showing {points.length} bucket{points.length === 1 ? '' : 's'} ({granularity} rollup) —
            hover or tap any chart column to inspect exact values
          </span>
        )}
      </div>
    </div>
  );
}
