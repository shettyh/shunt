import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Layers,
  Play,
  Plus,
  Trash2,
  XCircle,
  Zap,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  SimulateOutputDto,
  TopologyRevision,
} from '../../lib/api';
import { normalizeHookFlag } from '../../lib/hookMask';
import { TagPill, useToast } from '../ui';

export function RouteSimulatorPanel({
  clusterSlug,
  revisions,
  onInspectRoute,
}: {
  clusterSlug: string;
  revisions: TopologyRevision[];
  onInspectRoute?: (routeId: string) => void;
}) {
  const toast = useToast();
  const [target, setTarget] = useState('draft');
  const [method, setMethod] = useState('GET');
  const [host, setHost] = useState('');
  const [path, setPath] = useState('/api/orders/123');
  const [headers, setHeaders] = useState<Array<{ key: string; value: string }>>([]);

  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<SimulateOutputDto | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setResult(null);
    setErrorMsg(null);
    setTarget('draft');
  }, [clusterSlug]);

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanPath = path.trim();
    if (!cleanPath) {
      setErrorMsg('Request path is required (e.g. /api/orders/123).');
      return;
    }
    setRunning(true);
    setErrorMsg(null);
    try {
      const hdrMap: Record<string, string> = {};
      for (const h of headers) {
        if (h.key.trim()) hdrMap[h.key.trim()] = h.value;
      }
      const res = await api.simulateCluster(clusterSlug, {
        target,
        method,
        host: host.trim() || undefined,
        path: cleanPath,
        headers: hdrMap,
      });
      setResult(res);
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setErrorMsg(msg);
      toast.push(msg, 'error');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="p-4 sm:p-6 space-y-5">
      {/* Request Builder Card */}
      <form noValidate onSubmit={handleSimulate} className="card-quiet p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="m-0 text-[15px] font-semibold">Route &amp; Policy Simulator</h2>
            <p className="m-0 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
              Dry-run against the exact `GatewaySnapshot::match_route` engine without sending live traffic.
            </p>
          </div>
          <button type="submit" className="btn btn-brand" disabled={running}>
            <Play size={13} />
            <span>{running ? 'Simulating…' : 'Simulate'}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          <div>
            <label className="block text-[12px] font-medium mb-1">Snapshot Target</label>
            <select
              className="input-base mono text-[12.5px]"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            >
              <option value="draft">Current Draft (draft)</option>
              {revisions.map((r) => (
                <option key={r.id} value={`revision:${r.revision}`}>
                  Release v{r.revision}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">Method</label>
            <select
              className="input-base mono text-[12.5px]"
              value={method}
              onChange={(e) => setMethod(e.target.value)}
            >
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">Host (optional)</label>
            <input
              className="input-base mono text-[12.5px]"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="api.example.com"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">Request Path</label>
            <input
              className="input-base mono text-[12.5px]"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              placeholder="/api/orders/123"
              required
            />
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Request Headers ({headers.length})
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setHeaders((prev) => [...prev, { key: '', value: '' }])}
            >
              <Plus size={12} />
              <span>Add Header</span>
            </button>
          </div>
          {headers.map((h, idx) => (
            <div key={idx} className="flex items-center gap-2">
              <input
                className="input-base mono text-[12px]"
                placeholder="x-group"
                value={h.key}
                onChange={(e) =>
                  setHeaders((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, key: e.target.value } : x))
                  )
                }
              />
              <input
                className="input-base mono text-[12px]"
                placeholder="v2"
                value={h.value}
                onChange={(e) =>
                  setHeaders((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, value: e.target.value } : x))
                  )
                }
              />
              <button
                type="button"
                className="btn-ghost p-1"
                onClick={() => setHeaders((prev) => prev.filter((_, i) => i !== idx))}
              >
                <Trash2 size={13} />
              </button>
            </div>
          ))}
        </div>
      </form>

      {errorMsg && (
        <div
          className="p-3.5 rounded-xl flex items-start gap-2 text-[13px]"
          style={{
            background: 'var(--danger-soft)',
            border: '1px solid var(--danger-border)',
            color: 'var(--danger)',
          }}
        >
          <AlertTriangle size={15} className="mt-0.5 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Simulation Results */}
      {result && (
        <div className="space-y-4">
          {/* Match Summary Banner */}
          <div
            className="card-quiet p-4 flex flex-wrap items-center justify-between gap-3"
            style={{
              borderColor: result.matched_route_id ? 'var(--ok-border)' : 'var(--warn-border)',
            }}
          >
            <div className="flex flex-wrap items-center gap-2.5">
              {result.matched_route_id ? (
                <CheckCircle2 size={17} style={{ color: 'var(--ok)' }} />
              ) : (
                <XCircle size={17} style={{ color: 'var(--warn)' }} />
              )}
              <span className="text-[14px] font-semibold">
                {result.matched_route_id ? 'Matched Route:' : 'No route matched (404)'}
              </span>
              {result.matched_route_id && (
                <TagPill dot="ok" mono>
                  {result.matched_route_id}
                </TagPill>
              )}
              {result.route_group_id && (
                <TagPill dot="info" mono>
                  group: {result.route_group_id}
                </TagPill>
              )}
              {result.match_kind && <TagPill mono>{result.match_kind}</TagPill>}
              {result.effective_upstream && (
                <span className="mono text-[13px]" style={{ color: 'var(--ink-secondary)' }}>
                  → <span className="font-semibold">{result.effective_upstream}</span>
                </span>
              )}
            </div>

            <TagPill dot={result.fast_path_eligible ? 'ok' : 'warn'} mono>
              <Zap size={11} />
              <span>{result.fast_path_eligible ? 'Sync Zero-Alloc' : 'Non-Fast-Path'}</span>
            </TagPill>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Captured Path Params & Compiled HookMask */}
            <div className="card-quiet p-4 space-y-3">
              <div className="text-[12.5px] font-semibold">Captured Path Parameters</div>
              {Object.keys(result.captured_path_params || {}).length === 0 ? (
                <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  No template parameters captured.
                </div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {Object.entries(result.captured_path_params).map(([k, v]) => (
                    <TagPill key={k} dot="brand" mono>
                      <span>{k}</span>
                      <span>=</span>
                      <span className="font-semibold">{v}</span>
                    </TagPill>
                  ))}
                </div>
              )}

              <div className="pt-2 space-y-1.5" style={{ borderTop: '1px solid var(--border-row)' }}>
                <div className="text-[12.5px] font-semibold">Compiled HookMask</div>
                <div className="mono text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                  {result.compiled_hook_mask || 'EMPTY'}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(result.compiled_hook_flags || []).map((flag) => (
                    <TagPill key={flag} mono>
                      {normalizeHookFlag(flag).constName}
                    </TagPill>
                  ))}
                </div>
              </div>
            </div>

            {/* Layered Plugin Chain */}
            <div className="card-quiet p-4 space-y-3">
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold">
                <Layers size={13} style={{ color: 'var(--brand)' }} />
                <span>Effective Plugin Chain ({result.plugin_chain.length})</span>
              </div>
              {result.plugin_chain.length === 0 ? (
                <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  Zero plugins execute on this route (pure proxy fast path).
                </div>
              ) : (
                <div className="space-y-1.5">
                  {result.plugin_chain.map((step, idx) => (
                    <div
                      key={idx}
                      className="px-2.5 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[12px]"
                      style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
                    >
                      <div className="flex items-center gap-2">
                        <TagPill mono dot={step.layer === 'global' ? 'brand' : step.layer === 'group' ? 'info' : 'ok'}>
                          {step.layer}
                        </TagPill>
                        <span className="mono font-semibold">{step.name}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        {step.hook_mask.map((f) => (
                          <TagPill key={f} mono>
                            {normalizeHookFlag(f).pill}
                          </TagPill>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Shadowing Warnings */}
          {result.shadowing_warnings.length > 0 && (
            <div
              className="p-4 rounded-xl space-y-2"
              style={{
                background: 'var(--warn-soft)',
                border: '1px solid var(--warn-border)',
              }}
            >
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold" style={{ color: 'var(--warn)' }}>
                <AlertTriangle size={14} />
                <span>Shadowing &amp; Ordering Advisories ({result.shadowing_warnings.length})</span>
              </div>
              {result.shadowing_warnings.map((w, idx) => (
                <div key={idx} className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
                  <div className="flex items-center gap-2">
                    <TagPill dot="warn" mono>{w.code}</TagPill>
                    <span style={{ color: 'var(--ink-secondary)' }}>{w.message}</span>
                  </div>
                  {w.route_id && onInspectRoute && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onInspectRoute(w.route_id!)}
                    >
                      Inspect {w.route_id}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
