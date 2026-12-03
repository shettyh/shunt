import React, { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react';
import {
  AiCapability,
  api,
  ModelEntryConfig,
  RoutingStrategy,
  TargetSpec,
} from '../../lib/api';
import { AiModelAliasView, AiModelTarget, AiProviderView, getPresetMeta } from '../../lib/gateway';
import { stripNullsFromValue } from '../../lib/hookMask';
import { Drawer, SegmentedTabs, useToast } from '../ui';
import {
  AI_CAPABILITIES,
  formatError,
  ProblemBanner,
  ProblemState,
  ROUTING_STRATEGIES,
} from './AiShared';

function toTargetSpec(t: AiModelTarget): TargetSpec {
  const out: TargetSpec = {
    provider: t.provider,
    upstream: t.upstream || t.provider,
  };
  if (t.model?.trim()) out.model = t.model.trim();
  if (t.endpoint_override?.trim()) out.endpoint_override = t.endpoint_override.trim();
  if (typeof t.weight === 'number' && t.weight > 1) out.weight = t.weight;
  if (t.capabilities && t.capabilities.length > 0) {
    out.capabilities = t.capabilities as AiCapability[];
  }
  if (typeof t.context_window === 'number' && t.context_window > 0) {
    out.context_window = t.context_window;
  }
  if (typeof t.max_output_tokens === 'number' && t.max_output_tokens > 0) {
    out.max_output_tokens = t.max_output_tokens;
  }
  if (t.zdr) out.zdr = true;
  if (t.regions && t.regions.length > 0) out.regions = t.regions;
  if (t.tags && t.tags.length > 0) out.tags = t.tags;
  if (typeof t.upstream_rpm === 'number' && t.upstream_rpm > 0) {
    out.upstream_rpm = t.upstream_rpm;
  }
  if (typeof t.upstream_tpm === 'number' && t.upstream_tpm > 0) {
    out.upstream_tpm = t.upstream_tpm;
  }
  if (typeof t.ttft_timeout_ms === 'number' && t.ttft_timeout_ms > 0) {
    out.ttft_timeout_ms = t.ttft_timeout_ms;
  }
  if (t.default_params && Object.keys(t.default_params).length > 0) {
    out.default_params = t.default_params;
  }
  if (t.override_params && Object.keys(t.override_params).length > 0) {
    out.override_params = t.override_params;
  }
  return out;
}

export function ModelRouteDrawer({
  open,
  onClose,
  clusterSlug,
  providers,
  upstreams = [],
  existingModel,
  routingEtag,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  clusterSlug: string;
  providers: AiProviderView[];
  upstreams?: Array<{ name: string; endpoints: string[] }>;
  existingModel: AiModelAliasView | null;
  routingEtag: string | null;
  onSaved: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  const [kind, setKind] = useState<'alias' | 'rule'>('alias');
  const [name, setName] = useState('smart');
  const [strategy, setStrategy] = useState<RoutingStrategy>('priority');
  const [targets, setTargets] = useState<AiModelTarget[]>([]);
  const [expandedTargets, setExpandedTargets] = useState<Record<number, boolean>>({});

  const defaultUpstreamForProvider = (prov?: AiProviderView): string => {
    if (!prov) return upstreams[0]?.name || '';
    if (prov.upstreamResolved) return prov.upstreamName;
    if (upstreams.some((u) => u.name === prov.upstreamName)) return prov.upstreamName;
    if (upstreams.some((u) => u.name === `ai-${prov.slug}`)) return `ai-${prov.slug}`;
    if (upstreams.some((u) => u.name === prov.slug)) return prov.slug;
    return upstreams[0]?.name || prov.upstreamName;
  };

  useEffect(() => {
    if (!open) return;
    setProblem(null);
    setExpandedTargets({});
    if (existingModel) {
      setKind(existingModel.kind);
      setName(existingModel.name);
      setStrategy(existingModel.strategy);
      setTargets(existingModel.targets.map((t) => ({ ...t })));
    } else {
      const first = providers[0];
      const pop = first ? getPresetMeta(first.preset).popularModels[0] || '' : '';
      setKind('alias');
      setName('smart');
      setStrategy('priority');
      setTargets(
        first
          ? [{ provider: first.slug, upstream: defaultUpstreamForProvider(first), model: pop }]
          : []
      );
    }
  }, [open, existingModel, providers]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setProblem({
        message: kind === 'alias' ? 'Alias name is required.' : 'Glob pattern is required.',
      });
      return;
    }
    if (targets.length === 0) {
      setProblem({ message: 'Add at least one routing target.' });
      return;
    }
    if (targets.some((t) => !t.upstream.trim())) {
      setProblem({ message: 'Select an upstream pool for every target.' });
      return;
    }
    setProblem(null);
    setBusy(true);
    try {
      const cleanTargets = targets.map(toTargetSpec);

      if (kind === 'alias' && (!existingModel || existingModel.kind === 'alias')) {
        const entry: ModelEntryConfig =
          strategy === 'priority' ? cleanTargets : { strategy, targets: cleanTargets };

        // If renamed alias, delete old alias first
        if (existingModel && existingModel.name !== trimmed) {
          await api.deleteAiModel(clusterSlug, existingModel.name, {
            etag: routingEtag || undefined,
          });
          await api.upsertAiModel(clusterSlug, trimmed, entry);
        } else {
          await api.upsertAiModel(clusterSlug, trimmed, entry, {
            etag: routingEtag || undefined,
          });
        }
      } else {
        // Rules or kind switch (alias <-> rule) go through /ai/routing
        const routing = await api.getAiRouting(clusterSlug);
        const cfg = { ...(routing.config || {}) };
        const models = { ...(cfg.models || {}) };
        let rules = Array.isArray(cfg.rules) ? [...cfg.rules] : [];

        if (existingModel) {
          if (existingModel.kind === 'alias') {
            delete models[existingModel.name];
          } else {
            rules = rules.filter((r) => r.pattern !== existingModel.name);
          }
        }

        if (kind === 'alias') {
          models[trimmed] =
            strategy === 'priority' ? cleanTargets : { strategy, targets: cleanTargets };
        } else {
          rules = rules.filter((r) => r.pattern !== trimmed);
          rules.push({
            pattern: trimmed,
            ...(strategy !== 'priority' ? { strategy } : {}),
            targets: cleanTargets,
          });
        }

        const cleanRouting =
          (stripNullsFromValue({ ...cfg, models, rules }) as typeof cfg) ?? { models, rules };
        await api.upsertAiRouting(clusterSlug, cleanRouting, {
          etag: routing.etag || routingEtag || undefined,
        });
      }

      await onSaved();
      toast.push(`Saved model route "${trimmed}"`);
      onClose();
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const toggleExpanded = (idx: number) => {
    setExpandedTargets((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={existingModel ? `Edit Model · ${existingModel.name}` : 'New Model Route'}
      subtitle="Map a logical model alias or wildcard glob to an ordered failover or smart-routing pool."
      widthClass="max-w-2xl"
    >
      <form noValidate onSubmit={handleSubmit} className="space-y-4">
        <ProblemBanner
          problem={problem}
          onDismiss={() => setProblem(null)}
          onReload={async () => {
            setProblem(null);
            await onSaved();
            onClose();
          }}
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <SegmentedTabs
            value={kind}
            onChange={setKind}
            items={[
              { id: 'alias', label: 'Model Alias' },
              { id: 'rule', label: 'Wildcard Rule' },
            ]}
          />
          <div className="w-56">
            <select
              aria-label="Routing strategy"
              className="input-base text-[13px]"
              value={strategy}
              onChange={(e) => setStrategy(e.target.value as RoutingStrategy)}
            >
              {ROUTING_STRATEGIES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label} — {s.hint}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div>
          <label className="block text-[12.5px] font-medium mb-1">
            {kind === 'alias' ? 'Alias Name (sent as `"model"` by clients)' : 'Glob Pattern'}
          </label>
          <input
            className="input-base mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={kind === 'alias' ? 'smart' : 'claude-*'}
            required
          />
        </div>

        <div className="space-y-2.5">
          <div className="flex items-center justify-between">
            <label className="text-[12.5px] font-semibold">
              {strategy === 'priority' ? 'Fallback Chain (Primary → Backups)' : 'Routing Targets'}
            </label>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                if (providers.length === 0) return;
                const nextProv = providers[targets.length % providers.length];
                setTargets([
                  ...targets,
                  {
                    provider: nextProv.slug,
                    upstream: defaultUpstreamForProvider(nextProv),
                    model: getPresetMeta(nextProv.preset).popularModels[0] || '',
                  },
                ]);
              }}
            >
              <Plus size={12} />
              <span>Add target</span>
            </button>
          </div>

          {targets.map((target, idx) => {
            const prov = providers.find((p) => p.slug === target.provider);
            const suggestions = prov ? getPresetMeta(prov.preset).popularModels : [];
            const adv = Boolean(expandedTargets[idx]);

            return (
              <div key={idx} className="card-subtle p-3.5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span
                    className="text-[12px] font-semibold"
                    style={{ color: idx === 0 ? 'var(--brand)' : 'var(--ink-muted)' }}
                  >
                    {idx === 0 ? '1 · Primary Target' : `${idx + 1} · Fallback`}
                  </span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      className="btn btn-sm py-0.5 px-2 text-[11px]"
                      onClick={() => toggleExpanded(idx)}
                    >
                      {adv ? 'Hide constraints' : 'Capabilities / ZDR / Limits'}
                    </button>
                    {idx > 0 && (
                      <button
                        type="button"
                        className="btn-ghost p-1"
                        aria-label="Move target up"
                        onClick={() => {
                          const copy = [...targets];
                          [copy[idx - 1], copy[idx]] = [copy[idx], copy[idx - 1]];
                          setTargets(copy);
                        }}
                      >
                        <ArrowUp size={13} />
                      </button>
                    )}
                    {idx < targets.length - 1 && (
                      <button
                        type="button"
                        className="btn-ghost p-1"
                        aria-label="Move target down"
                        onClick={() => {
                          const copy = [...targets];
                          [copy[idx + 1], copy[idx]] = [copy[idx], copy[idx + 1]];
                          setTargets(copy);
                        }}
                      >
                        <ArrowDown size={13} />
                      </button>
                    )}
                    {targets.length > 1 && (
                      <button
                        type="button"
                        className="btn-ghost p-1"
                        aria-label="Remove target"
                        style={{ color: 'var(--danger)' }}
                        onClick={() => setTargets(targets.filter((_, i) => i !== idx))}
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <div>
                    <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                      Provider
                    </label>
                    <select
                      className="input-base mono text-[13px]"
                      value={target.provider}
                      onChange={(e) => {
                        const nextProv = providers.find((p) => p.slug === e.target.value);
                        const copy = [...targets];
                        copy[idx] = {
                          ...target,
                          provider: e.target.value,
                          upstream: defaultUpstreamForProvider(nextProv) || e.target.value,
                        };
                        setTargets(copy);
                      }}
                    >
                      {providers.map((p) => (
                        <option key={p.slug} value={p.slug}>
                          {p.slug} ({getPresetMeta(p.preset).name})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                      Upstream Pool
                    </label>
                    <select
                      aria-label={`Target ${idx + 1} upstream pool`}
                      className="input-base mono text-[13px]"
                      value={target.upstream}
                      onChange={(e) => {
                        const copy = [...targets];
                        copy[idx] = { ...target, upstream: e.target.value };
                        setTargets(copy);
                      }}
                    >
                      {target.upstream && !upstreams.some((u) => u.name === target.upstream) && (
                        <option value={target.upstream}>{target.upstream} (uncreated)</option>
                      )}
                      {upstreams.map((u) => (
                        <option key={u.name} value={u.name}>
                          {u.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                      Upstream Model {kind === 'rule' ? '(blank = pass through)' : ''}
                    </label>
                    <input
                      className="input-base mono text-[13px]"
                      value={target.model || ''}
                      onChange={(e) => {
                        const copy = [...targets];
                        copy[idx] = { ...target, model: e.target.value };
                        setTargets(copy);
                      }}
                      placeholder={suggestions[0] || 'gpt-4o'}
                    />
                  </div>
                </div>

                {suggestions.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {suggestions.map((s) => (
                      <button
                        key={s}
                        type="button"
                        className="btn btn-sm py-0.5 px-2 text-[11.5px] mono"
                        onClick={() => {
                          const copy = [...targets];
                          copy[idx] = { ...target, model: s };
                          setTargets(copy);
                        }}
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                )}

                {strategy === 'weighted' && (
                  <div className="w-32">
                    <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                      Weight
                    </label>
                    <input
                      type="number"
                      min={1}
                      className="input-base mono text-[13px]"
                      value={target.weight || 1}
                      onChange={(e) => {
                        const copy = [...targets];
                        copy[idx] = { ...target, weight: Math.max(1, Number(e.target.value)) };
                        setTargets(copy);
                      }}
                    />
                  </div>
                )}

                {adv && (
                  <div
                    className="pt-2.5 space-y-3"
                    style={{ borderTop: '1px dashed var(--border)' }}
                  >
                    <div>
                      <div className="text-[11.5px] font-medium mb-1.5" style={{ color: 'var(--ink-muted)' }}>
                        Capabilities
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {AI_CAPABILITIES.map((cap) => {
                          const has = target.capabilities?.includes(cap) || false;
                          return (
                            <button
                              key={cap}
                              type="button"
                              className="btn btn-sm py-0.5 px-2 text-[11px] mono"
                              style={{
                                background: has ? 'var(--brand-soft)' : 'var(--sheet)',
                                borderColor: has ? 'var(--brand-border)' : 'var(--border)',
                                color: has ? 'var(--brand)' : 'var(--ink-muted)',
                              }}
                              onClick={() => {
                                const cur = target.capabilities || [];
                                const nextCaps = has
                                  ? cur.filter((c) => c !== cap)
                                  : [...cur, cap];
                                const copy = [...targets];
                                copy[idx] = { ...target, capabilities: nextCaps };
                                setTargets(copy);
                              }}
                            >
                              {cap}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          Regions (comma-sep)
                        </label>
                        <input
                          className="input-base mono text-[12px]"
                          value={(target.regions || []).join(', ')}
                          onChange={(e) => {
                            const regions = e.target.value
                              .split(',')
                              .map((s) => s.trim())
                              .filter(Boolean);
                            const copy = [...targets];
                            copy[idx] = { ...target, regions };
                            setTargets(copy);
                          }}
                          placeholder="us, eu"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          Tags (comma-sep)
                        </label>
                        <input
                          className="input-base mono text-[12px]"
                          value={(target.tags || []).join(', ')}
                          onChange={(e) => {
                            const tags = e.target.value
                              .split(',')
                              .map((s) => s.trim())
                              .filter(Boolean);
                            const copy = [...targets];
                            copy[idx] = { ...target, tags };
                            setTargets(copy);
                          }}
                          placeholder="hipaa, fast"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          TTFT Timeout (ms)
                        </label>
                        <input
                          type="number"
                          min={0}
                          className="input-base mono text-[12px]"
                          value={target.ttft_timeout_ms ?? ''}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = {
                              ...target,
                              ttft_timeout_ms: e.target.value ? Number(e.target.value) : undefined,
                            };
                            setTargets(copy);
                          }}
                          placeholder="5000"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          Context Window
                        </label>
                        <input
                          type="number"
                          min={0}
                          className="input-base mono text-[12px]"
                          value={target.context_window ?? ''}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = {
                              ...target,
                              context_window: e.target.value ? Number(e.target.value) : undefined,
                            };
                            setTargets(copy);
                          }}
                          placeholder="128000"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          Max Output Tokens
                        </label>
                        <input
                          type="number"
                          min={0}
                          className="input-base mono text-[12px]"
                          value={target.max_output_tokens ?? ''}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = {
                              ...target,
                              max_output_tokens: e.target.value ? Number(e.target.value) : undefined,
                            };
                            setTargets(copy);
                          }}
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          Upstream RPM
                        </label>
                        <input
                          type="number"
                          min={0}
                          className="input-base mono text-[12px]"
                          value={target.upstream_rpm ?? ''}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = {
                              ...target,
                              upstream_rpm: e.target.value ? Number(e.target.value) : undefined,
                            };
                            setTargets(copy);
                          }}
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                          Upstream TPM
                        </label>
                        <input
                          type="number"
                          min={0}
                          className="input-base mono text-[12px]"
                          value={target.upstream_tpm ?? ''}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = {
                              ...target,
                              upstream_tpm: e.target.value ? Number(e.target.value) : undefined,
                            };
                            setTargets(copy);
                          }}
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-4">
                      <label className="flex items-center gap-2 text-[12.5px] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={Boolean(target.zdr)}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = { ...target, zdr: e.target.checked };
                            setTargets(copy);
                          }}
                        />
                        <span>Zero Data Retention (ZDR) eligible</span>
                      </label>
                      <div className="flex-1 min-w-[180px]">
                        <input
                          className="input-base mono text-[12px]"
                          value={target.endpoint_override || ''}
                          onChange={(e) => {
                            const copy = [...targets];
                            copy[idx] = { ...target, endpoint_override: e.target.value };
                            setTargets(copy);
                          }}
                          placeholder="Optional endpoint_override URL"
                        />
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        <div
          className="flex justify-end gap-2.5 pt-3"
          style={{ borderTop: '1px solid var(--border-row)' }}
        >
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Saving…' : 'Save Model Route'}
          </button>
        </div>
      </form>
    </Drawer>
  );
}
