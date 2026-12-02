import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Layers,
  Plus,
  Search,
  Trash2,
  Zap,
} from 'lucide-react';
import type { PluginDescriptorDto, PluginPack, SecretMeta } from '../../lib/types';
import {
  detectOrderingIssues,
  evaluateFastPath,
  materializeSchemaDefaults,
  normalizeHookFlag,
  stripNullsFromValue,
} from '../../lib/hookMask';
import { TagPill } from '../ui';
import { SchemaForm } from './SchemaForm';

export interface PluginAttachmentSpec {
  name: string;
  config: Record<string, unknown>;
}

function packDot(pack: PluginPack): 'neutral' | 'brand' | 'info' {
  if (pack === 'ai') return 'brand';
  if (pack === 'mcp') return 'info';
  return 'neutral';
}

function RawPluginJsonEditor({
  config,
  onCommit,
}: {
  config: Record<string, unknown>;
  onCommit: (next: Record<string, unknown>) => void;
}) {
  const serialized = JSON.stringify(config ?? {}, null, 2);
  const [text, setText] = useState(serialized);
  const [parseErr, setParseErr] = useState<string | null>(null);

  useEffect(() => {
    setText(serialized);
    setParseErr(null);
  }, [serialized]);

  return (
    <div className="space-y-1">
      <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
        Plugin schema unavailable — edit raw JSON config:
      </div>
      <textarea
        className="input-base mono text-[12px] min-h-[100px]"
        value={text}
        onChange={(e) => {
          const val = e.target.value;
          setText(val);
          try {
            const parsed = JSON.parse(val);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
              setParseErr('Plugin config must be a JSON object.');
              return;
            }
            setParseErr(null);
            onCommit(parsed as Record<string, unknown>);
          } catch (err) {
            setParseErr(err instanceof Error ? err.message : 'Invalid JSON syntax');
          }
        }}
      />
      {parseErr && (
        <div role="alert" className="text-[11.5px]" style={{ color: 'var(--danger)' }}>
          {parseErr}
        </div>
      )}
    </div>
  );
}

export function PluginChainBuilder({
  orgSlug,
  clusterId,
  secrets,
  onSecretCreated,
  schemas,
  schemasLoading,
  globalPlugins = [],
  groupPlugins = [],
  plugins,
  onChange,
  hideInheritedLayers = false,
}: {
  orgSlug: string;
  clusterId: string;
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  schemas: PluginDescriptorDto[];
  schemasLoading: boolean;
  globalPlugins?: PluginAttachmentSpec[];
  groupPlugins?: PluginAttachmentSpec[];
  plugins: PluginAttachmentSpec[];
  onChange: (next: PluginAttachmentSpec[]) => void;
  hideInheritedLayers?: boolean;
}) {
  const [catalogOpen, setCatalogOpen] = useState(false);
  const [packFilter, setPackFilter] = useState<'all' | PluginPack>('all');
  const [catalogSearch, setCatalogSearch] = useState('');
  const [expandedIdx, setExpandedIdx] = useState<number | null>(null);

  const schemaMap = useMemo(() => {
    const m = new Map<string, PluginDescriptorDto>();
    for (const s of schemas) m.set(s.name, s);
    return m;
  }, [schemas]);

  const combinedChain = useMemo(
    () => [
      ...globalPlugins.map((p) => ({ layer: 'global', name: p.name })),
      ...groupPlugins.map((p) => ({ layer: 'group', name: p.name })),
      ...plugins.map((p) => ({ layer: 'route', name: p.name })),
    ],
    [globalPlugins, groupPlugins, plugins]
  );

  const allFlags = useMemo(() => {
    const flags = new Set<string>();
    for (const step of combinedChain) {
      const desc = schemaMap.get(step.name);
      for (const f of desc?.hook_mask || []) flags.add(f);
    }
    return Array.from(flags);
  }, [combinedChain, schemaMap]);

  const fastPathEval = useMemo(() => {
    const stepInfos = combinedChain.map((s) => ({
      name: s.name,
      fast_path_sync: schemaMap.get(s.name)?.fast_path_sync,
    }));
    return evaluateFastPath(allFlags, stepInfos);
  }, [allFlags, combinedChain, schemaMap]);

  const orderingIssues = useMemo(
    () => detectOrderingIssues(combinedChain, schemaMap),
    [combinedChain, schemaMap]
  );

  const packCounts = useMemo(() => {
    const counts = { all: schemas.length, core: 0, ai: 0, mcp: 0 };
    for (const s of schemas) {
      counts[s.pack] = (counts[s.pack] || 0) + 1;
    }
    return counts;
  }, [schemas]);

  const filteredCatalog = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase();
    return schemas.filter((s) => {
      if (packFilter !== 'all' && s.pack !== packFilter) return false;
      if (!q) return true;
      return s.name.toLowerCase().includes(q) || s.summary.toLowerCase().includes(q);
    });
  }, [schemas, packFilter, catalogSearch]);

  const handleAddPlugin = (desc: PluginDescriptorDto) => {
    const defaults = materializeSchemaDefaults(desc.config_schema);
    const next = [...plugins, { name: desc.name, config: defaults }];
    onChange(next);
    setExpandedIdx(next.length - 1);
    setCatalogOpen(false);
  };

  const handleMove = (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= plugins.length) return;
    const next = [...plugins];
    const [item] = next.splice(idx, 1);
    next.splice(target, 0, item);
    onChange(next);
    setExpandedIdx(target);
  };

  const handleAutoFixOrder = () => {
    if (plugins.length < 2) return;
    const n = plugins.length;
    const adj: Set<number>[] = Array.from({ length: n }, () => new Set<number>());
    const inDegree = new Array<number>(n).fill(0);

    const addEdge = (u: number, v: number) => {
      if (u === v || plugins[u].name === plugins[v].name) return;
      if (!adj[u].has(v)) {
        adj[u].add(v);
        inDegree[v]++;
      }
    };

    for (let i = 0; i < n; i++) {
      const desc = schemaMap.get(plugins[i].name);
      if (!desc) continue;
      for (let j = 0; j < n; j++) {
        if (i === j) continue;
        if (desc.recommended_before.includes(plugins[j].name)) {
          addEdge(i, j);
        }
        if (desc.recommended_after.includes(plugins[j].name)) {
          addEdge(j, i);
        }
      }
    }

    // Kahn's algorithm picking the lowest original index on ties
    const ready: number[] = [];
    for (let i = 0; i < n; i++) {
      if (inDegree[i] === 0) ready.push(i);
    }

    const order: number[] = [];
    const visited = new Set<number>();
    while (ready.length > 0) {
      ready.sort((a, b) => a - b);
      const u = ready.shift()!;
      visited.add(u);
      order.push(u);
      for (const v of adj[u]) {
        inDegree[v]--;
        if (inDegree[v] === 0) {
          ready.push(v);
        }
      }
    }

    // Defensive fallback if recommendation edges contain a cycle
    if (order.length < n) {
      for (let i = 0; i < n; i++) {
        if (!visited.has(i)) order.push(i);
      }
    }

    const expandedItem = expandedIdx !== null ? plugins[expandedIdx] : null;
    const sorted = order.map((idx) => plugins[idx]);
    onChange(sorted);
    if (expandedItem) {
      setExpandedIdx(sorted.indexOf(expandedItem));
    }
  };

  return (
    <div className="space-y-3">
      {/* Compiled Execution Summary + Fast-Path Badge */}
      <div
        className="p-3 rounded-xl flex flex-wrap items-center justify-between gap-2"
        style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
      >
        <div className="flex flex-wrap items-center gap-2">
          <Layers size={14} style={{ color: 'var(--brand)' }} />
          <span className="text-[12.5px] font-semibold">Plugin Pipeline</span>
          <TagPill dot={fastPathEval.eligible ? 'ok' : 'warn'} mono>
            <Zap size={11} />
            <span>{fastPathEval.label}</span>
          </TagPill>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {allFlags.length === 0 ? (
            <span className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
              No active hooks
            </span>
          ) : (
            allFlags.map((flag) => {
              const meta = normalizeHookFlag(flag);
              return (
                <TagPill key={flag} mono dot={meta.breaksFastPath ? 'warn' : 'ok'}>
                  {meta.constName}
                </TagPill>
              );
            })
          )}
        </div>
      </div>

      {/* Ordering Warnings */}
      {orderingIssues.length > 0 && (
        <div
          className="p-3 rounded-lg space-y-1.5 text-[12px]"
          style={{
            background: 'var(--warn-soft)',
            border: '1px solid var(--warn-border)',
            color: 'var(--warn)',
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold">
              <AlertTriangle size={13} />
              <span>Plugin Ordering Advisory</span>
            </div>
            {plugins.length > 1 && (
              <button type="button" className="btn btn-sm" onClick={handleAutoFixOrder}>
                Auto-fix order
              </button>
            )}
          </div>
          {orderingIssues.map((issue, idx) => (
            <div key={idx} style={{ color: 'var(--ink-secondary)' }}>
              {issue.message}
            </div>
          ))}
        </div>
      )}

      {/* Inherited Global & Route Group Layers */}
      {!hideInheritedLayers && (globalPlugins.length > 0 || groupPlugins.length > 0) && (
        <div className="space-y-1.5">
          {globalPlugins.map((gp, i) => {
            const desc = schemaMap.get(gp.name);
            return (
              <div
                key={`g-${gp.name}-${i}`}
                className="px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[12px]"
                style={{ background: 'var(--surface-subtle)', border: '1px dashed var(--border)' }}
              >
                <div className="flex items-center gap-2">
                  <TagPill mono>Global</TagPill>
                  <span className="mono font-medium">{gp.name}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1">
                  {(desc?.hook_mask || []).map((f) => (
                    <TagPill key={f} mono>
                      {normalizeHookFlag(f).pill}
                    </TagPill>
                  ))}
                </div>
              </div>
            );
          })}
          {groupPlugins.map((rp, i) => {
            const desc = schemaMap.get(rp.name);
            return (
              <div
                key={`grp-${rp.name}-${i}`}
                className="px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[12px]"
                style={{ background: 'var(--surface-subtle)', border: '1px dashed var(--border)' }}
              >
                <div className="flex items-center gap-2">
                  <TagPill mono dot="info">Group</TagPill>
                  <span className="mono font-medium">{rp.name}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1">
                  {(desc?.hook_mask || []).map((f) => (
                    <TagPill key={f} mono>
                      {normalizeHookFlag(f).pill}
                    </TagPill>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Editable Route / Target Layer Plugins */}
      <div className="space-y-2">
        {plugins.map((p, idx) => {
          const desc = schemaMap.get(p.name);
          const isExpanded = expandedIdx === idx;
          const hookFlags = desc?.hook_mask || [];

          return (
            <div
              key={`${p.name}-${idx}`}
              className="card-quiet overflow-hidden"
            >
              <div
                className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 cursor-pointer hover:bg-[var(--surface-subtle)]"
                onClick={() => setExpandedIdx(isExpanded ? null : idx)}
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                  <span className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                    #{idx + 1}
                  </span>
                  <span className="mono text-[13px] font-semibold">{p.name}</span>
                  {desc && (
                    <TagPill dot={packDot(desc.pack)} mono>
                      {desc.pack}
                    </TagPill>
                  )}
                  {hookFlags.map((f) => {
                    const meta = normalizeHookFlag(f);
                    return (
                      <TagPill key={f} mono dot={meta.breaksFastPath ? 'warn' : 'ok'} title={meta.constName}>
                        {meta.pill}
                      </TagPill>
                    );
                  })}
                  {desc && !desc.fast_path_sync && (
                    <TagPill dot="warn" mono>
                      Async
                    </TagPill>
                  )}
                </div>

                <div
                  className="flex items-center gap-1 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  <button
                    type="button"
                    className="btn-ghost p-1"
                    disabled={idx === 0}
                    aria-label="Move plugin up"
                    onClick={() => handleMove(idx, -1)}
                  >
                    <ArrowUp size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn-ghost p-1"
                    disabled={idx === plugins.length - 1}
                    aria-label="Move plugin down"
                    onClick={() => handleMove(idx, 1)}
                  >
                    <ArrowDown size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn-ghost p-1"
                    style={{ color: 'var(--danger)' }}
                    aria-label={`Remove ${p.name}`}
                    onClick={() => {
                      const next = plugins.filter((_, i) => i !== idx);
                      onChange(next);
                      if (expandedIdx === idx) setExpandedIdx(null);
                    }}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>

              {isExpanded && (
                <div
                  className="px-3.5 py-3 space-y-2.5"
                  style={{ borderTop: '1px solid var(--border-row)' }}
                >
                  {desc?.summary && (
                    <p className="m-0 text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      {desc.summary}
                    </p>
                  )}
                  {desc ? (
                    <SchemaForm
                      schema={desc.config_schema}
                      value={p.config}
                      secretFields={desc.secret_fields}
                      orgSlug={orgSlug}
                      clusterId={clusterId}
                      secrets={secrets}
                      onSecretCreated={onSecretCreated}
                      onChange={(nextCfg) => {
                        const next = [...plugins];
                        const cleaned = stripNullsFromValue(nextCfg);
                        next[idx] = {
                          ...p,
                          config:
                            cleaned && typeof cleaned === 'object' && !Array.isArray(cleaned)
                              ? (cleaned as Record<string, unknown>)
                              : {},
                        };
                        onChange(next);
                      }}
                    />
                  ) : (
                    <RawPluginJsonEditor
                      config={p.config ?? {}}
                      onCommit={(parsed) => {
                        const next = [...plugins];
                        next[idx] = { ...p, config: parsed };
                        onChange(next);
                      }}
                    />
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Add Plugin Button & Pack-Grouped Catalog Picker */}
      <div>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setCatalogOpen((v) => !v)}
        >
          <Plus size={13} />
          <span>Add Plugin</span>
        </button>

        {catalogOpen && (
          <div
            className="mt-2 p-3 rounded-xl space-y-2.5"
            style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1">
                {(['all', 'core', 'ai', 'mcp'] as const).map((pack) => (
                  <button
                    key={pack}
                    type="button"
                    className={`btn btn-sm ${packFilter === pack ? 'btn-primary' : ''}`}
                    onClick={() => setPackFilter(pack)}
                  >
                    {pack === 'all' ? 'All' : pack.toUpperCase()} ({packCounts[pack]})
                  </button>
                ))}
              </div>
              <div
                className="flex items-center gap-1.5 px-2 h-7 rounded-md"
                style={{ background: 'var(--sheet)', border: '1px solid var(--border)' }}
              >
                <Search size={12} style={{ color: 'var(--ink-muted)' }} />
                <input
                  className="bg-transparent border-0 outline-none text-[12px] w-36"
                  style={{ color: 'var(--ink)' }}
                  placeholder="Filter plugins…"
                  value={catalogSearch}
                  onChange={(e) => setCatalogSearch(e.target.value)}
                />
              </div>
            </div>

            {schemasLoading ? (
              <div className="py-4 text-center text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                Loading PluginSchemaRegistry…
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-1.5 max-h-64 overflow-y-auto pr-1">
                {filteredCatalog.map((desc) => (
                  <button
                    key={desc.name}
                    type="button"
                    onClick={() => handleAddPlugin(desc)}
                    className="w-full text-left p-2.5 rounded-lg border cursor-pointer transition-colors hover:bg-[var(--surface-hover)]"
                    style={{
                      background: 'var(--sheet)',
                      borderColor: 'var(--border)',
                      color: 'var(--ink)',
                    }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex items-center gap-2">
                        <span className="mono text-[12.5px] font-semibold">{desc.name}</span>
                        <TagPill dot={packDot(desc.pack)} mono>
                          {desc.pack}
                        </TagPill>
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        <TagPill dot={desc.fast_path_sync ? 'ok' : 'warn'} mono>
                          {desc.fast_path_sync ? 'Fast-Path' : 'Async'}
                        </TagPill>
                        {desc.hook_mask.map((f) => (
                          <TagPill key={f} mono>
                            {normalizeHookFlag(f).pill}
                          </TagPill>
                        ))}
                      </div>
                    </div>
                    <div className="text-[11.5px] mt-1" style={{ color: 'var(--ink-muted)' }}>
                      {desc.summary}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
