import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Blocks,
  FolderGit2,
  GitBranch,
  Layers,
  Lock,
  Server,
  Sparkles,
  Zap,
} from 'lucide-react';
import {
  getX509Meta,
  NodeRecord,
  PluginDescriptorDto,
  SecretMeta,
  TopologyResource,
  ValidateDraftResult,
} from '../../lib/api';
import { extractAiGatewayState, extractMcpGatewayState, findAiRoute, findMcpRoute } from '../../lib/gateway';
import { evaluateFastPath, normalizeHookFlag } from '../../lib/hookMask';
import { TagPill } from '../ui';

interface EdgeSpec {
  id: string;
  from: string;
  to: string;
  routeSlug?: string;
  groupSlug?: string;
  upstreamSlug?: string;
}

interface EdgePath {
  id: string;
  d: string;
  active: boolean;
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export function TopologyCanvas({
  resources,
  validation,
  nodes,
  secrets,
  schemas,
  onSelectListener,
  onSelectGroup,
  onSelectRoute,
  onSelectUpstream,
  onSelectGlobalPlugins,
}: {
  resources: TopologyResource[];
  validation: ValidateDraftResult | null;
  nodes: NodeRecord[];
  secrets: SecretMeta[];
  schemas: PluginDescriptorDto[];
  onSelectListener: () => void;
  onSelectGroup: (slug: string) => void;
  onSelectRoute: (slug: string) => void;
  onSelectUpstream: (slug: string) => void;
  onSelectGlobalPlugins: () => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const nodeRefs = useRef<Map<string, HTMLElement>>(new Map());
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
  const [svgSize, setSvgSize] = useState({ width: 960, height: 420 });
  const [edgePaths, setEdgePaths] = useState<EdgePath[]>([]);

  const registerNodeRef = useCallback((id: string) => (el: HTMLElement | null) => {
    if (el) nodeRefs.current.set(id, el);
    else nodeRefs.current.delete(id);
  }, []);

  const serverRes = useMemo(() => resources.find((r) => r.kind === 'server'), [resources]);
  const globalPlugins = useMemo(
    () => resources.filter((r) => r.kind === 'global_plugin'),
    [resources]
  );
  const routeGroups = useMemo(
    () => resources.filter((r) => r.kind === 'route_group'),
    [resources]
  );
  const routes = useMemo(
    () =>
      resources
        .filter((r) => r.kind === 'route')
        .sort((a, b) => a.sort_order - b.sort_order),
    [resources]
  );
  const upstreams = useMemo(
    () => resources.filter((r) => r.kind === 'upstream'),
    [resources]
  );

  const aiRoute = useMemo(() => findAiRoute(resources), [resources]);
  const mcpRoute = useMemo(() => findMcpRoute(resources), [resources]);
  const aiState = useMemo(() => extractAiGatewayState(resources), [resources]);
  const mcpState = useMemo(() => extractMcpGatewayState(resources), [resources]);

  const schemaMap = useMemo(() => {
    const m = new Map<string, PluginDescriptorDto>();
    for (const s of schemas) m.set(s.name, s);
    return m;
  }, [schemas]);

  const liveUpstreamHealth = useMemo(() => {
    const map = new Map<string, { healthy: number; total: number }>();
    for (const n of nodes) {
      for (const u of n.runtime_status?.upstreams || []) {
        if (!map.has(u.id)) {
          map.set(u.id, { healthy: u.healthy_endpoints, total: u.total_endpoints });
        }
      }
    }
    return map;
  }, [nodes]);

  const serverSpec = asObj(serverRes?.spec);
  const tlsSpec = serverSpec.tls ? asObj(serverSpec.tls) : null;
  const certRef = typeof tlsSpec?.cert_pem === 'string' ? tlsSpec.cert_pem : '';
  const certSecret = certRef.startsWith('secret:')
    ? secrets.find((s) => s.slug === certRef.slice('secret:'.length))
    : undefined;
  const certX509 = getX509Meta(certSecret);

  const hasUngroupedRoutes = useMemo(
    () => routes.some((r) => !asObj(r.spec).group),
    [routes]
  );

  // Build graph edges
  const edges = useMemo<EdgeSpec[]>(() => {
    const list: EdgeSpec[] = [];
    const listenerId = 'listener:default';

    for (const g of routeGroups) {
      list.push({ id: `${listenerId}->grp:${g.slug}`, from: listenerId, to: `grp:${g.slug}`, groupSlug: g.slug });
    }
    if (hasUngroupedRoutes || routeGroups.length === 0) {
      list.push({ id: `${listenerId}->grp:__ungrouped`, from: listenerId, to: 'grp:__ungrouped' });
    }

    for (const r of routes) {
      const s = asObj(r.spec);
      const grpId = typeof s.group === 'string' && s.group ? `grp:${s.group}` : 'grp:__ungrouped';
      const routeNodeId = `route:${r.slug}`;
      const pipeNodeId = `pipe:${r.slug}`;

      list.push({
        id: `${grpId}->${routeNodeId}`,
        from: grpId,
        to: routeNodeId,
        routeSlug: r.slug,
        groupSlug: typeof s.group === 'string' ? s.group : undefined,
      });
      list.push({
        id: `${routeNodeId}->${pipeNodeId}`,
        from: routeNodeId,
        to: pipeNodeId,
        routeSlug: r.slug,
      });

      const grpRes =
        typeof s.group === 'string' ? routeGroups.find((g) => g.slug === s.group) : undefined;
      const effUp =
        typeof s.upstream === 'string' && s.upstream
          ? s.upstream
          : grpRes && typeof asObj(grpRes.spec).upstream === 'string'
            ? String(asObj(grpRes.spec).upstream)
            : '';

      if (effUp) {
        list.push({
          id: `${pipeNodeId}->up:${effUp}`,
          from: pipeNodeId,
          to: `up:${effUp}`,
          routeSlug: r.slug,
          upstreamSlug: effUp,
        });
      }
    }

    return list;
  }, [routeGroups, routes, hasUngroupedRoutes]);

  const recomputeEdges = useCallback(() => {
    const root = containerRef.current;
    if (!root) return;
    const rootRect = root.getBoundingClientRect();
    setSvgSize({
      width: Math.max(root.scrollWidth, rootRect.width),
      height: Math.max(root.scrollHeight, rootRect.height),
    });

    const nextPaths: EdgePath[] = [];
    for (const edge of edges) {
      const fromEl = nodeRefs.current.get(edge.from);
      const toEl = nodeRefs.current.get(edge.to);
      if (!fromEl || !toEl) continue;

      const fr = fromEl.getBoundingClientRect();
      const tr = toEl.getBoundingClientRect();

      const x1 = fr.right - rootRect.left + root.scrollLeft;
      const y1 = fr.top + fr.height / 2 - rootRect.top + root.scrollTop;
      const x2 = tr.left - rootRect.left + root.scrollLeft;
      const y2 = tr.top + tr.height / 2 - rootRect.top + root.scrollTop;
      const dx = Math.max(24, Math.abs(x2 - x1) * 0.45);
      const d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;

      const active =
        hoveredKey !== null &&
        (edge.from === hoveredKey ||
          edge.to === hoveredKey ||
          (edge.routeSlug && hoveredKey === `route:${edge.routeSlug}`) ||
          (edge.routeSlug && hoveredKey === `pipe:${edge.routeSlug}`) ||
          (edge.upstreamSlug && hoveredKey === `up:${edge.upstreamSlug}`) ||
          (edge.groupSlug && hoveredKey === `grp:${edge.groupSlug}`));

      nextPaths.push({ id: edge.id, d, active: Boolean(active) });
    }
    setEdgePaths(nextPaths);
  }, [edges, hoveredKey]);

  useEffect(() => {
    recomputeEdges();
    const ro = new ResizeObserver(() => recomputeEdges());
    if (containerRef.current) ro.observe(containerRef.current);
    window.addEventListener('resize', recomputeEdges);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', recomputeEdges);
    };
  }, [recomputeEdges, resources]);

  const diagSubjects = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of validation?.diagnostics || []) {
      if (d.subject) map.set(d.subject, d.severity);
    }
    return map;
  }, [validation]);

  return (
    <div className="p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
          Interactive request pipeline: click any Listener, Route Group, Route, Plugin step, or Upstream to jump straight to its editor.
        </div>
        <div className="flex items-center gap-2">
          <TagPill mono>{routes.length} routes</TagPill>
          <TagPill mono>{upstreams.length} upstreams</TagPill>
          <TagPill mono>{globalPlugins.length} global plugins</TagPill>
        </div>
      </div>

      <div className="overflow-x-auto pb-2">
        <div
          ref={containerRef}
          className="relative min-w-[880px] p-5 rounded-2xl"
          style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
        >
          {/* SVG Cubic Bézier Edges */}
          <svg
            width={svgSize.width}
            height={svgSize.height}
            className="absolute inset-0 pointer-events-none"
            aria-hidden="true"
          >
            {edgePaths.map((p) => (
              <path
                key={p.id}
                d={p.d}
                fill="none"
                stroke={p.active ? 'var(--brand)' : 'var(--border-strong)'}
                strokeWidth={p.active ? 2.2 : 1.4}
                strokeOpacity={hoveredKey && !p.active ? 0.35 : 0.9}
              />
            ))}
          </svg>

          {/* 5-Column Topology Grid */}
          <div className="relative z-10 grid grid-cols-5 gap-6 items-start">
            {/* COL 1: Listeners */}
            <div className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider px-1" style={{ color: 'var(--ink-muted)' }}>
                1. Listeners
              </div>
              <button
                ref={registerNodeRef('listener:default')}
                type="button"
                onClick={onSelectListener}
                onMouseEnter={() => setHoveredKey('listener:default')}
                onMouseLeave={() => setHoveredKey(null)}
                className="w-full text-left card-quiet p-3 space-y-1.5 cursor-pointer hover:border-[var(--brand)] transition-colors"
              >
                <div className="flex items-center justify-between gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Lock size={13} style={{ color: tlsSpec ? 'var(--ok)' : 'var(--ink-muted)' }} />
                    <span className="mono text-[12.5px] font-semibold">
                      {String(serverSpec.listen || '127.0.0.1:0')}
                    </span>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1">
                  <TagPill dot={tlsSpec ? 'ok' : 'neutral'} mono>
                    {tlsSpec ? 'TLS' : 'HTTP'}
                  </TagPill>
                  {tlsSpec?.client_auth && tlsSpec.client_auth !== 'none' ? (
                    <TagPill dot="brand" mono>mTLS</TagPill>
                  ) : null}
                  {certX509 && (
                    <TagPill dot={certX509.expiring_soon ? 'warn' : 'ok'} mono>
                      {certX509.days_remaining}d
                    </TagPill>
                  )}
                </div>
              </button>

              <button
                type="button"
                onClick={onSelectGlobalPlugins}
                className="w-full text-left card-quiet p-2.5 cursor-pointer hover:border-[var(--brand)] transition-colors"
              >
                <div className="flex items-center justify-between text-[12px]">
                  <span className="font-medium">Global Plugins</span>
                  <TagPill mono>{globalPlugins.length}</TagPill>
                </div>
              </button>
            </div>

            {/* COL 2: Route Groups */}
            <div className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider px-1" style={{ color: 'var(--ink-muted)' }}>
                2. Route Groups
              </div>
              {routeGroups.map((g) => {
                const s = asObj(g.spec);
                const id = `grp:${g.slug}`;
                return (
                  <button
                    key={g.id}
                    ref={registerNodeRef(id)}
                    type="button"
                    onClick={() => onSelectGroup(g.slug)}
                    onMouseEnter={() => setHoveredKey(id)}
                    onMouseLeave={() => setHoveredKey(null)}
                    className="w-full text-left card-quiet p-3 space-y-1 cursor-pointer hover:border-[var(--brand)] transition-colors"
                  >
                    <div className="flex items-center gap-1.5">
                      <FolderGit2 size={13} style={{ color: 'var(--info)' }} />
                      <span className="mono text-[12.5px] font-semibold truncate">{g.slug}</span>
                    </div>
                    {typeof s.path_prefix === 'string' && (
                      <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        {s.path_prefix}
                      </div>
                    )}
                  </button>
                );
              })}

              {(hasUngroupedRoutes || routeGroups.length === 0) && (
                <div
                  ref={registerNodeRef('grp:__ungrouped')}
                  onMouseEnter={() => setHoveredKey('grp:__ungrouped')}
                  onMouseLeave={() => setHoveredKey(null)}
                  className="card-quiet p-3 text-[12px]"
                  style={{ color: 'var(--ink-muted)', borderStyle: 'dashed' }}
                >
                  Direct / Ungrouped
                </div>
              )}
            </div>

            {/* COL 3: Routes (Ordered) */}
            <div className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider px-1" style={{ color: 'var(--ink-muted)' }}>
                3. Routes (Ordered)
              </div>
              {routes.length === 0 ? (
                <div className="card-quiet p-3 text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  No routes
                </div>
              ) : (
                routes.map((r, idx) => {
                  const s = asObj(r.spec);
                  const id = `route:${r.slug}`;
                  const pattern = String(
                    s.path_exact || s.path_template || s.path_regex || s.path_prefix || '/'
                  );
                  const sev = diagSubjects.get(r.slug);
                  return (
                    <button
                      key={r.id}
                      ref={registerNodeRef(id)}
                      type="button"
                      onClick={() => onSelectRoute(r.slug)}
                      onMouseEnter={() => setHoveredKey(id)}
                      onMouseLeave={() => setHoveredKey(null)}
                      className="w-full text-left card-quiet p-3 space-y-1 cursor-pointer hover:border-[var(--brand)] transition-colors"
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <GitBranch size={12} style={{ color: 'var(--brand)' }} />
                          <span className="mono text-[12px] font-semibold truncate">
                            #{idx + 1} {r.slug}
                          </span>
                        </div>
                        {sev && (
                          <AlertTriangle
                            size={12}
                            style={{ color: sev === 'error' ? 'var(--danger)' : 'var(--warn)' }}
                          />
                        )}
                      </div>
                      <div className="mono text-[11px] truncate" style={{ color: 'var(--ink-muted)' }}>
                        {pattern}
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* COL 4: Plugin Pipeline */}
            <div className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider px-1" style={{ color: 'var(--ink-muted)' }}>
                4. Plugin Pipeline
              </div>
              {routes.length === 0 ? (
                <div className="card-quiet p-3 text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  No pipelines
                </div>
              ) : (
                routes.map((r) => {
                  const s = asObj(r.spec);
                  const id = `pipe:${r.slug}`;
                  const routePlugins = Array.isArray(s.plugins) ? s.plugins : [];
                  const names = routePlugins
                    .map((p) => String(asObj(p).name || ''))
                    .filter(Boolean);
                  const flags = Array.from(
                    new Set(names.flatMap((n) => schemaMap.get(n)?.hook_mask || []))
                  );
                  const fp = evaluateFastPath(
                    flags,
                    names.map((n) => ({ name: n, fast_path_sync: schemaMap.get(n)?.fast_path_sync }))
                  );

                  return (
                    <button
                      key={id}
                      ref={registerNodeRef(id)}
                      type="button"
                      onClick={() => onSelectRoute(r.slug)}
                      onMouseEnter={() => setHoveredKey(id)}
                      onMouseLeave={() => setHoveredKey(null)}
                      className="w-full text-left card-quiet p-2.5 space-y-1 cursor-pointer hover:border-[var(--brand)] transition-colors"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <div className="flex items-center gap-1.5">
                          <Layers size={12} style={{ color: 'var(--ink-muted)' }} />
                          <span className="mono text-[11.5px] font-medium">
                            {names.length + globalPlugins.length} step{names.length + globalPlugins.length === 1 ? '' : 's'}
                          </span>
                        </div>
                        <TagPill dot={fp.eligible ? 'ok' : 'warn'} mono>
                          <Zap size={9} />
                          <span>{fp.eligible ? 'Fast' : 'Async'}</span>
                        </TagPill>
                      </div>
                      {flags.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {flags.slice(0, 3).map((f) => (
                            <TagPill key={f} mono>
                              {normalizeHookFlag(f).pill}
                            </TagPill>
                          ))}
                        </div>
                      )}
                    </button>
                  );
                })
              )}
            </div>

            {/* COL 5: Upstreams / AI / MCP Origins */}
            <div className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider px-1" style={{ color: 'var(--ink-muted)' }}>
                5. Origins
              </div>
              {upstreams.length === 0 ? (
                <div className="card-quiet p-3 text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  No upstreams
                </div>
              ) : (
                upstreams.map((u) => {
                  const id = `up:${u.slug}`;
                  const live = liveUpstreamHealth.get(u.slug);
                  const isAiOrigin = aiRoute && asObj(aiRoute.spec).upstream === u.slug;
                  const isMcpOrigin = mcpRoute && asObj(mcpRoute.spec).upstream === u.slug;
                  const eps = Array.isArray(asObj(u.spec).endpoints)
                    ? (asObj(u.spec).endpoints as unknown[])
                    : [];

                  return (
                    <button
                      key={u.id}
                      ref={registerNodeRef(id)}
                      type="button"
                      onClick={() => onSelectUpstream(u.slug)}
                      onMouseEnter={() => setHoveredKey(id)}
                      onMouseLeave={() => setHoveredKey(null)}
                      className="w-full text-left card-quiet p-3 space-y-1.5 cursor-pointer hover:border-[var(--brand)] transition-colors"
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <div className="flex items-center gap-1.5 min-w-0">
                          {isAiOrigin ? (
                            <Sparkles size={13} style={{ color: 'var(--brand)' }} />
                          ) : isMcpOrigin ? (
                            <Blocks size={13} style={{ color: 'var(--info)' }} />
                          ) : (
                            <Server size={13} style={{ color: 'var(--ink-secondary)' }} />
                          )}
                          <span className="mono text-[12.5px] font-semibold truncate">{u.slug}</span>
                        </div>
                        {live && (
                          <TagPill dot={live.healthy === live.total ? 'ok' : 'warn'} mono>
                            {live.healthy}/{live.total}
                          </TagPill>
                        )}
                      </div>
                      <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        {eps.length} endpoint{eps.length === 1 ? '' : 's'}
                      </div>
                    </button>
                  );
                })
              )}

              {(aiState.providers.length > 0 || mcpState.servers.length > 0) && (
                <div className="card-quiet p-2.5 space-y-1 text-[11.5px]">
                  {aiState.providers.length > 0 && (
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1" style={{ color: 'var(--brand)' }}>
                        <Sparkles size={11} /> AI Providers
                      </span>
                      <span className="mono">{aiState.providers.length}</span>
                    </div>
                  )}
                  {mcpState.servers.length > 0 && (
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1" style={{ color: 'var(--info)' }}>
                        <Blocks size={11} /> MCP Servers
                      </span>
                      <span className="mono">{mcpState.servers.length}</span>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
