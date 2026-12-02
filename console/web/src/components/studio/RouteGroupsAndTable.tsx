import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  FolderGit2,
  GitBranch,
  GripVertical,
  Pencil,
  Plus,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  DiagnosticItem,
  PluginDescriptorDto,
  SecretMeta,
  slugify,
  TopologyResource,
  ValidateDraftResult,
} from '../../lib/api';
import { findAiRoute, findMcpRoute } from '../../lib/gateway';
import { evaluateFastPath, stripNullsFromValue } from '../../lib/hookMask';
import {
  Drawer,
  EmptyState,
  SegmentedTabs,
  TagPill,
  ToggleSwitch,
  useToast,
} from '../ui';
import { ConfirmModal, formatError, ProblemBanner, ProblemState } from '../ai/AiShared';
import { PluginAttachmentSpec, PluginChainBuilder } from './PluginChainBuilder';

type MatchKind = 'path_prefix' | 'path_exact' | 'path_template' | 'path_regex';

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asPluginArray(v: unknown): PluginAttachmentSpec[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item) => item && typeof item === 'object')
    .map((item) => {
      const o = item as Record<string, unknown>;
      return {
        name: String(o.name || ''),
        config: asObj(o.config),
      };
    })
    .filter((p) => p.name);
}

function describeRouteMatch(spec: Record<string, unknown>): {
  kind: 'Exact' | 'Prefix' | 'Template' | 'Regex' | 'Any';
  dot: 'ok' | 'info' | 'warn' | 'neutral';
  pattern: string;
} {
  if (spec.path_exact) return { kind: 'Exact', dot: 'ok', pattern: String(spec.path_exact) };
  if (spec.path_template) return { kind: 'Template', dot: 'info', pattern: String(spec.path_template) };
  if (spec.path_regex) return { kind: 'Regex', dot: 'warn', pattern: String(spec.path_regex) };
  if (spec.path_prefix) return { kind: 'Prefix', dot: 'neutral', pattern: String(spec.path_prefix) };
  return { kind: 'Any', dot: 'neutral', pattern: '/' };
}

export function RouteGroupsAndTable({
  orgSlug,
  clusterId,
  clusterSlug,
  resources,
  routes,
  routeGroups,
  upstreams,
  globalPlugins,
  validation,
  routesEtag,
  onUpdateRoutesEtag,
  schemas,
  schemasLoading,
  ensureSchemasLoaded,
  secrets,
  onSecretCreated,
  search,
  openNewRouteTrigger,
  editRouteSlugTrigger,
  editGroupSlugTrigger,
  onClearTriggers,
  onOpenImport,
  onChanged,
}: {
  orgSlug: string;
  clusterId: string;
  clusterSlug: string;
  resources: TopologyResource[];
  routes: TopologyResource[];
  routeGroups: TopologyResource[];
  upstreams: TopologyResource[];
  globalPlugins: TopologyResource[];
  validation: ValidateDraftResult | null;
  routesEtag: string | null;
  onUpdateRoutesEtag: (etag: string | null) => void;
  schemas: PluginDescriptorDto[];
  schemasLoading: boolean;
  ensureSchemasLoaded: () => Promise<void>;
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  search: string;
  openNewRouteTrigger: number;
  editRouteSlugTrigger: string | null;
  editGroupSlugTrigger: string | null;
  onClearTriggers: () => void;
  onOpenImport: () => void;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [groupsExpanded, setGroupsExpanded] = useState(routeGroups.length > 0);
  const [dragSlug, setDragSlug] = useState<string | null>(null);
  const [dragOverSlug, setDragOverSlug] = useState<string | null>(null);
  const [routeFormError, setRouteFormError] = useState<ProblemState | null>(null);
  const [groupFormError, setGroupFormError] = useState<ProblemState | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<
    { kind: 'route' | 'route-group'; resource: TopologyResource } | null
  >(null);
  const [deleting, setDeleting] = useState(false);

  React.useEffect(() => {
    if (routeGroups.length > 0) setGroupsExpanded(true);
  }, [routeGroups.length]);

  React.useEffect(() => {
    setRouteOpen(false);
    setEditingRoute(null);
    setGrpOpen(false);
    setEditingGrp(null);
    setRouteFormError(null);
    setGroupFormError(null);
    setConfirmDelete(null);
    setDragSlug(null);
    setDragOverSlug(null);
  }, [clusterSlug]);

  const aiRoute = useMemo(() => findAiRoute(resources), [resources]);
  const mcpRoute = useMemo(() => findMcpRoute(resources), [resources]);

  const schemaMap = useMemo(() => {
    const m = new Map<string, PluginDescriptorDto>();
    for (const s of schemas) m.set(s.name, s);
    return m;
  }, [schemas]);

  const globalPluginSpecs = useMemo(
    () =>
      globalPlugins.map((gp) => {
        const s = asObj(gp.spec);
        return { name: String(s.name || gp.slug), config: asObj(s.config) };
      }),
    [globalPlugins]
  );

  const sortedRoutes = useMemo(
    () => [...routes].sort((a, b) => a.sort_order - b.sort_order),
    [routes]
  );

  // Route Drawer State
  const [routeOpen, setRouteOpen] = useState(false);
  const [editingRoute, setEditingRoute] = useState<TopologyResource | null>(null);
  const [routeMode, setRouteMode] = useState<'form' | 'json'>('form');
  const [rSlug, setRSlug] = useState('');
  const [rGroup, setRGroup] = useState('');
  const [rMatchKind, setRMatchKind] = useState<MatchKind>('path_prefix');
  const [rPath, setRPath] = useState('/api');
  const [rUpstream, setRUpstream] = useState('');
  const [rHosts, setRHosts] = useState('');
  const [rMethods, setRMethods] = useState('GET, POST');
  const [rHeaders, setRHeaders] = useState<Array<{ key: string; value: string }>>([]);
  const [rStripPrefix, setRStripPrefix] = useState('');
  const [rMaxBodyBytes, setRMaxBodyBytes] = useState('');
  const [rMaxAttempts, setRMaxAttempts] = useState('');
  const [rTimeoutMs, setRTimeoutMs] = useState('30000');
  const [rIdleTimeoutMs, setRIdleTimeoutMs] = useState('');
  const [rAllowWs, setRAllowWs] = useState(false);
  const [rPlugins, setRPlugins] = useState<PluginAttachmentSpec[]>([]);
  const [rRawJson, setRRawJson] = useState('');

  // Route Group Drawer State
  const [grpOpen, setGrpOpen] = useState(false);
  const [editingGrp, setEditingGrp] = useState<TopologyResource | null>(null);
  const [gSlug, setGSlug] = useState('');
  const [gHosts, setGHosts] = useState('');
  const [gPrefix, setGPrefix] = useState('');
  const [gMethods, setGMethods] = useState('');
  const [gHeaders, setGHeaders] = useState<Array<{ key: string; value: string }>>([]);
  const [gUpstream, setGUpstream] = useState('');
  const [gStripPrefix, setGStripPrefix] = useState('');
  const [gMaxBodyBytes, setGMaxBodyBytes] = useState('');
  const [gMaxAttempts, setGMaxAttempts] = useState('');
  const [gTimeoutMs, setGTimeoutMs] = useState('');
  const [gIdleTimeoutMs, setGIdleTimeoutMs] = useState('');
  const [gAllowWs, setGAllowWs] = useState(false);
  const [gPlugins, setGPlugins] = useState<PluginAttachmentSpec[]>([]);

  const openNewRoute = () => {
    void ensureSchemasLoaded();
    setEditingRoute(null);
    setRouteMode('form');
    setRSlug('');
    setRGroup('');
    setRMatchKind('path_prefix');
    setRPath('/api');
    setRUpstream(upstreams[0]?.slug || '');
    setRHosts('');
    setRMethods('GET, POST');
    setRHeaders([]);
    setRStripPrefix('');
    setRMaxBodyBytes('');
    setRMaxAttempts('');
    setRTimeoutMs('30000');
    setRIdleTimeoutMs('');
    setRAllowWs(false);
    setRPlugins([]);
    setRRawJson(
      JSON.stringify(
        { id: 'api-route', path_prefix: '/api', upstream: upstreams[0]?.slug || 'backend', plugins: [] },
        null,
        2
      )
    );
    setRouteOpen(true);
  };

  const hydrateRouteForm = (slugVal: string, s: Record<string, unknown>) => {
    setRSlug(slugVal);
    setRGroup(typeof s.group === 'string' ? s.group : '');
    if (s.path_exact) {
      setRMatchKind('path_exact');
      setRPath(String(s.path_exact));
    } else if (s.path_template) {
      setRMatchKind('path_template');
      setRPath(String(s.path_template));
    } else if (s.path_regex) {
      setRMatchKind('path_regex');
      setRPath(String(s.path_regex));
    } else {
      setRMatchKind('path_prefix');
      setRPath(String(s.path_prefix || '/'));
    }
    setRUpstream(typeof s.upstream === 'string' ? s.upstream : '');
    setRHosts(Array.isArray(s.hosts) ? s.hosts.join(', ') : '');
    setRMethods(Array.isArray(s.methods) ? s.methods.join(', ') : '');
    const hdrObj = asObj(s.headers);
    setRHeaders(Object.entries(hdrObj).map(([key, value]) => ({ key, value: String(value) })));
    setRStripPrefix(typeof s.strip_prefix === 'string' ? s.strip_prefix : '');
    setRMaxBodyBytes(typeof s.max_body_bytes === 'number' ? String(s.max_body_bytes) : '');
    setRMaxAttempts(typeof s.max_attempts === 'number' ? String(s.max_attempts) : '');
    setRTimeoutMs(
      typeof s.response_headers_timeout_ms === 'number' ? String(s.response_headers_timeout_ms) : '30000'
    );
    setRIdleTimeoutMs(
      typeof s.idle_chunk_timeout_ms === 'number' ? String(s.idle_chunk_timeout_ms) : ''
    );
    setRAllowWs(Boolean(s.allow_websockets));
    setRPlugins(asPluginArray(s.plugins));
  };

  const openEditRoute = (r: TopologyResource) => {
    void ensureSchemasLoaded();
    const s = asObj(r.spec);
    setEditingRoute(r);
    setRouteMode('form');
    setRouteFormError(null);
    hydrateRouteForm(r.slug, s);
    setRRawJson(JSON.stringify(r.spec, null, 2));
    setRouteOpen(true);
  };

  const openNewGroup = () => {
    void ensureSchemasLoaded();
    setEditingGrp(null);
    setGroupFormError(null);
    setGSlug('');
    setGHosts('');
    setGPrefix('');
    setGMethods('');
    setGHeaders([]);
    setGUpstream('');
    setGStripPrefix('');
    setGMaxBodyBytes('');
    setGMaxAttempts('');
    setGTimeoutMs('');
    setGIdleTimeoutMs('');
    setGAllowWs(false);
    setGPlugins([]);
    setGrpOpen(true);
  };

  const openEditGroup = (g: TopologyResource) => {
    void ensureSchemasLoaded();
    const s = asObj(g.spec);
    setEditingGrp(g);
    setGSlug(g.slug);
    setGHosts(Array.isArray(s.hosts) ? s.hosts.join(', ') : '');
    setGPrefix(typeof s.path_prefix === 'string' ? s.path_prefix : '');
    setGMethods(Array.isArray(s.methods) ? s.methods.join(', ') : '');
    const hdrObj = asObj(s.headers);
    setGHeaders(Object.entries(hdrObj).map(([key, value]) => ({ key, value: String(value) })));
    setGUpstream(typeof s.upstream === 'string' ? s.upstream : '');
    setGStripPrefix(typeof s.strip_prefix === 'string' ? s.strip_prefix : '');
    setGMaxBodyBytes(typeof s.max_body_bytes === 'number' ? String(s.max_body_bytes) : '');
    setGMaxAttempts(typeof s.max_attempts === 'number' ? String(s.max_attempts) : '');
    setGTimeoutMs(
      typeof s.response_headers_timeout_ms === 'number' ? String(s.response_headers_timeout_ms) : ''
    );
    setGIdleTimeoutMs(
      typeof s.idle_chunk_timeout_ms === 'number' ? String(s.idle_chunk_timeout_ms) : ''
    );
    setGAllowWs(Boolean(s.allow_websockets));
    setGPlugins(asPluginArray(s.plugins));
    setGrpOpen(true);
  };

  React.useEffect(() => {
    if (openNewRouteTrigger > 0) {
      openNewRoute();
      onClearTriggers();
    }
  }, [openNewRouteTrigger]);

  React.useEffect(() => {
    if (editRouteSlugTrigger) {
      const hit = routes.find((r) => r.slug === editRouteSlugTrigger);
      if (hit) openEditRoute(hit);
      onClearTriggers();
    }
  }, [editRouteSlugTrigger, routes]);

  React.useEffect(() => {
    if (editGroupSlugTrigger) {
      const hit = routeGroups.find((g) => g.slug === editGroupSlugTrigger);
      if (hit) openEditGroup(hit);
      onClearTriggers();
    }
  }, [editGroupSlugTrigger, routeGroups]);

  const buildRouteSpecFromForm = (cleanSlug: string): Record<string, unknown> => {
    const prev: Record<string, unknown> = editingRoute ? { ...asObj(editingRoute.spec) } : {};
    delete prev.path_prefix;
    delete prev.path_exact;
    delete prev.path_template;
    delete prev.path_regex;
    delete prev.group;
    delete prev.upstream;
    delete prev.hosts;
    delete prev.methods;
    delete prev.headers;
    delete prev.strip_prefix;
    delete prev.max_body_bytes;
    delete prev.max_attempts;
    delete prev.response_headers_timeout_ms;
    delete prev.idle_chunk_timeout_ms;
    delete prev.allow_websockets;

    const spec: Record<string, unknown> = {
      ...prev,
      id: cleanSlug,
      [rMatchKind]: rPath.trim(),
      plugins: rPlugins.map((p) => ({
        ...p,
        config: (stripNullsFromValue(p.config) as Record<string, unknown> | undefined) ?? {},
      })),
    };
    if (rGroup.trim()) spec.group = rGroup.trim();
    if (rUpstream.trim()) spec.upstream = rUpstream.trim();
    const hosts = rHosts.split(',').map((h) => h.trim()).filter(Boolean);
    if (hosts.length > 0) spec.hosts = hosts;
    const methods = rMethods.split(',').map((m) => m.trim().toUpperCase()).filter(Boolean);
    if (methods.length > 0) spec.methods = methods;
    const headersObj: Record<string, string> = {};
    for (const row of rHeaders) {
      if (row.key.trim()) headersObj[row.key.trim()] = row.value;
    }
    if (Object.keys(headersObj).length > 0) spec.headers = headersObj;
    if (rStripPrefix.trim()) spec.strip_prefix = rStripPrefix.trim();
    if (Number(rMaxBodyBytes) > 0) spec.max_body_bytes = Number(rMaxBodyBytes);
    if (Number(rMaxAttempts) > 0) spec.max_attempts = Number(rMaxAttempts);
    if (Number(rTimeoutMs) > 0) spec.response_headers_timeout_ms = Number(rTimeoutMs);
    if (Number(rIdleTimeoutMs) > 0) spec.idle_chunk_timeout_ms = Number(rIdleTimeoutMs);
    if (rAllowWs) spec.allow_websockets = true;
    return spec;
  };

  const handleSaveRoute = async (e: React.FormEvent) => {
    e.preventDefault();
    setRouteFormError(null);
    const cleanSlug = editingRoute ? editingRoute.slug : slugify(rSlug);
    if (!cleanSlug) {
      setRouteFormError({ message: 'Route ID is required (lowercase letters, digits, hyphens).' });
      return;
    }
    let spec: Record<string, unknown>;
    if (routeMode === 'json') {
      try {
        const parsed = JSON.parse(rRawJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setRouteFormError({ message: 'Route JSON must be a top-level object.' });
          return;
        }
        spec = parsed as Record<string, unknown>;
      } catch (err) {
        setRouteFormError({
          message: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
        });
        return;
      }
    } else {
      if (!rPath.trim()) {
        setRouteFormError({ message: 'Route match path / pattern is required.' });
        return;
      }
      spec = buildRouteSpecFromForm(cleanSlug);
    }

    setBusy(true);
    try {
      await api.upsertTypedResource(clusterSlug, 'routes', cleanSlug, spec, {
        etag: editingRoute?.etag,
      });
      toast.push(`Saved route "${cleanSlug}" to draft`);
      setRouteOpen(false);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setRouteFormError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setGroupFormError(null);
    const cleanSlug = editingGrp ? editingGrp.slug : slugify(gSlug);
    if (!cleanSlug) {
      setGroupFormError({ message: 'Group ID is required (lowercase letters, digits, hyphens).' });
      return;
    }
    setBusy(true);
    try {
      const spec: Record<string, unknown> = {
        id: cleanSlug,
        plugins: gPlugins.map((p) => ({
          ...p,
          config: (stripNullsFromValue(p.config) as Record<string, unknown> | undefined) ?? {},
        })),
      };
      const hosts = gHosts.split(',').map((h) => h.trim()).filter(Boolean);
      if (hosts.length > 0) spec.hosts = hosts;
      if (gPrefix.trim()) spec.path_prefix = gPrefix.trim();
      const methods = gMethods.split(',').map((m) => m.trim().toUpperCase()).filter(Boolean);
      if (methods.length > 0) spec.methods = methods;
      const headersObj: Record<string, string> = {};
      for (const row of gHeaders) {
        if (row.key.trim()) headersObj[row.key.trim()] = row.value;
      }
      if (Object.keys(headersObj).length > 0) spec.headers = headersObj;
      if (gUpstream.trim()) spec.upstream = gUpstream.trim();
      if (gStripPrefix.trim()) spec.strip_prefix = gStripPrefix.trim();
      if (Number(gMaxBodyBytes) > 0) spec.max_body_bytes = Number(gMaxBodyBytes);
      if (Number(gMaxAttempts) > 0) spec.max_attempts = Number(gMaxAttempts);
      if (Number(gTimeoutMs) > 0) spec.response_headers_timeout_ms = Number(gTimeoutMs);
      if (Number(gIdleTimeoutMs) > 0) spec.idle_chunk_timeout_ms = Number(gIdleTimeoutMs);
      if (gAllowWs) spec.allow_websockets = true;

      await api.upsertTypedResource(clusterSlug, 'route-groups', cleanSlug, spec, {
        etag: editingGrp?.etag,
      });
      toast.push(`Saved route group "${cleanSlug}" to draft`);
      setGrpOpen(false);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setGroupFormError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const commitOrder = async (nextSlugs: string[]) => {
    setBusy(true);
    try {
      const res = await api.reorderRoutes(clusterSlug, nextSlugs, routesEtag ?? undefined);
      onUpdateRoutesEtag(res.etag);
      toast.push('Route evaluation order updated');
      await onChanged();
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleMoveRoute = async (slug: string, delta: -1 | 1) => {
    const order = sortedRoutes.map((r) => r.slug);
    const idx = order.indexOf(slug);
    const target = idx + delta;
    if (idx === -1 || target < 0 || target >= order.length) return;
    [order[idx], order[target]] = [order[target], order[idx]];
    await commitOrder(order);
  };

  const handleDropRoute = async (targetSlug: string) => {
    if (!dragSlug || dragSlug === targetSlug) {
      setDragSlug(null);
      setDragOverSlug(null);
      return;
    }
    const order = sortedRoutes.map((r) => r.slug);
    const fromIdx = order.indexOf(dragSlug);
    const toIdx = order.indexOf(targetSlug);
    setDragSlug(null);
    setDragOverSlug(null);
    if (fromIdx === -1 || toIdx === -1) return;
    const [moved] = order.splice(fromIdx, 1);
    order.splice(toIdx, 0, moved);
    await commitOrder(order);
  };

  const handleDeleteRoute = (r: TopologyResource) => {
    setConfirmDelete({ kind: 'route', resource: r });
  };

  const handleDeleteGroup = (g: TopologyResource) => {
    setConfirmDelete({ kind: 'route-group', resource: g });
  };

  const handleConfirmDelete = async () => {
    if (!confirmDelete || deleting) return;
    setDeleting(true);
    try {
      const apiKind = confirmDelete.kind === 'route' ? 'routes' : 'route-groups';
      await api.deleteTypedResource(
        clusterSlug,
        apiKind,
        confirmDelete.resource.slug,
        confirmDelete.resource.etag
      );
      toast.push(
        confirmDelete.kind === 'route'
          ? `Deleted "${confirmDelete.resource.slug}"`
          : `Deleted route group "${confirmDelete.resource.slug}"`
      );
      setConfirmDelete(null);
      await onChanged();
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setDeleting(false);
    }
  };

  const diagnosticsBySubject = useMemo(() => {
    const m = new Map<string, DiagnosticItem[]>();
    for (const d of validation?.diagnostics || []) {
      if (!d.subject) continue;
      const list = m.get(d.subject) || [];
      list.push(d);
      m.set(d.subject, list);
    }
    return m;
  }, [validation]);

  const selectedRouteGroupPlugins = useMemo(() => {
    if (!rGroup) return [];
    const grp = routeGroups.find((g) => g.slug === rGroup);
    return grp ? asPluginArray(asObj(grp.spec).plugins) : [];
  }, [rGroup, routeGroups]);

  const q = search.trim().toLowerCase();
  const isFiltered = q.length > 0;
  const filteredRoutes = sortedRoutes.filter(
    (r) => !q || r.slug.toLowerCase().includes(q) || JSON.stringify(r.spec).toLowerCase().includes(q)
  );

  return (
    <div>
      {/* Route Groups Section */}
      <div style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div className="px-6 py-2.5 flex flex-wrap items-center justify-between gap-2" style={{ background: 'var(--surface-subtle)' }}>
          <button
            type="button"
            className="flex items-center gap-2 bg-transparent border-0 cursor-pointer p-0 text-[12.5px] font-semibold"
            style={{ color: 'var(--ink-secondary)' }}
            onClick={() => setGroupsExpanded((v) => !v)}
          >
            {groupsExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            <FolderGit2 size={14} style={{ color: 'var(--brand)' }} />
            <span>Route Groups ({routeGroups.length})</span>
          </button>
          <button type="button" className="btn btn-sm" onClick={openNewGroup}>
            <Plus size={12} />
            <span>New Group</span>
          </button>
        </div>

        {groupsExpanded && (
          <div>
            {routeGroups.length === 0 ? (
              <div className="px-6 py-3 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                No route groups configured. Group shared hosts, headers, timeouts, and plugins across multiple routes.
              </div>
            ) : (
              routeGroups.map((g) => {
                const s = asObj(g.spec);
                const diags = diagnosticsBySubject.get(g.slug) || [];
                const grpPlugins = asPluginArray(s.plugins);
                return (
                  <div
                    key={g.id}
                    className="row-item row-item-clickable flex-wrap"
                    onClick={() => openEditGroup(g)}
                  >
                    <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                      <TagPill mono dot="info">group</TagPill>
                      <span className="mono text-[13px] font-semibold">{g.slug}</span>
                      {typeof s.path_prefix === 'string' && (
                        <TagPill mono>{s.path_prefix}</TagPill>
                      )}
                      {typeof s.upstream === 'string' && (
                        <span className="mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                          → {s.upstream}
                        </span>
                      )}
                      <TagPill mono>{grpPlugins.length} plugins</TagPill>
                      {diags.map((d, idx) => (
                        <TagPill key={idx} dot={d.severity === 'error' ? 'danger' : 'warn'} mono>
                          {d.rule}
                        </TagPill>
                      ))}
                    </div>
                    <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                      <button type="button" className="btn btn-sm" onClick={() => openEditGroup(g)}>
                        Edit
                      </button>
                      <button
                        type="button"
                        className="btn-ghost p-1.5"
                        style={{ color: 'var(--ink-muted)' }}
                        onClick={() => handleDeleteGroup(g)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>

      {/* Ordered Route Table */}
      {filteredRoutes.length === 0 ? (
        <EmptyState
          icon={<GitBranch size={17} />}
          title={routes.length === 0 ? 'No HTTP routes configured' : 'No matching HTTP routes'}
          description={
            routes.length === 0
              ? 'Define Prefix, Exact, Path Template (/orders/{id}), or Regex routes forwarding traffic to any upstream pool using "New route" above, or import an existing shunt.toml.'
              : 'No HTTP route matches your search query.'
          }
          action={
            routes.length === 0 ? (
              <button type="button" className="btn" onClick={onOpenImport}>
                <Upload size={14} />
                <span>Import shunt.toml</span>
              </button>
            ) : undefined
          }
        />
      ) : (
        <div>
          {filteredRoutes.map((r, idx) => {
            const s = asObj(r.spec);
            const m = describeRouteMatch(s);
            const routePlugins = asPluginArray(s.plugins);
            const grpRes = typeof s.group === 'string' ? routeGroups.find((g) => g.slug === s.group) : undefined;
            const grpSpec = grpRes ? asObj(grpRes.spec) : {};
            const effectiveUpstream =
              typeof s.upstream === 'string' && s.upstream
                ? s.upstream
                : typeof grpSpec.upstream === 'string'
                  ? grpSpec.upstream
                  : '';

            const combinedPlugins = [
              ...globalPluginSpecs,
              ...asPluginArray(grpSpec.plugins),
              ...routePlugins,
            ];
            const hookFlags = Array.from(
              new Set(combinedPlugins.flatMap((p) => schemaMap.get(p.name)?.hook_mask || []))
            );
            const fp = evaluateFastPath(
              hookFlags,
              combinedPlugins.map((p) => ({
                name: p.name,
                fast_path_sync: schemaMap.get(p.name)?.fast_path_sync,
              }))
            );

            const diags = diagnosticsBySubject.get(r.slug) || [];
            const hasErr = diags.some((d) => d.severity === 'error');
            const hasWarn = diags.some((d) => d.severity === 'warning');
            const isAi = r.id === aiRoute?.id;
            const isMcp = r.id === mcpRoute?.id;

            return (
              <div
                key={r.id}
                draggable={!isFiltered && !busy}
                onDragStart={() => setDragSlug(r.slug)}
                onDragOver={(e) => {
                  if (isFiltered) return;
                  e.preventDefault();
                  setDragOverSlug(r.slug);
                }}
                onDragLeave={() => {
                  if (dragOverSlug === r.slug) setDragOverSlug(null);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  void handleDropRoute(r.slug);
                }}
                className="row-item row-item-clickable flex-wrap"
                style={{
                  borderTop: dragOverSlug === r.slug ? '2px solid var(--brand)' : undefined,
                }}
                onClick={() => openEditRoute(r)}
              >
                <div className="flex flex-col gap-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                    <span
                      className="cursor-grab shrink-0 flex items-center"
                      style={{ color: 'var(--ink-muted)' }}
                      title={isFiltered ? 'Clear search to drag-reorder' : 'Drag to reorder'}
                    >
                      <GripVertical size={14} />
                    </span>
                    <span className="mono text-[11.5px] font-semibold tabular" style={{ color: 'var(--ink-muted)' }}>
                      #{idx + 1}
                    </span>
                    <span
                      className={`mono text-[13px] font-semibold shrink-0 ${
                        hasErr ? 'diagnostic-squiggle-error' : hasWarn ? 'diagnostic-squiggle-warn' : ''
                      }`}
                    >
                      {r.slug}
                    </span>
                    {typeof s.group === 'string' && s.group && (
                      <TagPill mono dot="info">@{s.group}</TagPill>
                    )}
                    <TagPill mono dot={isAi ? 'brand' : isMcp ? 'info' : m.dot}>
                      {m.kind} {m.pattern}
                    </TagPill>
                    {effectiveUpstream && (
                      <span className="mono text-[12.5px] truncate" style={{ color: 'var(--ink-muted)' }}>
                        → {effectiveUpstream}
                      </span>
                    )}
                    {isAi && <TagPill brand>AI Gateway</TagPill>}
                    {isMcp && <TagPill dot="info">MCP Gateway</TagPill>}
                    <TagPill dot={fp.eligible ? 'ok' : 'warn'} mono>
                      <Zap size={10} />
                      <span>{fp.label}</span>
                    </TagPill>
                    {routePlugins.length > 0 && (
                      <TagPill mono>
                        {routePlugins.length} plugin{routePlugins.length === 1 ? '' : 's'}
                      </TagPill>
                    )}
                  </div>

                  {diags.length > 0 && (
                    <div className="pl-6 flex flex-col gap-1">
                      {diags.map((d, dIdx) => (
                        <div
                          key={dIdx}
                          className="flex flex-wrap items-center gap-1.5 text-[12px]"
                          style={{ color: d.severity === 'error' ? 'var(--danger)' : 'var(--warn)' }}
                        >
                          <AlertTriangle size={12} className="shrink-0" />
                          <span className="mono font-semibold">{d.rule}</span>
                          <span style={{ color: 'var(--ink-secondary)' }}>{d.message}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div
                  className="flex flex-wrap items-center gap-1.5 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  <button
                    type="button"
                    className="btn btn-sm px-1.5"
                    aria-label="Move up"
                    title={isFiltered ? 'Clear search to reorder' : 'Move up'}
                    disabled={isFiltered || busy || idx === 0}
                    onClick={() => handleMoveRoute(r.slug, -1)}
                  >
                    <ArrowUp size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm px-1.5"
                    aria-label="Move down"
                    title={isFiltered ? 'Clear search to reorder' : 'Move down'}
                    disabled={isFiltered || busy || idx === sortedRoutes.length - 1}
                    onClick={() => handleMoveRoute(r.slug, 1)}
                  >
                    <ArrowDown size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => openEditRoute(r)}
                  >
                    <Pencil size={12} />
                    <span>Edit</span>
                  </button>
                  <button
                    type="button"
                    className="btn-ghost p-1.5"
                    style={{ color: 'var(--ink-muted)' }}
                    aria-label={`Delete ${r.slug}`}
                    onClick={() => handleDeleteRoute(r)}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* ROUTE EDITOR DRAWER */}
      <Drawer
        open={routeOpen}
        onClose={() => setRouteOpen(false)}
        title={editingRoute ? `Edit Route · ${editingRoute.slug}` : 'New HTTP Route'}
        subtitle="Configure matching criteria, timeouts, and schema-validated plugin chains."
        widthClass="max-w-2xl"
      >
        <form noValidate onSubmit={handleSaveRoute} className="space-y-4">
          {routeFormError && (
            <ProblemBanner problem={routeFormError} onDismiss={() => setRouteFormError(null)} />
          )}
          <div className="flex items-center justify-between">
            <span className="text-[12.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Editor mode
            </span>
            <SegmentedTabs
              value={routeMode}
              onChange={(nextMode) => {
                setRouteFormError(null);
                if (nextMode === 'json' && routeMode === 'form') {
                  const cleanSlug = editingRoute ? editingRoute.slug : slugify(rSlug) || 'api-route';
                  setRRawJson(JSON.stringify(buildRouteSpecFromForm(cleanSlug), null, 2));
                  setRouteMode('json');
                } else if (nextMode === 'form' && routeMode === 'json') {
                  try {
                    const parsed = JSON.parse(rRawJson);
                    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                      setRouteFormError({ message: 'Fix Raw JSON (must be an object) before switching to Visual Form.' });
                      return;
                    }
                    const s = parsed as Record<string, unknown>;
                    const nextSlug = editingRoute ? editingRoute.slug : slugify(String(s.id || rSlug || ''));
                    hydrateRouteForm(nextSlug, s);
                    setRouteMode('form');
                  } catch (err) {
                    setRouteFormError({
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

          {routeMode === 'form' ? (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[12.5px] font-medium mb-1">Route ID</label>
                  <input
                    className="input-base mono"
                    value={rSlug}
                    disabled={Boolean(editingRoute)}
                    onChange={(e) => setRSlug(slugify(e.target.value))}
                    placeholder="orders-api"
                    required
                  />
                </div>
                <div>
                  <label className="block text-[12.5px] font-medium mb-1">Route Group (optional)</label>
                  <select
                    className="input-base mono text-[13px]"
                    value={rGroup}
                    onChange={(e) => setRGroup(e.target.value)}
                  >
                    <option value="">None (ungrouped)</option>
                    {routeGroups.map((g) => (
                      <option key={g.id} value={g.slug}>
                        {g.slug}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[12.5px] font-medium mb-1">Target Upstream</label>
                  <select
                    className="input-base mono text-[13px]"
                    value={rUpstream}
                    onChange={(e) => setRUpstream(e.target.value)}
                    required={!rGroup}
                  >
                    <option value="">{rGroup ? 'Inherit from group…' : 'Select upstream…'}</option>
                    {upstreams.map((u) => (
                      <option key={u.id} value={u.slug}>
                        {u.slug}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[12.5px] font-medium mb-1">Match Type</label>
                  <select
                    className="input-base text-[13px]"
                    value={rMatchKind}
                    onChange={(e) => setRMatchKind(e.target.value as MatchKind)}
                  >
                    <option value="path_prefix">Prefix</option>
                    <option value="path_exact">Exact</option>
                    <option value="path_template">Path Template</option>
                    <option value="path_regex">Regex</option>
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-[12.5px] font-medium mb-1">Path Pattern</label>
                  <input
                    className="input-base mono"
                    value={rPath}
                    onChange={(e) => setRPath(e.target.value)}
                    placeholder="/api"
                    required
                  />
                  {rMatchKind === 'path_template' && (
                    <div className="text-[11px] mt-1" style={{ color: 'var(--ink-muted)' }}>
                      Supports named parameters, e.g. <span className="mono">/api/orders/{'{order_id}'}</span>
                    </div>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12.5px] font-medium mb-1">Hosts (comma-separated)</label>
                  <input
                    className="input-base mono text-[13px]"
                    value={rHosts}
                    onChange={(e) => setRHosts(e.target.value)}
                    placeholder="api.example.com"
                  />
                </div>
                <div>
                  <label className="block text-[12.5px] font-medium mb-1">HTTP Methods (blank = all)</label>
                  <input
                    className="input-base mono text-[13px]"
                    value={rMethods}
                    onChange={(e) => setRMethods(e.target.value)}
                    placeholder="GET, POST"
                  />
                </div>
              </div>

              {/* Match Headers */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-[12px] font-medium">Match Headers</label>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setRHeaders((prev) => [...prev, { key: '', value: '' }])}
                  >
                    <Plus size={12} />
                    <span>Add Header</span>
                  </button>
                </div>
                {rHeaders.map((h, i) => (
                  <div key={i} className="flex items-center gap-2">
                    <input
                      className="input-base mono text-[12px]"
                      placeholder="x-env"
                      value={h.key}
                      onChange={(e) =>
                        setRHeaders((prev) =>
                          prev.map((x, idx) => (idx === i ? { ...x, key: e.target.value } : x))
                        )
                      }
                    />
                    <input
                      className="input-base mono text-[12px]"
                      placeholder="canary"
                      value={h.value}
                      onChange={(e) =>
                        setRHeaders((prev) =>
                          prev.map((x, idx) => (idx === i ? { ...x, value: e.target.value } : x))
                        )
                      }
                    />
                    <button
                      type="button"
                      className="btn-ghost p-1"
                      onClick={() => setRHeaders((prev) => prev.filter((_, idx) => idx !== i))}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>

              {/* Timeouts & Advanced Limits */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div>
                  <label className="block text-[11.5px] font-medium mb-1">Strip Prefix</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={rStripPrefix}
                    onChange={(e) => setRStripPrefix(e.target.value)}
                    placeholder="/v1"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] font-medium mb-1">Resp Timeout (ms)</label>
                  <input
                    type="number"
                    className="input-base mono text-[12.5px]"
                    value={rTimeoutMs}
                    onChange={(e) => setRTimeoutMs(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] font-medium mb-1">Idle Chunk (ms)</label>
                  <input
                    type="number"
                    className="input-base mono text-[12.5px]"
                    value={rIdleTimeoutMs}
                    onChange={(e) => setRIdleTimeoutMs(e.target.value)}
                    placeholder="30000"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] font-medium mb-1">Max Body (bytes)</label>
                  <input
                    type="number"
                    className="input-base mono text-[12.5px]"
                    value={rMaxBodyBytes}
                    onChange={(e) => setRMaxBodyBytes(e.target.value)}
                    placeholder="1048576"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="w-40">
                  <label className="block text-[11.5px] font-medium mb-1">Max Attempts</label>
                  <input
                    type="number"
                    className="input-base mono text-[12.5px]"
                    value={rMaxAttempts}
                    onChange={(e) => setRMaxAttempts(e.target.value)}
                    placeholder="1"
                  />
                </div>
                <div className="flex items-center gap-2 pt-4">
                  <ToggleSwitch checked={rAllowWs} label="Allow WebSockets" onChange={setRAllowWs} />
                  <span className="text-[12.5px]">Allow WebSockets</span>
                </div>
              </div>

              {/* Schema-Driven Plugin Chain Builder */}
              <div className="pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
                <PluginChainBuilder
                  orgSlug={orgSlug}
                  clusterId={clusterId}
                  secrets={secrets}
                  onSecretCreated={onSecretCreated}
                  schemas={schemas}
                  schemasLoading={schemasLoading}
                  globalPlugins={globalPluginSpecs}
                  groupPlugins={selectedRouteGroupPlugins}
                  plugins={rPlugins}
                  onChange={setRPlugins}
                />
              </div>
            </div>
          ) : (
            <textarea
              className="input-base mono text-[12.5px] min-h-[360px]"
              value={rRawJson}
              onChange={(e) => setRRawJson(e.target.value)}
              spellCheck={false}
            />
          )}

          <div className="flex justify-end gap-2.5 pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
            <button type="button" className="btn" onClick={() => setRouteOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : 'Save Route'}
            </button>
          </div>
        </form>
      </Drawer>

      {/* ROUTE GROUP EDITOR DRAWER */}
      <Drawer
        open={grpOpen}
        onClose={() => setGrpOpen(false)}
        title={editingGrp ? `Edit Route Group · ${editingGrp.slug}` : 'New Route Group'}
        subtitle="Shared hosts, path prefix, upstream, timeouts, and middleware inherited by member routes."
        widthClass="max-w-2xl"
      >
        <form noValidate onSubmit={handleSaveGroup} className="space-y-4">
          {groupFormError && (
            <ProblemBanner problem={groupFormError} onDismiss={() => setGroupFormError(null)} />
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Group ID</label>
              <input
                className="input-base mono"
                value={gSlug}
                disabled={Boolean(editingGrp)}
                onChange={(e) => setGSlug(slugify(e.target.value))}
                placeholder="api_v2"
                required
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Default Upstream</label>
              <select
                className="input-base mono text-[13px]"
                value={gUpstream}
                onChange={(e) => setGUpstream(e.target.value)}
              >
                <option value="">None (per-route)</option>
                {upstreams.map((u) => (
                  <option key={u.id} value={u.slug}>
                    {u.slug}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">Path Prefix</label>
              <input
                className="input-base mono text-[12.5px]"
                value={gPrefix}
                onChange={(e) => setGPrefix(e.target.value)}
                placeholder="/v2"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Hosts</label>
              <input
                className="input-base mono text-[12.5px]"
                value={gHosts}
                onChange={(e) => setGHosts(e.target.value)}
                placeholder="api.example.com"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Methods</label>
              <input
                className="input-base mono text-[12.5px]"
                value={gMethods}
                onChange={(e) => setGMethods(e.target.value)}
                placeholder="GET, POST"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-[12px] font-medium">Group Headers</label>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setGHeaders((prev) => [...prev, { key: '', value: '' }])}
              >
                <Plus size={12} />
                <span>Add Header</span>
              </button>
            </div>
            {gHeaders.map((h, i) => (
              <div key={i} className="flex items-center gap-2">
                <input
                  className="input-base mono text-[12px]"
                  placeholder="x-group"
                  value={h.key}
                  onChange={(e) =>
                    setGHeaders((prev) =>
                      prev.map((x, idx) => (idx === i ? { ...x, key: e.target.value } : x))
                    )
                  }
                />
                <input
                  className="input-base mono text-[12px]"
                  placeholder="v2"
                  value={h.value}
                  onChange={(e) =>
                    setGHeaders((prev) =>
                      prev.map((x, idx) => (idx === i ? { ...x, value: e.target.value } : x))
                    )
                  }
                />
                <button
                  type="button"
                  className="btn-ghost p-1"
                  onClick={() => setGHeaders((prev) => prev.filter((_, idx) => idx !== i))}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div>
              <label className="block text-[11.5px] font-medium mb-1">Strip Prefix</label>
              <input
                className="input-base mono text-[12px]"
                value={gStripPrefix}
                onChange={(e) => setGStripPrefix(e.target.value)}
              />
            </div>
            <div>
              <label className="block text-[11.5px] font-medium mb-1">Resp Timeout (ms)</label>
              <input
                type="number"
                className="input-base mono text-[12px]"
                value={gTimeoutMs}
                onChange={(e) => setGTimeoutMs(e.target.value)}
              />
            </div>
            <div>
              <label className="block text-[11.5px] font-medium mb-1">Idle Chunk (ms)</label>
              <input
                type="number"
                className="input-base mono text-[12px]"
                value={gIdleTimeoutMs}
                onChange={(e) => setGIdleTimeoutMs(e.target.value)}
              />
            </div>
            <div>
              <label className="block text-[11.5px] font-medium mb-1">Max Body (bytes)</label>
              <input
                type="number"
                className="input-base mono text-[12px]"
                value={gMaxBodyBytes}
                onChange={(e) => setGMaxBodyBytes(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="w-40">
              <label className="block text-[11.5px] font-medium mb-1">Max Attempts</label>
              <input
                type="number"
                className="input-base mono text-[12px]"
                value={gMaxAttempts}
                onChange={(e) => setGMaxAttempts(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2 pt-4">
              <ToggleSwitch checked={gAllowWs} label="Allow WebSockets" onChange={setGAllowWs} />
              <span className="text-[12.5px]">Allow WebSockets</span>
            </div>
          </div>

          <div className="pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
            <PluginChainBuilder
              orgSlug={orgSlug}
              clusterId={clusterId}
              secrets={secrets}
              onSecretCreated={onSecretCreated}
              schemas={schemas}
              schemasLoading={schemasLoading}
              globalPlugins={globalPluginSpecs}
              plugins={gPlugins}
              onChange={setGPlugins}
            />
          </div>

          <div className="flex justify-end gap-2.5 pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
            <button type="button" className="btn" onClick={() => setGrpOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : 'Save Route Group'}
            </button>
          </div>
        </form>
      </Drawer>

      <ConfirmModal
        open={Boolean(confirmDelete)}
        title={
          confirmDelete?.kind === 'route'
            ? `Delete route "${confirmDelete.resource.slug}"?`
            : `Delete route group "${confirmDelete?.resource.slug || ''}"?`
        }
        message={
          confirmDelete?.kind === 'route'
            ? 'This removes the route from your cluster draft.'
            : 'This removes the route group from your cluster draft. Member routes referencing it will need updating.'
        }
        confirmLabel={confirmDelete?.kind === 'route' ? 'Delete route' : 'Delete group'}
        danger
        busy={deleting}
        onConfirm={handleConfirmDelete}
        onClose={() => !deleting && setConfirmDelete(null)}
      />
    </div>
  );
}
