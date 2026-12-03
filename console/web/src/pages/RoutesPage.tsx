import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Plus, RefreshCw, Upload } from 'lucide-react';
import {
  api,
  Cluster,
  NodeRecord,
  Organization,
  PluginDescriptorDto,
  SecretMeta,
  TopologyResource,
  TopologyRevision,
  ValidateDraftResult,
} from '../lib/api';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import {
  SearchField,
  SegmentedTabs,
  StatusIndicator,
} from '../components/ui';
import { formatError, ProblemBanner, ProblemState } from '../components/ai/AiShared';
import { TopologyCanvas } from '../components/studio/TopologyCanvas';
import { ListenersTlsManager } from '../components/studio/ListenersTlsManager';
import { UpstreamsStudio } from '../components/studio/UpstreamsStudio';
import { RouteGroupsAndTable } from '../components/studio/RouteGroupsAndTable';
import { TomlDiffAndImport } from '../components/studio/TomlDiffAndImport';
import { RouteSimulatorPanel } from '../components/studio/RouteSimulatorPanel';

type StudioTab = 'routes' | 'upstreams' | 'listeners' | 'topology' | 'simulator' | 'toml';

export function RoutesPage({
  org,
  cluster,
  headerCtx,
  resources,
  validation,
  revisions,
  revisionsReady = true,
  onChanged,
}: {
  org: Organization;
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  resources: TopologyResource[];
  validation: ValidateDraftResult | null;
  revisions: TopologyRevision[];
  revisionsReady?: boolean;
  onChanged: () => Promise<void>;
}) {
  const [tab, setTab] = useState<StudioTab>('routes');
  const [search, setSearch] = useState('');

  // Shared Studio state
  const [schemas, setSchemas] = useState<PluginDescriptorDto[]>([]);
  const [schemasLoaded, setSchemasLoaded] = useState(false);
  const [schemasLoading, setSchemasLoading] = useState(false);
  const [secrets, setSecrets] = useState<SecretMeta[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [routesEtag, setRoutesEtag] = useState<string | null>(null);
  const [latencyHistory, setLatencyHistory] = useState<Record<string, number[]>>({});

  // Cross-tab triggers
  const [newRouteTrigger, setNewRouteTrigger] = useState(0);
  const [newUpstreamTrigger, setNewUpstreamTrigger] = useState(0);
  const [editRouteSlug, setEditRouteSlug] = useState<string | null>(null);
  const [editGroupSlug, setEditGroupSlug] = useState<string | null>(null);
  const [editUpstreamSlug, setEditUpstreamSlug] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [loadErrors, setLoadErrors] = useState<Record<string, ProblemState>>({});

  const scopeReqRef = useRef(0);
  const activeClusterRef = useRef(cluster.slug);
  activeClusterRef.current = cluster.slug;
  const activeOrgRef = useRef(org.slug);
  activeOrgRef.current = org.slug;

  const setSectionError = useCallback((key: string, err: unknown | null) => {
    setLoadErrors((prev) => {
      if (err === null) {
        if (!(key in prev)) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      }
      return { ...prev, [key]: formatError(err) };
    });
  }, []);

  useEffect(() => {
    scopeReqRef.current += 1;
    setSearch('');
    setSecrets([]);
    setNodes([]);
    setRoutesEtag(null);
    setLatencyHistory({});
    setNewRouteTrigger(0);
    setNewUpstreamTrigger(0);
    setEditRouteSlug(null);
    setEditGroupSlug(null);
    setEditUpstreamSlug(null);
    setImportOpen(false);
    setLoadErrors({});
  }, [org.slug, cluster.slug]);

  const routes = useMemo(() => resources.filter((r) => r.kind === 'route'), [resources]);
  const routeGroups = useMemo(() => resources.filter((r) => r.kind === 'route_group'), [resources]);
  const upstreams = useMemo(() => resources.filter((r) => r.kind === 'upstream'), [resources]);
  const globalPlugins = useMemo(
    () => resources.filter((r) => r.kind === 'global_plugin'),
    [resources]
  );

  const loadSecrets = useCallback(async () => {
    const scopeId = scopeReqRef.current;
    const targetOrg = org.slug;
    try {
      const list = await api.listSecrets(targetOrg);
      if (scopeId !== scopeReqRef.current || activeOrgRef.current !== targetOrg) return;
      setSecrets(list);
      setSectionError('secrets', null);
    } catch (err) {
      if (scopeId !== scopeReqRef.current || activeOrgRef.current !== targetOrg) return;
      setSecrets([]);
      setSectionError('secrets', err);
    }
  }, [org.slug, setSectionError]);

  const loadRoutesEtag = useCallback(async () => {
    const scopeId = scopeReqRef.current;
    const targetSlug = cluster.slug;
    try {
      const res = await api.listRoutesWithEtag(targetSlug);
      if (scopeId !== scopeReqRef.current || activeClusterRef.current !== targetSlug) return;
      setRoutesEtag(res.etag);
      setSectionError('routes ETag', null);
    } catch (err) {
      if (scopeId !== scopeReqRef.current || activeClusterRef.current !== targetSlug) return;
      setRoutesEtag(null);
      setSectionError('routes ETag', err);
    }
  }, [cluster.slug, setSectionError]);

  const loadNodes = useCallback(async () => {
    const scopeId = scopeReqRef.current;
    const targetSlug = cluster.slug;
    try {
      const list = await api.listNodes(targetSlug);
      if (scopeId !== scopeReqRef.current || activeClusterRef.current !== targetSlug) return;
      setNodes(list);
      setSectionError('nodes', null);
      setLatencyHistory((prev) => {
        const next = { ...prev };
        for (const n of list) {
          for (const up of n.runtime_status?.upstreams || []) {
            if (typeof up.active_probe_ms === 'number') {
              const arr = [...(next[up.id] || []), up.active_probe_ms].slice(-12);
              next[up.id] = arr;
            }
          }
        }
        return next;
      });
    } catch (err) {
      if (scopeId !== scopeReqRef.current || activeClusterRef.current !== targetSlug) return;
      setNodes([]);
      setSectionError('nodes', err);
    }
  }, [cluster.slug, setSectionError]);

  useEffect(() => {
    void loadSecrets();
    void loadRoutesEtag();
    void loadNodes();
    const timer = window.setInterval(() => {
      void loadNodes();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadSecrets, loadRoutesEtag, loadNodes]);

  // Fetch plugin schemas when opening a plugin-capable editor drawer
  // (also supports Playwright waitForResponse('/api/v1/plugins/schemas') on Edit click!)
  const ensureSchemasLoaded = useCallback(async () => {
    if (schemasLoading) return;
    setSchemasLoading(true);
    try {
      const list = await api.listPluginSchemas();
      setSchemas(list);
      setSchemasLoaded(true);
      setSectionError('plugin schemas', null);
    } catch (err) {
      setSectionError('plugin schemas', err);
    } finally {
      setSchemasLoading(false);
    }
  }, [schemasLoading, setSectionError]);

  // Preload schemas quietly when entering Settings & TOML for global plugins
  useEffect(() => {
    if (tab === 'toml' && !schemasLoaded) {
      void ensureSchemasLoaded();
    }
  }, [tab, schemasLoaded, ensureSchemasLoaded]);

  const handleWorkspaceChanged = useCallback(async () => {
    await onChanged();
    await loadRoutesEtag();
  }, [onChanged, loadRoutesEtag]);

  const primaryAction =
    tab === 'routes' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewRouteTrigger((c) => c + 1)}
      >
        <Plus size={14} />
        <span>New route</span>
      </button>
    ) : tab === 'upstreams' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => setNewUpstreamTrigger((c) => c + 1)}
      >
        <Plus size={14} />
        <span>New upstream</span>
      </button>
    ) : (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => {
          setTab('toml');
          setImportOpen(true);
        }}
      >
        <Upload size={14} />
        <span>Import shunt.toml</span>
      </button>
    );

  return (
    <div>
      <PageHeader
        title="HTTP Routes"
        badge={
          validation && (
            <StatusIndicator
              tone={validation.valid ? 'ok' : 'danger'}
              label={validation.valid ? 'Verified' : `${validation.errors} errors`}
            />
          )
        }
        ctx={headerCtx}
        primaryAction={primaryAction}
        controlsLeft={
          <SegmentedTabs
            value={tab}
            onChange={setTab}
            items={[
              { id: 'routes', label: 'Routes', count: routes.length },
              { id: 'upstreams', label: 'Upstreams', count: upstreams.length },
              { id: 'listeners', label: 'Listeners' },
              { id: 'topology', label: 'Topology' },
              { id: 'simulator', label: 'Simulator' },
              { id: 'toml', label: 'Settings & TOML' },
            ]}
          />
        }
        controlsRight={
          tab === 'routes' || tab === 'upstreams' ? (
            <SearchField
              value={search}
              onChange={setSearch}
              placeholder={tab === 'routes' ? 'Search routes' : 'Search upstreams'}
            />
          ) : undefined
        }
      />

      {Object.keys(loadErrors).length > 0 && (() => {
        const entries = Object.entries(loadErrors);
        const first = entries[0][1];
        const allForbidden = entries.every(([, p]) => p.status === 403);
        const labels = entries.map(([k]) => k).join(', ');
        return (
          <div className="mb-4 space-y-2">
            <ProblemBanner
              problem={{
                ...first,
                title: allForbidden
                  ? `Restricted access (${labels})`
                  : `Failed to load ${labels}`,
              }}
              onDismiss={() => setLoadErrors({})}
            />
            <div className="flex justify-end">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  void loadSecrets();
                  void loadRoutesEtag();
                  void loadNodes();
                  void ensureSchemasLoaded();
                }}
              >
                <RefreshCw size={12} />
                <span>Retry route studio fetch</span>
              </button>
            </div>
          </div>
        );
      })()}

      {tab === 'routes' && (
        <RouteGroupsAndTable
          orgSlug={org.slug}
          clusterId={cluster.id}
          clusterSlug={cluster.slug}
          resources={resources}
          routes={routes}
          routeGroups={routeGroups}
          upstreams={upstreams}
          globalPlugins={globalPlugins}
          validation={validation}
          routesEtag={routesEtag}
          onUpdateRoutesEtag={setRoutesEtag}
          schemas={schemas}
          schemasLoading={schemasLoading}
          ensureSchemasLoaded={ensureSchemasLoaded}
          secrets={secrets}
          onSecretCreated={loadSecrets}
          search={search}
          openNewRouteTrigger={newRouteTrigger}
          editRouteSlugTrigger={editRouteSlug}
          editGroupSlugTrigger={editGroupSlug}
          onClearTriggers={() => {
            setNewRouteTrigger(0);
            setEditRouteSlug(null);
            setEditGroupSlug(null);
          }}
          onOpenImport={() => {
            setTab('toml');
            setImportOpen(true);
          }}
          onChanged={handleWorkspaceChanged}
        />
      )}

      {tab === 'upstreams' && (
        <UpstreamsStudio
          clusterSlug={cluster.slug}
          upstreams={upstreams}
          nodes={nodes}
          latencyHistory={latencyHistory}
          search={search}
          openNewTrigger={newUpstreamTrigger}
          editTriggerSlug={editUpstreamSlug}
          onClearTriggers={() => {
            setNewUpstreamTrigger(0);
            setEditUpstreamSlug(null);
          }}
          onChanged={handleWorkspaceChanged}
        />
      )}

      {tab === 'listeners' && (
        <ListenersTlsManager
          orgSlug={org.slug}
          clusterId={cluster.id}
          clusterSlug={cluster.slug}
          resources={resources}
          secrets={secrets}
          onSecretCreated={loadSecrets}
          onChanged={handleWorkspaceChanged}
        />
      )}

      {tab === 'topology' && (
        <TopologyCanvas
          resources={resources}
          validation={validation}
          nodes={nodes}
          secrets={secrets}
          schemas={schemas}
          onSelectListener={() => setTab('listeners')}
          onSelectGroup={(slug) => {
            setTab('routes');
            setEditGroupSlug(slug);
          }}
          onSelectRoute={(slug) => {
            setTab('routes');
            setEditRouteSlug(slug);
          }}
          onSelectUpstream={(slug) => {
            setTab('upstreams');
            setEditUpstreamSlug(slug);
          }}
          onSelectGlobalPlugins={() => setTab('toml')}
        />
      )}

      {tab === 'simulator' && (
        <RouteSimulatorPanel
          clusterSlug={cluster.slug}
          revisions={revisions}
          onInspectRoute={(routeId) => {
            setTab('routes');
            setEditRouteSlug(routeId);
          }}
        />
      )}

      {tab === 'toml' && (
        <TomlDiffAndImport
          orgSlug={org.slug}
          clusterId={cluster.id}
          clusterSlug={cluster.slug}
          resources={resources}
          validation={validation}
          revisions={revisions}
          revisionsReady={revisionsReady}
          schemas={schemas}
          ensureSchemasLoaded={ensureSchemasLoaded}
          secrets={secrets}
          onSecretCreated={loadSecrets}
          importOpen={importOpen}
          onSetImportOpen={setImportOpen}
          onChanged={handleWorkspaceChanged}
        />
      )}
    </div>
  );
}
