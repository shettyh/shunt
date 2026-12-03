import React, { useEffect, useState } from 'react';
import { Blocks, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  api,
  Cluster,
  McpServerDto,
  McpUpstreamAuth,
  slugify,
  TopologyResource,
  UpsertMcpServerInput,
} from '../../lib/api';
import {
  ensureMcpDefaultPlugins,
  extractMcpGatewayState,
  McpServerView,
} from '../../lib/gateway';
import {
  Drawer,
  EmptyState,
  SegmentedTabs,
  StatusIndicator,
  TagPill,
  ToggleSwitch,
  useToast,
} from '../ui';
import {
  ConfirmModal,
  formatError,
  ProblemBanner,
  ProblemState,
  splitCsv,
} from './McpShared';

export function McpServersTab({
  cluster,
  resources,
  servers,
  search,
  openNewSignal,
  onChanged,
  onReloadAll,
  onOpenCatalogForServer,
}: {
  cluster: Cluster;
  resources: TopologyResource[];
  servers: McpServerDto[];
  search: string;
  openNewSignal: number;
  onChanged: () => Promise<void>;
  onReloadAll: () => Promise<void>;
  onOpenCatalogForServer: (serverSlug: string) => void;
}) {
  const toast = useToast();
  const mcpState = extractMcpGatewayState(resources);
  const viewBySlug = new Map<string, McpServerView>(
    mcpState.servers.map((s) => [s.slug, s])
  );

  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [busy, setBusy] = useState(false);

  // Add/Edit Drawer
  const [srvOpen, setSrvOpen] = useState(false);
  const [editingSrv, setEditingSrv] = useState<McpServerDto | null>(null);
  const [sSlug, setSSlug] = useState('');
  const [sBaseUrl, setSBaseUrl] = useState('http://127.0.0.1:8090');
  const [sPath, setSPath] = useState('/mcp');
  const [sAuthType, setSAuthType] = useState<'none' | 'bearer' | 'header'>('none');
  const [sAuthHeader, setSAuthHeader] = useState('x-api-key');
  const [sSecretInput, setSSecretInput] = useState('');
  const [sStateful, setSStateful] = useState(false);
  const [sPrefixes, setSPrefixes] = useState('');
  const [sDesc, setSDesc] = useState('');
  const [sEnabled, setSEnabled] = useState(true);

  // Delete ConfirmModal
  const [deleteTarget, setDeleteTarget] = useState<McpServerDto | null>(null);

  const openNewServer = () => {
    setProblem(null);
    setEditingSrv(null);
    setSSlug('');
    setSBaseUrl('http://127.0.0.1:8090');
    setSPath('/mcp');
    setSAuthType('none');
    setSAuthHeader('x-api-key');
    setSSecretInput('');
    setSStateful(false);
    setSPrefixes('');
    setSDesc('');
    setSEnabled(true);
    setSrvOpen(true);
  };

  useEffect(() => {
    if (openNewSignal > 0) {
      openNewServer();
    }
  }, [openNewSignal]);

  const openEditServer = (dto: McpServerDto) => {
    setProblem(null);
    const view = viewBySlug.get(dto.slug);
    const cfg = dto.config || {};
    const auth = cfg.auth;
    const authType: 'none' | 'bearer' | 'header' =
      auth?.type === 'bearer'
        ? 'bearer'
        : auth?.type === 'header'
          ? 'header'
          : view?.authType || 'none';
    const endpointOrigin =
      view?.baseUrl ||
      (cfg.endpoint
        ? cfg.endpoint.replace(/\/mcp\/?$/, '')
        : 'http://127.0.0.1:8090');

    setEditingSrv(dto);
    setSSlug(dto.slug);
    setSBaseUrl(endpointOrigin);
    setSPath(typeof cfg.path === 'string' && cfg.path ? cfg.path : view?.path || '/mcp');
    setSAuthType(authType);
    setSAuthHeader(
      auth && auth.type === 'header'
        ? auth.header
        : view?.authHeader || 'x-api-key'
    );
    setSSecretInput('');
    setSStateful(Boolean(cfg.stateful ?? view?.stateful));
    setSPrefixes(
      Array.isArray(cfg.resource_prefixes)
        ? cfg.resource_prefixes.join(', ')
        : (view?.resourcePrefixes || []).join(', ')
    );
    setSDesc(typeof cfg.description === 'string' ? cfg.description : view?.description || '');
    setSEnabled(cfg.enabled !== false);
    setSrvOpen(true);
  };

  const handleSaveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    setProblem(null);
    const cleanSlug = editingSrv ? editingSrv.slug : slugify(sSlug);
    if (!cleanSlug) {
      setProblem({ message: 'Server Name / Prefix is required (lowercase letters, digits, hyphens).' });
      return;
    }
    const origin = sBaseUrl.trim().replace(/\/+$/, '');
    if (!origin) {
      setProblem({ message: 'Upstream Origin URL is required (e.g. https://mcp.internal).' });
      return;
    }
    const path = sPath.trim() || '/mcp';

    setBusy(true);
    try {
      let auth: McpUpstreamAuth = { type: 'none' };
      const existingAuth = editingSrv?.config?.auth;
      const enteredSecret = sSecretInput.trim();
      if (sAuthType === 'bearer') {
        const keyRef =
          enteredSecret ||
          (existingAuth && existingAuth.type === 'bearer' ? existingAuth.api_key : '');
        if (!keyRef) {
          setProblem({ message: 'Enter a Bearer token or secret:/env: reference.' });
          setBusy(false);
          return;
        }
        auth = { type: 'bearer', api_key: keyRef };
      } else if (sAuthType === 'header') {
        const keyRef =
          enteredSecret ||
          (existingAuth && existingAuth.type === 'header' ? existingAuth.api_key : '');
        if (!keyRef) {
          setProblem({ message: 'Enter a header secret value or secret:/env: reference.' });
          setBusy(false);
          return;
        }
        auth = {
          type: 'header',
          header: sAuthHeader.trim() || 'x-api-key',
          api_key: keyRef,
        };
      }

      const payload: UpsertMcpServerInput = {
        endpoints: [origin],
        upstream: editingSrv?.config?.upstream || `mcp-${cleanSlug}`,
        endpoint: `${origin}${path.startsWith('/') ? path : `/${path}`}`,
        path: path.startsWith('/') ? path : `/${path}`,
        auth,
        stateful: sStateful,
        enabled: sEnabled,
        resource_prefixes: splitCsv(sPrefixes),
        ...(sDesc.trim() ? { description: sDesc.trim() } : {}),
      };

      await api.upsertMcpServer(cluster.slug, cleanSlug, payload, {
        etag: editingSrv?.etag,
      });
      if (!editingSrv && servers.length === 0) {
        await ensureMcpDefaultPlugins(cluster.slug);
      }

      toast.push(
        editingSrv
          ? `Updated MCP server "${cleanSlug}"`
          : `Registered MCP server "${cleanSlug}"`
      );
      setSrvOpen(false);
      await Promise.all([onChanged(), onReloadAll()]);
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setProblem(null);
    try {
      await api.deleteMcpServer(cluster.slug, deleteTarget.slug, {
        etag: deleteTarget.etag,
      });
      toast.push(`Removed MCP server "${deleteTarget.slug}"`);
      setDeleteTarget(null);
      await Promise.all([onChanged(), onReloadAll()]);
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
      setDeleteTarget(null);
    } finally {
      setBusy(false);
    }
  };

  const q = search.trim().toLowerCase();
  const filtered = servers.filter((s) => {
    if (!q) return true;
    const view = viewBySlug.get(s.slug);
    const endpoint = String(s.config?.endpoint || view?.baseUrl || '').toLowerCase();
    const desc = String(s.config?.description || '').toLowerCase();
    return s.slug.toLowerCase().includes(q) || endpoint.includes(q) || desc.includes(q);
  });

  return (
    <div className="space-y-3">
      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={onReloadAll}
          />
        </div>
      )}

      {filtered.length === 0 ? (
        <EmptyState
          icon={<Blocks size={17} />}
          title={servers.length === 0 ? 'No MCP servers multiplexed yet' : 'No matching MCP servers'}
          description={
            servers.length === 0
              ? 'Register Streamable HTTP MCP servers (GitHub, Postgres, Jira, internal tools) behind a single governed /mcp endpoint with live tool discovery.'
              : 'No MCP server matches your current search query.'
          }
          action={
            servers.length === 0 ? (
              <button type="button" className="btn btn-primary" onClick={openNewServer}>
                <Plus size={14} />
                <span>Add First MCP Server</span>
              </button>
            ) : undefined
          }
        />
      ) : (
        <div>
          {filtered.map((s) => {
            const view = viewBySlug.get(s.slug);
            const authType = s.config?.auth?.type || view?.authType || 'none';
            const stateful = Boolean(s.config?.stateful ?? view?.stateful);
            const enabled = s.config?.enabled !== false;
            const endpointDisplay =
              s.config?.endpoint ||
              `${(view?.baseUrl || '').replace(/^https?:\/\//, '')}${s.config?.path || view?.path || '/mcp'}`;

            return (
              <div
                key={s.slug}
                className="row-item row-item-clickable flex-wrap gap-3"
                onClick={() => openEditServer(s)}
              >
                <div className="flex flex-wrap items-center gap-2.5 min-w-0 flex-1">
                  <div className="icon-tile">
                    <Blocks size={14} />
                  </div>
                  <span className="mono text-[13.5px] font-semibold">{s.slug}</span>
                  <TagPill mono dot="info">
                    {s.slug}__*
                  </TagPill>
                  <TagPill dot={authType === 'none' ? 'neutral' : 'ok'}>
                    {authType === 'none' ? 'No auth' : authType}
                  </TagPill>
                  {stateful && <TagPill>stateful</TagPill>}
                  <button
                    type="button"
                    className="tag-pill cursor-pointer hover:opacity-80"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenCatalogForServer(s.slug);
                    }}
                    title="Inspect discovered tools, resources & prompts in Catalog"
                  >
                    <span className="mono text-[11px]">
                      {s.discovered_tool_count}T · {s.discovered_resource_count}R ·{' '}
                      {s.discovered_prompt_count}P
                    </span>
                  </button>
                </div>
                <div
                  className="flex items-center gap-3 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  <span
                    className="hidden lg:inline mono text-[12px] max-w-[260px] truncate"
                    style={{ color: 'var(--ink-muted)' }}
                    title={endpointDisplay}
                  >
                    {endpointDisplay.replace(/^https?:\/\//, '')}
                  </span>
                  <StatusIndicator
                    tone={enabled ? 'ok' : 'neutral'}
                    label={enabled ? 'Active' : 'Disabled'}
                  />
                  <button
                    type="button"
                    className="btn-ghost p-1.5"
                    style={{ color: 'var(--ink-muted)' }}
                    aria-label={`Delete MCP server ${s.slug}`}
                    onClick={() => setDeleteTarget(s)}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* ADD / EDIT MCP SERVER DRAWER */}
      <Drawer
        open={srvOpen}
        onClose={() => setSrvOpen(false)}
        title={editingSrv ? `Edit MCP Server · ${editingSrv.slug}` : 'Add MCP Server'}
        subtitle="Tools exposed by this server are automatically namespaced as <server>__<tool> and discovered live by connected nodes."
        widthClass="max-w-lg"
      >
        <form noValidate onSubmit={handleSaveServer} className="space-y-4">
          {problem && <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">
                Server Name / Prefix
              </label>
              <input
                className="input-base mono"
                value={sSlug}
                disabled={Boolean(editingSrv)}
                onChange={(e) => setSSlug(slugify(e.target.value))}
                placeholder="github"
                required
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">MCP Path</label>
              <input
                className="input-base mono"
                value={sPath}
                onChange={(e) => setSPath(e.target.value)}
                placeholder="/mcp"
              />
            </div>
          </div>

          <div>
            <label className="block text-[12.5px] font-medium mb-1">
              Upstream Origin URL
            </label>
            <input
              className="input-base mono"
              value={sBaseUrl}
              onChange={(e) => setSBaseUrl(e.target.value)}
              placeholder="http://127.0.0.1:8090"
              required
            />
          </div>

          <div className="card-subtle p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="text-[12.5px] font-semibold">Upstream Auth</label>
              <SegmentedTabs
                value={sAuthType}
                onChange={setSAuthType}
                items={[
                  { id: 'none', label: 'None' },
                  { id: 'bearer', label: 'Bearer' },
                  { id: 'header', label: 'Header' },
                ]}
              />
            </div>
            {sAuthType === 'header' && (
              <div>
                <label
                  className="block text-[12px] mb-1"
                  style={{ color: 'var(--ink-secondary)' }}
                >
                  Header Name
                </label>
                <input
                  className="input-base mono"
                  value={sAuthHeader}
                  onChange={(e) => setSAuthHeader(e.target.value)}
                />
              </div>
            )}
            {sAuthType !== 'none' && (
              <div>
                <label
                  className="block text-[12px] mb-1"
                  style={{ color: 'var(--ink-secondary)' }}
                >
                  Token (auto-extracted to Cluster Vault, or pass <code>env:VAR</code>)
                </label>
                <input
                  type="password"
                  className="input-base mono"
                  value={sSecretInput}
                  onChange={(e) => setSSecretInput(e.target.value)}
                  placeholder={
                    editingSrv?.config?.auth && editingSrv.config.auth.type !== 'none'
                      ? `Leave blank to keep ${editingSrv.config.auth.api_key}`
                      : 'ghp_… or env:GITHUB_MCP_TOKEN'
                  }
                />
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">
                Resource Prefixes (CSV)
              </label>
              <input
                className="input-base mono text-[13px]"
                value={sPrefixes}
                onChange={(e) => setSPrefixes(e.target.value)}
                placeholder="github://, repo://"
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">
                Description
              </label>
              <input
                className="input-base text-[13px]"
                value={sDesc}
                onChange={(e) => setSDesc(e.target.value)}
                placeholder="GitHub repository & issues MCP"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-[13px] cursor-pointer">
              <input
                type="checkbox"
                checked={sStateful}
                onChange={(e) => setSStateful(e.target.checked)}
              />
              <span>Stateful MCP server (requires upstream initialize + Mcp-Session-Id)</span>
            </label>
            <div className="flex items-center gap-2">
              <span className="text-[12.5px]" style={{ color: 'var(--ink-secondary)' }}>
                Enabled
              </span>
              <ToggleSwitch
                checked={sEnabled}
                onChange={setSEnabled}
                label="Server enabled"
              />
            </div>
          </div>

          <div
            className="flex justify-end gap-2.5 pt-3"
            style={{ borderTop: '1px solid var(--border-row)' }}
          >
            <button type="button" className="btn" onClick={() => setSrvOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? (
                <>
                  <RefreshCw size={13} className="animate-spin" />
                  <span>Saving…</span>
                </>
              ) : (
                <span>Save Server</span>
              )}
            </button>
          </div>
        </form>
      </Drawer>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
        busy={busy}
        title={`Remove MCP Server "${deleteTarget?.slug || ''}"`}
        message={`Remove upstream MCP server "${deleteTarget?.slug || ''}" from the mcp-router topology draft? Publish a release afterward to roll out the removal to nodes.`}
        confirmLabel="Remove Server"
      />
    </div>
  );
}
