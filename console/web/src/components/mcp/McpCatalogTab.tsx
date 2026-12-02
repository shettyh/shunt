import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Code2,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  api,
  Cluster,
  formatRelativeTime,
  McpCatalogEntry,
  McpRiskLevel,
  McpServerDto,
} from '../../lib/api';
import {
  CopyButton,
  Drawer,
  EmptyState,
  SegmentedTabs,
  TagPill,
  useToast,
} from '../ui';
import {
  extractSchemaProperties,
  formatError,
  ProblemBanner,
  ProblemState,
  RiskBadge,
} from './McpShared';

export function McpCatalogTab({
  cluster,
  servers,
  catalog,
  search,
  initialServerFilter,
  onReloadCatalog,
  onOpenPolicyTest,
  onOpenAclMatrix,
}: {
  cluster: Cluster;
  servers: McpServerDto[];
  catalog: McpCatalogEntry[];
  search: string;
  initialServerFilter?: string;
  onReloadCatalog: () => Promise<void>;
  onOpenPolicyTest: (toolName: string, schema?: Record<string, unknown> | unknown[]) => void;
  onOpenAclMatrix: () => void;
}) {
  const toast = useToast();
  const [serverFilter, setServerFilter] = useState(initialServerFilter || '');
  const [kindFilter, setKindFilter] = useState<'all' | 'tool' | 'resource' | 'prompt'>('all');
  const [riskFilter, setRiskFilter] = useState<'' | McpRiskLevel>('');
  const [ungovernedOnly, setUngovernedOnly] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [inspectEntryId, setInspectEntryId] = useState<string | null>(null);

  const inspectEntry = useMemo(
    () => (inspectEntryId ? catalog.find((c) => c.id === inspectEntryId) ?? null : null),
    [catalog, inspectEntryId]
  );

  useEffect(() => {
    if (initialServerFilter !== undefined) {
      setServerFilter(initialServerFilter);
    }
  }, [initialServerFilter]);

  const serverOptions = useMemo(() => {
    const names = new Set<string>(servers.map((s) => s.slug));
    for (const c of catalog) {
      if (c.server_name) names.add(c.server_name);
    }
    return Array.from(names).sort();
  }, [servers, catalog]);

  const ungovernedCount = useMemo(
    () => catalog.filter((c) => c.ungoverned).length,
    [catalog]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return catalog.filter((c) => {
      if (serverFilter && c.server_name !== serverFilter) return false;
      if (kindFilter !== 'all' && c.item_kind !== kindFilter) return false;
      if (riskFilter && c.risk_level !== riskFilter) return false;
      if (ungovernedOnly && !c.ungoverned) return false;
      if (
        q &&
        !c.namespaced_name.toLowerCase().includes(q) &&
        !c.item_name.toLowerCase().includes(q) &&
        !c.description.toLowerCase().includes(q) &&
        !c.server_name.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [catalog, serverFilter, kindFilter, riskFilter, ungovernedOnly, search]);

  const handleRiskChange = async (entry: McpCatalogEntry, nextRisk: McpRiskLevel) => {
    setBusyId(entry.id);
    setProblem(null);
    try {
      await api.updateMcpCatalogRisk(
        cluster.slug,
        entry.id,
        nextRisk,
        entry.etag
      );
      toast.push(
        `Tagged "${entry.namespaced_name}" as ${nextRisk.replace('_', '-')} (manual)`
      );
      await onReloadCatalog();
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusyId(null);
    }
  };

  const inspectProps = useMemo(
    () => (inspectEntry ? extractSchemaProperties(inspectEntry.schema) : []),
    [inspectEntry]
  );

  return (
    <div className="space-y-4">
      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={onReloadCatalog}
          />
        </div>
      )}

      {/* Ungoverned destructive alert banner */}
      {ungovernedCount > 0 && (
        <div className="px-6 pt-4">
          <div
            role="status"
            className="px-4 py-3 rounded-lg flex flex-wrap items-center justify-between gap-3"
            style={{
              background: 'var(--danger-soft)',
              border: '1px solid var(--danger-border)',
            }}
          >
            <div className="flex items-start gap-2.5 min-w-0">
              <ShieldAlert size={16} className="shrink-0 mt-0.5" style={{ color: 'var(--danger)' }} />
              <div className="min-w-0">
                <div className="text-[13px] font-semibold" style={{ color: 'var(--danger)' }}>
                  {ungovernedCount} ungoverned destructive tool{ungovernedCount === 1 ? '' : 's'} detected
                </div>
                <div className="text-[12.5px]" style={{ color: 'var(--ink-secondary)' }}>
                  These destructive tools are not covered by any deny, hidden, or approval rule in global guardrails or agent ACLs.
                </div>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setUngovernedOnly((v) => !v)}
              >
                {ungovernedOnly ? 'Show All Catalog Items' : 'Filter Ungoverned'}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={onOpenAclMatrix}
              >
                Review in ACL Matrix
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Filter toolbar */}
      <div
        className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
        style={{ borderBottom: '1px solid var(--border-row)' }}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <SegmentedTabs
            value={kindFilter}
            onChange={setKindFilter}
            items={[
              { id: 'all', label: 'All', count: catalog.length },
              {
                id: 'tool',
                label: 'Tools',
                count: catalog.filter((c) => c.item_kind === 'tool').length,
              },
              {
                id: 'resource',
                label: 'Resources',
                count: catalog.filter((c) => c.item_kind === 'resource').length,
              },
              {
                id: 'prompt',
                label: 'Prompts',
                count: catalog.filter((c) => c.item_kind === 'prompt').length,
              },
            ]}
          />

          <select
            aria-label="Filter catalog by server"
            className="input-base text-[12.5px] py-1.5 w-auto min-w-[140px]"
            value={serverFilter}
            onChange={(e) => setServerFilter(e.target.value)}
          >
            <option value="">All servers</option>
            {serverOptions.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter catalog by risk level"
            className="input-base text-[12.5px] py-1.5 w-auto min-w-[135px]"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value as '' | McpRiskLevel)}
          >
            <option value="">All risk levels</option>
            <option value="destructive">Destructive</option>
            <option value="write">Write</option>
            <option value="read_only">Read-only</option>
          </select>

          <label className="inline-flex items-center gap-1.5 text-[12.5px] cursor-pointer px-2 py-1">
            <input
              type="checkbox"
              checked={ungovernedOnly}
              onChange={(e) => setUngovernedOnly(e.target.checked)}
            />
            <span>Ungoverned only</span>
          </label>
        </div>

        <button
          type="button"
          className="btn btn-sm"
          onClick={() => void onReloadCatalog()}
          title="Refresh discovered MCP catalog"
        >
          <RefreshCw size={12} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Catalog rows */}
      {filtered.length === 0 ? (
        <EmptyState
          icon={<BookOpen size={17} />}
          title={
            catalog.length === 0
              ? 'No MCP tools discovered yet'
              : 'No matching catalog items'
          }
          description={
            catalog.length === 0
              ? 'Publish your MCP server configuration and connect a Shunt node. Nodes automatically report discovered tools/list, resources/list, and prompts/list schemas here.'
              : 'Adjust server, kind, risk, or search filters to view catalog items.'
          }
        />
      ) : (
        <div>
          {filtered.map((entry) => (
            <div
              key={entry.id}
              className="row-item row-item-clickable flex-wrap gap-3"
              style={
                entry.ungoverned
                  ? {
                      borderLeft: '3px solid var(--danger)',
                      background: 'var(--danger-soft)',
                    }
                  : undefined
              }
              onClick={() => setInspectEntryId(entry.id)}
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="mono text-[13.5px] font-semibold break-all">
                    {entry.namespaced_name}
                  </span>
                  <TagPill mono dot="info">
                    {entry.server_name}
                  </TagPill>
                  <TagPill>{entry.item_kind}</TagPill>
                  <RiskBadge risk={entry.risk_level} source={entry.risk_source} />
                  {entry.ungoverned && (
                    <TagPill dot="danger">
                      <AlertTriangle size={11} style={{ color: 'var(--danger)' }} />
                      <span>Ungoverned</span>
                    </TagPill>
                  )}
                </div>
                {entry.description && (
                  <p
                    className="m-0 text-[12.5px] line-clamp-2"
                    style={{ color: 'var(--ink-secondary)' }}
                  >
                    {entry.description}
                  </p>
                )}
              </div>

              <div
                className="flex flex-wrap items-center gap-2 shrink-0"
                onClick={(e) => e.stopPropagation()}
              >
                <select
                  aria-label={`Risk level for ${entry.namespaced_name}`}
                  className="input-base text-[12px] py-1 w-auto"
                  value={entry.risk_level}
                  disabled={busyId === entry.id}
                  onChange={(e) =>
                    void handleRiskChange(entry, e.target.value as McpRiskLevel)
                  }
                >
                  <option value="read_only">Read-only</option>
                  <option value="write">Write</option>
                  <option value="destructive">Destructive</option>
                </select>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setInspectEntryId(entry.id)}
                >
                  <Code2 size={12} />
                  <span>Schema</span>
                </button>
                {entry.item_kind === 'tool' && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onOpenPolicyTest(entry.namespaced_name, entry.schema)}
                  >
                    <FlaskConical size={12} />
                    <span>Test</span>
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* CATALOG DETAIL & INPUT SCHEMA DRAWER */}
      <Drawer
        open={Boolean(inspectEntry)}
        onClose={() => setInspectEntryId(null)}
        title={inspectEntry?.namespaced_name || 'Catalog Item'}
        subtitle={
          inspectEntry
            ? `${inspectEntry.server_name} · ${inspectEntry.item_kind} (${inspectEntry.item_name})`
            : undefined
        }
        widthClass="max-w-xl"
      >
        {inspectEntry && (
          <div className="space-y-5">
            {problem && (
              <ProblemBanner
                problem={problem}
                onDismiss={() => setProblem(null)}
                onReload={onReloadCatalog}
              />
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <RiskBadge
                  risk={inspectEntry.risk_level}
                  source={inspectEntry.risk_source}
                />
                {inspectEntry.ungoverned && (
                  <TagPill dot="danger">Ungoverned Destructive</TagPill>
                )}
              </div>
              <div className="flex items-center gap-2">
                <label className="text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                  Risk Override:
                </label>
                <select
                  aria-label="Override catalog item risk level"
                  className="input-base text-[12.5px] py-1 w-auto"
                  value={inspectEntry.risk_level}
                  disabled={busyId === inspectEntry.id}
                  onChange={(e) =>
                    void handleRiskChange(
                      inspectEntry,
                      e.target.value as McpRiskLevel
                    )
                  }
                >
                  <option value="read_only">Read-only</option>
                  <option value="write">Write</option>
                  <option value="destructive">Destructive</option>
                </select>
              </div>
            </div>

            {inspectEntry.description && (
              <div className="card-subtle p-3.5 text-[13px]" style={{ color: 'var(--ink-secondary)' }}>
                {inspectEntry.description}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-[12.5px]">
              <div className="card-subtle p-3">
                <div style={{ color: 'var(--ink-muted)' }}>Reported By Node</div>
                <div className="mono font-medium mt-0.5 truncate">
                  {inspectEntry.last_reported_by_node_id || '—'}
                </div>
              </div>
              <div className="card-subtle p-3">
                <div style={{ color: 'var(--ink-muted)' }}>Updated / Hash</div>
                <div className="mono font-medium mt-0.5 truncate">
                  {formatRelativeTime(inspectEntry.updated_at)} ·{' '}
                  {inspectEntry.last_catalog_hash.slice(0, 12) || '—'}
                </div>
              </div>
            </div>

            {/* Parsed Schema Properties Table */}
            <div className="space-y-2">
              <div className="text-[12.5px] font-semibold">
                {inspectEntry.item_kind === 'tool'
                  ? 'Input Schema Parameters'
                  : 'Schema Parameters'}
              </div>
              {inspectProps.length === 0 ? (
                <div
                  className="card-subtle px-3.5 py-2.5 text-[12.5px]"
                  style={{ color: 'var(--ink-muted)' }}
                >
                  No explicit schema properties declared.
                </div>
              ) : (
                <div className="overflow-x-auto rounded-lg" style={{ border: '1px solid var(--border)' }}>
                  <table className="w-full text-left border-collapse text-[12.5px]">
                    <thead>
                      <tr
                        style={{
                          background: 'var(--surface-subtle)',
                          borderBottom: '1px solid var(--border)',
                        }}
                      >
                        <th className="px-3 py-2 font-medium">Field</th>
                        <th className="px-3 py-2 font-medium">Type</th>
                        <th className="px-3 py-2 font-medium">Req</th>
                        <th className="px-3 py-2 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {inspectProps.map((prop) => (
                        <tr
                          key={prop.name}
                          style={{ borderBottom: '1px solid var(--border-row)' }}
                        >
                          <td className="px-3 py-2 mono font-medium">{prop.name}</td>
                          <td className="px-3 py-2 mono" style={{ color: 'var(--ink-secondary)' }}>
                            {prop.type}
                          </td>
                          <td className="px-3 py-2">
                            {prop.required ? (
                              <TagPill dot="brand">required</TagPill>
                            ) : (
                              <span style={{ color: 'var(--ink-muted)' }}>optional</span>
                            )}
                          </td>
                          <td className="px-3 py-2" style={{ color: 'var(--ink-secondary)' }}>
                            {prop.description ||
                              (prop.enumValues.length > 0
                                ? `enum: ${prop.enumValues.join(', ')}`
                                : '—')}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Raw JSON Schema */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[12.5px] font-semibold">Raw JSON Schema</span>
                <CopyButton
                  text={JSON.stringify(inspectEntry.schema ?? {}, null, 2)}
                  label="Copy JSON"
                />
              </div>
              <pre className="code-block text-[11.5px] max-h-72 overflow-auto m-0">
                {JSON.stringify(inspectEntry.schema ?? {}, null, 2)}
              </pre>
            </div>

            {inspectEntry.item_kind === 'tool' && (
              <div
                className="flex justify-end gap-2 pt-3"
                style={{ borderTop: '1px solid var(--border-row)' }}
              >
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    const name = inspectEntry.namespaced_name;
                    const schema = inspectEntry.schema;
                    setInspectEntryId(null);
                    onOpenPolicyTest(name, schema);
                  }}
                >
                  <FlaskConical size={13} />
                  <span>Test in Policy Sandbox</span>
                </button>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
