import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  api,
  Cluster,
  ConvergenceStatus,
  formatRelativeTime,
  formatTimeUntil,
  McpAgentAcl,
  McpCatalogEntry,
  McpIncidentRecord,
  McpKillSwitchRecord,
  McpKillSwitchScope,
  McpServerDto,
} from '../../lib/api';
import { EmptyState, Modal, SegmentedTabs, TagPill, useToast } from '../ui';
import {
  ConvergencePill,
  formatError,
  IncidentSeverityBadge,
  IncidentStatusBadge,
  ProblemBanner,
  ProblemState,
} from './McpShared';

export function McpKillSwitchTab({
  cluster,
  servers,
  catalog,
  agents,
  killSwitches,
  incidents,
  includeInactive,
  onToggleIncludeInactive,
  search,
  openModalSignal,
  onReloadKillSwitches,
  onReloadIncidents,
}: {
  cluster: Cluster;
  servers: McpServerDto[];
  catalog: McpCatalogEntry[];
  agents: McpAgentAcl[];
  killSwitches: McpKillSwitchRecord[];
  incidents: McpIncidentRecord[];
  includeInactive: boolean;
  onToggleIncludeInactive: (next: boolean) => void;
  search: string;
  openModalSignal: number;
  onReloadKillSwitches: () => Promise<void>;
  onReloadIncidents: () => Promise<void>;
}) {
  const toast = useToast();
  const [ksOpen, setKsOpen] = useState(false);
  const [ksScope, setKsScope] = useState<McpKillSwitchScope>('principal');
  const [ksTarget, setKsTarget] = useState('');
  const [ksTtlPreset, setKsTtlPreset] = useState<string>('');
  const [ksCustomTtl, setKsCustomTtl] = useState('300');
  const [ksReason, setKsReason] = useState(
    'Suspected prompt injection or runaway tool loop'
  );
  const [ksIncidentId, setKsIncidentId] = useState<string | null>(null);

  const [incFilter, setIncFilter] = useState<'active' | 'mitigated' | 'resolved' | 'all'>('active');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [modalProblem, setModalProblem] = useState<ProblemState | null>(null);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  useEffect(() => {
    if (openModalSignal > 0) {
      setProblem(null);
      setModalProblem(null);
      setKsIncidentId(null);
      setKsScope('principal');
      setKsTarget('');
      setKsTtlPreset('');
      setKsReason('Suspected prompt injection or runaway tool loop');
      setKsOpen(true);
    }
  }, [openModalSignal]);

  const toolNames = useMemo(
    () =>
      catalog
        .filter((c) => c.item_kind === 'tool')
        .map((c) => c.namespaced_name)
        .slice(0, 12),
    [catalog]
  );

  const q = search.trim().toLowerCase();

  const filteredRules = useMemo(() => {
    return killSwitches.filter((r) => {
      if (!q) return true;
      return (
        r.scope.toLowerCase().includes(q) ||
        r.target.toLowerCase().includes(q) ||
        r.reason.toLowerCase().includes(q) ||
        r.created_by.toLowerCase().includes(q)
      );
    });
  }, [killSwitches, q]);

  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (incFilter !== 'all' && inc.status !== incFilter) return false;
      if (!q) return true;
      return (
        inc.kind.toLowerCase().includes(q) ||
        inc.detail.toLowerCase().includes(q) ||
        (inc.principal_id || '').toLowerCase().includes(q) ||
        (inc.session_id || '').toLowerCase().includes(q) ||
        (inc.tool_name || '').toLowerCase().includes(q) ||
        (inc.server_name || '').toLowerCase().includes(q)
      );
    });
  }, [incidents, incFilter, q]);

  const incidentCounts = useMemo(() => {
    const c = { active: 0, mitigated: 0, resolved: 0, all: incidents.length };
    for (const i of incidents) {
      if (i.status === 'active') c.active += 1;
      else if (i.status === 'mitigated') c.mitigated += 1;
      else if (i.status === 'resolved') c.resolved += 1;
    }
    return c;
  }, [incidents]);

  const handleTriggerKillSwitch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ksTarget.trim()) {
      setModalProblem({ message: 'Target is required.' });
      return;
    }
    let ttl_secs: number | null = null;
    if (ksTtlPreset === 'custom') {
      const n = Number(ksCustomTtl);
      if (!ksCustomTtl.trim() || !Number.isFinite(n) || n < 1) {
        setModalProblem({ message: 'Custom TTL must be >= 1 second.' });
        return;
      }
      if (n > 31536000) {
        setModalProblem({ message: 'Custom TTL must be <= 31536000 seconds.' });
        return;
      }
      ttl_secs = Math.floor(n);
    } else if (ksTtlPreset) {
      ttl_secs = Number(ksTtlPreset);
    }

    setBusy(true);
    setModalProblem(null);
    try {
      const res = await api.createMcpKillSwitch(cluster.slug, {
        scope: ksScope,
        target: ksTarget.trim(),
        reason: ksReason.trim() || 'Emergency halt',
        ...(ttl_secs ? { ttl_secs } : {}),
        ...(ksIncidentId ? { incident_id: ksIncidentId } : {}),
      });
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(
        `Kill-switch activated for ${ksScope}="${ksTarget.trim()}" across fleet`
      );
      setKsOpen(false);
      setKsTarget('');
      setKsIncidentId(null);
      await Promise.all([onReloadKillSwitches(), onReloadIncidents()]);
    } catch (err) {
      const p = formatError(err);
      setModalProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleOneClickIncidentKill = async (
    inc: McpIncidentRecord,
    scope: McpKillSwitchScope,
    target: string
  ) => {
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.createMcpKillSwitch(cluster.slug, {
        scope,
        target,
        reason: `Incident ${inc.kind}: ${inc.detail || target}`,
        incident_id: inc.id,
      });
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(`Mitigated incident via ${scope}="${target}" kill-switch`);
      await Promise.all([onReloadKillSwitches(), onReloadIncidents()]);
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleLiftKillSwitch = async (rule: McpKillSwitchRecord) => {
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.deleteMcpKillSwitch(cluster.slug, rule.id, rule.etag);
      setLastConvergence(res);
      toast.push(`Lifted kill-switch on ${rule.scope}="${rule.target}"`);
      await onReloadKillSwitches();
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleResolveIncident = async (inc: McpIncidentRecord) => {
    setBusy(true);
    setProblem(null);
    try {
      await api.resolveMcpIncident(
        cluster.slug,
        inc.id,
        { status: 'resolved' },
        inc.etag
      );
      toast.push(`Marked incident "${inc.id}" resolved`);
      await onReloadIncidents();
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6 pb-6">
      {(problem || lastConvergence) && (
        <div className="px-6 pt-4 space-y-2">
          {problem && (
            <ProblemBanner
              problem={problem}
              onDismiss={() => setProblem(null)}
              onReload={async () => {
                await Promise.all([onReloadKillSwitches(), onReloadIncidents()]);
              }}
            />
          )}
          {lastConvergence && (
            <div className="flex items-center justify-end">
              <ConvergencePill status={lastConvergence} labelPrefix="mcp.kill_switch" />
            </div>
          )}
        </div>
      )}

      {/* SECTION 1: KILL-SWITCH RULES */}
      <div>
        <div
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
          style={{ borderBottom: '1px solid var(--border-row)' }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[13px] font-semibold">Emergency Kill-Switches</span>
            <TagPill dot={killSwitches.some((k) => k.active) ? 'danger' : 'neutral'}>
              {killSwitches.filter((k) => k.active).length} active
            </TagPill>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-1.5 text-[12.5px] cursor-pointer">
              <input
                type="checkbox"
                checked={includeInactive}
                onChange={(e) => onToggleIncludeInactive(e.target.checked)}
              />
              <span>Show lifted/expired history</span>
            </label>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void onReloadKillSwitches()}
            >
              <RefreshCw size={12} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {filteredRules.length === 0 ? (
          killSwitches.length > 0 ? (
            <EmptyState
              icon={<AlertOctagon size={17} style={{ color: 'var(--danger)' }} />}
              title="No matching kill-switches"
              description="No kill-switch rule matches your current search query."
            />
          ) : (
            <EmptyState
              icon={<AlertOctagon size={17} style={{ color: 'var(--danger)' }} />}
              title="No active kill-switches"
              description="Halt a principal, session, MCP server, or tool across 100% of connected nodes in milliseconds via Channel 2 — unaffected by topology rollbacks."
              action={
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    setModalProblem(null);
                    setKsOpen(true);
                  }}
                >
                  <AlertOctagon size={14} />
                  <span>Trigger Kill-Switch</span>
                </button>
              }
            />
          )
        ) : (
          <div>
            {filteredRules.map((rule) => (
              <div key={rule.id} className="row-item flex-wrap gap-3">
                <div className="flex flex-wrap items-center gap-2.5 min-w-0 flex-1">
                  <div
                    className="icon-tile"
                    style={{
                      borderColor: rule.active
                        ? 'var(--danger-border)'
                        : 'var(--border)',
                      color: rule.active ? 'var(--danger)' : 'var(--ink-muted)',
                    }}
                  >
                    <AlertOctagon size={14} />
                  </div>
                  <TagPill dot={rule.active ? 'danger' : 'neutral'} mono>
                    {rule.scope}={rule.target}
                  </TagPill>
                  {!rule.active && <TagPill dot="neutral">Lifted</TagPill>}
                  <span className="text-[13px] break-words">{rule.reason}</span>
                </div>
                <div className="flex flex-wrap items-center gap-3 shrink-0 text-[12px]">
                  {rule.expires_at ? (
                    <span
                      className="inline-flex items-center gap-1"
                      style={{ color: 'var(--warn)' }}
                    >
                      <Clock size={11} />
                      {formatTimeUntil(rule.expires_at)}
                    </span>
                  ) : (
                    <span style={{ color: 'var(--ink-muted)' }}>Manual lift</span>
                  )}
                  <span style={{ color: 'var(--ink-muted)' }}>
                    by {rule.created_by} · {formatRelativeTime(rule.created_at)}
                  </span>
                  {rule.active && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => void handleLiftKillSwitch(rule)}
                    >
                      Lift Block
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* SECTION 2: LOOP-BREAKER & GUARDRAIL INCIDENTS */}
      <div style={{ borderTop: '1px solid var(--border)' }}>
        <div
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
          style={{ borderBottom: '1px solid var(--border-row)' }}
        >
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[13px] font-semibold flex items-center gap-1.5">
              <ShieldAlert size={14} style={{ color: 'var(--warn)' }} />
              <span>Loop-Breaker & Guardrail Incidents</span>
            </span>
            <SegmentedTabs
              value={incFilter}
              onChange={setIncFilter}
              items={[
                { id: 'active', label: 'Active', count: incidentCounts.active },
                { id: 'mitigated', label: 'Mitigated', count: incidentCounts.mitigated },
                { id: 'resolved', label: 'Resolved', count: incidentCounts.resolved },
                { id: 'all', label: 'All', count: incidentCounts.all },
              ]}
            />
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void onReloadIncidents()}
          >
            <RefreshCw size={12} />
            <span>Refresh Incidents</span>
          </button>
        </div>

        {filteredIncidents.length === 0 ? (
          incidents.length > 0 ? (
            <EmptyState
              icon={<CheckCircle2 size={17} style={{ color: 'var(--ok)' }} />}
              title="No matching incidents"
              description="No MCP incident matches your active filter or search query."
              action={
                incFilter !== 'all' ? (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setIncFilter('all')}
                  >
                    Show all incidents
                  </button>
                ) : undefined
              }
            />
          ) : (
            <EmptyState
              icon={<CheckCircle2 size={17} style={{ color: 'var(--ok)' }} />}
              title={
                incFilter === 'active'
                  ? 'No active MCP incidents'
                  : 'No incidents in this view'
              }
              description="When nodes detect runaway identical-call loops or guardrail violations, incidents appear here with one-click principal, session, server, or tool kill-switches."
            />
          )
        ) : (
          <div>
            {filteredIncidents.map((inc) => (
              <div key={inc.id} className="row-item flex-wrap gap-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <IncidentSeverityBadge severity={inc.severity} />
                    <IncidentStatusBadge status={inc.status} />
                    <TagPill mono>{inc.kind}</TagPill>
                    {inc.principal_id && (
                      <TagPill mono dot="brand">
                        principal:{inc.principal_id}
                      </TagPill>
                    )}
                    {inc.session_id && (
                      <TagPill mono>session:{inc.session_id}</TagPill>
                    )}
                    {inc.tool_name && <TagPill mono>tool:{inc.tool_name}</TagPill>}
                    {inc.server_name && <TagPill mono>server:{inc.server_name}</TagPill>}
                  </div>
                  {inc.detail && (
                    <div
                      className="text-[12.5px] break-words"
                      style={{ color: 'var(--ink-secondary)' }}
                    >
                      {inc.detail}
                    </div>
                  )}
                  <div
                    className="flex flex-wrap items-center gap-3 text-[11.5px]"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    <span className="mono">{inc.id}</span>
                    {inc.node_id && <span className="mono">node: {inc.node_id}</span>}
                    {inc.kill_switch_id && (
                      <span className="mono">kill-switch: {inc.kill_switch_id}</span>
                    )}
                    <span>{formatRelativeTime(inc.created_at)}</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                  {inc.status !== 'resolved' && inc.principal_id && (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={busy}
                      onClick={() =>
                        void handleOneClickIncidentKill(
                          inc,
                          'principal',
                          inc.principal_id!
                        )
                      }
                    >
                      <AlertOctagon size={12} />
                      <span>Kill Agent</span>
                    </button>
                  )}
                  {inc.status !== 'resolved' && inc.session_id && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() =>
                        void handleOneClickIncidentKill(
                          inc,
                          'session',
                          inc.session_id!
                        )
                      }
                    >
                      <span>Kill Session</span>
                    </button>
                  )}
                  {inc.status !== 'resolved' && inc.tool_name && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() =>
                        void handleOneClickIncidentKill(inc, 'tool', inc.tool_name!)
                      }
                    >
                      <span>Kill Tool</span>
                    </button>
                  )}
                  {inc.status !== 'resolved' && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => void handleResolveIncident(inc)}
                    >
                      Resolve
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* TRIGGER KILL-SWITCH MODAL */}
      <Modal
        open={ksOpen}
        onClose={() => {
          setModalProblem(null);
          setKsOpen(false);
        }}
        title="Trigger Emergency Kill-Switch"
        subtitle="Propagates in milliseconds across 4 scopes over Channel 2 (`mcp.kill_switch`). Unaffected by topology rollbacks."
      >
        <form noValidate onSubmit={handleTriggerKillSwitch} className="space-y-4">
          {modalProblem && (
            <ProblemBanner
              problem={modalProblem}
              onDismiss={() => setModalProblem(null)}
            />
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="mcp-ks-scope"
                className="block text-[12.5px] font-medium mb-1"
              >
                Scope
              </label>
              <select
                id="mcp-ks-scope"
                className="input-base text-[13px]"
                value={ksScope}
                onChange={(e) => {
                  setKsScope(e.target.value as McpKillSwitchScope);
                  setKsTarget('');
                }}
              >
                <option value="principal">Agent Principal (`principal`)</option>
                <option value="session">MCP Session (`session`)</option>
                <option value="server">MCP Server (`server`)</option>
                <option value="tool">Tool Name / Glob (`tool`)</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="mcp-ks-ttl"
                className="block text-[12.5px] font-medium mb-1"
              >
                Expiry / Auto-Lift
              </label>
              <select
                id="mcp-ks-ttl"
                className="input-base text-[13px]"
                value={ksTtlPreset}
                onChange={(e) => setKsTtlPreset(e.target.value)}
              >
                <option value="">Manual lift (no expiry)</option>
                <option value="900">15 minutes (900s)</option>
                <option value="3600">1 hour (3600s)</option>
                <option value="86400">24 hours (86400s)</option>
                <option value="custom">Custom TTL (seconds)…</option>
              </select>
            </div>
          </div>

          {ksTtlPreset === 'custom' && (
            <div className="w-44">
              <label className="block text-[12px] mb-1">Custom TTL (seconds)</label>
              <input
                type="number"
                min={1}
                max={31536000}
                className="input-base mono text-[13px]"
                value={ksCustomTtl}
                onChange={(e) => setKsCustomTtl(e.target.value)}
              />
            </div>
          )}

          <div>
            <label
              htmlFor="mcp-ks-target"
              className="block text-[12.5px] font-medium mb-1"
            >
              Target (
              {ksScope === 'principal'
                ? 'agent ID or * for all'
                : ksScope === 'session'
                  ? 'Mcp-Session-Id'
                  : ksScope === 'server'
                    ? 'MCP server slug'
                    : 'namespaced tool or glob'}
              )
            </label>
            <input
              id="mcp-ks-target"
              className="input-base mono"
              value={ksTarget}
              onChange={(e) => setKsTarget(e.target.value)}
              placeholder={
                ksScope === 'principal'
                  ? agents[0]?.agent_id || 'ci-triage-bot'
                  : ksScope === 'session'
                    ? 'sess_01J...'
                    : ksScope === 'server'
                      ? servers[0]?.slug || 'github'
                      : toolNames[0] || 'github__delete_repo'
              }
              required
            />

            {/* Quick-pick chips */}
            {ksScope === 'principal' && agents.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-2">
                {agents.map((a) => (
                  <button
                    key={a.agent_id}
                    type="button"
                    className="btn btn-sm mono"
                    onClick={() => setKsTarget(a.agent_id)}
                  >
                    {a.agent_id}
                  </button>
                ))}
              </div>
            )}
            {ksScope === 'server' && servers.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-2">
                {servers.map((s) => (
                  <button
                    key={s.slug}
                    type="button"
                    className="btn btn-sm mono"
                    onClick={() => setKsTarget(s.slug)}
                  >
                    {s.slug}
                  </button>
                ))}
              </div>
            )}
            {ksScope === 'tool' && toolNames.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-2">
                {toolNames.map((t) => (
                  <button
                    key={t}
                    type="button"
                    className="btn btn-sm mono"
                    onClick={() => setKsTarget(t)}
                  >
                    {t}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div>
            <label
              htmlFor="mcp-ks-reason"
              className="block text-[12.5px] font-medium mb-1"
            >
              Reason
            </label>
            <textarea
              id="mcp-ks-reason"
              className="input-base min-h-[76px]"
              value={ksReason}
              onChange={(e) => setKsReason(e.target.value)}
            />
          </div>

          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              className="btn"
              onClick={() => {
                setModalProblem(null);
                setKsOpen(false);
              }}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-danger"
              disabled={busy}
            >
              <AlertOctagon size={14} />
              <span>{busy ? 'Activating…' : 'Halt Immediately'}</span>
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
