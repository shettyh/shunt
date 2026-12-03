import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  FlaskConical,
  Grid,
  Plus,
  RefreshCw,
  Save,
  SlidersHorizontal,
} from 'lucide-react';
import {
  api,
  Cluster,
  ConvergenceStatus,
  McpAgentAcl,
  McpCatalogEntry,
  McpServerDto,
  McpToolArgRule,
  TopologyResource,
} from '../../lib/api';
import { extractMcpGatewayState, saveMcpProtection } from '../../lib/gateway';
import { EmptyState, TagPill, useToast } from '../ui';
import { McpArgRuleModal } from './McpArgRuleModal';
import {
  applyAgentToolCellState,
  ConvergencePill,
  formatError,
  getApprovalRulePattern,
  McpAclCellState,
  ProblemBanner,
  ProblemState,
  resolveAgentToolCellState,
  RiskBadge,
  splitCsv,
  toUpsertAgentPayload,
} from './McpShared';

export function McpAclMatrixTab({
  cluster,
  resources,
  servers,
  catalog,
  agents,
  search,
  initialAgentId,
  onConsumeInitialAgent,
  onReloadAgents,
  onReloadCatalog,
  onChangedTopology,
  onOpenPolicyTest,
}: {
  cluster: Cluster;
  resources: TopologyResource[];
  servers: McpServerDto[];
  catalog: McpCatalogEntry[];
  agents: McpAgentAcl[];
  search: string;
  initialAgentId?: string;
  onConsumeInitialAgent?: () => void;
  onReloadAgents: () => Promise<void>;
  onReloadCatalog: () => Promise<void>;
  onChangedTopology: () => Promise<void>;
  onOpenPolicyTest: (opts: {
    agentId?: string;
    tool?: string;
    schema?: Record<string, unknown> | unknown[];
    draftAgent?: McpAgentAcl | null;
  }) => void;
}) {
  const toast = useToast();
  const mcpState = useMemo(() => extractMcpGatewayState(resources), [resources]);

  const [selectedAgentId, setSelectedAgentId] = useState(
    initialAgentId || agents[0]?.agent_id || ''
  );
  const [serverFilter, setServerFilter] = useState('');
  const [customTools, setCustomTools] = useState<string[]>([]);
  const [customToolInput, setCustomToolInput] = useState('');

  // Draft map keyed by agent_id so edits survive server/search filtering before Save ACL
  const [drafts, setDrafts] = useState<Record<string, McpAgentAcl>>({});
  const [dirtyAgents, setDirtyAgents] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  // Arg Rule Modal
  const [argModalTool, setArgModalTool] = useState<string | null>(null);

  // Belt-and-suspenders reset if cluster changes without unmount
  const prevClusterIdRef = useRef(cluster.id);
  useEffect(() => {
    if (prevClusterIdRef.current !== cluster.id) {
      prevClusterIdRef.current = cluster.id;
      setDrafts({});
      setDirtyAgents({});
      setProblem(null);
      setLastConvergence(null);
      setArgModalTool(null);
      setServerFilter('');
      setCustomTools([]);
      setCustomToolInput('');
      setSelectedAgentId(initialAgentId || '');
    }
  }, [cluster.id, initialAgentId]);

  useEffect(() => {
    if (!initialAgentId) return;
    if (agents.some((a) => a.agent_id === initialAgentId)) {
      setSelectedAgentId(initialAgentId);
      onConsumeInitialAgent?.();
    }
  }, [initialAgentId, agents, onConsumeInitialAgent]);

  useEffect(() => {
    if (agents.length === 0) return;
    if (!selectedAgentId || !agents.some((a) => a.agent_id === selectedAgentId)) {
      setSelectedAgentId(agents[0].agent_id);
    }
  }, [agents, selectedAgentId]);

  const savedAgent = useMemo(
    () => agents.find((a) => a.agent_id === selectedAgentId) || null,
    [agents, selectedAgentId]
  );

  const activeAgent: McpAgentAcl | null = useMemo(() => {
    if (!savedAgent) return null;
    return drafts[savedAgent.agent_id] || savedAgent;
  }, [savedAgent, drafts]);

  const isDirty = Boolean(savedAgent && dirtyAgents[savedAgent.agent_id]);

  const catalogTools = useMemo(
    () => catalog.filter((c) => c.item_kind === 'tool'),
    [catalog]
  );

  const catalogByName = useMemo(() => {
    const m = new Map<string, McpCatalogEntry>();
    for (const c of catalogTools) {
      m.set(c.namespaced_name, c);
    }
    return m;
  }, [catalogTools]);

  // Combine catalog tools + explicit ACL patterns + custom matrix rows
  const toolRows = useMemo(() => {
    const names = new Set<string>(catalogTools.map((c) => c.namespaced_name));
    if (activeAgent) {
      for (const t of activeAgent.allowed_tools) names.add(t);
      for (const t of activeAgent.denied_tools) names.add(t);
      for (const t of activeAgent.hidden_tools) names.add(t);
      for (const r of activeAgent.require_approval_tools) {
        names.add(getApprovalRulePattern(r));
      }
      for (const t of Object.keys(activeAgent.tool_arg_rules || {})) {
        names.add(t);
      }
    }
    for (const t of customTools) names.add(t);

    const q = search.trim().toLowerCase();
    return Array.from(names)
      .sort()
      .filter((name) => {
        const entry = catalogByName.get(name);
        if (serverFilter) {
          const inferredServer =
            entry?.server_name || (name.includes('__') ? name.split('__')[0] : '');
          if (inferredServer !== serverFilter) return false;
        }
        if (q) {
          const desc = (entry?.description || '').toLowerCase();
          if (!name.toLowerCase().includes(q) && !desc.includes(q)) return false;
        }
        return true;
      });
  }, [catalogTools, activeAgent, customTools, catalogByName, serverFilter, search]);

  const serverOptions = useMemo(() => {
    const s = new Set<string>(servers.map((x) => x.slug));
    for (const c of catalogTools) s.add(c.server_name);
    return Array.from(s).sort();
  }, [servers, catalogTools]);

  const updateDraft = (next: McpAgentAcl) => {
    setDrafts((prev) => ({ ...prev, [next.agent_id]: next }));
    setDirtyAgents((prev) => ({ ...prev, [next.agent_id]: true }));
  };

  const handleCellChange = (toolName: string, nextState: McpAclCellState) => {
    if (!activeAgent) return;
    updateDraft(applyAgentToolCellState(activeAgent, toolName, nextState));
  };

  const handleApprovalMetaChange = (
    toolName: string,
    cellState: McpAclCellState,
    patch: {
      wait_timeout_secs?: number;
      approver_roles?: string[];
      allow_session_grant?: boolean;
    }
  ) => {
    if (!activeAgent) return;
    updateDraft(applyAgentToolCellState(activeAgent, toolName, cellState, patch));
  };

  const handleSaveArgRule = (toolName: string, rule: McpToolArgRule | null) => {
    if (!activeAgent) return;
    const nextRules = { ...(activeAgent.tool_arg_rules || {}) };
    if (rule) {
      nextRules[toolName] = rule;
    } else {
      delete nextRules[toolName];
    }
    updateDraft({ ...activeAgent, tool_arg_rules: nextRules });
  };

  const handleDiscard = () => {
    if (!savedAgent) return;
    setDrafts((prev) => {
      const next = { ...prev };
      delete next[savedAgent.agent_id];
      return next;
    });
    setDirtyAgents((prev) => {
      const next = { ...prev };
      delete next[savedAgent.agent_id];
      return next;
    });
    setProblem(null);
  };

  const handleSaveAcl = async () => {
    if (!activeAgent || !savedAgent) return;
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.upsertMcpAgent(
        cluster.slug,
        activeAgent.agent_id,
        toUpsertAgentPayload(activeAgent),
        savedAgent.etag
      );
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      setDrafts((prev) => {
        const next = { ...prev };
        delete next[activeAgent.agent_id];
        return next;
      });
      setDirtyAgents((prev) => {
        const next = { ...prev };
        delete next[activeAgent.agent_id];
        return next;
      });
      toast.push(`Saved ACL matrix for "${activeAgent.agent_id}"`);
      await Promise.all([onReloadAgents(), onReloadCatalog()]);
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleEnableGuardrails = async () => {
    setBusy(true);
    setProblem(null);
    try {
      await saveMcpProtection(cluster.slug, resources, {
        ...mcpState.protection,
        guardrailsEnabled: true,
      });
      toast.push('Enabled mcp-guardrails on MCP Gateway route');
      await onChangedTopology();
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  if (agents.length === 0) {
    return (
      <EmptyState
        icon={<Bot size={17} />}
        title="Create an MCP agent first"
        description="Once you register an agent in the Agents tab, configure per-tool Allow, Require Approval (Async / Hold-Wait), Deny, Hidden, and JSON Argument rules here."
      />
    );
  }

  const hasApprovalRules = Boolean(
    activeAgent && activeAgent.require_approval_tools.length > 0
  );
  const allowlistActive = Boolean(activeAgent && activeAgent.allowed_tools.length > 0);

  return (
    <div className="space-y-4">
      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              handleDiscard();
              await onReloadAgents();
            }}
          />
        </div>
      )}

      {hasApprovalRules && !mcpState.protection.guardrailsEnabled && mcpState.servers.length > 0 && (
        <div className="px-6 pt-3">
          <div
            className="px-4 py-3 rounded-lg flex flex-wrap items-center justify-between gap-3"
            style={{
              background: 'var(--warn-soft)',
              border: '1px solid var(--warn-border)',
            }}
          >
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle size={15} className="shrink-0 mt-0.5" style={{ color: 'var(--warn)' }} />
              <div className="text-[12.5px]" style={{ color: 'var(--ink)' }}>
                <strong>mcp-guardrails</strong> is currently disabled on the route. Enable it so approval gates and argument rules execute on the data plane.
              </div>
            </div>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busy}
              onClick={() => void handleEnableGuardrails()}
            >
              Enable MCP Guardrails
            </button>
          </div>
        </div>
      )}

      {/* Toolbar */}
      <div
        className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
        style={{ borderBottom: '1px solid var(--border-row)' }}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2">
            <label
              htmlFor="mcp-matrix-agent-select"
              className="text-[12.5px] font-medium"
              style={{ color: 'var(--ink-secondary)' }}
            >
              Agent:
            </label>
            <select
              id="mcp-matrix-agent-select"
              className="input-base mono text-[12.5px] py-1.5 w-auto min-w-[170px]"
              value={selectedAgentId}
              onChange={(e) => setSelectedAgentId(e.target.value)}
            >
              {agents.map((a) => (
                <option key={a.agent_id} value={a.agent_id}>
                  {a.agent_id}
                  {dirtyAgents[a.agent_id] ? ' *' : ''}
                </option>
              ))}
            </select>
          </div>

          <select
            aria-label="Filter ACL matrix by server"
            className="input-base text-[12.5px] py-1.5 w-auto min-w-[130px]"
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

          <div className="flex items-center gap-1.5">
            <input
              className="input-base mono text-[12px] py-1.5 w-44"
              value={customToolInput}
              onChange={(e) => setCustomToolInput(e.target.value)}
              placeholder="Add tool/glob…"
            />
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const v = customToolInput.trim();
                if (v && !customTools.includes(v)) {
                  setCustomTools([...customTools, v]);
                }
                setCustomToolInput('');
              }}
            >
              <Plus size={12} />
              <span>Add</span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {lastConvergence && <ConvergencePill status={lastConvergence} />}
          <button
            type="button"
            className="btn btn-sm"
            onClick={() =>
              onOpenPolicyTest({
                agentId: activeAgent?.agent_id,
                draftAgent: isDirty ? activeAgent : null,
              })
            }
          >
            <FlaskConical size={12} />
            <span>Test Policy</span>
          </button>
          {isDirty && (
            <>
              <TagPill dot="warn">Unsaved draft</TagPill>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={handleDiscard}
              >
                Discard
              </button>
              <button
                type="button"
                className="btn btn-sm btn-brand"
                disabled={busy}
                onClick={() => void handleSaveAcl()}
              >
                {busy ? (
                  <RefreshCw size={12} className="animate-spin" />
                ) : (
                  <Save size={12} />
                )}
                <span>Save ACL</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Mode Indicator Strip */}
      {activeAgent && (
        <div
          className="px-6 py-2.5 flex flex-wrap items-center justify-between gap-2"
          style={{
            background: 'var(--surface-subtle)',
            borderBottom: '1px solid var(--border-row)',
          }}
        >
          <div className="flex flex-wrap items-center gap-2 text-[12px]">
            {allowlistActive ? (
              <TagPill dot="warn">
                Allowlist mode ({activeAgent.allowed_tools.length} allowed) — unlisted tools denied
              </TagPill>
            ) : (
              <TagPill dot="ok">Open mode: unlisted tools allowed</TagPill>
            )}
            <span style={{ color: 'var(--ink-muted)' }}>
              {allowlistActive
                ? 'Tools set to Inherit are denied unless matched by an Allow rule.'
                : 'Tools set to Inherit are allowed unless matched by Deny, Hidden, or Approval rules.'}
            </span>
          </div>
          {allowlistActive && (
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() => updateDraft({ ...activeAgent, allowed_tools: [] })}
            >
              Reset to Open Mode
            </button>
          )}
        </div>
      )}

      {/* Matrix Rows */}
      {!activeAgent || toolRows.length === 0 ? (
        activeAgent && (serverFilter || search.trim()) ? (
          <EmptyState
            icon={<Grid size={17} />}
            title="No matching tools"
            description="No discovered or custom tool pattern matches your current server or search filter."
            action={
              serverFilter ? (
                <button type="button" className="btn" onClick={() => setServerFilter('')}>
                  Clear server filter
                </button>
              ) : undefined
            }
          />
        ) : (
          <EmptyState
            icon={<Grid size={17} />}
            title="No tools to govern yet"
            description="Discover tools via connected nodes in the Catalog tab or add a tool pattern above (e.g. github__delete_*) to configure ACLs and argument rules."
          />
        )
      ) : (
        <div>
          {toolRows.map((toolName) => {
            const entry = catalogByName.get(toolName);
            const resolved = resolveAgentToolCellState(activeAgent, toolName);
            const argRule = activeAgent.tool_arg_rules?.[toolName];
            const isApproval =
              resolved.state === 'require_approval_async' ||
              resolved.state === 'require_approval_hold';
            const spec = resolved.exactApprovalRule;

            return (
              <div
                key={toolName}
                className="px-6 py-3.5 space-y-2.5"
                style={{ borderBottom: '1px solid var(--border-row)' }}
              >
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="mono text-[13px] font-semibold break-all">
                        {toolName}
                      </span>
                      {entry && (
                        <>
                          <TagPill mono dot="info">
                            {entry.server_name}
                          </TagPill>
                          <RiskBadge risk={entry.risk_level} source={entry.risk_source} />
                          {entry.ungoverned && <TagPill dot="danger">Ungoverned</TagPill>}
                        </>
                      )}
                      {resolved.matchedByGlob && (
                        <TagPill mono title="Matched via glob pattern">
                          via {resolved.matchedByGlob}
                        </TagPill>
                      )}
                    </div>
                    {entry?.description && (
                      <div
                        className="text-[12px] truncate"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {entry.description}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <select
                      aria-label={`Policy decision for ${toolName}`}
                      className="input-base text-[12.5px] py-1.5 w-auto min-w-[200px]"
                      value={resolved.state}
                      onChange={(e) =>
                        handleCellChange(toolName, e.target.value as McpAclCellState)
                      }
                    >
                      <option value="inherit">
                        {allowlistActive ? 'Inherit (Default: Deny)' : 'Inherit (Default: Allow)'}
                      </option>
                      <option value="allow">Allow</option>
                      <option value="require_approval_async">
                        Require Approval (Async)
                      </option>
                      <option value="require_approval_hold">
                        Require Approval (Hold/Wait)
                      </option>
                      <option value="deny">Deny</option>
                      <option value="hidden">Hidden from tools/list</option>
                    </select>

                    <button
                      type="button"
                      className={`btn btn-sm ${argRule ? 'btn-primary' : ''}`}
                      onClick={() => setArgModalTool(toolName)}
                    >
                      <SlidersHorizontal size={12} />
                      <span>{argRule ? 'Arg Rule ✓' : 'Arg Rule'}</span>
                    </button>

                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        onOpenPolicyTest({
                          agentId: activeAgent.agent_id,
                          tool: toolName,
                          schema: entry?.schema,
                          draftAgent: activeAgent,
                        })
                      }
                    >
                      <FlaskConical size={12} />
                      <span>Test</span>
                    </button>
                  </div>
                </div>

                {/* Inline Approval Rule Tuning */}
                {isApproval && !resolved.matchedByGlob && (
                  <div
                    className="card-subtle p-3 flex flex-wrap items-end gap-3 text-[12px]"
                  >
                    <div className="w-36">
                      <label className="block mb-1" style={{ color: 'var(--ink-secondary)' }}>
                        Wait Timeout (s)
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={300}
                        className="input-base mono text-[12px] py-1"
                        value={spec?.wait_timeout_secs ?? 60}
                        onChange={(e) =>
                          handleApprovalMetaChange(toolName, resolved.state, {
                            wait_timeout_secs: Math.min(
                              300,
                              Math.max(1, Number(e.target.value) || 60)
                            ),
                          })
                        }
                      />
                    </div>
                    <div className="flex-1 min-w-[180px]">
                      <label className="block mb-1" style={{ color: 'var(--ink-secondary)' }}>
                        Approver Roles (CSV, blank = any operator)
                      </label>
                      <input
                        className="input-base mono text-[12px] py-1"
                        value={(spec?.approver_roles || []).join(', ')}
                        onChange={(e) =>
                          handleApprovalMetaChange(toolName, resolved.state, {
                            approver_roles: splitCsv(e.target.value),
                          })
                        }
                        placeholder="cluster_operator, org_admin"
                      />
                    </div>
                    <label className="inline-flex items-center gap-1.5 py-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(spec?.allow_session_grant)}
                        onChange={(e) =>
                          handleApprovalMetaChange(toolName, resolved.state, {
                            allow_session_grant: e.target.checked,
                          })
                        }
                      />
                      <span>Allow session grant</span>
                    </label>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Schema-Aware Arg Rule Builder Modal */}
      {activeAgent && (
        <McpArgRuleModal
          open={Boolean(argModalTool)}
          onClose={() => setArgModalTool(null)}
          agentId={activeAgent.agent_id}
          toolName={argModalTool || ''}
          initialRule={argModalTool ? activeAgent.tool_arg_rules?.[argModalTool] : undefined}
          catalogEntry={argModalTool ? catalogByName.get(argModalTool) : undefined}
          onSave={handleSaveArgRule}
        />
      )}
    </div>
  );
}
