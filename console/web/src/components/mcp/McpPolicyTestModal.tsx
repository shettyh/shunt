import React, { useEffect, useMemo, useRef, useState } from 'react';
import { FlaskConical, RefreshCw, Sparkles } from 'lucide-react';
import {
  api,
  Cluster,
  McpAgentAcl,
  McpCatalogEntry,
  McpPolicyTestResponse,
} from '../../lib/api';
import { Modal, TagPill } from '../ui';
import {
  DecisionPill,
  formatError,
  ProblemBanner,
  ProblemState,
  seedArgumentsFromSchema,
  toUpsertAgentPayload,
} from './McpShared';

export function McpPolicyTestModal({
  open,
  onClose,
  cluster,
  agents,
  catalog,
  initialAgentId,
  initialTool,
  initialSchema,
  draftAgentOverride,
}: {
  open: boolean;
  onClose: () => void;
  cluster: Cluster;
  agents: McpAgentAcl[];
  catalog: McpCatalogEntry[];
  initialAgentId?: string;
  initialTool?: string;
  initialSchema?: Record<string, unknown> | unknown[];
  draftAgentOverride?: McpAgentAcl | null;
}) {
  const toolEntries = useMemo(
    () => catalog.filter((c) => c.item_kind === 'tool'),
    [catalog]
  );

  const [agentId, setAgentId] = useState('');
  const [useDraftOverride, setUseDraftOverride] = useState(false);
  const [tool, setTool] = useState('');
  const [sessionId, setSessionId] = useState('');
  const [includeKillSwitches, setIncludeKillSwitches] = useState(true);
  const [argsJson, setArgsJson] = useState('{}');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [result, setResult] = useState<McpPolicyTestResponse | null>(null);

  const prevOpenRef = useRef(false);

  useEffect(() => {
    const justOpened = open && !prevOpenRef.current;
    prevOpenRef.current = open;
    if (!justOpened) return;

    setProblem(null);
    setResult(null);
    const chosenAgent = initialAgentId ?? agents[0]?.agent_id ?? '';
    setAgentId(chosenAgent);
    setUseDraftOverride(
      Boolean(draftAgentOverride && draftAgentOverride.agent_id === chosenAgent)
    );
    const chosenTool = initialTool || toolEntries[0]?.namespaced_name || '';
    setTool(chosenTool);
    const matchedEntry = toolEntries.find((t) => t.namespaced_name === chosenTool);
    const schema = initialSchema || matchedEntry?.schema;
    const seeded = schema ? seedArgumentsFromSchema(schema) : {};
    setArgsJson(JSON.stringify(seeded, null, 2));
    setSessionId('');
    setIncludeKillSwitches(true);
  }, [open, initialAgentId, initialTool, initialSchema, draftAgentOverride, agents, toolEntries]);

  const activeEntry = useMemo(
    () => toolEntries.find((t) => t.namespaced_name === tool.trim()),
    [toolEntries, tool]
  );

  const activeDraftOverride =
    useDraftOverride &&
    draftAgentOverride &&
    draftAgentOverride.agent_id === agentId
      ? draftAgentOverride
      : null;

  const handleSelectCatalogTool = (nextTool: string) => {
    setTool(nextTool);
    const found = toolEntries.find((t) => t.namespaced_name === nextTool);
    if (found) {
      setArgsJson(JSON.stringify(seedArgumentsFromSchema(found.schema), null, 2));
    }
  };

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault();
    setProblem(null);
    setResult(null);
    const trimmedTool = tool.trim();
    if (!trimmedTool) {
      setProblem({ message: 'Enter or select a tool name to test.' });
      return;
    }

    let parsedArgs: Record<string, unknown> = {};
    try {
      const val = argsJson.trim() ? JSON.parse(argsJson) : {};
      if (!val || typeof val !== 'object' || Array.isArray(val)) {
        setProblem({ message: 'Arguments JSON must be a JSON object.' });
        return;
      }
      parsedArgs = val as Record<string, unknown>;
    } catch (err) {
      setProblem({ message: `Invalid Arguments JSON: ${String(err)}` });
      return;
    }

    setBusy(true);
    try {
      const resp = await api.testMcpPolicy(cluster.slug, {
        agent_id: agentId || null,
        tool: trimmedTool,
        arguments: parsedArgs,
        session_id: sessionId.trim() || null,
        include_active_kill_switches: includeKillSwitches,
        ...(activeDraftOverride
          ? { agent_acl_override: toUpsertAgentPayload(activeDraftOverride) }
          : {}),
      });
      setResult(resp);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="MCP Policy Dry-Run (`policy:test`)"
      subtitle="Evaluate principal ACLs, 4-scope kill-switches, argument rules, PII/secret detectors, and approval gates in-process without calling upstream."
      maxWidth="max-w-2xl"
    >
      <form noValidate onSubmit={handleRunTest} className="space-y-4">
        {problem && <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Agent</label>
            <select
              aria-label="Policy test agent"
              className="input-base mono text-[13px]"
              value={agentId}
              onChange={(e) => {
                const next = e.target.value;
                setAgentId(next);
                setUseDraftOverride(
                  Boolean(draftAgentOverride && draftAgentOverride.agent_id === next)
                );
              }}
            >
              <option value="">No agent (global guardrails only)</option>
              {agents.map((a) => (
                <option key={a.agent_id} value={a.agent_id}>
                  {a.agent_id}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[12.5px] font-medium mb-1">
              Session ID (Optional)
            </label>
            <input
              className="input-base mono text-[13px]"
              value={sessionId}
              onChange={(e) => setSessionId(e.target.value)}
              placeholder="sess_01J..."
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {toolEntries.length > 0 && (
            <div>
              <label className="block text-[12.5px] font-medium mb-1">
                Discovered Tool
              </label>
              <select
                aria-label="Select discovered tool"
                className="input-base mono text-[12.5px]"
                value={toolEntries.some((t) => t.namespaced_name === tool) ? tool : ''}
                onChange={(e) => {
                  if (e.target.value) handleSelectCatalogTool(e.target.value);
                }}
              >
                <option value="">Custom tool name…</option>
                {toolEntries.map((t) => (
                  <option key={t.id} value={t.namespaced_name}>
                    {t.namespaced_name} ({t.risk_level})
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className={toolEntries.length > 0 ? '' : 'sm:col-span-2'}>
            <label className="block text-[12.5px] font-medium mb-1">
              Tool Name (Namespaced or Raw)
            </label>
            <input
              className="input-base mono text-[13px]"
              value={tool}
              onChange={(e) => setTool(e.target.value)}
              placeholder="github__create_issue"
              required
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-4">
            <label className="inline-flex items-center gap-1.5 text-[12.5px] cursor-pointer">
              <input
                type="checkbox"
                checked={includeKillSwitches}
                onChange={(e) => setIncludeKillSwitches(e.target.checked)}
              />
              <span>Include active kill-switches</span>
            </label>
            {draftAgentOverride && draftAgentOverride.agent_id === agentId && (
              <label className="inline-flex items-center gap-1.5 text-[12.5px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={useDraftOverride}
                  onChange={(e) => setUseDraftOverride(e.target.checked)}
                />
                <span>Test unsaved ACL Matrix draft</span>
              </label>
            )}
          </div>

          {activeEntry && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                setArgsJson(
                  JSON.stringify(seedArgumentsFromSchema(activeEntry.schema), null, 2)
                )
              }
            >
              <Sparkles size={12} />
              <span>Seed from Schema</span>
            </button>
          )}
        </div>

        <div>
          <label className="block text-[12.5px] font-medium mb-1">
            Arguments JSON (`params.arguments`)
          </label>
          <textarea
            className="input-base mono text-[12.5px] min-h-[110px]"
            value={argsJson}
            onChange={(e) => setArgsJson(e.target.value)}
            placeholder='{"repo": "acme-org/api", "title": "Test"}'
          />
        </div>

        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>
            Close
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? (
              <>
                <RefreshCw size={13} className="animate-spin" />
                <span>Evaluating…</span>
              </>
            ) : (
              <>
                <FlaskConical size={13} />
                <span>Run Policy Test</span>
              </>
            )}
          </button>
        </div>

        {/* Verdict */}
        {result && (
          <div
            className="card-subtle p-4 space-y-3"
            style={{ border: '1px solid var(--border)' }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <DecisionPill
                  decision={result.decision}
                  approvalMode={result.approval_mode}
                />
                <TagPill dot={result.hidden_from_tools_list ? 'danger' : 'ok'}>
                  {result.hidden_from_tools_list
                    ? 'Hidden from tools/list'
                    : 'Visible in tools/list'}
                </TagPill>
              </div>
            </div>

            {result.reason && (
              <div className="text-[13px]" style={{ color: 'var(--ink)' }}>
                {result.reason}
              </div>
            )}

            {result.findings.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[12px] font-semibold">
                  Findings ({result.findings.length})
                </div>
                <div className="space-y-1">
                  {result.findings.map((f, idx) => (
                    <div
                      key={idx}
                      className="px-3 py-2 rounded-md text-[12px] flex flex-wrap items-center gap-2"
                      style={{
                        background: 'var(--sheet)',
                        border: '1px solid var(--border-row)',
                      }}
                    >
                      <TagPill mono>{f.detector}</TagPill>
                      <TagPill dot={f.action === 'block' || f.action === 'hidden' ? 'danger' : 'warn'}>
                        {f.action}
                      </TagPill>
                      <span style={{ color: 'var(--ink-secondary)' }}>{f.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.redacted_arguments && (
              <div className="space-y-1">
                <div className="text-[12px] font-semibold">Redacted Arguments</div>
                <pre className="code-block text-[11.5px] m-0 max-h-44 overflow-auto">
                  {JSON.stringify(result.redacted_arguments, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </form>
    </Modal>
  );
}
