import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, Gauge, Lock, Plus, Shield, ShieldAlert } from 'lucide-react';
import { Cluster, TopologyResource } from '../../lib/api';
import {
  extractMcpGatewayState,
  McpProtectionView,
  saveMcpProtection,
} from '../../lib/gateway';
import { EmptyState, FeatureToggleRow, TagPill, useToast } from '../ui';
import {
  formatError,
  getApprovalRulePattern,
  ProblemBanner,
  ProblemState,
  splitCsv,
} from './McpShared';

export function McpProtectionTab({
  cluster,
  resources,
  onChanged,
  onOpenNewServer,
}: {
  cluster: Cluster;
  resources: TopologyResource[];
  onChanged: () => Promise<void>;
  onOpenNewServer: () => void;
}) {
  const toast = useToast();
  const mcp = useMemo(() => extractMcpGatewayState(resources), [resources]);
  const [prot, setProt] = useState<McpProtectionView>(mcp.protection);
  const [deniedCsv, setDeniedCsv] = useState(mcp.protection.deniedTools.join(', '));
  const [argDetCsv, setArgDetCsv] = useState(mcp.protection.argumentDetectors.join(', '));
  const [respDetCsv, setRespDetCsv] = useState(mcp.protection.responseDetectors.join(', '));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  const prevClusterSlugRef = useRef(cluster.slug);
  const deniedDirtyRef = useRef(false);
  const argDetDirtyRef = useRef(false);
  const respDetDirtyRef = useRef(false);
  const rateDirtyRef = useRef(false);
  const deniedEditGenRef = useRef(0);
  const argDetEditGenRef = useRef(0);
  const respDetEditGenRef = useRef(0);
  const rateEditGenRef = useRef(0);

  useEffect(() => {
    const clusterChanged = prevClusterSlugRef.current !== cluster.slug;
    if (clusterChanged) {
      prevClusterSlugRef.current = cluster.slug;
      deniedDirtyRef.current = false;
      argDetDirtyRef.current = false;
      respDetDirtyRef.current = false;
      rateDirtyRef.current = false;
      setProt(mcp.protection);
      setDeniedCsv(mcp.protection.deniedTools.join(', '));
      setArgDetCsv(mcp.protection.argumentDetectors.join(', '));
      setRespDetCsv(mcp.protection.responseDetectors.join(', '));
      setProblem(null);
      return;
    }

    setProt((prev) =>
      rateDirtyRef.current
        ? {
            ...mcp.protection,
            toolRpm: prev.toolRpm,
            maxCallsPerSession: prev.maxCallsPerSession,
            loopBreakerEnabled: prev.loopBreakerEnabled,
            loopBreakerMaxRepeats: prev.loopBreakerMaxRepeats,
          }
        : mcp.protection
    );
    if (!deniedDirtyRef.current) {
      setDeniedCsv(mcp.protection.deniedTools.join(', '));
    }
    if (!argDetDirtyRef.current) {
      setArgDetCsv(mcp.protection.argumentDetectors.join(', '));
    }
    if (!respDetDirtyRef.current) {
      setRespDetCsv(mcp.protection.responseDetectors.join(', '));
    }
  }, [cluster.slug, mcp]);

  const persistProtection = async (
    next: McpProtectionView,
    label: string,
    saveScope?: 'guardrails' | 'rate'
  ) => {
    const deniedGen = deniedEditGenRef.current;
    const argDetGen = argDetEditGenRef.current;
    const respDetGen = respDetEditGenRef.current;
    const rateGen = rateEditGenRef.current;

    setProt(next);
    setBusy(true);
    setProblem(null);
    try {
      await saveMcpProtection(cluster.slug, resources, next);
      if (saveScope === 'guardrails') {
        if (deniedEditGenRef.current === deniedGen) deniedDirtyRef.current = false;
        if (argDetEditGenRef.current === argDetGen) argDetDirtyRef.current = false;
        if (respDetEditGenRef.current === respDetGen) respDetDirtyRef.current = false;
      } else if (saveScope === 'rate') {
        if (rateEditGenRef.current === rateGen) rateDirtyRef.current = false;
      }
      toast.push(label);
      await onChanged();
    } catch (err) {
      setProt((prev) =>
        rateDirtyRef.current
          ? {
              ...mcp.protection,
              toolRpm: prev.toolRpm,
              maxCallsPerSession: prev.maxCallsPerSession,
              loopBreakerEnabled: prev.loopBreakerEnabled,
              loopBreakerMaxRepeats: prev.loopBreakerMaxRepeats,
            }
          : mcp.protection
      );
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  if (mcp.servers.length === 0) {
    return (
      <EmptyState
        icon={<Shield size={17} />}
        title="Add an MCP server first"
        description="Once you register an upstream MCP server, configure agent auth, prompt-injection defense, and stuck-agent loop breakers here."
        action={
          <button type="button" className="btn btn-primary" onClick={onOpenNewServer}>
            <Plus size={14} />
            <span>Add MCP Server</span>
          </button>
        }
      />
    );
  }

  return (
    <div className="space-y-3">
      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />
        </div>
      )}

      <div>
        <FeatureToggleRow
          icon={<Lock size={15} />}
          title="Agent Auth, Session Binding & Live Kill-Switch"
          description="Authenticate agents over Channel 2 (mcp.agent_acls), bind Mcp-Session-Id to principal, and enforce instant mcp.kill_switch blocks."
          tag="Instant Sync"
          checked={prot.authEnabled}
          disabled={busy}
          onToggle={(v) =>
            void persistProtection(
              { ...prot, authEnabled: v },
              v ? 'Enabled MCP Agent Auth' : 'Disabled MCP Agent Auth'
            )
          }
        />

        <FeatureToggleRow
          icon={<ShieldAlert size={15} />}
          title="Tool Guardrails & Indirect Prompt-Injection Defense"
          description="Redact secrets in tool arguments, enforce global denied tools & approval rules, and block indirect prompt-injection payloads returned by untrusted MCP servers."
          tag="redact + block"
          checked={prot.guardrailsEnabled}
          disabled={busy}
          onToggle={(v) =>
            void persistProtection(
              { ...prot, guardrailsEnabled: v },
              v ? 'Enabled MCP Guardrails' : 'Disabled MCP Guardrails'
            )
          }
        >
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-[12px] mb-1" style={{ color: 'var(--ink-secondary)' }}>
                  Global Denied Tools (CSV)
                </label>
                <input
                  className="input-base mono text-[12.5px]"
                  value={deniedCsv}
                  onChange={(e) => {
                    deniedDirtyRef.current = true;
                    deniedEditGenRef.current += 1;
                    setDeniedCsv(e.target.value);
                  }}
                  placeholder="*drop_table*, *exec_shell*"
                />
              </div>
              <div>
                <label className="block text-[12px] mb-1" style={{ color: 'var(--ink-secondary)' }}>
                  Argument Detectors (CSV)
                </label>
                <input
                  className="input-base mono text-[12.5px]"
                  value={argDetCsv}
                  onChange={(e) => {
                    argDetDirtyRef.current = true;
                    argDetEditGenRef.current += 1;
                    setArgDetCsv(e.target.value);
                  }}
                  placeholder="aws_key, api_key, private_key"
                />
              </div>
              <div>
                <label className="block text-[12px] mb-1" style={{ color: 'var(--ink-secondary)' }}>
                  Response Detectors (CSV)
                </label>
                <input
                  className="input-base mono text-[12.5px]"
                  value={respDetCsv}
                  onChange={(e) => {
                    respDetDirtyRef.current = true;
                    respDetEditGenRef.current += 1;
                    setRespDetCsv(e.target.value);
                  }}
                  placeholder="prompt_injection, private_key"
                />
              </div>
            </div>
            {prot.requireApprovalTools.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
                <span style={{ color: 'var(--ink-muted)' }}>Global approval globs:</span>
                {prot.requireApprovalTools.map((entry, idx) => (
                  <TagPill key={idx} mono dot="warn">
                    {getApprovalRulePattern(entry)}
                  </TagPill>
                ))}
              </div>
            )}
            <div className="flex justify-end">
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={busy}
                onClick={() =>
                  void persistProtection(
                    {
                      ...prot,
                      deniedTools: splitCsv(deniedCsv),
                      argumentDetectors: splitCsv(argDetCsv),
                      responseDetectors: splitCsv(respDetCsv),
                    },
                    'Saved MCP Guardrails policy',
                    'guardrails'
                  )
                }
              >
                Save Guardrails
              </button>
            </div>
          </div>
        </FeatureToggleRow>

        <FeatureToggleRow
          icon={<Gauge size={15} />}
          title="Agent Rate Limits & Identical-Call Loop Breaker"
          description="Cap tool calls per session and automatically halt stuck agents repeating identical tool calls."
          tag={`${prot.toolRpm} tool/min`}
          checked={prot.rateLimitEnabled}
          disabled={busy}
          onToggle={(v) =>
            void persistProtection(
              { ...prot, rateLimitEnabled: v },
              v ? 'Enabled MCP Rate Limits' : 'Disabled MCP Rate Limits'
            )
          }
        >
          <div className="flex flex-wrap items-end gap-3">
            <div className="w-32">
              <label className="block text-[12px] mb-1" style={{ color: 'var(--ink-secondary)' }}>
                Tool RPM
              </label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={prot.toolRpm}
                onChange={(e) => {
                  rateDirtyRef.current = true;
                  rateEditGenRef.current += 1;
                  setProt({ ...prot, toolRpm: Number(e.target.value) });
                }}
              />
            </div>
            <div className="w-36">
              <label className="block text-[12px] mb-1" style={{ color: 'var(--ink-secondary)' }}>
                Max Calls / Session
              </label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={prot.maxCallsPerSession}
                onChange={(e) => {
                  rateDirtyRef.current = true;
                  rateEditGenRef.current += 1;
                  setProt({ ...prot, maxCallsPerSession: Number(e.target.value) });
                }}
              />
            </div>
            <div className="w-36">
              <label className="block text-[12px] mb-1" style={{ color: 'var(--ink-secondary)' }}>
                Loop Max Repeats
              </label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={prot.loopBreakerMaxRepeats}
                onChange={(e) => {
                  rateDirtyRef.current = true;
                  rateEditGenRef.current += 1;
                  setProt({
                    ...prot,
                    loopBreakerEnabled: true,
                    loopBreakerMaxRepeats: Number(e.target.value),
                  });
                }}
              />
            </div>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busy}
              onClick={() =>
                void persistProtection(
                  prot,
                  'Saved MCP rate limits & loop breaker',
                  'rate'
                )
              }
            >
              Save
            </button>
          </div>
        </FeatureToggleRow>

        <FeatureToggleRow
          icon={<Activity size={15} />}
          title="MCP Call Telemetry & Audit Logging"
          description="Emit structured tool call durations, errors, guardrail actions, and loop-breaker audit events from mcp-telemetry."
          tag="Audit"
          checked={prot.telemetryEnabled}
          disabled={busy}
          onToggle={(v) =>
            void persistProtection(
              { ...prot, telemetryEnabled: v },
              v ? 'Enabled MCP Telemetry' : 'Disabled MCP Telemetry'
            )
          }
        />
      </div>
    </div>
  );
}
