import React, { useEffect, useMemo, useState } from 'react';
import { Bot, Check, KeyRound, Plus, RefreshCw, Trash2, Zap } from 'lucide-react';
import {
  api,
  Cluster,
  ConvergenceStatus,
  McpAgentAcl,
  McpAgentAuthConfig,
  McpAuthKind,
  McpServerDto,
  slugify,
  Team,
  UpsertMcpAgentInput,
} from '../../lib/api';
import {
  CopyButton,
  Drawer,
  EmptyState,
  Modal,
  StatusIndicator,
  TagPill,
  ToggleSwitch,
  useToast,
} from '../ui';
import {
  ConfirmModal,
  ConvergencePill,
  formatError,
  ProblemBanner,
  ProblemState,
  splitCsv,
  toUpsertAgentPayload,
} from './McpShared';

export function McpAgentsTab({
  cluster,
  servers,
  agents,
  teams,
  search,
  openNewSignal,
  onReloadAgents,
  onOpenMatrixForAgent,
}: {
  cluster: Cluster;
  servers: McpServerDto[];
  agents: McpAgentAcl[];
  teams: Team[];
  search: string;
  openNewSignal: number;
  onReloadAgents: () => Promise<void>;
  onOpenMatrixForAgent: (agentId: string) => void;
}) {
  const toast = useToast();
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [busy, setBusy] = useState(false);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  // Add/Edit Agent Drawer
  const [agentOpen, setAgentOpen] = useState(false);
  const [editingAgent, setEditingAgent] = useState<McpAgentAcl | null>(null);
  const [aId, setAId] = useState('');
  const [aName, setAName] = useState('');
  const [aTeamId, setATeamId] = useState('');
  const [aAuthKind, setAAuthKind] = useState<McpAuthKind>('api_key_sha256');
  const [aMintKey, setAMintKey] = useState(true);
  const [aRotateKey, setARotateKey] = useState(false);
  const [aManualHashes, setAManualHashes] = useState('');
  const [aJwtIssuer, setAJwtIssuer] = useState('');
  const [aJwtSubject, setAJwtSubject] = useState('');
  const [aMtlsCn, setAMtlsCn] = useState('');
  const [aMtlsSan, setAMtlsSan] = useState('');
  const [aIdHeader, setAIdHeader] = useState('x-agent-id');
  const [aIdValue, setAIdValue] = useState('');
  const [aServers, setAServers] = useState<string[]>([]);
  const [aAllowTools, setAAllowTools] = useState('');
  const [aDenyTools, setADenyTools] = useState('*delete*, *drop*');
  const [aHiddenTools, setAHiddenTools] = useState('');
  const [aResources, setAResources] = useState('');
  const [aPrompts, setAPrompts] = useState('');
  const [aMethods, setAMethods] = useState('');
  const [aRpm, setARpm] = useState('');
  const [aToolRpm, setAToolRpm] = useState('30');
  const [aMaxSession, setAMaxSession] = useState('');
  const [aMaxParallel, setAMaxParallel] = useState('');

  // Minted key modal
  const [mintedAgentKey, setMintedAgentKey] = useState<{
    id: string;
    plaintext: string;
  } | null>(null);

  // Confirm delete modal
  const [deleteTarget, setDeleteTarget] = useState<McpAgentAcl | null>(null);

  const openNewAgent = () => {
    setProblem(null);
    setEditingAgent(null);
    setAId('');
    setAName('');
    setATeamId(teams[0]?.id || '');
    setAAuthKind('api_key_sha256');
    setAMintKey(true);
    setARotateKey(false);
    setAManualHashes('');
    setAJwtIssuer('');
    setAJwtSubject('');
    setAMtlsCn('');
    setAMtlsSan('');
    setAIdHeader('x-agent-id');
    setAIdValue('');
    setAServers(servers.map((s) => s.slug));
    setAAllowTools('');
    setADenyTools('*delete*, *drop*');
    setAHiddenTools('');
    setAResources('');
    setAPrompts('');
    setAMethods('');
    setARpm('');
    setAToolRpm('30');
    setAMaxSession('');
    setAMaxParallel('');
    setAgentOpen(true);
  };

  useEffect(() => {
    if (openNewSignal > 0) {
      openNewAgent();
    }
  }, [openNewSignal]);

  const existingStoredHashCount =
    editingAgent && typeof editingAgent.auth_config?.hash_count === 'number'
      ? editingAgent.auth_config.hash_count
      : 0;

  const openEditAgent = (a: McpAgentAcl) => {
    setProblem(null);
    setEditingAgent(a);
    setAId(a.agent_id);
    setAName(a.name || a.agent_id);
    setATeamId(a.team_id || '');
    const kind: McpAuthKind =
      a.auth_kind === 'jwt_subject' ||
      a.auth_kind === 'mtls_cn' ||
      a.auth_kind === 'identity_header'
        ? a.auth_kind
        : 'api_key_sha256';
    setAAuthKind(kind);
    setAMintKey(false);
    setARotateKey(false);
    setAManualHashes('');
    setAJwtIssuer(String(a.auth_config?.issuer || ''));
    setAJwtSubject(String(a.auth_config?.subject || ''));
    setAMtlsCn(String(a.auth_config?.cn || ''));
    setAMtlsSan(String(a.auth_config?.san || ''));
    setAIdHeader(String(a.auth_config?.header || 'x-agent-id'));
    setAIdValue(String(a.auth_config?.value || ''));
    setAServers(a.allowed_servers || []);
    setAAllowTools((a.allowed_tools || []).join(', '));
    setADenyTools((a.denied_tools || []).join(', '));
    setAHiddenTools((a.hidden_tools || []).join(', '));
    setAResources((a.allowed_resources || []).join(', '));
    setAPrompts((a.allowed_prompts || []).join(', '));
    setAMethods((a.allowed_methods || []).join(', '));
    setARpm(a.rate_limits?.rpm ? String(a.rate_limits.rpm) : '');
    setAToolRpm(
      a.rate_limits?.tool_rpm
        ? String(a.rate_limits.tool_rpm)
        : a.rate_limits?.tools_call_rpm
          ? String(a.rate_limits.tools_call_rpm)
          : ''
    );
    setAMaxSession(
      a.rate_limits?.max_calls_per_session
        ? String(a.rate_limits.max_calls_per_session)
        : ''
    );
    setAMaxParallel(
      a.rate_limits?.max_parallel_calls
        ? String(a.rate_limits.max_parallel_calls)
        : ''
    );
    setAgentOpen(true);
  };

  const handleSaveAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanId = editingAgent
      ? editingAgent.agent_id
      : slugify(aId || `agent-${Date.now().toString(36).slice(-4)}`);
    if (!cleanId) {
      setProblem({ message: 'Agent ID is required.' });
      return;
    }

    setBusy(true);
    setProblem(null);
    try {
      let auth_config: McpAgentAuthConfig = {};
      if (aAuthKind === 'api_key_sha256') {
        // Preserve existing `auth_config` (including backend's `hash_count`) only when already api_key_sha256
        auth_config =
          editingAgent && editingAgent.auth_kind === 'api_key_sha256'
            ? { ...editingAgent.auth_config }
            : {};
      } else if (aAuthKind === 'jwt_subject') {
        auth_config = {
          ...(aJwtIssuer.trim() ? { issuer: aJwtIssuer.trim() } : {}),
          ...(aJwtSubject.trim() ? { subject: aJwtSubject.trim() } : {}),
        };
      } else if (aAuthKind === 'mtls_cn') {
        auth_config = {
          ...(aMtlsCn.trim() ? { cn: aMtlsCn.trim() } : {}),
          ...(aMtlsSan.trim() ? { san: aMtlsSan.trim() } : {}),
        };
      } else if (aAuthKind === 'identity_header') {
        auth_config = {
          header: aIdHeader.trim() || 'x-agent-id',
          ...(aIdValue.trim() ? { value: aIdValue.trim() } : {}),
        };
      }

      const rate_limits: Record<string, number> = {};
      if (Number(aRpm) > 0) rate_limits.rpm = Number(aRpm);
      if (Number(aToolRpm) > 0) rate_limits.tool_rpm = Number(aToolRpm);
      if (Number(aMaxSession) > 0) rate_limits.max_calls_per_session = Number(aMaxSession);
      if (Number(aMaxParallel) > 0) rate_limits.max_parallel_calls = Number(aMaxParallel);

      const manualHashes = splitCsv(aManualHashes);

      const payload: UpsertMcpAgentInput = {
        name: aName.trim() || cleanId,
        team_id: aTeamId || '',
        auth_kind: aAuthKind,
        auth_config,
        enabled: editingAgent ? editingAgent.enabled : true,
        allowed_servers: aServers,
        allowed_tools: splitCsv(aAllowTools),
        denied_tools: splitCsv(aDenyTools),
        hidden_tools: splitCsv(aHiddenTools),
        allowed_resources: splitCsv(aResources),
        allowed_prompts: splitCsv(aPrompts),
        allowed_methods: splitCsv(aMethods),
        // Preserve matrix & arg rule edits already saved on this agent
        require_approval_tools: editingAgent?.require_approval_tools ?? [],
        tool_arg_rules: editingAgent?.tool_arg_rules ?? {},
        rate_limits,
        metadata: editingAgent?.metadata ?? {},
      };

      if (aAuthKind === 'api_key_sha256') {
        if (manualHashes.length > 0) {
          payload.key_hashes = manualHashes;
        } else if (!editingAgent || existingStoredHashCount === 0) {
          payload.mint_api_key = aMintKey;
        } else if (aRotateKey) {
          payload.rotate_api_key = true;
        }
      }

      const res = await api.upsertMcpAgent(
        cluster.slug,
        cleanId,
        payload,
        editingAgent?.etag
      );
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });

      setAgentOpen(false);
      await onReloadAgents();
      if (res.plaintext_key) {
        setMintedAgentKey({ id: cleanId, plaintext: res.plaintext_key });
        toast.push(`Minted MCP agent "${cleanId}" and synced over Channel 2`);
      } else {
        toast.push(`Saved agent "${cleanId}" across fleet`);
      }
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleAgent = async (a: McpAgentAcl, enabled: boolean) => {
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.upsertMcpAgent(
        cluster.slug,
        a.agent_id,
        { ...toUpsertAgentPayload(a), enabled },
        a.etag
      );
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(`${enabled ? 'Enabled' : 'Disabled'} agent "${a.agent_id}"`);
      await onReloadAgents();
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleRotateKey = async (a: McpAgentAcl) => {
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.upsertMcpAgent(
        cluster.slug,
        a.agent_id,
        { ...toUpsertAgentPayload(a), rotate_api_key: true },
        a.etag
      );
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      await onReloadAgents();
      if (res.plaintext_key) {
        setMintedAgentKey({ id: a.agent_id, plaintext: res.plaintext_key });
      }
      toast.push(`Rotated API key for "${a.agent_id}"`);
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
      const res = await api.deleteMcpAgent(
        cluster.slug,
        deleteTarget.agent_id,
        deleteTarget.etag
      );
      setLastConvergence(res);
      toast.push(`Revoked MCP agent "${deleteTarget.agent_id}"`);
      setDeleteTarget(null);
      await onReloadAgents();
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
      setDeleteTarget(null);
    } finally {
      setBusy(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return agents.filter((a) => {
      if (!q) return true;
      return (
        a.agent_id.toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        (a.team_slug || '').toLowerCase().includes(q) ||
        a.auth_kind.toLowerCase().includes(q)
      );
    });
  }, [agents, search]);

  return (
    <div className="space-y-3">
      {(problem || lastConvergence) && (
        <div className="px-6 pt-4 space-y-2">
          {problem && (
            <ProblemBanner
              problem={problem}
              onDismiss={() => setProblem(null)}
              onReload={onReloadAgents}
            />
          )}
          {lastConvergence && (
            <div className="flex items-center justify-end">
              <ConvergencePill status={lastConvergence} labelPrefix="mcp.agent_acls" />
            </div>
          )}
        </div>
      )}

      {filtered.length === 0 ? (
        <EmptyState
          icon={<Bot size={17} />}
          title={agents.length === 0 ? 'No MCP agents configured' : 'No matching MCP agents'}
          description={
            agents.length === 0
              ? 'Mint least-privilege agent credentials (shunt_mcp_…) or bind JWT/mTLS/header identities synced fleet-wide over Channel 2.'
              : 'No MCP agent matches your current search query.'
          }
          action={
            agents.length === 0 ? (
              <button type="button" className="btn btn-primary" onClick={openNewAgent}>
                <Plus size={14} />
                <span>Create First Agent</span>
              </button>
            ) : undefined
          }
        />
      ) : (
        <div>
          {filtered.map((a) => {
            const approvalCount = a.require_approval_tools?.length || 0;
            const argRuleCount = Object.keys(a.tool_arg_rules || {}).length;
            const hashCount =
              typeof a.auth_config?.hash_count === 'number'
                ? a.auth_config.hash_count
                : 0;

            return (
              <div
                key={a.id}
                className="row-item row-item-clickable flex-wrap gap-3"
                onClick={() => openEditAgent(a)}
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
                  <div className="icon-tile">
                    <Bot
                      size={14}
                      style={{ color: a.enabled ? 'var(--brand)' : 'var(--ink-muted)' }}
                    />
                  </div>
                  <span className="mono text-[13.5px] font-semibold">{a.agent_id}</span>
                  {a.name && a.name !== a.agent_id && (
                    <span className="text-[12.5px]" style={{ color: 'var(--ink-secondary)' }}>
                      ({a.name})
                    </span>
                  )}
                  {a.team_slug && <TagPill dot="info">{a.team_slug}</TagPill>}
                  <TagPill mono>
                    {a.auth_kind}
                    {a.key_prefix ? ` · ${a.key_prefix}…` : ''}
                    {hashCount > 1 ? ` (${hashCount} hashes)` : ''}
                  </TagPill>
                  <TagPill dot={a.allowed_servers.length > 0 ? 'ok' : 'neutral'}>
                    {a.allowed_servers.length > 0
                      ? a.allowed_servers.join(', ')
                      : 'all servers'}
                  </TagPill>
                  {a.denied_tools.length > 0 && (
                    <TagPill dot="danger">{a.denied_tools.length} denied</TagPill>
                  )}
                  {a.hidden_tools.length > 0 && (
                    <TagPill dot="neutral">{a.hidden_tools.length} hidden</TagPill>
                  )}
                  {approvalCount > 0 && (
                    <TagPill dot="warn">{approvalCount} approval</TagPill>
                  )}
                  {argRuleCount > 0 && (
                    <TagPill dot="info">{argRuleCount} arg rule{argRuleCount === 1 ? '' : 's'}</TagPill>
                  )}
                </div>

                <div
                  className="flex flex-wrap items-center gap-3 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onOpenMatrixForAgent(a.agent_id)}
                  >
                    ACL Matrix
                  </button>
                  {a.auth_kind === 'api_key_sha256' && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => void handleRotateKey(a)}
                      title="Rotate API key (mint new shunt_mcp_ token)"
                    >
                      <KeyRound size={12} />
                      <span>Rotate Key</span>
                    </button>
                  )}
                  <StatusIndicator
                    tone={a.enabled ? 'ok' : 'danger'}
                    label={a.enabled ? 'Active' : 'Disabled'}
                  />
                  <ToggleSwitch
                    checked={a.enabled}
                    disabled={busy}
                    label={`Toggle agent ${a.agent_id}`}
                    onChange={(v) => void handleToggleAgent(a, v)}
                  />
                  <button
                    type="button"
                    className="btn-ghost p-1.5"
                    style={{ color: 'var(--ink-muted)' }}
                    aria-label={`Revoke agent ${a.agent_id}`}
                    onClick={() => setDeleteTarget(a)}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* ADD / EDIT AGENT DRAWER */}
      <Drawer
        open={agentOpen}
        onClose={() => setAgentOpen(false)}
        title={editingAgent ? `Edit Agent · ${editingAgent.agent_id}` : 'New MCP Agent'}
        subtitle="Least-privilege credentials and tool permissions synced immediately over Channel 2."
        widthClass="max-w-xl"
      >
        <form noValidate onSubmit={handleSaveAgent} className="space-y-4">
          {problem && <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Agent ID</label>
              <input
                className="input-base mono"
                value={aId}
                disabled={Boolean(editingAgent)}
                onChange={(e) => setAId(slugify(e.target.value))}
                placeholder="ci-triage-bot"
                required
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Display Name</label>
              <input
                className="input-base"
                value={aName}
                onChange={(e) => setAName(e.target.value)}
                placeholder="CI Triage Bot"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Team</label>
              <select
                aria-label="Agent team"
                className="input-base"
                value={aTeamId}
                onChange={(e) => setATeamId(e.target.value)}
              >
                <option value="">No team</option>
                {teams.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.slug})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Auth Kind</label>
              <select
                aria-label="Agent auth kind"
                className="input-base mono text-[13px]"
                value={aAuthKind}
                onChange={(e) => {
                  const nextKind = e.target.value as McpAuthKind;
                  setAAuthKind(nextKind);
                  if (
                    nextKind === 'api_key_sha256' &&
                    editingAgent &&
                    existingStoredHashCount === 0
                  ) {
                    setAMintKey(true);
                    setARotateKey(false);
                  }
                }}
              >
                <option value="api_key_sha256">api_key_sha256 (Bearer Key)</option>
                <option value="jwt_subject">jwt_subject (OIDC/JWT)</option>
                <option value="mtls_cn">mtls_cn (Client Cert)</option>
                <option value="identity_header">identity_header (Trusted Header)</option>
              </select>
            </div>
          </div>

          {/* Conditional Auth Config */}
          <div className="card-subtle p-3.5 space-y-3">
            {aAuthKind === 'api_key_sha256' && (
              <div className="space-y-2.5">
                {editingAgent && existingStoredHashCount > 0 ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-[12.5px]" style={{ color: 'var(--ink-secondary)' }}>
                      Current prefix:{' '}
                      <code className="mono">{editingAgent.key_prefix || '—'}</code> ·{' '}
                      {existingStoredHashCount} stored SHA-256 hash(es)
                    </div>
                    <label className="inline-flex items-center gap-2 text-[12.5px] font-medium cursor-pointer">
                      <input
                        type="checkbox"
                        checked={aRotateKey}
                        onChange={(e) => setARotateKey(e.target.checked)}
                      />
                      <span>Rotate API key on save</span>
                    </label>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {editingAgent && (
                      <div className="text-[12.5px]" style={{ color: 'var(--ink-secondary)' }}>
                        Current prefix:{' '}
                        <code className="mono">{editingAgent.key_prefix || '—'}</code> ·{' '}
                        {existingStoredHashCount} stored SHA-256 hash(es)
                      </div>
                    )}
                    <label className="inline-flex items-center gap-2 text-[12.5px] font-medium cursor-pointer">
                      <input
                        type="checkbox"
                        checked={aMintKey}
                        onChange={(e) => setAMintKey(e.target.checked)}
                      />
                      <span>Mint server-side API key (`shunt_mcp_…`)</span>
                    </label>
                  </div>
                )}
                <div>
                  <label
                    className="block text-[12px] mb-1"
                    style={{ color: 'var(--ink-secondary)' }}
                  >
                    Optional explicit SHA-256 hashes (CSV, leave blank to{' '}
                    {editingAgent && existingStoredHashCount > 0
                      ? 'preserve existing hashes'
                      : 'auto-mint'}
                    )
                  </label>
                  <input
                    className="input-base mono text-[12px]"
                    value={aManualHashes}
                    onChange={(e) => setAManualHashes(e.target.value)}
                    placeholder="sha256:..."
                  />
                </div>
              </div>
            )}

            {aAuthKind === 'jwt_subject' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] mb-1">JWT Issuer (`iss`)</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={aJwtIssuer}
                    onChange={(e) => setAJwtIssuer(e.target.value)}
                    placeholder="https://accounts.google.com"
                  />
                </div>
                <div>
                  <label className="block text-[12px] mb-1">JWT Subject (`sub`)</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={aJwtSubject}
                    onChange={(e) => setAJwtSubject(e.target.value)}
                    placeholder="spiffe://cluster/ns/ci-bot"
                  />
                </div>
              </div>
            )}

            {aAuthKind === 'mtls_cn' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] mb-1">Client Cert CN</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={aMtlsCn}
                    onChange={(e) => setAMtlsCn(e.target.value)}
                    placeholder="ci-triage-bot.prod.internal"
                  />
                </div>
                <div>
                  <label className="block text-[12px] mb-1">SAN (Optional)</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={aMtlsSan}
                    onChange={(e) => setAMtlsSan(e.target.value)}
                    placeholder="spiffe://prod/ci-triage-bot"
                  />
                </div>
              </div>
            )}

            {aAuthKind === 'identity_header' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] mb-1">Header Name</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={aIdHeader}
                    onChange={(e) => setAIdHeader(e.target.value)}
                    placeholder="x-agent-id"
                  />
                </div>
                <div>
                  <label className="block text-[12px] mb-1">Expected Value</label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={aIdValue}
                    onChange={(e) => setAIdValue(e.target.value)}
                    placeholder="ci-triage-bot"
                  />
                </div>
              </div>
            )}
          </div>

          {servers.length > 0 && (
            <div className="space-y-1.5">
              <label className="block text-[12.5px] font-medium">Allowed MCP Servers</label>
              <div className="flex flex-wrap gap-1.5">
                {servers.map((s) => {
                  const active = aServers.includes(s.slug);
                  return (
                    <button
                      key={s.slug}
                      type="button"
                      onClick={() =>
                        setAServers(
                          active
                            ? aServers.filter((x) => x !== s.slug)
                            : [...aServers, s.slug]
                        )
                      }
                      className="btn btn-sm mono"
                      style={{
                        background: active ? 'var(--brand-soft)' : 'var(--sheet)',
                        borderColor: active ? 'var(--brand-border)' : 'var(--border)',
                        color: active ? 'var(--brand)' : 'var(--ink-secondary)',
                      }}
                    >
                      {active && <Check size={11} />}
                      <span>{s.slug}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div>
            <label className="block text-[12.5px] font-medium mb-1">
              Allowed Tool Globs (CSV, blank = all on allowed servers)
            </label>
            <input
              className="input-base mono text-[13px]"
              value={aAllowTools}
              onChange={(e) => setAAllowTools(e.target.value)}
              placeholder="github__get_*, github__list_*"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">
                Denied Tool Globs (CSV)
              </label>
              <input
                className="input-base mono text-[13px]"
                value={aDenyTools}
                onChange={(e) => setADenyTools(e.target.value)}
                placeholder="*delete*, *drop*"
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">
                Hidden from tools/list (CSV)
              </label>
              <input
                className="input-base mono text-[13px]"
                value={aHiddenTools}
                onChange={(e) => setAHiddenTools(e.target.value)}
                placeholder="*secret*, *admin*"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">Allowed Resources</label>
              <input
                className="input-base mono text-[12.5px]"
                value={aResources}
                onChange={(e) => setAResources(e.target.value)}
                placeholder="github://*"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Allowed Prompts</label>
              <input
                className="input-base mono text-[12.5px]"
                value={aPrompts}
                onChange={(e) => setAPrompts(e.target.value)}
                placeholder="triage_*"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Allowed Methods</label>
              <input
                className="input-base mono text-[12.5px]"
                value={aMethods}
                onChange={(e) => setAMethods(e.target.value)}
                placeholder="tools/list, tools/call"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">RPM</label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={aRpm}
                onChange={(e) => setARpm(e.target.value)}
                placeholder="120"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Tool Calls / Min</label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={aToolRpm}
                onChange={(e) => setAToolRpm(e.target.value)}
                placeholder="30"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Max / Session</label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={aMaxSession}
                onChange={(e) => setAMaxSession(e.target.value)}
                placeholder="50"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Max Parallel</label>
              <input
                type="number"
                className="input-base mono text-[13px]"
                value={aMaxParallel}
                onChange={(e) => setAMaxParallel(e.target.value)}
                placeholder="4"
              />
            </div>
          </div>

          <div
            className="flex justify-end gap-2.5 pt-3"
            style={{ borderTop: '1px solid var(--border-row)' }}
          >
            <button type="button" className="btn" onClick={() => setAgentOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? (
                <>
                  <RefreshCw size={13} className="animate-spin" />
                  <span>Syncing…</span>
                </>
              ) : (
                <>
                  <Zap size={13} />
                  <span>
                    {editingAgent ? 'Save & Sync' : 'Mint & Sync Agent'}
                  </span>
                </>
              )}
            </button>
          </div>
        </form>
      </Drawer>

      {/* MINTED AGENT KEY MODAL */}
      <Modal
        open={Boolean(mintedAgentKey)}
        onClose={() => setMintedAgentKey(null)}
        title={`Agent "${mintedAgentKey?.id || ''}" key is live`}
        subtitle="Copy this token now — only its SHA-256 hash is stored on the server."
      >
        {mintedAgentKey && (
          <div className="space-y-4">
            <div className="flex items-center gap-2">
              <code className="code-block flex-1 py-2.5 break-all">
                {mintedAgentKey.plaintext}
              </code>
              <CopyButton text={mintedAgentKey.plaintext} label="Copy" />
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setMintedAgentKey(null)}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
        busy={busy}
        title={`Revoke MCP Agent "${deleteTarget?.agent_id || ''}"`}
        message={`Immediately revoke "${deleteTarget?.agent_id || ''}" and delete its Channel 2 ACL across all connected nodes?`}
        confirmLabel="Revoke Agent"
      />
    </div>
  );
}
