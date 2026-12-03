import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Inbox,
  Radio,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  api,
  Cluster,
  ConvergenceStatus,
  formatRelativeTime,
  formatTimeUntil,
  McpApprovalGrantScope,
  McpApprovalRecord,
} from '../../lib/api';
import {
  CopyButton,
  EmptyState,
  SegmentedTabs,
  TagPill,
  useToast,
} from '../ui';
import {
  ApprovalStatusBadge,
  ConvergencePill,
  formatError,
  ProblemBanner,
  ProblemState,
} from './McpShared';

type ApprovalFilterStatus =
  | 'pending'
  | 'approved'
  | 'denied'
  | 'consumed'
  | 'expired'
  | 'all';

interface DraftDecisionState {
  scope: McpApprovalGrantScope;
  ttlSecs: string;
  rationale: string;
}

export function McpApprovalsTab({
  cluster,
  approvals,
  sseState,
  search,
  onApprovalMutated,
  onReloadApprovals,
}: {
  cluster: Cluster;
  approvals: McpApprovalRecord[];
  sseState: 'connecting' | 'open' | 'reconnecting';
  search: string;
  onApprovalMutated: (rec: McpApprovalRecord) => void;
  onReloadApprovals: () => Promise<void>;
}) {
  const toast = useToast();
  const [statusFilter, setStatusFilter] = useState<ApprovalFilterStatus>('pending');
  const [principalFilter, setPrincipalFilter] = useState('');
  const [drafts, setDrafts] = useState<Record<string, DraftDecisionState>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  const principals = useMemo(() => {
    const s = new Set<string>();
    for (const a of approvals) {
      if (a.principal_id) s.add(a.principal_id);
    }
    return Array.from(s).sort();
  }, [approvals]);

  const counts = useMemo(() => {
    const c: Record<ApprovalFilterStatus, number> = {
      pending: 0,
      approved: 0,
      denied: 0,
      consumed: 0,
      expired: 0,
      all: approvals.length,
    };
    for (const a of approvals) {
      if (a.status === 'pending') c.pending += 1;
      else if (a.status === 'approved') c.approved += 1;
      else if (a.status === 'denied') c.denied += 1;
      else if (a.status === 'consumed') c.consumed += 1;
      else if (a.status === 'expired') c.expired += 1;
    }
    return c;
  }, [approvals]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...approvals]
      .filter((a) => {
        if (statusFilter !== 'all' && a.status !== statusFilter) return false;
        if (principalFilter && a.principal_id !== principalFilter) return false;
        if (
          q &&
          !a.tool_name.toLowerCase().includes(q) &&
          !a.server_name.toLowerCase().includes(q) &&
          !a.principal_id.toLowerCase().includes(q) &&
          !a.id.toLowerCase().includes(q) &&
          !a.canonical_args_sha256.toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      })
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  }, [approvals, statusFilter, principalFilter, search]);

  const getDraft = (rec: McpApprovalRecord): DraftDecisionState => {
    if (drafts[rec.id]) return drafts[rec.id];
    return {
      scope: 'single_use',
      ttlSecs: '300',
      rationale: '',
    };
  };

  const setDraft = (id: string, patch: Partial<DraftDecisionState>, base: DraftDecisionState) => {
    setDrafts((prev) => ({
      ...prev,
      [id]: { ...base, ...patch },
    }));
  };

  const handleDecision = async (
    rec: McpApprovalRecord,
    action: 'approve' | 'deny'
  ) => {
    const d = getDraft(rec);
    const canSession = Boolean(rec.allow_session_grant && rec.session_id?.trim());
    const chosenScope: McpApprovalGrantScope =
      d.scope === 'session_tool' && canSession ? 'session_tool' : 'single_use';
    const ttlNum = Math.min(86400, Math.max(10, Number(d.ttlSecs) || (chosenScope === 'session_tool' ? 900 : 300)));

    setBusyId(rec.id);
    setProblem(null);
    try {
      const res =
        action === 'approve'
          ? await api.approveMcpApproval(
              cluster.slug,
              rec.id,
              {
                scope: chosenScope,
                ttl_secs: ttlNum,
                ...(d.rationale.trim() ? { rationale: d.rationale.trim() } : {}),
              },
              rec.etag
            )
          : await api.denyMcpApproval(
              cluster.slug,
              rec.id,
              {
                ...(d.rationale.trim() ? { rationale: d.rationale.trim() } : {}),
              },
              rec.etag
            );
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      onApprovalMutated(res.approval);
      toast.push(
        action === 'approve'
          ? `Approved "${rec.tool_name}" (${chosenScope})`
          : `Denied "${rec.tool_name}"`
      );
    } catch (err) {
      const p = formatError(err);
      setProblem(p);
      toast.push(p.message, 'error');
      await onReloadApprovals();
    } finally {
      setBusyId((cur) => (cur === rec.id ? null : cur));
    }
  };

  return (
    <div className="space-y-4">
      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={onReloadApprovals}
          />
        </div>
      )}

      {/* Toolbar */}
      <div
        className="px-6 py-3 flex flex-wrap items-center justify-between gap-3"
        style={{ borderBottom: '1px solid var(--border-row)' }}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <SegmentedTabs
            value={statusFilter}
            onChange={(next) => {
              setProblem(null);
              setStatusFilter(next);
            }}
            items={[
              { id: 'pending', label: 'Pending', count: counts.pending },
              { id: 'approved', label: 'Approved', count: counts.approved },
              { id: 'consumed', label: 'Consumed', count: counts.consumed },
              { id: 'denied', label: 'Denied', count: counts.denied },
              { id: 'expired', label: 'Expired', count: counts.expired },
              { id: 'all', label: 'All', count: counts.all },
            ]}
          />

          <select
            aria-label="Filter approvals by agent principal"
            className="input-base mono text-[12.5px] py-1.5 w-auto min-w-[150px]"
            value={principalFilter}
            onChange={(e) => {
              setProblem(null);
              setPrincipalFilter(e.target.value);
            }}
          >
            <option value="">All principals</option>
            {principals.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {lastConvergence && <ConvergencePill status={lastConvergence} />}
          <TagPill dot={sseState === 'open' ? 'ok' : 'warn'}>
            <Radio
              size={11}
              style={{ color: sseState === 'open' ? 'var(--ok)' : 'var(--warn)' }}
            />
            <span>
              {sseState === 'open'
                ? 'Live SSE connected'
                : sseState === 'connecting'
                  ? 'Connecting SSE…'
                  : 'Reconnecting SSE…'}
            </span>
          </TagPill>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setProblem(null);
              void onReloadApprovals();
            }}
          >
            <RefreshCw size={12} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Approval List */}
      {filtered.length === 0 ? (
        <EmptyState
          icon={<Inbox size={17} />}
          title={
            statusFilter === 'pending'
              ? 'No pending approvals'
              : `No ${statusFilter === 'all' ? '' : statusFilter} approvals`
          }
          description="When an MCP agent invokes a tool gated by require_approval_tools (Async or Hold/Wait), requests appear here in real time bound to canonical_args_sha256."
        />
      ) : (
        <div className="divide-y" style={{ borderColor: 'var(--border-row)' }}>
          {filtered.map((rec) => {
            const draft = getDraft(rec);
            const canSessionGrant = Boolean(
              rec.allow_session_grant && rec.session_id?.trim()
            );
            const isPending = rec.status === 'pending';

            return (
              <div key={rec.id} className="px-6 py-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <ApprovalStatusBadge status={rec.status} />
                      <span className="mono text-[14px] font-semibold break-all">
                        {rec.tool_name}
                      </span>
                      <TagPill mono dot="info">
                        {rec.server_name}
                      </TagPill>
                      <TagPill mono dot="brand">
                        agent:{rec.principal_id}
                      </TagPill>
                      <TagPill dot={rec.mode === 'hold_wait' ? 'warn' : 'neutral'}>
                        {rec.mode === 'hold_wait'
                          ? `Hold/Wait (${rec.wait_timeout_secs}s)`
                          : 'Async'}
                      </TagPill>
                    </div>

                    <div
                      className="flex flex-wrap items-center gap-3 text-[12px]"
                      style={{ color: 'var(--ink-muted)' }}
                    >
                      <span className="mono">id: {rec.id}</span>
                      {rec.session_id && (
                        <span className="mono">session: {rec.session_id}</span>
                      )}
                      {rec.requested_by_node_id && (
                        <span className="mono">node: {rec.requested_by_node_id}</span>
                      )}
                      <span>requested {formatRelativeTime(rec.created_at)}</span>
                      {rec.expires_at && (
                        <span className="inline-flex items-center gap-1">
                          <Clock size={11} />
                          expires {formatTimeUntil(rec.expires_at)}
                        </span>
                      )}
                    </div>
                  </div>

                  {rec.approver_roles.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                        Approver roles:
                      </span>
                      {rec.approver_roles.map((role) => (
                        <TagPill key={role} mono>
                          {role}
                        </TagPill>
                      ))}
                    </div>
                  )}
                </div>

                {/* Canonical SHA-256 + Redacted Arguments */}
                <div className="card-subtle p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                        canonical_args_sha256:
                      </span>
                      <code className="mono text-[11.5px] break-all">
                        {rec.canonical_args_sha256}
                      </code>
                    </div>
                    <CopyButton text={rec.canonical_args_sha256} label="Copy SHA-256" />
                  </div>
                  <pre className="code-block text-[11.5px] m-0 max-h-52 overflow-auto">
                    {JSON.stringify(rec.arguments_redacted ?? {}, null, 2)}
                  </pre>
                </div>

                {/* Pending Decision Controls OR Decision Audit Metadata */}
                {isPending ? (
                  <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3 pt-1">
                    <div className="flex flex-wrap items-end gap-3 flex-1">
                      <div className="min-w-[210px]">
                        <label
                          className="block text-[12px] mb-1"
                          style={{ color: 'var(--ink-secondary)' }}
                        >
                          Grant Scope
                        </label>
                        <select
                          aria-label={`Grant scope for ${rec.id}`}
                          className="input-base text-[12.5px] py-1.5"
                          value={
                            canSessionGrant ? draft.scope : 'single_use'
                          }
                          onChange={(e) => {
                            const nextScope = e.target.value as McpApprovalGrantScope;
                            setDraft(
                              rec.id,
                              {
                                scope: nextScope,
                                ttlSecs: nextScope === 'session_tool' ? '900' : '300',
                              },
                              draft
                            );
                          }}
                        >
                          <option value="single_use">
                            Single-Use (Pinned to SHA-256)
                          </option>
                          <option
                            value="session_tool"
                            disabled={!canSessionGrant}
                          >
                            Session Tool Grant
                            {!rec.allow_session_grant
                              ? ' (disallowed by policy)'
                              : !rec.session_id
                                ? ' (requires Mcp-Session-Id)'
                                : ''}
                          </option>
                        </select>
                      </div>

                      <div className="w-28">
                        <label
                          className="block text-[12px] mb-1"
                          style={{ color: 'var(--ink-secondary)' }}
                        >
                          TTL (secs)
                        </label>
                        <input
                          type="number"
                          min={10}
                          max={86400}
                          aria-label={`TTL seconds for ${rec.id}`}
                          className="input-base mono text-[12.5px] py-1.5"
                          value={draft.ttlSecs}
                          onChange={(e) =>
                            setDraft(rec.id, { ttlSecs: e.target.value }, draft)
                          }
                        />
                      </div>

                      <div className="flex-1 min-w-[200px]">
                        <label
                          className="block text-[12px] mb-1"
                          style={{ color: 'var(--ink-secondary)' }}
                        >
                          Rationale (Optional)
                        </label>
                        <input
                          aria-label={`Rationale for ${rec.id}`}
                          className="input-base text-[12.5px] py-1.5"
                          value={draft.rationale}
                          onChange={(e) =>
                            setDraft(rec.id, { rationale: e.target.value }, draft)
                          }
                          placeholder="Verified blast radius & ticket ID"
                        />
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={busyId === rec.id}
                        onClick={() => void handleDecision(rec, 'deny')}
                      >
                        <XCircle size={13} />
                        <span>Deny</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-brand"
                        disabled={busyId === rec.id}
                        onClick={() => void handleDecision(rec, 'approve')}
                      >
                        <CheckCircle2 size={13} />
                        <span>{busyId === rec.id ? 'Syncing…' : 'Approve'}</span>
                      </button>
                    </div>
                  </div>
                ) : (
                  <div
                    className="flex flex-wrap items-center gap-3 text-[12px]"
                    style={{ color: 'var(--ink-secondary)' }}
                  >
                    {rec.grant_scope && (
                      <TagPill mono>
                        <ShieldCheck size={11} />
                        <span>{rec.grant_scope}</span>
                      </TagPill>
                    )}
                    <span>
                      uses: <strong className="mono">{rec.uses_count}/{rec.max_uses}</strong>
                    </span>
                    {rec.decided_by && (
                      <span>
                        decided by <strong className="mono">{rec.decided_by}</strong>{' '}
                        {rec.decided_at ? formatRelativeTime(rec.decided_at) : ''}
                      </span>
                    )}
                    {rec.consumed_by_node_id && (
                      <span className="mono">
                        consumed by {rec.consumed_by_node_id}
                      </span>
                    )}
                    {rec.rationale && (
                      <span className="italic">“{rec.rationale}”</span>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
