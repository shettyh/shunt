import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FileCode2,
  GitCompareArrows,
  History,
  RefreshCw,
  Rocket,
  RotateCcw,
  ShieldCheck,
  Target,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  Cluster,
  formatRelativeTime,
  RevisionDiffResult,
  shortDigest,
  TopologyRevision,
  ValidateDraftResult,
} from '../lib/api';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import {
  CopyButton,
  Drawer,
  EmptyState,
  Modal,
  StatusIndicator,
  TagPill,
  useToast,
} from '../components/ui';
import { formatError, ProblemBanner, ProblemState } from '../components/ai/AiShared';

export function ReleasesPage({
  cluster,
  headerCtx,
  revisions,
  validation,
  hasPendingChanges,
  onOpenPublish,
  onChanged,
}: {
  cluster: Cluster;
  headerCtx: ClusterHeaderContext;
  revisions: TopologyRevision[];
  validation: ValidateDraftResult | null;
  hasPendingChanges: boolean;
  onOpenPublish: () => void;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const [inspectRev, setInspectRev] = useState<TopologyRevision | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onChanged();
    } finally {
      setRefreshing(false);
    }
  };

  // Diff Drawer State
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffTarget, setDiffTarget] = useState<string>('');
  const [diffAgainst, setDiffAgainst] = useState<string>('');
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffResult, setDiffResult] = useState<RevisionDiffResult | null>(null);
  const [diffError, setDiffError] = useState<string | null>(null);

  // Rollback Modal State
  const [rollbackRev, setRollbackRev] = useState<number | null>(null);
  const [rollbackRing, setRollbackRing] = useState('*');
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackError, setRollbackError] = useState<ProblemState | null>(null);

  // Custom Ring Targeting Modal State
  const [targetRev, setTargetRev] = useState<number | null>(null);
  const [targetRing, setTargetRing] = useState('ring=canary');
  const [targeting, setTargeting] = useState(false);
  const [targetError, setTargetError] = useState<ProblemState | null>(null);

  const clusterSlugRef = useRef(cluster.slug);
  clusterSlugRef.current = cluster.slug;
  const diffReqIdRef = useRef(0);

  useEffect(() => {
    diffReqIdRef.current += 1;
    setInspectRev(null);
    setDiffOpen(false);
    setDiffTarget('');
    setDiffAgainst('');
    setDiffLoading(false);
    setDiffResult(null);
    setDiffError(null);
    setRollbackRev(null);
    setRollbackRing('*');
    setRollbackError(null);
    setTargetRev(null);
    setTargetRing('ring=canary');
    setTargetError(null);
  }, [cluster.slug]);

  const fetchDiff = async (target: string, against?: string) => {
    const reqId = ++diffReqIdRef.current;
    const targetSlug = cluster.slug;
    setDiffTarget(target);
    setDiffLoading(true);
    setDiffError(null);
    try {
      const res = await api.diffRevisions(targetSlug, target, against);
      if (reqId !== diffReqIdRef.current || clusterSlugRef.current !== targetSlug) return;
      setDiffResult(res);
      setDiffAgainst(res.against);
    } catch (err) {
      if (reqId !== diffReqIdRef.current || clusterSlugRef.current !== targetSlug) return;
      setDiffError(err instanceof ApiProblemError ? err.message : String(err));
      setDiffResult(null);
    } finally {
      if (reqId === diffReqIdRef.current && clusterSlugRef.current === targetSlug) {
        setDiffLoading(false);
      }
    }
  };

  const openDiff = (target: string, against?: string) => {
    setDiffOpen(true);
    setDiffResult(null);
    void fetchDiff(target, against);
  };

  const handleConfirmRollback = async (e: React.FormEvent) => {
    e.preventDefault();
    if (rollbackRev === null || rollingBack) return;
    const cleanRing = rollbackRing.trim();
    if (!cleanRing) {
      setRollbackError({ message: 'Target Ring Selector is required (e.g. * or ring=canary).' });
      return;
    }
    setRollbackError(null);
    setRollingBack(true);
    try {
      await api.rollbackRevision(cluster.slug, rollbackRev, cleanRing);
      toast.push(`Rolled back ring "${cleanRing}" to Release v${rollbackRev} (Live policies untouched)`);
      setRollbackRev(null);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setRollbackError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setRollingBack(false);
    }
  };

  const handlePromote = async (rev: number, ring = '*') => {
    try {
      await api.promoteRevision(cluster.slug, rev, ring);
      toast.push(`Promoted Release v${rev} to ${ring === '*' ? 'all nodes (*)' : ring}`);
      await onChanged();
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    }
  };

  const handleConfirmTargetRing = async (e: React.FormEvent) => {
    e.preventDefault();
    if (targetRev === null || targeting) return;
    const cleanRing = targetRing.trim();
    if (!cleanRing) {
      setTargetError({ message: 'Ring Selector is required (e.g. ring=canary or *).' });
      return;
    }
    setTargetError(null);
    setTargeting(true);
    try {
      await api.promoteRevision(cluster.slug, targetRev, cleanRing);
      toast.push(`Promoted Release v${targetRev} to ${cleanRing === '*' ? 'all nodes (*)' : cleanRing}`);
      setTargetRev(null);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setTargetError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setTargeting(false);
    }
  };

  const ringEntries = Object.entries(cluster.ring_assignments || {});

  return (
    <div>
      <PageHeader
        title="Releases"
        badge={
          hasPendingChanges ? (
            <TagPill dot="brand">Unpublished draft changes</TagPill>
          ) : (
            <StatusIndicator tone="ok" label="Draft matches live" />
          )
        }
        ctx={headerCtx}
        secondaryAction={
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn h-8 px-2.5"
              onClick={handleRefresh}
              title="Refresh"
              aria-label="Refresh"
            >
              <RefreshCw size={13} className={refreshing ? 'animate-spin' : ''} />
            </button>
            {hasPendingChanges && (
              <button
                type="button"
                className="btn h-8"
                onClick={() => openDiff('draft')}
              >
                <GitCompareArrows size={13} />
                <span>Diff Draft</span>
              </button>
            )}
          </div>
        }
        primaryAction={
          <button
            type="button"
            className="btn btn-brand h-8"
            disabled={!validation?.valid}
            onClick={onOpenPublish}
          >
            <Rocket size={13} />
            <span>Publish release</span>
          </button>
        }
      />

      {/* Ring Assignments & Pre-Publish Validation Summary Strip */}
      <div
        className="px-6 py-2.5 flex flex-wrap items-center justify-between gap-3 text-[12.5px]"
        style={{ borderBottom: '1px solid var(--border-row)', background: 'var(--surface-subtle)' }}
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium" style={{ color: 'var(--ink-muted)' }}>
            Active rings:
          </span>
          {ringEntries.length === 0 ? (
            <span style={{ color: 'var(--ink-muted)' }}>None assigned yet</span>
          ) : (
            ringEntries.map(([ring, rev]) => (
              <TagPill key={ring} mono dot={ring === '*' ? 'ok' : 'brand'}>
                {ring} → v{rev}
              </TagPill>
            ))
          )}
        </div>
        {validation && (
          <div className="flex flex-wrap items-center gap-2 mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
            <span>{validation.route_count} routes</span>
            <span>·</span>
            <span>{validation.upstream_count} upstreams</span>
            {validation.errors > 0 && <TagPill dot="danger" mono>{validation.errors} errors</TagPill>}
            {validation.warnings > 0 && <TagPill dot="warn" mono>{validation.warnings} warnings</TagPill>}
          </div>
        )}
      </div>

      {/* Safe Rollback Note + Diagnostics */}
      {validation && validation.diagnostics.length > 0 && (
        <div
          className="px-6 py-3.5 space-y-2"
          style={{ borderBottom: '1px solid var(--border-row)', background: 'var(--surface-subtle)' }}
        >
          <div className="flex items-center gap-2 text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            <AlertTriangle size={13} style={{ color: validation.valid ? 'var(--warn)' : 'var(--danger)' }} />
            <span>shunt verify diagnostics ({validation.diagnostics.length})</span>
          </div>
          {validation.diagnostics.map((d, idx) => (
            <div key={idx} className="text-[13px] flex items-start gap-2.5">
              <TagPill dot={d.severity === 'error' ? 'danger' : 'warn'} mono>
                {d.rule}
              </TagPill>
              <span style={{ color: 'var(--ink-secondary)' }}>{d.message}</span>
            </div>
          ))}
        </div>
      )}

      <div
        className="px-6 py-3 flex items-center gap-2.5 text-[12.5px]"
        style={{ borderBottom: '1px solid var(--border-row)', color: 'var(--ink-muted)' }}
      >
        <ShieldCheck size={14} style={{ color: 'var(--ok)' }} className="shrink-0" />
        <span>
          Immutable Ed25519-signed releases. Rolling back a release never un-revokes virtual keys, budgets, MCP agent ACLs, or emergency kill-switches.
        </span>
      </div>

      {revisions.length === 0 ? (
        <EmptyState
          icon={<History size={17} />}
          title="No releases published yet"
          description="Validate your draft with shunt verify and publish Release v1 so connected nodes pull your configuration."
          action={
            <button
              type="button"
              className="btn btn-brand"
              disabled={!validation?.valid}
              onClick={onOpenPublish}
            >
              <Rocket size={14} />
              <span>Publish Release v1</span>
            </button>
          }
        />
      ) : (
        <div>
          {revisions.map((rev) => {
            const activeRings = Object.entries(cluster.ring_assignments)
              .filter(([, r]) => r === rev.revision)
              .map(([k]) => k);
            const isDefaultActive = cluster.ring_assignments['*'] === rev.revision;
            return (
              <div key={rev.id} className="row-item flex-wrap">
                <div className="flex items-center gap-3 min-w-0">
                  <div
                    className="icon-tile mono text-[12px] font-semibold"
                    style={{
                      borderColor: isDefaultActive ? 'var(--brand-border)' : 'var(--border)',
                      background: isDefaultActive ? 'var(--brand-soft)' : 'var(--sheet)',
                      color: isDefaultActive ? 'var(--brand)' : 'var(--ink-secondary)',
                    }}
                  >
                    v{rev.revision}
                  </div>
                  <div className="min-w-0 flex flex-wrap items-center gap-2">
                    <span className="text-[13.5px] font-medium truncate">
                      {rev.notes || `Release v${rev.revision}`}
                    </span>
                    <span className="mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                      {shortDigest(rev.digest)}
                    </span>
                    {activeRings.map((ring) => (
                      <TagPill key={ring} dot={ring === '*' ? 'ok' : 'brand'} mono>
                        {ring === '*' ? 'live (*)' : ring}
                      </TagPill>
                    ))}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <span className="hidden lg:inline text-[12px] mr-2" style={{ color: 'var(--ink-muted)' }}>
                    {rev.published_by} · {formatRelativeTime(rev.created_at)}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => openDiff(String(rev.revision))}
                  >
                    <GitCompareArrows size={13} />
                    <span>Diff</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setInspectRev(rev)}
                  >
                    <FileCode2 size={13} />
                    <span>TOML</span>
                  </button>
                  <a
                    href={`/api/v1/clusters/${cluster.slug}/revisions/${rev.revision}/export.toml`}
                    className="btn btn-sm no-underline"
                    title="Download shunt.toml"
                  >
                    <Download size={13} />
                  </a>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setTargetRev(rev.revision);
                      setTargetRing('ring=canary');
                    }}
                    title="Assign this revision to a specific canary ring"
                  >
                    <Target size={13} />
                    <span>Target ring</span>
                  </button>
                  {!isDefaultActive && activeRings.length > 0 && (
                    <button
                      type="button"
                      className="btn btn-sm btn-brand"
                      onClick={() => handlePromote(rev.revision, '*')}
                    >
                      Promote to *
                    </button>
                  )}
                  {!isDefaultActive && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        setRollbackRev(rev.revision);
                        setRollbackRing('*');
                      }}
                    >
                      <RotateCcw size={13} />
                      <span>Rollback</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* TOML Drawer */}
      <Drawer
        open={Boolean(inspectRev)}
        onClose={() => setInspectRev(null)}
        title={`Release v${inspectRev?.revision} — Canonical shunt.toml`}
        subtitle={`Digest ${shortDigest(inspectRev?.digest || '')} · Ed25519 signed`}
        widthClass="max-w-2xl"
      >
        {inspectRev && (
          <div className="space-y-3">
            <div className="flex justify-end">
              <CopyButton text={inspectRev.compiled_toml} label="Copy TOML" />
            </div>
            <pre className="code-block m-0">{inspectRev.compiled_toml}</pre>
          </div>
        )}
      </Drawer>

      {/* Structured + Unified TOML Diff Drawer */}
      <Drawer
        open={diffOpen}
        onClose={() => setDiffOpen(false)}
        title={`Diff · ${diffTarget === 'draft' ? 'Current Draft' : `Release v${diffTarget}`}`}
        subtitle="Structured resource diff and redacted canonical shunt.toml comparison."
        widthClass="max-w-3xl"
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <label className="text-[12.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                Compare against:
              </label>
              <select
                className="input-base mono text-[12.5px] w-44"
                value={diffAgainst}
                onChange={(e) => fetchDiff(diffTarget, e.target.value)}
              >
                <option value="0">v0 (empty)</option>
                {revisions
                  .filter((r) => String(r.revision) !== diffTarget)
                  .map((r) => (
                    <option key={r.id} value={String(r.revision)}>
                      v{r.revision} {cluster.ring_assignments['*'] === r.revision ? '(live *)' : ''}
                    </option>
                  ))}
                {diffTarget !== 'draft' && <option value="draft">Current Draft</option>}
              </select>
            </div>

            {diffResult && (
              <div className="flex flex-wrap items-center gap-2">
                <TagPill dot="ok" mono>+{diffResult.structured.summary.added} added</TagPill>
                <TagPill dot="brand" mono>~{diffResult.structured.summary.modified} modified</TagPill>
                <TagPill dot="danger" mono>-{diffResult.structured.summary.removed} removed</TagPill>
                <CopyButton text={diffResult.unified_toml_diff || ''} label="Copy Diff" />
              </div>
            )}
          </div>

          {diffLoading && (
            <div className="py-10 text-center text-[13px]" style={{ color: 'var(--ink-muted)' }}>
              Computing structured and unified TOML diff…
            </div>
          )}

          {diffError && (
            <div
              className="p-3 rounded-lg text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                border: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              {diffError}
            </div>
          )}

          {diffResult && !diffLoading && (
            <div className="space-y-4">
              {/* Digests */}
              <div className="text-[12px] mono flex flex-wrap items-center gap-2" style={{ color: 'var(--ink-muted)' }}>
                <span>base: {shortDigest(diffResult.base_digest || '')}</span>
                <span>→</span>
                <span>target: {shortDigest(diffResult.target_digest || '')}</span>
              </div>

              {/* Structured Changes (always expanded for <= 25 items so slugs/paths render immediately) */}
              <section className="space-y-2">
                <h3 className="m-0 text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                  Structured Resource Changes ({diffResult.structured.changes.length})
                </h3>
                {diffResult.structured.changes.length === 0 ? (
                  <div className="card-subtle p-3 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                    No resource changes between {diffResult.against} and {diffResult.revision}.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {diffResult.structured.changes.map((c, idx) => (
                      <div key={`${c.kind}-${c.slug}-${idx}`} className="card-quiet p-3 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <TagPill mono>{c.kind}</TagPill>
                            <span className="mono text-[13px] font-semibold">{c.slug}</span>
                          </div>
                          <TagPill
                            dot={c.change === 'added' ? 'ok' : c.change === 'removed' ? 'danger' : 'brand'}
                            mono
                          >
                            {c.change}
                          </TagPill>
                        </div>
                        {diffResult.structured.changes.length <= 25 && (
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11.5px] mono">
                            {c.before !== undefined && c.before !== null && (
                              <pre className="code-block m-0 p-2 max-h-40 overflow-auto">
                                {JSON.stringify(c.before, null, 2)}
                              </pre>
                            )}
                            {c.after !== undefined && c.after !== null && (
                              <pre className="code-block m-0 p-2 max-h-40 overflow-auto">
                                {JSON.stringify(c.after, null, 2)}
                              </pre>
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* Unified TOML Diff */}
              <section className="space-y-2">
                <h3 className="m-0 text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                  Unified shunt.toml Diff
                </h3>
                <pre className="code-block m-0 p-0 overflow-x-auto max-h-[45vh]">
                  {(diffResult.unified_toml_diff || '# No textual TOML differences')
                    .split('\n')
                    .map((line, i) => {
                      const cls = line.startsWith('@@')
                        ? 'diff-line-hunk'
                        : line.startsWith('+') && !line.startsWith('+++')
                          ? 'diff-line-add'
                          : line.startsWith('-') && !line.startsWith('---')
                            ? 'diff-line-del'
                            : '';
                      return (
                        <div key={i} className={`px-3 py-0.5 ${cls}`}>
                          {line || ' '}
                        </div>
                      );
                    })}
                </pre>
              </section>
            </div>
          )}
        </div>
      </Drawer>

      {/* Channel-2-Safe Rollback Confirmation Modal */}
      <Modal
        open={rollbackRev !== null}
        onClose={() => {
          setRollbackRev(null);
          setRollbackError(null);
        }}
        title={`Roll back to Release v${rollbackRev ?? ''}`}
        subtitle={`Reassign ring traffic on cluster "${cluster.slug}" to signed Release v${rollbackRev ?? ''}.`}
      >
        <form noValidate onSubmit={handleConfirmRollback} className="space-y-4">
          {rollbackError && (
            <ProblemBanner problem={rollbackError} onDismiss={() => setRollbackError(null)} />
          )}
          <div
            className="p-3.5 rounded-lg flex items-start gap-2.5 text-[13px]"
            style={{
              background: 'var(--ok-soft)',
              border: '1px solid var(--ok-border)',
              color: 'var(--ink)',
            }}
          >
            <ShieldCheck size={16} style={{ color: 'var(--ok)' }} className="mt-0.5 shrink-0" />
            <span>
              Virtual keys, MCP agent ACLs, and active kill-switches will NOT be reverted. Only Channel 1 topology routing is switched.
            </span>
          </div>

          <div>
            <label className="block text-[12.5px] font-medium mb-1">Target Ring Selector</label>
            <input
              className="input-base mono"
              value={rollbackRing}
              onChange={(e) => {
                setRollbackRing(e.target.value);
                if (rollbackError) setRollbackError(null);
              }}
              placeholder="*"
            />
            <div className="flex gap-2 mt-2">
              <button type="button" className="btn btn-sm" onClick={() => setRollbackRing('*')}>
                * (All Nodes)
              </button>
              <button type="button" className="btn btn-sm" onClick={() => setRollbackRing('ring=canary')}>
                ring=canary
              </button>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="btn"
              onClick={() => {
                setRollbackRev(null);
                setRollbackError(null);
              }}
              disabled={rollingBack}
            >
              Cancel
            </button>
            <button type="submit" className="btn btn-brand" disabled={rollingBack}>
              <RotateCcw size={14} />
              <span>{rollingBack ? 'Rolling back…' : 'Confirm Rollback'}</span>
            </button>
          </div>
        </form>
      </Modal>

      {/* Target Custom Ring Modal */}
      <Modal
        open={targetRev !== null}
        onClose={() => {
          setTargetRev(null);
          setTargetError(null);
        }}
        title={`Assign Release v${targetRev ?? ''} to Ring`}
        subtitle="Route a canary or regional subset of nodes to this signed release without affecting the default (*) fleet."
      >
        <form noValidate onSubmit={handleConfirmTargetRing} className="space-y-4">
          {targetError && (
            <ProblemBanner problem={targetError} onDismiss={() => setTargetError(null)} />
          )}
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Ring Selector</label>
            <input
              className="input-base mono"
              value={targetRing}
              onChange={(e) => {
                setTargetRing(e.target.value);
                if (targetError) setTargetError(null);
              }}
              placeholder="ring=canary"
            />
            <div className="flex flex-wrap gap-2 mt-2">
              {['ring=canary', 'ring=stable', 'region=us-east-1', '*'].map((preset) => (
                <button key={preset} type="button" className="btn btn-sm" onClick={() => setTargetRing(preset)}>
                  {preset}
                </button>
              ))}
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="btn"
              onClick={() => {
                setTargetRev(null);
                setTargetError(null);
              }}
              disabled={targeting}
            >
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={targeting}>
              {targeting ? 'Assigning…' : 'Apply Ring Assignment'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
