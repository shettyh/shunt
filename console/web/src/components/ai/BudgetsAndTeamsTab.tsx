import React, { useEffect, useState } from 'react';
import { DollarSign, Plus, Trash2, Users } from 'lucide-react';
import {
  AiBudgetRecord,
  api,
  BudgetMode,
  BudgetWindow,
  Cluster,
  ConvergenceStatus,
  NamespaceStateSummary,
  slugify,
  Team,
  TeamBudgetWindow,
  TopologyResource,
  UpsertAiBudgetInput,
} from '../../lib/api';
import { AiGatewayState, saveAiProtection } from '../../lib/gateway';
import {
  Drawer,
  EmptyState,
  StatusIndicator,
  TagPill,
  useToast,
} from '../ui';
import {
  buildBudgetWindowValue,
  ConfirmModal,
  ConvergencePill,
  extractBudgetWindowState,
  formatBudgetWindow,
  formatError,
  ProblemBanner,
  ProblemState,
} from './AiShared';

export function BudgetsAndTeamsTab({
  orgSlug,
  cluster,
  resources,
  ai,
  teams,
  budgets,
  budgetsNsSummary,
  search,
  openNewTeamSignal,
  onConsumeNewTeamSignal,
  onChanged,
  onReloadBudgetsTeams,
}: {
  orgSlug: string;
  cluster: Cluster;
  resources: TopologyResource[];
  ai: AiGatewayState;
  teams: Team[];
  budgets: AiBudgetRecord[];
  budgetsNsSummary: NamespaceStateSummary | null;
  search: string;
  openNewTeamSignal: number;
  onConsumeNewTeamSignal?: () => void;
  onChanged: () => Promise<void>;
  onReloadBudgetsTeams: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  // Team Drawer
  const [teamDrawerOpen, setTeamDrawerOpen] = useState(false);
  const [editingTeam, setEditingTeam] = useState<Team | null>(null);
  const [tSlug, setTSlug] = useState('');
  const [tName, setTName] = useState('');
  const [tBudgetUsd, setTBudgetUsd] = useState('');
  const [tSoftUsd, setTSoftUsd] = useState('');
  const [tWindow, setTWindow] = useState<TeamBudgetWindow>('monthly');
  const [tMaxKeyUsd, setTMaxKeyUsd] = useState('');
  const [tAllowedModels, setTAllowedModels] = useState('');
  const [tAllowedProviders, setTAllowedProviders] = useState('');
  const [deletingTeam, setDeletingTeam] = useState<Team | null>(null);

  // Cluster Budget Drawer
  const [budgetDrawerOpen, setBudgetDrawerOpen] = useState(false);
  const [editingBudgetTarget, setEditingBudgetTarget] = useState<{
    scopeType: 'org' | 'team';
    scopeSlug: string;
    existing: AiBudgetRecord | null;
  } | null>(null);
  const [bLimitUsd, setBLimitUsd] = useState('500');
  const [bSoftUsd, setBSoftUsd] = useState('');
  const [bWinMode, setBWinMode] = useState<'hourly' | 'daily' | 'monthly' | 'custom'>('daily');
  const [bWinSecs, setBWinSecs] = useState('3600');
  const [bMode, setBMode] = useState<BudgetMode>('hard');
  const [bEnabled, setBEnabled] = useState(true);
  const [deletingBudget, setDeletingBudget] = useState<AiBudgetRecord | null>(null);

  useEffect(() => {
    if (openNewTeamSignal > 0) {
      openNewTeam();
      onConsumeNewTeamSignal?.();
    }
  }, [openNewTeamSignal, onConsumeNewTeamSignal]);

  const openNewTeam = () => {
    setEditingTeam(null);
    setTSlug('');
    setTName('');
    setTBudgetUsd('500');
    setTSoftUsd('');
    setTWindow('monthly');
    setTMaxKeyUsd('100');
    setTAllowedModels('');
    setTAllowedProviders('');
    setProblem(null);
    setTeamDrawerOpen(true);
  };

  const openEditTeam = (team: Team) => {
    setEditingTeam(team);
    setTSlug(team.slug);
    setTName(team.name);
    setTBudgetUsd(team.budget_usd !== undefined && team.budget_usd !== null ? String(team.budget_usd) : '');
    setTSoftUsd(
      team.soft_limit_usd !== undefined && team.soft_limit_usd !== null
        ? String(team.soft_limit_usd)
        : ''
    );
    setTWindow(
      team.budget_window === 'hourly' ||
        team.budget_window === 'daily' ||
        team.budget_window === 'monthly'
        ? team.budget_window
        : 'monthly'
    );
    setTMaxKeyUsd(
      team.max_key_budget_usd !== undefined && team.max_key_budget_usd !== null
        ? String(team.max_key_budget_usd)
        : ''
    );
    setTAllowedModels((team.allowed_models || []).join(', '));
    setTAllowedProviders((team.allowed_providers || []).join(', '));
    setProblem(null);
    setTeamDrawerOpen(true);
  };

  const handleSaveTeam = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanSlug = editingTeam ? editingTeam.slug : slugify(tSlug || tName);
    if (!tName.trim() || !cleanSlug) {
      setProblem({ message: 'Team Name and slug are required.' });
      return;
    }
    setBusy(true);
    setProblem(null);
    try {
      const models = tAllowedModels
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const provs = tAllowedProviders
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      await api.upsertTeam(
        orgSlug,
        cleanSlug,
        {
          name: tName.trim(),
          budget_usd: tBudgetUsd.trim() !== '' ? Number(tBudgetUsd) : null,
          soft_limit_usd: tSoftUsd.trim() !== '' ? Number(tSoftUsd) : null,
          budget_window: tWindow,
          max_key_budget_usd: tMaxKeyUsd.trim() !== '' ? Number(tMaxKeyUsd) : null,
          allowed_models: models,
          allowed_providers: provs,
        },
        editingTeam?.etag
      );
      await onReloadBudgetsTeams();
      toast.push(editingTeam ? `Updated team "${cleanSlug}"` : `Created team "${cleanSlug}"`);
      setTeamDrawerOpen(false);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteTeam = async () => {
    if (!deletingTeam) return;
    setBusy(true);
    setProblem(null);
    try {
      await api.deleteTeam(orgSlug, deletingTeam.slug, deletingTeam.etag);
      toast.push(`Deleted team "${deletingTeam.slug}"`);
      setDeletingTeam(null);
      await onReloadBudgetsTeams();
    } catch (err) {
      setProblem(formatError(err));
      setDeletingTeam(null);
    } finally {
      setBusy(false);
    }
  };

  const openBudgetEditor = (
    scopeType: 'org' | 'team',
    scopeSlug: string,
    existing: AiBudgetRecord | null
  ) => {
    setEditingBudgetTarget({ scopeType, scopeSlug, existing });
    setBLimitUsd(existing ? String(existing.limit_usd) : '500');
    setBSoftUsd(
      existing?.soft_limit_usd !== undefined && existing?.soft_limit_usd !== null
        ? String(existing.soft_limit_usd)
        : ''
    );
    const bw = extractBudgetWindowState(existing?.budget_window || 'daily');
    setBWinMode(bw.mode);
    setBWinSecs(bw.seconds);
    setBMode((existing?.mode === 'soft' ? 'soft' : 'hard') as BudgetMode);
    setBEnabled(existing ? existing.enabled : true);
    setProblem(null);
    setBudgetDrawerOpen(true);
  };

  const handleSaveBudget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingBudgetTarget) return;
    const limitNum = Number(bLimitUsd);
    if (!bLimitUsd.trim() || !Number.isFinite(limitNum) || limitNum < 0) {
      setProblem({ message: 'Limit (USD) must be 0 or a positive number.' });
      return;
    }
    setBusy(true);
    setProblem(null);
    try {
      const win: BudgetWindow = buildBudgetWindowValue(bWinMode, bWinSecs);
      const payload: UpsertAiBudgetInput = {
        limit_usd: Math.max(0, Number(bLimitUsd) || 0),
        soft_limit_usd: bSoftUsd.trim() !== '' ? Number(bSoftUsd) : null,
        window: win,
        mode: bMode,
        enabled: bEnabled,
      };
      const res =
        editingBudgetTarget.scopeType === 'org'
          ? await api.upsertOrgAiBudget(
              cluster.slug,
              editingBudgetTarget.scopeSlug,
              payload,
              editingBudgetTarget.existing?.etag
            )
          : await api.upsertTeamAiBudget(
              cluster.slug,
              editingBudgetTarget.scopeSlug,
              payload,
              editingBudgetTarget.existing?.etag
            );
      await onReloadBudgetsTeams();
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(
        `Synced ${editingBudgetTarget.scopeType} budget (${res.converged_nodes}/${res.total_online_nodes} nodes converged)`
      );
      setBudgetDrawerOpen(false);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteBudget = async () => {
    if (!deletingBudget) return;
    setBusy(true);
    setProblem(null);
    try {
      const conv =
        deletingBudget.scope_type === 'org'
          ? await api.deleteOrgAiBudget(cluster.slug, deletingBudget.scope_slug, deletingBudget.etag)
          : await api.deleteTeamAiBudget(cluster.slug, deletingBudget.scope_slug, deletingBudget.etag);
      setLastConvergence(conv);
      toast.push(`Removed ${deletingBudget.scope_type}:${deletingBudget.scope_slug} budget`);
      setDeletingBudget(null);
      await onReloadBudgetsTeams();
    } catch (err) {
      setProblem(formatError(err));
      setDeletingBudget(null);
    } finally {
      setBusy(false);
    }
  };

  const handleEnableBudgetPlugin = async () => {
    setBusy(true);
    setProblem(null);
    try {
      await saveAiProtection(cluster.slug, resources, {
        ...ai.protection,
        budgetEnabled: true,
        budgetSyncNamespace: 'ai.budgets',
        pricingSyncNamespace: 'ai.pricing',
      });
      toast.push('Enabled ai-budget plugin (synced via ai.budgets)');
      await onChanged();
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const orgBudget = budgets.find(
    (b) => b.scope_type === 'org' && b.scope_slug === orgSlug
  ) || null;

  const q = search.trim().toLowerCase();
  const filteredTeams = teams.filter(
    (t) => !q || t.name.toLowerCase().includes(q) || t.slug.toLowerCase().includes(q)
  );

  const effectiveConv: ConvergenceStatus | null =
    lastConvergence ||
    (budgetsNsSummary
      ? {
          converged_nodes: budgetsNsSummary.converged_nodes,
          total_online_nodes: budgetsNsSummary.total_online_nodes,
          target_seq: budgetsNsSummary.head_seq,
        }
      : null);

  return (
    <div>
      {!ai.protection.budgetEnabled && ai.providers.length > 0 && (
        <div
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-[13px]"
          style={{
            background: 'var(--brand-soft)',
            borderBottom: '1px solid var(--brand-border)',
          }}
        >
          <div className="flex items-center gap-2">
            <DollarSign size={14} style={{ color: 'var(--brand)' }} />
            <span>
              The <code className="mono">ai-budget</code> plugin is currently <strong>off</strong> on{' '}
              <code className="mono">{ai.routePath}</code>. Enable it to enforce Org &amp; Team spend ceilings in real time.
            </span>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-brand"
            disabled={busy}
            onClick={handleEnableBudgetPlugin}
          >
            Enable AI Budgets
          </button>
        </div>
      )}

      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReloadBudgetsTeams();
            }}
          />
        </div>
      )}

      {/* Cluster Synced Budgets Section */}
      <section style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-2"
          style={{ background: 'var(--surface-subtle)' }}
        >
          <div className="flex items-center gap-2.5">
            <span className="text-[12.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-secondary)' }}>
              Cluster Spend Ceilings ({cluster.slug})
            </span>
            <ConvergencePill status={effectiveConv} labelPrefix="ai.budgets" />
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => openBudgetEditor('org', orgSlug, orgBudget)}
          >
            <DollarSign size={12} />
            <span>{orgBudget ? 'Edit Org Budget' : 'Set Org Budget'}</span>
          </button>
        </div>

        {/* Org Budget Row */}
        <div className="row-item flex-wrap">
          <div className="flex flex-wrap items-center gap-2.5 min-w-0">
            <div className="icon-tile">
              <DollarSign size={14} style={{ color: 'var(--brand)' }} />
            </div>
            <span className="mono text-[13px] font-semibold">org:{orgSlug}</span>
            <TagPill dot="brand">Organization Ceiling</TagPill>
            {orgBudget ? (
              <>
                <TagPill mono>
                  ${orgBudget.limit_usd} / {formatBudgetWindow(orgBudget.budget_window)}
                </TagPill>
                {orgBudget.soft_limit_usd !== undefined && orgBudget.soft_limit_usd !== null && (
                  <TagPill mono>soft ${orgBudget.soft_limit_usd}</TagPill>
                )}
                <TagPill dot={orgBudget.mode === 'hard' ? 'danger' : 'warn'} mono>
                  {orgBudget.mode}
                </TagPill>
              </>
            ) : (
              <span className="text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                No cluster org-wide spend cap set
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {orgBudget && (
              <StatusIndicator
                tone={orgBudget.enabled ? 'ok' : 'neutral'}
                label={orgBudget.enabled ? 'Enforced' : 'Paused'}
              />
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => openBudgetEditor('org', orgSlug, orgBudget)}
            >
              {orgBudget ? 'Edit' : 'Configure'}
            </button>
            {orgBudget && (
              <button
                type="button"
                className="btn-ghost p-1.5"
                style={{ color: 'var(--ink-muted)' }}
                aria-label="Delete org budget"
                onClick={() => setDeletingBudget(orgBudget)}
              >
                <Trash2 size={14} />
              </button>
            )}
          </div>
        </div>

        {/* Team Budget Rows */}
        {budgets
          .filter((b) => b.scope_type === 'team')
          .map((b) => (
            <div key={b.id} className="row-item flex-wrap">
              <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                <div className="icon-tile">
                  <Users size={14} />
                </div>
                <span className="mono text-[13px] font-semibold">team:{b.scope_slug}</span>
                <TagPill mono>
                  ${b.limit_usd} / {formatBudgetWindow(b.budget_window)}
                </TagPill>
                {b.soft_limit_usd !== undefined && b.soft_limit_usd !== null && (
                  <TagPill mono>soft ${b.soft_limit_usd}</TagPill>
                )}
                <TagPill dot={b.mode === 'hard' ? 'danger' : 'warn'} mono>
                  {b.mode}
                </TagPill>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <StatusIndicator
                  tone={b.enabled ? 'ok' : 'neutral'}
                  label={b.enabled ? 'Enforced' : 'Paused'}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => openBudgetEditor('team', b.scope_slug, b)}
                >
                  Edit
                </button>
                <button
                  type="button"
                  className="btn-ghost p-1.5"
                  style={{ color: 'var(--ink-muted)' }}
                  aria-label={`Delete budget for ${b.scope_slug}`}
                  onClick={() => setDeletingBudget(b)}
                >
                  <Trash2 size={14} />
                </button>
              </div>
            </div>
          ))}
      </section>

      {/* Organization Teams & Key Ceilings */}
      <section>
        <div
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-2"
          style={{
            background: 'var(--surface-subtle)',
            borderBottom: '1px solid var(--border-row)',
          }}
        >
          <span className="text-[12.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-secondary)' }}>
            Organization Teams &amp; Key Governance Ceilings ({filteredTeams.length})
          </span>
          <button type="button" className="btn btn-sm btn-primary" onClick={openNewTeam}>
            <Plus size={12} />
            <span>New Team</span>
          </button>
        </div>

        {filteredTeams.length === 0 ? (
          <EmptyState
            icon={<Users size={17} />}
            title={teams.length === 0 ? 'No teams defined yet' : 'No matching teams'}
            description={
              teams.length === 0
                ? 'Create teams to group Virtual Keys, set per-key RBAC budget ceilings (max_key_budget_usd), and restrict allowed models/providers for Developers.'
                : 'No team matches your search query.'
            }
            action={
              teams.length === 0 ? (
                <button type="button" className="btn btn-primary" onClick={openNewTeam}>
                  <Plus size={14} />
                  <span>Create First Team</span>
                </button>
              ) : undefined
            }
          />
        ) : (
          <div>
            {filteredTeams.map((team) => {
              const syncedTeamBudget = budgets.find(
                (b) => b.scope_type === 'team' && b.scope_slug === team.slug
              ) || null;
              return (
                <div
                  key={team.id}
                  className="row-item row-item-clickable flex-wrap"
                  onClick={() => openEditTeam(team)}
                >
                  <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                    <div className="icon-tile">
                      <Users size={14} style={{ color: 'var(--brand)' }} />
                    </div>
                    <span className="text-[13.5px] font-semibold">{team.name}</span>
                    <TagPill mono>{team.slug}</TagPill>
                    {team.budget_usd !== undefined && team.budget_usd !== null && (
                      <TagPill dot="brand" mono>
                        team cap ${team.budget_usd}/{team.budget_window}
                      </TagPill>
                    )}
                    {team.max_key_budget_usd !== undefined && team.max_key_budget_usd !== null && (
                      <TagPill dot="info" mono>
                        max key ${team.max_key_budget_usd}
                      </TagPill>
                    )}
                    {team.allowed_models.length > 0 && (
                      <TagPill mono>models: {team.allowed_models.join(', ')}</TagPill>
                    )}
                    {team.allowed_providers.length > 0 && (
                      <TagPill mono>providers: {team.allowed_providers.join(', ')}</TagPill>
                    )}
                  </div>
                  <div
                    className="flex items-center gap-2 shrink-0"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => openBudgetEditor('team', team.slug, syncedTeamBudget)}
                    >
                      <DollarSign size={12} />
                      <span>{syncedTeamBudget ? 'Cluster Cap' : 'Set Cluster Cap'}</span>
                    </button>
                    <button
                      type="button"
                      className="btn-ghost p-1.5"
                      style={{ color: 'var(--ink-muted)' }}
                      aria-label={`Delete team ${team.slug}`}
                      onClick={() => setDeletingTeam(team)}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* TEAM DRAWER */}
      <Drawer
        open={teamDrawerOpen}
        onClose={() => setTeamDrawerOpen(false)}
        title={editingTeam ? `Edit Team · ${editingTeam.slug}` : 'New Team'}
        subtitle="Defines organizational team boundaries and Developer virtual-key RBAC ceilings."
        widthClass="max-w-lg"
      >
        <form noValidate onSubmit={handleSaveTeam} className="space-y-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReloadBudgetsTeams();
              setTeamDrawerOpen(false);
            }}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Team Name</label>
              <input
                className="input-base"
                value={tName}
                onChange={(e) => {
                  setTName(e.target.value);
                  if (!editingTeam) setTSlug(slugify(e.target.value));
                }}
                placeholder="Platform AI"
                required
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Team Slug</label>
              <input
                className="input-base mono"
                value={tSlug}
                disabled={Boolean(editingTeam)}
                onChange={(e) => setTSlug(slugify(e.target.value))}
                placeholder="platform-ai"
                required
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">Team Budget (USD)</label>
              <input
                type="number"
                min={0}
                step="0.01"
                className="input-base mono"
                value={tBudgetUsd}
                onChange={(e) => setTBudgetUsd(e.target.value)}
                placeholder="500"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Soft Limit (USD)</label>
              <input
                type="number"
                min={0}
                step="0.01"
                className="input-base mono"
                value={tSoftUsd}
                onChange={(e) => setTSoftUsd(e.target.value)}
                placeholder="400"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Window</label>
              <select
                className="input-base"
                value={tWindow}
                onChange={(e) => setTWindow(e.target.value as TeamBudgetWindow)}
              >
                <option value="hourly">Hourly</option>
                <option value="daily">Daily</option>
                <option value="monthly">Monthly</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-[12.5px] font-medium mb-1">
              Max Key Budget Ceiling (USD, enforced on Developer key issuance)
            </label>
            <input
              type="number"
              min={0}
              step="0.01"
              className="input-base mono"
              value={tMaxKeyUsd}
              onChange={(e) => setTMaxKeyUsd(e.target.value)}
              placeholder="100"
            />
          </div>

          <div>
            <label className="block text-[12.5px] font-medium mb-1">
              Allowed Models (comma-separated globs; blank = unrestricted)
            </label>
            <input
              className="input-base mono text-[13px]"
              value={tAllowedModels}
              onChange={(e) => setTAllowedModels(e.target.value)}
              placeholder="gpt-4o*, claude-*"
            />
          </div>

          <div>
            <label className="block text-[12.5px] font-medium mb-1">
              Allowed Providers (comma-separated; blank = unrestricted)
            </label>
            <input
              className="input-base mono text-[13px]"
              value={tAllowedProviders}
              onChange={(e) => setTAllowedProviders(e.target.value)}
              placeholder="openai, anthropic"
            />
          </div>

          <div
            className="flex justify-end gap-2.5 pt-3"
            style={{ borderTop: '1px solid var(--border-row)' }}
          >
            <button type="button" className="btn" onClick={() => setTeamDrawerOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : editingTeam ? 'Save Team' : 'Create Team'}
            </button>
          </div>
        </form>
      </Drawer>

      {/* CLUSTER BUDGET DRAWER */}
      <Drawer
        open={budgetDrawerOpen}
        onClose={() => setBudgetDrawerOpen(false)}
        title={
          editingBudgetTarget
            ? `Cluster Budget · ${editingBudgetTarget.scopeType}:${editingBudgetTarget.scopeSlug}`
            : 'Configure Cluster Budget'
        }
        subtitle={`Synced immediately to all online nodes in ${cluster.slug} via Channel 2 ai.budgets.`}
        widthClass="max-w-md"
      >
        <form noValidate onSubmit={handleSaveBudget} className="space-y-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReloadBudgetsTeams();
              setBudgetDrawerOpen(false);
            }}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Limit (USD)</label>
              <input
                type="number"
                min={0}
                step="0.01"
                className="input-base mono"
                value={bLimitUsd}
                onChange={(e) => setBLimitUsd(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Soft Warning (USD)</label>
              <input
                type="number"
                min={0}
                step="0.01"
                className="input-base mono"
                value={bSoftUsd}
                onChange={(e) => setBSoftUsd(e.target.value)}
                placeholder="optional"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Window</label>
              <select
                className="input-base"
                value={bWinMode}
                onChange={(e) =>
                  setBWinMode(e.target.value as 'hourly' | 'daily' | 'monthly' | 'custom')
                }
              >
                <option value="hourly">Hourly</option>
                <option value="daily">Daily</option>
                <option value="monthly">Monthly</option>
                <option value="custom">Custom seconds…</option>
              </select>
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Enforcement Mode</label>
              <select
                className="input-base"
                value={bMode}
                onChange={(e) => setBMode(e.target.value as BudgetMode)}
              >
                <option value="hard">Hard (block 429)</option>
                <option value="soft">Soft (warning headers)</option>
              </select>
            </div>
          </div>

          {bWinMode === 'custom' && (
            <div>
              <label className="block text-[12px] font-medium mb-1">Custom Window (seconds)</label>
              <input
                type="number"
                min={1}
                className="input-base mono"
                value={bWinSecs}
                onChange={(e) => setBWinSecs(e.target.value)}
              />
            </div>
          )}

          <label className="flex items-center gap-2 text-[13px] cursor-pointer">
            <input
              type="checkbox"
              checked={bEnabled}
              onChange={(e) => setBEnabled(e.target.checked)}
            />
            <span>Budget policy active</span>
          </label>

          <div
            className="flex justify-end gap-2.5 pt-3"
            style={{ borderTop: '1px solid var(--border-row)' }}
          >
            <button type="button" className="btn" onClick={() => setBudgetDrawerOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Syncing…' : 'Save & Sync Budget'}
            </button>
          </div>
        </form>
      </Drawer>

      <ConfirmModal
        open={Boolean(deletingTeam)}
        title={`Delete team "${deletingTeam?.slug}"?`}
        message="Virtual keys assigned to this team will remain in the organization without a team binding. Existing team cluster budgets should be removed separately if no longer needed."
        confirmLabel="Delete Team"
        busy={busy}
        onConfirm={handleDeleteTeam}
        onClose={() => setDeletingTeam(null)}
      />

      <ConfirmModal
        open={Boolean(deletingBudget)}
        title={`Delete ${deletingBudget?.scope_type}:${deletingBudget?.scope_slug} budget?`}
        message="Removes this spend ceiling from Channel 2 ai.budgets across all connected nodes."
        confirmLabel="Delete Budget"
        busy={busy}
        onConfirm={handleDeleteBudget}
        onClose={() => setDeletingBudget(null)}
      />
    </div>
  );
}
