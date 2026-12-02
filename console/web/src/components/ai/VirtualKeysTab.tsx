import React, { useEffect, useState } from 'react';
import { KeyRound, Lock, Plus, RotateCw, ShieldOff } from 'lucide-react';
import {
  AiVirtualKey,
  api,
  Cluster,
  ConvergenceStatus,
  formatTimeUntil,
  Team,
  TopologyResource,
} from '../../lib/api';
import { AiGatewayState, getPresetMeta, saveAiProtection } from '../../lib/gateway';
import {
  EmptyState,
  StatusIndicator,
  TagPill,
  ToggleSwitch,
  useToast,
} from '../ui';
import {
  ConvergencePill,
  formatBudgetWindow,
  formatError,
  ProblemBanner,
  ProblemState,
} from './AiShared';
import { VirtualKeyDrawer } from './VirtualKeyDrawer';
import {
  MintedKeyBannerState,
  MintedKeyModal,
  RevokeKeyModal,
  RotateKeyModal,
} from './VirtualKeyModals';

export function VirtualKeysTab({
  orgSlug,
  cluster,
  resources,
  ai,
  teams,
  virtualKeys,
  clusterFilter,
  teamFilter,
  onChangeClusterFilter,
  onChangeTeamFilter,
  search,
  openNewKeySignal,
  onConsumeNewKeySignal,
  onChanged,
  onReloadKeys,
  onOpenApiWithKey,
  onRememberPlaintextKey,
}: {
  orgSlug: string;
  cluster: Cluster;
  resources: TopologyResource[];
  ai: AiGatewayState;
  teams: Team[];
  virtualKeys: AiVirtualKey[];
  clusterFilter: 'all' | 'cluster';
  teamFilter: string;
  onChangeClusterFilter: (next: 'all' | 'cluster') => void;
  onChangeTeamFilter: (next: string) => void;
  search: string;
  openNewKeySignal: number;
  onConsumeNewKeySignal?: () => void;
  onChanged: () => Promise<void>;
  onReloadKeys: () => Promise<void>;
  onOpenApiWithKey: (plaintextKey: string) => void;
  onRememberPlaintextKey?: (name: string, plaintext: string) => void;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingKey, setEditingKey] = useState<AiVirtualKey | null>(null);
  const [mintedModal, setMintedModal] = useState<MintedKeyBannerState | null>(null);
  const [rotatingKey, setRotatingKey] = useState<AiVirtualKey | null>(null);
  const [revokingKey, setRevokingKey] = useState<AiVirtualKey | null>(null);

  useEffect(() => {
    if (openNewKeySignal > 0) {
      setEditingKey(null);
      setDrawerOpen(true);
      onConsumeNewKeySignal?.();
    }
  }, [openNewKeySignal, onConsumeNewKeySignal]);

  const knownModels = React.useMemo(() => {
    const set = new Set<string>();
    for (const m of ai.models) set.add(m.name);
    for (const e of ai.exposedModels) set.add(e);
    for (const p of ai.providers) {
      for (const pop of getPresetMeta(p.preset).popularModels.slice(0, 2)) set.add(pop);
    }
    return Array.from(set);
  }, [ai]);

  const knownProviders = React.useMemo(
    () => ai.providers.map((p) => p.slug),
    [ai.providers]
  );

  const handleToggleKey = async (k: AiVirtualKey, enabled: boolean) => {
    setProblem(null);
    try {
      const res = await api.updateVirtualKey(orgSlug, k.id, { enabled }, k.etag);
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(`${enabled ? 'Enabled' : 'Disabled'} key "${k.name}"`);
      await onReloadKeys();
    } catch (err) {
      setProblem(formatError(err));
    }
  };

  const handleEnablePlugin = async () => {
    setBusy(true);
    setProblem(null);
    try {
      await saveAiProtection(cluster.slug, resources, {
        ...ai.protection,
        virtualKeysEnabled: true,
      });
      toast.push('Enabled Virtual Key Auth (synced via ai.virtual_keys)');
      await onChanged();
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const q = search.trim().toLowerCase();
  const filteredKeys = virtualKeys.filter(
    (k) =>
      !q ||
      k.name.toLowerCase().includes(q) ||
      k.id.toLowerCase().includes(q) ||
      k.key_prefix.toLowerCase().includes(q) ||
      (k.team_slug || '').toLowerCase().includes(q)
  );

  return (
    <div>
      {!ai.protection.virtualKeysEnabled && (
        <div
          className="px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-[13px]"
          style={{
            background: 'var(--brand-soft)',
            borderBottom: '1px solid var(--brand-border)',
          }}
        >
          <div className="flex items-center gap-2">
            <Lock size={14} style={{ color: 'var(--brand)' }} />
            <span>
              Virtual Key Authentication is currently <strong>off</strong> on{' '}
              <code className="mono">{ai.routePath}</code>. Enable it to enforce these keys fleet-wide.
            </span>
          </div>
          {ai.providers.length > 0 && (
            <button
              type="button"
              className="btn btn-sm btn-brand"
              disabled={busy}
              onClick={handleEnablePlugin}
            >
              Enable Virtual Key Auth
            </button>
          )}
        </div>
      )}

      {/* Filter & Convergence Bar */}
      <div
        className="px-6 py-2.5 flex flex-wrap items-center justify-between gap-3"
        style={{
          background: 'var(--surface-subtle)',
          borderBottom: '1px solid var(--border-row)',
        }}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <label className="text-[12px] font-medium" style={{ color: 'var(--ink-muted)' }}>
            Scope:
          </label>
          <select
            aria-label="Cluster filter"
            className="input-base text-[12.5px] py-1 w-48"
            value={clusterFilter}
            onChange={(e) => onChangeClusterFilter(e.target.value as 'all' | 'cluster')}
          >
            <option value="cluster">Cluster ({cluster.slug})</option>
            <option value="all">All Org Clusters</option>
          </select>

          <label className="text-[12px] font-medium ml-1" style={{ color: 'var(--ink-muted)' }}>
            Team:
          </label>
          <select
            aria-label="Team filter"
            className="input-base text-[12.5px] py-1 w-44"
            value={teamFilter}
            onChange={(e) => onChangeTeamFilter(e.target.value)}
          >
            <option value="">All Teams</option>
            {teams.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.slug})
              </option>
            ))}
          </select>
        </div>

        <ConvergencePill status={lastConvergence} labelPrefix="ai.virtual_keys" />
      </div>

      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReloadKeys();
            }}
          />
        </div>
      )}

      {filteredKeys.length === 0 ? (
        virtualKeys.length > 0 || Boolean(search.trim()) || Boolean(teamFilter) ? (
          <EmptyState
            icon={<KeyRound size={17} />}
            title="No matching virtual keys"
            description="No virtual key matches your current search or team filter."
            action={
              <button
                type="button"
                className="btn"
                onClick={() => onChangeTeamFilter('')}
              >
                Clear team filter
              </button>
            }
          />
        ) : (
          <EmptyState
            icon={<KeyRound size={17} />}
            title="No virtual keys found"
            description="Issue server-minted sk-shunt-… keys with team RBAC ceilings, grace-window rotation, per-model limits, and Channel 2 instant revocation."
            action={
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setEditingKey(null);
                  setDrawerOpen(true);
                }}
              >
                <Plus size={14} />
                <span>Mint First Virtual Key</span>
              </button>
            }
          />
        )
      ) : (
        <div>
          {filteredKeys.map((k) => {
            const isRevoked = Boolean(k.revoked_at);
            const isExpired = Boolean(k.expires_at && Date.parse(k.expires_at) <= Date.now());
            const statusTone = isRevoked || isExpired
              ? 'danger'
              : k.enabled
                ? 'ok'
                : 'warn';
            const statusLabel = isRevoked
              ? 'Revoked'
              : isExpired
                ? 'Expired'
                : k.enabled
                  ? 'Active'
                  : 'Disabled';

            return (
              <div
                key={k.id}
                className={`row-item flex-wrap ${!isRevoked ? 'row-item-clickable' : ''}`}
                onClick={() => {
                  if (isRevoked) return;
                  setEditingKey(k);
                  setDrawerOpen(true);
                }}
              >
                <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                  <div className="icon-tile">
                    <KeyRound
                      size={14}
                      style={{ color: k.enabled && !isRevoked ? 'var(--brand)' : 'var(--ink-muted)' }}
                    />
                  </div>
                  <span className="mono text-[13px] font-semibold shrink-0">{k.name}</span>
                  <TagPill mono>{k.key_prefix}…</TagPill>
                  {k.team_slug && <TagPill dot="info">{k.team_slug}</TagPill>}
                  {!k.cluster_id && <TagPill>org-wide</TagPill>}
                  {k.in_grace_rotation && (
                    <TagPill dot="warn" title={k.grace_expires_at || undefined}>
                      Grace rotation
                      {k.grace_expires_at ? ` · expires ${formatTimeUntil(k.grace_expires_at)}` : ''}
                    </TagPill>
                  )}
                  {k.expires_at && (
                    <TagPill
                      dot={isExpired ? 'danger' : 'neutral'}
                      mono
                      title={new Date(k.expires_at).toLocaleString()}
                    >
                      {isExpired
                        ? 'expired'
                        : `exp ${formatTimeUntil(k.expires_at)} (${new Date(k.expires_at).toLocaleDateString()})`}
                    </TagPill>
                  )}
                  <TagPill dot={k.allowed_models.length > 0 ? 'brand' : 'neutral'}>
                    {k.allowed_models.length > 0
                      ? k.allowed_models.slice(0, 2).join(', ') +
                        (k.allowed_models.length > 2 ? ` +${k.allowed_models.length - 2}` : '')
                      : 'all models'}
                  </TagPill>
                  {k.allowed_providers.length > 0 && (
                    <TagPill dot="info" mono>
                      {k.allowed_providers.join(', ')}
                    </TagPill>
                  )}
                </div>

                <div
                  className="flex flex-wrap items-center gap-3 shrink-0 tabular"
                  onClick={(e) => e.stopPropagation()}
                >
                  <span className="hidden lg:inline text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                    {[
                      k.rpm ? `${k.rpm} rpm` : null,
                      k.tpm ? `${k.tpm.toLocaleString()} tpm` : null,
                      k.budget_usd !== undefined && k.budget_usd !== null
                        ? `$${k.budget_usd}/${formatBudgetWindow(k.budget_window)}`
                        : null,
                    ]
                      .filter(Boolean)
                      .join(' · ') || 'unlimited'}
                  </span>

                  <StatusIndicator tone={statusTone} label={statusLabel} />

                  {!isRevoked && (
                    <>
                      <ToggleSwitch
                        checked={k.enabled}
                        onChange={(next) => handleToggleKey(k, next)}
                        label={`Toggle ${k.name}`}
                      />
                      <button
                        type="button"
                        className="btn btn-sm"
                        title={`Rotate secret for ${k.name}`}
                        onClick={() => setRotatingKey(k)}
                      >
                        <RotateCw size={12} />
                        <span>Rotate</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        title={`Revoke ${k.name}`}
                        onClick={() => setRevokingKey(k)}
                      >
                        <ShieldOff size={12} />
                        <span>Revoke</span>
                      </button>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <VirtualKeyDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        orgSlug={orgSlug}
        cluster={cluster}
        teams={teams}
        knownModels={knownModels}
        knownProviders={knownProviders}
        editingKey={editingKey}
        onCreated={async (res) => {
          setLastConvergence(res.convergence);
          onRememberPlaintextKey?.(res.name, res.plaintext);
          setMintedModal(res);
          await onReloadKeys();
        }}
        onUpdated={async (res) => {
          setLastConvergence({
            converged_nodes: res.converged_nodes,
            total_online_nodes: res.total_online_nodes,
            target_seq: res.target_seq,
          });
          await onReloadKeys();
        }}
        onReload={onReloadKeys}
      />

      <MintedKeyModal
        state={mintedModal}
        onClose={() => setMintedModal(null)}
        onOpenApiWithKey={onOpenApiWithKey}
      />

      <RotateKeyModal
        orgSlug={orgSlug}
        target={rotatingKey}
        onClose={() => setRotatingKey(null)}
        onRotated={async (res) => {
          setLastConvergence(res.convergence);
          onRememberPlaintextKey?.(res.name, res.plaintext);
          setMintedModal(res);
          await onReloadKeys();
        }}
        onReload={onReloadKeys}
      />

      <RevokeKeyModal
        orgSlug={orgSlug}
        target={revokingKey}
        onClose={() => setRevokingKey(null)}
        onRevoked={async (conv) => {
          setLastConvergence(conv);
          await onReloadKeys();
        }}
        onReload={onReloadKeys}
      />
    </div>
  );
}
