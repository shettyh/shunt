import React, { useEffect, useState } from 'react';
import { Check, Plus, Trash2, Zap } from 'lucide-react';
import {
  AiVirtualKey,
  api,
  BudgetWindow,
  Cluster,
  ConvergenceStatus,
  CreateVirtualKeyInput,
  ModelLimitOverride,
  Team,
  UpdateVirtualKeyInput,
  UpdateVirtualKeyResponse,
} from '../../lib/api';
import { Drawer, useToast } from '../ui';
import {
  buildBudgetWindowValue,
  extractBudgetWindowState,
  formatError,
  ProblemBanner,
  ProblemState,
} from './AiShared';

interface ModelLimitDraft {
  model: string;
  rpm: string;
  tpm: string;
  max_parallel_requests: string;
  budget_usd: string;
}

function toDatetimeLocalValue(iso?: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function VirtualKeyDrawer({
  open,
  onClose,
  orgSlug,
  cluster,
  teams,
  knownModels,
  knownProviders,
  editingKey,
  onCreated,
  onUpdated,
  onReload,
}: {
  open: boolean;
  onClose: () => void;
  orgSlug: string;
  cluster: Cluster;
  teams: Team[];
  knownModels: string[];
  knownProviders: string[];
  editingKey: AiVirtualKey | null;
  onCreated: (res: { name: string; plaintext: string; convergence: ConvergenceStatus }) => Promise<void>;
  onUpdated: (res: UpdateVirtualKeyResponse) => Promise<void>;
  onReload: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  const [name, setName] = useState('');
  const [clusterScope, setClusterScope] = useState<'org' | 'cluster'>('cluster');
  const [teamId, setTeamId] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [expiresAtLocal, setExpiresAtLocal] = useState('');
  const [allowedModels, setAllowedModels] = useState<string[]>([]);
  const [customModel, setCustomModel] = useState('');
  const [allowedProviders, setAllowedProviders] = useState<string[]>([]);
  const [customProvider, setCustomProvider] = useState('');
  const [rpm, setRpm] = useState('60');
  const [tpm, setTpm] = useState('100000');
  const [maxParallel, setMaxParallel] = useState('');
  const [budgetUsd, setBudgetUsd] = useState('100');
  const [softLimitUsd, setSoftLimitUsd] = useState('');
  const [windowMode, setWindowMode] = useState<'hourly' | 'daily' | 'monthly' | 'custom'>('monthly');
  const [customWindowSecs, setCustomWindowSecs] = useState('3600');
  const [modelLimits, setModelLimits] = useState<ModelLimitDraft[]>([]);
  const [metadataRows, setMetadataRows] = useState<Array<{ key: string; value: string }>>([]);

  useEffect(() => {
    if (!open) return;
    setProblem(null);
    setCustomModel('');
    setCustomProvider('');

    if (editingKey) {
      setName(editingKey.name);
      setClusterScope(editingKey.cluster_id ? 'cluster' : 'org');
      setTeamId(editingKey.team_id || '');
      setEnabled(editingKey.enabled);
      setExpiresAtLocal(toDatetimeLocalValue(editingKey.expires_at));
      setAllowedModels(editingKey.allowed_models || []);
      setAllowedProviders(editingKey.allowed_providers || []);
      setRpm(editingKey.rpm ? String(editingKey.rpm) : '');
      setTpm(editingKey.tpm ? String(editingKey.tpm) : '');
      setMaxParallel(editingKey.max_parallel_requests ? String(editingKey.max_parallel_requests) : '');
      setBudgetUsd(editingKey.budget_usd !== undefined && editingKey.budget_usd !== null ? String(editingKey.budget_usd) : '');
      setSoftLimitUsd(
        editingKey.budget_soft_limit_usd !== undefined && editingKey.budget_soft_limit_usd !== null
          ? String(editingKey.budget_soft_limit_usd)
          : ''
      );
      const bw = extractBudgetWindowState(editingKey.budget_window);
      setWindowMode(bw.mode);
      setCustomWindowSecs(bw.seconds);
      setModelLimits(
        Object.entries(editingKey.model_limits || {}).map(([model, lim]) => ({
          model,
          rpm: lim.rpm ? String(lim.rpm) : '',
          tpm: lim.tpm ? String(lim.tpm) : '',
          max_parallel_requests: lim.max_parallel_requests ? String(lim.max_parallel_requests) : '',
          budget_usd: lim.budget_usd !== undefined && lim.budget_usd !== null ? String(lim.budget_usd) : '',
        }))
      );
      setMetadataRows(
        Object.entries(editingKey.metadata || {}).map(([key, value]) => ({ key, value }))
      );
    } else {
      setName('');
      setClusterScope('cluster');
      setTeamId(teams[0]?.id || '');
      setEnabled(true);
      setExpiresAtLocal('');
      setAllowedModels([]);
      setAllowedProviders([]);
      setRpm('60');
      setTpm('100000');
      setMaxParallel('');
      setBudgetUsd('100');
      setSoftLimitUsd('');
      setWindowMode('monthly');
      setCustomWindowSecs('3600');
      setModelLimits([]);
      setMetadataRows([]);
    }
  }, [open, editingKey, teams]);

  const buildModelLimitsMap = (): Record<string, ModelLimitOverride> => {
    const out: Record<string, ModelLimitOverride> = {};
    for (const row of modelLimits) {
      const m = row.model.trim();
      if (!m) continue;
      const entry: ModelLimitOverride = {};
      if (Number(row.rpm) >= 1) entry.rpm = Math.floor(Number(row.rpm));
      if (Number(row.tpm) >= 1) entry.tpm = Math.floor(Number(row.tpm));
      if (Number(row.max_parallel_requests) >= 1) {
        entry.max_parallel_requests = Math.floor(Number(row.max_parallel_requests));
      }
      if (row.budget_usd.trim() !== '' && Number(row.budget_usd) >= 0) {
        entry.budget_usd = Number(row.budget_usd);
      }
      if (Object.keys(entry).length > 0) {
        out[m] = entry;
      }
    }
    return out;
  };

  const buildMetadataMap = (): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const row of metadataRows) {
      if (row.key.trim()) out[row.key.trim()] = row.value;
    }
    return out;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setProblem({ message: 'Key Name is required.' });
      return;
    }

    setProblem(null);
    setBusy(true);
    try {
      const budgetWindow: BudgetWindow = buildBudgetWindowValue(windowMode, customWindowSecs);
      const parsedRpm = rpm.trim() ? Math.floor(Number(rpm)) : null;
      const parsedTpm = tpm.trim() ? Math.floor(Number(tpm)) : null;
      const parsedParallel = maxParallel.trim() ? Math.floor(Number(maxParallel)) : null;
      const parsedBudget = budgetUsd.trim() !== '' ? Number(budgetUsd) : null;
      const parsedSoft = softLimitUsd.trim() !== '' ? Number(softLimitUsd) : null;
      const expiresIso = expiresAtLocal.trim()
        ? new Date(expiresAtLocal).toISOString()
        : null;
      const limitsMap = buildModelLimitsMap();
      const metaMap = buildMetadataMap();

      if (editingKey) {
        const patch: UpdateVirtualKeyInput = {
          name: cleanName,
          team_id: teamId || '',
          enabled,
          expires_at: expiresIso ?? '',
          allowed_models: allowedModels,
          allowed_providers: allowedProviders,
          rpm: parsedRpm,
          tpm: parsedTpm,
          max_parallel_requests: parsedParallel,
          budget_usd: parsedBudget,
          budget_soft_limit_usd: parsedSoft,
          budget_window: budgetWindow,
          model_limits: limitsMap,
          metadata: metaMap,
        };
        const res = await api.updateVirtualKey(orgSlug, editingKey.id, patch, editingKey.etag);
        await onUpdated(res);
        toast.push(
          `Updated "${res.key.name}" (${res.converged_nodes}/${res.total_online_nodes} nodes converged)`
        );
        onClose();
      } else {
        const payload: CreateVirtualKeyInput = {
          name: cleanName,
          cluster: clusterScope === 'cluster' ? cluster.slug : null,
          ...(teamId ? { team_id: teamId } : {}),
          enabled,
          ...(expiresIso ? { expires_at: expiresIso } : {}),
          allowed_models: allowedModels,
          allowed_providers: allowedProviders,
          ...(parsedRpm !== null && parsedRpm >= 1 ? { rpm: parsedRpm } : {}),
          ...(parsedTpm !== null && parsedTpm >= 1 ? { tpm: parsedTpm } : {}),
          ...(parsedParallel !== null && parsedParallel >= 1
            ? { max_parallel_requests: parsedParallel }
            : {}),
          ...(parsedBudget !== null && parsedBudget >= 0 ? { budget_usd: parsedBudget } : {}),
          ...(parsedSoft !== null && parsedSoft >= 0
            ? { budget_soft_limit_usd: parsedSoft }
            : {}),
          budget_window: budgetWindow,
          model_limits: limitsMap,
          metadata: metaMap,
        };
        const res = await api.createVirtualKey(orgSlug, payload);
        await onCreated({
          name: res.key.name,
          plaintext: res.plaintext_key,
          convergence: {
            converged_nodes: res.converged_nodes,
            total_online_nodes: res.total_online_nodes,
            target_seq: res.target_seq,
          },
        });
        onClose();
      }
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={editingKey ? `Edit Virtual Key · ${editingKey.name}` : 'Mint Virtual API Key'}
      subtitle="Server-side SHA-256 minting synced fleet-wide over Channel 2. Team ceilings are enforced by RBAC."
      widthClass="max-w-2xl"
    >
      <form noValidate onSubmit={handleSubmit} className="space-y-4">
        <ProblemBanner
          problem={problem}
          onDismiss={() => setProblem(null)}
          onReload={async () => {
            setProblem(null);
            await onReload();
            onClose();
          }}
        />

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Key Name</label>
            <input
              className="input-base"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="search-prod-key"
              required
            />
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Team</label>
            <select
              className="input-base text-[13px]"
              value={teamId}
              onChange={(e) => setTeamId(e.target.value)}
            >
              <option value="">No team (org-level)</option>
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.slug})
                  {t.max_key_budget_usd ? ` · max $${t.max_key_budget_usd}` : ''}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Cluster Scope</label>
            <select
              className="input-base text-[13px]"
              disabled={Boolean(editingKey)}
              value={clusterScope}
              onChange={(e) => setClusterScope(e.target.value as 'org' | 'cluster')}
            >
              <option value="cluster">Cluster: {cluster.slug}</option>
              <option value="org">Org-wide (all clusters)</option>
            </select>
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Expires At (optional)</label>
            <input
              type="datetime-local"
              className="input-base mono text-[12.5px]"
              value={expiresAtLocal}
              onChange={(e) => setExpiresAtLocal(e.target.value)}
            />
          </div>
        </div>

        {/* Allowed Providers */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label className="text-[12.5px] font-medium">Allowed Providers</label>
            <span className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
              {allowedProviders.length === 0
                ? 'Empty = all providers allowed'
                : `${allowedProviders.length} selected`}
            </span>
          </div>
          {knownProviders.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {knownProviders.map((p) => {
                const selected = allowedProviders.includes(p);
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() =>
                      setAllowedProviders(
                        selected
                          ? allowedProviders.filter((x) => x !== p)
                          : [...allowedProviders, p]
                      )
                    }
                    className="btn btn-sm mono text-[12px]"
                    style={{
                      background: selected ? 'var(--brand-soft)' : 'var(--sheet)',
                      borderColor: selected ? 'var(--brand-border)' : 'var(--border)',
                      color: selected ? 'var(--brand)' : 'var(--ink-secondary)',
                    }}
                  >
                    {selected && <Check size={11} />}
                    <span>{p}</span>
                  </button>
                );
              })}
            </div>
          )}
          <div className="flex gap-2">
            <input
              className="input-base mono text-[12.5px]"
              value={customProvider}
              onChange={(e) => setCustomProvider(e.target.value)}
              placeholder="Add provider slug or glob (e.g. openai)"
            />
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const val = customProvider.trim();
                if (val && !allowedProviders.includes(val)) {
                  setAllowedProviders([...allowedProviders, val]);
                  setCustomProvider('');
                }
              }}
            >
              Add
            </button>
          </div>
        </div>

        {/* Allowed Models */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label className="text-[12.5px] font-medium">Allowed Models</label>
            <span className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
              {allowedModels.length === 0
                ? 'Empty = all models allowed'
                : `${allowedModels.length} selected`}
            </span>
          </div>
          {knownModels.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {knownModels.map((m) => {
                const selected = allowedModels.includes(m);
                return (
                  <button
                    key={m}
                    type="button"
                    onClick={() =>
                      setAllowedModels(
                        selected ? allowedModels.filter((x) => x !== m) : [...allowedModels, m]
                      )
                    }
                    className="btn btn-sm mono text-[12px]"
                    style={{
                      background: selected ? 'var(--brand-soft)' : 'var(--sheet)',
                      borderColor: selected ? 'var(--brand-border)' : 'var(--border)',
                      color: selected ? 'var(--brand)' : 'var(--ink-secondary)',
                    }}
                  >
                    {selected && <Check size={11} />}
                    <span>{m}</span>
                  </button>
                );
              })}
            </div>
          )}
          <div className="flex gap-2">
            <input
              className="input-base mono text-[12.5px]"
              value={customModel}
              onChange={(e) => setCustomModel(e.target.value)}
              placeholder="Add custom model glob (e.g. gpt-4o*)"
            />
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const val = customModel.trim();
                if (val && !allowedModels.includes(val)) {
                  setAllowedModels([...allowedModels, val]);
                  setCustomModel('');
                }
              }}
            >
              Add
            </button>
          </div>
        </div>

        {/* Rate Limits */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div>
            <label className="block text-[12px] font-medium mb-1">RPM Limit</label>
            <input
              type="number"
              min={1}
              className="input-base mono"
              value={rpm}
              onChange={(e) => setRpm(e.target.value)}
              placeholder="unlimited"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">TPM Limit</label>
            <input
              type="number"
              min={1}
              className="input-base mono"
              value={tpm}
              onChange={(e) => setTpm(e.target.value)}
              placeholder="unlimited"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">Max Parallel Requests</label>
            <input
              type="number"
              min={1}
              className="input-base mono"
              value={maxParallel}
              onChange={(e) => setMaxParallel(e.target.value)}
              placeholder="unlimited"
            />
          </div>
        </div>

        {/* Spend Budget */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div>
            <label className="block text-[12px] font-medium mb-1">Hard Budget Cap (USD)</label>
            <input
              type="number"
              min={0}
              step="0.01"
              className="input-base mono"
              value={budgetUsd}
              onChange={(e) => setBudgetUsd(e.target.value)}
              placeholder="unlimited"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">Soft Alert Limit (USD)</label>
            <input
              type="number"
              min={0}
              step="0.01"
              className="input-base mono"
              value={softLimitUsd}
              onChange={(e) => setSoftLimitUsd(e.target.value)}
              placeholder="optional"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium mb-1">Budget Window</label>
            <select
              className="input-base"
              value={windowMode}
              onChange={(e) =>
                setWindowMode(e.target.value as 'hourly' | 'daily' | 'monthly' | 'custom')
              }
            >
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
              <option value="monthly">Monthly</option>
              <option value="custom">Custom seconds…</option>
            </select>
          </div>
        </div>

        {windowMode === 'custom' && (
          <div className="w-56">
            <label className="block text-[12px] font-medium mb-1">Custom Window (seconds)</label>
            <input
              type="number"
              min={1}
              className="input-base mono"
              value={customWindowSecs}
              onChange={(e) => setCustomWindowSecs(e.target.value)}
            />
          </div>
        )}

        {/* Per-Model Limits */}
        <div className="card-subtle p-3.5 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-[12.5px] font-semibold">Per-Model Overrides (model_limits)</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                setModelLimits([
                  ...modelLimits,
                  { model: knownModels[0] || '', rpm: '', tpm: '', max_parallel_requests: '', budget_usd: '' },
                ])
              }
            >
              <Plus size={12} />
              <span>Add model limit</span>
            </button>
          </div>
          {modelLimits.map((row, idx) => (
            <div key={idx} className="grid grid-cols-2 sm:grid-cols-7 gap-2 items-center">
              <input
                className="input-base mono text-[12px] col-span-2"
                value={row.model}
                onChange={(e) => {
                  const copy = [...modelLimits];
                  copy[idx] = { ...row, model: e.target.value };
                  setModelLimits(copy);
                }}
                placeholder="gpt-4o"
              />
              <input
                type="number"
                min={1}
                className="input-base mono text-[12px]"
                value={row.rpm}
                onChange={(e) => {
                  const copy = [...modelLimits];
                  copy[idx] = { ...row, rpm: e.target.value };
                  setModelLimits(copy);
                }}
                placeholder="RPM"
              />
              <input
                type="number"
                min={1}
                className="input-base mono text-[12px]"
                value={row.tpm}
                onChange={(e) => {
                  const copy = [...modelLimits];
                  copy[idx] = { ...row, tpm: e.target.value };
                  setModelLimits(copy);
                }}
                placeholder="TPM"
              />
              <input
                type="number"
                min={1}
                className="input-base mono text-[12px]"
                value={row.max_parallel_requests}
                onChange={(e) => {
                  const copy = [...modelLimits];
                  copy[idx] = { ...row, max_parallel_requests: e.target.value };
                  setModelLimits(copy);
                }}
                placeholder="Parallel"
                aria-label="Per-model max parallel requests"
                title="Max parallel requests"
              />
              <input
                type="number"
                min={0}
                step="0.5"
                className="input-base mono text-[12px]"
                value={row.budget_usd}
                onChange={(e) => {
                  const copy = [...modelLimits];
                  copy[idx] = { ...row, budget_usd: e.target.value };
                  setModelLimits(copy);
                }}
                placeholder="USD"
              />
              <button
                type="button"
                className="btn-ghost p-1.5 justify-self-end"
                style={{ color: 'var(--danger)' }}
                aria-label="Remove model limit"
                onClick={() => setModelLimits(modelLimits.filter((_, i) => i !== idx))}
              >
                <Trash2 size={13} />
              </button>
            </div>
          ))}
        </div>

        {/* Metadata Tags */}
        <div className="card-subtle p-3.5 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-[12.5px] font-semibold">Metadata Tags (e.g. cost_center, env)</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setMetadataRows([...metadataRows, { key: '', value: '' }])}
            >
              <Plus size={12} />
              <span>Add tag</span>
            </button>
          </div>
          {metadataRows.map((row, idx) => (
            <div key={idx} className="flex items-center gap-2">
              <input
                className="input-base mono text-[12px]"
                value={row.key}
                onChange={(e) => {
                  const copy = [...metadataRows];
                  copy[idx] = { ...row, key: e.target.value };
                  setMetadataRows(copy);
                }}
                placeholder="cost_center"
              />
              <input
                className="input-base mono text-[12px]"
                value={row.value}
                onChange={(e) => {
                  const copy = [...metadataRows];
                  copy[idx] = { ...row, value: e.target.value };
                  setMetadataRows(copy);
                }}
                placeholder="platform-ml"
              />
              <button
                type="button"
                className="btn-ghost p-1.5"
                style={{ color: 'var(--danger)' }}
                aria-label="Remove tag"
                onClick={() => setMetadataRows(metadataRows.filter((_, i) => i !== idx))}
              >
                <Trash2 size={13} />
              </button>
            </div>
          ))}
        </div>

        <label className="flex items-center gap-2 text-[13px] cursor-pointer">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          <span>Key enabled immediately</span>
        </label>

        <div
          className="flex justify-end gap-2.5 pt-3"
          style={{ borderTop: '1px solid var(--border-row)' }}
        >
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Zap size={13} />
            <span>{busy ? 'Syncing…' : editingKey ? 'Save & Sync' : 'Mint & Sync Key'}</span>
          </button>
        </div>
      </form>
    </Drawer>
  );
}
