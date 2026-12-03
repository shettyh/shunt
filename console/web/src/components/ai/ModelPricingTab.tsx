import React, { useEffect, useState } from 'react';
import { DollarSign, Pencil, Plus, Trash2, Upload } from 'lucide-react';
import {
  AiPricingOverride,
  api,
  CatalogPricingEntry,
  ConvergenceStatus,
  ModelPricing,
  NamespaceStateSummary,
  PricingCatalogResponse,
} from '../../lib/api';
import { Drawer, EmptyState, Modal, TagPill, useToast } from '../ui';
import {
  ConfirmModal,
  ConvergencePill,
  formatError,
  ProblemBanner,
  ProblemState,
} from './AiShared';

export function ModelPricingTab({
  clusterSlug,
  catalog,
  pricingNsSummary,
  search,
  openNewPricingSignal,
  onConsumeNewPricingSignal,
  onReloadPricing,
}: {
  clusterSlug: string;
  catalog: PricingCatalogResponse;
  pricingNsSummary: NamespaceStateSummary | null;
  search: string;
  openNewPricingSignal: number;
  onConsumeNewPricingSignal?: () => void;
  onReloadPricing: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);
  const [lastConvergence, setLastConvergence] = useState<ConvergenceStatus | null>(null);

  // Upsert Override Drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingOverride, setEditingOverride] = useState<AiPricingOverride | null>(null);
  const [pPattern, setPPattern] = useState('');
  const [pInputUsd, setPInputUsd] = useState('2.50');
  const [pOutputUsd, setPOutputUsd] = useState('10.00');
  const [pCachedUsd, setPCachedUsd] = useState('');
  const [pCacheWriteUsd, setPCacheWriteUsd] = useState('');
  const [pLcThreshold, setPLcThreshold] = useState('');
  const [pLcInput, setPLcInput] = useState('');
  const [pLcOutput, setPLcOutput] = useState('');
  const [pMaxInput, setPMaxInput] = useState('');
  const [pMaxOutput, setPMaxOutput] = useState('');

  // Import Modal
  const [importOpen, setImportOpen] = useState(false);
  const [importJson, setImportJson] = useState('');
  const [deletingOverride, setDeletingOverride] = useState<AiPricingOverride | null>(null);

  useEffect(() => {
    if (openNewPricingSignal > 0) {
      openEditor(null);
      onConsumeNewPricingSignal?.();
    }
  }, [openNewPricingSignal, onConsumeNewPricingSignal]);

  const openEditor = (override: AiPricingOverride | null, prefill?: CatalogPricingEntry) => {
    setProblem(null);
    if (override) {
      setEditingOverride(override);
      setPPattern(override.model_pattern);
      setPInputUsd(String(override.pricing.input_per_million_usd ?? 0));
      setPOutputUsd(String(override.pricing.output_per_million_usd ?? 0));
      setPCachedUsd(
        override.pricing.cached_input_per_million_usd !== undefined &&
          override.pricing.cached_input_per_million_usd !== null
          ? String(override.pricing.cached_input_per_million_usd)
          : ''
      );
      setPCacheWriteUsd(
        override.pricing.cache_write_per_million_usd !== undefined &&
          override.pricing.cache_write_per_million_usd !== null
          ? String(override.pricing.cache_write_per_million_usd)
          : ''
      );
      setPLcThreshold(
        override.pricing.long_context_threshold_tokens
          ? String(override.pricing.long_context_threshold_tokens)
          : ''
      );
      setPLcInput(
        override.pricing.long_context_input_per_million_usd !== undefined &&
          override.pricing.long_context_input_per_million_usd !== null
          ? String(override.pricing.long_context_input_per_million_usd)
          : ''
      );
      setPLcOutput(
        override.pricing.long_context_output_per_million_usd !== undefined &&
          override.pricing.long_context_output_per_million_usd !== null
          ? String(override.pricing.long_context_output_per_million_usd)
          : ''
      );
      setPMaxInput(
        override.pricing.max_input_tokens ? String(override.pricing.max_input_tokens) : ''
      );
      setPMaxOutput(
        override.pricing.max_output_tokens ? String(override.pricing.max_output_tokens) : ''
      );
    } else if (prefill) {
      setEditingOverride(null);
      setPPattern(prefill.model_pattern);
      setPInputUsd(String(prefill.pricing.input_per_million_usd ?? 0));
      setPOutputUsd(String(prefill.pricing.output_per_million_usd ?? 0));
      setPCachedUsd(
        prefill.pricing.cached_input_per_million_usd !== undefined &&
          prefill.pricing.cached_input_per_million_usd !== null
          ? String(prefill.pricing.cached_input_per_million_usd)
          : ''
      );
      setPCacheWriteUsd(
        prefill.pricing.cache_write_per_million_usd !== undefined &&
          prefill.pricing.cache_write_per_million_usd !== null
          ? String(prefill.pricing.cache_write_per_million_usd)
          : ''
      );
      setPLcThreshold(
        prefill.pricing.long_context_threshold_tokens
          ? String(prefill.pricing.long_context_threshold_tokens)
          : ''
      );
      setPLcInput(
        prefill.pricing.long_context_input_per_million_usd !== undefined &&
          prefill.pricing.long_context_input_per_million_usd !== null
          ? String(prefill.pricing.long_context_input_per_million_usd)
          : ''
      );
      setPLcOutput(
        prefill.pricing.long_context_output_per_million_usd !== undefined &&
          prefill.pricing.long_context_output_per_million_usd !== null
          ? String(prefill.pricing.long_context_output_per_million_usd)
          : ''
      );
      setPMaxInput(
        prefill.pricing.max_input_tokens ? String(prefill.pricing.max_input_tokens) : ''
      );
      setPMaxOutput(
        prefill.pricing.max_output_tokens ? String(prefill.pricing.max_output_tokens) : ''
      );
    } else {
      setEditingOverride(null);
      setPPattern('');
      setPInputUsd('2.50');
      setPOutputUsd('10.00');
      setPCachedUsd('');
      setPCacheWriteUsd('');
      setPLcThreshold('');
      setPLcInput('');
      setPLcOutput('');
      setPMaxInput('');
      setPMaxOutput('');
    }
    setDrawerOpen(true);
  };

  const handleSavePricing = async (e: React.FormEvent) => {
    e.preventDefault();
    const pattern = pPattern.trim();
    if (!pattern) {
      setProblem({ message: 'Model Name or Glob Pattern is required.' });
      return;
    }
    setBusy(true);
    setProblem(null);
    try {
      const body: ModelPricing = {
        input_per_million_usd: Number(pInputUsd) || 0,
        output_per_million_usd: Number(pOutputUsd) || 0,
        ...(pCachedUsd.trim() !== '' ? { cached_input_per_million_usd: Number(pCachedUsd) } : {}),
        ...(pCacheWriteUsd.trim() !== ''
          ? { cache_write_per_million_usd: Number(pCacheWriteUsd) }
          : {}),
        ...(pLcThreshold.trim() !== ''
          ? { long_context_threshold_tokens: Number(pLcThreshold) }
          : {}),
        ...(pLcInput.trim() !== ''
          ? { long_context_input_per_million_usd: Number(pLcInput) }
          : {}),
        ...(pLcOutput.trim() !== ''
          ? { long_context_output_per_million_usd: Number(pLcOutput) }
          : {}),
        ...(pMaxInput.trim() !== '' ? { max_input_tokens: Number(pMaxInput) } : {}),
        ...(pMaxOutput.trim() !== '' ? { max_output_tokens: Number(pMaxOutput) } : {}),
      };
      const res = await api.upsertAiModelPricing(
        clusterSlug,
        pattern,
        body,
        editingOverride?.etag
      );
      await onReloadPricing();
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(
        `Synced pricing for "${pattern}" (${res.converged_nodes}/${res.total_online_nodes} nodes)`
      );
      setDrawerOpen(false);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeletePricing = async () => {
    if (!deletingOverride) return;
    setBusy(true);
    setProblem(null);
    try {
      const conv = await api.deleteAiModelPricing(
        clusterSlug,
        deletingOverride.model_pattern,
        deletingOverride.etag
      );
      setLastConvergence(conv);
      toast.push(`Deleted pricing override "${deletingOverride.model_pattern}"`);
      setDeletingOverride(null);
      await onReloadPricing();
    } catch (err) {
      setProblem(formatError(err));
      setDeletingOverride(null);
    } finally {
      setBusy(false);
    }
  };

  const handleImportPricing = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importJson.trim()) {
      setProblem({ message: 'Paste or load a pricing JSON catalog before importing.' });
      return;
    }
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.importAiPricing(clusterSlug, { json: importJson });
      await onReloadPricing();
      setLastConvergence({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(
        `Imported ${res.imported_count} model pricing rule${res.imported_count === 1 ? '' : 's'}`
      );
      setImportOpen(false);
      setImportJson('');
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const q = search.trim().toLowerCase();
  const overrides = catalog.overrides.filter(
    (o) => !q || o.model_pattern.toLowerCase().includes(q)
  );
  const builtin = catalog.builtin.filter(
    (b) => !q || b.model_pattern.toLowerCase().includes(q)
  );

  const effectiveConv: ConvergenceStatus | null =
    lastConvergence ||
    (pricingNsSummary
      ? {
          converged_nodes: pricingNsSummary.converged_nodes,
          total_online_nodes: pricingNsSummary.total_online_nodes,
          target_seq: pricingNsSummary.head_seq,
        }
      : null);

  return (
    <div>
      {/* Sync Header Bar */}
      <div
        className="px-6 py-2.5 flex flex-wrap items-center justify-between gap-3"
        style={{
          background: 'var(--surface-subtle)',
          borderBottom: '1px solid var(--border-row)',
        }}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-[12.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
            Synced via Channel 2 <code className="mono">ai.pricing</code>
          </span>
          <ConvergencePill status={effectiveConv} labelPrefix="ai.pricing" />
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setProblem(null);
              setImportOpen(true);
            }}
          >
            <Upload size={13} />
            <span>Import JSON</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => openEditor(null)}
          >
            <Plus size={13} />
            <span>Add Override</span>
          </button>
        </div>
      </div>

      {problem && (
        <div className="px-6 pt-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReloadPricing();
            }}
          />
        </div>
      )}

      {/* Custom & Imported Overrides */}
      <section style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div
          className="px-6 pt-4 pb-2 text-[12px] font-semibold uppercase tracking-wider"
          style={{ color: 'var(--ink-muted)' }}
        >
          Custom &amp; Imported Overrides ({overrides.length})
        </div>

        {overrides.length === 0 ? (
          <EmptyState
            icon={<DollarSign size={17} />}
            title={
              catalog.overrides.length === 0
                ? 'No custom pricing overrides yet'
                : 'No matching pricing overrides'
            }
            description={
              catalog.overrides.length === 0
                ? 'Override any built-in rate or import a Shunt / LiteLLM model_prices JSON catalog to sync live USD/1M rates to all nodes.'
                : 'No custom pricing override matches your search query.'
            }
            action={
              catalog.overrides.length === 0 ? (
                <div className="flex flex-wrap justify-center gap-2">
                  <button type="button" className="btn btn-sm" onClick={() => setImportOpen(true)}>
                    <Upload size={13} />
                    <span>Import JSON</span>
                  </button>
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => openEditor(null)}>
                    <Plus size={13} />
                    <span>Add Override</span>
                  </button>
                </div>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr
                  className="text-[11.5px] uppercase tracking-wider"
                  style={{
                    color: 'var(--ink-muted)',
                    borderBottom: '1px solid var(--border-row)',
                  }}
                >
                  <th className="py-2.5 px-6 font-semibold">Model Pattern</th>
                  <th className="py-2.5 px-3 font-semibold">Source</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Input / 1M</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Output / 1M</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Cached Read / 1M</th>
                  <th className="py-2.5 px-6 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {overrides.map((o) => (
                  <tr
                    key={o.id}
                    className="hover:bg-[var(--surface-subtle)]"
                    style={{ borderBottom: '1px solid var(--border-row)' }}
                  >
                    <td className="py-3 px-6 mono font-semibold">{o.model_pattern}</td>
                    <td className="py-3 px-3">
                      <TagPill dot={o.source === 'import' ? 'info' : 'brand'} mono>
                        {o.source}
                      </TagPill>
                    </td>
                    <td className="py-3 px-3 text-right mono tabular">
                      ${Number(o.pricing.input_per_million_usd ?? 0).toFixed(4)}
                    </td>
                    <td className="py-3 px-3 text-right mono tabular">
                      ${Number(o.pricing.output_per_million_usd ?? 0).toFixed(4)}
                    </td>
                    <td className="py-3 px-3 text-right mono tabular" style={{ color: 'var(--ink-muted)' }}>
                      {o.pricing.cached_input_per_million_usd !== undefined &&
                      o.pricing.cached_input_per_million_usd !== null
                        ? `$${Number(o.pricing.cached_input_per_million_usd).toFixed(4)}`
                        : '—'}
                    </td>
                    <td className="py-3 px-6 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => openEditor(o)}
                        >
                          <Pencil size={12} />
                          <span>Edit</span>
                        </button>
                        <button
                          type="button"
                          className="btn-ghost p-1.5"
                          style={{ color: 'var(--ink-muted)' }}
                          aria-label={`Delete pricing ${o.model_pattern}`}
                          onClick={() => setDeletingOverride(o)}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Built-in Reference Catalog */}
      <section>
        <div
          className="px-6 pt-5 pb-2 text-[12px] font-semibold uppercase tracking-wider"
          style={{ color: 'var(--ink-muted)' }}
        >
          Built-in Reference Pricing ({builtin.length} patterns)
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr
                className="text-[11.5px] uppercase tracking-wider"
                style={{
                  color: 'var(--ink-muted)',
                  borderBottom: '1px solid var(--border-row)',
                }}
              >
                <th className="py-2.5 px-6 font-semibold">Pattern</th>
                <th className="py-2.5 px-3 font-semibold text-right">Input / 1M</th>
                <th className="py-2.5 px-3 font-semibold text-right">Output / 1M</th>
                <th className="py-2.5 px-3 font-semibold text-right">Cached Read / 1M</th>
                <th className="py-2.5 px-3 font-semibold text-right hidden md:table-cell">Max Context</th>
                <th className="py-2.5 px-6 font-semibold text-right">Customize</th>
              </tr>
            </thead>
            <tbody>
              {builtin.map((b) => {
                const existing = catalog.overrides.find((o) => o.model_pattern === b.model_pattern);
                return (
                  <tr
                    key={b.model_pattern}
                    className="hover:bg-[var(--surface-subtle)]"
                    style={{ borderBottom: '1px solid var(--border-row)' }}
                  >
                    <td className="py-2.5 px-6 mono font-medium">
                      <span>{b.model_pattern}</span>
                      {existing && (
                        <span className="ml-2">
                          <TagPill dot="brand">overridden</TagPill>
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular">
                      ${Number(b.pricing.input_per_million_usd ?? 0).toFixed(4)}
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular">
                      ${Number(b.pricing.output_per_million_usd ?? 0).toFixed(4)}
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular" style={{ color: 'var(--ink-muted)' }}>
                      {b.pricing.cached_input_per_million_usd !== undefined &&
                      b.pricing.cached_input_per_million_usd !== null
                        ? `$${Number(b.pricing.cached_input_per_million_usd).toFixed(4)}`
                        : '—'}
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular hidden md:table-cell" style={{ color: 'var(--ink-muted)' }}>
                      {b.pricing.max_input_tokens
                        ? b.pricing.max_input_tokens.toLocaleString()
                        : '—'}
                    </td>
                    <td className="py-2.5 px-6 text-right">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => openEditor(existing || null, existing ? undefined : b)}
                      >
                        {existing ? 'Edit Override' : 'Override'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* UPSERT PRICING DRAWER */}
      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title={
          editingOverride
            ? `Edit Pricing · ${editingOverride.model_pattern}`
            : 'Model Pricing Override'
        }
        subtitle="Rates in USD per 1,000,000 tokens. Synced via Channel 2 ai.pricing."
        widthClass="max-w-lg"
      >
        <form noValidate onSubmit={handleSavePricing} className="space-y-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReloadPricing();
              setDrawerOpen(false);
            }}
          />

          <div>
            <label className="block text-[12.5px] font-medium mb-1">Model Name or Glob Pattern</label>
            <input
              className="input-base mono"
              value={pPattern}
              disabled={Boolean(editingOverride)}
              onChange={(e) => setPPattern(e.target.value)}
              placeholder="gpt-4o or custom-llm*"
              required
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">Input USD / 1M tokens</label>
              <input
                type="number"
                min={0}
                step="any"
                className="input-base mono"
                value={pInputUsd}
                onChange={(e) => setPInputUsd(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Output USD / 1M tokens</label>
              <input
                type="number"
                min={0}
                step="any"
                className="input-base mono"
                value={pOutputUsd}
                onChange={(e) => setPOutputUsd(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Cached Input Read USD / 1M</label>
              <input
                type="number"
                min={0}
                step="any"
                className="input-base mono"
                value={pCachedUsd}
                onChange={(e) => setPCachedUsd(e.target.value)}
                placeholder="optional"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Cache Write USD / 1M</label>
              <input
                type="number"
                min={0}
                step="any"
                className="input-base mono"
                value={pCacheWriteUsd}
                onChange={(e) => setPCacheWriteUsd(e.target.value)}
                placeholder="optional"
              />
            </div>
          </div>

          <div className="card-subtle p-3.5 space-y-2.5">
            <div className="text-[12px] font-semibold">Long-Context Tier &amp; Limits (optional)</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div>
                <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                  Threshold Tokens
                </label>
                <input
                  type="number"
                  min={1}
                  className="input-base mono text-[12px]"
                  value={pLcThreshold}
                  onChange={(e) => setPLcThreshold(e.target.value)}
                  placeholder="200000"
                />
              </div>
              <div>
                <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                  Tier Input $/1M
                </label>
                <input
                  type="number"
                  min={0}
                  step="any"
                  className="input-base mono text-[12px]"
                  value={pLcInput}
                  onChange={(e) => setPLcInput(e.target.value)}
                />
              </div>
              <div>
                <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                  Tier Output $/1M
                </label>
                <input
                  type="number"
                  min={0}
                  step="any"
                  className="input-base mono text-[12px]"
                  value={pLcOutput}
                  onChange={(e) => setPLcOutput(e.target.value)}
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                  Max Input Tokens
                </label>
                <input
                  type="number"
                  min={1}
                  className="input-base mono text-[12px]"
                  value={pMaxInput}
                  onChange={(e) => setPMaxInput(e.target.value)}
                />
              </div>
              <div>
                <label className="block text-[11px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                  Max Output Tokens
                </label>
                <input
                  type="number"
                  min={1}
                  className="input-base mono text-[12px]"
                  value={pMaxOutput}
                  onChange={(e) => setPMaxOutput(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div
            className="flex justify-end gap-2.5 pt-3"
            style={{ borderTop: '1px solid var(--border-row)' }}
          >
            <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Syncing…' : 'Save & Sync Pricing'}
            </button>
          </div>
        </form>
      </Drawer>

      {/* IMPORT PRICING JSON MODAL */}
      <Modal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        title="Import Model Pricing JSON"
        subtitle="Supports Shunt pricing maps (input_per_million_usd) and LiteLLM model_prices_and_context_window.json (input_cost_per_token)."
        maxWidth="max-w-2xl"
      >
        <form noValidate onSubmit={handleImportPricing} className="space-y-4">
          <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />

          <div className="flex items-center justify-between gap-2">
            <label className="btn btn-sm cursor-pointer">
              <Upload size={12} />
              <span>Load .json file</span>
              <input
                type="file"
                accept=".json,application/json"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  file
                    .text()
                    .then((txt) => {
                      setImportJson(txt);
                      setProblem(null);
                    })
                    .catch((err) => setProblem(formatError(err)));
                }}
              />
            </label>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                setImportJson(
                  JSON.stringify(
                    {
                      'custom-sonnet': {
                        input_per_million_usd: 3.0,
                        output_per_million_usd: 15.0,
                        cached_input_per_million_usd: 0.3,
                      },
                      'gpt-4o-mini': {
                        input_cost_per_token: 0.00000015,
                        output_cost_per_token: 0.0000006,
                        max_input_tokens: 128000,
                      },
                    },
                    null,
                    2
                  )
                )
              }
            >
              Insert Example
            </button>
          </div>

          <textarea
            className="input-base mono text-[12px] min-h-[200px]"
            value={importJson}
            onChange={(e) => setImportJson(e.target.value)}
            placeholder='{"gpt-4o": {"input_per_million_usd": 2.5, "output_per_million_usd": 10.0}}'
            required
          />

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn" onClick={() => setImportOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <Upload size={13} />
              <span>{busy ? 'Importing…' : 'Import & Sync'}</span>
            </button>
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={Boolean(deletingOverride)}
        title={`Delete pricing override "${deletingOverride?.model_pattern}"?`}
        message="Nodes will fall back to the built-in pricing catalog for this model pattern."
        confirmLabel="Delete Override"
        busy={busy}
        onConfirm={handleDeletePricing}
        onClose={() => setDeletingOverride(null)}
      />
    </div>
  );
}
