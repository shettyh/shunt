import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  FileCode2,
  GitCompareArrows,
  KeyRound,
  Plus,
  Sliders,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  api,
  ApiProblemError,
  ImportTomlResult,
  PluginDescriptorDto,
  RevisionDiffResult,
  SecretMeta,
  shortDigest,
  slugify,
  TopologyResource,
  TopologyRevision,
  ValidateDraftResult,
} from '../../lib/api';
import { CopyButton, Drawer, Modal, TagPill, useToast } from '../ui';
import { stripNullsFromValue } from '../../lib/hookMask';
import { ConfirmModal, formatError, ProblemBanner, ProblemState } from '../ai/AiShared';
import { SchemaForm } from './SchemaForm';

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export function TomlDiffAndImport({
  orgSlug,
  clusterId,
  clusterSlug,
  resources,
  validation,
  revisions,
  revisionsReady = true,
  schemas,
  ensureSchemasLoaded,
  secrets,
  onSecretCreated,
  importOpen,
  onSetImportOpen,
  onChanged,
}: {
  orgSlug: string;
  clusterId: string;
  clusterSlug: string;
  resources: TopologyResource[];
  validation: ValidateDraftResult | null;
  revisions: TopologyRevision[];
  revisionsReady?: boolean;
  schemas: PluginDescriptorDto[];
  ensureSchemasLoaded: () => Promise<void>;
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  importOpen: boolean;
  onSetImportOpen: (open: boolean) => void;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  // Live Diff vs baseline revision
  const [syncedCluster, setSyncedCluster] = useState(clusterSlug);
  const [baseline, setBaseline] = useState<string>(
    revisionsReady && revisions[0] ? String(revisions[0].revision) : '0'
  );
  const [diff, setDiff] = useState<RevisionDiffResult | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<ProblemState | null>(null);

  if (syncedCluster !== clusterSlug) {
    setSyncedCluster(clusterSlug);
    setBaseline('0');
    setDiff(null);
    setDiffError(null);
  }

  useEffect(() => {
    if (!revisionsReady) return;
    if (baseline !== '0' && !revisions.some((r) => String(r.revision) === baseline)) {
      setBaseline('0');
    }
  }, [revisions, revisionsReady, baseline]);

  // Global Plugins editor drawer
  const globalPlugins = useMemo(
    () => resources.filter((r) => r.kind === 'global_plugin'),
    [resources]
  );
  const [gpOpen, setGpOpen] = useState(false);
  const [editingGp, setEditingGp] = useState<TopologyResource | null>(null);
  const [gpSlug, setGpSlug] = useState('');
  const [gpName, setGpName] = useState('request-id');
  const [gpConfig, setGpConfig] = useState<Record<string, unknown>>({});
  const [gpRawText, setGpRawText] = useState('{}');
  const [gpRawError, setGpRawError] = useState<string | null>(null);
  const [gpFormError, setGpFormError] = useState<ProblemState | null>(null);
  const [confirmDeleteGp, setConfirmDeleteGp] = useState<TopologyResource | null>(null);
  const [deletingGp, setDeletingGp] = useState(false);

  // Import TOML Secret-Extraction Wizard
  const [importText, setImportText] = useState('');
  const [extractSecrets, setExtractSecrets] = useState(true);
  const [previewResult, setPreviewResult] = useState<ImportTomlResult | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  useEffect(() => {
    setGpOpen(false);
    setEditingGp(null);
    setGpFormError(null);
    setGpRawError(null);
    setConfirmDeleteGp(null);
    setPreviewResult(null);
    setImportError(null);
  }, [clusterSlug]);

  useEffect(() => {
    if (!revisionsReady) {
      setDiff(null);
      setDiffError(null);
      setDiffLoading(false);
      return;
    }
    if (baseline !== '0' && !revisions.some((r) => String(r.revision) === baseline)) {
      return;
    }
    let active = true;
    const loadDiff = async () => {
      setDiffLoading(true);
      setDiffError(null);
      try {
        const res = await api.diffRevisions(clusterSlug, 'draft', baseline || undefined);
        if (active) {
          setDiff(res);
          setDiffError(null);
        }
      } catch (err) {
        if (active) {
          setDiff(null);
          setDiffError(formatError(err));
        }
      } finally {
        if (active) setDiffLoading(false);
      }
    };
    void loadDiff();
    return () => {
      active = false;
    };
  }, [clusterSlug, baseline, validation?.digest, revisions, revisionsReady]);

  const schemaMap = useMemo(() => {
    const m = new Map<string, PluginDescriptorDto>();
    for (const s of schemas) m.set(s.name, s);
    return m;
  }, [schemas]);

  const openGlobalPluginDrawer = (gp: TopologyResource | null) => {
    void ensureSchemasLoaded();
    setEditingGp(gp);
    setGpFormError(null);
    setGpRawError(null);
    if (gp) {
      const s = asObj(gp.spec);
      const cfg = asObj(s.config);
      setGpSlug(gp.slug);
      setGpName(String(s.name || gp.slug));
      setGpConfig(cfg);
      setGpRawText(JSON.stringify(cfg, null, 2));
    } else {
      setGpSlug('request-id');
      setGpName('request-id');
      setGpConfig({});
      setGpRawText('{}');
    }
    setGpOpen(true);
  };

  const handleSaveGlobalPlugin = async (e: React.FormEvent) => {
    e.preventDefault();
    setGpFormError(null);
    const cleanSlug = editingGp ? editingGp.slug : slugify(gpSlug || gpName);
    if (!cleanSlug) {
      setGpFormError({ message: 'Resource Slug is required.' });
      return;
    }
    if (!activeGpDescriptor && gpRawError) {
      setGpFormError({ message: `Fix raw JSON config error before saving: ${gpRawError}` });
      return;
    }
    setBusy(true);
    try {
      await api.upsertTypedResource(
        clusterSlug,
        'global-plugins',
        cleanSlug,
        {
          name: gpName,
          config: (stripNullsFromValue(gpConfig) as Record<string, unknown> | undefined) ?? {},
        },
        { etag: editingGp?.etag }
      );
      toast.push(`Saved global plugin "${cleanSlug}"`);
      setGpOpen(false);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setGpFormError(prob);
      toast.push(prob.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteGlobalPlugin = (gp: TopologyResource) => {
    setConfirmDeleteGp(gp);
  };

  const handleConfirmDeleteGlobalPlugin = async () => {
    if (!confirmDeleteGp || deletingGp) return;
    setDeletingGp(true);
    try {
      await api.deleteTypedResource(clusterSlug, 'global-plugins', confirmDeleteGp.slug, confirmDeleteGp.etag);
      toast.push(`Removed global plugin "${confirmDeleteGp.slug}"`);
      setConfirmDeleteGp(null);
      await onChanged();
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setDeletingGp(false);
    }
  };

  const handlePreviewSecrets = async () => {
    setBusy(true);
    setImportError(null);
    try {
      const res = await api.importToml(clusterSlug, {
        toml: importText,
        extract_secrets: true,
        preview_only: true,
      });
      setPreviewResult(res);
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setImportError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleImportToml = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importText.trim()) {
      setImportError('Paste or load a shunt.toml configuration before importing.');
      return;
    }
    setBusy(true);
    setImportError(null);
    try {
      const res = await api.importToml(clusterSlug, {
        toml: importText,
        extract_secrets: extractSecrets,
        preview_only: false,
      });
      const extractedCount = res.extracted_secrets?.length || 0;
      toast.push(
        extractedCount > 0
          ? `Imported shunt.toml (${extractedCount} secret${extractedCount === 1 ? '' : 's'} extracted to Vault)`
          : 'Imported shunt.toml into cluster draft'
      );
      onSetImportOpen(false);
      setImportText('');
      setPreviewResult(null);
      await onSecretCreated();
      await onChanged();
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setImportError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadDraftToml = () => {
    const content = validation?.compiled_toml || '';
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${clusterSlug}-draft.shunt.toml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeGpDescriptor = schemaMap.get(gpName);

  return (
    <div className="space-y-6">
      {/* Global Plugins Strip */}
      <section style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div className="px-6 pt-5 pb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sliders size={14} style={{ color: 'var(--brand)' }} />
            <span className="text-[12px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
              Global Plugins ({globalPlugins.length})
            </span>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => openGlobalPluginDrawer(null)}
          >
            <Plus size={12} />
            <span>Add global plugin</span>
          </button>
        </div>

        {globalPlugins.length === 0 ? (
          <div className="px-6 pb-4 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
            No global plugins attached. Global plugins execute before route-group and per-route plugins.
          </div>
        ) : (
          <div>
            {globalPlugins.map((gp) => {
              const s = asObj(gp.spec);
              return (
                <div
                  key={gp.id}
                  className="row-item row-item-clickable"
                  onClick={() => openGlobalPluginDrawer(gp)}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="icon-tile">
                      <Sliders size={14} />
                    </div>
                    <TagPill mono dot="brand">global</TagPill>
                    <span className="mono text-[13px] font-semibold">{String(s.name || gp.slug)}</span>
                    <span className="mono text-[12px] truncate" style={{ color: 'var(--ink-muted)' }}>
                      {JSON.stringify(s.config || {})}
                    </span>
                  </div>
                  <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                    <button type="button" className="btn btn-sm" onClick={() => openGlobalPluginDrawer(gp)}>
                      Edit
                    </button>
                    <button
                      type="button"
                      className="btn-ghost p-1.5"
                      style={{ color: 'var(--ink-muted)' }}
                      onClick={() => handleDeleteGlobalPlugin(gp)}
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

      {/* Split-Pane Canonical TOML & Live Unified Diff */}
      <section className="px-6 pb-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <FileCode2 size={15} style={{ color: 'var(--brand)' }} />
            <span className="text-[14px] font-semibold">Canonical shunt.toml &amp; Draft Diff</span>
            <TagPill mono>digest {shortDigest(validation?.digest || '')}</TagPill>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <CopyButton text={validation?.compiled_toml || ''} label="Copy TOML" />
            <button type="button" className="btn btn-sm" onClick={handleDownloadDraftToml}>
              Export Draft
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {/* Left Pane: Canonical Compiled TOML */}
          <div className="space-y-1.5 min-w-0">
            <div className="text-[12px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Compiled Draft (`shunt.toml`)
            </div>
            <pre className="code-block m-0 max-h-[55vh] overflow-auto">
              {validation?.compiled_toml || '# Empty cluster draft'}
            </pre>
          </div>

          {/* Right Pane: Live Unified + Structured Diff */}
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[12px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                <GitCompareArrows size={13} />
                <span>Diff vs</span>
                <select
                  className="input-base mono text-[12px] py-0.5 px-2 w-36"
                  value={baseline}
                  onChange={(e) => setBaseline(e.target.value)}
                >
                  <option value="0">v0 (empty)</option>
                  {revisions.map((r) => (
                    <option key={r.id} value={String(r.revision)}>
                      v{r.revision}
                    </option>
                  ))}
                </select>
              </div>
              {diff && (
                <div className="flex items-center gap-1.5">
                  <TagPill dot="ok" mono>+{diff.structured.summary.added}</TagPill>
                  <TagPill dot="brand" mono>~{diff.structured.summary.modified}</TagPill>
                  <TagPill dot="danger" mono>-{diff.structured.summary.removed}</TagPill>
                </div>
              )}
            </div>

            {diffLoading ? (
              <div className="code-block text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                Computing diff…
              </div>
            ) : diffError ? (
              <ProblemBanner problem={diffError} onDismiss={() => setDiffError(null)} />
            ) : (
              <pre className="code-block m-0 p-0 max-h-[55vh] overflow-auto">
                {(diff?.unified_toml_diff || '# Draft matches baseline')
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
            )}
          </div>
        </div>
      </section>

      {/* GLOBAL PLUGIN DRAWER */}
      <Drawer
        open={gpOpen}
        onClose={() => setGpOpen(false)}
        title={editingGp ? `Edit Global Plugin · ${editingGp.slug}` : 'Add Global Plugin'}
        subtitle="Executes on every request across all routes."
        widthClass="max-w-xl"
      >
        <form noValidate onSubmit={handleSaveGlobalPlugin} className="space-y-4">
          {gpFormError && (
            <ProblemBanner problem={gpFormError} onDismiss={() => setGpFormError(null)} />
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Plugin Type</label>
              <select
                className="input-base mono text-[13px]"
                value={gpName}
                disabled={Boolean(editingGp)}
                onChange={(e) => {
                  setGpName(e.target.value);
                  if (!editingGp) setGpSlug(e.target.value);
                }}
              >
                {schemas.length === 0 ? (
                  <option value={gpName}>{gpName}</option>
                ) : (
                  schemas.map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.name} ({s.pack})
                    </option>
                  ))
                )}
              </select>
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Resource Slug</label>
              <input
                className="input-base mono text-[13px]"
                value={gpSlug}
                disabled={Boolean(editingGp)}
                onChange={(e) => setGpSlug(slugify(e.target.value))}
                required
              />
            </div>
          </div>

          {activeGpDescriptor ? (
            <SchemaForm
              schema={activeGpDescriptor.config_schema}
              value={gpConfig}
              secretFields={activeGpDescriptor.secret_fields}
              orgSlug={orgSlug}
              clusterId={clusterId}
              secrets={secrets}
              onSecretCreated={onSecretCreated}
              onChange={(next) => {
                const cleaned = stripNullsFromValue(next);
                setGpConfig(
                  cleaned && typeof cleaned === 'object' && !Array.isArray(cleaned)
                    ? (cleaned as Record<string, unknown>)
                    : {}
                );
              }}
            />
          ) : (
            <div className="space-y-1">
              <textarea
                className="input-base mono text-[12px] min-h-[180px]"
                value={gpRawText}
                onChange={(e) => {
                  const val = e.target.value;
                  setGpRawText(val);
                  try {
                    const parsed = JSON.parse(val);
                    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                      setGpRawError('Config must be a JSON object.');
                      return;
                    }
                    setGpConfig(parsed as Record<string, unknown>);
                    setGpRawError(null);
                  } catch (err) {
                    setGpRawError(err instanceof Error ? err.message : 'Invalid JSON syntax');
                  }
                }}
              />
              {gpRawError && (
                <div role="alert" className="text-[11.5px]" style={{ color: 'var(--danger)' }}>
                  {gpRawError}
                </div>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2.5 pt-3" style={{ borderTop: '1px solid var(--border-row)' }}>
            <button type="button" className="btn" onClick={() => setGpOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Save Global Plugin
            </button>
          </div>
        </form>
      </Drawer>

      {/* IMPORT TOML + SECRET EXTRACTION WIZARD MODAL */}
      <Modal
        open={importOpen}
        onClose={() => {
          onSetImportOpen(false);
          setImportError(null);
          setPreviewResult(null);
        }}
        title="Import shunt.toml into Draft"
        subtitle="Parses your shunt.toml into structured resources and optionally extracts inline secrets into Vault."
        maxWidth="max-w-2xl"
      >
        <form noValidate onSubmit={handleImportToml} className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="flex items-center gap-2 text-[12.5px] cursor-pointer">
              <input
                type="checkbox"
                checked={extractSecrets}
                onChange={(e) => setExtractSecrets(e.target.checked)}
              />
              <span>Extract inline secrets into Vault (`secret:&lt;slug&gt;`)</span>
            </label>
            <label className="btn btn-sm cursor-pointer">
              <span>Load .toml file</span>
              <input
                type="file"
                accept=".toml,text/plain"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (file) {
                    setImportText(await file.text());
                    setPreviewResult(null);
                    setImportError(null);
                  }
                }}
              />
            </label>
          </div>

          <textarea
            className="input-base mono text-[12.5px] min-h-[220px]"
            value={importText}
            onChange={(e) => {
              setImportText(e.target.value);
              setPreviewResult(null);
              setImportError(null);
            }}
            placeholder="Paste shunt.toml contents here…"
            required
          />

          {importError && (
            <div
              className="p-3 rounded-lg flex items-start gap-2 text-[12.5px]"
              style={{
                background: 'var(--danger-soft)',
                border: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              <AlertTriangle size={15} className="mt-0.5 shrink-0" />
              <span className="break-words">{importError}</span>
            </div>
          )}

          {previewResult && (
            <div
              className="p-3.5 rounded-xl space-y-2.5"
              style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-[12.5px] font-semibold">
                  <KeyRound size={13} style={{ color: 'var(--brand)' }} />
                  <span>
                    Secret Extraction Preview ({previewResult.extracted_secrets.length} detected)
                  </span>
                </div>
                <TagPill dot={previewResult.valid ? 'ok' : 'danger'} mono>
                  {previewResult.route_count} routes · {previewResult.upstream_count} upstreams
                </TagPill>
              </div>
              {previewResult.extracted_secrets.length === 0 ? (
                <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  No inline plaintext secrets detected in this TOML.
                </div>
              ) : (
                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {previewResult.extracted_secrets.map((sec, idx) => (
                    <div key={idx} className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                      <span className="mono">{sec.path}</span>
                      <div className="flex items-center gap-1.5">
                        <TagPill mono dot="brand">{sec.env_or_secret_ref}</TagPill>
                        <TagPill dot={sec.created ? 'ok' : 'neutral'}>
                          {sec.created ? 'New Vault Secret' : 'Reuse Existing'}
                        </TagPill>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap justify-between gap-2.5">
            <button
              type="button"
              className="btn"
              disabled={busy || !importText.trim()}
              onClick={handlePreviewSecrets}
            >
              Preview Secrets
            </button>
            <div className="flex items-center gap-2">
              <button type="button" className="btn" onClick={() => onSetImportOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                <Upload size={14} />
                <span>{busy ? 'Importing…' : 'Import into Draft'}</span>
              </button>
            </div>
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={Boolean(confirmDeleteGp)}
        title={`Remove global plugin "${confirmDeleteGp?.slug || ''}"?`}
        message="This removes the global plugin from your cluster draft."
        confirmLabel="Remove plugin"
        danger
        busy={deletingGp}
        onConfirm={handleConfirmDeleteGlobalPlugin}
        onClose={() => !deletingGp && setConfirmDeleteGp(null)}
      />
    </div>
  );
}
