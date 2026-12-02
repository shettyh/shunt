import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Lock,
  Plus,
  Save,
  Server,
  Shield,
  Sliders,
  Trash2,
} from 'lucide-react';
import {
  api,
  getX509Meta,
  SecretMeta,
  TopologyResource,
  TopologyResourceKind,
} from '../../lib/api';
import { SegmentedTabs, TagPill, ToggleSwitch, useToast } from '../ui';
import { formatError, ProblemBanner, ProblemState } from '../ai/AiShared';
import { VaultSecretPicker } from './VaultSecretPicker';
import { X509Badge } from './X509Badge';

interface SniEntry {
  host: string;
  cert_pem: string;
  key_pem: string;
  cert: string;
  key: string;
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export function ListenersTlsManager({
  orgSlug,
  clusterId,
  clusterSlug,
  resources,
  secrets,
  onSecretCreated,
  onChanged,
}: {
  orgSlug: string;
  clusterId: string;
  clusterSlug: string;
  resources: TopologyResource[];
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const serverRes = useMemo(
    () => resources.find((r) => r.kind === 'server'),
    [resources]
  );

  const [mode, setMode] = useState<'form' | 'json'>('form');
  const [saving, setSaving] = useState(false);

  // Server form state
  const [listen, setListen] = useState('127.0.0.1:0');
  const [drainTimeoutMs, setDrainTimeoutMs] = useState('5000');
  const [tlsEnabled, setTlsEnabled] = useState(false);
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [certPath, setCertPath] = useState('');
  const [keyPath, setKeyPath] = useState('');
  const [clientAuth, setClientAuth] = useState<'none' | 'optional' | 'required'>('none');
  const [clientCaPem, setClientCaPem] = useState('');
  const [clientCaPath, setClientCaPath] = useState('');
  const [sniList, setSniList] = useState<SniEntry[]>([]);
  const [rawJson, setRawJson] = useState('');

  // Collapsible Admin / State / Telemetry section
  const [runtimeOpen, setRuntimeOpen] = useState(false);
  const [editingSys, setEditingSys] = useState<TopologyResource | null>(null);
  const [sysJson, setSysJson] = useState('');
  const [formProblem, setFormProblem] = useState<ProblemState | null>(null);
  const [sysProblem, setSysProblem] = useState<ProblemState | null>(null);

  const hydrateFormFromSpec = (spec: Record<string, unknown>) => {
    setListen(typeof spec.listen === 'string' ? spec.listen : '127.0.0.1:0');
    setDrainTimeoutMs(
      typeof spec.drain_timeout_ms === 'number' ? String(spec.drain_timeout_ms) : '5000'
    );
    const tls = spec.tls ? asObj(spec.tls) : null;
    setTlsEnabled(Boolean(tls));
    setCertPem(typeof tls?.cert_pem === 'string' ? tls.cert_pem : '');
    setKeyPem(typeof tls?.key_pem === 'string' ? tls.key_pem : '');
    setCertPath(typeof tls?.cert === 'string' ? tls.cert : '');
    setKeyPath(typeof tls?.key === 'string' ? tls.key : '');
    const ca = typeof tls?.client_auth === 'string' ? tls.client_auth : 'none';
    setClientAuth(ca === 'optional' || ca === 'required' ? ca : 'none');
    setClientCaPem(typeof tls?.client_ca_pem === 'string' ? tls.client_ca_pem : '');
    setClientCaPath(typeof tls?.client_ca === 'string' ? tls.client_ca : '');
    const rawSni = Array.isArray(tls?.sni) ? tls.sni : [];
    setSniList(
      rawSni.map((item) => {
        const o = asObj(item);
        return {
          host: String(o.host || ''),
          cert_pem: String(o.cert_pem || ''),
          key_pem: String(o.key_pem || ''),
          cert: String(o.cert || ''),
          key: String(o.key || ''),
        };
      })
    );
  };

  useEffect(() => {
    setMode('form');
    setEditingSys(null);
    setSysJson('');
    setFormProblem(null);
    setSysProblem(null);
  }, [clusterSlug]);

  useEffect(() => {
    const spec = asObj(serverRes?.spec);
    hydrateFormFromSpec(spec);
    setRawJson(JSON.stringify(spec, null, 2));
    setFormProblem(null);
  }, [serverRes]);

  const certSecretX509 = useMemo(() => {
    if (!certPem.startsWith('secret:')) return null;
    const slug = certPem.slice('secret:'.length).trim();
    return getX509Meta(secrets.find((s) => s.slug === slug));
  }, [certPem, secrets]);

  const buildListenerSpecFromForm = (): Record<string, unknown> => {
    const base = serverRes ? { ...asObj(serverRes.spec) } : {};
    const spec: Record<string, unknown> = {
      ...base,
      listen: listen.trim() || '127.0.0.1:0',
      drain_timeout_ms: Math.max(0, Number(drainTimeoutMs) || 5000),
    };
    if (tlsEnabled) {
      const tlsObj: Record<string, unknown> = {
        client_auth: clientAuth,
      };
      if (certPem.trim()) tlsObj.cert_pem = certPem.trim();
      if (keyPem.trim()) tlsObj.key_pem = keyPem.trim();
      if (certPath.trim()) tlsObj.cert = certPath.trim();
      if (keyPath.trim()) tlsObj.key = keyPath.trim();
      if (clientCaPem.trim()) tlsObj.client_ca_pem = clientCaPem.trim();
      if (clientCaPath.trim()) tlsObj.client_ca = clientCaPath.trim();
      if (sniList.length > 0) {
        tlsObj.sni = sniList
          .filter((s) => s.host.trim())
          .map((s) => {
            const entry: Record<string, unknown> = { host: s.host.trim() };
            if (s.cert_pem.trim()) entry.cert_pem = s.cert_pem.trim();
            if (s.key_pem.trim()) entry.key_pem = s.key_pem.trim();
            if (s.cert.trim()) entry.cert = s.cert.trim();
            if (s.key.trim()) entry.key = s.key.trim();
            return entry;
          });
      }
      spec.tls = tlsObj;
    } else {
      delete spec.tls;
    }
    return spec;
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormProblem(null);
    let spec: Record<string, unknown>;
    if (mode === 'json') {
      try {
        const parsed = JSON.parse(rawJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setFormProblem({ message: 'Listener JSON must be a top-level object.' });
          return;
        }
        spec = parsed as Record<string, unknown>;
      } catch (err) {
        setFormProblem({
          message: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
        });
        return;
      }
    } else {
      if (!listen.trim()) {
        setFormProblem({ message: 'Listen Address is required (e.g. 0.0.0.0:8080).' });
        return;
      }
      spec = buildListenerSpecFromForm();
    }

    setSaving(true);
    try {
      await api.upsertTypedResource(
        clusterSlug,
        'listeners',
        serverRes?.slug || 'default',
        spec,
        { etag: serverRes?.etag }
      );
      toast.push('Saved listener & TLS configuration');
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setFormProblem(prob);
      toast.push(prob.message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const runtimeResources = useMemo(
    () =>
      resources.filter((r) =>
        (['admin', 'state', 'telemetry'] as TopologyResourceKind[]).includes(r.kind)
      ),
    [resources]
  );

  const handleSaveRuntimeResource = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingSys) return;
    setSysProblem(null);
    let parsed: Record<string, unknown>;
    try {
      const raw = JSON.parse(sysJson);
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        setSysProblem({ message: 'Resource JSON must be an object.' });
        return;
      }
      parsed = raw as Record<string, unknown>;
    } catch (err) {
      setSysProblem({
        message: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
      return;
    }
    setSaving(true);
    try {
      await api.upsertResource(clusterSlug, editingSys.kind, editingSys.slug, parsed, {
        etag: editingSys.etag,
      });
      toast.push(`Saved ${editingSys.kind} "${editingSys.slug}"`);
      setEditingSys(null);
      await onChanged();
    } catch (err) {
      const prob = formatError(err);
      setSysProblem(prob);
      toast.push(prob.message, 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="p-4 sm:p-6 space-y-6">
      {/* Listener & TLS Summary Card */}
      <div className="card-quiet p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 min-w-0">
          <div className="icon-tile">
            <Server size={15} style={{ color: 'var(--brand)' }} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="mono text-[14px] font-semibold">{listen}</span>
              <TagPill dot={tlsEnabled ? 'ok' : 'neutral'} mono>
                <Lock size={10} />
                <span>{tlsEnabled ? 'TLS Enabled' : 'Plaintext HTTP'}</span>
              </TagPill>
              {tlsEnabled && clientAuth !== 'none' && (
                <TagPill dot="brand" mono>
                  <Shield size={10} />
                  <span>mTLS {clientAuth}</span>
                </TagPill>
              )}
              {tlsEnabled && sniList.length > 0 && (
                <TagPill mono>{sniList.length} SNI</TagPill>
              )}
              {certSecretX509 && <X509Badge x509={certSecretX509} expandable={false} />}
            </div>
            <div className="text-[12px] mt-0.5" style={{ color: 'var(--ink-muted)' }}>
              Graceful drain timeout: <span className="mono">{drainTimeoutMs} ms</span>
            </div>
          </div>
        </div>

        <SegmentedTabs
          value={mode}
          onChange={(nextMode) => {
            setFormProblem(null);
            if (nextMode === 'json' && mode === 'form') {
              setRawJson(JSON.stringify(buildListenerSpecFromForm(), null, 2));
              setMode('json');
            } else if (nextMode === 'form' && mode === 'json') {
              try {
                const parsed = JSON.parse(rawJson);
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                  setFormProblem({ message: 'Fix Raw JSON (must be an object) before switching to Visual Form.' });
                  return;
                }
                hydrateFormFromSpec(parsed as Record<string, unknown>);
                setMode('form');
              } catch (err) {
                setFormProblem({
                  message: `Fix invalid JSON before switching to Visual Form: ${
                    err instanceof Error ? err.message : String(err)
                  }`,
                });
              }
            }
          }}
          items={[
            { id: 'form', label: 'Visual Form' },
            { id: 'json', label: 'Raw JSON' },
          ]}
        />
      </div>

      {/* Main Listener & TLS Form */}
      <form noValidate onSubmit={handleSave} className="card-quiet p-5 space-y-5">
        {formProblem && (
          <ProblemBanner problem={formProblem} onDismiss={() => setFormProblem(null)} />
        )}
        {mode === 'form' ? (
          <>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Listen Address</label>
                <input
                  className="input-base mono"
                  value={listen}
                  onChange={(e) => setListen(e.target.value)}
                  placeholder="0.0.0.0:8080"
                  required
                />
              </div>
              <div>
                <label className="block text-[12.5px] font-medium mb-1">
                  Drain Timeout (ms)
                </label>
                <input
                  type="number"
                  min={0}
                  className="input-base mono"
                  value={drainTimeoutMs}
                  onChange={(e) => setDrainTimeoutMs(e.target.value)}
                />
              </div>
            </div>

            <div
              className="pt-4 space-y-4"
              style={{ borderTop: '1px solid var(--border-row)' }}
            >
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-[13.5px] font-semibold">TLS Termination & mTLS</div>
                  <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                    Bind Vault-backed PEM certificates (`secret:&lt;slug&gt;`), mTLS client CA, and SNI hosts.
                  </div>
                </div>
                <ToggleSwitch
                  checked={tlsEnabled}
                  label="Enable TLS"
                  onChange={setTlsEnabled}
                />
              </div>

              {tlsEnabled && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <label className="block text-[12.5px] font-medium">
                        Server Certificate PEM (`cert_pem`)
                      </label>
                      <VaultSecretPicker
                        orgSlug={orgSlug}
                        clusterId={clusterId}
                        value={certPem}
                        onChange={setCertPem}
                        secrets={secrets}
                        onSecretCreated={onSecretCreated}
                        placeholder="secret:tls-cert"
                        filterCerts
                      />
                    </div>
                    <div className="space-y-1.5">
                      <label className="block text-[12.5px] font-medium">
                        Server Private Key PEM (`key_pem`)
                      </label>
                      <VaultSecretPicker
                        orgSlug={orgSlug}
                        clusterId={clusterId}
                        value={keyPem}
                        onChange={setKeyPem}
                        secrets={secrets}
                        onSecretCreated={onSecretCreated}
                        placeholder="secret:tls-key"
                      />
                    </div>
                  </div>

                  {/* mTLS Section */}
                  <div
                    className="p-3.5 rounded-xl space-y-3"
                    style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
                  >
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-start">
                      <div>
                        <label className="block text-[12px] font-medium mb-1">
                          Client Auth (mTLS)
                        </label>
                        <select
                          className="input-base text-[13px]"
                          value={clientAuth}
                          onChange={(e) =>
                            setClientAuth(e.target.value as 'none' | 'optional' | 'required')
                          }
                        >
                          <option value="none">none</option>
                          <option value="optional">optional</option>
                          <option value="required">required</option>
                        </select>
                      </div>
                      <div className="sm:col-span-2">
                        <label className="block text-[12px] font-medium mb-1">
                          Client CA PEM (`client_ca_pem`)
                        </label>
                        <VaultSecretPicker
                          orgSlug={orgSlug}
                          clusterId={clusterId}
                          value={clientCaPem}
                          onChange={setClientCaPem}
                          secrets={secrets}
                          onSecretCreated={onSecretCreated}
                          placeholder="secret:mtls-client-ca"
                          filterCerts
                        />
                      </div>
                    </div>
                  </div>

                  {/* File path fallbacks */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div>
                      <label className="block text-[12px] font-medium mb-1">
                        Cert File Path (`cert`, optional)
                      </label>
                      <input
                        className="input-base mono text-[12px]"
                        value={certPath}
                        onChange={(e) => setCertPath(e.target.value)}
                        placeholder="/etc/shunt/tls.crt"
                      />
                    </div>
                    <div>
                      <label className="block text-[12px] font-medium mb-1">
                        Key File Path (`key`, optional)
                      </label>
                      <input
                        className="input-base mono text-[12px]"
                        value={keyPath}
                        onChange={(e) => setKeyPath(e.target.value)}
                        placeholder="/etc/shunt/tls.key"
                      />
                    </div>
                    <div>
                      <label className="block text-[12px] font-medium mb-1">
                        Client CA Path (`client_ca`, optional)
                      </label>
                      <input
                        className="input-base mono text-[12px]"
                        value={clientCaPath}
                        onChange={(e) => setClientCaPath(e.target.value)}
                        placeholder="/etc/shunt/ca.crt"
                      />
                    </div>
                  </div>

                  {/* SNI Host Certificates */}
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[12.5px] font-semibold">
                        SNI Host Certificates ({sniList.length})
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          setSniList((prev) => [
                            ...prev,
                            { host: '', cert_pem: '', key_pem: '', cert: '', key: '' },
                          ])
                        }
                      >
                        <Plus size={12} />
                        <span>Add SNI Host</span>
                      </button>
                    </div>
                    {sniList.map((entry, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-xl space-y-2.5"
                        style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <input
                            className="input-base mono text-[12.5px] flex-1"
                            placeholder="api.example.com"
                            value={entry.host}
                            onChange={(e) =>
                              setSniList((prev) =>
                                prev.map((x, i) => (i === idx ? { ...x, host: e.target.value } : x))
                              )
                            }
                          />
                          <button
                            type="button"
                            className="btn-ghost p-1.5"
                            style={{ color: 'var(--danger)' }}
                            onClick={() =>
                              setSniList((prev) => prev.filter((_, i) => i !== idx))
                            }
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                          <div>
                            <label className="block text-[11.5px] font-medium mb-1">
                              SNI Cert PEM
                            </label>
                            <VaultSecretPicker
                              orgSlug={orgSlug}
                              clusterId={clusterId}
                              value={entry.cert_pem}
                              onChange={(val) =>
                                setSniList((prev) =>
                                  prev.map((x, i) => (i === idx ? { ...x, cert_pem: val } : x))
                                )
                              }
                              secrets={secrets}
                              onSecretCreated={onSecretCreated}
                              filterCerts
                            />
                          </div>
                          <div>
                            <label className="block text-[11.5px] font-medium mb-1">
                              SNI Key PEM
                            </label>
                            <VaultSecretPicker
                              orgSlug={orgSlug}
                              clusterId={clusterId}
                              value={entry.key_pem}
                              onChange={(val) =>
                                setSniList((prev) =>
                                  prev.map((x, i) => (i === idx ? { ...x, key_pem: val } : x))
                                )
                              }
                              secrets={secrets}
                              onSecretCreated={onSecretCreated}
                            />
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </>
        ) : (
          <textarea
            className="input-base mono text-[12.5px] min-h-[260px]"
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            spellCheck={false}
          />
        )}

        <div className="flex justify-end pt-2" style={{ borderTop: '1px solid var(--border-row)' }}>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            <Save size={14} />
            <span>{saving ? 'Saving…' : 'Save Listener & TLS'}</span>
          </button>
        </div>
      </form>

      {/* Collapsible Admin / State / Telemetry Section */}
      <div className="card-quiet overflow-hidden">
        <button
          type="button"
          className="w-full px-5 py-3.5 flex items-center justify-between bg-transparent border-0 cursor-pointer text-left"
          style={{ color: 'var(--ink)' }}
          onClick={() => setRuntimeOpen((v) => !v)}
        >
          <div className="flex items-center gap-2">
            {runtimeOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
            <Sliders size={14} style={{ color: 'var(--ink-muted)' }} />
            <span className="text-[13px] font-semibold">
              Admin, State & Telemetry Runtime Settings ({runtimeResources.length})
            </span>
          </div>
          <span className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
            {runtimeOpen ? 'Hide' : 'Configure'}
          </span>
        </button>

        {runtimeOpen && (
          <div style={{ borderTop: '1px solid var(--border-row)' }}>
            {runtimeResources.map((r) => (
              <div
                key={r.id}
                className="row-item row-item-clickable"
                onClick={() => {
                  setEditingSys(r);
                  setSysJson(JSON.stringify(r.spec, null, 2));
                }}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <TagPill mono>{r.kind}</TagPill>
                  <span className="mono text-[13px] font-medium">{r.slug}</span>
                  <span className="mono text-[12px] truncate" style={{ color: 'var(--ink-muted)' }}>
                    {JSON.stringify(r.spec)}
                  </span>
                </div>
                <span className="btn btn-sm">Edit</span>
              </div>
            ))}
            {editingSys && (
              <form noValidate onSubmit={handleSaveRuntimeResource} className="p-4 space-y-3" style={{ background: 'var(--surface-subtle)', borderTop: '1px solid var(--border-row)' }}>
                {sysProblem && (
                  <ProblemBanner problem={sysProblem} onDismiss={() => setSysProblem(null)} />
                )}
                <div className="flex items-center justify-between">
                  <span className="mono text-[12.5px] font-semibold">
                    Editing {editingSys.kind} · {editingSys.slug}
                  </span>
                  <button
                    type="button"
                    className="btn-ghost text-[12px] px-2 py-0.5"
                    onClick={() => setEditingSys(null)}
                  >
                    Close
                  </button>
                </div>
                <textarea
                  className="input-base mono text-[12px] min-h-[160px]"
                  value={sysJson}
                  onChange={(e) => setSysJson(e.target.value)}
                  spellCheck={false}
                />
                <div className="flex justify-end">
                  <button type="submit" className="btn btn-sm btn-primary" disabled={saving}>
                    Save {editingSys.kind}
                  </button>
                </div>
              </form>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
