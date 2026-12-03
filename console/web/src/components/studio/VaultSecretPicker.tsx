import React, { useMemo, useState } from 'react';
import { KeyRound, Lock, Plus, Terminal } from 'lucide-react';
import {
  api,
  ApiProblemError,
  getX509Meta,
  SecretMeta,
  slugify,
} from '../../lib/api';
import { TagPill, useToast } from '../ui';
import { X509Badge } from './X509Badge';

export function VaultSecretPicker({
  orgSlug,
  clusterId,
  value,
  onChange,
  secrets,
  onSecretCreated,
  placeholder = 'secret:my-secret or env:MY_VAR',
  filterCerts = false,
  allowEnv = true,
  allowInline = true,
}: {
  orgSlug: string;
  clusterId: string;
  value: string;
  onChange: (next: string) => void;
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  placeholder?: string;
  filterCerts?: boolean;
  allowEnv?: boolean;
  allowInline?: boolean;
}) {
  const toast = useToast();
  const [creating, setCreating] = useState(false);
  const [newSlug, setNewSlug] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newVal, setNewVal] = useState('');
  const [saving, setSaving] = useState(false);

  const selectedSecret = useMemo(() => {
    if (!value.startsWith('secret:')) return null;
    const slug = value.slice('secret:'.length).trim();
    return secrets.find((s) => s.slug === slug) || null;
  }, [value, secrets]);

  const x509 = getX509Meta(selectedSecret);

  const sortedSecrets = useMemo(() => {
    const list = [...secrets];
    if (filterCerts) {
      list.sort((a, b) => {
        const ax = getX509Meta(a) ? 0 : 1;
        const bx = getX509Meta(b) ? 0 : 1;
        return ax - bx || a.slug.localeCompare(b.slug);
      });
    } else {
      list.sort((a, b) => a.slug.localeCompare(b.slug));
    }
    return list;
  }, [secrets, filterCerts]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = slugify(newSlug);
    if (!clean || !newVal.trim()) return;
    setSaving(true);
    try {
      await api.upsertSecret(orgSlug, clean, {
        description: newDesc.trim() || 'Stored from Config Studio',
        scope_type: 'cluster',
        scope_id: clusterId,
        delivery_mode: 'vault',
        value: newVal,
      });
      await onSecretCreated();
      onChange(`secret:${clean}`);
      toast.push(`Stored secret "${clean}" in Vault`);
      setCreating(false);
      setNewSlug('');
      setNewDesc('');
      setNewVal('');
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <select
          className="input-base mono text-[12.5px] flex-1 min-w-[160px]"
          value={selectedSecret ? `secret:${selectedSecret.slug}` : ''}
          onChange={(e) => {
            if (e.target.value) onChange(e.target.value);
          }}
        >
          <option value="">Choose Vault secret…</option>
          {sortedSecrets.map((s) => {
            const cert = getX509Meta(s);
            const ref =
              s.delivery_mode === 'env_ref' && s.env_var_name
                ? `env:${s.env_var_name}`
                : `secret:${s.slug}`;
            return (
              <option key={s.id} value={`secret:${s.slug}`}>
                {ref} (v{s.key_version}
                {cert ? ` · X.509 ${cert.days_remaining}d` : ''})
              </option>
            );
          })}
        </select>

        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setCreating((v) => !v)}
          title="Store new secret or PEM certificate in Vault"
        >
          <Plus size={12} />
          <span>Store in Vault</span>
        </button>
      </div>

      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <input
            className="input-base mono text-[12.5px]"
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder={placeholder}
          />
        </div>
        {value.startsWith('secret:') && (
          <TagPill dot="brand" mono>
            <Lock size={10} />
            <span>Vault</span>
          </TagPill>
        )}
        {allowEnv && value.startsWith('env:') && (
          <TagPill dot="ok" mono>
            <Terminal size={10} />
            <span>Env</span>
          </TagPill>
        )}
        {!allowInline && value && !value.startsWith('secret:') && !value.startsWith('env:') && (
          <TagPill dot="warn">Inline</TagPill>
        )}
      </div>

      {x509 && (
        <div className="pt-0.5">
          <X509Badge x509={x509} />
        </div>
      )}

      {creating && (
        <div
          className="p-3 rounded-lg space-y-2.5"
          style={{
            background: 'var(--surface-subtle)',
            border: '1px solid var(--border)',
          }}
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-[12px] font-semibold">
              <KeyRound size={12} style={{ color: 'var(--brand)' }} />
              <span>Store New Secret / Certificate in Vault</span>
            </div>
            <button
              type="button"
              className="btn-ghost text-[11.5px] px-1.5 py-0.5"
              onClick={() => setCreating(false)}
            >
              Close
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              className="input-base mono text-[12px]"
              placeholder={filterCerts ? 'tls-server-cert' : 'api-key-prod'}
              value={newSlug}
              onChange={(e) => setNewSlug(slugify(e.target.value))}
            />
            <input
              className="input-base text-[12px]"
              placeholder="Description (optional)"
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
            />
          </div>
          <textarea
            className="input-base mono text-[12px] min-h-[82px]"
            placeholder={
              filterCerts
                ? '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'
                : 'Paste secret value or PEM key (write-only)…'
            }
            value={newVal}
            onChange={(e) => setNewVal(e.target.value)}
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={saving || !slugify(newSlug) || !newVal.trim()}
              onClick={handleCreate}
            >
              {saving ? 'Storing…' : 'Save Secret'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
