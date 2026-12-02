import React, { useEffect, useState } from 'react';
import { Code2, RotateCw, ShieldOff } from 'lucide-react';
import { AiVirtualKey, api, ConvergenceStatus } from '../../lib/api';
import { CopyButton, Modal, useToast } from '../ui';
import { ConvergencePill, formatError, ProblemBanner, ProblemState } from './AiShared';

export interface MintedKeyBannerState {
  name: string;
  plaintext: string;
  convergence: ConvergenceStatus;
  graceExpiresAt?: string | null;
}

export function MintedKeyModal({
  state,
  onClose,
  onOpenApiWithKey,
}: {
  state: MintedKeyBannerState | null;
  onClose: () => void;
  onOpenApiWithKey: (plaintextKey: string) => void;
}) {
  return (
    <Modal
      open={Boolean(state)}
      onClose={onClose}
      title={`Virtual key "${state?.name}" is live`}
      subtitle="Copy this plaintext secret now — Shunt stores only its SHA-256 hash and cannot display it again."
    >
      {state && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <ConvergencePill status={state.convergence} labelPrefix="Channel 2" />
            {state.graceExpiresAt && (
              <span className="text-[12px]" style={{ color: 'var(--warn)' }}>
                Previous key valid until {new Date(state.graceExpiresAt).toLocaleString()}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <code className="code-block flex-1 py-2.5 break-all">{state.plaintext}</code>
            <CopyButton text={state.plaintext} label="Copy" />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <button
              type="button"
              className="btn"
              onClick={() => {
                const key = state.plaintext;
                onClose();
                onOpenApiWithKey(key);
              }}
            >
              <Code2 size={14} style={{ color: 'var(--brand)' }} />
              <span>Open SDK &amp; cURL Snippets</span>
            </button>
            <button type="button" className="btn btn-primary" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}

const GRACE_PRESETS: { label: string; secs: number }[] = [
  { label: '24 hours (86,400s)', secs: 86400 },
  { label: '1 hour (3,600s)', secs: 3600 },
  { label: '15 minutes (900s)', secs: 900 },
  { label: 'Immediate cutover (0s)', secs: 0 },
];

export function RotateKeyModal({
  orgSlug,
  target,
  onClose,
  onRotated,
  onReload,
}: {
  orgSlug: string;
  target: AiVirtualKey | null;
  onClose: () => void;
  onRotated: (res: MintedKeyBannerState) => Promise<void>;
  onReload: () => Promise<void>;
}) {
  const toast = useToast();
  const [preset, setPreset] = useState<string>('86400');
  const [customSecs, setCustomSecs] = useState('300');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  useEffect(() => {
    if (target) {
      setPreset('86400');
      setCustomSecs('300');
      setProblem(null);
    }
  }, [target]);

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target) return;
    if (preset === 'custom') {
      const n = Number(customSecs);
      if (!customSecs.trim() || !Number.isFinite(n) || n < 0) {
        setProblem({ message: 'Custom grace window must be 0 or a positive number of seconds.' });
        return;
      }
    }
    setBusy(true);
    setProblem(null);
    try {
      const graceSecs =
        preset === 'custom'
          ? Math.max(0, Math.floor(Number(customSecs) || 0))
          : Number(preset);
      const res = await api.rotateVirtualKey(
        orgSlug,
        target.id,
        { grace_window_secs: graceSecs },
        target.etag
      );
      await onRotated({
        name: res.key.name,
        plaintext: res.plaintext_key,
        graceExpiresAt: res.grace_expires_at,
        convergence: {
          converged_nodes: res.converged_nodes,
          total_online_nodes: res.total_online_nodes,
          target_seq: res.target_seq,
        },
      });
      toast.push(
        graceSecs === 0
          ? `Rotated "${target.name}" with immediate cutover`
          : `Rotated "${target.name}" (${graceSecs}s dual-hash grace window)`
      );
      onClose();
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(target)}
      onClose={onClose}
      title={`Rotate Virtual Key · ${target?.name || ''}`}
      subtitle="Mints a new secret while optionally keeping the old hash active during a zero-downtime grace window."
      maxWidth="max-w-md"
    >
      {target && (
        <form noValidate onSubmit={handleRotate} className="space-y-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReload();
              onClose();
            }}
          />

          <div>
            <label className="block text-[12.5px] font-medium mb-1.5">Grace Window</label>
            <div className="space-y-1.5">
              {GRACE_PRESETS.map((p) => (
                <label
                  key={p.secs}
                  className="flex items-center gap-2 text-[13px] cursor-pointer"
                >
                  <input
                    type="radio"
                    name="grace_preset"
                    checked={preset === String(p.secs)}
                    onChange={() => setPreset(String(p.secs))}
                  />
                  <span>{p.label}</span>
                </label>
              ))}
              <label className="flex items-center gap-2 text-[13px] cursor-pointer">
                <input
                  type="radio"
                  name="grace_preset"
                  checked={preset === 'custom'}
                  onChange={() => setPreset('custom')}
                />
                <span>Custom seconds…</span>
              </label>
            </div>
          </div>

          {preset === 'custom' && (
            <div>
              <label className="block text-[12px] font-medium mb-1">Grace Window (seconds)</label>
              <input
                type="number"
                min={0}
                className="input-base mono"
                value={customSecs}
                onChange={(e) => setCustomSecs(e.target.value)}
              />
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <RotateCw size={13} />
              <span>{busy ? 'Rotating…' : 'Rotate Secret'}</span>
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function RevokeKeyModal({
  orgSlug,
  target,
  onClose,
  onRevoked,
  onReload,
}: {
  orgSlug: string;
  target: AiVirtualKey | null;
  onClose: () => void;
  onRevoked: (convergence: ConvergenceStatus) => Promise<void>;
  onReload: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  useEffect(() => {
    if (target) setProblem(null);
  }, [target]);

  const handleRevoke = async () => {
    if (!target) return;
    setBusy(true);
    setProblem(null);
    try {
      const res = await api.revokeVirtualKey(orgSlug, target.id, target.etag);
      await onRevoked({
        converged_nodes: res.converged_nodes,
        total_online_nodes: res.total_online_nodes,
        target_seq: res.target_seq,
      });
      toast.push(
        `Revoked "${target.name}" (${res.converged_nodes}/${res.total_online_nodes} nodes converged)`
      );
      onClose();
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(target)}
      onClose={onClose}
      title={`Revoke Virtual Key · ${target?.name || ''}`}
      subtitle="Immediately removes this key and any active grace-rotation hashes from Channel 2 across all connected nodes."
      maxWidth="max-w-md"
    >
      {target && (
        <div className="space-y-4">
          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onReload();
              onClose();
            }}
          />
          <p className="m-0 text-[13px]" style={{ color: 'var(--ink-secondary)' }}>
            Clients presenting <code className="mono">{target.key_prefix}…</code> will immediately receive <code className="mono">401 Unauthorized</code>. Revoked keys cannot be un-revoked or rotated.
          </p>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={handleRevoke}
            >
              <ShieldOff size={13} />
              <span>{busy ? 'Revoking…' : 'Revoke Immediately'}</span>
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}
