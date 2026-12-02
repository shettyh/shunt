import { useState } from 'react';
import { ChevronDown, ChevronRight, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { X509CertMetadata } from '../../lib/types';
import { CopyButton, TagPill } from '../ui';

export function X509Badge({
  x509,
  expandable = true,
}: {
  x509: X509CertMetadata;
  expandable?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);

  const expired = x509.days_remaining < 0;
  const dot = expired ? 'danger' : x509.expiring_soon ? 'warn' : 'ok';
  const label = expired
    ? `X.509 Expired (${Math.abs(x509.days_remaining)}d ago)`
    : x509.expiring_soon
      ? `X.509 Expiring in ${x509.days_remaining}d`
      : `X.509 Valid · ${x509.days_remaining}d`;

  return (
    <div className="inline-flex flex-col items-start gap-1 max-w-full">
      <div className="inline-flex items-center gap-1.5 flex-wrap">
        <TagPill dot={dot} mono>
          {label}
        </TagPill>
        {expandable && (
          <button
            type="button"
            className="btn-ghost px-1.5 py-0.5 text-[11.5px]"
            style={{ color: 'var(--ink-muted)' }}
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            <span>Cert details</span>
          </button>
        )}
      </div>

      {expanded && (
        <div
          className="p-2.5 rounded-lg text-[12px] space-y-1.5 w-full max-w-md"
          style={{
            background: 'var(--surface-subtle)',
            border: '1px solid var(--border)',
          }}
        >
          <div className="flex items-center gap-1.5 font-medium" style={{ color: 'var(--ink)' }}>
            {expired || x509.expiring_soon ? (
              <ShieldAlert size={13} style={{ color: expired ? 'var(--danger)' : 'var(--warn)' }} />
            ) : (
              <ShieldCheck size={13} style={{ color: 'var(--ok)' }} />
            )}
            <span className="truncate">{x509.subject}</span>
          </div>
          <div className="grid grid-cols-[76px_1fr] gap-x-2 gap-y-1 text-[11.5px]">
            <span style={{ color: 'var(--ink-muted)' }}>Issuer</span>
            <span className="mono truncate" style={{ color: 'var(--ink-secondary)' }}>
              {x509.issuer}
            </span>
            <span style={{ color: 'var(--ink-muted)' }}>Valid</span>
            <span className="mono" style={{ color: 'var(--ink-secondary)' }}>
              {x509.not_before.slice(0, 10)} → {x509.not_after.slice(0, 10)}
            </span>
            {x509.san.length > 0 && (
              <>
                <span style={{ color: 'var(--ink-muted)' }}>SAN</span>
                <span className="mono break-all" style={{ color: 'var(--ink-secondary)' }}>
                  {x509.san.join(', ')}
                </span>
              </>
            )}
            <span style={{ color: 'var(--ink-muted)' }}>SHA-256</span>
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="mono truncate" style={{ color: 'var(--ink-secondary)' }}>
                {x509.fingerprint_sha256.slice(0, 20)}…
              </span>
              <CopyButton text={x509.fingerprint_sha256} label="" />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
