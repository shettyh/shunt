import { AlertTriangle, CheckCircle2, Clock, RefreshCw, X } from 'lucide-react';
import {
  AiCapability,
  AiEndpointKind,
  ApiProblemError,
  BudgetWindow,
  BuiltinDetector,
  ConvergenceStatus,
  ProviderDialect,
  RoutingStrategy,
} from '../../lib/api';
import { Modal, TagPill } from '../ui';

// =============================================================================
// Formatting & Budget Window Helpers
// =============================================================================

export function formatNanoUsd(nano: number | null | undefined): string {
  if (nano === null || nano === undefined || !Number.isFinite(nano)) return '$0.00';
  const usd = nano / 1_000_000_000;
  return formatUsdPrecise(usd);
}

export function formatUsdPrecise(usd: number | null | undefined): string {
  if (usd === null || usd === undefined || !Number.isFinite(usd)) return '$0.00';
  if (usd === 0) return '$0.00';
  const abs = Math.abs(usd);
  if (abs < 0.0001) return `$${usd.toFixed(6)}`;
  if (abs < 0.01) return `$${usd.toFixed(4)}`;
  if (abs < 100) return `$${usd.toFixed(3).replace(/0$/, '')}`;
  return `$${usd.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

export function formatCompactNum(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '0';
  if (Math.abs(n) >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (Math.abs(n) >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString();
}

export function formatBudgetWindow(w: BudgetWindow | string | null | undefined): string {
  if (!w) return 'monthly';
  if (typeof w === 'string') return w;
  if (typeof w === 'object' && typeof w.seconds === 'number') {
    if (w.seconds % 86400 === 0) return `${w.seconds / 86400}d`;
    if (w.seconds % 3600 === 0) return `${w.seconds / 3600}h`;
    return `${w.seconds}s`;
  }
  return 'monthly';
}

export function extractBudgetWindowState(w: BudgetWindow | string | null | undefined): {
  mode: 'hourly' | 'daily' | 'monthly' | 'custom';
  seconds: string;
} {
  if (w === 'hourly' || w === 'daily' || w === 'monthly') {
    return { mode: w, seconds: '3600' };
  }
  if (w && typeof w === 'object' && typeof w.seconds === 'number') {
    return { mode: 'custom', seconds: String(w.seconds) };
  }
  return { mode: 'monthly', seconds: '3600' };
}

export function buildBudgetWindowValue(
  mode: 'hourly' | 'daily' | 'monthly' | 'custom',
  customSeconds: string
): BudgetWindow {
  if (mode === 'custom') {
    const secs = Math.max(1, Math.floor(Number(customSeconds) || 3600));
    return { seconds: secs };
  }
  return mode;
}

export function formatError(err: unknown): {
  message: string;
  status?: number;
  title?: string;
  diagnostics?: ApiProblemError['diagnostics'];
} {
  if (err instanceof ApiProblemError) {
    return {
      message: err.message,
      status: err.status,
      title: err.title,
      diagnostics: err.diagnostics,
    };
  }
  return { message: err instanceof Error ? err.message : String(err) };
}

// =============================================================================
// Canonical Option Catalogs (Exact Serde Spellings)
// =============================================================================

export const ROUTING_STRATEGIES: { id: RoutingStrategy; label: string; hint: string }[] = [
  { id: 'priority', label: 'Priority', hint: 'Try targets in order with failover' },
  { id: 'weighted', label: 'Weighted', hint: 'Distribute traffic by target weight' },
  { id: 'latency', label: 'Latency (EWMA)', hint: 'Prefer lowest recent TTFT/response time' },
  { id: 'cost', label: 'Cost', hint: 'Prefer lowest estimated token USD cost' },
  { id: 'throughput', label: 'Throughput', hint: 'Prefer highest output tokens/sec' },
  { id: 'headroom', label: 'Headroom', hint: 'Prefer targets with most RPM/TPM headroom' },
];

export const PROVIDER_DIALECTS: { id: ProviderDialect; label: string }[] = [
  { id: 'openai_compatible', label: 'OpenAI-Compatible' },
  { id: 'anthropic', label: 'Anthropic Messages' },
  { id: 'azure_openai', label: 'Azure OpenAI' },
  { id: 'gemini', label: 'Google Gemini' },
  { id: 'bedrock', label: 'AWS Bedrock' },
];

export const AI_CAPABILITIES: AiCapability[] = [
  'chat',
  'streaming',
  'tools',
  'vision',
  'json_schema',
  'reasoning',
  'embeddings',
  'completions',
  'rerank',
  'moderations',
  'images',
  'audio',
  'realtime',
  'files',
  'batches',
];

// Exact serde names (`open_ai_responses`!)
export const AI_ENDPOINT_OPTIONS: { id: AiEndpointKind; label: string }[] = [
  { id: 'chat_completions', label: 'Chat Completions (/v1/chat/completions)' },
  { id: 'open_ai_responses', label: 'OpenAI Responses (/v1/responses)' },
  { id: 'anthropic_messages', label: 'Anthropic Messages (/v1/messages)' },
  { id: 'embeddings', label: 'Embeddings (/v1/embeddings)' },
  { id: 'completions', label: 'Legacy Completions (/v1/completions)' },
  { id: 'rerank', label: 'Rerank (/v1/rerank)' },
];

// Exact serde names (`open_ai_api_key`, `git_hub_token`!)
export const BUILTIN_DETECTORS_META: {
  id: BuiltinDetector;
  label: string;
  category: 'pii' | 'secrets' | 'prompt_injection';
}[] = [
  { id: 'email', label: 'Email Address', category: 'pii' },
  { id: 'ssn', label: 'US SSN', category: 'pii' },
  { id: 'credit_card', label: 'Credit Card (Luhn)', category: 'pii' },
  { id: 'phone', label: 'Phone Number', category: 'pii' },
  { id: 'ip_address', label: 'IPv4 Address', category: 'pii' },
  { id: 'aws_access_key', label: 'AWS Access Key', category: 'secrets' },
  { id: 'open_ai_api_key', label: 'OpenAI API Key', category: 'secrets' },
  { id: 'anthropic_api_key', label: 'Anthropic API Key', category: 'secrets' },
  { id: 'git_hub_token', label: 'GitHub Token', category: 'secrets' },
  { id: 'stripe_key', label: 'Stripe Key', category: 'secrets' },
  { id: 'slack_token', label: 'Slack Token', category: 'secrets' },
  { id: 'gcp_api_key', label: 'GCP API Key', category: 'secrets' },
  { id: 'jwt', label: 'JWT Token', category: 'secrets' },
  { id: 'private_key', label: 'PEM Private Key', category: 'secrets' },
  { id: 'bearer_token', label: 'Bearer Auth Header', category: 'secrets' },
  { id: 'prompt_injection', label: 'Prompt Injection', category: 'prompt_injection' },
];

// =============================================================================
// Shared UI Components
// =============================================================================

export interface ProblemState {
  message: string;
  status?: number;
  title?: string;
  diagnostics?: ApiProblemError['diagnostics'];
}

export function ProblemBanner({
  problem,
  onDismiss,
  onReload,
}: {
  problem: ProblemState | null;
  onDismiss?: () => void;
  onReload?: () => void;
}) {
  if (!problem) return null;
  const isConflict = problem.status === 412;
  const isForbidden = problem.status === 403;
  const heading = isConflict
    ? 'Concurrent edit detected (412 Precondition Failed)'
    : isForbidden
      ? /ceiling|allowed_models|allowed_providers|budget_usd|max_key_budget_usd/i.test(
          problem.message
        )
        ? 'Team ceiling or policy limit denied (403 Forbidden)'
        : 'Permission denied (403 Forbidden)'
      : problem.title && problem.status
        ? problem.title.includes(String(problem.status))
          ? problem.title
          : `${problem.title} (${problem.status})`
        : problem.title || (problem.status ? `Error (${problem.status})` : 'Request failed');

  return (
    <div
      role="alert"
      className="px-4 py-3 rounded-lg text-[13px] flex items-start gap-2.5"
      style={{
        background: 'var(--danger-soft)',
        border: '1px solid var(--danger-border)',
        color: 'var(--danger)',
      }}
    >
      <AlertTriangle size={15} className="shrink-0 mt-0.5" />
      <div className="flex-1 min-w-0 space-y-1">
        <div className="font-semibold flex flex-wrap items-center gap-2">
          <span>{heading}</span>
        </div>
        <div className="text-[12.5px] break-words" style={{ color: 'var(--ink)' }}>
          {problem.message}
        </div>
        {problem.diagnostics && problem.diagnostics.length > 0 && (
          <ul className="m-0 pl-4 text-[12px] space-y-0.5" style={{ color: 'var(--ink-secondary)' }}>
            {problem.diagnostics.map((d, i) => (
              <li key={i}>
                <span className="mono font-medium">{d.rule}</span>: {d.message}
              </li>
            ))}
          </ul>
        )}
        {isConflict && onReload && (
          <div className="pt-1">
            <button type="button" className="btn btn-sm" onClick={onReload}>
              <RefreshCw size={12} />
              <span>Reload latest state</span>
            </button>
          </div>
        )}
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="btn-ghost p-0.5 shrink-0"
          aria-label="Dismiss error"
          style={{ color: 'var(--danger)' }}
        >
          <X size={14} />
        </button>
      )}
    </div>
  );
}

export function ConvergencePill({
  status,
  labelPrefix,
}: {
  status: ConvergenceStatus | null | undefined;
  labelPrefix?: string;
}) {
  if (!status) return null;
  const allConverged =
    status.total_online_nodes > 0 && status.converged_nodes >= status.total_online_nodes;
  const dot =
    status.total_online_nodes === 0 ? 'neutral' : allConverged ? 'ok' : 'warn';

  return (
    <TagPill dot={dot} mono title={`Target Channel 2 seq #${status.target_seq}`}>
      {status.total_online_nodes === 0 ? (
        <Clock size={11} />
      ) : allConverged ? (
        <CheckCircle2 size={11} style={{ color: 'var(--ok)' }} />
      ) : (
        <Clock size={11} style={{ color: 'var(--warn)' }} />
      )}
      <span>
        {labelPrefix ? `${labelPrefix} · ` : ''}
        {status.converged_nodes}/{status.total_online_nodes} nodes converged
      </span>
    </TagPill>
  );
}

export function ConfirmModal({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  danger = true,
  busy = false,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Modal open={open} onClose={onClose} title={title} maxWidth="max-w-md">
      <div className="space-y-4">
        <p className="m-0 text-[13.5px]" style={{ color: 'var(--ink-secondary)' }}>
          {message}
        </p>
        <div className="flex justify-end gap-2 pt-2">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
            disabled={busy}
            onClick={onConfirm}
          >
            {busy ? 'Working…' : confirmLabel}
          </button>
        </div>
      </div>
    </Modal>
  );
}
