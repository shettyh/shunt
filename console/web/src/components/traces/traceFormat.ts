import type { DotColor } from '../ui';

export function formatDurationUs(us: number | null | undefined): string {
  if (us === null || us === undefined || !Number.isFinite(us)) return '—';
  if (us < 1000) return `${Math.round(us)}µs`;
  const ms = us / 1000;
  if (ms < 1000) return `${ms < 10 ? ms.toFixed(2) : ms.toFixed(1)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export function formatPercentRate(rate: number | null | undefined): string {
  if (rate === null || rate === undefined || !Number.isFinite(rate)) return '0.0%';
  const pct = rate * 100;
  if (pct > 0 && pct < 0.1) return `${pct.toFixed(2)}%`;
  return `${pct.toFixed(1)}%`;
}

export function parseHookMaskList(raw: string | null | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    try {
      const arr = JSON.parse(trimmed);
      if (Array.isArray(arr)) {
        return arr.map((x) => String(x).trim()).filter(Boolean);
      }
    } catch {
      // Fall through to delimiter split
    }
  }
  return trimmed
    .split(/[,|+]/g)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function pillarDotColor(pillar: string): DotColor {
  if (pillar === 'ai') return 'brand';
  if (pillar === 'mcp') return 'info';
  if (pillar === 'http') return 'ok';
  return 'neutral';
}

export function guardrailDotColor(action?: string | null): DotColor {
  const norm = (action || '').toLowerCase();
  if (norm === 'block' || norm === 'blocked') return 'danger';
  if (norm === 'redact' || norm === 'redacted' || norm === 'warn' || norm === 'warned') {
    return 'warn';
  }
  return 'neutral';
}

export function statusDotColor(statusCode: number): DotColor {
  if (statusCode >= 500) return 'danger';
  if (statusCode >= 400) return 'warn';
  if (statusCode >= 200 && statusCode < 300) return 'ok';
  return 'neutral';
}

export function shortId(id: string | null | undefined, len = 12): string {
  if (!id) return '—';
  return id.length <= len ? id : `${id.slice(0, len)}…`;
}
