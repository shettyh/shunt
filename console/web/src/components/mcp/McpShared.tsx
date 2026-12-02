import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  EyeOff,
  Lock,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  McpAgentAcl,
  McpApprovalMode,
  McpApprovalRuleEntry,
  McpApprovalRuleSpec,
  McpRiskLevel,
  UpsertMcpAgentInput,
} from '../../lib/api';
import { TagPill } from '../ui';

export {
  ConfirmModal,
  ConvergencePill,
  formatError,
  ProblemBanner,
  type ProblemState,
} from '../ai/AiShared';

// =============================================================================
// Formatting & CSV Helpers
// =============================================================================

export function splitCsv(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function globMatches(pattern: string, text: string): boolean {
  const p = pattern.trim();
  if (!p) return false;
  if (p === '*') return true;
  const escaped = p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  try {
    return new RegExp(`^${escaped}$`).test(text);
  } catch {
    return p === text;
  }
}

// =============================================================================
// Badges (Pure CSS Variables for Light & Dark Themes)
// =============================================================================

export function RiskBadge({
  risk,
  source,
}: {
  risk: McpRiskLevel | string;
  source?: string;
}) {
  const normalized =
    risk === 'destructive'
      ? 'destructive'
      : risk === 'write'
        ? 'write'
        : 'read_only';
  const dot =
    normalized === 'destructive'
      ? 'danger'
      : normalized === 'write'
        ? 'warn'
        : 'ok';
  const label =
    normalized === 'destructive'
      ? 'Destructive'
      : normalized === 'write'
        ? 'Write'
        : 'Read-only';

  return (
    <span className="inline-flex items-center gap-1.5">
      <TagPill dot={dot}>{label}</TagPill>
      {source === 'manual' && (
        <TagPill mono title="Risk level manually overridden by operator">
          manual
        </TagPill>
      )}
    </span>
  );
}

export function ApprovalStatusBadge({ status }: { status: string }) {
  switch (status) {
    case 'pending':
      return (
        <TagPill dot="warn">
          <Clock size={11} style={{ color: 'var(--warn)' }} />
          <span>Pending</span>
        </TagPill>
      );
    case 'approved':
      return (
        <TagPill dot="ok">
          <CheckCircle2 size={11} style={{ color: 'var(--ok)' }} />
          <span>Approved</span>
        </TagPill>
      );
    case 'consumed':
      return (
        <TagPill dot="info">
          <ShieldCheck size={11} style={{ color: 'var(--info)' }} />
          <span>Consumed</span>
        </TagPill>
      );
    case 'denied':
      return (
        <TagPill dot="danger">
          <XCircle size={11} style={{ color: 'var(--danger)' }} />
          <span>Denied</span>
        </TagPill>
      );
    case 'expired':
      return (
        <TagPill dot="neutral">
          <Clock size={11} />
          <span>Expired</span>
        </TagPill>
      );
    default:
      return <TagPill dot="neutral">{status}</TagPill>;
  }
}

export function IncidentSeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const dot =
    s === 'critical' || s === 'high'
      ? 'danger'
      : s === 'medium'
        ? 'warn'
        : 'info';
  return (
    <TagPill dot={dot}>
      {s === 'critical' || s === 'high' ? (
        <AlertOctagon size={11} style={{ color: 'var(--danger)' }} />
      ) : (
        <AlertTriangle size={11} style={{ color: 'var(--warn)' }} />
      )}
      <span className="uppercase text-[10.5px] font-semibold tracking-wide">{s}</span>
    </TagPill>
  );
}

export function IncidentStatusBadge({ status }: { status: string }) {
  switch (status) {
    case 'active':
      return <TagPill dot="danger">Active</TagPill>;
    case 'mitigated':
      return <TagPill dot="warn">Mitigated</TagPill>;
    case 'resolved':
      return <TagPill dot="ok">Resolved</TagPill>;
    default:
      return <TagPill dot="neutral">{status}</TagPill>;
  }
}

export function DecisionPill({
  decision,
  approvalMode,
}: {
  decision: string;
  approvalMode?: string | null;
}) {
  if (decision === 'allow') {
    return (
      <TagPill dot="ok">
        <ShieldCheck size={11} style={{ color: 'var(--ok)' }} />
        <span>ALLOW</span>
      </TagPill>
    );
  }
  if (decision === 'require_approval') {
    return (
      <TagPill dot="warn">
        <Lock size={11} style={{ color: 'var(--warn)' }} />
        <span>REQUIRE APPROVAL ({approvalMode || 'async'})</span>
      </TagPill>
    );
  }
  if (decision === 'hidden') {
    return (
      <TagPill dot="danger">
        <EyeOff size={11} style={{ color: 'var(--danger)' }} />
        <span>HIDDEN</span>
      </TagPill>
    );
  }
  return (
    <TagPill dot="danger">
      <ShieldAlert size={11} style={{ color: 'var(--danger)' }} />
      <span>DENY</span>
    </TagPill>
  );
}

// =============================================================================
// Rust `regex` Validation Helper (supports inline flags, `(?x)`, `(?P<name>)`)
// =============================================================================

export function normalizeRustRegexForJsCheck(pattern: string): string {
  let out = '';
  let i = 0;
  let justSetFlags = false;
  const xStack: boolean[] = [false];
  const charClassStarts: number[] = [];

  const applyFlagExpr = (currentX: boolean, expr: string): boolean | null => {
    const parts = expr.split('-');
    if (parts.length > 2) return null;
    const enable = parts[0] || '';
    const disable = parts.length === 2 ? parts[1] || '' : '';
    if (!enable && !disable) return null;
    if (parts.length === 2 && !disable) return null;
    const seen = new Set<string>();
    let nextX = currentX;
    for (const ch of enable) {
      if (!'imsRUux'.includes(ch) || seen.has(ch)) return null;
      seen.add(ch);
      if (ch === 'x') nextX = true;
    }
    for (const ch of disable) {
      if (!'imsRUux'.includes(ch) || seen.has(ch)) return null;
      seen.add(ch);
      if (ch === 'x') nextX = false;
    }
    return nextX;
  };

  while (i < pattern.length) {
    const ch = pattern[i];
    const inCharClass = charClassStarts.length > 0;

    if (ch === '\\') {
      justSetFlags = false;
      out += pattern.slice(i, i + 2);
      i += 2;
      continue;
    }

    if (inCharClass) {
      justSetFlags = false;
      const start = charClassStarts[charClassStarts.length - 1];
      const isLeadingAfterOpen =
        i === start + 1 || (i === start + 2 && pattern[start + 1] === '^');
      if (ch === '[' && !isLeadingAfterOpen) {
        charClassStarts.push(i);
      } else if (ch === ']' && !isLeadingAfterOpen) {
        charClassStarts.pop();
      }
      out += ch;
      i += 1;
      continue;
    }

    if (xStack[xStack.length - 1]) {
      if (ch === '#') {
        const nl = pattern.indexOf('\n', i);
        i = nl === -1 ? pattern.length : nl + 1;
        continue;
      }
      if (
        ch === ' ' ||
        ch === '\t' ||
        ch === '\n' ||
        ch === '\r' ||
        ch === '\v' ||
        ch === '\f'
      ) {
        i += 1;
        continue;
      }
    }

    if (ch === '[') {
      justSetFlags = false;
      charClassStarts.push(i);
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '(') {
      if (pattern[i + 1] === '?') {
        const rest = pattern.slice(i);
        const flagMatch = /^\(\?([imsRUux-]{1,16})([:)])/.exec(rest);
        if (flagMatch) {
          const nextX = applyFlagExpr(xStack[xStack.length - 1], flagMatch[1]);
          if (nextX !== null) {
            if (flagMatch[2] === ')') {
              xStack[xStack.length - 1] = nextX;
              i += flagMatch[0].length;
              justSetFlags = true;
              continue;
            }
            justSetFlags = false;
            xStack.push(nextX);
            out += '(?:';
            i += flagMatch[0].length;
            continue;
          }
        }
        const namedMatch = /^\(\?P(<[A-Za-z_][A-Za-z0-9_]*>)/.exec(rest);
        if (namedMatch) {
          justSetFlags = false;
          xStack.push(xStack[xStack.length - 1]);
          out += `(?${namedMatch[1]}`;
          i += namedMatch[0].length;
          continue;
        }
      }
      justSetFlags = false;
      xStack.push(xStack[xStack.length - 1]);
      out += ch;
      i += 1;
      continue;
    }

    if (ch === ')') {
      justSetFlags = false;
      if (xStack.length > 1) xStack.pop();
      out += ch;
      i += 1;
      continue;
    }

    if (justSetFlags) {
      justSetFlags = false;
      if (ch === '*' || ch === '+' || ch === '?' || ch === '{') {
        out += '(?*)';
        i += 1;
        continue;
      }
    }

    out += ch;
    i += 1;
  }

  return out;
}

export function validateRustRegexPattern(pattern: string): string | null {
  try {
    new RegExp(normalizeRustRegexForJsCheck(pattern));
    return null;
  } catch (e) {
    return String(e);
  }
}

// =============================================================================
// JSON Schema `inputSchema` Introspection Helpers
// =============================================================================

export interface SchemaPropertyInfo {
  name: string;
  type: string;
  description: string;
  required: boolean;
  enumValues: string[];
}

function parsePromptArgumentsArray(arr: unknown[]): SchemaPropertyInfo[] {
  return arr
    .filter((a): a is Record<string, unknown> =>
      Boolean(a && typeof a === 'object' && !Array.isArray(a))
    )
    .map((a) => {
      const name = String(a.name || '').trim();
      const typeVal = Array.isArray(a.type)
        ? a.type.map(String).join(' | ')
        : typeof a.type === 'string' && a.type.trim()
          ? a.type
          : 'string';
      const enumValues = Array.isArray(a.enum) ? a.enum.map(String) : [];
      return {
        name,
        type: typeVal,
        description: typeof a.description === 'string' ? a.description : '',
        required: Boolean(a.required),
        enumValues,
      };
    })
    .filter((p) => Boolean(p.name))
    .sort((a, b) => {
      if (a.required !== b.required) return a.required ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
}

export function extractSchemaProperties(
  schema: Record<string, unknown> | unknown[] | null | undefined
): SchemaPropertyInfo[] {
  if (!schema || typeof schema !== 'object') return [];
  if (Array.isArray(schema)) {
    return parsePromptArgumentsArray(schema);
  }
  const requiredSet = new Set(
    Array.isArray(schema.required) ? schema.required.map(String) : []
  );
  const rawProps = schema.properties;
  if (rawProps && typeof rawProps === 'object' && !Array.isArray(rawProps)) {
    return Object.entries(rawProps as Record<string, unknown>)
      .map(([name, val]) => {
        const def =
          val && typeof val === 'object' && !Array.isArray(val)
            ? (val as Record<string, unknown>)
            : {};
        const typeVal = Array.isArray(def.type)
          ? def.type.map(String).join(' | ')
          : typeof def.type === 'string'
            ? def.type
            : 'any';
        const enumValues = Array.isArray(def.enum) ? def.enum.map(String) : [];
        return {
          name,
          type: typeVal,
          description: typeof def.description === 'string' ? def.description : '',
          required: requiredSet.has(name),
          enumValues,
        };
      })
      .sort((a, b) => {
        if (a.required !== b.required) return a.required ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
  }
  // Prompt schemas sometimes store `arguments: [{ name, description, required }]`
  if (Array.isArray(schema.arguments)) {
    return parsePromptArgumentsArray(schema.arguments);
  }
  return [];
}

export function seedArgumentsFromSchema(
  schema: Record<string, unknown> | unknown[] | null | undefined
): Record<string, unknown> {
  const props = extractSchemaProperties(schema);
  const out: Record<string, unknown> = {};
  for (const p of props) {
    if (p.enumValues.length > 0) {
      out[p.name] = p.enumValues[0];
    } else if (p.type.includes('number') || p.type.includes('integer')) {
      out[p.name] = 1;
    } else if (p.type.includes('boolean')) {
      out[p.name] = true;
    } else if (p.type.includes('array')) {
      out[p.name] = [];
    } else if (p.type.includes('object')) {
      out[p.name] = {};
    } else {
      out[p.name] = p.required ? `example_${p.name}` : '';
    }
  }
  return out;
}

// =============================================================================
// Visual ACL Matrix Helpers
// =============================================================================

export type McpAclCellState =
  | 'inherit'
  | 'allow'
  | 'require_approval_async'
  | 'require_approval_hold'
  | 'deny'
  | 'hidden';

export function getApprovalRulePattern(entry: McpApprovalRuleEntry): string {
  return typeof entry === 'string' ? entry : entry.tool;
}

export function normalizeApprovalSpec(entry: McpApprovalRuleEntry): McpApprovalRuleSpec {
  if (typeof entry === 'string') {
    return {
      tool: entry,
      mode: 'async',
      wait_timeout_secs: 60,
      approver_roles: [],
      allow_session_grant: false,
    };
  }
  return {
    tool: entry.tool,
    mode: entry.mode === 'hold_wait' ? 'hold_wait' : 'async',
    wait_timeout_secs:
      typeof entry.wait_timeout_secs === 'number' ? entry.wait_timeout_secs : 60,
    approver_roles: Array.isArray(entry.approver_roles) ? entry.approver_roles : [],
    allow_session_grant: Boolean(entry.allow_session_grant),
  };
}

export interface ResolvedCellState {
  state: McpAclCellState;
  exactApprovalRule: McpApprovalRuleSpec | null;
  matchedByGlob?: string;
}

export function resolveAgentToolCellState(
  agent: Pick<
    McpAgentAcl,
    'allowed_tools' | 'denied_tools' | 'hidden_tools' | 'require_approval_tools'
  >,
  toolName: string
): ResolvedCellState {
  if (agent.hidden_tools.includes(toolName)) {
    return { state: 'hidden', exactApprovalRule: null };
  }
  const hiddenGlob = agent.hidden_tools.find((p) => globMatches(p, toolName));
  if (hiddenGlob) {
    return { state: 'hidden', exactApprovalRule: null, matchedByGlob: hiddenGlob };
  }

  if (agent.denied_tools.includes(toolName)) {
    return { state: 'deny', exactApprovalRule: null };
  }
  const deniedGlob = agent.denied_tools.find((p) => globMatches(p, toolName));
  if (deniedGlob) {
    return { state: 'deny', exactApprovalRule: null, matchedByGlob: deniedGlob };
  }

  const exactApproval = agent.require_approval_tools.find(
    (entry) => getApprovalRulePattern(entry) === toolName
  );
  if (exactApproval) {
    const spec = normalizeApprovalSpec(exactApproval);
    return {
      state:
        spec.mode === 'hold_wait'
          ? 'require_approval_hold'
          : 'require_approval_async',
      exactApprovalRule: spec,
    };
  }
  const globApproval = agent.require_approval_tools.find((entry) =>
    globMatches(getApprovalRulePattern(entry), toolName)
  );
  if (globApproval) {
    const spec = normalizeApprovalSpec(globApproval);
    return {
      state:
        spec.mode === 'hold_wait'
          ? 'require_approval_hold'
          : 'require_approval_async',
      exactApprovalRule: spec,
      matchedByGlob: spec.tool,
    };
  }

  if (agent.allowed_tools.includes(toolName)) {
    return { state: 'allow', exactApprovalRule: null };
  }
  const allowGlob = agent.allowed_tools.find((p) => globMatches(p, toolName));
  if (allowGlob) {
    return { state: 'allow', exactApprovalRule: null, matchedByGlob: allowGlob };
  }

  return { state: 'inherit', exactApprovalRule: null };
}

export function applyAgentToolCellState(
  agent: McpAgentAcl,
  toolName: string,
  nextState: McpAclCellState,
  approvalOpts?: {
    wait_timeout_secs?: number;
    approver_roles?: string[];
    allow_session_grant?: boolean;
  }
): McpAgentAcl {
  const hidden_tools = agent.hidden_tools.filter((t) => t !== toolName);
  const denied_tools = agent.denied_tools.filter((t) => t !== toolName);
  const require_approval_tools = agent.require_approval_tools.filter(
    (e) => getApprovalRulePattern(e) !== toolName
  );
  const wasAllowlistMode = agent.allowed_tools.length > 0;
  let allowed_tools = agent.allowed_tools.filter((t) => t !== toolName);

  if (nextState === 'hidden') {
    hidden_tools.push(toolName);
  } else if (nextState === 'deny') {
    denied_tools.push(toolName);
  } else if (
    nextState === 'require_approval_async' ||
    nextState === 'require_approval_hold'
  ) {
    const mode: McpApprovalMode =
      nextState === 'require_approval_hold' ? 'hold_wait' : 'async';
    const existing = agent.require_approval_tools.find(
      (e) => getApprovalRulePattern(e) === toolName
    );
    const prevSpec = existing ? normalizeApprovalSpec(existing) : null;
    const spec: McpApprovalRuleSpec = {
      tool: toolName,
      mode,
      wait_timeout_secs:
        approvalOpts?.wait_timeout_secs ?? prevSpec?.wait_timeout_secs ?? 60,
      approver_roles:
        approvalOpts?.approver_roles ?? prevSpec?.approver_roles ?? [],
      allow_session_grant:
        approvalOpts?.allow_session_grant ??
        prevSpec?.allow_session_grant ??
        false,
    };
    require_approval_tools.push(spec);
    // In allowlist mode (`allowed_tools` non-empty), an approval-gated tool must remain
    // permitted by `allowed_tools` so `mcp-auth` / `mcp-guardrails` reach approval gating
    // instead of denying it as not-in-allowlist.
    if (wasAllowlistMode && !allowed_tools.some((p) => globMatches(p, toolName))) {
      allowed_tools = [...allowed_tools, toolName];
    }
  } else if (nextState === 'allow') {
    if (!allowed_tools.some((p) => globMatches(p, toolName))) {
      allowed_tools = [...allowed_tools, toolName];
    }
    // Entering allowlist mode from open mode: preserve existing approval-gated tools in allowlist.
    if (!wasAllowlistMode) {
      for (const entry of require_approval_tools) {
        const pat = getApprovalRulePattern(entry);
        if (pat && !allowed_tools.some((p) => globMatches(p, pat))) {
          allowed_tools = [...allowed_tools, pat];
        }
      }
    }
  }

  return {
    ...agent,
    allowed_tools,
    denied_tools,
    hidden_tools,
    require_approval_tools,
  };
}

/**
 * Serializes an `McpAgentAcl` back into `UpsertMcpAgentInput` while omitting
 * `mint_api_key`, `rotate_api_key`, and `key_hashes` so backend preserves
 * primary + secondary API key hashes untouched.
 */
export function toUpsertAgentPayload(agent: McpAgentAcl): UpsertMcpAgentInput {
  return {
    name: agent.name,
    team_id: agent.team_id ?? '',
    auth_kind: agent.auth_kind,
    auth_config: agent.auth_config,
    enabled: agent.enabled,
    allowed_servers: agent.allowed_servers,
    allowed_tools: agent.allowed_tools,
    denied_tools: agent.denied_tools,
    hidden_tools: agent.hidden_tools,
    allowed_resources: agent.allowed_resources,
    allowed_prompts: agent.allowed_prompts,
    allowed_methods: agent.allowed_methods,
    require_approval_tools: agent.require_approval_tools,
    tool_arg_rules: agent.tool_arg_rules,
    rate_limits: agent.rate_limits,
    metadata: agent.metadata,
  };
}
