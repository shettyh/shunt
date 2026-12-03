import type { PluginDescriptorDto } from './types';

export interface HookFlagMeta {
  flag: string;
  constName: string;
  pill: string;
  breaksFastPath: boolean;
  isBuffered: boolean;
}

export const HOOK_FLAGS: HookFlagMeta[] = [
  {
    flag: 'on_request_headers',
    constName: 'ON_REQUEST_HEADERS',
    pill: 'REQ_HDR',
    breaksFastPath: false,
    isBuffered: false,
  },
  {
    flag: 'request_body_buffered',
    constName: 'REQUEST_BODY_BUFFERED',
    pill: 'REQ_BODY',
    breaksFastPath: true,
    isBuffered: true,
  },
  {
    flag: 'request_body_stream',
    constName: 'REQUEST_BODY_STREAM',
    pill: 'REQ_STREAM',
    breaksFastPath: true,
    isBuffered: false,
  },
  {
    flag: 'on_route',
    constName: 'ON_ROUTE',
    pill: 'ROUTE',
    breaksFastPath: false,
    isBuffered: false,
  },
  {
    flag: 'on_upstream_select',
    constName: 'ON_UPSTREAM_SELECT',
    pill: 'UP_SEL',
    breaksFastPath: false,
    isBuffered: false,
  },
  {
    flag: 'on_upstream_request',
    constName: 'ON_UPSTREAM_REQUEST',
    pill: 'UP_REQ',
    breaksFastPath: false,
    isBuffered: false,
  },
  {
    flag: 'on_response_headers',
    constName: 'ON_RESPONSE_HEADERS',
    pill: 'RESP_HDR',
    breaksFastPath: false,
    isBuffered: false,
  },
  {
    flag: 'on_response_body_inspected',
    constName: 'ON_RESPONSE_BODY_INSPECTED',
    pill: 'RESP_BODY',
    breaksFastPath: true,
    isBuffered: true,
  },
  {
    flag: 'response_body_stream',
    constName: 'RESPONSE_BODY_STREAM',
    pill: 'RESP_STREAM',
    breaksFastPath: true,
    isBuffered: false,
  },
  {
    flag: 'on_complete',
    constName: 'ON_COMPLETE',
    pill: 'COMPLETE',
    breaksFastPath: false,
    isBuffered: false,
  },
];

const FLAG_MAP = new Map<string, HookFlagMeta>(
  HOOK_FLAGS.flatMap((m) => [
    [m.flag, m],
    [m.constName, m],
  ])
);

export function normalizeHookFlag(raw: string): HookFlagMeta {
  const key = raw.trim();
  const hit = FLAG_MAP.get(key) || FLAG_MAP.get(key.toLowerCase());
  if (hit) return hit;
  return {
    flag: key.toLowerCase(),
    constName: key.toUpperCase(),
    pill: key.toUpperCase().replace(/^ON_/, ''),
    breaksFastPath: false,
    isBuffered: false,
  };
}

export interface FastPathEvaluation {
  eligible: boolean;
  label: 'Sync Zero-Alloc' | 'Buffered Body' | 'Async Hook';
  reasons: string[];
}

export function evaluateFastPath(
  hookFlags: string[],
  plugins: { name: string; fast_path_sync?: boolean }[]
): FastPathEvaluation {
  const normalized = hookFlags.map(normalizeHookFlag);
  const breakingHooks = normalized.filter((h) => h.breaksFastPath);
  const nonSyncPlugins = plugins.filter((p) => p.fast_path_sync === false);

  if (breakingHooks.length === 0 && nonSyncPlugins.length === 0) {
    return { eligible: true, label: 'Sync Zero-Alloc', reasons: [] };
  }

  const hasBuffered = breakingHooks.some((h) => h.isBuffered);
  const reasons: string[] = [];
  for (const h of breakingHooks) {
    reasons.push(h.constName);
  }
  for (const p of nonSyncPlugins) {
    reasons.push(`${p.name} (async)`);
  }

  return {
    eligible: false,
    label: hasBuffered ? 'Buffered Body' : 'Async Hook',
    reasons,
  };
}

export interface PluginOrderingIssue {
  index: number;
  pluginName: string;
  severity: 'warning' | 'error';
  message: string;
}

export function detectOrderingIssues(
  chain: { layer: string; name: string }[],
  schemaMap: Map<string, PluginDescriptorDto>
): PluginOrderingIssue[] {
  const issues: PluginOrderingIssue[] = [];
  const seenKeys = new Set<string>();

  for (let i = 0; i < chain.length; i++) {
    const step = chain[i];
    const desc = schemaMap.get(step.name);
    if (!desc) continue;

    for (const target of desc.recommended_before) {
      const targetIdx = chain.findIndex((other) => other.name === target);
      if (targetIdx !== -1 && targetIdx < i) {
        const key = `${step.name}->before:${target}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          issues.push({
            index: i,
            pluginName: step.name,
            severity: 'warning',
            message: `\`${step.name}\` is recommended before \`${target}\` (${chain[targetIdx].layer} layer).`,
          });
        }
      }
    }

    for (const target of desc.recommended_after) {
      const targetIdx = chain.findIndex((other) => other.name === target);
      if (targetIdx !== -1 && targetIdx > i) {
        const key = `${step.name}->after:${target}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          issues.push({
            index: i,
            pluginName: step.name,
            severity: 'warning',
            message: `\`${step.name}\` is recommended after \`${target}\` (${chain[targetIdx].layer} layer).`,
          });
        }
      }
    }
  }

  return issues;
}

export function stripNullsFromValue(val: unknown): unknown {
  if (val === null || val === undefined) return undefined;
  if (Array.isArray(val)) {
    return val
      .map((item) => stripNullsFromValue(item))
      .filter((item) => item !== undefined);
  }
  if (typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const cleaned = stripNullsFromValue(v);
      if (cleaned !== undefined) {
        out[k] = cleaned;
      }
    }
    return out;
  }
  return val;
}

export function materializeSchemaDefaults(schema: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!schema || typeof schema !== 'object') return {};
  const props = schema.properties as Record<string, Record<string, unknown>> | undefined;
  const required = Array.isArray(schema.required) ? (schema.required as string[]) : [];
  if (!props || typeof props !== 'object') return {};

  const out: Record<string, unknown> = {};
  for (const [key, propSchema] of Object.entries(props)) {
    if (!propSchema || typeof propSchema !== 'object') continue;
    if ('default' in propSchema) {
      if (propSchema.default !== undefined && propSchema.default !== null) {
        const sanitized = stripNullsFromValue(structuredCloneSafe(propSchema.default));
        if (sanitized !== undefined) {
          out[key] = sanitized;
        }
      }
      continue;
    }
    if ('const' in propSchema) {
      if (propSchema.const !== undefined && propSchema.const !== null) {
        out[key] = structuredCloneSafe(propSchema.const);
      }
      continue;
    }
    if (required.includes(key)) {
      const val = stripNullsFromValue(defaultValueForNode(propSchema));
      if (val !== undefined) {
        out[key] = val;
      }
    }
  }
  return out;
}

export function defaultValueForNode(node: Record<string, unknown>): unknown {
  if (!node || typeof node !== 'object') return '';
  if ('default' in node && node.default !== undefined && node.default !== null) {
    return stripNullsFromValue(structuredCloneSafe(node.default));
  }
  if ('const' in node && node.const !== undefined && node.const !== null) {
    return structuredCloneSafe(node.const);
  }
  if (Array.isArray(node.enum) && node.enum.length > 0) {
    const firstNonNull = node.enum.find((x) => x !== null && x !== undefined);
    return firstNonNull !== undefined ? firstNonNull : undefined;
  }
  const t = Array.isArray(node.type)
    ? (node.type.find((x) => x !== 'null') ?? node.type[0])
    : node.type;
  if (t === 'null') return undefined;
  if (t === 'boolean') return false;
  if (t === 'integer' || t === 'number') {
    if (typeof node.minimum === 'number') return node.minimum;
    return t === 'integer' ? 1 : 0;
  }
  if (t === 'array') {
    return Array.isArray(node.default)
      ? (stripNullsFromValue(structuredCloneSafe(node.default)) ?? [])
      : [];
  }
  if (t === 'object' || node.properties || node.additionalProperties) {
    return materializeSchemaDefaults(node);
  }
  const unionBranches = (
    Array.isArray(node.oneOf)
      ? node.oneOf
      : Array.isArray(node.anyOf)
        ? node.anyOf
        : null
  ) as Record<string, unknown>[] | null;
  if (unionBranches && unionBranches.length > 0) {
    const firstNonNull = unionBranches.find((b) => b && b.type !== 'null') ?? unionBranches[0];
    if (firstNonNull) return defaultValueForNode(firstNonNull);
  }
  return '';
}

function structuredCloneSafe<T>(v: T): T {
  try {
    return JSON.parse(JSON.stringify(v)) as T;
  } catch {
    return v;
  }
}

/**
 * Matches a dot/array fieldPath (e.g. `tokens.0.token`, `providers.openai.api_key`, `jwks_inline`)
 * against `PluginDescriptorDto.secret_fields` patterns (`tokens[].token`, `providers.*.api_key`, `external[].headers.*`).
 */
export function isSecretFieldPath(fieldPath: string, secretFields: string[]): boolean {
  if (!fieldPath || !secretFields.length) return false;
  const pathParts = fieldPath.split('.').filter(Boolean);

  for (const rawPattern of secretFields) {
    // Normalize `tokens[].token` -> `tokens.*.token`
    const normalized = rawPattern.replace(/\[\]/g, '.*');
    const patParts = normalized.split('.').filter(Boolean);
    if (patParts.length !== pathParts.length) continue;

    let match = true;
    for (let i = 0; i < patParts.length; i++) {
      if (patParts[i] === '*') continue;
      if (patParts[i] !== pathParts[i]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}
