import { useEffect, useMemo, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { McpCatalogEntry, McpToolArgRule } from '../../lib/api';
import { Modal, TagPill } from '../ui';
import { extractSchemaProperties, validateRustRegexPattern } from './McpShared';

interface PatternRow {
  path: string;
  customPath: string;
  regex: string;
}

function toPatternRows(
  map: Record<string, string> | undefined,
  knownProps: Set<string>
): PatternRow[] {
  if (!map) return [];
  return Object.entries(map).map(([k, v]) => ({
    path: knownProps.has(k) ? k : '__custom__',
    customPath: knownProps.has(k) ? '' : k,
    regex: v,
  }));
}

export function McpArgRuleModal({
  open,
  onClose,
  agentId,
  toolName,
  initialRule,
  catalogEntry,
  onSave,
}: {
  open: boolean;
  onClose: () => void;
  agentId: string;
  toolName: string;
  initialRule?: McpToolArgRule;
  catalogEntry?: McpCatalogEntry;
  onSave: (toolName: string, rule: McpToolArgRule | null) => void;
}) {
  const schemaProps = useMemo(
    () => extractSchemaProperties(catalogEntry?.schema),
    [catalogEntry]
  );
  const propNames = useMemo(() => new Set(schemaProps.map((p) => p.name)), [schemaProps]);

  const [maxArgBytes, setMaxArgBytes] = useState('');
  const [requiredArgs, setRequiredArgs] = useState<string[]>([]);
  const [forbiddenArgs, setForbiddenArgs] = useState<string[]>([]);
  const [customReqInput, setCustomReqInput] = useState('');
  const [customForbInput, setCustomForbInput] = useState('');
  const [allowRows, setAllowRows] = useState<PatternRow[]>([]);
  const [denyRows, setDenyRows] = useState<PatternRow[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setMaxArgBytes(
      typeof initialRule?.max_arg_bytes === 'number'
        ? String(initialRule.max_arg_bytes)
        : ''
    );
    setRequiredArgs(initialRule?.required_args ? [...initialRule.required_args] : []);
    setForbiddenArgs(initialRule?.forbidden_args ? [...initialRule.forbidden_args] : []);
    setCustomReqInput('');
    setCustomForbInput('');
    setAllowRows(toPatternRows(initialRule?.allow_patterns, propNames));
    setDenyRows(toPatternRows(initialRule?.deny_patterns, propNames));
  }, [open, initialRule, propNames]);

  const toggleArgInList = (
    list: string[],
    setList: (next: string[]) => void,
    field: string
  ) => {
    if (list.includes(field)) {
      setList(list.filter((x) => x !== field));
    } else {
      setList([...list, field]);
    }
  };

  const addPatternRow = (
    rows: PatternRow[],
    setRows: (next: PatternRow[]) => void
  ) => {
    const firstProp = schemaProps[0]?.name || '__custom__';
    setRows([...rows, { path: firstProp, customPath: '', regex: '' }]);
  };

  const handleApply = () => {
    setErrorMsg(null);
    const allow_patterns: Record<string, string> = {};
    const deny_patterns: Record<string, string> = {};

    for (const row of allowRows) {
      const key = (row.path === '__custom__' ? row.customPath : row.path).trim();
      const pat = row.regex;
      if (!key && !pat) continue;
      if (!key) {
        setErrorMsg('Every allow pattern row must select or enter an argument field.');
        return;
      }
      if (!pat) {
        setErrorMsg(`Allow pattern for "${key}" must specify a regex.`);
        return;
      }
      const allowErr = validateRustRegexPattern(pat);
      if (allowErr) {
        setErrorMsg(`Invalid regex for allow pattern "${key}": ${allowErr}`);
        return;
      }
      allow_patterns[key] = pat;
    }

    for (const row of denyRows) {
      const key = (row.path === '__custom__' ? row.customPath : row.path).trim();
      const pat = row.regex;
      if (!key && !pat) continue;
      if (!key) {
        setErrorMsg('Every deny pattern row must select or enter an argument field.');
        return;
      }
      if (!pat) {
        setErrorMsg(`Deny pattern for "${key}" must specify a regex.`);
        return;
      }
      const denyErr = validateRustRegexPattern(pat);
      if (denyErr) {
        setErrorMsg(`Invalid regex for deny pattern "${key}": ${denyErr}`);
        return;
      }
      deny_patterns[key] = pat;
    }

    const maxBytesNum = maxArgBytes.trim() ? Number(maxArgBytes) : null;
    if (maxBytesNum !== null && (!Number.isFinite(maxBytesNum) || maxBytesNum <= 0)) {
      setErrorMsg('Max Argument Bytes must be a positive integer.');
      return;
    }

    const isEmpty =
      maxBytesNum === null &&
      requiredArgs.length === 0 &&
      forbiddenArgs.length === 0 &&
      Object.keys(allow_patterns).length === 0 &&
      Object.keys(deny_patterns).length === 0;

    if (isEmpty) {
      onSave(toolName, null);
      onClose();
      return;
    }

    onSave(toolName, {
      tool: toolName,
      ...(maxBytesNum !== null ? { max_arg_bytes: Math.floor(maxBytesNum) } : {}),
      required_args: requiredArgs,
      forbidden_args: forbiddenArgs,
      allow_patterns,
      deny_patterns,
    });
    onClose();
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={`Argument Rule · ${toolName}`}
      subtitle={`Schema-aware JSON argument constraints for agent "${agentId}".`}
      maxWidth="max-w-2xl"
    >
      <div className="space-y-5">
        {errorMsg && (
          <div
            role="alert"
            className="px-3.5 py-2.5 rounded-lg text-[12.5px]"
            style={{
              background: 'var(--danger-soft)',
              border: '1px solid var(--danger-border)',
              color: 'var(--danger)',
            }}
          >
            {errorMsg}
          </div>
        )}

        {/* Discovered schema fields quick reference */}
        <div className="card-subtle p-3.5 space-y-2">
          <div className="text-[12px] font-semibold">
            Discovered `inputSchema` Parameters ({schemaProps.length})
          </div>
          {schemaProps.length === 0 ? (
            <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
              No catalog schema discovered for this tool yet — use dot-paths (e.g.{' '}
              <code className="mono">repo</code> or <code className="mono">user.email</code>).
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {schemaProps.map((p) => (
                <TagPill key={p.name} mono dot={p.required ? 'brand' : 'neutral'}>
                  {p.name}: {p.type}
                  {p.required ? ' *' : ''}
                </TagPill>
              ))}
            </div>
          )}
        </div>

        {/* Max Arg Bytes */}
        <div className="w-48">
          <label className="block text-[12.5px] font-medium mb-1">
            Max Argument Payload (bytes)
          </label>
          <input
            type="number"
            min={1}
            className="input-base mono text-[13px]"
            value={maxArgBytes}
            onChange={(e) => setMaxArgBytes(e.target.value)}
            placeholder="e.g. 8192"
          />
        </div>

        {/* Required & Forbidden Args */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="space-y-2">
            <label className="block text-[12.5px] font-medium">Required Arguments</label>
            {schemaProps.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {schemaProps.map((p) => (
                  <label
                    key={p.name}
                    className="inline-flex items-center gap-1.5 text-[12px] mono cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={requiredArgs.includes(p.name)}
                      onChange={() =>
                        toggleArgInList(requiredArgs, setRequiredArgs, p.name)
                      }
                    />
                    <span>{p.name}</span>
                  </label>
                ))}
              </div>
            )}
            <div className="flex gap-1.5">
              <input
                className="input-base mono text-[12px] flex-1"
                value={customReqInput}
                onChange={(e) => setCustomReqInput(e.target.value)}
                placeholder="dot.path (optional)"
              />
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const v = customReqInput.trim();
                  if (v && !requiredArgs.includes(v)) {
                    setRequiredArgs([...requiredArgs, v]);
                  }
                  setCustomReqInput('');
                }}
              >
                Add
              </button>
            </div>
            {requiredArgs.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {requiredArgs.map((arg) => (
                  <span key={arg} className="tag-pill mono text-[11px]">
                    <span>{arg}</span>
                    <button
                      type="button"
                      className="btn-ghost p-0 ml-1"
                      aria-label={`Remove required arg ${arg}`}
                      onClick={() =>
                        setRequiredArgs(requiredArgs.filter((x) => x !== arg))
                      }
                    >
                      ×
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="space-y-2">
            <label className="block text-[12.5px] font-medium">Forbidden Arguments</label>
            {schemaProps.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {schemaProps.map((p) => (
                  <label
                    key={p.name}
                    className="inline-flex items-center gap-1.5 text-[12px] mono cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={forbiddenArgs.includes(p.name)}
                      onChange={() =>
                        toggleArgInList(forbiddenArgs, setForbiddenArgs, p.name)
                      }
                    />
                    <span>{p.name}</span>
                  </label>
                ))}
              </div>
            )}
            <div className="flex gap-1.5">
              <input
                className="input-base mono text-[12px] flex-1"
                value={customForbInput}
                onChange={(e) => setCustomForbInput(e.target.value)}
                placeholder="dot.path (optional)"
              />
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const v = customForbInput.trim();
                  if (v && !forbiddenArgs.includes(v)) {
                    setForbiddenArgs([...forbiddenArgs, v]);
                  }
                  setCustomForbInput('');
                }}
              >
                Add
              </button>
            </div>
            {forbiddenArgs.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {forbiddenArgs.map((arg) => (
                  <span key={arg} className="tag-pill mono text-[11px]">
                    <span>{arg}</span>
                    <button
                      type="button"
                      className="btn-ghost p-0 ml-1"
                      aria-label={`Remove forbidden arg ${arg}`}
                      onClick={() =>
                        setForbiddenArgs(forbiddenArgs.filter((x) => x !== arg))
                      }
                    >
                      ×
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Allow Patterns */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label className="text-[12.5px] font-medium">
              Allow Regex Patterns (`allow_patterns`)
            </label>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => addPatternRow(allowRows, setAllowRows)}
            >
              <Plus size={12} />
              <span>Add Allow Pattern</span>
            </button>
          </div>
          {allowRows.length === 0 ? (
            <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
              No allow patterns configured.
            </div>
          ) : (
            <div className="space-y-2">
              {allowRows.map((row, idx) => (
                <div key={idx} className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label={`Allow pattern field ${idx + 1}`}
                    className="input-base mono text-[12px] w-40"
                    value={row.path}
                    onChange={(e) => {
                      const next = [...allowRows];
                      next[idx] = { ...row, path: e.target.value };
                      setAllowRows(next);
                    }}
                  >
                    {schemaProps.map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.name}
                      </option>
                    ))}
                    <option value="__custom__">Custom dot-path…</option>
                  </select>
                  {row.path === '__custom__' && (
                    <input
                      className="input-base mono text-[12px] w-36"
                      value={row.customPath}
                      onChange={(e) => {
                        const next = [...allowRows];
                        next[idx] = { ...row, customPath: e.target.value };
                        setAllowRows(next);
                      }}
                      placeholder="field.path"
                    />
                  )}
                  <input
                    className="input-base mono text-[12px] flex-1 min-w-[160px]"
                    value={row.regex}
                    onChange={(e) => {
                      const next = [...allowRows];
                      next[idx] = { ...row, regex: e.target.value };
                      setAllowRows(next);
                    }}
                    placeholder="^acme-org/[a-z0-9-]+$"
                  />
                  <button
                    type="button"
                    className="btn-ghost p-1.5"
                    aria-label={`Remove allow pattern ${idx + 1}`}
                    onClick={() => setAllowRows(allowRows.filter((_, i) => i !== idx))}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Deny Patterns */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label className="text-[12.5px] font-medium">
              Deny Regex Patterns (`deny_patterns`)
            </label>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => addPatternRow(denyRows, setDenyRows)}
            >
              <Plus size={12} />
              <span>Add Deny Pattern</span>
            </button>
          </div>
          {denyRows.length === 0 ? (
            <div className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
              No deny patterns configured.
            </div>
          ) : (
            <div className="space-y-2">
              {denyRows.map((row, idx) => (
                <div key={idx} className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label={`Deny pattern field ${idx + 1}`}
                    className="input-base mono text-[12px] w-40"
                    value={row.path}
                    onChange={(e) => {
                      const next = [...denyRows];
                      next[idx] = { ...row, path: e.target.value };
                      setDenyRows(next);
                    }}
                  >
                    {schemaProps.map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.name}
                      </option>
                    ))}
                    <option value="__custom__">Custom dot-path…</option>
                  </select>
                  {row.path === '__custom__' && (
                    <input
                      className="input-base mono text-[12px] w-36"
                      value={row.customPath}
                      onChange={(e) => {
                        const next = [...denyRows];
                        next[idx] = { ...row, customPath: e.target.value };
                        setDenyRows(next);
                      }}
                      placeholder="field.path"
                    />
                  )}
                  <input
                    className="input-base mono text-[12px] flex-1 min-w-[160px]"
                    value={row.regex}
                    onChange={(e) => {
                      const next = [...denyRows];
                      next[idx] = { ...row, regex: e.target.value };
                      setDenyRows(next);
                    }}
                    placeholder="(?i)(drop|truncate)\s+table"
                  />
                  <button
                    type="button"
                    className="btn-ghost p-1.5"
                    aria-label={`Remove deny pattern ${idx + 1}`}
                    onClick={() => setDenyRows(denyRows.filter((_, i) => i !== idx))}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div
          className="flex flex-wrap items-center justify-between gap-2 pt-3"
          style={{ borderTop: '1px solid var(--border-row)' }}
        >
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              onSave(toolName, null);
              onClose();
            }}
          >
            Clear Rule
          </button>
          <div className="flex gap-2">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="button" className="btn btn-primary" onClick={handleApply}>
              Save Rule
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
