import { useState } from 'react';
import { Code2, Plus, Trash2 } from 'lucide-react';
import type { SecretMeta } from '../../lib/types';
import {
  defaultValueForNode,
  isSecretFieldPath,
  materializeSchemaDefaults,
  stripNullsFromValue,
} from '../../lib/hookMask';
import { TagPill, ToggleSwitch } from '../ui';
import { VaultSecretPicker } from './VaultSecretPicker';

export type JsonSchemaNode = Record<string, unknown>;

function primaryType(node: JsonSchemaNode): { baseType: string; nullable: boolean } {
  const t = node.type;
  if (Array.isArray(t)) {
    const nullable = t.includes('null');
    const nonNull = t.find((x) => x !== 'null');
    return { baseType: typeof nonNull === 'string' ? nonNull : 'string', nullable };
  }
  if (typeof t === 'string') {
    return { baseType: t, nullable: t === 'null' };
  }
  if (node.properties || node.additionalProperties) return { baseType: 'object', nullable: false };
  if (node.items) return { baseType: 'array', nullable: false };
  return { baseType: 'string', nullable: false };
}

function isNullBranch(branch: JsonSchemaNode): boolean {
  return branch.type === 'null';
}

function getDiscriminatorKey(branches: JsonSchemaNode[]): string | null {
  if (branches.length < 2) return null;
  if (!branches.every((b) => b.type === 'object' && b.properties && typeof b.properties === 'object')) {
    return null;
  }
  const firstProps = branches[0].properties as Record<string, JsonSchemaNode>;
  for (const key of Object.keys(firstProps)) {
    if (
      branches.every((b) => {
        const props = b.properties as Record<string, JsonSchemaNode>;
        return props[key] && 'const' in props[key];
      })
    ) {
      return key;
    }
  }
  return null;
}

function formatFieldLabel(key: string): string {
  return key.replace(/_/g, ' ');
}

export function SchemaForm({
  schema,
  value,
  onChange,
  secretFields = [],
  fieldPath = '',
  label,
  orgSlug,
  clusterId,
  secrets,
  onSecretCreated,
  depth = 0,
}: {
  schema: JsonSchemaNode;
  value: unknown;
  onChange: (next: unknown) => void;
  secretFields?: string[];
  fieldPath?: string;
  label?: string;
  orgSlug: string;
  clusterId: string;
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  depth?: number;
}) {
  const [rawMode, setRawMode] = useState(false);
  const [rawDraft, setRawDraft] = useState('');
  const [rawErr, setRawErr] = useState<string | null>(null);

  if (depth === 0) {
    return (
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-[11.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
            {rawMode ? 'Raw JSON configuration' : 'Schema-guided configuration'}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              if (!rawMode) {
                setRawDraft(JSON.stringify(stripNullsFromValue(value) ?? {}, null, 2));
                setRawErr(null);
              }
              setRawMode((v) => !v);
            }}
          >
            <Code2 size={12} />
            <span>{rawMode ? 'Visual Form' : 'Raw JSON'}</span>
          </button>
        </div>

        {rawMode ? (
          <div className="space-y-1.5">
            <textarea
              className="input-base mono text-[12px] min-h-[160px]"
              value={rawDraft}
              spellCheck={false}
              onChange={(e) => {
                const txt = e.target.value;
                setRawDraft(txt);
                try {
                  const parsed = JSON.parse(txt);
                  setRawErr(null);
                  onChange(stripNullsFromValue(parsed) ?? {});
                } catch (err) {
                  setRawErr(String(err));
                }
              }}
            />
            {rawErr && (
              <div className="text-[11.5px]" style={{ color: 'var(--danger)' }}>
                {rawErr}
              </div>
            )}
          </div>
        ) : (
          <SchemaNode
            schema={schema}
            value={value}
            onChange={onChange}
            secretFields={secretFields}
            fieldPath={fieldPath}
            label={label}
            orgSlug={orgSlug}
            clusterId={clusterId}
            secrets={secrets}
            onSecretCreated={onSecretCreated}
            depth={depth + 1}
          />
        )}
      </div>
    );
  }

  return (
    <SchemaNode
      schema={schema}
      value={value}
      onChange={onChange}
      secretFields={secretFields}
      fieldPath={fieldPath}
      label={label}
      orgSlug={orgSlug}
      clusterId={clusterId}
      secrets={secrets}
      onSecretCreated={onSecretCreated}
      depth={depth}
    />
  );
}

function SchemaNode({
  schema,
  value,
  onChange,
  secretFields,
  fieldPath,
  label,
  orgSlug,
  clusterId,
  secrets,
  onSecretCreated,
  depth,
}: {
  schema: JsonSchemaNode;
  value: unknown;
  onChange: (next: unknown) => void;
  secretFields: string[];
  fieldPath: string;
  label?: string;
  orgSlug: string;
  clusterId: string;
  secrets: SecretMeta[];
  onSecretCreated: () => Promise<void>;
  depth: number;
}) {
  const [newMapKey, setNewMapKey] = useState('');
  const description = typeof schema.description === 'string' ? schema.description : undefined;

  // 1. Secret field override
  if (fieldPath && isSecretFieldPath(fieldPath, secretFields)) {
    const { baseType } = primaryType(schema);
    if (baseType === 'string' || (!schema.type && !schema.properties && !schema.items)) {
      return (
        <div className="space-y-1">
          {label && <FieldHeader label={label} description={description} isSecret />}
          <VaultSecretPicker
            orgSlug={orgSlug}
            clusterId={clusterId}
            value={typeof value === 'string' ? value : ''}
            onChange={(next) => onChange(next === '' ? undefined : next)}
            secrets={secrets}
            onSecretCreated={onSecretCreated}
          />
        </div>
      );
    }
  }

  // 2. Const
  if ('const' in schema) {
    return (
      <div className="flex items-center gap-2 text-[12px]">
        {label && <span className="font-medium">{formatFieldLabel(label)}:</span>}
        <TagPill mono>{String(schema.const)}</TagPill>
      </div>
    );
  }

  // 3. oneOf / anyOf
  const unionBranches = (schema.oneOf || schema.anyOf) as JsonSchemaNode[] | undefined;
  if (Array.isArray(unionBranches) && unionBranches.length > 0) {
    const nonNullBranches = unionBranches.filter((b) => !isNullBranch(b));
    const hasNull = unionBranches.some(isNullBranch);

    // Nullable single schema
    if (hasNull && nonNullBranches.length === 1) {
      const inner = nonNullBranches[0];
      const enabled = value !== null && value !== undefined;
      return (
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <FieldHeader label={label || 'Optional'} description={description} />
            <ToggleSwitch
              checked={enabled}
              label={label || 'Enable'}
              onChange={(next) => {
                if (!next) onChange(undefined);
                else onChange(defaultValueForNode(inner));
              }}
            />
          </div>
          {enabled && (
            <div className="pl-3" style={{ borderLeft: '2px solid var(--border)' }}>
              <SchemaForm
                schema={inner}
                value={value}
                onChange={onChange}
                secretFields={secretFields}
                fieldPath={fieldPath}
                orgSlug={orgSlug}
                clusterId={clusterId}
                secrets={secrets}
                onSecretCreated={onSecretCreated}
                depth={depth + 1}
              />
            </div>
          )}
        </div>
      );
    }

    // Discriminated union by `const` key (e.g., auth.type)
    const discKey = getDiscriminatorKey(nonNullBranches);
    if (discKey) {
      const objVal = value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
      const currentDisc = objVal[discKey];
      const activeBranch =
        nonNullBranches.find((b) => {
          const props = b.properties as Record<string, JsonSchemaNode>;
          return props[discKey]?.const === currentDisc;
        }) || nonNullBranches[0];

      const activeProps = (activeBranch.properties as Record<string, JsonSchemaNode>) || {};

      return (
        <div
          className="p-3 rounded-lg space-y-2.5"
          style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            {label && <FieldHeader label={label} description={description} />}
            <select
              className="input-base mono text-[12px] w-44"
              value={String(((activeProps[discKey] || {}).const) ?? '')}
              onChange={(e) => {
                const chosen = nonNullBranches.find((b) => {
                  const p = b.properties as Record<string, JsonSchemaNode>;
                  return String(p[discKey]?.const) === e.target.value;
                });
                if (chosen) {
                  const nextObj = materializeSchemaDefaults(chosen);
                  const cp = chosen.properties as Record<string, JsonSchemaNode>;
                  nextObj[discKey] = cp[discKey]?.const;
                  onChange(nextObj);
                }
              }}
            >
              {nonNullBranches.map((b, i) => {
                const p = b.properties as Record<string, JsonSchemaNode>;
                const val = String(p[discKey]?.const ?? i);
                return (
                  <option key={val} value={val}>
                    {val}
                  </option>
                );
              })}
            </select>
          </div>
          <SchemaForm
            schema={activeBranch}
            value={objVal}
            onChange={(nextChild) => {
              if (nextChild && typeof nextChild === 'object' && !Array.isArray(nextChild)) {
                const rec =
                  (stripNullsFromValue(nextChild) as Record<string, unknown> | undefined) ?? {};
                if (!(discKey in rec) && activeProps[discKey] && 'const' in activeProps[discKey]) {
                  onChange({
                    ...materializeSchemaDefaults(activeBranch),
                    ...rec,
                    [discKey]: activeProps[discKey].const,
                  });
                  return;
                }
                onChange(rec);
                return;
              }
              onChange(stripNullsFromValue(nextChild));
            }}
            secretFields={secretFields}
            fieldPath={fieldPath}
            orgSlug={orgSlug}
            clusterId={clusterId}
            secrets={secrets}
            onSecretCreated={onSecretCreated}
            depth={depth + 1}
          />
        </div>
      );
    }

    // Generic multi-branch union switcher
    const isUnset = hasNull && (value === null || value === undefined);
    const rawMatchIdx = isUnset
      ? -1
      : nonNullBranches.findIndex((b) => {
          const bt = primaryType(b).baseType;
          if (bt === 'object') return value !== null && typeof value === 'object' && !Array.isArray(value);
          if (bt === 'array') return Array.isArray(value);
          if (bt === 'boolean') return typeof value === 'boolean';
          if (bt === 'integer' || bt === 'number') return typeof value === 'number';
          return typeof value === 'string';
        });
    const matchIdx = isUnset ? -1 : Math.max(0, rawMatchIdx);
    const activeBranch = matchIdx >= 0 ? nonNullBranches[matchIdx] : undefined;
    return (
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          {label && <FieldHeader label={label} description={description} />}
          <div className="flex flex-wrap gap-1">
            {nonNullBranches.map((b, i) => {
              const bt = (b.title as string) || primaryType(b).baseType;
              const isAct = i === matchIdx;
              return (
                <button
                  key={i}
                  type="button"
                  className={`btn btn-sm ${isAct ? 'btn-primary' : ''}`}
                  onClick={() => {
                    onChange(defaultValueForNode(b));
                  }}
                >
                  {bt}
                </button>
              );
            })}
            {hasNull && (
              <button
                type="button"
                className={`btn btn-sm ${isUnset ? 'btn-primary' : ''}`}
                onClick={() => onChange(undefined)}
              >
                unset
              </button>
            )}
          </div>
        </div>
        {!isUnset && activeBranch && (
          <SchemaForm
            schema={activeBranch}
            value={value}
            onChange={onChange}
            secretFields={secretFields}
            fieldPath={fieldPath}
            orgSlug={orgSlug}
            clusterId={clusterId}
            secrets={secrets}
            onSecretCreated={onSecretCreated}
            depth={depth + 1}
          />
        )}
      </div>
    );
  }

  // 4. Enum
  if (Array.isArray(schema.enum)) {
    const { nullable } = primaryType(schema);
    const options = schema.enum.filter((x) => x !== null);
    return (
      <div className="space-y-1">
        {label && <FieldHeader label={label} description={description} />}
        <select
          className="input-base mono text-[12.5px]"
          value={value === null || value === undefined ? '' : String(value)}
          onChange={(e) => {
            const v = e.target.value;
            if (v === '') {
              onChange(undefined);
            } else {
              const matched = options.find((opt) => String(opt) === v);
              onChange(matched !== undefined ? matched : v);
            }
          }}
        >
          {(nullable || !schema.default) && <option value="">— (default / unset)</option>}
          {options.map((opt) => (
            <option key={String(opt)} value={String(opt)}>
              {String(opt)}
            </option>
          ))}
        </select>
      </div>
    );
  }

  const { baseType, nullable } = primaryType(schema);

  // 5. Boolean
  if (baseType === 'boolean') {
    const checked = Boolean(value ?? schema.default ?? false);
    return (
      <div className="flex items-center justify-between gap-3 py-1">
        <FieldHeader label={label || 'Enabled'} description={description} />
        <ToggleSwitch checked={checked} label={label || 'Toggle'} onChange={(next) => onChange(next)} />
      </div>
    );
  }

  // 6. Number / Integer
  if (baseType === 'integer' || baseType === 'number') {
    const numVal = typeof value === 'number' ? String(value) : '';
    return (
      <div className="space-y-1">
        {label && <FieldHeader label={label} description={description} />}
        <input
          type="number"
          step={baseType === 'integer' ? 1 : 'any'}
          min={typeof schema.minimum === 'number' ? schema.minimum : undefined}
          max={typeof schema.maximum === 'number' ? schema.maximum : undefined}
          className="input-base mono text-[12.5px]"
          value={numVal}
          placeholder={schema.default !== undefined && schema.default !== null ? String(schema.default) : ''}
          onChange={(e) => {
            const raw = e.target.value;
            if (raw === '') {
              onChange(undefined);
              return;
            }
            const parsed = baseType === 'integer' ? parseInt(raw, 10) : parseFloat(raw);
            if (!Number.isNaN(parsed)) onChange(parsed);
          }}
        />
      </div>
    );
  }

  // 7. Array
  if (baseType === 'array') {
    const arr = Array.isArray(value) ? value : [];
    const itemSchema = (schema.items as JsonSchemaNode) || { type: 'string' };

    return (
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          {label && <FieldHeader label={`${label} (${arr.length})`} description={description} />}
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const nextItem = defaultValueForNode(itemSchema);
              if (nextItem !== undefined) {
                onChange([...arr, nextItem]);
              }
            }}
          >
            <Plus size={12} />
            <span>Add</span>
          </button>
        </div>

        {arr.length === 0 ? (
          <div className="text-[12px] italic" style={{ color: 'var(--ink-muted)' }}>
            No items configured.
          </div>
        ) : (
          <div className="space-y-2">
            {arr.map((item, idx) => (
              <div
                key={idx}
                className="flex items-start gap-2 p-2.5 rounded-lg"
                style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
              >
                <div className="flex-1 min-w-0">
                  <SchemaForm
                    schema={itemSchema}
                    value={item}
                    onChange={(nextItem) => {
                      const nextArr = [...arr];
                      const cleanItem = stripNullsFromValue(nextItem);
                      if (cleanItem !== undefined) {
                        nextArr[idx] = cleanItem;
                        onChange(nextArr.filter((x) => x !== null && x !== undefined));
                      } else {
                        onChange(arr.filter((_, i) => i !== idx));
                      }
                    }}
                    secretFields={secretFields}
                    fieldPath={fieldPath ? `${fieldPath}.${idx}` : `${idx}`}
                    orgSlug={orgSlug}
                    clusterId={clusterId}
                    secrets={secrets}
                    onSecretCreated={onSecretCreated}
                    depth={depth + 1}
                  />
                </div>
                <button
                  type="button"
                  className="btn-ghost p-1"
                  style={{ color: 'var(--ink-muted)' }}
                  aria-label="Remove item"
                  onClick={() => onChange(arr.filter((_, i) => i !== idx))}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  // 8. Object (properties and/or additionalProperties)
  if (baseType === 'object') {
    const obj = value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
    const props = (schema.properties as Record<string, JsonSchemaNode>) || {};
    const required = Array.isArray(schema.required) ? (schema.required as string[]) : [];
    const addl = schema.additionalProperties;
    const hasAddlSchema = addl && typeof addl === 'object';

    return (
      <div className="space-y-3">
        {label && <FieldHeader label={label} description={description} />}

        {Object.keys(props).length > 0 && (
          <div className="grid grid-cols-1 gap-3">
            {Object.entries(props).map(([propKey, propSchema]) => {
              const childPath = fieldPath ? `${fieldPath}.${propKey}` : propKey;
              const isReq = required.includes(propKey);
              return (
                <div key={propKey} className="min-w-0">
                  <SchemaForm
                    schema={propSchema}
                    value={obj[propKey]}
                    onChange={(nextVal) => {
                      const nextObj =
                        (stripNullsFromValue(obj) as Record<string, unknown> | undefined) ?? {};
                      const cleanVal = stripNullsFromValue(nextVal);
                      if (cleanVal === undefined) {
                        delete nextObj[propKey];
                      } else {
                        nextObj[propKey] = cleanVal;
                      }
                      onChange(nextObj);
                    }}
                    secretFields={secretFields}
                    fieldPath={childPath}
                    label={isReq ? `${propKey} *` : propKey}
                    orgSlug={orgSlug}
                    clusterId={clusterId}
                    secrets={secrets}
                    onSecretCreated={onSecretCreated}
                    depth={depth + 1}
                  />
                </div>
              );
            })}
          </div>
        )}

        {(hasAddlSchema || addl === true) && (
          <div className="space-y-2 pt-1">
            <div className="text-[12px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Dynamic Entries
            </div>
            {Object.entries(obj)
              .filter(([k]) => !(k in props))
              .map(([k, v]) => (
                <div
                  key={k}
                  className="p-2.5 rounded-lg space-y-2"
                  style={{ background: 'var(--surface-subtle)', border: '1px solid var(--border)' }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-[12px] font-semibold">{k}</span>
                    <button
                      type="button"
                      className="btn-ghost p-1"
                      style={{ color: 'var(--ink-muted)' }}
                      onClick={() => {
                        const nextObj = { ...obj };
                        delete nextObj[k];
                        onChange(nextObj);
                      }}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                  <SchemaForm
                    schema={hasAddlSchema ? (addl as JsonSchemaNode) : { type: 'string' }}
                    value={v}
                    onChange={(nextV) => {
                      const nextObj =
                        (stripNullsFromValue(obj) as Record<string, unknown> | undefined) ?? {};
                      const cleanV = stripNullsFromValue(nextV);
                      if (cleanV === undefined) {
                        delete nextObj[k];
                      } else {
                        nextObj[k] = cleanV;
                      }
                      onChange(nextObj);
                    }}
                    secretFields={secretFields}
                    fieldPath={fieldPath ? `${fieldPath}.${k}` : k}
                    orgSlug={orgSlug}
                    clusterId={clusterId}
                    secrets={secrets}
                    onSecretCreated={onSecretCreated}
                    depth={depth + 1}
                  />
                </div>
              ))}

            <div className="flex items-center gap-2">
              <input
                className="input-base mono text-[12px] flex-1"
                placeholder="New entry key…"
                value={newMapKey}
                onChange={(e) => setNewMapKey(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-sm"
                disabled={!newMapKey.trim()}
                onClick={() => {
                  const key = newMapKey.trim();
                  if (!key) return;
                  const entrySchema = hasAddlSchema ? (addl as JsonSchemaNode) : { type: 'string' };
                  const nextObj =
                    (stripNullsFromValue(obj) as Record<string, unknown> | undefined) ?? {};
                  const defaultVal = defaultValueForNode(entrySchema);
                  onChange({ ...nextObj, [key]: defaultVal === undefined ? '' : defaultVal });
                  setNewMapKey('');
                }}
              >
                <Plus size={12} />
                <span>Add entry</span>
              </button>
            </div>
          </div>
        )}
      </div>
    );
  }

  // 9. String fallback
  return (
    <div className="space-y-1">
      {label && <FieldHeader label={label} description={description} />}
      <input
        className="input-base mono text-[12.5px]"
        value={typeof value === 'string' ? value : value === undefined || value === null ? '' : String(value)}
        placeholder={typeof schema.default === 'string' ? schema.default : ''}
        onChange={(e) => {
          const v = e.target.value;
          onChange(v === '' && nullable ? undefined : v);
        }}
      />
    </div>
  );
}

function FieldHeader({
  label,
  description,
  isSecret = false,
}: {
  label: string;
  description?: string;
  isSecret?: boolean;
}) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5">
        <span className="text-[12px] font-medium mono" style={{ color: 'var(--ink)' }}>
          {formatFieldLabel(label)}
        </span>
        {isSecret && (
          <TagPill dot="brand" mono>
            secret
          </TagPill>
        )}
      </div>
      {description && (
        <div className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
          {description}
        </div>
      )}
    </div>
  );
}
