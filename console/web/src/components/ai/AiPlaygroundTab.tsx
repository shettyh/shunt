import React, { useMemo, useState } from 'react';
import { Play, Plus, SplitSquareVertical, Trash2 } from 'lucide-react';
import {
  AiVirtualKey,
  api,
  Cluster,
  PlaygroundEndpoint,
  PlaygroundExecutionInspector,
  PlaygroundRunRequest,
  PlaygroundRunResponse,
  PlaygroundSingleResult,
  PlaygroundTargetInput,
} from '../../lib/api';
import { AiGatewayState, getPresetMeta } from '../../lib/gateway';
import { SegmentedTabs, TagPill, useToast } from '../ui';
import {
  formatError,
  formatNanoUsd,
  ProblemBanner,
  ProblemState,
} from './AiShared';

interface TargetDraft {
  label: string;
  model: string;
  provider: string;
  target_url: string;
  virtual_key: string;
}

function extractReadableOutput(body: unknown): string | null {
  if (typeof body === 'string') return body;
  if (!body || typeof body !== 'object') return null;
  const o = body as Record<string, unknown>;
  // OpenAI Chat Completions
  if (Array.isArray(o.choices) && o.choices[0] && typeof o.choices[0] === 'object') {
    const c0 = o.choices[0] as Record<string, unknown>;
    if (c0.message && typeof c0.message === 'object') {
      const msg = c0.message as Record<string, unknown>;
      if (typeof msg.content === 'string') return msg.content;
    }
    if (typeof c0.text === 'string') return c0.text;
  }
  // OpenAI Responses API
  if (typeof o.output_text === 'string') return o.output_text;
  // Anthropic Messages API
  if (Array.isArray(o.content)) {
    const texts = o.content
      .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
      .map((c) => (typeof c.text === 'string' ? c.text : ''))
      .filter(Boolean);
    if (texts.length > 0) return texts.join('\n');
  }
  // Embeddings
  if (Array.isArray(o.data)) {
    const first = o.data[0] as Record<string, unknown> | undefined;
    if (first && Array.isArray(first.embedding)) {
      return `Embedding vector (${first.embedding.length} dimensions, ${o.data.length} item${o.data.length === 1 ? '' : 's'})`;
    }
  }
  return null;
}

function InspectorPanel({
  run,
}: {
  run: PlaygroundSingleResult;
}) {
  const ins: PlaygroundExecutionInspector = run.inspector;
  const [showRawJson, setShowRawJson] = useState(false);
  const [showHeaders, setShowHeaders] = useState(false);

  const readable = useMemo(() => extractReadableOutput(run.body), [run.body]);
  const ttftMs = ins.shunt_headers?.['x-shunt-ttft-ms'];
  const headerEntries = Object.entries(ins.shunt_headers || {});

  return (
    <div className="card-quiet overflow-hidden flex flex-col">
      {/* Run Header */}
      <div
        className="px-4 py-3 flex flex-wrap items-center justify-between gap-2"
        style={{
          background: 'var(--surface-subtle)',
          borderBottom: '1px solid var(--border-row)',
        }}
      >
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="mono text-[13px] font-semibold">{run.label}</span>
          <TagPill dot={run.status >= 200 && run.status < 300 ? 'ok' : 'danger'} mono>
            HTTP {run.status}
          </TagPill>
          {ins.provider && <TagPill dot="brand" mono>{ins.provider}</TagPill>}
          {ins.model && <TagPill mono>{ins.model}</TagPill>}
        </div>
        <div className="flex items-center gap-2 text-[12px] mono tabular" style={{ color: 'var(--ink-muted)' }}>
          <span>{ins.total_ms}ms</span>
          {typeof ins.tokens_per_sec === 'number' && (
            <span>· {ins.tokens_per_sec.toFixed(1)} tok/s</span>
          )}
          {typeof ins.cost_nano_usd === 'number' && (
            <span className="font-semibold" style={{ color: 'var(--ink)' }}>
              · {formatNanoUsd(ins.cost_nano_usd)}
            </span>
          )}
        </div>
      </div>

      {/* Response Body */}
      <div className="p-4 space-y-3" style={{ borderBottom: '1px solid var(--border-row)' }}>
        <div className="flex items-center justify-between">
          <span className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
            Response
          </span>
          <button
            type="button"
            className="btn btn-sm py-0.5 px-2 text-[11px]"
            onClick={() => setShowRawJson((v) => !v)}
          >
            {showRawJson || !readable ? 'Formatted' : 'Raw JSON'}
          </button>
        </div>

        {readable && !showRawJson ? (
          <div
            className="p-3 rounded-lg text-[13.5px] whitespace-pre-wrap break-words"
            style={{
              background: 'var(--surface-subtle)',
              border: '1px solid var(--border-row)',
            }}
          >
            {readable}
          </div>
        ) : (
          <pre className="code-block m-0 max-h-64 overflow-y-auto text-[12px]">
            {typeof run.body === 'string' ? run.body : JSON.stringify(run.body, null, 2)}
          </pre>
        )}
      </div>

      {/* Execution Inspector */}
      <div className="p-4 space-y-3">
        <div className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
          Execution Inspector
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-[12px]">
          <div className="card-subtle p-2.5">
            <div style={{ color: 'var(--ink-muted)' }}>Routing &amp; Attempt</div>
            <div className="mono font-medium mt-0.5">
              {ins.routing_strategy || 'direct'}
              {ins.attempt ? ` · attempt #${ins.attempt}` : ''}
              {ins.attempt && ins.attempt > 1 ? ' (failover)' : ''}
            </div>
            {typeof ins.key_index === 'number' && (
              <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                pool key #{ins.key_index}
              </div>
            )}
          </div>

          <div className="card-subtle p-2.5">
            <div style={{ color: 'var(--ink-muted)' }}>Cache Status</div>
            <div className="mono font-medium mt-0.5">
              {ins.cache_status || 'miss'}
              {typeof ins.cache_similarity === 'number'
                ? ` (${(ins.cache_similarity * 100).toFixed(1)}%)`
                : ''}
            </div>
            {ttftMs && (
              <div className="mono text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                TTFT {ttftMs}ms
              </div>
            )}
          </div>

          <div className="card-subtle p-2.5">
            <div style={{ color: 'var(--ink-muted)' }}>Tokens &amp; Cost</div>
            <div className="mono font-medium mt-0.5 tabular">
              {ins.input_tokens ?? 0} in / {ins.output_tokens ?? 0} out
              {ins.cached_tokens ? ` (${ins.cached_tokens} cached)` : ''}
            </div>
            <div className="mono text-[11px]" style={{ color: 'var(--brand)' }}>
              {typeof ins.cost_nano_usd === 'number'
                ? formatNanoUsd(ins.cost_nano_usd)
                : 'unpriced'}
            </div>
          </div>

          <div className="card-subtle p-2.5">
            <div style={{ color: 'var(--ink-muted)' }}>Guardrails</div>
            <div className="mono font-medium mt-0.5">
              {ins.guardrail_action || 'allow'}
            </div>
            {ins.guardrail_rules && (
              <div className="mono text-[11px] truncate" style={{ color: 'var(--ink-muted)' }} title={ins.guardrail_rules}>
                {ins.guardrail_rules}
              </div>
            )}
          </div>

          <div className="card-subtle p-2.5">
            <div style={{ color: 'var(--ink-muted)' }}>Budget</div>
            <div className="mono font-medium mt-0.5 tabular">
              {ins.budget_remaining_usd
                ? `$${ins.budget_remaining_usd} left`
                : ins.budget_limit_usd
                  ? `limit $${ins.budget_limit_usd}`
                  : '—'}
            </div>
            {ins.budget_warning && (
              <div className="mono text-[11px]" style={{ color: 'var(--warn)' }}>
                {ins.budget_warning}
              </div>
            )}
          </div>

          <div className="card-subtle p-2.5">
            <div style={{ color: 'var(--ink-muted)' }}>Generation ID</div>
            <div className="mono font-medium mt-0.5 truncate" title={ins.generation_id || ''}>
              {ins.generation_id || '—'}
            </div>
            <div className="mono text-[11px] truncate" style={{ color: 'var(--ink-muted)' }} title={run.target_url}>
              {run.target_url}
            </div>
          </div>
        </div>

        {headerEntries.length > 0 && (
          <div>
            <button
              type="button"
              className="btn btn-sm py-0.5 px-2 text-[11.5px]"
              onClick={() => setShowHeaders((v) => !v)}
            >
              {showHeaders ? 'Hide' : 'Show'} x-shunt-* headers ({headerEntries.length})
            </button>
            {showHeaders && (
              <div className="mt-2 code-block text-[11.5px] py-2 px-3 space-y-0.5">
                {headerEntries.map(([k, v]) => (
                  <div key={k}>
                    <span style={{ color: 'var(--brand)' }}>{k}</span>: {v}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export function AiPlaygroundTab({
  cluster,
  ai,
  virtualKeys,
  sessionPlaintextKeys,
}: {
  cluster: Cluster;
  ai: AiGatewayState;
  virtualKeys: AiVirtualKey[];
  sessionPlaintextKeys: Array<{ name: string; plaintext: string }>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  const modelChoices = useMemo(() => {
    const set = new Set<string>();
    for (const m of ai.models) set.add(m.name);
    for (const e of ai.exposedModels) set.add(e);
    for (const p of ai.providers) {
      for (const pop of getPresetMeta(p.preset).popularModels.slice(0, 2)) set.add(pop);
    }
    if (set.size === 0) set.add('gpt-4o');
    return Array.from(set);
  }, [ai]);

  const [compareMode, setCompareMode] = useState<'single' | 'compare'>('single');
  const [endpoint, setEndpoint] = useState<PlaygroundEndpoint>('chat_completions');
  const [model, setModel] = useState(modelChoices[0] || 'gpt-4o');
  const [targetUrl, setTargetUrl] = useState('');
  const [virtualKey, setVirtualKey] = useState(sessionPlaintextKeys[0]?.plaintext || '');
  const [systemPrompt, setSystemPrompt] = useState('You are a concise, helpful assistant.');
  const [userPrompt, setUserPrompt] = useState('Say hello and state which model answered.');
  const [temperature, setTemperature] = useState('0.2');
  const [maxTokens, setMaxTokens] = useState('256');
  const [rawJsonMode, setRawJsonMode] = useState(false);
  const [rawBodyJson, setRawBodyJson] = useState('');

  const [targets, setTargets] = useState<TargetDraft[]>([
    {
      label: 'Target A',
      model: modelChoices[0] || 'gpt-4o',
      provider: ai.providers[0]?.slug || '',
      target_url: '',
      virtual_key: '',
    },
    {
      label: 'Target B',
      model: modelChoices[1] || modelChoices[0] || 'claude-sonnet-4-20250514',
      provider: ai.providers[1]?.slug || ai.providers[0]?.slug || '',
      target_url: '',
      virtual_key: '',
    },
  ]);

  const [response, setResponse] = useState<PlaygroundRunResponse | null>(null);

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setProblem(null);

    try {
      const payload: PlaygroundRunRequest = {
        endpoint,
        ...(targetUrl.trim() ? { target_url: targetUrl.trim() } : {}),
        ...(virtualKey.trim() ? { virtual_key: virtualKey.trim() } : {}),
      };

      if (rawJsonMode) {
        if (!rawBodyJson.trim()) {
          setProblem({ message: 'Raw JSON request body cannot be empty.' });
          setBusy(false);
          return;
        }
        payload.body = JSON.parse(rawBodyJson);
      } else {
        if (!userPrompt.trim()) {
          setProblem({ message: 'Enter a user prompt or input before running the playground.' });
          setBusy(false);
          return;
        }
        if (endpoint === 'embeddings') {
          payload.model = model.trim() || 'text-embedding-3-small';
          payload.input = userPrompt;
        } else if (endpoint === 'responses' || endpoint === 'openai_responses') {
          payload.model = model.trim() || 'gpt-4o';
          payload.input = userPrompt;
          if (temperature.trim() !== '') payload.temperature = Number(temperature);
          if (Number(maxTokens) > 0) payload.max_tokens = Number(maxTokens);
        } else {
          payload.model = model.trim() || 'gpt-4o';
          const messages: Array<{ role: string; content: string }> = [];
          if (systemPrompt.trim()) messages.push({ role: 'system', content: systemPrompt.trim() });
          messages.push({ role: 'user', content: userPrompt });
          payload.messages = messages;
          if (temperature.trim() !== '') payload.temperature = Number(temperature);
          if (Number(maxTokens) > 0) payload.max_tokens = Number(maxTokens);
        }
      }

      if (compareMode === 'compare') {
        const cleanTargets: PlaygroundTargetInput[] = targets.map((t, i) => ({
          label: t.label.trim() || `Target ${i + 1}`,
          ...(t.model.trim() ? { model: t.model.trim() } : {}),
          ...(t.provider.trim() ? { provider: t.provider.trim() } : {}),
          ...(t.target_url.trim() ? { target_url: t.target_url.trim() } : {}),
          ...(t.virtual_key.trim() ? { virtual_key: t.virtual_key.trim() } : {}),
        }));
        payload.targets = cleanTargets;
      }

      const res = await api.runAiPlayground(cluster.slug, payload);
      setResponse(res);
      toast.push(`Executed ${res.runs.length} playground request${res.runs.length === 1 ? '' : 's'}`);
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="p-4 sm:p-6 space-y-6">
      <ProblemBanner problem={problem} onDismiss={() => setProblem(null)} />

      <form noValidate onSubmit={handleRun} className="card-quiet p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedTabs
              value={compareMode}
              onChange={setCompareMode}
              items={[
                { id: 'single', label: 'Single Run' },
                { id: 'compare', label: 'Side-by-Side Compare' },
              ]}
            />
            <select
              aria-label="Playground endpoint"
              className="input-base mono text-[12.5px] py-1 w-52"
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value as PlaygroundEndpoint)}
            >
              <option value="chat_completions">/v1/chat/completions</option>
              <option value="responses">/v1/responses</option>
              <option value="anthropic_messages">/v1/messages</option>
              <option value="embeddings">/v1/embeddings</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <label className="flex items-center gap-1.5 text-[12.5px] cursor-pointer">
              <input
                type="checkbox"
                checked={rawJsonMode}
                onChange={(e) => {
                  const next = e.target.checked;
                  setRawJsonMode(next);
                  if (next && !rawBodyJson.trim()) {
                    setRawBodyJson(
                      JSON.stringify(
                        {
                          model,
                          messages: [{ role: 'user', content: userPrompt }],
                        },
                        null,
                        2
                      )
                    );
                  }
                }}
              />
              <span>Raw JSON body</span>
            </label>
            <button type="submit" className="btn btn-brand" disabled={busy}>
              <Play size={13} />
              <span>{busy ? 'Running…' : 'Run Request'}</span>
            </button>
          </div>
        </div>

        {/* Gateway Target + Virtual Key + Parameters */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {compareMode === 'single' && (
            <div>
              <label className="block text-[12px] font-medium mb-1">Model / Alias</label>
              <input
                list="playground-models"
                className="input-base mono text-[13px]"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="gpt-4o"
              />
              <datalist id="playground-models">
                {modelChoices.map((m) => (
                  <option key={m} value={m} />
                ))}
              </datalist>
            </div>
          )}

          <div>
            <label className="block text-[12px] font-medium mb-1">
              Virtual Key (plaintext Bearer)
            </label>
            <input
              list="playground-session-keys"
              className="input-base mono text-[12.5px]"
              value={virtualKey}
              onChange={(e) => setVirtualKey(e.target.value)}
              placeholder={
                virtualKeys.length > 0
                  ? `sk-shunt-… (${virtualKeys[0].key_prefix}…)`
                  : 'Optional sk-shunt-…'
              }
            />
            {sessionPlaintextKeys.length > 0 && (
              <datalist id="playground-session-keys">
                {sessionPlaintextKeys.map((k) => (
                  <option key={k.plaintext} value={k.plaintext}>
                    {k.name}
                  </option>
                ))}
              </datalist>
            )}
          </div>

          <div>
            <label className="block text-[12px] font-medium mb-1">
              Node Gateway URL (blank = auto-resolve)
            </label>
            <input
              className="input-base mono text-[12.5px]"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://127.0.0.1:8080"
            />
          </div>

          {!rawJsonMode && endpoint !== 'embeddings' && (
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[12px] font-medium mb-1">Temp</label>
                <input
                  type="number"
                  step="0.1"
                  min="0"
                  max="2"
                  className="input-base mono text-[12.5px]"
                  value={temperature}
                  onChange={(e) => setTemperature(e.target.value)}
                />
              </div>
              <div>
                <label className="block text-[12px] font-medium mb-1">Max Tokens</label>
                <input
                  type="number"
                  min="1"
                  className="input-base mono text-[12.5px]"
                  value={maxTokens}
                  onChange={(e) => setMaxTokens(e.target.value)}
                />
              </div>
            </div>
          )}
        </div>

        {/* Side-by-side Targets */}
        {compareMode === 'compare' && (
          <div className="card-subtle p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold">
                <SplitSquareVertical size={13} style={{ color: 'var(--brand)' }} />
                <span>Comparison Targets ({targets.length})</span>
              </span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  setTargets([
                    ...targets,
                    {
                      label: `Target ${targets.length + 1}`,
                      model: modelChoices[0] || 'gpt-4o',
                      provider: '',
                      target_url: '',
                      virtual_key: '',
                    },
                  ])
                }
              >
                <Plus size={12} />
                <span>Add Target</span>
              </button>
            </div>
            {targets.map((t, idx) => (
              <div key={idx} className="grid grid-cols-1 sm:grid-cols-5 gap-2 items-center">
                <input
                  className="input-base text-[12.5px]"
                  value={t.label}
                  onChange={(e) => {
                    const copy = [...targets];
                    copy[idx] = { ...t, label: e.target.value };
                    setTargets(copy);
                  }}
                  placeholder="Label"
                />
                <input
                  className="input-base mono text-[12.5px]"
                  value={t.model}
                  onChange={(e) => {
                    const copy = [...targets];
                    copy[idx] = { ...t, model: e.target.value };
                    setTargets(copy);
                  }}
                  placeholder="Model (e.g. gpt-4o)"
                />
                <input
                  className="input-base mono text-[12.5px]"
                  value={t.provider}
                  onChange={(e) => {
                    const copy = [...targets];
                    copy[idx] = { ...t, provider: e.target.value };
                    setTargets(copy);
                  }}
                  placeholder="Force provider (opt)"
                />
                <input
                  className="input-base mono text-[12.5px]"
                  value={t.virtual_key}
                  onChange={(e) => {
                    const copy = [...targets];
                    copy[idx] = { ...t, virtual_key: e.target.value };
                    setTargets(copy);
                  }}
                  placeholder="Override key (opt)"
                />
                <div className="flex items-center gap-1">
                  <input
                    className="input-base mono text-[12.5px] flex-1"
                    value={t.target_url}
                    onChange={(e) => {
                      const copy = [...targets];
                      copy[idx] = { ...t, target_url: e.target.value };
                      setTargets(copy);
                    }}
                    placeholder="Override URL"
                  />
                  {targets.length > 1 && (
                    <button
                      type="button"
                      className="btn-ghost p-1.5"
                      style={{ color: 'var(--danger)' }}
                      aria-label={`Remove target ${idx + 1}`}
                      onClick={() => setTargets(targets.filter((_, i) => i !== idx))}
                    >
                      <Trash2 size={13} />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Prompt / Body Editor */}
        {rawJsonMode ? (
          <div>
            <label className="block text-[12px] font-medium mb-1">Request JSON Payload</label>
            <textarea
              className="input-base mono text-[12.5px] min-h-[130px]"
              value={rawBodyJson}
              onChange={(e) => setRawBodyJson(e.target.value)}
            />
          </div>
        ) : (
          <div className="space-y-3">
            {(endpoint === 'chat_completions' || endpoint === 'anthropic_messages' || endpoint === 'messages') && (
              <div>
                <label className="block text-[12px] font-medium mb-1">System Prompt (optional)</label>
                <input
                  className="input-base text-[13px]"
                  value={systemPrompt}
                  onChange={(e) => setSystemPrompt(e.target.value)}
                />
              </div>
            )}
            <div>
              <label className="block text-[12px] font-medium mb-1">
                {endpoint === 'embeddings' ? 'Input Text' : 'User Message'}
              </label>
              <textarea
                className="input-base text-[13.5px] min-h-[84px]"
                value={userPrompt}
                onChange={(e) => setUserPrompt(e.target.value)}
                required
              />
            </div>
          </div>
        )}
      </form>

      {/* Results Grid (1 column or side-by-side 2 columns) */}
      {response && (
        <div
          className={`grid gap-4 ${
            response.runs.length > 1 ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1'
          }`}
        >
          {response.runs.map((run, idx) => (
            <InspectorPanel key={`${run.label}:${idx}`} run={run} />
          ))}
        </div>
      )}
    </div>
  );
}
