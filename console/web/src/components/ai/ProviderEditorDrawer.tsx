import React, { useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import {
  api,
  AwsIamMode,
  AzureAdMode,
  GcpIamMode,
  ProviderAuthConfig,
  ProviderDialect,
  SecretMeta,
  slugify,
  UpsertAiProviderInput,
} from '../../lib/api';
import {
  AI_PROVIDER_PRESETS,
  AiProviderView,
  getPresetMeta,
  ProviderAuthKind,
  ProviderPresetId,
  ProviderPresetMeta,
} from '../../lib/gateway';
import { stripNullsFromValue } from '../../lib/hookMask';
import { Drawer, SearchField, SegmentedTabs, TagPill, useToast } from '../ui';
import {
  formatError,
  ProblemBanner,
  ProblemState,
  PROVIDER_DIALECTS,
} from './AiShared';

type AuthEditorMode =
  | 'key_pool'
  | 'aws_sigv4'
  | 'aws_iam'
  | 'gcp_iam'
  | 'azure_ad'
  | 'client_passthrough'
  | 'none';

function presetDefaultDialect(preset: ProviderPresetId): ProviderDialect {
  switch (preset) {
    case 'anthropic':
      return 'anthropic';
    case 'azure_openai':
      return 'azure_openai';
    case 'gemini':
      return 'gemini';
    case 'bedrock':
      return 'bedrock';
    default:
      return 'openai_compatible';
  }
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export function ProviderEditorDrawer({
  open,
  onClose,
  clusterSlug,
  secrets,
  upstreams = [],
  existingRulePatterns = [],
  existingProvider,
  providerEtag,
  initialPreset,
  hasExistingModels,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  clusterSlug: string;
  secrets: SecretMeta[];
  upstreams?: Array<{ name: string; endpoints: string[] }>;
  existingRulePatterns?: string[];
  existingProvider: AiProviderView | null;
  providerEtag: string | null;
  initialPreset?: ProviderPresetMeta;
  hasExistingModels: boolean;
  onSaved: () => Promise<void>;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<ProblemState | null>(null);

  const [step, setStep] = useState<'pick' | 'form'>('pick');
  const [presetSearch, setPresetSearch] = useState('');
  const [preset, setPreset] = useState<ProviderPresetId>('openai');
  const [dialect, setDialect] = useState<ProviderDialect>('openai_compatible');
  const [slug, setSlug] = useState('openai');
  const [baseUrl, setBaseUrl] = useState('https://api.openai.com');
  const [upstreamName, setUpstreamName] = useState('ai-openai');

  // Auth
  const [authMode, setAuthMode] = useState<AuthEditorMode>('key_pool');
  const [keyEntries, setKeyEntries] = useState<string[]>(['']);
  const [keyCooldownMs, setKeyCooldownMs] = useState('30000');
  const [keyRotateStatuses, setKeyRotateStatuses] = useState('429, 502, 503');
  const [customHeaderName, setCustomHeaderName] = useState('');
  const [customHeaderPrefix, setCustomHeaderPrefix] = useState('');

  // SigV4
  const [awsAccessRef, setAwsAccessRef] = useState('env:AWS_ACCESS_KEY_ID');
  const [awsSecretRef, setAwsSecretRef] = useState('env:AWS_SECRET_ACCESS_KEY');
  const [awsSessionToken, setAwsSessionToken] = useState('');
  const [sigv4Service, setSigv4Service] = useState('bedrock');

  // AWS IAM
  const [awsIamMode, setAwsIamMode] = useState<AwsIamMode>('auto');
  const [awsRoleArn, setAwsRoleArn] = useState('');
  const [awsExternalId, setAwsExternalId] = useState('');
  const [awsIamService, setAwsIamService] = useState('bedrock');

  // GCP IAM
  const [gcpIamMode, setGcpIamMode] = useState<GcpIamMode>('auto');
  const [gcpSaEmail, setGcpSaEmail] = useState('');
  const [gcpCredsFile, setGcpCredsFile] = useState('');
  const [gcpScopes, setGcpScopes] = useState('https://www.googleapis.com/auth/cloud-platform');

  // Azure AD
  const [azureAdMode, setAzureAdMode] = useState<AzureAdMode>('auto');
  const [azureTenantId, setAzureTenantId] = useState('');
  const [azureClientId, setAzureClientId] = useState('');
  const [azureClientSecret, setAzureClientSecret] = useState('');
  const [azureScope, setAzureScope] = useState('https://cognitiveservices.azure.com/.default');

  // Cloud & Dialect options
  const [region, setRegion] = useState('');
  const [apiVersion, setApiVersion] = useState('');
  const [vertexProject, setVertexProject] = useState('');
  const [vertexLocation, setVertexLocation] = useState('');
  const [organization, setOrganization] = useState('');
  const [project, setProject] = useState('');
  const [anthropicVersion, setAnthropicVersion] = useState('');
  const [defaultMaxTokens, setDefaultMaxTokens] = useState('');
  const [includeStreamUsage, setIncludeStreamUsage] = useState(true);
  const [dropParamsMode, setDropParamsMode] = useState<'true' | 'false' | 'list'>('true');
  const [dropParamsList, setDropParamsList] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [chatPath, setChatPath] = useState('');
  const [embeddingsPath, setEmbeddingsPath] = useState('');
  const [responsesPath, setResponsesPath] = useState('');
  const [defaultParamsJson, setDefaultParamsJson] = useState('');
  const [overrideParamsJson, setOverrideParamsJson] = useState('');
  const [extraHeadersJson, setExtraHeadersJson] = useState('');
  const [seedRule, setSeedRule] = useState(true);

  const applyPreset = (meta: ProviderPresetMeta) => {
    setPreset(meta.id);
    setDialect(presetDefaultDialect(meta.id));
    setSlug(meta.defaultSlug);
    setUpstreamName(`ai-${meta.defaultSlug}`);
    setBaseUrl(meta.defaultBaseUrl);
    const kind: ProviderAuthKind = meta.defaultAuthKind;
    if (kind === 'aws_sigv4') setAuthMode('aws_sigv4');
    else if (kind === 'client_passthrough') setAuthMode('client_passthrough');
    else if (kind === 'none') setAuthMode('none');
    else setAuthMode('key_pool');

    setKeyEntries(meta.defaultEnvVar ? [`env:${meta.defaultEnvVar}`] : ['']);
    setKeyCooldownMs('30000');
    setKeyRotateStatuses('429, 502, 503');
    setCustomHeaderName('');
    setCustomHeaderPrefix('');
    setRegion(meta.requiresRegion ? 'us-east-1' : '');
    setApiVersion(meta.requiresApiVersion ? '2024-10-21' : '');
    setVertexProject('');
    setVertexLocation('');
    setOrganization('');
    setProject('');
    setAnthropicVersion('');
    setDefaultMaxTokens('');
    setIncludeStreamUsage(true);
    setDropParamsMode('true');
    setDropParamsList('');
    setChatPath('');
    setEmbeddingsPath('');
    setResponsesPath('');
    setDefaultParamsJson('');
    setOverrideParamsJson('');
    setExtraHeadersJson('');
    setSeedRule(true);
  };

  useEffect(() => {
    if (!open) return;
    setProblem(null);
    setPresetSearch('');
    setShowAdvanced(false);

    if (existingProvider) {
      setStep('form');
      const raw = existingProvider.rawConfig;
      setPreset(existingProvider.preset);
      setDialect(existingProvider.dialect || presetDefaultDialect(existingProvider.preset));
      setSlug(existingProvider.slug);
      setUpstreamName(existingProvider.upstreamName || existingProvider.slug);
      setBaseUrl(existingProvider.baseUrl);

      const auth = asObj(raw.auth);
      const authType = typeof auth.type === 'string' ? auth.type : '';
      if (authType === 'aws_sigv4') {
        setAuthMode('aws_sigv4');
        setAwsAccessRef(String(auth.access_key_id || 'env:AWS_ACCESS_KEY_ID'));
        setAwsSecretRef(String(auth.secret_access_key || 'env:AWS_SECRET_ACCESS_KEY'));
        setAwsSessionToken(typeof auth.session_token === 'string' ? auth.session_token : '');
        setSigv4Service(typeof auth.service === 'string' ? auth.service : 'bedrock');
      } else if (authType === 'aws_iam') {
        setAuthMode('aws_iam');
        setAwsIamMode((typeof auth.mode === 'string' ? auth.mode : 'auto') as AwsIamMode);
        setAwsRoleArn(typeof auth.role_arn === 'string' ? auth.role_arn : '');
        setAwsExternalId(typeof auth.external_id === 'string' ? auth.external_id : '');
        setAwsIamService(typeof auth.service === 'string' ? auth.service : 'bedrock');
      } else if (authType === 'gcp_iam') {
        setAuthMode('gcp_iam');
        setGcpIamMode((typeof auth.mode === 'string' ? auth.mode : 'auto') as GcpIamMode);
        setGcpSaEmail(typeof auth.service_account_email === 'string' ? auth.service_account_email : '');
        setGcpCredsFile(typeof auth.credentials_file === 'string' ? auth.credentials_file : '');
        setGcpScopes(Array.isArray(auth.scopes) ? auth.scopes.join(', ') : '');
      } else if (authType === 'azure_ad') {
        setAuthMode('azure_ad');
        setAzureAdMode((typeof auth.mode === 'string' ? auth.mode : 'auto') as AzureAdMode);
        setAzureTenantId(typeof auth.tenant_id === 'string' ? auth.tenant_id : '');
        setAzureClientId(typeof auth.client_id === 'string' ? auth.client_id : '');
        setAzureClientSecret(typeof auth.client_secret === 'string' ? auth.client_secret : '');
        setAzureScope(typeof auth.scope === 'string' ? auth.scope : '');
      } else if (authType === 'client_passthrough') {
        setAuthMode('client_passthrough');
      } else if (authType === 'none') {
        setAuthMode('none');
      } else {
        setAuthMode('key_pool');
        const pool: string[] = [];
        if (typeof raw.api_key === 'string' && raw.api_key) pool.push(raw.api_key);
        if (Array.isArray(raw.api_keys)) {
          for (const k of raw.api_keys) {
            if (typeof k === 'string' && k) pool.push(k);
          }
        }
        if (typeof auth.api_key === 'string' && auth.api_key) pool.push(auth.api_key);
        if (Array.isArray(auth.api_keys)) {
          for (const k of auth.api_keys) {
            if (typeof k === 'string' && k) pool.push(k);
          }
        }
        setKeyEntries(pool.length > 0 ? pool : ['']);
        setCustomHeaderName(authType === 'header' && typeof auth.header === 'string' ? auth.header : '');
        setCustomHeaderPrefix(authType === 'header' && typeof auth.prefix === 'string' ? auth.prefix : '');
      }

      setKeyCooldownMs(typeof raw.key_cooldown_ms === 'number' ? String(raw.key_cooldown_ms) : '30000');
      setKeyRotateStatuses(
        Array.isArray(raw.key_rotate_statuses) ? raw.key_rotate_statuses.join(', ') : '429, 502, 503'
      );
      setRegion(existingProvider.region || '');
      setApiVersion(existingProvider.apiVersion || '');
      setVertexProject(existingProvider.vertexProject || '');
      setVertexLocation(existingProvider.vertexLocation || '');
      setOrganization(typeof raw.organization === 'string' ? raw.organization : '');
      setProject(typeof raw.project === 'string' ? raw.project : '');
      setAnthropicVersion(typeof raw.anthropic_version === 'string' ? raw.anthropic_version : '');
      setDefaultMaxTokens(typeof raw.default_max_tokens === 'number' ? String(raw.default_max_tokens) : '');
      setIncludeStreamUsage(raw.include_stream_usage !== false);
      if (Array.isArray(raw.drop_params)) {
        setDropParamsMode('list');
        setDropParamsList(raw.drop_params.map(String).join(', '));
      } else if (raw.drop_params === false) {
        setDropParamsMode('false');
        setDropParamsList('');
      } else {
        setDropParamsMode('true');
        setDropParamsList('');
      }
      setChatPath(typeof raw.chat_path === 'string' ? raw.chat_path : '');
      setEmbeddingsPath(typeof raw.embeddings_path === 'string' ? raw.embeddings_path : '');
      setResponsesPath(typeof raw.responses_path === 'string' ? raw.responses_path : '');
      setDefaultParamsJson(
        raw.default_params && typeof raw.default_params === 'object' && Object.keys(raw.default_params).length > 0
          ? JSON.stringify(raw.default_params, null, 2)
          : ''
      );
      setOverrideParamsJson(
        raw.override_params && typeof raw.override_params === 'object' && Object.keys(raw.override_params).length > 0
          ? JSON.stringify(raw.override_params, null, 2)
          : ''
      );
      setExtraHeadersJson(
        raw.extra_headers && typeof raw.extra_headers === 'object' && Object.keys(raw.extra_headers).length > 0
          ? JSON.stringify(raw.extra_headers, null, 2)
          : ''
      );
      setSeedRule(false);
    } else if (initialPreset) {
      applyPreset(initialPreset);
      setStep('form');
    } else {
      setStep('pick');
    }
  }, [open, existingProvider, initialPreset]);

  const parseJsonField = (raw: string, label: string): Record<string, unknown> | undefined => {
    const trimmed = raw.trim();
    if (!trimmed) return undefined;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`${label} must be a JSON object`);
      }
      return parsed as Record<string, unknown>;
    } catch (err) {
      throw new Error(`Invalid ${label}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanSlug = existingProvider ? existingProvider.slug : slugify(slug);
    if (!cleanSlug) {
      setProblem({ message: 'Provider ID is required.' });
      return;
    }
    if (!baseUrl.trim()) {
      setProblem({ message: 'Base Endpoint URL is required.' });
      return;
    }
    if (authMode === 'aws_sigv4' && (!awsAccessRef.trim() || !awsSecretRef.trim())) {
      setProblem({ message: 'AWS Access Key Ref and Secret Key Ref are required for SigV4.' });
      return;
    }
    setProblem(null);
    setBusy(true);

    try {
      const cleanUpstream = upstreamName.trim() || `ai-${cleanSlug}`;
      const payload: UpsertAiProviderInput = {
        ...(preset !== 'custom' ? { preset } : {}),
        dialect,
        upstream: cleanUpstream,
        upstream_endpoints: [baseUrl.trim()],
      };

      // Auth mapping
      if (authMode === 'none') {
        payload.auth = { type: 'none' };
      } else if (authMode === 'client_passthrough') {
        payload.auth = { type: 'client_passthrough' };
      } else if (authMode === 'aws_sigv4') {
        payload.auth = {
          type: 'aws_sigv4',
          access_key_id: awsAccessRef.trim(),
          secret_access_key: awsSecretRef.trim(),
          ...(awsSessionToken.trim() ? { session_token: awsSessionToken.trim() } : {}),
          ...(sigv4Service.trim() ? { service: sigv4Service.trim() } : {}),
        };
      } else if (authMode === 'aws_iam') {
        const auth: Extract<ProviderAuthConfig, { type: 'aws_iam' }> = {
          type: 'aws_iam',
          mode: awsIamMode,
          ...(awsIamService.trim() ? { service: awsIamService.trim() } : {}),
          ...(awsRoleArn.trim() ? { role_arn: awsRoleArn.trim() } : {}),
          ...(awsExternalId.trim() ? { external_id: awsExternalId.trim() } : {}),
        };
        payload.auth = auth;
      } else if (authMode === 'gcp_iam') {
        const scopes = gcpScopes
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        payload.auth = {
          type: 'gcp_iam',
          mode: gcpIamMode,
          ...(gcpSaEmail.trim() ? { service_account_email: gcpSaEmail.trim() } : {}),
          ...(gcpCredsFile.trim() ? { credentials_file: gcpCredsFile.trim() } : {}),
          ...(scopes.length > 0 ? { scopes } : {}),
        };
      } else if (authMode === 'azure_ad') {
        payload.auth = {
          type: 'azure_ad',
          mode: azureAdMode,
          ...(azureTenantId.trim() ? { tenant_id: azureTenantId.trim() } : {}),
          ...(azureClientId.trim() ? { client_id: azureClientId.trim() } : {}),
          ...(azureClientSecret.trim() ? { client_secret: azureClientSecret.trim() } : {}),
          ...(azureScope.trim() ? { scope: azureScope.trim() } : {}),
        };
      } else {
        const cleanKeys = keyEntries.map((k) => k.trim()).filter(Boolean);
        if (cleanKeys.length === 0) {
          throw new Error('Add at least one API key, secret:<slug>, or env:<VAR> reference (or select No Auth).');
        }
        if (customHeaderName.trim()) {
          payload.auth = {
            type: 'header',
            header: customHeaderName.trim(),
            ...(customHeaderPrefix.trim() ? { prefix: customHeaderPrefix.trim() } : {}),
            ...(cleanKeys.length === 1 ? { api_key: cleanKeys[0] } : { api_keys: cleanKeys }),
          };
        } else if (cleanKeys.length === 1) {
          payload.api_key = cleanKeys[0];
        } else {
          payload.api_keys = cleanKeys;
        }
        const cooldown = Number(keyCooldownMs);
        if (Number.isFinite(cooldown) && cooldown >= 0) {
          payload.key_cooldown_ms = cooldown;
        }
        const statuses = keyRotateStatuses
          .split(',')
          .map((s) => Number(s.trim()))
          .filter((n) => Number.isInteger(n) && n >= 100 && n < 600);
        if (statuses.length > 0) {
          payload.key_rotate_statuses = statuses;
        }
      }

      if (region.trim()) payload.region = region.trim();
      if (apiVersion.trim()) payload.api_version = apiVersion.trim();
      if (vertexProject.trim()) payload.vertex_project = vertexProject.trim();
      if (vertexLocation.trim()) payload.vertex_location = vertexLocation.trim();
      if (organization.trim()) payload.organization = organization.trim();
      if (project.trim()) payload.project = project.trim();
      if (anthropicVersion.trim()) payload.anthropic_version = anthropicVersion.trim();
      if (Number(defaultMaxTokens) > 0) payload.default_max_tokens = Number(defaultMaxTokens);
      payload.include_stream_usage = includeStreamUsage;

      if (dropParamsMode === 'true') payload.drop_params = true;
      else if (dropParamsMode === 'false') payload.drop_params = false;
      else {
        const fields = dropParamsList
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        payload.drop_params = fields;
      }

      if (chatPath.trim()) payload.chat_path = chatPath.trim();
      if (embeddingsPath.trim()) payload.embeddings_path = embeddingsPath.trim();
      if (responsesPath.trim()) payload.responses_path = responsesPath.trim();

      const defParams = parseJsonField(defaultParamsJson, 'default_params');
      if (defParams) payload.default_params = defParams;
      const ovParams = parseJsonField(overrideParamsJson, 'override_params');
      if (ovParams) payload.override_params = ovParams;
      const exHdrs = parseJsonField(extraHeadersJson, 'extra_headers') as
        | Record<string, string>
        | undefined;
      if (exHdrs) payload.extra_headers = exHdrs;

      const cleanPayload = (stripNullsFromValue(payload) as UpsertAiProviderInput) ?? payload;
      await api.upsertAiProvider(clusterSlug, cleanSlug, cleanPayload, {
        etag: existingProvider ? providerEtag || undefined : undefined,
      });

      const isCustomUpstream =
        cleanUpstream !== cleanSlug && cleanUpstream !== `ai-${cleanSlug}`;

      // Optionally seed a starter wildcard rule or alias for new providers,
      // or re-link targets if an existing provider's upstream slug changed.
      if (!existingProvider && seedRule) {
        try {
          const routingResp = await api.getAiRouting(clusterSlug);
          const meta = getPresetMeta(preset);
          const cfg = { ...(routingResp.config || {}) };
          const rules = Array.isArray(cfg.rules) ? [...cfg.rules] : [];
          const models = { ...(cfg.models || {}) };
          const exposed = Array.isArray(cfg.exposed_models) ? [...cfg.exposed_models] : [];
          let changed = false;

          if (
            meta.defaultModelPattern &&
            !rules.some((r) => r.pattern === meta.defaultModelPattern)
          ) {
            rules.push({
              pattern: meta.defaultModelPattern,
              targets: [{ provider: cleanSlug, upstream: cleanUpstream }],
            });
            changed = true;
          }
          if (meta.popularModels[0] && !exposed.includes(meta.popularModels[0])) {
            exposed.push(meta.popularModels[0]);
            changed = true;
          }
          if (
            !meta.defaultModelPattern &&
            !models[cleanSlug] &&
            (isCustomUpstream ||
              (!hasExistingModels && Object.keys(models).length === 0 && rules.length === 0))
          ) {
            models[cleanSlug] = [
              {
                provider: cleanSlug,
                upstream: cleanUpstream,
                model: meta.popularModels[0] || 'default',
              },
            ];
            changed = true;
          }

          if (changed) {
            const cleanRouting =
              (stripNullsFromValue({
                auto_max_attempts: true,
                serve_models_endpoint: true,
                serve_count_tokens_endpoint: true,
                ...cfg,
                rules,
                models,
                exposed_models: exposed,
              }) as Record<string, unknown>) ?? {};
            await api.upsertAiRouting(clusterSlug, cleanRouting, {
              etag: routingResp.etag || undefined,
            });
          }
        } catch {
          // Non-fatal: provider already saved cleanly
        }
      } else if (existingProvider && existingProvider.upstreamName !== cleanUpstream) {
        try {
          const routingResp = await api.getAiRouting(clusterSlug);
          const cfg = { ...(routingResp.config || {}) };
          let changed = false;
          let hasProviderTarget = false;
          const rewriteTargets = (arr: unknown) => {
            if (!Array.isArray(arr)) return arr;
            return arr.map((item) => {
              if (!item || typeof item !== 'object') return item;
              const t = item as { provider?: string; upstream?: string };
              if (t.provider === cleanSlug) {
                hasProviderTarget = true;
                if (t.upstream === existingProvider.upstreamName || !t.upstream) {
                  changed = true;
                  return { ...t, upstream: cleanUpstream };
                }
              }
              return item;
            });
          };
          const models = { ...(cfg.models || {}) };
          for (const [k, entry] of Object.entries(models)) {
            if (Array.isArray(entry)) {
              models[k] = rewriteTargets(entry) as typeof entry;
            } else if (entry && typeof entry === 'object' && Array.isArray(entry.targets)) {
              models[k] = { ...entry, targets: rewriteTargets(entry.targets) as typeof entry.targets };
            }
          }
          const rules = Array.isArray(cfg.rules)
            ? cfg.rules.map((r) => ({
                ...r,
                targets: rewriteTargets(r.targets) as typeof r.targets,
              }))
            : [];
          const default_targets = Array.isArray(cfg.default_targets)
            ? (rewriteTargets(cfg.default_targets) as typeof cfg.default_targets)
            : cfg.default_targets;
          const files_targets = Array.isArray(cfg.files_targets)
            ? (rewriteTargets(cfg.files_targets) as typeof cfg.files_targets)
            : cfg.files_targets;
          const batches_targets = Array.isArray(cfg.batches_targets)
            ? (rewriteTargets(cfg.batches_targets) as typeof cfg.batches_targets)
            : cfg.batches_targets;

          if (!hasProviderTarget && isCustomUpstream && !models[cleanSlug]) {
            const meta = getPresetMeta(preset);
            models[cleanSlug] = [
              {
                provider: cleanSlug,
                upstream: cleanUpstream,
                model: meta.popularModels[0] || 'default',
              },
            ];
            changed = true;
          }

          if (changed) {
            const cleanRouting =
              (stripNullsFromValue({
                ...cfg,
                models,
                rules,
                ...(default_targets ? { default_targets } : {}),
                ...(files_targets ? { files_targets } : {}),
                ...(batches_targets ? { batches_targets } : {}),
              }) as Record<string, unknown>) ?? {};
            await api.upsertAiRouting(clusterSlug, cleanRouting, {
              etag: routingResp.etag || undefined,
            });
          }
        } catch {
          // Non-fatal: provider already saved cleanly
        }
      }

      await onSaved();
      toast.push(
        existingProvider
          ? `Updated provider "${cleanSlug}" in draft`
          : `Added ${getPresetMeta(preset).name} provider "${cleanSlug}"`
      );
      onClose();
    } catch (err) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const activePresetMeta = getPresetMeta(preset);
  const cleanSlugPreview = existingProvider ? existingProvider.slug : slugify(slug);
  const cleanUpstreamPreview = upstreamName.trim() || `ai-${cleanSlugPreview}`;
  const isCustomUpstreamPreview =
    Boolean(cleanSlugPreview) &&
    cleanUpstreamPreview !== cleanSlugPreview &&
    cleanUpstreamPreview !== `ai-${cleanSlugPreview}`;
  const defaultPatternAlreadyExists = Boolean(
    activePresetMeta.defaultModelPattern &&
      existingRulePatterns.includes(activePresetMeta.defaultModelPattern)
  );
  const showUnlinkedUpstreamHint =
    !existingProvider &&
    isCustomUpstreamPreview &&
    (!seedRule || defaultPatternAlreadyExists);

  const filteredPresets = AI_PROVIDER_PRESETS.filter(
    (p) =>
      !presetSearch.trim() ||
      p.name.toLowerCase().includes(presetSearch.toLowerCase()) ||
      p.tagline.toLowerCase().includes(presetSearch.toLowerCase())
  );

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={
        existingProvider
          ? `Edit Provider · ${existingProvider.slug}`
          : step === 'pick'
            ? 'Add AI Provider'
            : `Configure ${activePresetMeta.name}`
      }
      subtitle={
        step === 'pick'
          ? 'Choose from 17+ built-in presets or any OpenAI-compatible server. Inline keys are auto-extracted to Cluster Vault.'
          : activePresetMeta.tagline
      }
      widthClass="max-w-2xl"
    >
      {step === 'pick' ? (
        <div className="space-y-4">
          <SearchField
            value={presetSearch}
            onChange={setPresetSearch}
            placeholder="Filter providers (OpenAI, Anthropic, Bedrock, Gemini, Ollama…)"
            className="w-full"
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {filteredPresets.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  applyPreset(p);
                  setStep('form');
                }}
                className="card-quiet p-3 text-left cursor-pointer hover:bg-[var(--surface-subtle)] transition-colors flex items-start gap-2.5"
              >
                <div className="icon-tile mono text-[11px] font-semibold">
                  <span
                    className="inline-block w-1.5 h-1.5 rounded-full mr-0.5"
                    style={{ background: p.accentDot }}
                  />
                  {p.short}
                </div>
                <div className="min-w-0">
                  <div className="text-[13.5px] font-semibold">{p.name}</div>
                  <div className="text-[11.5px] mt-0.5 line-clamp-2" style={{ color: 'var(--ink-muted)' }}>
                    {p.tagline}
                  </div>
                </div>
              </button>
            ))}
          </div>
        </div>
      ) : (
        <form noValidate onSubmit={handleSubmit} className="space-y-4">
          {!existingProvider && (
            <button
              type="button"
              className="btn-ghost px-2 py-1 -ml-2 text-[12.5px]"
              onClick={() => setStep('pick')}
            >
              ← Change provider preset
            </button>
          )}

          <ProblemBanner
            problem={problem}
            onDismiss={() => setProblem(null)}
            onReload={async () => {
              setProblem(null);
              await onSaved();
              onClose();
            }}
          />

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">Provider ID</label>
              <input
                className="input-base mono"
                value={slug}
                disabled={Boolean(existingProvider)}
                onChange={(e) => {
                  const s = slugify(e.target.value);
                  const prevAuto = slug ? `ai-${slug}` : '';
                  setSlug(s);
                  if (
                    !existingProvider &&
                    (!upstreamName || upstreamName === slug || upstreamName === prevAuto)
                  ) {
                    setUpstreamName(s ? `ai-${s}` : '');
                  }
                }}
                required
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Dialect</label>
              <select
                className="input-base text-[13px]"
                value={dialect}
                onChange={(e) => setDialect(e.target.value as ProviderDialect)}
              >
                {PROVIDER_DIALECTS.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[12px] font-medium mb-1">Upstream Slug</label>
              <input
                className="input-base mono text-[13px]"
                value={upstreamName}
                onChange={(e) => setUpstreamName(slugify(e.target.value))}
                placeholder={`ai-${slug || 'provider'}`}
              />
            </div>
          </div>

          {existingProvider && upstreams.length > 0 && (
            <div>
              <label className="block text-[12px] font-medium mb-1">
                {existingProvider.upstreamResolved
                  ? 'Linked Cluster Upstream Pool'
                  : 'Select Existing Cluster Upstream Pool (currently unlinked)'}
              </label>
              <select
                aria-label="Select existing upstream pool"
                className="input-base mono text-[12.5px]"
                value={upstreams.some((u) => u.name === upstreamName) ? upstreamName : ''}
                onChange={(e) => {
                  const chosen = upstreams.find((u) => u.name === e.target.value);
                  if (!chosen) return;
                  setUpstreamName(chosen.name);
                  if (chosen.endpoints[0]) {
                    setBaseUrl(chosen.endpoints[0]);
                  }
                }}
              >
                <option value="">
                  {existingProvider.upstreamResolved
                    ? 'Keep or type custom slug…'
                    : 'Choose an unlinked upstream pool…'}
                </option>
                {upstreams.map((u) => (
                  <option key={u.name} value={u.name}>
                    {u.name}
                    {u.endpoints[0] ? ` (${u.endpoints[0]})` : ''}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div>
            <label className="block text-[12px] font-medium mb-1">Base Endpoint URL</label>
            <input
              className="input-base mono text-[13px]"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="https://api.openai.com"
              required
            />
          </div>

          {/* Auth Configuration */}
          <div className="card-subtle p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[12.5px] font-semibold">Authentication &amp; Key Pool</span>
              <SegmentedTabs
                value={authMode}
                onChange={setAuthMode}
                items={[
                  { id: 'key_pool', label: 'Key Pool' },
                  { id: 'aws_iam', label: 'AWS IAM' },
                  { id: 'gcp_iam', label: 'GCP IAM' },
                  { id: 'azure_ad', label: 'Azure AD' },
                  { id: 'aws_sigv4', label: 'SigV4' },
                  { id: 'client_passthrough', label: 'BYOK' },
                  { id: 'none', label: 'None' },
                ]}
              />
            </div>

            {authMode === 'key_pool' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                    Enter raw keys (auto-encrypted into Vault on save),{' '}
                    <code className="mono">secret:&lt;slug&gt;</code>, or{' '}
                    <code className="mono">env:&lt;VAR&gt;</code>.
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setKeyEntries([...keyEntries, ''])}
                  >
                    <Plus size={12} />
                    <span>Add Pool Key</span>
                  </button>
                </div>

                {keyEntries.map((val, idx) => (
                  <div key={idx} className="flex flex-wrap items-center gap-2">
                    <TagPill mono>#{idx + 1}</TagPill>
                    <input
                      className="input-base mono text-[12.5px] flex-1 min-w-[200px]"
                      value={val}
                      onChange={(e) => {
                        const copy = [...keyEntries];
                        copy[idx] = e.target.value;
                        setKeyEntries(copy);
                      }}
                      placeholder="sk-… or secret:openai-key or env:OPENAI_API_KEY"
                    />
                    {secrets.length > 0 && (
                      <select
                        className="input-base mono text-[12px] w-44"
                        value={val.startsWith('secret:') ? val : ''}
                        onChange={(e) => {
                          if (!e.target.value) return;
                          const copy = [...keyEntries];
                          copy[idx] = e.target.value;
                          setKeyEntries(copy);
                        }}
                      >
                        <option value="">Pick Vault secret…</option>
                        {secrets.map((s) => (
                          <option key={s.id} value={`secret:${s.slug}`}>
                            secret:{s.slug}
                          </option>
                        ))}
                      </select>
                    )}
                    {keyEntries.length > 1 && (
                      <button
                        type="button"
                        className="btn-ghost p-1.5"
                        style={{ color: 'var(--danger)' }}
                        aria-label={`Remove key #${idx + 1}`}
                        onClick={() => setKeyEntries(keyEntries.filter((_, i) => i !== idx))}
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                ))}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <div>
                    <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                      Custom Auth Header (optional, default Bearer)
                    </label>
                    <input
                      className="input-base mono text-[12.5px]"
                      value={customHeaderName}
                      onChange={(e) => setCustomHeaderName(e.target.value)}
                      placeholder="x-api-key"
                    />
                  </div>
                  <div>
                    <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                      Header Prefix (optional)
                    </label>
                    <input
                      className="input-base mono text-[12.5px]"
                      value={customHeaderPrefix}
                      onChange={(e) => setCustomHeaderPrefix(e.target.value)}
                      placeholder="Bearer "
                    />
                  </div>
                </div>

                {keyEntries.length > 1 && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                        Key Cooldown (ms)
                      </label>
                      <input
                        type="number"
                        min={0}
                        className="input-base mono text-[12.5px]"
                        value={keyCooldownMs}
                        onChange={(e) => setKeyCooldownMs(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                        Rotate on HTTP Statuses
                      </label>
                      <input
                        className="input-base mono text-[12.5px]"
                        value={keyRotateStatuses}
                        onChange={(e) => setKeyRotateStatuses(e.target.value)}
                        placeholder="429, 502, 503"
                      />
                    </div>
                  </div>
                )}
              </div>
            )}

            {authMode === 'aws_iam' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    IAM Credential Mode
                  </label>
                  <select
                    className="input-base mono text-[12.5px]"
                    value={awsIamMode}
                    onChange={(e) => setAwsIamMode(e.target.value as AwsIamMode)}
                  >
                    <option value="auto">auto</option>
                    <option value="env">env</option>
                    <option value="imds">imds (EC2)</option>
                    <option value="ecs">ecs (Task Role)</option>
                    <option value="web_identity">web_identity (IRSA / EKS)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    SigV4 Service
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={awsIamService}
                    onChange={(e) => setAwsIamService(e.target.value)}
                    placeholder="bedrock"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Assume Role ARN (optional)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={awsRoleArn}
                    onChange={(e) => setAwsRoleArn(e.target.value)}
                    placeholder="arn:aws:iam::123456789012:role/shunt-bedrock"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    External ID (optional)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={awsExternalId}
                    onChange={(e) => setAwsExternalId(e.target.value)}
                  />
                </div>
              </div>
            )}

            {authMode === 'gcp_iam' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    GCP IAM Mode
                  </label>
                  <select
                    className="input-base mono text-[12.5px]"
                    value={gcpIamMode}
                    onChange={(e) => setGcpIamMode(e.target.value as GcpIamMode)}
                  >
                    <option value="auto">auto</option>
                    <option value="metadata">metadata (GCE / GKE)</option>
                    <option value="service_account">service_account</option>
                    <option value="authorized_user">authorized_user</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Service Account Email (optional)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={gcpSaEmail}
                    onChange={(e) => setGcpSaEmail(e.target.value)}
                    placeholder="vertex@project.iam.gserviceaccount.com"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Credentials File (optional)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={gcpCredsFile}
                    onChange={(e) => setGcpCredsFile(e.target.value)}
                    placeholder="/var/run/secrets/gcp.json"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    OAuth Scopes
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={gcpScopes}
                    onChange={(e) => setGcpScopes(e.target.value)}
                  />
                </div>
              </div>
            )}

            {authMode === 'azure_ad' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Azure AD Mode
                  </label>
                  <select
                    className="input-base mono text-[12.5px]"
                    value={azureAdMode}
                    onChange={(e) => setAzureAdMode(e.target.value as AzureAdMode)}
                  >
                    <option value="auto">auto</option>
                    <option value="managed_identity">managed_identity</option>
                    <option value="client_credentials">client_credentials</option>
                    <option value="workload_identity">workload_identity</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Tenant ID
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={azureTenantId}
                    onChange={(e) => setAzureTenantId(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Client ID
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={azureClientId}
                    onChange={(e) => setAzureClientId(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Client Secret (or secret: / env:)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={azureClientSecret}
                    onChange={(e) => setAzureClientSecret(e.target.value)}
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Token Scope
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={azureScope}
                    onChange={(e) => setAzureScope(e.target.value)}
                  />
                </div>
              </div>
            )}

            {authMode === 'aws_sigv4' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Access Key Ref
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={awsAccessRef}
                    onChange={(e) => setAwsAccessRef(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Secret Key Ref
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={awsSecretRef}
                    onChange={(e) => setAwsSecretRef(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Session Token (optional)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={awsSessionToken}
                    onChange={(e) => setAwsSessionToken(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    AWS Service
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={sigv4Service}
                    onChange={(e) => setSigv4Service(e.target.value)}
                  />
                </div>
              </div>
            )}

            {authMode === 'client_passthrough' && (
              <p className="m-0 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                Forwards the caller’s upstream credential directly into {activePresetMeta.name}’s expected auth header.
              </p>
            )}

            {authMode === 'none' && (
              <p className="m-0 text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                No upstream auth header sent (for local Ollama, vLLM, or private VPC models).
              </p>
            )}
          </div>

          {/* Cloud & Dialect Specific Fields */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {(activePresetMeta.requiresRegion || dialect === 'bedrock') && (
              <div>
                <label className="block text-[12px] font-medium mb-1">AWS Region</label>
                <input
                  className="input-base mono text-[13px]"
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  placeholder="us-east-1"
                />
              </div>
            )}
            {(activePresetMeta.requiresApiVersion || dialect === 'azure_openai') && (
              <div>
                <label className="block text-[12px] font-medium mb-1">Azure API Version</label>
                <input
                  className="input-base mono text-[13px]"
                  value={apiVersion}
                  onChange={(e) => setApiVersion(e.target.value)}
                  placeholder="2024-10-21"
                />
              </div>
            )}
            {(activePresetMeta.supportsVertex || dialect === 'gemini' || dialect === 'anthropic') && (
              <>
                <div>
                  <label className="block text-[12px] font-medium mb-1">Vertex Project (optional)</label>
                  <input
                    className="input-base mono text-[13px]"
                    value={vertexProject}
                    onChange={(e) => setVertexProject(e.target.value)}
                    placeholder="my-gcp-project"
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium mb-1">Vertex Location (optional)</label>
                  <input
                    className="input-base mono text-[13px]"
                    value={vertexLocation}
                    onChange={(e) => setVertexLocation(e.target.value)}
                    placeholder="us-central1"
                  />
                </div>
              </>
            )}
          </div>

          {/* Drop Params & Options */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12px] font-medium mb-1">Cross-Provider drop_params</label>
              <select
                className="input-base text-[13px]"
                value={dropParamsMode}
                onChange={(e) => setDropParamsMode(e.target.value as 'true' | 'false' | 'list')}
              >
                <option value="true">Enabled (drop unsupported fields)</option>
                <option value="false">Disabled (pass all fields)</option>
                <option value="list">Custom field list…</option>
              </select>
            </div>
            {dropParamsMode === 'list' && (
              <div>
                <label className="block text-[12px] font-medium mb-1">Drop Fields (comma-separated)</label>
                <input
                  className="input-base mono text-[12.5px]"
                  value={dropParamsList}
                  onChange={(e) => setDropParamsList(e.target.value)}
                  placeholder="seed, logprobs"
                />
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <label className="flex items-center gap-2 text-[13px] cursor-pointer">
              <input
                type="checkbox"
                checked={includeStreamUsage}
                onChange={(e) => setIncludeStreamUsage(e.target.checked)}
              />
              <span>Inject stream usage metrics</span>
            </label>
            {!existingProvider && (
              <label className="flex items-center gap-2 text-[13px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={seedRule}
                  onChange={(e) => setSeedRule(e.target.checked)}
                />
                <span>
                  {activePresetMeta.defaultModelPattern ? (
                    <>
                      Auto-route <code className="mono">{activePresetMeta.defaultModelPattern}</code>
                    </>
                  ) : (
                    <>
                      Create starter model alias <code className="mono">{slug || 'provider'}</code>
                    </>
                  )}
                </span>
              </label>
            )}
          </div>

          {showUnlinkedUpstreamHint && (
            <div
              className="px-3 py-2 rounded-lg text-[12px]"
              style={{
                background: 'var(--warn-soft)',
                border: '1px solid var(--warn-border)',
                color: 'var(--warn)',
              }}
            >
              {defaultPatternAlreadyExists && seedRule
                ? `Pattern "${activePresetMeta.defaultModelPattern}" already exists in ai-model-router. Custom upstream "${cleanUpstreamPreview}" will remain unlinked in the UI until a Model Route targets it.`
                : `With starter routing unchecked, custom upstream "${cleanUpstreamPreview}" will remain unlinked in the UI until a Model Route targets it in Models & Routing.`}
            </div>
          )}

          {/* Advanced Dialect / Path Overrides / Params */}
          <div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setShowAdvanced((v) => !v)}
            >
              {showAdvanced ? 'Hide advanced adapter overrides' : 'Advanced paths, params & headers'}
            </button>
          </div>

          {showAdvanced && (
            <div className="card-subtle p-4 space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Organization Header (OpenAI)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Project Header (OpenAI)
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={project}
                    onChange={(e) => setProject(e.target.value)}
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Anthropic Version
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={anthropicVersion}
                    onChange={(e) => setAnthropicVersion(e.target.value)}
                    placeholder="2023-06-01"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Default Max Tokens
                  </label>
                  <input
                    type="number"
                    min={1}
                    className="input-base mono text-[12.5px]"
                    value={defaultMaxTokens}
                    onChange={(e) => setDefaultMaxTokens(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Chat Path Override
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={chatPath}
                    onChange={(e) => setChatPath(e.target.value)}
                    placeholder="/v1/chat/completions"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Embeddings Path Override
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={embeddingsPath}
                    onChange={(e) => setEmbeddingsPath(e.target.value)}
                    placeholder="/v1/embeddings"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    Responses Path Override
                  </label>
                  <input
                    className="input-base mono text-[12.5px]"
                    value={responsesPath}
                    onChange={(e) => setResponsesPath(e.target.value)}
                    placeholder="/v1/responses"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    default_params (JSON)
                  </label>
                  <textarea
                    className="input-base mono text-[12px] min-h-[72px]"
                    value={defaultParamsJson}
                    onChange={(e) => setDefaultParamsJson(e.target.value)}
                    placeholder='{"temperature": 0.2}'
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    override_params (JSON)
                  </label>
                  <textarea
                    className="input-base mono text-[12px] min-h-[72px]"
                    value={overrideParamsJson}
                    onChange={(e) => setOverrideParamsJson(e.target.value)}
                    placeholder='{}'
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] mb-1" style={{ color: 'var(--ink-muted)' }}>
                    extra_headers (JSON)
                  </label>
                  <textarea
                    className="input-base mono text-[12px] min-h-[72px]"
                    value={extraHeadersJson}
                    onChange={(e) => setExtraHeadersJson(e.target.value)}
                    placeholder='{"x-custom": "1"}'
                  />
                </div>
              </div>
            </div>
          )}

          <div
            className="flex justify-end gap-2.5 pt-3"
            style={{ borderTop: '1px solid var(--border-row)' }}
          >
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : existingProvider ? 'Save Provider' : 'Add Provider'}
            </button>
          </div>
        </form>
      )}
    </Drawer>
  );
}
