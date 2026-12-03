import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  FileSearch,
  Filter,
  Globe,
  Key,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react';
import {
  AdminAuditEntry,
  api,
  ApiProblemError,
  ApiTokenMeta,
  AuditChainVerification,
  Cluster,
  CreatedApiToken,
  formatRelativeTime,
  getX509Meta,
  MeResponse,
  OidcProviderRecord,
  Organization,
  Role,
  SecretDeliveryMode,
  SecretMeta,
  SecretScopeType,
  SecurityAuditEventRecord,
  SecurityAuditQueryParams,
  slugify,
  UserWithRoles,
} from '../lib/api';
import { ClusterHeaderContext, PageHeader } from '../components/PageHeader';
import {
  CopyButton,
  DotColor,
  Drawer,
  EmptyState,
  Modal,
  SearchField,
  SegmentedTabs,
  StatusIndicator,
  TagPill,
  useToast,
} from '../components/ui';
import { X509Badge } from '../components/studio/X509Badge';
import { ConfirmModal } from '../components/ai/AiShared';
import { pillarDotColor, shortId } from '../components/traces/traceFormat';

export type SecurityTab = 'security' | 'secrets' | 'users' | 'tokens' | 'oidc' | 'audit';

interface SecurityFilterState {
  pillar: '' | 'http' | 'ai' | 'mcp';
  severity: '' | 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  principalId: string;
  traceId: string;
  sessionId: string;
  scope: 'cluster' | 'org';
  timeWindow: 'all' | '15m' | '1h' | '24h' | '7d';
}

const DEFAULT_SECURITY_FILTERS: SecurityFilterState = {
  pillar: '',
  severity: '',
  category: '',
  principalId: '',
  traceId: '',
  sessionId: '',
  scope: 'cluster',
  timeWindow: 'all',
};

function severityDot(severity: string): DotColor {
  const s = severity.toLowerCase();
  if (s === 'critical' || s === 'high') return 'danger';
  if (s === 'medium' || s === 'warn') return 'warn';
  if (s === 'low' || s === 'info') return 'info';
  return 'neutral';
}

export function SecurityPage({
  org,
  cluster,
  me,
  headerCtx,
  initialTab,
  initialTraceId,
  deepLinkNonce,
  onConsumeDeepLink,
  onInspectTrace,
}: {
  org: Organization;
  cluster: Cluster;
  me: MeResponse;
  headerCtx: ClusterHeaderContext;
  initialTab?: SecurityTab;
  initialTraceId?: string;
  deepLinkNonce?: number;
  onConsumeDeepLink?: () => void;
  onInspectTrace?: (traceId: string, clusterId?: string) => void;
}) {
  const toast = useToast();
  const [tab, setTab] = useState<SecurityTab>(initialTab ?? 'secrets');
  const [search, setSearch] = useState('');

  const [secrets, setSecrets] = useState<SecretMeta[]>([]);
  const [secretsStatus, setSecretsStatus] = useState<{ forbidden: string | null; error: string | null }>({
    forbidden: null,
    error: null,
  });
  const [users, setUsers] = useState<UserWithRoles[]>([]);
  const [usersStatus, setUsersStatus] = useState<{ forbidden: string | null; error: string | null }>({
    forbidden: null,
    error: null,
  });
  const [tokens, setTokens] = useState<ApiTokenMeta[]>([]);
  const [tokensStatus, setTokensStatus] = useState<{ forbidden: string | null; error: string | null }>({
    forbidden: null,
    error: null,
  });
  const [oidc, setOidc] = useState<OidcProviderRecord[]>([]);
  const [oidcStatus, setOidcStatus] = useState<{ forbidden: string | null; error: string | null }>({
    forbidden: null,
    error: null,
  });

  // Admin Audit Log state + RBAC 403 handling + M5a cluster/org scope
  const [auditScope, setAuditScope] = useState<'cluster' | 'org'>('cluster');
  const [audit, setAudit] = useState<AdminAuditEntry[]>([]);
  const [auditForbidden, setAuditForbidden] = useState<string | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [deletingSecret, setDeletingSecret] = useState<SecretMeta | null>(null);
  const [busy, setBusy] = useState(false);
  const [secretFormError, setSecretFormError] = useState<string | null>(null);
  const [userFormError, setUserFormError] = useState<string | null>(null);
  const [tokenFormError, setTokenFormError] = useState<string | null>(null);
  const [oidcFormError, setOidcFormError] = useState<string | null>(null);
  const loadReqIdRef = useRef(0);

  // Security Events state + filters + cursor pagination
  const [secFilters, setSecFilters] = useState<SecurityFilterState>(DEFAULT_SECURITY_FILTERS);
  const [secLimit, setSecLimit] = useState<number>(50);
  const [secCursorHistory, setSecCursorHistory] = useState<(string | undefined)[]>([undefined]);
  const [secNextCursor, setSecNextCursor] = useState<string | null>(null);
  const [secEvents, setSecEvents] = useState<SecurityAuditEventRecord[]>([]);
  const [secLoading, setSecLoading] = useState(false);
  const [secForbidden, setSecForbidden] = useState<string | null>(null);
  const [secError, setSecError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityAuditEventRecord | null>(null);
  const secReqIdRef = useRef(0);

  // Secret Drawer
  const [secOpen, setSecOpen] = useState(false);
  const [rotating, setRotating] = useState<SecretMeta | null>(null);
  const [sSlug, setSSlug] = useState('');
  const [sDesc, setSDesc] = useState('');
  const [sScope, setSScope] = useState<SecretScopeType>('org');
  const [sMode, setSMode] = useState<SecretDeliveryMode>('vault');
  const [sVal, setSVal] = useState('');
  const [sEnv, setSEnv] = useState('');

  // User Modal
  const [userOpen, setUserOpen] = useState(false);
  const [uName, setUName] = useState('');
  const [uEmail, setUEmail] = useState('');
  const [uPass, setUPass] = useState('');
  const [uRole, setURole] = useState<Role>('cluster_operator');

  // API Token Modal
  const [tokOpen, setTokOpen] = useState(false);
  const [tName, setTName] = useState('');
  const [tRole, setTRole] = useState<Role>('cluster_operator');
  const [tDays, setTDays] = useState('90');
  const [createdToken, setCreatedToken] = useState<CreatedApiToken | null>(null);

  // OIDC Modal
  const [oidcOpen, setOidcOpen] = useState(false);
  const [oSlug, setOSlug] = useState('okta');
  const [oName, setOName] = useState('Okta SSO');
  const [oIssuer, setOIssuer] = useState('');
  const [oClientId, setOClientId] = useState('');
  const [oGroupClaim, setOGroupClaim] = useState('groups');

  const currentSecCursor = secCursorHistory[secCursorHistory.length - 1];
  const isFirstSecPage = secCursorHistory.length === 1;

  // Consume deep-link to Security Events (e.g., from TraceWaterfallDrawer)
  useEffect(() => {
    if (!deepLinkNonce) return;
    if (initialTab) setTab(initialTab);
    if (initialTraceId) {
      setTab('security');
      setSecCursorHistory([undefined]);
      setSecFilters((prev) => ({ ...prev, traceId: initialTraceId }));
    }
    onConsumeDeepLink?.();
  }, [deepLinkNonce, initialTab, initialTraceId, onConsumeDeepLink]);

  const loadAll = useCallback(async () => {
    const reqId = ++loadReqIdRef.current;
    const [sRes, uRes, tRes, oRes] = await Promise.allSettled([
      api.listSecrets(org.slug),
      api.listUsers(org.slug),
      api.listApiTokens(org.slug),
      api.listOidcProviders(org.slug),
    ]);
    if (reqId !== loadReqIdRef.current) return;

    const toStatus = (reason: unknown) => {
      if (reason instanceof ApiProblemError && reason.status === 403) {
        return { forbidden: reason.message, error: null };
      }
      return {
        forbidden: null,
        error: reason instanceof ApiProblemError ? reason.message : String(reason),
      };
    };

    if (sRes.status === 'fulfilled') {
      setSecrets(sRes.value);
      setSecretsStatus({ forbidden: null, error: null });
    } else {
      setSecrets([]);
      setSecretsStatus(toStatus(sRes.reason));
    }

    if (uRes.status === 'fulfilled') {
      setUsers(uRes.value);
      setUsersStatus({ forbidden: null, error: null });
    } else {
      setUsers([]);
      setUsersStatus(toStatus(uRes.reason));
    }

    if (tRes.status === 'fulfilled') {
      setTokens(tRes.value);
      setTokensStatus({ forbidden: null, error: null });
    } else {
      setTokens([]);
      setTokensStatus(toStatus(tRes.reason));
    }

    if (oRes.status === 'fulfilled') {
      setOidc(oRes.value);
      setOidcStatus({ forbidden: null, error: null });
    } else {
      setOidc([]);
      setOidcStatus(toStatus(oRes.reason));
    }

    setAuditForbidden(null);
    setAuditError(null);
    setVerification(null);
    try {
      const a = await api.listAdminAudit({
        limit: 100,
        ...(auditScope === 'cluster' ? { cluster: cluster.slug } : { org: org.slug }),
      });
      if (reqId !== loadReqIdRef.current) return;
      setAudit(a);
    } catch (err) {
      if (reqId !== loadReqIdRef.current) return;
      setAudit([]);
      if (err instanceof ApiProblemError && err.status === 403) {
        setAuditForbidden(err.message);
      } else {
        setAuditError(err instanceof Error ? err.message : String(err));
      }
    }
  }, [org.slug, cluster.slug, auditScope]);

  const loadSecurityEvents = useCallback(async () => {
    const reqId = ++secReqIdRef.current;
    setSecLoading(true);
    setSecForbidden(null);
    setSecError(null);
    try {
      const params: SecurityAuditQueryParams = {
        limit: secLimit,
        cursor: currentSecCursor,
      };
      if (secFilters.scope === 'cluster') {
        params.cluster = cluster.slug;
      } else {
        params.org = org.slug;
      }
      if (secFilters.pillar) params.pillar = secFilters.pillar;
      if (secFilters.severity) params.severity = secFilters.severity;
      if (secFilters.category.trim()) params.category = secFilters.category.trim();
      if (secFilters.principalId.trim()) params.principal_id = secFilters.principalId.trim();
      if (secFilters.traceId.trim()) params.trace_id = secFilters.traceId.trim();
      if (secFilters.sessionId.trim()) params.session_id = secFilters.sessionId.trim();
      if (search.trim()) params.search = search.trim();
      if (secFilters.timeWindow !== 'all') {
        const now = Math.floor(Date.now() / 1000);
        const delta =
          secFilters.timeWindow === '15m'
            ? 900
            : secFilters.timeWindow === '1h'
              ? 3600
              : secFilters.timeWindow === '24h'
                ? 86400
                : 7 * 86400;
        params.from = now - delta;
      }
      const page = await api.listSecurityAudit(params);
      if (reqId !== secReqIdRef.current) return;
      setSecEvents(page.items);
      setSecNextCursor(page.next_cursor ?? null);
    } catch (err) {
      if (reqId !== secReqIdRef.current) return;
      setSecEvents([]);
      setSecNextCursor(null);
      if (err instanceof ApiProblemError && err.status === 403) {
        setSecForbidden(err.message);
      } else {
        setSecError(err instanceof ApiProblemError ? err.message : String(err));
      }
    } finally {
      if (reqId === secReqIdRef.current) {
        setSecLoading(false);
      }
    }
  }, [org.slug, cluster.slug, secFilters, secLimit, currentSecCursor, search]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    void loadSecurityEvents();
  }, [loadSecurityEvents]);

  // Reset security cursor & verification on org/cluster switch
  const prevClusterSlugRef = useRef(cluster.slug);
  useEffect(() => {
    if (prevClusterSlugRef.current !== cluster.slug) {
      prevClusterSlugRef.current = cluster.slug;
      setSecCursorHistory([undefined]);
      setSelectedEvent(null);
      setVerification(null);
    }
  }, [cluster.slug]);

  const updateSecFilter = <K extends keyof SecurityFilterState>(
    key: K,
    val: SecurityFilterState[K]
  ) => {
    setSecCursorHistory([undefined]);
    setSecFilters((prev) => ({ ...prev, [key]: val }));
  };

  const secActiveFilterCount = useMemo(() => {
    let n = 0;
    if (secFilters.pillar) n++;
    if (secFilters.severity) n++;
    if (secFilters.category.trim()) n++;
    if (secFilters.principalId.trim()) n++;
    if (secFilters.traceId.trim()) n++;
    if (secFilters.sessionId.trim()) n++;
    if (secFilters.timeWindow !== 'all') n++;
    if (secFilters.scope === 'org') n++;
    return n;
  }, [secFilters]);

  const handleSaveSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    const slug = rotating ? rotating.slug : slugify(sSlug);
    if (!slug) {
      setSecretFormError('Secret slug is required.');
      return;
    }
    if (sMode === 'vault' && !sVal.trim()) {
      setSecretFormError('Secret value is required.');
      return;
    }
    if (sMode === 'env_ref' && !sEnv.trim()) {
      setSecretFormError('Environment variable name is required.');
      return;
    }
    setSecretFormError(null);
    setBusy(true);
    try {
      await api.upsertSecret(
        org.slug,
        slug,
        {
          description: sDesc.trim(),
          scope_type: sScope,
          scope_id: sScope === 'cluster' ? cluster.id : org.id,
          delivery_mode: sMode,
          value: sMode === 'vault' ? sVal : undefined,
          env_var_name: sMode === 'env_ref' ? sEnv.trim() : undefined,
        },
        rotating?.etag
      );
      toast.push(rotating ? `Rotated secret "${slug}"` : `Stored secret "${slug}"`);
      setSecOpen(false);
      void loadAll();
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setSecretFormError(msg);
      toast.push(msg, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDeleteSecret = async () => {
    if (!deletingSecret) return;
    setBusy(true);
    try {
      await api.deleteSecret(org.slug, deletingSecret.slug);
      toast.push(`Deleted secret "${deletingSecret.slug}"`);
      setDeletingSecret(null);
      void loadAll();
    } catch (err) {
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
      setDeletingSecret(null);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uName.trim()) {
      setUserFormError('Full name is required.');
      return;
    }
    if (!uEmail.trim() || !uEmail.includes('@')) {
      setUserFormError('Enter a valid email address.');
      return;
    }
    if (uPass.length < 8) {
      setUserFormError('Password must be at least 8 characters.');
      return;
    }
    setUserFormError(null);
    setBusy(true);
    try {
      await api.createUser(org.slug, {
        email: uEmail.trim(),
        display_name: uName.trim(),
        password: uPass,
        role: uRole,
      });
      toast.push(`Created user ${uEmail.trim()}`);
      setUserOpen(false);
      setUName('');
      setUEmail('');
      setUPass('');
      void loadAll();
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setUserFormError(msg);
      toast.push(msg, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tName.trim()) {
      setTokenFormError('Token name is required.');
      return;
    }
    setTokenFormError(null);
    setBusy(true);
    try {
      const res = await api.createApiToken(org.slug, {
        name: tName.trim(),
        role: tRole,
        expires_in_days: Number(tDays) > 0 ? Number(tDays) : null,
      });
      setCreatedToken(res);
      toast.push('Service API token minted');
      void loadAll();
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setTokenFormError(msg);
      toast.push(msg, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveOidc = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanSlug = slugify(oSlug);
    if (!cleanSlug) {
      setOidcFormError('Provider slug is required.');
      return;
    }
    if (!oName.trim()) {
      setOidcFormError('Display name is required.');
      return;
    }
    if (!oIssuer.trim()) {
      setOidcFormError('Issuer discovery URL is required.');
      return;
    }
    if (!oClientId.trim()) {
      setOidcFormError('Client ID is required.');
      return;
    }
    setOidcFormError(null);
    setBusy(true);
    try {
      await api.upsertOidcProvider(org.slug, cleanSlug, {
        display_name: oName.trim(),
        issuer_url: oIssuer.trim(),
        client_id: oClientId.trim(),
        group_claim: oGroupClaim.trim() || 'groups',
        enabled: true,
      });
      toast.push(`Saved OIDC provider "${oName}"`);
      setOidcOpen(false);
      void loadAll();
    } catch (err) {
      const msg = err instanceof ApiProblemError ? err.message : String(err);
      setOidcFormError(msg);
      toast.push(msg, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyAudit = async () => {
    setVerifying(true);
    try {
      const res = await api.verifyAdminAudit();
      setVerification(res);
      toast.push(
        res.valid ? `Hash chain verified (${res.checked_entries} rows)` : 'Tamper detected!',
        res.valid ? 'success' : 'error'
      );
    } catch (err) {
      if (err instanceof ApiProblemError && err.status === 403) {
        setAuditForbidden(err.message);
      }
      toast.push(err instanceof ApiProblemError ? err.message : String(err), 'error');
    } finally {
      setVerifying(false);
    }
  };

  const primaryAction =
    tab === 'security' ? (
      <button
        type="button"
        className="btn h-8"
        onClick={() => void loadSecurityEvents()}
        disabled={secLoading}
      >
        <RefreshCw size={13} className={secLoading ? 'animate-spin' : ''} />
        <span>Refresh</span>
      </button>
    ) : tab === 'secrets' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => {
          setSecretFormError(null);
          setRotating(null);
          setSSlug('');
          setSDesc('');
          setSScope('org');
          setSMode('vault');
          setSVal('');
          setSEnv('');
          setSecOpen(true);
        }}
      >
        <Plus size={14} />
        <span>Add secret</span>
      </button>
    ) : tab === 'users' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => {
          setUserFormError(null);
          setUserOpen(true);
        }}
      >
        <UserPlus size={14} />
        <span>Add user</span>
      </button>
    ) : tab === 'tokens' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => {
          setTokenFormError(null);
          setCreatedToken(null);
          setTName('');
          setTokOpen(true);
        }}
      >
        <Plus size={14} />
        <span>New token</span>
      </button>
    ) : tab === 'oidc' ? (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={() => {
          setOidcFormError(null);
          setOidcOpen(true);
        }}
      >
        <Plus size={14} />
        <span>Add SSO</span>
      </button>
    ) : (
      <button
        type="button"
        className="btn btn-primary h-8"
        onClick={handleVerifyAudit}
        disabled={verifying || Boolean(auditForbidden)}
      >
        <ShieldCheck size={14} />
        <span>{verifying ? 'Verifying…' : 'Verify chain'}</span>
      </button>
    );

  const q = search.trim().toLowerCase();
  const currentRole = me.bindings[0]?.role ?? 'member';
  const filteredSecrets = secrets.filter(
    (s) => !q || s.slug.toLowerCase().includes(q) || s.description.toLowerCase().includes(q)
  );
  const filteredUsers = users.filter(
    (u) =>
      !q ||
      u.user.display_name.toLowerCase().includes(q) ||
      u.user.email.toLowerCase().includes(q)
  );
  const filteredTokens = tokens.filter(
    (t) =>
      !q ||
      t.name.toLowerCase().includes(q) ||
      t.prefix.toLowerCase().includes(q) ||
      t.role.toLowerCase().includes(q)
  );
  const filteredOidc = oidc.filter(
    (p) =>
      !q ||
      p.slug.toLowerCase().includes(q) ||
      p.display_name.toLowerCase().includes(q) ||
      p.issuer_url.toLowerCase().includes(q)
  );
  const filteredAudit = audit.filter(
    (a) =>
      !q ||
      a.action.toLowerCase().includes(q) ||
      a.resource_id.toLowerCase().includes(q) ||
      a.actor_id.toLowerCase().includes(q)
  );

  return (
    <div>
      <PageHeader
        title="Security"
        ctx={headerCtx}
        primaryAction={primaryAction}
        controlsLeft={
          <SegmentedTabs
            value={tab}
            onChange={setTab}
            items={[
              {
                id: 'secrets',
                label: 'Secrets Vault',
                count: secretsStatus.forbidden || secretsStatus.error ? undefined : secrets.length,
              },
              {
                id: 'security',
                label: 'Security Events',
                count: secForbidden || secError ? undefined : secEvents.length,
              },
              {
                id: 'users',
                label: 'Team',
                count: usersStatus.forbidden || usersStatus.error ? undefined : users.length,
              },
              {
                id: 'tokens',
                label: 'API Tokens',
                count: tokensStatus.forbidden || tokensStatus.error ? undefined : tokens.length,
              },
              {
                id: 'oidc',
                label: 'SSO',
                count: oidcStatus.forbidden || oidcStatus.error ? undefined : oidc.length,
              },
              {
                id: 'audit',
                label: 'Audit Log',
                count: auditForbidden || auditError ? undefined : audit.length,
              },
            ]}
          />
        }
        controlsRight={
          <SearchField
            value={search}
            onChange={(v) => {
              setSearch(v);
              if (tab === 'security') setSecCursorHistory([undefined]);
            }}
            placeholder={tab === 'security' ? 'Search detail, reason, actor…' : 'Filter'}
          />
        }
      />

      {/* SECURITY EVENTS (RFC 0027) */}
      {tab === 'security' && (
        <div>
          {/* Filter Bar */}
          <div
            className="px-4 sm:px-6 py-3 space-y-2.5"
            style={{
              background: 'var(--surface-subtle)',
              borderBottom: '1px solid var(--border-row)',
            }}
          >
            <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
              <div className="flex items-center gap-1.5 mr-1" style={{ color: 'var(--ink-muted)' }}>
                <Filter size={13} />
                <span className="font-medium">Filters</span>
              </div>

              <select
                aria-label="Security pillar filter"
                className="input-base w-auto py-1 text-[12.5px]"
                value={secFilters.pillar}
                onChange={(e) =>
                  updateSecFilter('pillar', e.target.value as SecurityFilterState['pillar'])
                }
              >
                <option value="">Pillar: All</option>
                <option value="http">HTTP</option>
                <option value="ai">AI</option>
                <option value="mcp">MCP</option>
              </select>

              <select
                aria-label="Security severity filter"
                className="input-base w-auto py-1 text-[12.5px]"
                value={secFilters.severity}
                onChange={(e) =>
                  updateSecFilter('severity', e.target.value as SecurityFilterState['severity'])
                }
              >
                <option value="">Severity: All</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>

              <select
                aria-label="Security scope filter"
                className="input-base w-auto py-1 text-[12.5px]"
                value={secFilters.scope}
                onChange={(e) =>
                  updateSecFilter('scope', e.target.value as SecurityFilterState['scope'])
                }
              >
                <option value="cluster">Cluster: {cluster.slug}</option>
                <option value="org">Org: All accessible clusters</option>
              </select>

              <select
                aria-label="Security time window"
                className="input-base w-auto py-1 text-[12.5px]"
                value={secFilters.timeWindow}
                onChange={(e) =>
                  updateSecFilter(
                    'timeWindow',
                    e.target.value as SecurityFilterState['timeWindow']
                  )
                }
              >
                <option value="all">Window: All time</option>
                <option value="15m">Last 15m</option>
                <option value="1h">Last 1h</option>
                <option value="24h">Last 24h</option>
                <option value="7d">Last 7d</option>
              </select>

              {secActiveFilterCount > 0 && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setSecCursorHistory([undefined]);
                    setSecFilters(DEFAULT_SECURITY_FILTERS);
                  }}
                >
                  <RotateCw size={12} />
                  <span>Clear ({secActiveFilterCount})</span>
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
              <input
                className="input-base mono py-1 text-[12px]"
                placeholder="category (e.g. guardrail, mcp_guardrail)"
                value={secFilters.category}
                onChange={(e) => updateSecFilter('category', e.target.value)}
              />
              <input
                className="input-base mono py-1 text-[12px]"
                placeholder="principal_id"
                value={secFilters.principalId}
                onChange={(e) => updateSecFilter('principalId', e.target.value)}
              />
              <input
                className="input-base mono py-1 text-[12px]"
                placeholder="trace_id"
                value={secFilters.traceId}
                onChange={(e) => updateSecFilter('traceId', e.target.value)}
              />
              <input
                className="input-base mono py-1 text-[12px]"
                placeholder="session_id"
                value={secFilters.sessionId}
                onChange={(e) => updateSecFilter('sessionId', e.target.value)}
              />
            </div>
          </div>

          {secForbidden ? (
            <EmptyState
              icon={<Lock size={17} />}
              title="AuditRead permission required (403 Forbidden)"
              description={`Your current role (${currentRole}) does not grant Permission::AuditRead to query security audit events. ${secForbidden}`}
            />
          ) : secError ? (
            <div
              className="px-6 py-4 text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                borderBottom: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              Failed to load security audit events: {secError}
            </div>
          ) : secEvents.length === 0 && !secLoading ? (
            <EmptyState
              icon={<ShieldAlert size={17} />}
              title="No security events recorded"
              description="Guardrail blocks/redactions, MCP policy denials, kill-switches, and loop-breaker detections ingested via /ingest/v1/audit appear here."
            />
          ) : (
            <>
              <div className="divide-y divide-[var(--border-row)]">
                {secEvents.map((ev) => (
                  <div
                    key={ev.id}
                    className="row-item row-item-clickable flex-wrap"
                    onClick={() => setSelectedEvent(ev)}
                  >
                    <div className="flex flex-wrap items-center gap-2.5 min-w-0 flex-1">
                      <TagPill dot={severityDot(ev.severity)} mono>
                        {ev.severity}
                      </TagPill>
                      <TagPill dot={pillarDotColor(ev.pillar)} mono>
                        {ev.pillar.toUpperCase()}
                      </TagPill>
                      <TagPill mono>{ev.category}</TagPill>
                      <TagPill dot="brand" mono>
                        {ev.action}
                      </TagPill>
                      <span className="text-[13px] truncate max-w-md">{ev.detail}</span>
                      {ev.redactions_applied > 0 && (
                        <TagPill dot="warn" mono>
                          {ev.redactions_applied} redaction{ev.redactions_applied === 1 ? '' : 's'}
                        </TagPill>
                      )}
                    </div>

                    <div className="flex items-center gap-2.5 shrink-0 text-[12px]">
                      {ev.principal_id && (
                        <span className="hidden md:inline mono truncate max-w-[140px]" style={{ color: 'var(--ink-muted)' }}>
                          {ev.principal_id}
                        </span>
                      )}
                      {ev.trace_id && onInspectTrace && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          title={`Open trace ${ev.trace_id} in Trace Explorer`}
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectTrace(ev.trace_id!, ev.cluster_id);
                          }}
                        >
                          <Activity size={12} />
                          <span className="mono">Trace {shortId(ev.trace_id, 8)}</span>
                        </button>
                      )}
                      <span className="tabular w-16 text-right" style={{ color: 'var(--ink-muted)' }}>
                        {formatRelativeTime(ev.ts)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>

              {(secEvents.length > 0 || !isFirstSecPage) && (
                <div
                  className="px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-[12.5px]"
                  style={{ borderTop: '1px solid var(--border-row)' }}
                >
                  <div className="flex items-center gap-2" style={{ color: 'var(--ink-muted)' }}>
                    <span>Page {secCursorHistory.length}</span>
                    <span>·</span>
                    <label className="inline-flex items-center gap-1.5">
                      <span>Rows:</span>
                      <select
                        aria-label="Security events page size"
                        className="input-base w-auto py-0.5 text-[12px]"
                        value={secLimit}
                        onChange={(e) => {
                          setSecCursorHistory([undefined]);
                          setSecLimit(Number(e.target.value));
                        }}
                      >
                        <option value={25}>25</option>
                        <option value={50}>50</option>
                        <option value={100}>100</option>
                      </select>
                    </label>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isFirstSecPage || secLoading}
                      onClick={() =>
                        setSecCursorHistory((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev))
                      }
                    >
                      <ChevronLeft size={13} />
                      <span>Previous</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!secNextCursor || secLoading}
                      onClick={() => {
                        if (secNextCursor) setSecCursorHistory((prev) => [...prev, secNextCursor]);
                      }}
                    >
                      <span>Next</span>
                      <ChevronRight size={13} />
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* SECRETS */}
      {tab === 'secrets' && (
        <div>
          {secretsStatus.forbidden ? (
            <EmptyState
              icon={<Lock size={17} />}
              title="SecretsRead permission required (403 Forbidden)"
              description={`Your current role (${currentRole}) does not grant permission to list Vault secrets. ${secretsStatus.forbidden}`}
            />
          ) : secretsStatus.error ? (
            <div
              role="alert"
              className="px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                borderBottom: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              <span>Failed to load secrets: {secretsStatus.error}</span>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
                Retry
              </button>
            </div>
          ) : filteredSecrets.length === 0 ? (
            <EmptyState
              icon={<KeyRound size={17} />}
              title={secrets.length > 0 ? 'No matching secrets' : 'No secrets stored yet'}
              description={
                secrets.length > 0
                  ? 'Clear your search filter to view all stored secrets.'
                  : 'Secrets added during AI Provider or MCP Server setup automatically appear here, encrypted at rest with AES-256-GCM.'
              }
              action={
                secrets.length > 0 ? (
                  <button type="button" className="btn btn-sm" onClick={() => setSearch('')}>
                    Clear filter
                  </button>
                ) : undefined
              }
            />
          ) : (
            filteredSecrets.map((s) => {
                const ref =
                  s.delivery_mode === 'env_ref' && s.env_var_name
                    ? `env:${s.env_var_name}`
                    : `secret:${s.slug}`;
                const x509 = getX509Meta(s);
                return (
                  <div key={s.id} className="row-item flex-wrap">
                    <div className="flex flex-wrap items-center gap-3 min-w-0">
                      <div className="icon-tile">
                        <Lock size={14} />
                      </div>
                      <span className="mono text-[13.5px] font-semibold shrink-0">{s.slug}</span>
                      <TagPill mono dot={s.delivery_mode === 'vault' ? 'brand' : 'ok'}>
                        {ref}
                      </TagPill>
                      {x509 && <X509Badge x509={x509} />}
                      {s.description && (
                        <span className="hidden lg:inline text-[12.5px] truncate" style={{ color: 'var(--ink-muted)' }}>
                          {s.description}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2.5 shrink-0">
                      <span className="mono text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                        v{s.key_version}
                      </span>
                      <CopyButton text={ref} label="" />
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setSecretFormError(null);
                          setRotating(s);
                          setSSlug(s.slug);
                          setSDesc(s.description);
                          setSScope(s.scope_type);
                          setSMode(s.delivery_mode);
                          setSVal('');
                          setSEnv(s.env_var_name || '');
                          setSecOpen(true);
                        }}
                      >
                        <RotateCw size={12} />
                        <span>Rotate</span>
                      </button>
                      <button
                        type="button"
                        className="btn-ghost p-1.5"
                        style={{ color: 'var(--ink-muted)' }}
                        aria-label={`Delete secret ${s.slug}`}
                        onClick={() => setDeletingSecret(s)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                );
              })
          )}
        </div>
      )}

      {/* TEAM & RBAC */}
      {tab === 'users' && (
        <div>
          {usersStatus.forbidden ? (
            <EmptyState
              icon={<Lock size={17} />}
              title="OrgRead permission required (403 Forbidden)"
              description={`Your current role (${currentRole}) does not grant permission to list organization members. ${usersStatus.forbidden}`}
            />
          ) : usersStatus.error ? (
            <div
              role="alert"
              className="px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                borderBottom: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              <span>Failed to load team members: {usersStatus.error}</span>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
                Retry
              </button>
            </div>
          ) : filteredUsers.length === 0 ? (
            <EmptyState
              icon={<Users size={17} />}
              title={users.length > 0 ? 'No matching team members' : 'No team members yet'}
              description={
                users.length > 0
                  ? 'Clear your search filter to view all members.'
                  : 'Add team members and assign RBAC roles across the organization or specific clusters.'
              }
              action={
                users.length > 0 ? (
                  <button type="button" className="btn btn-sm" onClick={() => setSearch('')}>
                    Clear filter
                  </button>
                ) : undefined
              }
            />
          ) : (
            filteredUsers.map((u) => (
              <div key={u.user.id} className="row-item flex-wrap">
                <div className="flex flex-wrap items-center gap-3 min-w-0">
                  <div className="icon-tile">
                    <Users size={14} />
                  </div>
                  <span className="text-[14px] font-medium truncate">{u.user.display_name}</span>
                  <span className="mono text-[12.5px] truncate" style={{ color: 'var(--ink-muted)' }}>
                    {u.user.email}
                  </span>
                  {u.bindings.map((b) => (
                    <TagPill key={b.id} dot="brand" mono>
                      {b.role}
                    </TagPill>
                  ))}
                </div>
                <span className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                  {formatRelativeTime(u.user.created_at)}
                </span>
              </div>
            ))
          )}
        </div>
      )}

      {/* API TOKENS */}
      {tab === 'tokens' && (
        <div>
          {tokensStatus.forbidden ? (
            <EmptyState
              icon={<Lock size={17} />}
              title="TokenRead permission required (403 Forbidden)"
              description={`Your current role (${currentRole}) does not grant permission to list service API tokens. ${tokensStatus.forbidden}`}
            />
          ) : tokensStatus.error ? (
            <div
              role="alert"
              className="px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                borderBottom: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              <span>Failed to load API tokens: {tokensStatus.error}</span>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
                Retry
              </button>
            </div>
          ) : filteredTokens.length === 0 ? (
            <EmptyState
              icon={<Key size={17} />}
              title={tokens.length > 0 ? 'No matching API tokens' : 'No service API tokens'}
              description={
                tokens.length > 0
                  ? 'Clear your search filter to view all service tokens.'
                  : 'Mint scoped bearer tokens (shunt_ct_…) for CI/CD pipelines and Terraform automation.'
              }
              action={
                tokens.length > 0 ? (
                  <button type="button" className="btn btn-sm" onClick={() => setSearch('')}>
                    Clear filter
                  </button>
                ) : undefined
              }
            />
          ) : (
            filteredTokens.map((t) => (
              <div key={t.id} className="row-item flex-wrap">
                <div className="flex flex-wrap items-center gap-3 min-w-0">
                  <div className="icon-tile">
                    <Key size={14} />
                  </div>
                  <span className="text-[14px] font-medium">{t.name}</span>
                  <TagPill mono>{t.prefix}</TagPill>
                  <TagPill dot="brand" mono>
                    {t.role}
                  </TagPill>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <StatusIndicator
                    tone={t.revoked_at ? 'danger' : 'ok'}
                    label={t.revoked_at ? 'Revoked' : 'Active'}
                  />
                  {!t.revoked_at && (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={async () => {
                        try {
                          await api.revokeApiToken(org.slug, t.id);
                          toast.push('API token revoked');
                          void loadAll();
                        } catch (err) {
                          toast.push(
                            err instanceof ApiProblemError ? err.message : String(err),
                            'error'
                          );
                        }
                      }}
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* OIDC / SSO */}
      {tab === 'oidc' && (
        <div>
          {oidcStatus.forbidden ? (
            <EmptyState
              icon={<Lock size={17} />}
              title="SSO permission required (403 Forbidden)"
              description={`Your current role (${currentRole}) does not grant permission to view OIDC providers. ${oidcStatus.forbidden}`}
            />
          ) : oidcStatus.error ? (
            <div
              role="alert"
              className="px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                borderBottom: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              <span>Failed to load OIDC providers: {oidcStatus.error}</span>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
                Retry
              </button>
            </div>
          ) : filteredOidc.length === 0 ? (
            <EmptyState
              icon={<Globe size={17} />}
              title={oidc.length > 0 ? 'No matching SSO providers' : 'No SSO providers configured'}
              description={
                oidc.length > 0
                  ? 'Clear your search filter to view all SSO providers.'
                  : 'Connect Okta, Google Workspace, Entra ID, GitHub, or Keycloak using OIDC Authorization Code + PKCE.'
              }
              action={
                oidc.length > 0 ? (
                  <button type="button" className="btn btn-sm" onClick={() => setSearch('')}>
                    Clear filter
                  </button>
                ) : undefined
              }
            />
          ) : (
            filteredOidc.map((p) => (
              <div key={p.id} className="row-item flex-wrap">
                <div className="flex flex-wrap items-center gap-3 min-w-0">
                  <div className="icon-tile">
                    <Globe size={14} />
                  </div>
                  <span className="text-[14px] font-medium">{p.display_name}</span>
                  <span className="mono text-[12px] truncate" style={{ color: 'var(--ink-muted)' }}>
                    {p.issuer_url}
                  </span>
                </div>
                <button
                  type="button"
                  className="btn-ghost p-1.5"
                  style={{ color: 'var(--ink-muted)' }}
                  aria-label={`Delete ${p.display_name}`}
                  onClick={async () => {
                    try {
                      await api.deleteOidcProvider(org.slug, p.slug);
                      toast.push(`Deleted ${p.slug}`);
                      void loadAll();
                    } catch (err) {
                      toast.push(
                        err instanceof ApiProblemError ? err.message : String(err),
                        'error'
                      );
                    }
                  }}
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ))
          )}
        </div>
      )}

      {/* AUDIT LOG */}
      {tab === 'audit' && (
        <div>
          <div
            className="px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12.5px]"
            style={{
              background: 'var(--surface-subtle)',
              borderBottom: '1px solid var(--border-row)',
            }}
          >
            <div className="flex items-center gap-2">
              <span className="font-medium" style={{ color: 'var(--ink-muted)' }}>
                Scope:
              </span>
              <select
                aria-label="Admin audit scope filter"
                className="input-base w-auto py-1 text-[12.5px]"
                value={auditScope}
                onChange={(e) => {
                  setVerification(null);
                  setAuditScope(e.target.value as 'cluster' | 'org');
                }}
              >
                <option value="cluster">Cluster: {cluster.slug}</option>
                <option value="org">Org: All accessible clusters</option>
              </select>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
              <RefreshCw size={12} />
              <span>Refresh</span>
            </button>
          </div>

          {verification && (
            <div
              className="px-6 py-3 flex flex-wrap items-center gap-2 text-[13px]"
              style={{
                background: verification.valid ? 'var(--ok-soft)' : 'var(--danger-soft)',
                borderBottom: '1px solid var(--border-row)',
                color: verification.valid ? 'var(--ok)' : 'var(--danger)',
              }}
            >
              <ShieldCheck size={15} className="shrink-0" />
              <span>
                {verification.valid
                  ? `Cryptographic hash chain verified across ${verification.checked_entries} entries.`
                  : `Tampering detected at seq #${verification.first_tampered_seq ?? '?'}`}
              </span>
              {verification.message && (
                <span className="mono text-[12px] opacity-90">— {verification.message}</span>
              )}
            </div>
          )}

          {auditForbidden ? (
            <EmptyState
              icon={<Lock size={17} />}
              title="AuditRead permission required (403 Forbidden)"
              description={`Your current role (${currentRole}) does not grant Permission::AuditRead to view or verify the admin audit hash chain. ${auditForbidden}`}
            />
          ) : auditError ? (
            <div
              role="alert"
              className="px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-[13px]"
              style={{
                background: 'var(--danger-soft)',
                borderBottom: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              <span>Failed to load admin audit log: {auditError}</span>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll()}>
                Retry
              </button>
            </div>
          ) : filteredAudit.length === 0 ? (
            <EmptyState
              icon={<FileSearch size={17} />}
              title={audit.length > 0 ? 'No matching audit entries' : 'No admin audit entries yet'}
              description={
                audit.length > 0
                  ? 'Clear your search filter to view all audit entries.'
                  : 'Every control-plane mutation is recorded in an immutable SHA-256 hash-chained log.'
              }
              action={
                audit.length > 0 ? (
                  <button type="button" className="btn btn-sm" onClick={() => setSearch('')}>
                    Clear filter
                  </button>
                ) : undefined
              }
            />
          ) : (
            filteredAudit.map((a) => (
                <div key={a.seq} className="row-item flex-wrap">
                  <div className="flex flex-wrap items-center gap-3 min-w-0">
                    <div className="icon-tile">
                      <FileSearch size={14} />
                    </div>
                    <span className="mono text-[12px] w-10 shrink-0 tabular" style={{ color: 'var(--ink-muted)' }}>
                      #{a.seq}
                    </span>
                    <span className="text-[13.5px] font-medium truncate">
                      {a.resource_type}/{a.resource_id}
                    </span>
                    <TagPill dot="brand" mono>
                      {a.action}
                    </TagPill>
                  </div>
                  <div className="flex items-center gap-4 shrink-0 text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                    <span className="hidden md:inline truncate max-w-[160px]">{a.actor_id}</span>
                    <span className="hidden xl:inline mono">{a.entry_hash.slice(0, 12)}…</span>
                    <span className="tabular w-16 text-right">{formatRelativeTime(a.ts)}</span>
                  </div>
                </div>
              ))
          )}
        </div>
      )}

      {/* SECURITY EVENT INSPECTION DRAWER */}
      <Drawer
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title={
          selectedEvent
            ? `${selectedEvent.category} · ${selectedEvent.action}`
            : 'Security Event'
        }
        subtitle={
          selectedEvent
            ? `${selectedEvent.ts} · node ${selectedEvent.node_id} · source ${selectedEvent.source}`
            : undefined
        }
        widthClass="max-w-2xl"
      >
        {selectedEvent && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <TagPill dot={severityDot(selectedEvent.severity)} mono>
                {selectedEvent.severity}
              </TagPill>
              <TagPill dot={pillarDotColor(selectedEvent.pillar)} mono>
                {selectedEvent.pillar.toUpperCase()}
              </TagPill>
              <TagPill mono>status {selectedEvent.status_code}</TagPill>
              {selectedEvent.reason_code && (
                <TagPill dot="warn" mono>
                  reason:{selectedEvent.reason_code}
                </TagPill>
              )}
              {selectedEvent.redactions_applied > 0 && (
                <TagPill dot="warn" mono>
                  {selectedEvent.redactions_applied} redactions applied
                </TagPill>
              )}
            </div>

            <div className="card-subtle p-3.5 text-[13px]">{selectedEvent.detail}</div>

            {selectedEvent.trace_id && onInspectTrace && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    const tid = selectedEvent.trace_id!;
                    const cid = selectedEvent.cluster_id;
                    setSelectedEvent(null);
                    onInspectTrace(tid, cid);
                  }}
                >
                  <Activity size={13} />
                  <span>Open in Trace Explorer</span>
                </button>
                <CopyButton text={selectedEvent.trace_id} label="Copy trace_id" />
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[12.5px]">
              {[
                ['Cluster ID', selectedEvent.cluster_id],
                ['Node ID', selectedEvent.node_id],
                ['Principal ID', selectedEvent.principal_id],
                ['Team ID', selectedEvent.team_id],
                ['Key ID', selectedEvent.key_id],
                ['Trace ID', selectedEvent.trace_id],
                ['Session ID', selectedEvent.session_id],
                ['Request ID', selectedEvent.request_id],
                ['Route ID', selectedEvent.route_id],
                ['Model', selectedEvent.model],
                ['Provider ID', selectedEvent.provider_id],
                ['MCP Server / Tool', selectedEvent.mcp_tool ? `${selectedEvent.mcp_server || ''}/${selectedEvent.mcp_tool}` : null],
              ]
                .filter(([, val]) => Boolean(val))
                .map(([label, val]) => (
                  <div key={label as string} className="card-quiet p-2.5">
                    <div className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {label}
                    </div>
                    <div className="mono text-[12px] break-all mt-0.5">{val}</div>
                  </div>
                ))}
            </div>

            <div>
              <div
                className="text-[11.5px] font-semibold uppercase tracking-wider mb-1.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                Metadata (Redacted)
              </div>
              <pre className="code-block max-h-64 overflow-y-auto">
                {JSON.stringify(selectedEvent.metadata, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </Drawer>

      {/* SECRET DRAWER */}
      <Drawer
        open={secOpen}
        onClose={() => {
          setSecretFormError(null);
          setSecOpen(false);
        }}
        title={rotating ? `Rotate "${rotating.slug}"` : 'Store Secret'}
        subtitle="Write-only AES-256-GCM envelope vault or zero-trust node env passthrough."
        widthClass="max-w-lg"
      >
        <form noValidate onSubmit={handleSaveSecret} className="space-y-4">
          {secretFormError && (
            <div
              role="alert"
              className="px-3 py-2 rounded-lg text-[12.5px]"
              style={{
                background: 'var(--danger-soft)',
                border: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              {secretFormError}
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Slug</label>
              <input
                className="input-base mono"
                value={sSlug}
                disabled={Boolean(rotating)}
                onChange={(e) => setSSlug(slugify(e.target.value))}
                placeholder="openai-prod-key"
                required
              />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Scope</label>
              <select
                className="input-base"
                value={sScope}
                disabled={Boolean(rotating)}
                onChange={(e) => setSScope(e.target.value as SecretScopeType)}
              >
                <option value="org">Org ({org.slug})</option>
                <option value="cluster">Cluster ({cluster.slug})</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Description</label>
            <input className="input-base" value={sDesc} onChange={(e) => setSDesc(e.target.value)} />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12.5px] font-medium">Mode</span>
            <SegmentedTabs
              value={sMode}
              onChange={setSMode}
              items={[
                { id: 'vault', label: 'Vault (AES-256-GCM)' },
                { id: 'env_ref', label: 'Node Env Ref' },
              ]}
            />
          </div>
          {sMode === 'vault' ? (
            <textarea
              className="input-base mono text-[13px] min-h-[100px]"
              value={sVal}
              onChange={(e) => setSVal(e.target.value)}
              placeholder="Paste secret value (write-only)…"
              required
            />
          ) : (
            <input
              className="input-base mono"
              value={sEnv}
              onChange={(e) => setSEnv(e.target.value)}
              placeholder="OPENAI_API_KEY"
              required
            />
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn" onClick={() => setSecOpen(false)} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : rotating ? 'Rotate Secret' : 'Store Secret'}
            </button>
          </div>
        </form>
      </Drawer>

      {/* ADD USER MODAL */}
      <Modal
        open={userOpen}
        onClose={() => {
          setUserFormError(null);
          setUserOpen(false);
        }}
        title={`Add member to ${org.name}`}
      >
        <form noValidate onSubmit={handleCreateUser} className="space-y-3.5">
          {userFormError && (
            <div
              role="alert"
              className="px-3 py-2 rounded-lg text-[12.5px]"
              style={{
                background: 'var(--danger-soft)',
                border: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              {userFormError}
            </div>
          )}
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Full Name</label>
            <input className="input-base" value={uName} onChange={(e) => setUName(e.target.value)} required />
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Email</label>
            <input type="email" className="input-base" value={uEmail} onChange={(e) => setUEmail(e.target.value)} required />
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Password (8+ chars)</label>
            <input type="password" className="input-base" value={uPass} onChange={(e) => setUPass(e.target.value)} minLength={8} required />
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Role</label>
            <select className="input-base" value={uRole} onChange={(e) => setURole(e.target.value as Role)}>
              {me.roles_catalog.map((r) => (
                <option key={r.role} value={r.role}>
                  {r.role} — {r.description}
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn" onClick={() => setUserOpen(false)} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Creating…' : 'Create User'}
            </button>
          </div>
        </form>
      </Modal>

      {/* API TOKEN MODAL */}
      <Modal
        open={tokOpen}
        onClose={() => {
          setTokenFormError(null);
          setCreatedToken(null);
          setTokOpen(false);
        }}
        title="Mint Service API Token"
      >
        {!createdToken ? (
          <form noValidate onSubmit={handleCreateToken} className="space-y-3.5">
            {tokenFormError && (
              <div
                role="alert"
                className="px-3 py-2 rounded-lg text-[12.5px]"
                style={{
                  background: 'var(--danger-soft)',
                  border: '1px solid var(--danger-border)',
                  color: 'var(--danger)',
                }}
              >
                {tokenFormError}
              </div>
            )}
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Name</label>
              <input className="input-base" value={tName} onChange={(e) => setTName(e.target.value)} placeholder="terraform-ci" required />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Role</label>
                <select className="input-base" value={tRole} onChange={(e) => setTRole(e.target.value as Role)}>
                  {me.roles_catalog.map((r) => (
                    <option key={r.role} value={r.role}>
                      {r.role}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[12.5px] font-medium mb-1">Expires (days)</label>
                <input type="number" className="input-base mono" value={tDays} onChange={(e) => setTDays(e.target.value)} />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" className="btn" onClick={() => setTokOpen(false)} disabled={busy}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Minting…' : 'Mint Token'}
              </button>
            </div>
          </form>
        ) : (
          <div className="space-y-4">
            <div className="flex items-center gap-2">
              <code className="code-block flex-1 py-2 break-all">{createdToken.plaintext_token}</code>
              <CopyButton text={createdToken.plaintext_token} label="Copy" />
            </div>
            <div className="flex justify-end">
              <button type="button" className="btn btn-primary" onClick={() => setTokOpen(false)}>
                Done
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* OIDC MODAL */}
      <Modal
        open={oidcOpen}
        onClose={() => {
          setOidcFormError(null);
          setOidcOpen(false);
        }}
        title="Configure OIDC / SSO Provider"
      >
        <form noValidate onSubmit={handleSaveOidc} className="space-y-3.5">
          {oidcFormError && (
            <div
              role="alert"
              className="px-3 py-2 rounded-lg text-[12.5px]"
              style={{
                background: 'var(--danger-soft)',
                border: '1px solid var(--danger-border)',
                color: 'var(--danger)',
              }}
            >
              {oidcFormError}
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Slug</label>
              <input className="input-base mono" value={oSlug} onChange={(e) => setOSlug(slugify(e.target.value))} required />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Display Name</label>
              <input className="input-base" value={oName} onChange={(e) => setOName(e.target.value)} required />
            </div>
          </div>
          <div>
            <label className="block text-[12.5px] font-medium mb-1">Issuer Discovery URL</label>
            <input className="input-base mono" value={oIssuer} onChange={(e) => setOIssuer(e.target.value)} required />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Client ID</label>
              <input className="input-base mono" value={oClientId} onChange={(e) => setOClientId(e.target.value)} required />
            </div>
            <div>
              <label className="block text-[12.5px] font-medium mb-1">Group Claim</label>
              <input className="input-base mono" value={oGroupClaim} onChange={(e) => setOGroupClaim(e.target.value)} />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn" onClick={() => setOidcOpen(false)} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : 'Save SSO Provider'}
            </button>
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={Boolean(deletingSecret)}
        title={`Delete secret "${deletingSecret?.slug || ''}"?`}
        message="Any AI providers, MCP servers, or TLS listeners referencing this secret will fail verification until updated."
        confirmLabel="Delete Secret"
        busy={busy}
        onConfirm={handleConfirmDeleteSecret}
        onClose={() => setDeletingSecret(null)}
      />
    </div>
  );
}
