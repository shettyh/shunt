use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, Row, SqlitePool};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};
use utoipa::ToSchema;

use crate::compiler::{
    ConsoleCompiler, build_validation_registry, prepare_config_for_simulation,
    resolve_target_revision, toml_may_need_ai_sync_defaults, toml_may_need_mcp_sync_defaults,
    toml_may_need_telemetry_defaults,
};
use crate::crypto::{
    compute_etag, generate_secret_token, hash_password, new_id, sha256_hex, sha256_prefixed,
    validate_slug, verify_password,
};
use crate::diff::{
    compute_structured_diff, redact_inline_secrets_preserving_refs, unified_toml_diff,
};
use crate::error::{ConsoleError, DiagnosticItem};
use crate::models::{
    AdminAuditEntry, ApiTokenMeta, AuditActor, AuditChainVerification, BootstrapTokenMeta, Cluster,
    ClusterBusEvent, ControlEvent, ControlStateItem, CreatedApiToken, CreatedBootstrapToken,
    ExtractedSecretRef, ImportTomlInput, ImportTomlResult, NamespaceStateSummary, NodeRecord,
    NodeStatus, OidcProviderRecord, Organization, PublicOidcProvider, RevisionDiffResult,
    SecretDeliveryMode, SecretMeta, SecretScopeType, SimulateClusterInput, SimulateOutputDto,
    SystemStatus, Team, TopologyResource, TopologyResourceKind, TopologyRevision, UpsertTeamInput,
    UserSummary, ValidateDraftResult,
};
use crate::rbac::{Role, RoleBinding};
use crate::vault::{BundleSigner, EncryptedEnvelope, SecretsVault};
use crate::x509::{parse_pem_x509_metadata, refresh_x509_metadata};

const GENESIS_AUDIT_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const PG_NOTIFY_CHANNEL: &str = "shunt_control_events";
const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    Sqlite,
    Postgres,
}

impl DbKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

#[derive(Clone)]
pub(crate) enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

macro_rules! on_db {
    ($pool:expr, |$p:ident| $body:expr) => {
        match $pool {
            $crate::db::DbPool::Sqlite($p) => $body,
            $crate::db::DbPool::Postgres($p) => $body,
        }
    };
}
pub(crate) use on_db;

pub(crate) enum WriteTx<'a> {
    Sqlite {
        tx: sqlx::Transaction<'a, sqlx::Sqlite>,
        _guard: tokio::sync::MutexGuard<'a, ()>,
    },
    Postgres {
        tx: sqlx::Transaction<'a, sqlx::Postgres>,
    },
}

impl<'a> WriteTx<'a> {
    pub(crate) async fn commit(self) -> Result<(), ConsoleError> {
        match self {
            Self::Sqlite { tx, _guard } => {
                tx.commit().await?;
                drop(_guard);
            }
            Self::Postgres { tx } => {
                tx.commit().await?;
            }
        }
        Ok(())
    }
}

macro_rules! on_tx {
    ($wtx:expr, |$tx:ident| $body:expr) => {
        match $wtx {
            $crate::db::WriteTx::Sqlite { tx: $tx, .. } => $body,
            $crate::db::WriteTx::Postgres { tx: $tx } => $body,
        }
    };
}
pub(crate) use on_tx;

/// Configuration for initializing [`ConsoleStore`].
#[derive(Debug, Clone)]
pub struct ConsoleStoreConfig {
    pub database_url: String,
    pub master_key_encoded: Option<String>,
}

/// Authenticated user or service API token principal attached to request context.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    pub actor: AuditActor,
    pub user: Option<UserSummary>,
    pub bindings: Vec<RoleBinding>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct InitialBootstrapInput {
    pub admin_email: String,
    pub admin_name: String,
    pub admin_password: String,
    pub org_slug: String,
    pub org_name: String,
    pub cluster_slug: String,
    pub cluster_name: String,
    #[serde(default = "default_env_prod")]
    pub environment: String,
    /// Optional existing `shunt.toml` to import into the initial cluster draft.
    /// When omitted, seeds the clean default unified gateway skeleton.
    #[serde(default)]
    pub import_toml: Option<String>,
    #[serde(default = "default_true")]
    pub auto_publish: bool,
}

fn default_env_prod() -> String {
    "production".to_owned()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InitialBootstrapResult {
    pub user: UserSummary,
    pub organization: Organization,
    pub cluster: Cluster,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_revision: Option<TopologyRevision>,
    pub bootstrap_token: CreatedBootstrapToken,
    pub session_token: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOrgInput {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateClusterInput {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_env_prod")]
    pub environment: String,
    /// Optional `shunt.toml` to import into the cluster's initial draft.
    /// When omitted, seeds the clean default unified gateway skeleton.
    #[serde(default)]
    pub import_toml: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateClusterInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateBootstrapTokenInput {
    pub name: String,
    #[serde(default)]
    pub default_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub max_uses: Option<i64>,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertResourceInput {
    pub spec: Value,
    #[serde(default)]
    pub sort_order: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PublishRevisionInput {
    #[serde(default = "default_wildcard_ring")]
    pub ring_selector: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub strict: bool,
}

fn default_wildcard_ring() -> String {
    "*".to_owned()
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertSecretInput {
    #[serde(default)]
    pub description: String,
    pub scope_type: SecretScopeType,
    pub scope_id: String,
    pub delivery_mode: SecretDeliveryMode,
    /// Plaintext secret value (write-only; required for `vault` mode on create or rotation).
    #[serde(default)]
    pub value: Option<String>,
    /// Environment variable name on data-plane nodes (required for `env_ref` mode).
    #[serde(default)]
    pub env_var_name: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateUserInput {
    pub email: String,
    pub display_name: String,
    pub password: String,
    pub role: Role,
    #[serde(default)]
    pub cluster_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateApiTokenInput {
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub cluster_id: Option<String>,
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOidcProviderInput {
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret_ref: Option<String>,
    #[serde(default = "default_oidc_scopes")]
    pub scopes: String,
    #[serde(default = "default_group_claim")]
    pub group_claim: String,
    #[serde(default)]
    pub role_mappings: BTreeMap<String, Role>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_oidc_scopes() -> String {
    "openid email profile".to_owned()
}
fn default_group_claim() -> String {
    "groups".to_owned()
}

/// Primary control-plane persistence & event-fanout engine supporting SQLite and PostgreSQL.
pub struct ConsoleStore {
    pub(crate) pool: DbPool,
    pub(crate) database_url: String,
    pub(crate) is_memory_sqlite: bool,
    db_kind: DbKind,
    vault: Arc<SecretsVault>,
    signer: Arc<BundleSigner>,
    bus: broadcast::Sender<ClusterBusEvent>,
    pub(crate) sqlite_write_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) active_hold_waiters: std::sync::Mutex<HashMap<String, usize>>,
    _pg_listener_task: Option<tokio::task::JoinHandle<()>>,
}

impl ConsoleStore {
    /// Connects to SQLite (`sqlite://...`) or PostgreSQL (`postgres://...`), runs migrations,
    /// initializes envelope-encryption [`SecretsVault`] and Ed25519 [`BundleSigner`], and starts
    /// the PostgreSQL `LISTEN/NOTIFY` bridge when running on Postgres.
    pub async fn connect(cfg: ConsoleStoreConfig) -> Result<Self, ConsoleError> {
        let url = cfg.database_url.trim();
        let mut is_memory_sqlite = false;
        let normalized_url: String;
        let (pool, db_kind) = if url.starts_with("postgres://") || url.starts_with("postgresql://")
        {
            normalized_url = url.to_owned();
            let pg = PgPoolOptions::new()
                .max_connections(16)
                .acquire_timeout(Duration::from_secs(10))
                .connect(url)
                .await?;
            sqlx::migrate!("./migrations/postgres")
                .run(&pg)
                .await
                .map_err(|e| ConsoleError::Database(format!("postgres migration failed: {e}")))?;
            (DbPool::Postgres(pg), DbKind::Postgres)
        } else {
            let sqlite_url = if url.starts_with("sqlite:") {
                url.to_owned()
            } else {
                format!("sqlite://{url}")
            };
            normalized_url = sqlite_url.clone();
            is_memory_sqlite = sqlite_url.contains(":memory:");
            let opts = SqliteConnectOptions::from_str(&sqlite_url)?
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .foreign_keys(true)
                .busy_timeout(Duration::from_secs(15));
            let max_conns = if is_memory_sqlite { 1 } else { 8 };
            let sq = SqlitePoolOptions::new()
                .max_connections(max_conns)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(opts)
                .await?;
            sqlx::migrate!("./migrations/sqlite")
                .run(&sq)
                .await
                .map_err(|e| ConsoleError::Database(format!("sqlite migration failed: {e}")))?;
            (DbPool::Sqlite(sq), DbKind::Sqlite)
        };

        // Initialize or load Master KEK for SecretsVault.
        let vault = match cfg.master_key_encoded.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Arc::new(SecretsVault::from_encoded_key(raw)?),
            _ => {
                let existing = get_metadata(&pool, "dev_master_key_b64").await?;
                let key = match existing {
                    Some(b64) => crate::vault::parse_key_32(&b64)?,
                    None => {
                        let (k, b64) = SecretsVault::generate_dev_key()?;
                        set_metadata(&pool, "dev_master_key_b64", &b64).await?;
                        k
                    }
                };
                Arc::new(SecretsVault::new(key, true))
            }
        };

        // Initialize or load Ed25519 BundleSigner (stored encrypted via SecretsVault).
        let signer = match get_metadata(&pool, "bundle_signer_pkcs8_env").await? {
            Some(raw) => {
                let env: EncryptedEnvelopeSer = serde_json::from_str(&raw)
                    .map_err(|e| ConsoleError::Vault(format!("corrupt signer metadata: {e}")))?;
                let plain = vault.decrypt(&env.into(), "console_metadata|bundle_signer")?;
                let b64 = String::from_utf8(plain)
                    .map_err(|e| ConsoleError::Vault(format!("invalid signer UTF-8: {e}")))?;
                Arc::new(BundleSigner::from_pkcs8_b64(&b64)?)
            }
            None => {
                let (signer, pkcs8_b64) = BundleSigner::generate()?;
                let env = vault.encrypt(pkcs8_b64.as_bytes(), "console_metadata|bundle_signer")?;
                let serialized = serde_json::to_string(&EncryptedEnvelopeSer::from(env))
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                set_metadata(&pool, "bundle_signer_pkcs8_env", &serialized).await?;
                Arc::new(signer)
            }
        };

        let (bus, _) = broadcast::channel::<ClusterBusEvent>(1024);

        let pg_listener_task = if let DbPool::Postgres(ref pg) = pool {
            let pg_clone = pg.clone();
            let bus_clone = bus.clone();
            Some(tokio::spawn(async move {
                run_pg_notify_bridge(pg_clone, bus_clone).await;
            }))
        } else {
            None
        };

        info!(
            db_kind = db_kind.as_str(),
            ephemeral_dev_key = vault.is_ephemeral_dev_key(),
            "shunt-console store initialized"
        );

        Ok(Self {
            pool,
            database_url: normalized_url,
            is_memory_sqlite,
            db_kind,
            vault,
            signer,
            bus,
            sqlite_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            active_hold_waiters: std::sync::Mutex::new(HashMap::new()),
            _pg_listener_task: pg_listener_task,
        })
    }

    pub(crate) async fn begin_write_tx(&self) -> Result<WriteTx<'_>, ConsoleError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let guard = self.sqlite_write_lock.lock().await;
                let tx = p.begin_with("BEGIN IMMEDIATE").await?;
                Ok(WriteTx::Sqlite { tx, _guard: guard })
            }
            DbPool::Postgres(p) => {
                let tx = p.begin().await?;
                Ok(WriteTx::Postgres { tx })
            }
        }
    }

    pub fn db_kind(&self) -> DbKind {
        self.db_kind
    }

    pub fn vault(&self) -> &SecretsVault {
        &self.vault
    }

    pub fn signer(&self) -> &BundleSigner {
        &self.signer
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ClusterBusEvent> {
        self.bus.subscribe()
    }

    pub(crate) async fn emit_event(&self, event: ClusterBusEvent) {
        let _ = self.bus.send(event.clone());
        if let DbPool::Postgres(ref pg) = self.pool
            && let Ok(payload) = serde_json::to_string(&event)
        {
            let _ = sqlx::query("SELECT pg_notify($1, $2)")
                .bind(PG_NOTIFY_CHANNEL)
                .bind(payload)
                .execute(pg)
                .await;
        }
    }

    // =========================================================================
    // System Status & First-Run Bootstrap
    // =========================================================================

    pub async fn system_status(&self) -> Result<SystemStatus, ConsoleError> {
        let user_count: i64 = on_db!(&self.pool, |p| {
            sqlx::query_scalar("SELECT COUNT(*) FROM users")
                .fetch_one(p)
                .await?
        });
        let oidc_providers = self.list_public_oidc_providers().await?;

        Ok(SystemStatus {
            initialized: user_count > 0,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            db_kind: self.db_kind.as_str().to_owned(),
            public_key_b64: self.signer.public_key_b64().to_owned(),
            ephemeral_dev_key: self.vault.is_ephemeral_dev_key(),
            oidc_providers,
        })
    }

    pub async fn initial_bootstrap(
        &self,
        input: InitialBootstrapInput,
    ) -> Result<InitialBootstrapResult, ConsoleError> {
        let user_count: i64 = on_db!(&self.pool, |p| {
            sqlx::query_scalar("SELECT COUNT(*) FROM users")
                .fetch_one(p)
                .await?
        });
        if user_count > 0 {
            return Err(ConsoleError::Conflict(
                "shunt-console is already initialized".to_owned(),
            ));
        }

        validate_slug(&input.org_slug, "org_slug")?;
        validate_slug(&input.cluster_slug, "cluster_slug")?;
        let email = input.admin_email.trim().to_lowercase();
        if !email.contains('@') || email.len() < 5 {
            return Err(ConsoleError::BadRequest(
                "please provide a valid admin email address".to_owned(),
            ));
        }

        let pw_hash = hash_password(&input.admin_password)?;
        let now = now_rfc3339();
        let user_id = new_id("usr");
        let org_id = new_id("org");
        let org_etag = compute_etag(format!("{org_id}:{}:{now}", input.org_name).as_bytes());
        let rb_id = new_id("rb");

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO users (id, email, display_name, password_hash, auth_provider, active, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, 'local', 1, $5, $5)",
            )
            .bind(&user_id)
            .bind(&email)
            .bind(input.admin_name.trim())
            .bind(&pw_hash)
            .bind(&now)
            .execute(p)
            .await?;

            sqlx::query(
                "INSERT INTO organizations (id, slug, name, etag, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $5)",
            )
            .bind(&org_id)
            .bind(&input.org_slug)
            .bind(input.org_name.trim())
            .bind(&org_etag)
            .bind(&now)
            .execute(p)
            .await?;

            sqlx::query(
                "INSERT INTO role_bindings (id, user_id, org_id, cluster_id, role, created_at)
                 VALUES ($1, $2, NULL, NULL, $3, $4)",
            )
            .bind(&rb_id)
            .bind(&user_id)
            .bind(Role::SuperAdmin.as_str())
            .bind(&now)
            .execute(p)
            .await?;
        });

        let actor = AuditActor {
            actor_type: "user".to_owned(),
            actor_id: email.clone(),
            actor_ip: None,
        };
        self.append_audit(
            &actor,
            Some(&org_id),
            None,
            "system.bootstrap",
            "organization",
            &input.org_slug,
            Some(serde_json::json!({ "admin_email": email, "cluster": input.cluster_slug })),
        )
        .await?;

        let cluster = self
            .create_cluster(
                &org_id,
                CreateClusterInput {
                    slug: input.cluster_slug.clone(),
                    name: input.cluster_name.clone(),
                    description: "Initial cluster created during setup".to_owned(),
                    environment: input.environment.clone(),
                    import_toml: input.import_toml.clone(),
                },
                &actor,
            )
            .await?;

        let initial_revision = if input.auto_publish {
            Some(
                self.publish_revision(
                    &cluster.id,
                    PublishRevisionInput {
                        ring_selector: "*".to_owned(),
                        notes: "Initial revision from setup".to_owned(),
                        strict: false,
                    },
                    &actor,
                )
                .await?,
            )
        } else {
            None
        };

        let bootstrap_token = self
            .create_bootstrap_token(
                &cluster.id,
                CreateBootstrapTokenInput {
                    name: "initial-node-enrollment".to_owned(),
                    default_labels: BTreeMap::from([("ring".to_owned(), "stable".to_owned())]),
                    max_uses: None,
                    expires_in_hours: Some(24 * 30),
                },
                &actor,
            )
            .await?;

        let session_token = self.create_session(&user_id).await?;
        let user = UserSummary {
            id: user_id,
            email,
            display_name: input.admin_name.trim().to_owned(),
            auth_provider: "local".to_owned(),
            active: true,
            created_at: now.clone(),
        };
        let organization = Organization {
            id: org_id,
            slug: input.org_slug,
            name: input.org_name.trim().to_owned(),
            etag: org_etag,
            created_at: now.clone(),
            updated_at: now,
        };
        let cluster = self.get_cluster_by_id(&cluster.id).await?;

        Ok(InitialBootstrapResult {
            user,
            organization,
            cluster,
            initial_revision,
            bootstrap_token,
            session_token,
        })
    }

    // =========================================================================
    // Authentication, Sessions, Users, RBAC, API Tokens & OIDC
    // =========================================================================

    pub async fn authenticate_local(
        &self,
        email: &str,
        password: &str,
    ) -> Result<(UserSummary, String), ConsoleError> {
        let email_norm = email.trim().to_lowercase();
        let rec: Option<(UserSummary, Option<String>)> = on_db!(&self.pool, |p| {
            let row = sqlx::query(
                "SELECT id, email, display_name, password_hash, auth_provider, active, created_at
                 FROM users WHERE email = $1",
            )
            .bind(&email_norm)
            .fetch_optional(p)
            .await?;
            row.map(|r| {
                let u = UserSummary {
                    id: r.get("id"),
                    email: r.get("email"),
                    display_name: r.get("display_name"),
                    auth_provider: r.get("auth_provider"),
                    active: r.get::<i64, _>("active") != 0,
                    created_at: r.get("created_at"),
                };
                let pw: Option<String> = r.get("password_hash");
                (u, pw)
            })
        });

        let Some((user, pw_hash)) = rec else {
            return Err(ConsoleError::Unauthorized(
                "invalid email or password".to_owned(),
            ));
        };
        if !user.active {
            return Err(ConsoleError::Unauthorized("account is disabled".to_owned()));
        }
        let Some(hash) = pw_hash else {
            return Err(ConsoleError::Unauthorized(
                "this account uses SSO/OIDC sign-in".to_owned(),
            ));
        };
        if !verify_password(password, &hash) {
            return Err(ConsoleError::Unauthorized(
                "invalid email or password".to_owned(),
            ));
        }

        let session_token = self.create_session(&user.id).await?;
        Ok((user, session_token))
    }

    pub async fn create_session(&self, user_id: &str) -> Result<String, ConsoleError> {
        let (plaintext, hash, _) = generate_secret_token("shunt_sess_")?;
        let id = new_id("sess");
        let now = Utc::now();
        let expires = (now + ChronoDuration::days(7)).to_rfc3339();
        let now_str = now.to_rfc3339();

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO sessions (id, token_hash, user_id, expires_at, created_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&id)
            .bind(&hash)
            .bind(user_id)
            .bind(&expires)
            .bind(&now_str)
            .execute(p)
            .await?;
        });
        Ok(plaintext)
    }

    pub async fn revoke_session(&self, token: &str) -> Result<(), ConsoleError> {
        let hash = sha256_prefixed(token.as_bytes());
        on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
                .bind(&hash)
                .execute(p)
                .await?;
        });
        Ok(())
    }

    pub async fn authenticate_token(
        &self,
        token: &str,
        actor_ip: Option<String>,
    ) -> Result<AuthenticatedPrincipal, ConsoleError> {
        let hash = sha256_prefixed(token.as_bytes());
        let now = Utc::now();

        if token.starts_with("shunt_ct_") {
            #[allow(clippy::type_complexity)]
            let rec: Option<(
                String,
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                String,
            )> = on_db!(&self.pool, |p| {
                let row = sqlx::query(
                    "SELECT id, org_id, name, role, cluster_id, expires_at, revoked_at, created_at
                     FROM api_tokens WHERE token_hash = $1",
                )
                .bind(&hash)
                .fetch_optional(p)
                .await?;
                row.map(|r| {
                    (
                        r.get("id"),
                        r.get("org_id"),
                        r.get("name"),
                        r.get("role"),
                        r.get("cluster_id"),
                        r.get("expires_at"),
                        r.get("revoked_at"),
                        r.get("created_at"),
                    )
                })
            });
            let Some((
                tok_id,
                org_id,
                name,
                role_s,
                cluster_id,
                expires_at,
                revoked_at,
                created_at,
            )) = rec
            else {
                return Err(ConsoleError::Unauthorized("invalid API token".to_owned()));
            };
            if revoked_at.is_some() {
                return Err(ConsoleError::Unauthorized(
                    "API token was revoked".to_owned(),
                ));
            }
            if let Some(exp) = expires_at
                && let Ok(dt) = DateTime::parse_from_rfc3339(&exp)
                && dt < now
            {
                return Err(ConsoleError::Unauthorized("API token expired".to_owned()));
            }
            let role = Role::parse(&role_s)?;
            let now_str = now.to_rfc3339();
            on_db!(&self.pool, |p| {
                let _ = sqlx::query("UPDATE api_tokens SET last_used_at = $1 WHERE id = $2")
                    .bind(&now_str)
                    .bind(&tok_id)
                    .execute(p)
                    .await;
            });
            return Ok(AuthenticatedPrincipal {
                actor: AuditActor {
                    actor_type: "api_token".to_owned(),
                    actor_id: format!("token:{name}"),
                    actor_ip,
                },
                user: None,
                bindings: vec![RoleBinding {
                    id: tok_id.clone(),
                    user_id: tok_id,
                    org_id: Some(org_id),
                    cluster_id,
                    team_id: None,
                    role,
                    created_at,
                }],
            });
        }

        let rec: Option<(String, UserSummary)> = on_db!(&self.pool, |p| {
            let row = sqlx::query(
                "SELECT s.expires_at, u.id, u.email, u.display_name, u.auth_provider, u.active, u.created_at
                 FROM sessions s JOIN users u ON s.user_id = u.id
                 WHERE s.token_hash = $1",
            )
            .bind(&hash)
            .fetch_optional(p)
            .await?;
            row.map(|r| {
                (
                    r.get::<String, _>("expires_at"),
                    UserSummary {
                        id: r.get("id"),
                        email: r.get("email"),
                        display_name: r.get("display_name"),
                        auth_provider: r.get("auth_provider"),
                        active: r.get::<i64, _>("active") != 0,
                        created_at: r.get("created_at"),
                    },
                )
            })
        });
        let Some((exp, user)) = rec else {
            return Err(ConsoleError::Unauthorized(
                "invalid or expired session".to_owned(),
            ));
        };
        if let Ok(dt) = DateTime::parse_from_rfc3339(&exp)
            && dt < now
        {
            return Err(ConsoleError::Unauthorized("session expired".to_owned()));
        }
        if !user.active {
            return Err(ConsoleError::Unauthorized("user disabled".to_owned()));
        }
        let bindings = self.list_user_role_bindings(&user.id).await?;
        Ok(AuthenticatedPrincipal {
            actor: AuditActor {
                actor_type: "user".to_owned(),
                actor_id: user.email.clone(),
                actor_ip,
            },
            user: Some(user),
            bindings,
        })
    }

    pub async fn list_user_role_bindings(
        &self,
        user_id: &str,
    ) -> Result<Vec<RoleBinding>, ConsoleError> {
        #[allow(clippy::type_complexity)]
        let raw: Vec<(
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
        )> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, user_id, org_id, cluster_id, team_id, role, created_at
                     FROM role_bindings WHERE user_id = $1 ORDER BY created_at ASC",
            )
            .bind(user_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| {
                    (
                        r.get("id"),
                        r.get("user_id"),
                        r.get("org_id"),
                        r.get("cluster_id"),
                        r.get("team_id"),
                        r.get("role"),
                        r.get("created_at"),
                    )
                })
                .collect()
        });
        let mut out = Vec::with_capacity(raw.len());
        for (id, uid, org_id, cluster_id, team_id, role_s, created_at) in raw {
            out.push(RoleBinding {
                id,
                user_id: uid,
                org_id,
                cluster_id,
                team_id,
                role: Role::parse(&role_s)?,
                created_at,
            });
        }
        Ok(out)
    }

    pub async fn list_org_users(
        &self,
        org_id: &str,
    ) -> Result<Vec<(UserSummary, Vec<RoleBinding>)>, ConsoleError> {
        let users: Vec<UserSummary> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT DISTINCT u.id, u.email, u.display_name, u.auth_provider, u.active, u.created_at
                 FROM users u
                 LEFT JOIN role_bindings rb ON rb.user_id = u.id
                 WHERE rb.org_id = $1 OR rb.org_id IS NULL
                 ORDER BY u.created_at ASC",
            )
            .bind(org_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| UserSummary {
                    id: r.get("id"),
                    email: r.get("email"),
                    display_name: r.get("display_name"),
                    auth_provider: r.get("auth_provider"),
                    active: r.get::<i64, _>("active") != 0,
                    created_at: r.get("created_at"),
                })
                .collect()
        });
        let mut out = Vec::with_capacity(users.len());
        for u in users {
            let bindings = self.list_user_role_bindings(&u.id).await?;
            out.push((u, bindings));
        }
        Ok(out)
    }

    async fn resolve_optional_team_id(
        &self,
        org_id: &str,
        team_ref: Option<&str>,
    ) -> Result<Option<String>, ConsoleError> {
        let Some(raw) = team_ref.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let found: Option<String> = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT id FROM teams WHERE org_id = $1 AND (id = $2 OR slug = $2) LIMIT 1",
            )
            .bind(org_id)
            .bind(raw)
            .fetch_optional(p)
            .await?
        });
        match found {
            Some(id) => Ok(Some(id)),
            None => Err(ConsoleError::NotFound(format!(
                "team `{raw}` not found in organization"
            ))),
        }
    }

    pub async fn create_user_in_org(
        &self,
        org_id: &str,
        input: CreateUserInput,
        actor: &AuditActor,
    ) -> Result<(UserSummary, RoleBinding), ConsoleError> {
        let email = input.email.trim().to_lowercase();
        if !email.contains('@') {
            return Err(ConsoleError::BadRequest("invalid email address".to_owned()));
        }
        let resolved_team_id = self
            .resolve_optional_team_id(org_id, input.team_id.as_deref())
            .await?;
        let pw_hash = hash_password(&input.password)?;
        let now = now_rfc3339();
        let user_id = new_id("usr");
        let rb_id = new_id("rb");
        let bound_org = if input.role == Role::SuperAdmin {
            None
        } else {
            Some(org_id.to_owned())
        };

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO users (id, email, display_name, password_hash, auth_provider, active, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, 'local', 1, $5, $5)",
            )
            .bind(&user_id)
            .bind(&email)
            .bind(input.display_name.trim())
            .bind(&pw_hash)
            .bind(&now)
            .execute(p)
            .await?;

            sqlx::query(
                "INSERT INTO role_bindings (id, user_id, org_id, cluster_id, team_id, role, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&rb_id)
            .bind(&user_id)
            .bind(&bound_org)
            .bind(&input.cluster_id)
            .bind(&resolved_team_id)
            .bind(input.role.as_str())
            .bind(&now)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(org_id),
            input.cluster_id.as_deref(),
            "user.create",
            "user",
            &email,
            Some(serde_json::json!({ "role": input.role.as_str(), "team_id": resolved_team_id })),
        )
        .await?;

        Ok((
            UserSummary {
                id: user_id.clone(),
                email,
                display_name: input.display_name.trim().to_owned(),
                auth_provider: "local".to_owned(),
                active: true,
                created_at: now.clone(),
            },
            RoleBinding {
                id: rb_id,
                user_id,
                org_id: bound_org,
                cluster_id: input.cluster_id,
                team_id: resolved_team_id,
                role: input.role,
                created_at: now,
            },
        ))
    }

    pub async fn create_role_binding(
        &self,
        org_id: &str,
        user_id: &str,
        role: Role,
        cluster_id: Option<String>,
        team_id: Option<String>,
        actor: &AuditActor,
    ) -> Result<RoleBinding, ConsoleError> {
        let resolved_team_id = self
            .resolve_optional_team_id(org_id, team_id.as_deref())
            .await?;
        let id = new_id("rb");
        let now = now_rfc3339();
        let bound_org = if role == Role::SuperAdmin {
            None
        } else {
            Some(org_id.to_owned())
        };
        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO role_bindings (id, user_id, org_id, cluster_id, team_id, role, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&id)
            .bind(user_id)
            .bind(&bound_org)
            .bind(&cluster_id)
            .bind(&resolved_team_id)
            .bind(role.as_str())
            .bind(&now)
            .execute(p)
            .await?;
        });
        self.append_audit(
            actor,
            Some(org_id),
            cluster_id.as_deref(),
            "rbac.binding.create",
            "role_binding",
            &id,
            Some(serde_json::json!({ "user_id": user_id, "role": role.as_str(), "team_id": resolved_team_id })),
        )
        .await?;
        Ok(RoleBinding {
            id,
            user_id: user_id.to_owned(),
            org_id: bound_org,
            cluster_id,
            team_id: resolved_team_id,
            role,
            created_at: now,
        })
    }

    pub async fn delete_role_binding(
        &self,
        org_id: &str,
        binding_id: &str,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let affected = on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM role_bindings WHERE id = $1")
                .bind(binding_id)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "role binding `{binding_id}` not found"
            )));
        }
        self.append_audit(
            actor,
            Some(org_id),
            None,
            "rbac.binding.delete",
            "role_binding",
            binding_id,
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn create_api_token(
        &self,
        org_id: &str,
        input: CreateApiTokenInput,
        actor: &AuditActor,
    ) -> Result<CreatedApiToken, ConsoleError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(ConsoleError::BadRequest(
                "token name is required".to_owned(),
            ));
        }
        let (plaintext, hash, prefix) = generate_secret_token("shunt_ct_")?;
        let id = new_id("tok");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let expires_at = input
            .expires_in_days
            .filter(|d| *d > 0)
            .map(|d| (now + ChronoDuration::days(d)).to_rfc3339());

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO api_tokens (id, org_id, name, token_hash, prefix, role, cluster_id, created_by, expires_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(&id)
            .bind(org_id)
            .bind(name)
            .bind(&hash)
            .bind(&prefix)
            .bind(input.role.as_str())
            .bind(&input.cluster_id)
            .bind(&actor.actor_id)
            .bind(&expires_at)
            .bind(&now_str)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(org_id),
            input.cluster_id.as_deref(),
            "api_token.create",
            "api_token",
            &id,
            Some(
                serde_json::json!({ "name": name, "role": input.role.as_str(), "prefix": prefix }),
            ),
        )
        .await?;

        Ok(CreatedApiToken {
            token: ApiTokenMeta {
                id,
                org_id: org_id.to_owned(),
                name: name.to_owned(),
                prefix,
                role: input.role,
                cluster_id: input.cluster_id,
                created_by: actor.actor_id.clone(),
                expires_at,
                last_used_at: None,
                revoked_at: None,
                created_at: now_str,
            },
            plaintext_token: plaintext,
        })
    }

    pub async fn list_api_tokens(&self, org_id: &str) -> Result<Vec<ApiTokenMeta>, ConsoleError> {
        #[allow(clippy::type_complexity)]
        let raw: Vec<(
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        )> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, name, prefix, role, cluster_id, created_by, expires_at, last_used_at, revoked_at, created_at
                 FROM api_tokens WHERE org_id = $1 ORDER BY created_at DESC",
            )
            .bind(org_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| {
                    (
                        r.get("id"),
                        r.get("org_id"),
                        r.get("name"),
                        r.get("prefix"),
                        r.get("role"),
                        r.get("cluster_id"),
                        r.get("created_by"),
                        r.get("expires_at"),
                        r.get("last_used_at"),
                        r.get("revoked_at"),
                        r.get("created_at"),
                    )
                })
                .collect()
        });
        let mut out = Vec::with_capacity(raw.len());
        for (
            id,
            org_id,
            name,
            prefix,
            role_s,
            cluster_id,
            created_by,
            expires_at,
            last_used_at,
            revoked_at,
            created_at,
        ) in raw
        {
            out.push(ApiTokenMeta {
                id,
                org_id,
                name,
                prefix,
                role: Role::parse(&role_s)?,
                cluster_id,
                created_by,
                expires_at,
                last_used_at,
                revoked_at,
                created_at,
            });
        }
        Ok(out)
    }

    pub async fn revoke_api_token(
        &self,
        org_id: &str,
        token_id: &str,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let now = now_rfc3339();
        let affected = on_db!(&self.pool, |p| {
            sqlx::query("UPDATE api_tokens SET revoked_at = $1 WHERE id = $2 AND org_id = $3")
                .bind(&now)
                .bind(token_id)
                .bind(org_id)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "API token `{token_id}` not found"
            )));
        }
        self.append_audit(
            actor,
            Some(org_id),
            None,
            "api_token.revoke",
            "api_token",
            token_id,
            None,
        )
        .await?;
        Ok(())
    }

    // OIDC Providers
    pub async fn list_public_oidc_providers(
        &self,
    ) -> Result<Vec<PublicOidcProvider>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT o.slug, o.display_name, org.slug AS org_slug
                 FROM oidc_providers o JOIN organizations org ON o.org_id = org.id
                 WHERE o.enabled = 1 ORDER BY o.display_name ASC",
            )
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| PublicOidcProvider {
                    slug: r.get("slug"),
                    display_name: r.get("display_name"),
                    org_slug: r.get("org_slug"),
                })
                .collect()
        });
        Ok(items)
    }

    pub async fn list_oidc_providers(
        &self,
        org_id: &str,
    ) -> Result<Vec<OidcProviderRecord>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, slug, display_name, issuer_url, client_id, client_secret_ref,
                        scopes, group_claim, role_mappings_json, enabled, etag, created_at, updated_at
                 FROM oidc_providers WHERE org_id = $1 ORDER BY slug ASC",
            )
            .bind(org_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_oidc_provider).collect()
        });
        Ok(items)
    }

    pub async fn upsert_oidc_provider(
        &self,
        org_id: &str,
        slug: &str,
        input: CreateOidcProviderInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<OidcProviderRecord, ConsoleError> {
        validate_slug(slug, "slug")?;
        let now = now_rfc3339();
        let mappings_json = serde_json::to_string(&input.role_mappings)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let etag = compute_etag(
            format!(
                "{org_id}:{slug}:{}:{}:{}:{now}",
                input.issuer_url, input.client_id, mappings_json
            )
            .as_bytes(),
        );
        let enabled_int: i64 = if input.enabled { 1 } else { 0 };

        let existing: Option<(String, String, String)> = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, etag, created_at FROM oidc_providers WHERE org_id = $1 AND slug = $2",
            )
            .bind(org_id)
            .bind(slug)
            .fetch_optional(p)
            .await?
            .map(|r| (r.get("id"), r.get("etag"), r.get("created_at")))
        });

        let (id, created_at) = if let Some((id, current_etag, created_at)) = existing {
            check_if_match(if_match, &current_etag)?;
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "UPDATE oidc_providers
                     SET display_name = $1, issuer_url = $2, client_id = $3, client_secret_ref = $4,
                         scopes = $5, group_claim = $6, role_mappings_json = $7, enabled = $8,
                         etag = $9, updated_at = $10
                     WHERE id = $11",
                )
                .bind(input.display_name.trim())
                .bind(input.issuer_url.trim())
                .bind(input.client_id.trim())
                .bind(&input.client_secret_ref)
                .bind(&input.scopes)
                .bind(&input.group_claim)
                .bind(&mappings_json)
                .bind(enabled_int)
                .bind(&etag)
                .bind(&now)
                .bind(&id)
                .execute(p)
                .await?;
            });
            (id, created_at)
        } else {
            let id = new_id("oidc");
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "INSERT INTO oidc_providers
                     (id, org_id, slug, display_name, issuer_url, client_id, client_secret_ref,
                      scopes, group_claim, role_mappings_json, enabled, etag, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)",
                )
                .bind(&id)
                .bind(org_id)
                .bind(slug)
                .bind(input.display_name.trim())
                .bind(input.issuer_url.trim())
                .bind(input.client_id.trim())
                .bind(&input.client_secret_ref)
                .bind(&input.scopes)
                .bind(&input.group_claim)
                .bind(&mappings_json)
                .bind(enabled_int)
                .bind(&etag)
                .bind(&now)
                .execute(p)
                .await?;
            });
            (id, now.clone())
        };

        self.append_audit(
            actor,
            Some(org_id),
            None,
            "oidc_provider.upsert",
            "oidc_provider",
            slug,
            Some(serde_json::json!({ "issuer_url": input.issuer_url, "enabled": input.enabled })),
        )
        .await?;

        Ok(OidcProviderRecord {
            id,
            org_id: org_id.to_owned(),
            slug: slug.to_owned(),
            display_name: input.display_name.trim().to_owned(),
            issuer_url: input.issuer_url.trim().to_owned(),
            client_id: input.client_id.trim().to_owned(),
            client_secret_ref: input.client_secret_ref,
            scopes: input.scopes,
            group_claim: input.group_claim,
            role_mappings: input.role_mappings,
            enabled: input.enabled,
            etag,
            created_at,
            updated_at: now,
        })
    }

    pub async fn delete_oidc_provider(
        &self,
        org_id: &str,
        slug: &str,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let affected = on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM oidc_providers WHERE org_id = $1 AND slug = $2")
                .bind(org_id)
                .bind(slug)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "OIDC provider `{slug}` not found"
            )));
        }
        self.append_audit(
            actor,
            Some(org_id),
            None,
            "oidc_provider.delete",
            "oidc_provider",
            slug,
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn get_oidc_provider_by_slug(
        &self,
        slug: &str,
    ) -> Result<OidcProviderRecord, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, slug, display_name, issuer_url, client_id, client_secret_ref,
                        scopes, group_claim, role_mappings_json, enabled, etag, created_at, updated_at
                 FROM oidc_providers WHERE slug = $1 AND enabled = 1",
            )
            .bind(slug)
            .fetch_optional(p)
            .await?
            .map(row_to_oidc_provider)
        });
        item.ok_or_else(|| {
            ConsoleError::NotFound(format!("enabled OIDC provider `{slug}` not found"))
        })
    }

    pub async fn store_oidc_auth_state(
        &self,
        provider_id: &str,
        state: &str,
        pkce_verifier: &str,
        nonce: &str,
        redirect_to: &str,
    ) -> Result<(), ConsoleError> {
        let expires = (Utc::now() + ChronoDuration::minutes(10)).to_rfc3339();
        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO oidc_auth_states (state, provider_id, pkce_verifier, nonce, redirect_to, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(state)
            .bind(provider_id)
            .bind(pkce_verifier)
            .bind(nonce)
            .bind(redirect_to)
            .bind(&expires)
            .execute(p)
            .await?;
        });
        Ok(())
    }

    pub async fn consume_oidc_auth_state(
        &self,
        state: &str,
    ) -> Result<(String, String, String, String), ConsoleError> {
        let rec: Option<(String, String, String, String, String)> = on_db!(&self.pool, |p| {
            let row = sqlx::query(
                "SELECT provider_id, pkce_verifier, nonce, redirect_to, expires_at
                 FROM oidc_auth_states WHERE state = $1",
            )
            .bind(state)
            .fetch_optional(p)
            .await?;
            let _ = sqlx::query("DELETE FROM oidc_auth_states WHERE state = $1")
                .bind(state)
                .execute(p)
                .await;
            row.map(|r| {
                (
                    r.get("provider_id"),
                    r.get("pkce_verifier"),
                    r.get("nonce"),
                    r.get("redirect_to"),
                    r.get("expires_at"),
                )
            })
        });
        let Some((provider_id, pkce_verifier, nonce, redirect_to, exp)) = rec else {
            return Err(ConsoleError::BadRequest(
                "invalid or expired OIDC state".to_owned(),
            ));
        };
        if let Ok(dt) = DateTime::parse_from_rfc3339(&exp)
            && dt < Utc::now()
        {
            return Err(ConsoleError::BadRequest(
                "OIDC login state expired".to_owned(),
            ));
        }
        Ok((provider_id, pkce_verifier, nonce, redirect_to))
    }

    // =========================================================================
    // Organizations, Teams & Clusters
    // =========================================================================

    pub async fn list_orgs(&self) -> Result<Vec<Organization>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, slug, name, etag, created_at, updated_at FROM organizations ORDER BY created_at ASC",
            )
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| Organization {
                    id: r.get("id"),
                    slug: r.get("slug"),
                    name: r.get("name"),
                    etag: r.get("etag"),
                    created_at: r.get("created_at"),
                    updated_at: r.get("updated_at"),
                })
                .collect()
        });
        Ok(items)
    }

    pub async fn get_org_by_slug(&self, slug: &str) -> Result<Organization, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, slug, name, etag, created_at, updated_at FROM organizations WHERE slug = $1",
            )
            .bind(slug)
            .fetch_optional(p)
            .await?
            .map(|r| Organization {
                id: r.get("id"),
                slug: r.get("slug"),
                name: r.get("name"),
                etag: r.get("etag"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("organization `{slug}` not found")))
    }

    pub async fn create_org(
        &self,
        input: CreateOrgInput,
        actor: &AuditActor,
    ) -> Result<Organization, ConsoleError> {
        validate_slug(&input.slug, "slug")?;
        let id = new_id("org");
        let now = now_rfc3339();
        let etag = compute_etag(format!("{id}:{}:{now}", input.name).as_bytes());
        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO organizations (id, slug, name, etag, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $5)",
            )
            .bind(&id)
            .bind(&input.slug)
            .bind(input.name.trim())
            .bind(&etag)
            .bind(&now)
            .execute(p)
            .await?;
        });
        self.append_audit(
            actor,
            Some(&id),
            None,
            "org.create",
            "organization",
            &input.slug,
            Some(serde_json::json!({ "name": input.name })),
        )
        .await?;
        Ok(Organization {
            id,
            slug: input.slug,
            name: input.name.trim().to_owned(),
            etag,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub async fn list_teams(&self, org_id: &str) -> Result<Vec<Team>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, slug, name, budget_usd, soft_limit_usd, budget_window,
                        max_key_budget_usd, allowed_models_json, allowed_providers_json,
                        etag, created_at, updated_at
                 FROM teams WHERE org_id = $1 ORDER BY slug ASC",
            )
            .bind(org_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_team).collect()
        });
        Ok(items)
    }

    pub async fn get_team_by_slug(&self, org_id: &str, slug: &str) -> Result<Team, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, slug, name, budget_usd, soft_limit_usd, budget_window,
                        max_key_budget_usd, allowed_models_json, allowed_providers_json,
                        etag, created_at, updated_at
                 FROM teams WHERE org_id = $1 AND slug = $2",
            )
            .bind(org_id)
            .bind(slug)
            .fetch_optional(p)
            .await?
            .map(row_to_team)
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("team `{slug}` not found")))
    }

    pub async fn get_team_by_id(&self, id: &str) -> Result<Team, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, slug, name, budget_usd, soft_limit_usd, budget_window,
                        max_key_budget_usd, allowed_models_json, allowed_providers_json,
                        etag, created_at, updated_at
                 FROM teams WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(p)
            .await?
            .map(row_to_team)
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("team `{id}` not found")))
    }

    pub async fn upsert_team(
        &self,
        org_id: &str,
        slug: &str,
        input: UpsertTeamInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<Team, ConsoleError> {
        validate_slug(slug, "team")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(ConsoleError::BadRequest(
                "team `name` cannot be empty".to_owned(),
            ));
        }
        if let Some(b) = input.budget_usd
            && (!b.is_finite() || b < 0.0)
        {
            return Err(ConsoleError::BadRequest(
                "team `budget_usd` must be non-negative and finite".to_owned(),
            ));
        }
        if let Some(s) = input.soft_limit_usd
            && (!s.is_finite() || s < 0.0)
        {
            return Err(ConsoleError::BadRequest(
                "team `soft_limit_usd` must be non-negative and finite".to_owned(),
            ));
        }
        if let Some(m) = input.max_key_budget_usd
            && (!m.is_finite() || m < 0.0)
        {
            return Err(ConsoleError::BadRequest(
                "team `max_key_budget_usd` must be non-negative and finite".to_owned(),
            ));
        }
        let budget_window = match input.budget_window.as_deref().map(str::trim) {
            None | Some("") => "monthly".to_owned(),
            Some("hourly") => "hourly".to_owned(),
            Some("daily") => "daily".to_owned(),
            Some("monthly") => "monthly".to_owned(),
            Some(other) => {
                return Err(ConsoleError::BadRequest(format!(
                    "unsupported team `budget_window` `{other}`; expected hourly, daily, or monthly"
                )));
            }
        };
        let allowed_models: Vec<String> = input
            .allowed_models
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let allowed_providers: Vec<String> = input
            .allowed_providers
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();

        let models_json = serde_json::to_string(&allowed_models)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let providers_json = serde_json::to_string(&allowed_providers)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let now = now_rfc3339();
        let etag = compute_etag(
            format!(
                "{org_id}:{slug}:{name}:{:?}:{:?}:{budget_window}:{:?}:{models_json}:{providers_json}:{now}",
                input.budget_usd, input.soft_limit_usd, input.max_key_budget_usd
            )
            .as_bytes(),
        );
        let existing: Option<(String, String, String)> = on_db!(&self.pool, |p| {
            sqlx::query("SELECT id, etag, created_at FROM teams WHERE org_id = $1 AND slug = $2")
                .bind(org_id)
                .bind(slug)
                .fetch_optional(p)
                .await?
                .map(|r| (r.get("id"), r.get("etag"), r.get("created_at")))
        });
        let (id, created_at) = if let Some((id, cur_etag, created_at)) = existing {
            check_if_match(if_match, &cur_etag)?;
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "UPDATE teams
                     SET name = $1, budget_usd = $2, soft_limit_usd = $3, budget_window = $4,
                         max_key_budget_usd = $5, allowed_models_json = $6, allowed_providers_json = $7,
                         etag = $8, updated_at = $9
                     WHERE id = $10",
                )
                .bind(name)
                .bind(input.budget_usd)
                .bind(input.soft_limit_usd)
                .bind(&budget_window)
                .bind(input.max_key_budget_usd)
                .bind(&models_json)
                .bind(&providers_json)
                .bind(&etag)
                .bind(&now)
                .bind(&id)
                .execute(p)
                .await?;
            });
            (id, created_at)
        } else {
            let id = new_id("team");
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "INSERT INTO teams
                     (id, org_id, slug, name, budget_usd, soft_limit_usd, budget_window,
                      max_key_budget_usd, allowed_models_json, allowed_providers_json, etag, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)",
                )
                .bind(&id)
                .bind(org_id)
                .bind(slug)
                .bind(name)
                .bind(input.budget_usd)
                .bind(input.soft_limit_usd)
                .bind(&budget_window)
                .bind(input.max_key_budget_usd)
                .bind(&models_json)
                .bind(&providers_json)
                .bind(&etag)
                .bind(&now)
                .execute(p)
                .await?;
            });
            (id, now.clone())
        };
        self.append_audit(
            actor,
            Some(org_id),
            None,
            "team.upsert",
            "team",
            slug,
            Some(serde_json::json!({
                "name": name,
                "budget_usd": input.budget_usd,
                "max_key_budget_usd": input.max_key_budget_usd,
                "allowed_models": allowed_models,
                "allowed_providers": allowed_providers
            })),
        )
        .await?;
        Ok(Team {
            id,
            org_id: org_id.to_owned(),
            slug: slug.to_owned(),
            name: name.to_owned(),
            budget_usd: input.budget_usd,
            soft_limit_usd: input.soft_limit_usd,
            budget_window,
            max_key_budget_usd: input.max_key_budget_usd,
            allowed_models,
            allowed_providers,
            etag,
            created_at,
            updated_at: now,
        })
    }

    pub async fn delete_team(
        &self,
        org_id: &str,
        slug: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let team = self.get_team_by_slug(org_id, slug).await?;
        check_if_match(if_match, &team.etag)?;
        on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM teams WHERE id = $1")
                .bind(&team.id)
                .execute(p)
                .await?;
        });
        self.append_audit(actor, Some(org_id), None, "team.delete", "team", slug, None)
            .await?;
        Ok(())
    }

    pub async fn list_clusters(&self, org_id: Option<&str>) -> Result<Vec<Cluster>, ConsoleError> {
        let items = match org_id {
            Some(oid) => on_db!(&self.pool, |p| {
                let rows = sqlx::query(
                    "SELECT id, org_id, slug, name, description, environment, ring_assignments_json, etag, created_at, updated_at
                     FROM clusters WHERE org_id = $1 ORDER BY created_at ASC",
                )
                .bind(oid)
                .fetch_all(p)
                .await?;
                rows.into_iter().map(row_to_cluster).collect()
            }),
            None => on_db!(&self.pool, |p| {
                let rows = sqlx::query(
                    "SELECT id, org_id, slug, name, description, environment, ring_assignments_json, etag, created_at, updated_at
                     FROM clusters ORDER BY created_at ASC",
                )
                .fetch_all(p)
                .await?;
                rows.into_iter().map(row_to_cluster).collect()
            }),
        };
        Ok(items)
    }

    pub async fn get_cluster_by_slug(&self, slug: &str) -> Result<Cluster, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, slug, name, description, environment, ring_assignments_json, etag, created_at, updated_at
                 FROM clusters WHERE slug = $1",
            )
            .bind(slug)
            .fetch_optional(p)
            .await?
            .map(row_to_cluster)
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("cluster `{slug}` not found")))
    }

    pub async fn get_cluster_by_id(&self, id: &str) -> Result<Cluster, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, slug, name, description, environment, ring_assignments_json, etag, created_at, updated_at
                 FROM clusters WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(p)
            .await?
            .map(row_to_cluster)
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("cluster `{id}` not found")))
    }

    pub async fn create_cluster(
        &self,
        org_id: &str,
        input: CreateClusterInput,
        actor: &AuditActor,
    ) -> Result<Cluster, ConsoleError> {
        validate_slug(&input.slug, "cluster_slug")?;
        let id = new_id("cls");
        let now = now_rfc3339();
        let etag = compute_etag(format!("{id}:{}:{now}", input.name).as_bytes());
        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO clusters (id, org_id, slug, name, description, environment, ring_assignments_json, etag, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, $8)",
            )
            .bind(&id)
            .bind(org_id)
            .bind(&input.slug)
            .bind(input.name.trim())
            .bind(input.description.trim())
            .bind(input.environment.trim())
            .bind(&etag)
            .bind(&now)
            .execute(p)
            .await?;
        });

        let initial_toml = input
            .import_toml
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ConsoleCompiler::default_cluster_toml());
        self.import_toml_into_cluster(&id, initial_toml, actor)
            .await?;

        self.append_audit(
            actor,
            Some(org_id),
            Some(&id),
            "cluster.create",
            "cluster",
            &input.slug,
            Some(serde_json::json!({ "name": input.name, "environment": input.environment })),
        )
        .await?;

        Ok(Cluster {
            id,
            org_id: org_id.to_owned(),
            slug: input.slug,
            name: input.name.trim().to_owned(),
            description: input.description.trim().to_owned(),
            environment: input.environment.trim().to_owned(),
            ring_assignments: BTreeMap::new(),
            etag,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub async fn update_cluster(
        &self,
        cluster_id: &str,
        input: UpdateClusterInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<Cluster, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        check_if_match(if_match, &cluster.etag)?;

        let name = match input.name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(ConsoleError::BadRequest(
                        "cluster `name` cannot be empty".to_owned(),
                    ));
                }
                trimmed.to_owned()
            }
            None => cluster.name.clone(),
        };
        let description = input
            .description
            .map(|d| d.trim().to_owned())
            .unwrap_or_else(|| cluster.description.clone());
        let environment = match input.environment {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(ConsoleError::BadRequest(
                        "cluster `environment` cannot be empty".to_owned(),
                    ));
                }
                trimmed.to_owned()
            }
            None => cluster.environment.clone(),
        };

        let now = now_rfc3339();
        let new_etag = compute_etag(
            format!("{}:{name}:{description}:{environment}:{now}", cluster.id).as_bytes(),
        );

        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE clusters SET name = $1, description = $2, environment = $3, etag = $4, updated_at = $5
                 WHERE id = $6",
            )
            .bind(&name)
            .bind(&description)
            .bind(&environment)
            .bind(&new_etag)
            .bind(&now)
            .bind(cluster_id)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "cluster.update",
            "cluster",
            &cluster.slug,
            Some(serde_json::json!({
                "name": name,
                "description": description,
                "environment": environment
            })),
        )
        .await?;

        self.get_cluster_by_id(cluster_id).await
    }

    // =========================================================================
    // Bootstrap Tokens & Fleet Nodes
    // =========================================================================

    pub async fn create_bootstrap_token(
        &self,
        cluster_id: &str,
        input: CreateBootstrapTokenInput,
        actor: &AuditActor,
    ) -> Result<CreatedBootstrapToken, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(ConsoleError::BadRequest(
                "token name is required".to_owned(),
            ));
        }
        let (plaintext, hash, prefix) = generate_secret_token("shunt_bt_")?;
        let id = new_id("bt");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let expires_at = input
            .expires_in_hours
            .filter(|h| *h > 0)
            .map(|h| (now + ChronoDuration::hours(h)).to_rfc3339());
        let labels_json = serde_json::to_string(&input.default_labels)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO node_bootstrap_tokens
                 (id, cluster_id, name, token_hash, prefix, default_labels_json, max_uses, uses_count, expires_at, created_by, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $9, $10)",
            )
            .bind(&id)
            .bind(cluster_id)
            .bind(name)
            .bind(&hash)
            .bind(&prefix)
            .bind(&labels_json)
            .bind(input.max_uses)
            .bind(&expires_at)
            .bind(&actor.actor_id)
            .bind(&now_str)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "bootstrap_token.create",
            "node_bootstrap_token",
            &id,
            Some(serde_json::json!({ "name": name, "prefix": prefix })),
        )
        .await?;

        Ok(CreatedBootstrapToken {
            token: BootstrapTokenMeta {
                id,
                cluster_id: cluster_id.to_owned(),
                name: name.to_owned(),
                prefix,
                default_labels: input.default_labels,
                max_uses: input.max_uses,
                uses_count: 0,
                expires_at,
                revoked_at: None,
                created_by: actor.actor_id.clone(),
                created_at: now_str,
            },
            plaintext_token: plaintext,
        })
    }

    pub async fn list_bootstrap_tokens(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<BootstrapTokenMeta>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, cluster_id, name, prefix, default_labels_json, max_uses, uses_count, expires_at, revoked_at, created_by, created_at
                 FROM node_bootstrap_tokens WHERE cluster_id = $1 ORDER BY created_at DESC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| BootstrapTokenMeta {
                    id: r.get("id"),
                    cluster_id: r.get("cluster_id"),
                    name: r.get("name"),
                    prefix: r.get("prefix"),
                    default_labels: serde_json::from_str(
                        &r.get::<String, _>("default_labels_json"),
                    )
                    .unwrap_or_default(),
                    max_uses: r.get("max_uses"),
                    uses_count: r.get("uses_count"),
                    expires_at: r.get("expires_at"),
                    revoked_at: r.get("revoked_at"),
                    created_by: r.get("created_by"),
                    created_at: r.get("created_at"),
                })
                .collect()
        });
        Ok(items)
    }

    pub async fn revoke_bootstrap_token(
        &self,
        cluster_id: &str,
        token_id: &str,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let now = now_rfc3339();
        let affected = on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE node_bootstrap_tokens SET revoked_at = $1 WHERE id = $2 AND cluster_id = $3",
            )
            .bind(&now)
            .bind(token_id)
            .bind(cluster_id)
            .execute(p)
            .await?
            .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "bootstrap token `{token_id}` not found"
            )));
        }
        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "bootstrap_token.revoke",
            "node_bootstrap_token",
            token_id,
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn register_node_with_bootstrap_token(
        &self,
        bootstrap_token: &str,
        cluster_slug: &str,
        node_name: Option<String>,
        shunt_version: String,
        mut labels: BTreeMap<String, String>,
    ) -> Result<(NodeRecord, String, u64), ConsoleError> {
        let cluster = self.get_cluster_by_slug(cluster_slug).await?;
        let bt_hash = sha256_prefixed(bootstrap_token.as_bytes());
        #[allow(clippy::type_complexity)]
        let rec: Option<(
            String,
            String,
            String,
            Option<i64>,
            i64,
            Option<String>,
            Option<String>,
        )> = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, cluster_id, default_labels_json, max_uses, uses_count, expires_at, revoked_at
                 FROM node_bootstrap_tokens WHERE token_hash = $1",
            )
            .bind(&bt_hash)
            .fetch_optional(p)
            .await?
            .map(|r| {
                (
                    r.get("id"),
                    r.get("cluster_id"),
                    r.get("default_labels_json"),
                    r.get("max_uses"),
                    r.get("uses_count"),
                    r.get("expires_at"),
                    r.get("revoked_at"),
                )
            })
        });
        let Some((
            bt_id,
            bt_cluster_id,
            default_labels_json,
            max_uses,
            uses_count,
            expires_at,
            revoked_at,
        )) = rec
        else {
            return Err(ConsoleError::Unauthorized(
                "invalid cluster bootstrap token".to_owned(),
            ));
        };
        if bt_cluster_id != cluster.id {
            return Err(ConsoleError::Forbidden(
                "bootstrap token does not belong to requested cluster".to_owned(),
            ));
        }
        if revoked_at.is_some() {
            return Err(ConsoleError::Unauthorized(
                "bootstrap token has been revoked".to_owned(),
            ));
        }
        if let Some(exp) = expires_at
            && let Ok(dt) = DateTime::parse_from_rfc3339(&exp)
            && dt < Utc::now()
        {
            return Err(ConsoleError::Unauthorized(
                "bootstrap token expired".to_owned(),
            ));
        }
        if let Some(max) = max_uses
            && uses_count >= max
        {
            return Err(ConsoleError::Unauthorized(
                "bootstrap token reached max_uses".to_owned(),
            ));
        }

        let default_labels: BTreeMap<String, String> =
            serde_json::from_str(&default_labels_json).unwrap_or_default();
        for (k, v) in default_labels {
            labels.entry(k).or_insert(v);
        }

        let node_id = new_id("node");
        let resolved_name = node_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| format!("shunt-{}", &node_id[node_id.len().saturating_sub(6)..]));
        let (node_token, node_token_hash, _) = generate_secret_token("shunt_nt_")?;
        let now = now_rfc3339();
        let labels_json =
            serde_json::to_string(&labels).map_err(|e| ConsoleError::Internal(e.to_string()))?;

        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE node_bootstrap_tokens SET uses_count = uses_count + 1 WHERE id = $1",
            )
            .bind(&bt_id)
            .execute(p)
            .await?;

            sqlx::query(
                "INSERT INTO nodes
                 (id, cluster_id, name, token_hash, shunt_version, labels_json, active_revision, active_digest,
                  synced_seqs_json, status_json, last_heartbeat_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, 0, '', '{}', '{}', $7, $7)",
            )
            .bind(&node_id)
            .bind(&cluster.id)
            .bind(&resolved_name)
            .bind(&node_token_hash)
            .bind(&shunt_version)
            .bind(&labels_json)
            .bind(&now)
            .execute(p)
            .await?;
        });

        let target_revision = resolve_target_revision(&cluster.ring_assignments, &labels);
        let record = NodeRecord {
            id: node_id,
            cluster_id: cluster.id,
            name: resolved_name,
            shunt_version,
            labels,
            active_revision: 0,
            target_revision,
            active_digest: String::new(),
            last_reload_error: None,
            synced_seqs: BTreeMap::new(),
            status: if target_revision.is_none() {
                NodeStatus::Synced
            } else {
                NodeStatus::Converging
            },
            runtime_status: serde_json::json!({}),
            last_heartbeat_at: now.clone(),
            created_at: now,
        };
        Ok((record, node_token, DEFAULT_HEARTBEAT_INTERVAL_SECS))
    }

    pub async fn authenticate_node_token(
        &self,
        node_token: &str,
    ) -> Result<(String, String, BTreeMap<String, String>), ConsoleError> {
        let hash = sha256_prefixed(node_token.as_bytes());
        let rec: Option<(String, String, String)> = on_db!(&self.pool, |p| {
            sqlx::query("SELECT id, cluster_id, labels_json FROM nodes WHERE token_hash = $1")
                .bind(&hash)
                .fetch_optional(p)
                .await?
                .map(|r| (r.get("id"), r.get("cluster_id"), r.get("labels_json")))
        });
        let Some((id, cluster_id, labels_json)) = rec else {
            return Err(ConsoleError::Unauthorized("invalid node token".to_owned()));
        };
        let labels: BTreeMap<String, String> =
            serde_json::from_str(&labels_json).unwrap_or_default();
        Ok((id, cluster_id, labels))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_node_heartbeat(
        &self,
        node_id: &str,
        shunt_version: &str,
        labels: &BTreeMap<String, String>,
        active_revision: u64,
        active_digest: &str,
        last_reload_error: Option<&str>,
        synced_seqs: &BTreeMap<String, u64>,
        runtime_status: &Value,
    ) -> Result<(), ConsoleError> {
        let existing_labels_json: Option<String> = on_db!(&self.pool, |p| {
            sqlx::query_scalar("SELECT labels_json FROM nodes WHERE id = $1")
                .bind(node_id)
                .fetch_optional(p)
                .await?
        });
        let Some(existing_labels_json) = existing_labels_json else {
            return Err(ConsoleError::NotFound(format!(
                "node `{node_id}` not found"
            )));
        };

        // Preserve bootstrap default_labels and console `PATCH .../labels` overrides while
        // still accepting any new label keys reported by the node.
        let mut merged_labels: BTreeMap<String, String> =
            serde_json::from_str(&existing_labels_json).unwrap_or_default();
        for (k, v) in labels {
            merged_labels.entry(k.clone()).or_insert_with(|| v.clone());
        }

        let now = now_rfc3339();
        let labels_json = serde_json::to_string(&merged_labels)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let seqs_json = serde_json::to_string(synced_seqs)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let status_json = serde_json::to_string(runtime_status)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let affected = on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE nodes
                 SET shunt_version = $1, labels_json = $2, active_revision = $3, active_digest = $4,
                     last_reload_error = $5, synced_seqs_json = $6, status_json = $7, last_heartbeat_at = $8
                 WHERE id = $9",
            )
            .bind(shunt_version)
            .bind(&labels_json)
            .bind(active_revision as i64)
            .bind(active_digest)
            .bind(last_reload_error)
            .bind(&seqs_json)
            .bind(&status_json)
            .bind(&now)
            .bind(node_id)
            .execute(p)
            .await?
            .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "node `{node_id}` not found"
            )));
        }
        Ok(())
    }

    pub async fn list_cluster_nodes(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<NodeRecord>, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let head_seqs = self.get_namespace_head_seqs(cluster_id).await?;
        let rev_digests = self.get_revision_digests_map(cluster_id).await?;
        let now = Utc::now();

        struct RawNode {
            id: String,
            cluster_id: String,
            name: String,
            shunt_version: String,
            labels_json: String,
            active_revision: i64,
            active_digest: String,
            last_reload_error: Option<String>,
            synced_seqs_json: String,
            status_json: String,
            last_heartbeat_at: String,
            created_at: String,
        }

        let raw_nodes: Vec<RawNode> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, cluster_id, name, shunt_version, labels_json, active_revision, active_digest,
                        last_reload_error, synced_seqs_json, status_json, last_heartbeat_at, created_at
                 FROM nodes WHERE cluster_id = $1 ORDER BY created_at DESC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| RawNode {
                    id: r.get("id"),
                    cluster_id: r.get("cluster_id"),
                    name: r.get("name"),
                    shunt_version: r.get("shunt_version"),
                    labels_json: r.get("labels_json"),
                    active_revision: r.get("active_revision"),
                    active_digest: r.get("active_digest"),
                    last_reload_error: r.get("last_reload_error"),
                    synced_seqs_json: r.get("synced_seqs_json"),
                    status_json: r.get("status_json"),
                    last_heartbeat_at: r.get("last_heartbeat_at"),
                    created_at: r.get("created_at"),
                })
                .collect()
        });

        let mut parsed_nodes = Vec::with_capacity(raw_nodes.len());
        let mut needed_revs = HashSet::new();
        for r in raw_nodes {
            let labels: BTreeMap<String, String> =
                serde_json::from_str(&r.labels_json).unwrap_or_default();
            let target_revision = resolve_target_revision(&cluster.ring_assignments, &labels);
            if let Some(tr) = target_revision {
                needed_revs.insert(tr);
            }
            parsed_nodes.push((r, labels, target_revision));
        }

        // Resolve Vault-expanded delivery digests for each target revision so nodes running
        // `secret:<slug>` topologies match `target_digest` accurately instead of reporting false
        // `Drifted` after the 30s convergence window.
        let mut delivery_digests: BTreeMap<u64, String> = BTreeMap::new();
        for rev_num in needed_revs {
            match self
                .get_revision_delivery_digest(cluster_id, &cluster.org_id, rev_num)
                .await
            {
                Ok(d) => {
                    delivery_digests.insert(rev_num, d);
                }
                Err(_) => {
                    if let Some(fallback) = rev_digests.get(&rev_num) {
                        delivery_digests.insert(rev_num, fallback.clone());
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(parsed_nodes.len());
        for (r, labels, target_revision) in parsed_nodes {
            let synced_seqs: BTreeMap<String, u64> =
                serde_json::from_str(&r.synced_seqs_json).unwrap_or_default();
            let runtime_status: Value = serde_json::from_str(&r.status_json).unwrap_or_default();
            let active_revision = r.active_revision.max(0) as u64;

            let status = derive_node_status(
                &r.last_heartbeat_at,
                &cluster.updated_at,
                &r.created_at,
                now,
                active_revision,
                &r.active_digest,
                target_revision,
                target_revision.and_then(|rev| delivery_digests.get(&rev).map(String::as_str)),
                r.last_reload_error.as_deref(),
                &synced_seqs,
                &head_seqs,
            );

            out.push(NodeRecord {
                id: r.id,
                cluster_id: r.cluster_id,
                name: r.name,
                shunt_version: r.shunt_version,
                labels,
                active_revision,
                target_revision,
                active_digest: r.active_digest,
                last_reload_error: r.last_reload_error,
                synced_seqs,
                status,
                runtime_status,
                last_heartbeat_at: r.last_heartbeat_at,
                created_at: r.created_at,
            });
        }
        Ok(out)
    }

    pub async fn update_node_labels(
        &self,
        cluster_id: &str,
        node_id: &str,
        labels: BTreeMap<String, String>,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let labels_json =
            serde_json::to_string(&labels).map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let affected = on_db!(&self.pool, |p| {
            sqlx::query("UPDATE nodes SET labels_json = $1 WHERE id = $2 AND cluster_id = $3")
                .bind(&labels_json)
                .bind(node_id)
                .bind(cluster_id)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "node `{node_id}` not found"
            )));
        }

        if let Some(target_rev) = resolve_target_revision(&cluster.ring_assignments, &labels)
            && let Ok(rev) = self.get_revision(cluster_id, target_rev).await
        {
            self.emit_event(ClusterBusEvent::TopologyChanged {
                cluster_id: cluster_id.to_owned(),
                revision: rev.revision,
                digest: rev.digest,
            })
            .await;
        }

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "node.labels.update",
            "node",
            node_id,
            Some(serde_json::json!({ "labels": labels })),
        )
        .await?;
        Ok(())
    }

    pub async fn delete_node(
        &self,
        cluster_id: &str,
        node_id: &str,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let affected = on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM nodes WHERE id = $1 AND cluster_id = $2")
                .bind(node_id)
                .bind(cluster_id)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "node `{node_id}` not found"
            )));
        }
        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "node.delete",
            "node",
            node_id,
            None,
        )
        .await?;
        Ok(())
    }

    // =========================================================================
    // Secrets Vault CRUD (Envelope-Encrypted or Env Passthrough)
    // =========================================================================

    pub async fn list_secrets(&self, org_id: &str) -> Result<Vec<SecretMeta>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, scope_type, scope_id, slug, description, delivery_mode, env_var_name,
                        key_version, metadata_json, etag, created_at, updated_at
                 FROM secrets WHERE org_id = $1 ORDER BY slug ASC",
            )
            .bind(org_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_secret_meta).collect()
        });
        Ok(items)
    }

    pub async fn upsert_secret(
        &self,
        org_id: &str,
        slug: &str,
        input: UpsertSecretInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<SecretMeta, ConsoleError> {
        validate_slug(slug, "secret")?;
        let now_dt = Utc::now();
        let mut wtx = self.begin_write_tx().await?;
        let saved = Self::upsert_secret_tx(
            &mut wtx,
            &self.vault,
            org_id,
            slug,
            input,
            if_match,
            actor,
            now_dt,
        )
        .await?;
        wtx.commit().await?;
        Ok(saved)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn upsert_secret_tx(
        wtx: &mut WriteTx<'_>,
        vault: &SecretsVault,
        org_id: &str,
        slug: &str,
        input: UpsertSecretInput,
        if_match: Option<&str>,
        actor: &AuditActor,
        now_dt: DateTime<Utc>,
    ) -> Result<SecretMeta, ConsoleError> {
        validate_slug(slug, "secret")?;
        let now = now_dt.to_rfc3339();
        let mut meta_val = input.metadata.unwrap_or_else(|| serde_json::json!({}));
        if !meta_val.is_object() {
            meta_val = serde_json::json!({});
        }

        let existing: Option<(String, i64, String, String)> = on_tx!(wtx, |tx| {
            sqlx::query(
                "SELECT id, key_version, etag, created_at FROM secrets
                 WHERE org_id = $1 AND scope_type = $2 AND scope_id = $3 AND slug = $4",
            )
            .bind(org_id)
            .bind(input.scope_type.as_str())
            .bind(&input.scope_id)
            .bind(slug)
            .fetch_optional(&mut **tx)
            .await?
            .map(|r| {
                (
                    r.get("id"),
                    r.get("key_version"),
                    r.get("etag"),
                    r.get("created_at"),
                )
            })
        });

        let (id, key_version, created_at) =
            if let Some((id, prev_ver, cur_etag, created_at)) = existing {
                check_if_match(if_match, &cur_etag)?;
                (id, prev_ver + 1, created_at)
            } else {
                (new_id("sec"), 1, now.clone())
            };

        let (env_var_name, ciphertext, nonce, wrapped_dek, dek_nonce) = match input.delivery_mode {
            SecretDeliveryMode::EnvRef => {
                let var = input
                    .env_var_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        ConsoleError::BadRequest(
                            "env_var_name is required when delivery_mode is `env_ref`".to_owned(),
                        )
                    })?
                    .to_owned();
                if let Some(obj) = meta_val.as_object_mut() {
                    obj.remove("x509");
                }
                (Some(var), None, None, None, None)
            }
            SecretDeliveryMode::Vault => {
                let plaintext = input
                    .value
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        ConsoleError::BadRequest(
                            "secret `value` is required when delivery_mode is `vault`".to_owned(),
                        )
                    })?;
                if let Some(obj) = meta_val.as_object_mut() {
                    if let Some(x509) = parse_pem_x509_metadata(plaintext, now_dt) {
                        let x509_val = serde_json::to_value(&x509)
                            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                        obj.insert("x509".to_owned(), x509_val);
                    } else {
                        obj.remove("x509");
                    }
                }
                let aad = format!("{org_id}|{}|{slug}|{key_version}", input.scope_id);
                let env = vault.encrypt(plaintext.as_bytes(), &aad)?;
                (
                    None,
                    Some(env.ciphertext_b64),
                    Some(env.nonce_b64),
                    Some(env.wrapped_dek_b64),
                    Some(env.dek_nonce_b64),
                )
            }
        };

        let meta_json =
            serde_json::to_string(&meta_val).map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let etag = compute_etag(
            format!(
                "{id}:{key_version}:{}:{}:{now}",
                input.delivery_mode.as_str(),
                input.description
            )
            .as_bytes(),
        );

        if key_version > 1 {
            on_tx!(wtx, |tx| {
                sqlx::query(
                    "UPDATE secrets
                     SET description = $1, delivery_mode = $2, env_var_name = $3,
                         ciphertext = $4, nonce = $5, wrapped_dek = $6, dek_nonce = $7,
                         key_version = $8, metadata_json = $9, etag = $10, updated_at = $11
                     WHERE id = $12",
                )
                .bind(input.description.trim())
                .bind(input.delivery_mode.as_str())
                .bind(&env_var_name)
                .bind(&ciphertext)
                .bind(&nonce)
                .bind(&wrapped_dek)
                .bind(&dek_nonce)
                .bind(key_version)
                .bind(&meta_json)
                .bind(&etag)
                .bind(&now)
                .bind(&id)
                .execute(&mut **tx)
                .await?;
            });
        } else {
            on_tx!(wtx, |tx| {
                sqlx::query(
                    "INSERT INTO secrets
                     (id, org_id, scope_type, scope_id, slug, description, delivery_mode, env_var_name,
                      ciphertext, nonce, wrapped_dek, dek_nonce, key_version, metadata_json, etag, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16)",
                )
                .bind(&id)
                .bind(org_id)
                .bind(input.scope_type.as_str())
                .bind(&input.scope_id)
                .bind(slug)
                .bind(input.description.trim())
                .bind(input.delivery_mode.as_str())
                .bind(&env_var_name)
                .bind(&ciphertext)
                .bind(&nonce)
                .bind(&wrapped_dek)
                .bind(&dek_nonce)
                .bind(key_version)
                .bind(&meta_json)
                .bind(&etag)
                .bind(&now)
                .execute(&mut **tx)
                .await?;
            });
        }

        let audit_diff = serde_json::json!({
            "delivery_mode": input.delivery_mode.as_str(),
            "key_version": key_version,
            "env_var_name": env_var_name,
            "value": "[REDACTED]"
        });
        Self::append_audit_tx(
            wtx,
            actor,
            Some(org_id),
            if input.scope_type == SecretScopeType::Cluster {
                Some(input.scope_id.as_str())
            } else {
                None
            },
            if key_version > 1 {
                "secret.rotate"
            } else {
                "secret.create"
            },
            "secret",
            slug,
            Some(&audit_diff),
        )
        .await?;

        Ok(SecretMeta {
            id,
            org_id: org_id.to_owned(),
            scope_type: input.scope_type,
            scope_id: input.scope_id,
            slug: slug.to_owned(),
            description: input.description.trim().to_owned(),
            delivery_mode: input.delivery_mode,
            env_var_name,
            key_version,
            metadata: meta_val,
            etag,
            created_at,
            updated_at: now,
        })
    }

    pub async fn delete_secret(
        &self,
        org_id: &str,
        slug: &str,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let affected = on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM secrets WHERE org_id = $1 AND slug = $2")
                .bind(org_id)
                .bind(slug)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!("secret `{slug}` not found")));
        }
        self.append_audit(
            actor,
            Some(org_id),
            None,
            "secret.delete",
            "secret",
            slug,
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn resolve_secret_for_cluster(
        &self,
        org_id: &str,
        cluster_id: &str,
        slug: &str,
    ) -> Result<String, ConsoleError> {
        struct RawSecret {
            scope_id: String,
            delivery_mode: String,
            env_var_name: Option<String>,
            ciphertext: Option<String>,
            nonce: Option<String>,
            wrapped_dek: Option<String>,
            dek_nonce: Option<String>,
            key_version: i64,
        }

        let rec: Option<RawSecret> = on_db!(&self.pool, |p| {
            let cluster_row = sqlx::query(
                "SELECT scope_id, delivery_mode, env_var_name, ciphertext, nonce, wrapped_dek, dek_nonce, key_version
                 FROM secrets WHERE org_id = $1 AND scope_type = 'cluster' AND scope_id = $2 AND slug = $3",
            )
            .bind(org_id)
            .bind(cluster_id)
            .bind(slug)
            .fetch_optional(p)
            .await?;
            let chosen = if cluster_row.is_some() {
                cluster_row
            } else {
                sqlx::query(
                    "SELECT scope_id, delivery_mode, env_var_name, ciphertext, nonce, wrapped_dek, dek_nonce, key_version
                     FROM secrets WHERE org_id = $1 AND scope_type = 'org' AND slug = $2",
                )
                .bind(org_id)
                .bind(slug)
                .fetch_optional(p)
                .await?
            };
            chosen.map(|r| RawSecret {
                scope_id: r.get("scope_id"),
                delivery_mode: r.get("delivery_mode"),
                env_var_name: r.get("env_var_name"),
                ciphertext: r.get("ciphertext"),
                nonce: r.get("nonce"),
                wrapped_dek: r.get("wrapped_dek"),
                dek_nonce: r.get("dek_nonce"),
                key_version: r.get("key_version"),
            })
        });
        let Some(row) = rec else {
            return Err(ConsoleError::NotFound(format!(
                "referenced secret `secret:{slug}` not found in vault"
            )));
        };
        if row.delivery_mode == "env_ref" {
            let var = row.env_var_name.unwrap_or_default();
            return Ok(format!("env:{var}"));
        }
        let aad = format!("{org_id}|{}|{slug}|{}", row.scope_id, row.key_version);
        let env = EncryptedEnvelope {
            ciphertext_b64: row.ciphertext.unwrap_or_default(),
            nonce_b64: row.nonce.unwrap_or_default(),
            wrapped_dek_b64: row.wrapped_dek.unwrap_or_default(),
            dek_nonce_b64: row.dek_nonce.unwrap_or_default(),
        };
        let plain = self.vault.decrypt(&env, &aad)?;
        String::from_utf8(plain)
            .map_err(|e| ConsoleError::Vault(format!("decrypted secret is not valid UTF-8: {e}")))
    }

    // =========================================================================
    // Channel 1: Topology Resources, Validation, Publish & Rollback
    // =========================================================================

    pub async fn list_topology_resources(
        &self,
        cluster_id: &str,
        kind_filter: Option<TopologyResourceKind>,
    ) -> Result<Vec<TopologyResource>, ConsoleError> {
        let items = match kind_filter {
            Some(kind) => on_db!(&self.pool, |p| {
                let rows = sqlx::query(
                    "SELECT id, cluster_id, kind, slug, sort_order, version, etag, spec_json, draft_state, updated_by, created_at, updated_at
                     FROM topology_resources WHERE cluster_id = $1 AND kind = $2
                     ORDER BY sort_order ASC, slug ASC",
                )
                .bind(cluster_id)
                .bind(kind.as_str())
                .fetch_all(p)
                .await?;
                rows.into_iter().map(row_to_topology_resource).collect()
            }),
            None => on_db!(&self.pool, |p| {
                let rows = sqlx::query(
                    "SELECT id, cluster_id, kind, slug, sort_order, version, etag, spec_json, draft_state, updated_by, created_at, updated_at
                     FROM topology_resources WHERE cluster_id = $1
                     ORDER BY kind ASC, sort_order ASC, slug ASC",
                )
                .bind(cluster_id)
                .fetch_all(p)
                .await?;
                rows.into_iter().map(row_to_topology_resource).collect()
            }),
        };
        Ok(items)
    }

    pub async fn get_topology_resource(
        &self,
        cluster_id: &str,
        kind: TopologyResourceKind,
        slug: &str,
    ) -> Result<TopologyResource, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, cluster_id, kind, slug, sort_order, version, etag, spec_json, draft_state, updated_by, created_at, updated_at
                 FROM topology_resources WHERE cluster_id = $1 AND kind = $2 AND slug = $3",
            )
            .bind(cluster_id)
            .bind(kind.as_str())
            .bind(slug)
            .fetch_optional(p)
            .await?
            .map(row_to_topology_resource)
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("{} `{slug}` not found", kind.as_str())))
    }

    pub async fn upsert_topology_resource(
        &self,
        cluster_id: &str,
        kind: TopologyResourceKind,
        slug: &str,
        input: UpsertResourceInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<TopologyResource, ConsoleError> {
        validate_slug(slug, "slug")?;
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let now = now_rfc3339();
        let mut wtx = self.begin_write_tx().await?;
        let saved = Self::upsert_topology_resource_tx(
            &mut wtx,
            cluster_id,
            &cluster.org_id,
            kind,
            slug,
            input,
            if_match,
            actor,
            &now,
        )
        .await?;
        wtx.commit().await?;
        Ok(saved)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn upsert_topology_resource_tx(
        wtx: &mut WriteTx<'_>,
        cluster_id: &str,
        org_id: &str,
        kind: TopologyResourceKind,
        slug: &str,
        input: UpsertResourceInput,
        if_match: Option<&str>,
        actor: &AuditActor,
        now: &str,
    ) -> Result<TopologyResource, ConsoleError> {
        validate_slug(slug, "slug")?;
        let spec_json = serde_json::to_string(&input.spec)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let existing: Option<(String, i64, i64, String, String)> = on_tx!(wtx, |tx| {
            sqlx::query(
                "SELECT id, sort_order, version, etag, created_at FROM topology_resources
                 WHERE cluster_id = $1 AND kind = $2 AND slug = $3",
            )
            .bind(cluster_id)
            .bind(kind.as_str())
            .bind(slug)
            .fetch_optional(&mut **tx)
            .await?
            .map(|r| {
                (
                    r.get("id"),
                    r.get("sort_order"),
                    r.get("version"),
                    r.get("etag"),
                    r.get("created_at"),
                )
            })
        });

        let (id, sort_order, version, etag, created_at) = if let Some((
            id,
            prev_sort,
            prev_ver,
            cur_etag,
            created_at,
        )) = existing
        {
            check_if_match(if_match, &cur_etag)?;
            let sort_order = input.sort_order.unwrap_or(prev_sort);
            let version = prev_ver + 1;
            let etag = compute_etag(format!("{id}:{version}:{spec_json}").as_bytes());
            on_tx!(wtx, |tx| {
                sqlx::query(
                        "UPDATE topology_resources
                         SET sort_order = $1, version = $2, etag = $3, spec_json = $4, draft_state = 'active',
                             updated_by = $5, updated_at = $6
                         WHERE id = $7",
                    )
                    .bind(sort_order)
                    .bind(version)
                    .bind(&etag)
                    .bind(&spec_json)
                    .bind(&actor.actor_id)
                    .bind(now)
                    .bind(&id)
                    .execute(&mut **tx)
                    .await?;
            });
            (id, sort_order, version, etag, created_at)
        } else {
            let id = new_id("res");
            let sort_order = input.sort_order.unwrap_or(0);
            let etag = compute_etag(format!("{id}:1:{spec_json}").as_bytes());
            on_tx!(wtx, |tx| {
                sqlx::query(
                        "INSERT INTO topology_resources
                         (id, cluster_id, kind, slug, sort_order, version, etag, spec_json, draft_state, updated_by, created_at, updated_at)
                         VALUES ($1, $2, $3, $4, $5, 1, $6, $7, 'active', $8, $9, $9)",
                    )
                    .bind(&id)
                    .bind(cluster_id)
                    .bind(kind.as_str())
                    .bind(slug)
                    .bind(sort_order)
                    .bind(&etag)
                    .bind(&spec_json)
                    .bind(&actor.actor_id)
                    .bind(now)
                    .execute(&mut **tx)
                    .await?;
            });
            (id, sort_order, 1, etag, now.to_owned())
        };

        let audit_diff = serde_json::json!({ "version": version });
        Self::append_audit_tx(
            wtx,
            actor,
            Some(org_id),
            Some(cluster_id),
            "topology_resource.upsert",
            kind.as_str(),
            slug,
            Some(&audit_diff),
        )
        .await?;

        Ok(TopologyResource {
            id,
            cluster_id: cluster_id.to_owned(),
            kind,
            slug: slug.to_owned(),
            sort_order,
            version,
            etag,
            spec: input.spec,
            draft_state: "active".to_owned(),
            updated_by: actor.actor_id.clone(),
            created_at,
            updated_at: now.to_owned(),
        })
    }

    /// Atomically verifies `If-Match` on `target_kind`/`target_slug` inside a write transaction
    /// BEFORE upserting any sidecar topology resources, extracted Vault secrets, target resource,
    /// or `admin_audit_log` rows.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_topology_resources_and_secrets_atomic(
        &self,
        cluster_id: &str,
        sidecar_resources: &[(TopologyResourceKind, String, UpsertResourceInput)],
        target_kind: TopologyResourceKind,
        target_slug: &str,
        target_input: UpsertResourceInput,
        target_if_match: Option<&str>,
        secrets: &[(String, UpsertSecretInput)],
        actor: &AuditActor,
    ) -> Result<TopologyResource, ConsoleError> {
        validate_slug(target_slug, "slug")?;
        for (_, slug, _) in sidecar_resources {
            validate_slug(slug, "slug")?;
        }
        for (slug, _) in secrets {
            validate_slug(slug, "secret")?;
        }
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let is_pg = self.db_kind == DbKind::Postgres;
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();

        let mut wtx = self.begin_write_tx().await?;

        // Check target `If-Match` FIRST inside the write transaction before any mutation.
        let target_etag: Option<String> = on_tx!(&mut wtx, |tx| {
            let sql = if is_pg {
                "SELECT etag FROM topology_resources
                 WHERE cluster_id = $1 AND kind = $2 AND slug = $3 FOR UPDATE"
            } else {
                "SELECT etag FROM topology_resources
                 WHERE cluster_id = $1 AND kind = $2 AND slug = $3"
            };
            sqlx::query_scalar(sql)
                .bind(cluster_id)
                .bind(target_kind.as_str())
                .bind(target_slug)
                .fetch_optional(&mut **tx)
                .await?
        });
        if let Some(ref cur_etag) = target_etag {
            check_if_match(target_if_match, cur_etag)?;
        } else if let Some(expected) = target_if_match.map(str::trim)
            && expected != "*"
        {
            return Err(ConsoleError::PreconditionFailed {
                expected: expected.to_owned(),
                actual: String::new(),
            });
        }

        for (kind, slug, input) in sidecar_resources {
            Self::upsert_topology_resource_tx(
                &mut wtx,
                cluster_id,
                &cluster.org_id,
                *kind,
                slug,
                input.clone(),
                None,
                actor,
                &now,
            )
            .await?;
        }

        for (slug, secret_input) in secrets {
            Self::upsert_secret_tx(
                &mut wtx,
                &self.vault,
                &cluster.org_id,
                slug,
                secret_input.clone(),
                None,
                actor,
                now_dt,
            )
            .await?;
        }

        let saved = Self::upsert_topology_resource_tx(
            &mut wtx,
            cluster_id,
            &cluster.org_id,
            target_kind,
            target_slug,
            target_input,
            None,
            actor,
            &now,
        )
        .await?;

        wtx.commit().await?;
        Ok(saved)
    }

    pub async fn delete_topology_resource(
        &self,
        cluster_id: &str,
        kind: TopologyResourceKind,
        slug: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<(), ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let existing = self.get_topology_resource(cluster_id, kind, slug).await?;
        check_if_match(if_match, &existing.etag)?;
        on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM topology_resources WHERE id = $1")
                .bind(&existing.id)
                .execute(p)
                .await?;
        });
        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "topology_resource.delete",
            kind.as_str(),
            slug,
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn import_toml_into_cluster(
        &self,
        cluster_id: &str,
        toml_src: &str,
        actor: &AuditActor,
    ) -> Result<ValidateDraftResult, ConsoleError> {
        let res = self
            .import_toml_with_options(
                cluster_id,
                ImportTomlInput {
                    toml: toml_src.to_owned(),
                    extract_secrets: false,
                    preview_only: false,
                },
                actor,
            )
            .await?;
        Ok(res.validation)
    }

    pub async fn import_toml_with_options(
        &self,
        cluster_id: &str,
        input: ImportTomlInput,
        actor: &AuditActor,
    ) -> Result<ImportTomlResult, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let cfg: shunt_config::GatewayConfig = toml::from_str(&input.toml)
            .map_err(|e| ConsoleError::BadRequest(format!("invalid shunt.toml: {e}")))?;

        let existing_cluster_slugs: HashSet<String> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT slug FROM secrets WHERE org_id = $1 AND scope_type = 'cluster' AND scope_id = $2",
            )
            .bind(&cluster.org_id)
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| r.get::<String, _>("slug"))
                .collect()
        });

        let (rewritten_cfg, extracted_pairs) = if input.extract_secrets {
            ConsoleCompiler::extract_inline_secrets(&cfg, &existing_cluster_slugs)?
        } else {
            (cfg, Vec::new())
        };

        let items = ConsoleCompiler::decompose_gateway_config(&rewritten_cfg)?;
        let extracted_refs: Vec<ExtractedSecretRef> =
            extracted_pairs.iter().map(|(r, _)| r.clone()).collect();

        if input.preview_only {
            let now = now_rfc3339();
            let transient_resources: Vec<TopologyResource> = items
                .into_iter()
                .map(|(kind, slug, sort_order, spec)| TopologyResource {
                    id: format!("preview_{slug}"),
                    cluster_id: cluster_id.to_owned(),
                    kind,
                    slug,
                    sort_order,
                    version: 1,
                    etag: "\"preview\"".to_owned(),
                    spec,
                    draft_state: "active".to_owned(),
                    updated_by: actor.actor_id.clone(),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                })
                .collect();

            let mut secrets_map = self
                .resolve_secrets_map_for_resources(
                    &cluster.org_id,
                    cluster_id,
                    &transient_resources,
                )
                .await;
            for (r, plaintext) in &extracted_pairs {
                secrets_map.insert(r.slug.clone(), Ok(plaintext.clone()));
            }
            let validation = ConsoleCompiler::validate_preview_with_resolver(
                &cluster.slug,
                &transient_resources,
                Some(|slug: &str| match secrets_map.get(slug) {
                    Some(Ok(v)) => Ok(v.clone()),
                    Some(Err(e)) => Err(ConsoleError::NotFound(e.to_string())),
                    None => Err(ConsoleError::NotFound(format!(
                        "referenced secret `secret:{slug}` not found in vault"
                    ))),
                }),
            )?;
            return Ok(ImportTomlResult {
                validation,
                extracted_secrets: extracted_refs,
            });
        }

        // Persist extracted secrets (deduplicated by slug) into cluster-scoped Vault.
        let mut upserted_slugs = HashSet::new();
        for (r, plaintext) in &extracted_pairs {
            if upserted_slugs.insert(r.slug.clone()) {
                self.upsert_secret(
                    &cluster.org_id,
                    &r.slug,
                    UpsertSecretInput {
                        description: format!("Extracted from shunt.toml ({})", r.path),
                        scope_type: SecretScopeType::Cluster,
                        scope_id: cluster_id.to_owned(),
                        delivery_mode: SecretDeliveryMode::Vault,
                        value: Some(plaintext.clone()),
                        env_var_name: None,
                        metadata: None,
                    },
                    None,
                    actor,
                )
                .await?;
            }
        }

        let now = now_rfc3339();
        let mut prepared_rows = Vec::with_capacity(items.len());
        for (kind, slug, sort_order, spec) in items {
            let id = new_id("res");
            let spec_json =
                serde_json::to_string(&spec).map_err(|e| ConsoleError::Internal(e.to_string()))?;
            let etag = compute_etag(format!("{id}:1:{spec_json}").as_bytes());
            prepared_rows.push((id, kind, slug, sort_order, etag, spec_json));
        }

        let extracted_slug_list: Vec<String> = upserted_slugs.into_iter().collect();
        let audit_diff = serde_json::json!({
            "extracted_secret_count": extracted_slug_list.len(),
            "extracted_secret_slugs": extracted_slug_list
        });

        let mut wtx = self.begin_write_tx().await?;
        on_tx!(&mut wtx, |tx| {
            sqlx::query("DELETE FROM topology_resources WHERE cluster_id = $1")
                .bind(cluster_id)
                .execute(&mut **tx)
                .await?;
            for (id, kind, slug, sort_order, etag, spec_json) in &prepared_rows {
                sqlx::query(
                    "INSERT INTO topology_resources
                     (id, cluster_id, kind, slug, sort_order, version, etag, spec_json, draft_state, updated_by, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, 1, $6, $7, 'active', $8, $9, $9)",
                )
                .bind(id)
                .bind(cluster_id)
                .bind(kind.as_str())
                .bind(slug)
                .bind(*sort_order)
                .bind(etag)
                .bind(spec_json)
                .bind(&actor.actor_id)
                .bind(&now)
                .execute(&mut **tx)
                .await?;
            }
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "topology.import_toml",
            "cluster",
            &cluster.slug,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        let validation = self.validate_cluster_draft(cluster_id).await?;
        Ok(ImportTomlResult {
            validation,
            extracted_secrets: extracted_refs,
        })
    }

    pub async fn validate_cluster_draft(
        &self,
        cluster_id: &str,
    ) -> Result<ValidateDraftResult, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let resources = self.list_topology_resources(cluster_id, None).await?;
        let secrets_map = self
            .resolve_secrets_map_for_resources(&cluster.org_id, cluster_id, &resources)
            .await;
        ConsoleCompiler::validate_preview_with_resolver(
            &cluster.slug,
            &resources,
            Some(|slug: &str| match secrets_map.get(slug) {
                Some(Ok(v)) => Ok(v.clone()),
                Some(Err(e)) => Err(ConsoleError::NotFound(e.to_string())),
                None => Err(ConsoleError::NotFound(format!(
                    "referenced secret `secret:{slug}` not found in vault"
                ))),
            }),
        )
    }

    pub async fn publish_revision(
        &self,
        cluster_id: &str,
        input: PublishRevisionInput,
        actor: &AuditActor,
    ) -> Result<TopologyRevision, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let resources = self.list_topology_resources(cluster_id, None).await?;
        let secrets_map = self
            .resolve_secrets_map_for_resources(&cluster.org_id, cluster_id, &resources)
            .await;

        let missing_diags: Vec<DiagnosticItem> = secrets_map
            .iter()
            .filter_map(|(slug, res)| {
                res.as_ref().err().map(|err| DiagnosticItem {
                    severity: "error".to_owned(),
                    rule: "vault.secret_missing".to_owned(),
                    subject: Some(format!("secret:{slug}")),
                    message: err.to_string(),
                })
            })
            .collect();
        if !missing_diags.is_empty() {
            return Err(ConsoleError::Validation {
                message: format!(
                    "cannot publish: {} referenced Vault secret(s) could not be resolved",
                    missing_diags.len()
                ),
                diagnostics: missing_diags,
            });
        }

        let compiled = ConsoleCompiler::compile_and_verify_with_resolver(
            &cluster.slug,
            &resources,
            input.strict,
            Some(|slug: &str| match secrets_map.get(slug) {
                Some(Ok(v)) => Ok(v.clone()),
                Some(Err(e)) => Err(ConsoleError::NotFound(e.to_string())),
                None => Err(ConsoleError::NotFound(format!(
                    "referenced secret `secret:{slug}` not found in vault"
                ))),
            }),
        )?;
        if !compiled.verify_report.passed {
            return Err(ConsoleError::Validation {
                message: format!(
                    "shunt verify failed with {} error(s), {} warning(s)",
                    compiled.verify_report.errors, compiled.verify_report.warnings
                ),
                diagnostics: compiled.diagnostics,
            });
        }

        let max_rev: i64 = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT COALESCE(MAX(revision), 0) FROM topology_revisions WHERE cluster_id = $1",
            )
            .bind(cluster_id)
            .fetch_one(p)
            .await?
        });
        let revision = (max_rev as u64) + 1;
        let signature_b64 = self.signer.sign_revision(revision, &compiled.digest);
        let verify_json = serde_json::to_string(&compiled.verify_report)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let mut next_rings = cluster.ring_assignments.clone();
        let selector = if input.ring_selector.trim().is_empty() {
            "*".to_owned()
        } else {
            input.ring_selector.trim().to_owned()
        };
        next_rings.insert(selector.clone(), revision);
        let rings_json = serde_json::to_string(&next_rings)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let rev_id = new_id("rev");
        let now = now_rfc3339();
        let new_cluster_etag = compute_etag(format!("{}:{revision}:{now}", cluster.id).as_bytes());

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO topology_revisions
                 (id, cluster_id, revision, digest, compiled_toml, verify_report_json, signature_b64,
                  ring_assignments_json, notes, published_by, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .bind(&rev_id)
            .bind(cluster_id)
            .bind(revision as i64)
            .bind(&compiled.digest)
            .bind(&compiled.redacted_toml)
            .bind(&verify_json)
            .bind(&signature_b64)
            .bind(&rings_json)
            .bind(input.notes.trim())
            .bind(&actor.actor_id)
            .bind(&now)
            .execute(p)
            .await?;

            sqlx::query(
                "UPDATE clusters SET ring_assignments_json = $1, etag = $2, updated_at = $3 WHERE id = $4",
            )
            .bind(&rings_json)
            .bind(&new_cluster_etag)
            .bind(&now)
            .bind(cluster_id)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "revision.publish",
            "topology_revision",
            &format!("rev-{revision}"),
            Some(serde_json::json!({
                "revision": revision,
                "digest": compiled.digest,
                "ring_selector": selector,
                "notes": input.notes
            })),
        )
        .await?;

        self.emit_event(ClusterBusEvent::TopologyChanged {
            cluster_id: cluster_id.to_owned(),
            revision,
            digest: compiled.digest.clone(),
        })
        .await;

        Ok(TopologyRevision {
            id: rev_id,
            cluster_id: cluster_id.to_owned(),
            revision,
            digest: compiled.digest,
            compiled_toml: compiled.redacted_toml,
            verify_report: serde_json::from_str(&verify_json).unwrap_or_default(),
            signature_b64,
            ring_assignments: next_rings,
            notes: input.notes.trim().to_owned(),
            published_by: actor.actor_id.clone(),
            created_at: now,
        })
    }

    pub async fn rollback_or_promote_revision(
        &self,
        cluster_id: &str,
        target_revision: u64,
        ring_selector: &str,
        action_name: &str,
        actor: &AuditActor,
    ) -> Result<Cluster, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let rev = self.get_revision(cluster_id, target_revision).await?;

        let mut next_rings = cluster.ring_assignments.clone();
        let selector = if ring_selector.trim().is_empty() {
            "*"
        } else {
            ring_selector.trim()
        };
        if selector == "*" && action_name == "revision.rollback" {
            next_rings.clear();
        }
        next_rings.insert(selector.to_owned(), target_revision);
        let rings_json = serde_json::to_string(&next_rings)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let now = now_rfc3339();
        let etag = compute_etag(format!("{}:{rings_json}:{now}", cluster.id).as_bytes());

        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE clusters SET ring_assignments_json = $1, etag = $2, updated_at = $3 WHERE id = $4",
            )
            .bind(&rings_json)
            .bind(&etag)
            .bind(&now)
            .bind(cluster_id)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            action_name,
            "topology_revision",
            &format!("rev-{target_revision}"),
            Some(serde_json::json!({
                "target_revision": target_revision,
                "ring_selector": selector,
                "channel2_untouched": true
            })),
        )
        .await?;

        self.emit_event(ClusterBusEvent::TopologyChanged {
            cluster_id: cluster_id.to_owned(),
            revision: rev.revision,
            digest: rev.digest,
        })
        .await;

        self.get_cluster_by_id(cluster_id).await
    }

    pub async fn list_revisions(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<TopologyRevision>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, cluster_id, revision, digest, compiled_toml, verify_report_json,
                        signature_b64, ring_assignments_json, notes, published_by, created_at
                 FROM topology_revisions WHERE cluster_id = $1 ORDER BY revision DESC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_topology_revision).collect()
        });
        Ok(items)
    }

    pub async fn get_revision(
        &self,
        cluster_id: &str,
        revision: u64,
    ) -> Result<TopologyRevision, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, cluster_id, revision, digest, compiled_toml, verify_report_json,
                        signature_b64, ring_assignments_json, notes, published_by, created_at
                 FROM topology_revisions WHERE cluster_id = $1 AND revision = $2",
            )
            .bind(cluster_id)
            .bind(revision as i64)
            .fetch_optional(p)
            .await?
            .map(row_to_topology_revision)
        });
        item.ok_or_else(|| {
            ConsoleError::NotFound(format!("topology revision #{revision} not found"))
        })
    }

    pub async fn build_node_delivery_bundle(
        &self,
        cluster_id: &str,
        revision: u64,
    ) -> Result<shunt_config::TopologyBundleResponse, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let rev = self.get_revision(cluster_id, revision).await?;
        let (delivered_toml, digest) = self
            .resolve_revision_toml_and_digest(&cluster.org_id, cluster_id, &rev)
            .await?;
        let signature_b64 = self.signer.sign_revision(rev.revision, &digest);

        Ok(shunt_config::TopologyBundleResponse {
            revision: rev.revision,
            digest,
            compiled_toml: delivered_toml,
            signature_b64: Some(signature_b64),
        })
    }

    pub async fn get_revision_delivery_digest(
        &self,
        cluster_id: &str,
        org_id: &str,
        revision: u64,
    ) -> Result<String, ConsoleError> {
        let rev = self.get_revision(cluster_id, revision).await?;
        if !rev.compiled_toml.contains("secret:")
            && !toml_may_need_ai_sync_defaults(&rev.compiled_toml)
            && !toml_may_need_mcp_sync_defaults(&rev.compiled_toml)
            && !toml_may_need_telemetry_defaults(&rev.compiled_toml)
        {
            return Ok(rev.digest);
        }
        let (_, digest) = self
            .resolve_revision_toml_and_digest(org_id, cluster_id, &rev)
            .await?;
        Ok(digest)
    }

    async fn resolve_revision_toml_and_digest(
        &self,
        org_id: &str,
        cluster_id: &str,
        rev: &TopologyRevision,
    ) -> Result<(String, String), ConsoleError> {
        let mut needed_slugs = Vec::new();
        collect_secret_slugs_in_toml(&rev.compiled_toml, &mut needed_slugs);
        if needed_slugs.is_empty()
            && !toml_may_need_ai_sync_defaults(&rev.compiled_toml)
            && !toml_may_need_mcp_sync_defaults(&rev.compiled_toml)
            && !toml_may_need_telemetry_defaults(&rev.compiled_toml)
        {
            return Ok((rev.compiled_toml.clone(), rev.digest.clone()));
        }

        let mut resolved_map = BTreeMap::new();
        for slug in needed_slugs {
            if let std::collections::btree_map::Entry::Vacant(e) = resolved_map.entry(slug) {
                let val = self
                    .resolve_secret_for_cluster(org_id, cluster_id, e.key())
                    .await?;
                e.insert(val);
            }
        }

        let delivered_toml = ConsoleCompiler::resolve_secrets_for_delivery_with_revision(
            &rev.compiled_toml,
            Some(rev.revision),
            |slug| {
                resolved_map
                    .get(slug)
                    .cloned()
                    .ok_or_else(|| ConsoleError::NotFound(format!("secret `{slug}` not resolved")))
            },
        )?;

        if delivered_toml == rev.compiled_toml {
            return Ok((rev.compiled_toml.clone(), rev.digest.clone()));
        }
        let digest = sha256_prefixed(delivered_toml.as_bytes());
        Ok((delivered_toml, digest))
    }

    async fn resolve_secrets_map_for_resources(
        &self,
        org_id: &str,
        cluster_id: &str,
        resources: &[TopologyResource],
    ) -> BTreeMap<String, Result<String, ConsoleError>> {
        let mut needed = Vec::new();
        for res in resources {
            if res.draft_state != "deleted" {
                collect_secret_slugs_in_json(&res.spec, &mut needed);
            }
        }
        let mut map = BTreeMap::new();
        for slug in needed {
            if let std::collections::btree_map::Entry::Vacant(e) = map.entry(slug) {
                let res = self
                    .resolve_secret_for_cluster(org_id, cluster_id, e.key())
                    .await;
                e.insert(res);
            }
        }
        map
    }

    async fn resolve_secrets_map_for_toml(
        &self,
        org_id: &str,
        cluster_id: &str,
        toml_src: &str,
    ) -> BTreeMap<String, Result<String, ConsoleError>> {
        let mut needed = Vec::new();
        collect_secret_slugs_in_toml(toml_src, &mut needed);
        let mut map = BTreeMap::new();
        for slug in needed {
            if let std::collections::btree_map::Entry::Vacant(e) = map.entry(slug) {
                let res = self
                    .resolve_secret_for_cluster(org_id, cluster_id, e.key())
                    .await;
                e.insert(res);
            }
        }
        map
    }

    pub async fn reorder_routes(
        &self,
        cluster_id: &str,
        route_slugs: &[String],
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<Vec<TopologyResource>, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let existing = self
            .list_topology_resources(cluster_id, Some(TopologyResourceKind::Route))
            .await?;
        let current_etag = compute_routes_collection_etag(&existing);
        check_if_match(if_match, &current_etag)?;

        let mut seen = HashSet::with_capacity(route_slugs.len());
        for slug in route_slugs {
            if !seen.insert(slug.as_str()) {
                return Err(ConsoleError::BadRequest(format!(
                    "duplicate route slug `{slug}` in reorder request"
                )));
            }
        }

        let existing_by_slug: BTreeMap<&str, &TopologyResource> =
            existing.iter().map(|r| (r.slug.as_str(), r)).collect();

        for slug in route_slugs {
            if !existing_by_slug.contains_key(slug.as_str()) {
                return Err(ConsoleError::BadRequest(format!(
                    "unknown route slug `{slug}` in reorder request"
                )));
            }
        }
        if route_slugs.len() != existing.len() {
            let missing: Vec<&str> = existing
                .iter()
                .filter(|r| !seen.contains(r.slug.as_str()))
                .map(|r| r.slug.as_str())
                .collect();
            return Err(ConsoleError::BadRequest(format!(
                "reorder request must include every existing route slug (missing: {})",
                missing.join(", ")
            )));
        }

        let previous_order: Vec<String> = existing.iter().map(|r| r.slug.clone()).collect();
        let now = now_rfc3339();
        let mut updates = Vec::with_capacity(route_slugs.len());
        for (idx, slug) in route_slugs.iter().enumerate() {
            let res = existing_by_slug[slug.as_str()];
            let new_ver = res.version + 1;
            let spec_json = serde_json::to_string(&res.spec)
                .map_err(|e| ConsoleError::Internal(e.to_string()))?;
            let new_etag =
                compute_etag(format!("{}:{new_ver}:{idx}:{spec_json}", res.id).as_bytes());
            updates.push((res.id.clone(), idx as i64, new_ver, new_etag));
        }

        let audit_diff = serde_json::json!({
            "previous_order": previous_order,
            "new_order": route_slugs
        });
        let mut wtx = self.begin_write_tx().await?;
        on_tx!(&mut wtx, |tx| {
            for (id, sort_order, version, etag) in &updates {
                sqlx::query(
                    "UPDATE topology_resources
                     SET sort_order = $1, version = $2, etag = $3, updated_by = $4, updated_at = $5
                     WHERE id = $6",
                )
                .bind(*sort_order)
                .bind(*version)
                .bind(etag)
                .bind(&actor.actor_id)
                .bind(&now)
                .bind(id)
                .execute(&mut **tx)
                .await?;
            }
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "routes.reorder",
            "cluster",
            &cluster.slug,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.list_topology_resources(cluster_id, Some(TopologyResourceKind::Route))
            .await
    }

    pub async fn simulate_cluster(
        &self,
        cluster_id: &str,
        input: SimulateClusterInput,
    ) -> Result<SimulateOutputDto, ConsoleError> {
        validate_simulation_input(&input)?;
        let cluster = self.get_cluster_by_id(cluster_id).await?;

        let target_trimmed = input.target.trim();
        let (cfg, secrets_map) = if target_trimmed == "draft" {
            let resources = self.list_topology_resources(cluster_id, None).await?;
            let secrets_map = self
                .resolve_secrets_map_for_resources(&cluster.org_id, cluster_id, &resources)
                .await;
            let compiled = ConsoleCompiler::compile_and_verify_with_resolver(
                &cluster.slug,
                &resources,
                false,
                Some(|slug: &str| match secrets_map.get(slug) {
                    Some(Ok(v)) => Ok(v.clone()),
                    Some(Err(e)) => Err(ConsoleError::NotFound(e.to_string())),
                    None => Err(ConsoleError::NotFound(format!(
                        "referenced secret `secret:{slug}` not found in vault"
                    ))),
                }),
            )?;
            (compiled.config, secrets_map)
        } else {
            let rev_str = target_trimmed
                .strip_prefix("revision:")
                .unwrap_or(target_trimmed);
            let rev_num = rev_str.parse::<u64>().ok().filter(|&n| n >= 1).ok_or_else(|| {
                ConsoleError::BadRequest(format!(
                    "invalid simulation target `{}`; expected `draft`, `<revision>`, or `revision:<N>`",
                    input.target
                ))
            })?;
            let rev = self.get_revision(cluster_id, rev_num).await?;
            let cfg: shunt_config::GatewayConfig =
                toml::from_str(&rev.compiled_toml).map_err(|e| {
                    ConsoleError::Internal(format!(
                        "stored revision #{rev_num} TOML is invalid: {e}"
                    ))
                })?;
            let secrets_map = self
                .resolve_secrets_map_for_toml(&cluster.org_id, cluster_id, &rev.compiled_toml)
                .await;
            (cfg, secrets_map)
        };

        let sim_cfg = prepare_config_for_simulation(&cfg, |slug| match secrets_map.get(slug) {
            Some(Ok(v)) => Ok(v.clone()),
            Some(Err(e)) => Err(ConsoleError::NotFound(e.to_string())),
            None => Err(ConsoleError::NotFound(format!(
                "referenced secret `secret:{slug}` not found in vault"
            ))),
        })?;

        let sim_input = shunt_config::SimulateInput {
            method: input.method.trim().to_ascii_uppercase(),
            host: input
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            path: input.path.trim().to_owned(),
            headers: input.headers,
        };

        let registry = build_validation_registry();
        let resolved_secrets: Vec<String> = secrets_map
            .values()
            .filter_map(|r| r.as_ref().ok().cloned())
            .filter(|s| s.len() >= 4)
            .collect();

        let out = shunt_config::simulate_request_with_registry(&sim_cfg, &registry, &sim_input)
            .map_err(|err| {
                let mut msg = err.to_string();
                for sec in &resolved_secrets {
                    if msg.contains(sec) {
                        msg = msg.replace(sec, "[REDACTED]");
                    }
                }
                ConsoleError::Validation {
                    message: msg.clone(),
                    diagnostics: vec![DiagnosticItem {
                        severity: "error".to_owned(),
                        rule: "simulate.compile".to_owned(),
                        subject: None,
                        message: msg,
                    }],
                }
            })?;

        Ok(SimulateOutputDto::from(out))
    }

    pub async fn diff_topology(
        &self,
        cluster_id: &str,
        rev_spec: &str,
        against_spec: Option<&str>,
    ) -> Result<RevisionDiffResult, ConsoleError> {
        let _cluster = self.get_cluster_by_id(cluster_id).await?;

        #[derive(Clone, Copy)]
        enum RefTarget {
            Empty,
            Draft,
            Revision(u64),
        }

        let parse_target = |raw: &str, allow_zero: bool| -> Result<RefTarget, ConsoleError> {
            let trimmed = raw.trim();
            if trimmed == "draft" {
                return Ok(RefTarget::Draft);
            }
            if trimmed == "0" && allow_zero {
                return Ok(RefTarget::Empty);
            }
            let num = trimmed
                .strip_prefix("revision:")
                .unwrap_or(trimmed)
                .parse::<u64>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| {
                    ConsoleError::BadRequest(format!("invalid revision reference `{raw}`"))
                })?;
            Ok(RefTarget::Revision(num))
        };

        let target_ref = parse_target(rev_spec, false)?;
        let target_label = match target_ref {
            RefTarget::Draft => "draft".to_owned(),
            RefTarget::Revision(n) => n.to_string(),
            RefTarget::Empty => "0".to_owned(),
        };

        let (base_ref, base_label) = match against_spec.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed = parse_target(raw, true)?;
                let lbl = match parsed {
                    RefTarget::Empty => "0".to_owned(),
                    RefTarget::Draft => "draft".to_owned(),
                    RefTarget::Revision(n) => n.to_string(),
                };
                (parsed, lbl)
            }
            None => match target_ref {
                RefTarget::Revision(n) if n > 1 => {
                    (RefTarget::Revision(n - 1), (n - 1).to_string())
                }
                RefTarget::Revision(_) => (RefTarget::Empty, "0".to_owned()),
                RefTarget::Draft => {
                    let latest: i64 = on_db!(&self.pool, |p| {
                        sqlx::query_scalar(
                            "SELECT COALESCE(MAX(revision), 0) FROM topology_revisions WHERE cluster_id = $1",
                        )
                        .bind(cluster_id)
                        .fetch_one(p)
                        .await?
                    });
                    if latest > 0 {
                        let rev = latest as u64;
                        (RefTarget::Revision(rev), rev.to_string())
                    } else {
                        (RefTarget::Empty, "0".to_owned())
                    }
                }
                RefTarget::Empty => (RefTarget::Empty, "0".to_owned()),
            },
        };

        let load_side = |side: RefTarget| async move {
            match side {
                RefTarget::Empty => Ok::<_, ConsoleError>((String::new(), None, Vec::new())),
                RefTarget::Draft => {
                    let resources = self.list_topology_resources(cluster_id, None).await?;
                    match ConsoleCompiler::assemble_gateway_config(&resources) {
                        Ok(cfg) => {
                            let mut val = serde_json::to_value(&cfg)
                                .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                            redact_inline_secrets_preserving_refs(&mut val);
                            let redacted_cfg: shunt_config::GatewayConfig =
                                serde_json::from_value(val)
                                    .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                            let redacted_toml = toml::to_string_pretty(&redacted_cfg)
                                .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                            let digest = sha256_prefixed(redacted_toml.as_bytes());
                            let items: Vec<(TopologyResourceKind, String, Value)> =
                                ConsoleCompiler::decompose_gateway_config(&redacted_cfg)?
                                    .into_iter()
                                    .map(|(k, s, _, spec)| (k, s, spec))
                                    .collect();
                            Ok((redacted_toml, Some(digest), items))
                        }
                        Err(_) => {
                            let items: Vec<(TopologyResourceKind, String, Value)> = resources
                                .into_iter()
                                .filter(|r| r.draft_state != "deleted")
                                .map(|r| (r.kind, r.slug, r.spec))
                                .collect();
                            Ok((String::new(), None, items))
                        }
                    }
                }
                RefTarget::Revision(n) => {
                    let rev = self.get_revision(cluster_id, n).await?;
                    let cfg: shunt_config::GatewayConfig = toml::from_str(&rev.compiled_toml)
                        .map_err(|e| {
                            ConsoleError::Internal(format!(
                                "stored revision #{n} TOML parse failed: {e}"
                            ))
                        })?;
                    let mut val = serde_json::to_value(&cfg)
                        .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                    redact_inline_secrets_preserving_refs(&mut val);
                    let redacted_cfg: shunt_config::GatewayConfig = serde_json::from_value(val)
                        .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                    let redacted_toml = toml::to_string_pretty(&redacted_cfg)
                        .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                    let items: Vec<(TopologyResourceKind, String, Value)> =
                        ConsoleCompiler::decompose_gateway_config(&redacted_cfg)?
                            .into_iter()
                            .map(|(k, s, _, spec)| (k, s, spec))
                            .collect();
                    Ok((redacted_toml, Some(rev.digest), items))
                }
            }
        };

        let (base_toml, base_digest, base_items) = load_side(base_ref).await?;
        let (target_toml, target_digest, target_items) = load_side(target_ref).await?;

        let unified = unified_toml_diff(
            &format!("a/shunt.toml (rev {base_label})"),
            &format!("b/shunt.toml (rev {target_label})"),
            &base_toml,
            &target_toml,
        );
        let structured = compute_structured_diff(&base_items, &target_items);

        Ok(RevisionDiffResult {
            revision: target_label,
            against: base_label,
            base_digest,
            target_digest,
            unified_toml_diff: unified,
            structured,
        })
    }

    async fn get_revision_digests_map(
        &self,
        cluster_id: &str,
    ) -> Result<BTreeMap<u64, String>, ConsoleError> {
        let pairs: Vec<(u64, String)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT revision, digest FROM topology_revisions WHERE cluster_id = $1",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get::<i64, _>("revision") as u64, r.get("digest")))
                .collect()
        });
        Ok(pairs.into_iter().collect())
    }

    // =========================================================================
    // Channel 2: Synced State Tables (`control_events` + `control_state_current`)
    // =========================================================================

    pub(crate) async fn upsert_synced_state_tx(
        wtx: &mut WriteTx<'_>,
        cluster_id: &str,
        namespace: &str,
        item_key: &str,
        payload: &Value,
        now: &str,
    ) -> Result<ControlEvent, ConsoleError> {
        validate_namespace(namespace)?;
        if item_key.trim().is_empty() {
            return Err(ConsoleError::BadRequest(
                "item_key cannot be empty".to_owned(),
            ));
        }
        let payload_json =
            serde_json::to_string(payload).map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let seq: i64 = on_tx!(wtx, |tx| {
            let seq: i64 = sqlx::query_scalar(
                "INSERT INTO control_events (cluster_id, namespace, item_key, op, payload_json, created_at)
                 VALUES ($1, $2, $3, 'upsert', $4, $5)
                 RETURNING seq",
            )
            .bind(cluster_id)
            .bind(namespace)
            .bind(item_key)
            .bind(&payload_json)
            .bind(now)
            .fetch_one(&mut **tx)
            .await?;

            sqlx::query(
                "INSERT INTO control_state_current (cluster_id, namespace, item_key, seq, payload_json, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (cluster_id, namespace, item_key)
                 DO UPDATE SET seq = excluded.seq, payload_json = excluded.payload_json, updated_at = excluded.updated_at",
            )
            .bind(cluster_id)
            .bind(namespace)
            .bind(item_key)
            .bind(seq)
            .bind(&payload_json)
            .bind(now)
            .execute(&mut **tx)
            .await?;

            seq
        });

        Ok(ControlEvent {
            seq: seq as u64,
            cluster_id: cluster_id.to_owned(),
            namespace: namespace.to_owned(),
            item_key: item_key.to_owned(),
            op: "upsert".to_owned(),
            payload: Some(payload.clone()),
            created_at: now.to_owned(),
        })
    }

    pub(crate) async fn delete_synced_state_tx(
        wtx: &mut WriteTx<'_>,
        cluster_id: &str,
        namespace: &str,
        item_key: &str,
        now: &str,
    ) -> Result<ControlEvent, ConsoleError> {
        validate_namespace(namespace)?;

        let seq: i64 = on_tx!(wtx, |tx| {
            let seq: i64 = sqlx::query_scalar(
                "INSERT INTO control_events (cluster_id, namespace, item_key, op, payload_json, created_at)
                 VALUES ($1, $2, $3, 'delete', NULL, $4)
                 RETURNING seq",
            )
            .bind(cluster_id)
            .bind(namespace)
            .bind(item_key)
            .bind(now)
            .fetch_one(&mut **tx)
            .await?;

            sqlx::query(
                "DELETE FROM control_state_current
                 WHERE cluster_id = $1 AND namespace = $2 AND item_key = $3",
            )
            .bind(cluster_id)
            .bind(namespace)
            .bind(item_key)
            .execute(&mut **tx)
            .await?;

            seq
        });

        Ok(ControlEvent {
            seq: seq as u64,
            cluster_id: cluster_id.to_owned(),
            namespace: namespace.to_owned(),
            item_key: item_key.to_owned(),
            op: "delete".to_owned(),
            payload: None,
            created_at: now.to_owned(),
        })
    }

    pub async fn upsert_synced_state(
        &self,
        cluster_id: &str,
        namespace: &str,
        item_key: &str,
        payload: Value,
        actor: &AuditActor,
    ) -> Result<ControlEvent, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let now = now_rfc3339();
        let mut wtx = self.begin_write_tx().await?;
        let ev =
            Self::upsert_synced_state_tx(&mut wtx, cluster_id, namespace, item_key, &payload, &now)
                .await?;
        let audit_diff = serde_json::json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.upsert",
            namespace,
            item_key,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: namespace.to_owned(),
            item_key: item_key.to_owned(),
            op: "upsert".to_owned(),
            payload: Some(payload),
        })
        .await;

        Ok(ev)
    }

    pub async fn delete_synced_state(
        &self,
        cluster_id: &str,
        namespace: &str,
        item_key: &str,
        actor: &AuditActor,
    ) -> Result<ControlEvent, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let now = now_rfc3339();
        let mut wtx = self.begin_write_tx().await?;
        let ev =
            Self::delete_synced_state_tx(&mut wtx, cluster_id, namespace, item_key, &now).await?;
        let audit_diff = serde_json::json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.delete",
            namespace,
            item_key,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: namespace.to_owned(),
            item_key: item_key.to_owned(),
            op: "delete".to_owned(),
            payload: None,
        })
        .await;

        Ok(ev)
    }

    pub async fn get_namespace_full_sync(
        &self,
        cluster_id: &str,
        namespace: &str,
    ) -> Result<(u64, BTreeMap<String, Value>), ConsoleError> {
        let head_seq: i64 = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT COALESCE(MAX(seq), 0) FROM control_events WHERE cluster_id = $1 AND namespace = $2",
            )
            .bind(cluster_id)
            .bind(namespace)
            .fetch_one(p)
            .await?
        });

        let pairs: Vec<(String, String)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT item_key, payload_json FROM control_state_current
                 WHERE cluster_id = $1 AND namespace = $2 ORDER BY item_key ASC",
            )
            .bind(cluster_id)
            .bind(namespace)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get("item_key"), r.get("payload_json")))
                .collect()
        });

        let mut entries = BTreeMap::new();
        for (key, json_s) in pairs {
            let val: Value = serde_json::from_str(&json_s).unwrap_or(Value::Null);
            entries.insert(key, val);
        }
        Ok((head_seq as u64, entries))
    }

    pub async fn replay_namespace_deltas(
        &self,
        cluster_id: &str,
        namespace: &str,
        after_seq: u64,
    ) -> Result<Option<Vec<ControlEvent>>, ConsoleError> {
        if after_seq == 0 {
            return Ok(None);
        }
        let min_seq: Option<i64> = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT MIN(seq) FROM control_events WHERE cluster_id = $1 AND namespace = $2",
            )
            .bind(cluster_id)
            .bind(namespace)
            .fetch_one(p)
            .await?
        });
        if let Some(min) = min_seq
            && (after_seq as i64) + 1 < min
        {
            return Ok(None);
        }

        let events = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT seq, cluster_id, namespace, item_key, op, payload_json, created_at
                 FROM control_events
                 WHERE cluster_id = $1 AND namespace = $2 AND seq > $3
                 ORDER BY seq ASC",
            )
            .bind(cluster_id)
            .bind(namespace)
            .bind(after_seq as i64)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_control_event).collect()
        });

        Ok(Some(events))
    }

    pub async fn compact_control_events(
        &self,
        cluster_id: &str,
        namespace: &str,
        keep_after_seq: u64,
    ) -> Result<u64, ConsoleError> {
        let removed = on_db!(&self.pool, |p| {
            sqlx::query(
                "DELETE FROM control_events
                 WHERE cluster_id = $1 AND namespace = $2 AND seq <= $3",
            )
            .bind(cluster_id)
            .bind(namespace)
            .bind(keep_after_seq as i64)
            .execute(p)
            .await?
            .rows_affected()
        });
        Ok(removed)
    }

    pub async fn list_namespace_summaries(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<NamespaceStateSummary>, ConsoleError> {
        let head_seqs = self.get_namespace_head_seqs(cluster_id).await?;
        let count_pairs: Vec<(String, usize)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT namespace, COUNT(*) AS cnt FROM control_state_current
                 WHERE cluster_id = $1 GROUP BY namespace",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get("namespace"), r.get::<i64, _>("cnt") as usize))
                .collect()
        });
        let counts: BTreeMap<String, usize> = count_pairs.into_iter().collect();

        let nodes = self.list_cluster_nodes(cluster_id).await?;
        let online_nodes: Vec<&NodeRecord> = nodes
            .iter()
            .filter(|n| n.status != NodeStatus::Offline)
            .collect();

        let mut namespaces: BTreeMap<String, u64> = BTreeMap::from([
            ("ai.virtual_keys".to_owned(), 0),
            ("ai.budgets".to_owned(), 0),
            ("ai.pricing".to_owned(), 0),
            ("mcp.agent_acls".to_owned(), 0),
            ("mcp.kill_switch".to_owned(), 0),
            ("mcp.approvals".to_owned(), 0),
        ]);
        for (ns, seq) in head_seqs {
            namespaces.insert(ns, seq);
        }

        let mut out = Vec::with_capacity(namespaces.len());
        for (ns, head_seq) in namespaces {
            let converged = online_nodes
                .iter()
                .filter(|n| n.synced_seqs.get(&ns).copied().unwrap_or(0) >= head_seq)
                .count();
            out.push(NamespaceStateSummary {
                item_count: counts.get(&ns).copied().unwrap_or(0),
                converged_nodes: converged,
                total_online_nodes: online_nodes.len(),
                namespace: ns,
                head_seq,
            });
        }
        Ok(out)
    }

    pub async fn list_namespace_items_and_events(
        &self,
        cluster_id: &str,
        namespace: &str,
    ) -> Result<(u64, Vec<ControlStateItem>, Vec<ControlEvent>), ConsoleError> {
        let head_seq: i64 = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT COALESCE(MAX(seq), 0) FROM control_events WHERE cluster_id = $1 AND namespace = $2",
            )
            .bind(cluster_id)
            .bind(namespace)
            .fetch_one(p)
            .await?
        });
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT cluster_id, namespace, item_key, seq, payload_json, updated_at
                 FROM control_state_current
                 WHERE cluster_id = $1 AND namespace = $2 ORDER BY item_key ASC",
            )
            .bind(cluster_id)
            .bind(namespace)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| ControlStateItem {
                    cluster_id: r.get("cluster_id"),
                    namespace: r.get("namespace"),
                    item_key: r.get("item_key"),
                    seq: r.get::<i64, _>("seq") as u64,
                    payload: serde_json::from_str(&r.get::<String, _>("payload_json"))
                        .unwrap_or(Value::Null),
                    updated_at: r.get("updated_at"),
                })
                .collect()
        });

        let events = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT seq, cluster_id, namespace, item_key, op, payload_json, created_at
                 FROM control_events
                 WHERE cluster_id = $1 AND namespace = $2
                 ORDER BY seq DESC LIMIT 50",
            )
            .bind(cluster_id)
            .bind(namespace)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_control_event).collect()
        });

        Ok((head_seq as u64, items, events))
    }

    async fn get_namespace_head_seqs(
        &self,
        cluster_id: &str,
    ) -> Result<BTreeMap<String, u64>, ConsoleError> {
        let pairs: Vec<(String, u64)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT namespace, MAX(seq) AS max_seq FROM control_events
                 WHERE cluster_id = $1 GROUP BY namespace",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get("namespace"), r.get::<i64, _>("max_seq") as u64))
                .collect()
        });
        Ok(pairs.into_iter().collect())
    }

    // =========================================================================
    // Hash-Chained Immutable Admin Audit Log
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_audit_tx(
        wtx: &mut WriteTx<'_>,
        actor: &AuditActor,
        org_id: Option<&str>,
        cluster_id: Option<&str>,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        diff: Option<&Value>,
    ) -> Result<u64, ConsoleError> {
        let ts = now_rfc3339();
        let diff_json = diff
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let is_pg = matches!(wtx, WriteTx::Postgres { .. });
        let seq: i64 = on_tx!(wtx, |tx| {
            if is_pg {
                sqlx::query("SELECT pg_advisory_xact_lock(732419)")
                    .execute(&mut **tx)
                    .await?;
            }
            let prev: Option<(i64, String)> = sqlx::query_as(
                "SELECT seq, entry_hash FROM admin_audit_log ORDER BY seq DESC LIMIT 1",
            )
            .fetch_optional(&mut **tx)
            .await?;

            let (next_seq, prev_hash) = match prev {
                Some((s, h)) => (s + 1, h),
                None => (1, GENESIS_AUDIT_HASH.to_owned()),
            };

            let entry_hash = compute_audit_hash(
                next_seq as u64,
                &ts,
                &actor.actor_type,
                &actor.actor_id,
                action,
                resource_type,
                resource_id,
                diff_json.as_deref(),
                &prev_hash,
            );

            sqlx::query(
                "INSERT INTO admin_audit_log
                 (seq, ts, actor_type, actor_id, actor_ip, org_id, cluster_id, action, resource_type, resource_id, diff_json, prev_hash, entry_hash)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            )
            .bind(next_seq)
            .bind(&ts)
            .bind(&actor.actor_type)
            .bind(&actor.actor_id)
            .bind(&actor.actor_ip)
            .bind(org_id)
            .bind(cluster_id)
            .bind(action)
            .bind(resource_type)
            .bind(resource_id)
            .bind(&diff_json)
            .bind(&prev_hash)
            .bind(&entry_hash)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "INSERT INTO admin_audit_chain_head (id, last_seq, last_entry_hash, updated_at)
                 VALUES (1, $1, $2, $3)
                 ON CONFLICT (id) DO UPDATE
                 SET last_seq = EXCLUDED.last_seq,
                     last_entry_hash = EXCLUDED.last_entry_hash,
                     updated_at = EXCLUDED.updated_at",
            )
            .bind(next_seq)
            .bind(&entry_hash)
            .bind(&ts)
            .execute(&mut **tx)
            .await?;

            next_seq
        });

        Ok(seq as u64)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn append_audit(
        &self,
        actor: &AuditActor,
        org_id: Option<&str>,
        cluster_id: Option<&str>,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        diff: Option<Value>,
    ) -> Result<u64, ConsoleError> {
        let mut wtx = self.begin_write_tx().await?;
        let seq = Self::append_audit_tx(
            &mut wtx,
            actor,
            org_id,
            cluster_id,
            action,
            resource_type,
            resource_id,
            diff.as_ref(),
        )
        .await?;
        wtx.commit().await?;
        Ok(seq)
    }

    pub async fn list_admin_audit(&self, limit: i64) -> Result<Vec<AdminAuditEntry>, ConsoleError> {
        self.list_admin_audit_scoped(None, None, None, limit).await
    }

    pub async fn list_admin_audit_scoped(
        &self,
        allowed_scopes: Option<&[(Option<String>, Option<String>)]>,
        org_id: Option<&str>,
        cluster_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AdminAuditEntry>, ConsoleError> {
        enum BindVal {
            Text(String),
            Int(i64),
        }

        let clamped = limit.clamp(1, 500);
        let mut clauses: Vec<String> = Vec::new();
        let mut binds: Vec<BindVal> = Vec::new();
        let mut idx = 1usize;

        if let Some(scopes) = allowed_scopes {
            if scopes.is_empty() {
                return Ok(Vec::new());
            }
            let mut scope_clauses = Vec::new();
            for (org_opt, cls_opt) in scopes {
                match (org_opt, cls_opt) {
                    (None, None) => {
                        scope_clauses.clear();
                        break;
                    }
                    (Some(oid), Some(cid)) => {
                        let o_ph = idx;
                        let c_ph = idx + 1;
                        scope_clauses.push(format!("(org_id = ${o_ph} AND cluster_id = ${c_ph})"));
                        binds.push(BindVal::Text(oid.clone()));
                        binds.push(BindVal::Text(cid.clone()));
                        idx += 2;
                    }
                    (Some(oid), None) => {
                        scope_clauses.push(format!("org_id = ${idx}"));
                        binds.push(BindVal::Text(oid.clone()));
                        idx += 1;
                    }
                    (None, Some(cid)) => {
                        scope_clauses.push(format!("cluster_id = ${idx}"));
                        binds.push(BindVal::Text(cid.clone()));
                        idx += 1;
                    }
                }
            }
            if !scope_clauses.is_empty() {
                clauses.push(format!("({})", scope_clauses.join(" OR ")));
            }
        }

        if let Some(oid) = org_id {
            clauses.push(format!("org_id = ${idx}"));
            binds.push(BindVal::Text(oid.to_owned()));
            idx += 1;
        }
        if let Some(cid) = cluster_id {
            clauses.push(format!("cluster_id = ${idx}"));
            binds.push(BindVal::Text(cid.to_owned()));
            idx += 1;
        }

        let where_sql = if clauses.is_empty() {
            "1 = 1".to_owned()
        } else {
            clauses.join(" AND ")
        };
        let sql = format!(
            "SELECT seq, ts, actor_type, actor_id, actor_ip, org_id, cluster_id,
                    action, resource_type, resource_id, diff_json, prev_hash, entry_hash
             FROM admin_audit_log
             WHERE {where_sql}
             ORDER BY seq DESC LIMIT ${idx}"
        );
        binds.push(BindVal::Int(clamped));

        let items = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter()
                .map(|r| {
                    let diff_opt: Option<String> = r.get("diff_json");
                    AdminAuditEntry {
                        seq: r.get::<i64, _>("seq") as u64,
                        ts: r.get("ts"),
                        actor_type: r.get("actor_type"),
                        actor_id: r.get("actor_id"),
                        actor_ip: r.get("actor_ip"),
                        org_id: r.get("org_id"),
                        cluster_id: r.get("cluster_id"),
                        action: r.get("action"),
                        resource_type: r.get("resource_type"),
                        resource_id: r.get("resource_id"),
                        diff: diff_opt.and_then(|s| serde_json::from_str(&s).ok()),
                        prev_hash: r.get("prev_hash"),
                        entry_hash: r.get("entry_hash"),
                    }
                })
                .collect()
        });
        Ok(items)
    }

    pub async fn verify_admin_audit_chain(&self) -> Result<AuditChainVerification, ConsoleError> {
        struct RawAudit {
            seq: u64,
            ts: String,
            actor_type: String,
            actor_id: String,
            action: String,
            resource_type: String,
            resource_id: String,
            diff_json: Option<String>,
            prev_hash: String,
            entry_hash: String,
        }

        let rows: Vec<RawAudit> = on_db!(&self.pool, |p| {
            let rs = sqlx::query(
                "SELECT seq, ts, actor_type, actor_id, action, resource_type, resource_id, diff_json, prev_hash, entry_hash
                 FROM admin_audit_log ORDER BY seq ASC",
            )
            .fetch_all(p)
            .await?;
            rs.into_iter()
                .map(|r| RawAudit {
                    seq: r.get::<i64, _>("seq") as u64,
                    ts: r.get("ts"),
                    actor_type: r.get("actor_type"),
                    actor_id: r.get("actor_id"),
                    action: r.get("action"),
                    resource_type: r.get("resource_type"),
                    resource_id: r.get("resource_id"),
                    diff_json: r.get("diff_json"),
                    prev_hash: r.get("prev_hash"),
                    entry_hash: r.get("entry_hash"),
                })
                .collect()
        });

        let mut expected_prev = GENESIS_AUDIT_HASH.to_owned();
        for (expected_seq, r) in (1u64..).zip(rows.iter()) {
            if r.seq != expected_seq {
                return Ok(AuditChainVerification {
                    valid: false,
                    checked_entries: rows.len(),
                    first_tampered_seq: Some(expected_seq),
                    message: Some(format!(
                        "gap detected: expected seq {expected_seq}, found {}",
                        r.seq
                    )),
                });
            }
            if r.prev_hash != expected_prev {
                return Ok(AuditChainVerification {
                    valid: false,
                    checked_entries: rows.len(),
                    first_tampered_seq: Some(r.seq),
                    message: Some(format!("prev_hash mismatch at seq {}", r.seq)),
                });
            }
            let recomputed = compute_audit_hash(
                r.seq,
                &r.ts,
                &r.actor_type,
                &r.actor_id,
                &r.action,
                &r.resource_type,
                &r.resource_id,
                r.diff_json.as_deref(),
                &r.prev_hash,
            );
            if recomputed != r.entry_hash {
                return Ok(AuditChainVerification {
                    valid: false,
                    checked_entries: rows.len(),
                    first_tampered_seq: Some(r.seq),
                    message: Some(format!("entry_hash tampered at seq {}", r.seq)),
                });
            }
            expected_prev = r.entry_hash.clone();
        }

        let head: Option<(i64, String)> = on_db!(&self.pool, |p| {
            sqlx::query_as(
                "SELECT last_seq, last_entry_hash FROM admin_audit_chain_head WHERE id = 1",
            )
            .fetch_optional(p)
            .await?
        });

        if let Some((expected_last_seq, expected_last_hash)) = head {
            let expected_last_seq = expected_last_seq as u64;
            match rows.last() {
                None if expected_last_seq > 0 => {
                    return Ok(AuditChainVerification {
                        valid: false,
                        checked_entries: 0,
                        first_tampered_seq: Some(1),
                        message: Some(format!(
                            "audit log truncated: chain head expects seq {expected_last_seq}, but table is empty"
                        )),
                    });
                }
                Some(last)
                    if last.seq != expected_last_seq || last.entry_hash != expected_last_hash =>
                {
                    let tampered_seq = if last.seq < expected_last_seq {
                        last.seq + 1
                    } else {
                        last.seq
                    };
                    return Ok(AuditChainVerification {
                        valid: false,
                        checked_entries: rows.len(),
                        first_tampered_seq: Some(tampered_seq),
                        message: Some(format!(
                            "audit chain head mismatch: expected tail seq {expected_last_seq}, found seq {}",
                            last.seq
                        )),
                    });
                }
                _ => {}
            }
        }

        Ok(AuditChainVerification {
            valid: true,
            checked_entries: rows.len(),
            first_tampered_seq: None,
            message: Some(format!(
                "verified {} hash-chained audit record(s) with zero tampering",
                rows.len()
            )),
        })
    }
}

// =============================================================================
// Internal Helpers
// =============================================================================

#[derive(Serialize, Deserialize)]
struct EncryptedEnvelopeSer {
    ciphertext_b64: String,
    nonce_b64: String,
    wrapped_dek_b64: String,
    dek_nonce_b64: String,
}

impl From<EncryptedEnvelope> for EncryptedEnvelopeSer {
    fn from(e: EncryptedEnvelope) -> Self {
        Self {
            ciphertext_b64: e.ciphertext_b64,
            nonce_b64: e.nonce_b64,
            wrapped_dek_b64: e.wrapped_dek_b64,
            dek_nonce_b64: e.dek_nonce_b64,
        }
    }
}

impl From<EncryptedEnvelopeSer> for EncryptedEnvelope {
    fn from(e: EncryptedEnvelopeSer) -> Self {
        Self {
            ciphertext_b64: e.ciphertext_b64,
            nonce_b64: e.nonce_b64,
            wrapped_dek_b64: e.wrapped_dek_b64,
            dek_nonce_b64: e.dek_nonce_b64,
        }
    }
}

async fn get_metadata(pool: &DbPool, key: &str) -> Result<Option<String>, ConsoleError> {
    let val = on_db!(pool, |p| {
        sqlx::query_scalar("SELECT value FROM console_metadata WHERE key = $1")
            .bind(key)
            .fetch_optional(p)
            .await?
    });
    Ok(val)
}

async fn set_metadata(pool: &DbPool, key: &str, value: &str) -> Result<(), ConsoleError> {
    let now = now_rfc3339();
    on_db!(pool, |p| {
        sqlx::query(
            "INSERT INTO console_metadata (key, value, updated_at) VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value)
        .bind(&now)
        .execute(p)
        .await?;
    });
    Ok(())
}

async fn run_pg_notify_bridge(pool: PgPool, bus: broadcast::Sender<ClusterBusEvent>) {
    loop {
        match PgListener::connect_with(&pool).await {
            Ok(mut listener) => {
                if let Err(err) = listener.listen(PG_NOTIFY_CHANNEL).await {
                    warn!(error = %err, "Postgres LISTEN failed; retrying");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
                debug!("PostgreSQL LISTEN/NOTIFY control-event fanout active");
                while let Ok(notif) = listener.recv().await {
                    if let Ok(ev) = serde_json::from_str::<ClusterBusEvent>(notif.payload()) {
                        let _ = bus.send(ev);
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "Postgres listener connect failed; retrying");
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub(crate) fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

pub(crate) fn check_if_match(
    if_match: Option<&str>,
    current_etag: &str,
) -> Result<(), ConsoleError> {
    let Some(expected) = if_match else {
        return Ok(());
    };
    let trimmed = expected.trim();
    if trimmed == "*" || trimmed == current_etag {
        return Ok(());
    }
    Err(ConsoleError::PreconditionFailed {
        expected: trimmed.to_owned(),
        actual: current_etag.to_owned(),
    })
}

fn validate_namespace(ns: &str) -> Result<(), ConsoleError> {
    if ns.is_empty()
        || ns.len() > 64
        || !ns.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(ConsoleError::BadRequest(format!(
            "invalid Channel 2 namespace `{ns}`"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    seq: u64,
    ts: &str,
    actor_type: &str,
    actor_id: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    diff_json: Option<&str>,
    prev_hash: &str,
) -> String {
    let material = format!(
        "{seq}|{ts}|{actor_type}:{actor_id}|{action}|{resource_type}|{resource_id}|{}|{prev_hash}",
        diff_json.unwrap_or("")
    );
    sha256_hex(material.as_bytes())
}

/// Computes an HTTP `ETag` over an ordered route resource collection so `GET .../routes`
/// and `PUT .../routes:reorder` share optimistic concurrency semantics.
pub fn compute_routes_collection_etag(routes: &[TopologyResource]) -> String {
    let mut material = String::new();
    for r in routes {
        use std::fmt::Write as _;
        let _ = write!(
            material,
            "{}:{}:{}:{};",
            r.slug, r.sort_order, r.version, r.etag
        );
    }
    compute_etag(material.as_bytes())
}

fn validate_simulation_input(input: &SimulateClusterInput) -> Result<(), ConsoleError> {
    let method = input.method.trim();
    if method.is_empty()
        || !method.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            ) || b.is_ascii_alphanumeric()
        })
    {
        return Err(ConsoleError::BadRequest(format!(
            "invalid HTTP method `{}`",
            input.method
        )));
    }
    let path = input.path.trim();
    if path.is_empty()
        || !path.starts_with('/')
        || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ConsoleError::BadRequest(format!(
            "invalid request path `{}` (must start with `/`)",
            input.path
        )));
    }
    if let Some(host) = input.host.as_deref()
        && host.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(ConsoleError::BadRequest("invalid host header".to_owned()));
    }
    for (k, v) in &input.headers {
        let name = k.trim();
        if name.is_empty()
            || !name.bytes().all(|b| {
                matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                ) || b.is_ascii_alphanumeric()
            })
        {
            return Err(ConsoleError::BadRequest(format!(
                "invalid header name `{k}`"
            )));
        }
        if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0') {
            return Err(ConsoleError::BadRequest(format!(
                "invalid header value for `{k}`"
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn derive_node_status(
    last_hb_str: &str,
    cluster_updated_str: &str,
    node_created_str: &str,
    now: DateTime<Utc>,
    active_revision: u64,
    active_digest: &str,
    target_revision: Option<u64>,
    target_digest: Option<&str>,
    last_reload_error: Option<&str>,
    synced_seqs: &BTreeMap<String, u64>,
    head_seqs: &BTreeMap<String, u64>,
) -> NodeStatus {
    let hb_age_secs = DateTime::parse_from_rfc3339(last_hb_str)
        .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds())
        .unwrap_or(9999);
    if hb_age_secs > 60 {
        return NodeStatus::Offline;
    }
    if last_reload_error.is_some() {
        return NodeStatus::Drifted;
    }
    if let Some(target_rev) = target_revision {
        let digest_ok = match target_digest {
            Some(td) if !td.is_empty() && !active_digest.is_empty() => {
                active_digest
                    .strip_prefix("sha256:")
                    .unwrap_or(active_digest)
                    == td.strip_prefix("sha256:").unwrap_or(td)
            }
            _ => true,
        };
        if active_revision != target_rev || !digest_ok {
            let cluster_age = DateTime::parse_from_rfc3339(cluster_updated_str)
                .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds())
                .unwrap_or(999);
            if cluster_age <= 30 {
                return NodeStatus::Converging;
            }
            if active_revision == 0 {
                let node_age = DateTime::parse_from_rfc3339(node_created_str)
                    .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds())
                    .unwrap_or(999);
                if node_age <= 30 {
                    return NodeStatus::Converging;
                }
            }
            return NodeStatus::Drifted;
        }
    }
    for (ns, head) in head_seqs {
        if *head > 0 && synced_seqs.get(ns).copied().unwrap_or(0) < *head {
            return NodeStatus::Lagging;
        }
    }
    NodeStatus::Synced
}

fn collect_secret_slugs_in_json(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            if let Some(slug) = s.strip_prefix("secret:") {
                out.push(slug.trim().to_owned());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_secret_slugs_in_json(item, out);
            }
        }
        Value::Object(map) => {
            for (_, v) in map {
                collect_secret_slugs_in_json(v, out);
            }
        }
        _ => {}
    }
}

fn collect_secret_slugs_in_toml(toml_src: &str, out: &mut Vec<String>) {
    if let Ok(val) = toml::from_str::<toml::Value>(toml_src) {
        collect_secret_slugs_in_toml_val(&val, out);
    }
}

fn collect_secret_slugs_in_toml_val(val: &toml::Value, out: &mut Vec<String>) {
    match val {
        toml::Value::String(s) => {
            if let Some(slug) = s.strip_prefix("secret:") {
                out.push(slug.trim().to_owned());
            }
        }
        toml::Value::Array(arr) => {
            for item in arr {
                collect_secret_slugs_in_toml_val(item, out);
            }
        }
        toml::Value::Table(tbl) => {
            for (_, v) in tbl {
                collect_secret_slugs_in_toml_val(v, out);
            }
        }
        _ => {}
    }
}

fn row_to_team<R: Row>(r: R) -> Team
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<f64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    Team {
        id: r.get("id"),
        org_id: r.get("org_id"),
        slug: r.get("slug"),
        name: r.get("name"),
        budget_usd: r.get("budget_usd"),
        soft_limit_usd: r.get("soft_limit_usd"),
        budget_window: r.get("budget_window"),
        max_key_budget_usd: r.get("max_key_budget_usd"),
        allowed_models: serde_json::from_str(&r.get::<String, _>("allowed_models_json"))
            .unwrap_or_default(),
        allowed_providers: serde_json::from_str(&r.get::<String, _>("allowed_providers_json"))
            .unwrap_or_default(),
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_cluster<R: Row>(r: R) -> Cluster
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let rings_json: String = r.get("ring_assignments_json");
    Cluster {
        id: r.get("id"),
        org_id: r.get("org_id"),
        slug: r.get("slug"),
        name: r.get("name"),
        description: r.get("description"),
        environment: r.get("environment"),
        ring_assignments: serde_json::from_str(&rings_json).unwrap_or_default(),
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_secret_meta<R: Row>(r: R) -> SecretMeta
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let mut metadata: Value =
        serde_json::from_str(&r.get::<String, _>("metadata_json")).unwrap_or_default();
    refresh_x509_metadata(&mut metadata, Utc::now());
    SecretMeta {
        id: r.get("id"),
        org_id: r.get("org_id"),
        scope_type: SecretScopeType::parse(&r.get::<String, _>("scope_type"))
            .unwrap_or(SecretScopeType::Org),
        scope_id: r.get("scope_id"),
        slug: r.get("slug"),
        description: r.get("description"),
        delivery_mode: SecretDeliveryMode::parse(&r.get::<String, _>("delivery_mode"))
            .unwrap_or(SecretDeliveryMode::Vault),
        env_var_name: r.get("env_var_name"),
        key_version: r.get("key_version"),
        metadata,
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_topology_resource<R: Row>(r: R) -> TopologyResource
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    TopologyResource {
        id: r.get("id"),
        cluster_id: r.get("cluster_id"),
        kind: TopologyResourceKind::parse(&r.get::<String, _>("kind"))
            .unwrap_or(TopologyResourceKind::Route),
        slug: r.get("slug"),
        sort_order: r.get("sort_order"),
        version: r.get("version"),
        etag: r.get("etag"),
        spec: serde_json::from_str(&r.get::<String, _>("spec_json")).unwrap_or(Value::Null),
        draft_state: r.get("draft_state"),
        updated_by: r.get("updated_by"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_topology_revision<R: Row>(r: R) -> TopologyRevision
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    TopologyRevision {
        id: r.get("id"),
        cluster_id: r.get("cluster_id"),
        revision: r.get::<i64, _>("revision") as u64,
        digest: r.get("digest"),
        compiled_toml: r.get("compiled_toml"),
        verify_report: serde_json::from_str(&r.get::<String, _>("verify_report_json"))
            .unwrap_or_default(),
        signature_b64: r.get("signature_b64"),
        ring_assignments: serde_json::from_str(&r.get::<String, _>("ring_assignments_json"))
            .unwrap_or_default(),
        notes: r.get("notes"),
        published_by: r.get("published_by"),
        created_at: r.get("created_at"),
    }
}

fn row_to_control_event<R: Row>(r: R) -> ControlEvent
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let payload_opt: Option<String> = r.get("payload_json");
    ControlEvent {
        seq: r.get::<i64, _>("seq") as u64,
        cluster_id: r.get("cluster_id"),
        namespace: r.get("namespace"),
        item_key: r.get("item_key"),
        op: r.get("op"),
        payload: payload_opt.and_then(|s| serde_json::from_str(&s).ok()),
        created_at: r.get("created_at"),
    }
}

fn row_to_oidc_provider<R: Row>(r: R) -> OidcProviderRecord
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    OidcProviderRecord {
        id: r.get("id"),
        org_id: r.get("org_id"),
        slug: r.get("slug"),
        display_name: r.get("display_name"),
        issuer_url: r.get("issuer_url"),
        client_id: r.get("client_id"),
        client_secret_ref: r.get("client_secret_ref"),
        scopes: r.get("scopes"),
        group_claim: r.get("group_claim"),
        role_mappings: serde_json::from_str(&r.get::<String, _>("role_mappings_json"))
            .unwrap_or_default(),
        enabled: r.get::<i64, _>("enabled") != 0,
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    async fn memory_store() -> ConsoleStore {
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: "sqlite::memory:".to_owned(),
            master_key_encoded: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn sqlite_bootstrap_vault_channel2_and_audit_chain_verify() {
        let store = memory_store().await;
        assert!(!store.system_status().await.unwrap().initialized);

        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Alice Admin".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme Corp".to_owned(),
                cluster_slug: "prod-us".to_owned(),
                cluster_name: "Prod US".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: true,
            })
            .await
            .unwrap();

        assert!(store.system_status().await.unwrap().initialized);
        assert_eq!(boot.initial_revision.as_ref().unwrap().revision, 1);

        let dup = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "other@acme.dev".to_owned(),
                admin_name: "Bob".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "other".to_owned(),
                org_name: "Other".to_owned(),
                cluster_slug: "dev".to_owned(),
                cluster_name: "Dev".to_owned(),
                environment: "dev".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await;
        assert!(matches!(dup, Err(ConsoleError::Conflict(_))));

        let actor = AuditActor::system("test");
        let sec = store
            .upsert_secret(
                &boot.organization.id,
                "openai-key",
                UpsertSecretInput {
                    description: "OpenAI prod key".to_owned(),
                    scope_type: SecretScopeType::Org,
                    scope_id: boot.organization.id.clone(),
                    delivery_mode: SecretDeliveryMode::Vault,
                    value: Some("sk-super-secret".to_owned()),
                    env_var_name: None,
                    metadata: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(sec.key_version, 1);
        let resolved = store
            .resolve_secret_for_cluster(&boot.organization.id, &boot.cluster.id, "openai-key")
            .await
            .unwrap();
        assert_eq!(resolved, "sk-super-secret");

        let conflict = store
            .upsert_secret(
                &boot.organization.id,
                "openai-key",
                UpsertSecretInput {
                    description: "updated".to_owned(),
                    scope_type: SecretScopeType::Org,
                    scope_id: boot.organization.id.clone(),
                    delivery_mode: SecretDeliveryMode::Vault,
                    value: Some("sk-rotated".to_owned()),
                    env_var_name: None,
                    metadata: None,
                },
                Some("\"stale-etag\""),
                &actor,
            )
            .await;
        assert!(matches!(
            conflict,
            Err(ConsoleError::PreconditionFailed { .. })
        ));

        let ev1 = store
            .upsert_synced_state(
                &boot.cluster.id,
                "ai.virtual_keys",
                "vk_1",
                json!({"enabled": true}),
                &actor,
            )
            .await
            .unwrap();
        let ev2 = store
            .upsert_synced_state(
                &boot.cluster.id,
                "ai.virtual_keys",
                "vk_2",
                json!({"enabled": true}),
                &actor,
            )
            .await
            .unwrap();
        assert!(ev2.seq > ev1.seq);

        let deltas = store
            .replay_namespace_deltas(&boot.cluster.id, "ai.virtual_keys", ev1.seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].item_key, "vk_2");

        store
            .compact_control_events(&boot.cluster.id, "ai.virtual_keys", ev2.seq)
            .await
            .unwrap();
        let ev3 = store
            .upsert_synced_state(
                &boot.cluster.id,
                "ai.virtual_keys",
                "vk_3",
                json!({"enabled": true}),
                &actor,
            )
            .await
            .unwrap();
        assert!(ev3.seq > ev2.seq);
        let gap = store
            .replay_namespace_deltas(&boot.cluster.id, "ai.virtual_keys", ev1.seq)
            .await
            .unwrap();
        assert!(gap.is_none());
        let (head, full) = store
            .get_namespace_full_sync(&boot.cluster.id, "ai.virtual_keys")
            .await
            .unwrap();
        assert_eq!(head, ev3.seq);
        assert_eq!(full.len(), 3);

        let verification = store.verify_admin_audit_chain().await.unwrap();
        assert!(verification.valid, "{verification:?}");
        assert!(verification.checked_entries >= 5);
    }

    fn build_test_cert_pem(cn: &str, days_valid: i64) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = body.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xFF {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.push((len >> 8) as u8);
                out.push((len & 0xFF) as u8);
            }
            out.extend_from_slice(body);
            out
        }
        fn seq(items: &[Vec<u8>]) -> Vec<u8> {
            let mut b = Vec::new();
            for it in items {
                b.extend_from_slice(it);
            }
            tlv(0x30, &b)
        }
        fn name(cn: &str) -> Vec<u8> {
            let atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0C, cn.as_bytes())]);
            seq(&[tlv(0x31, &atv)])
        }

        let now = Utc::now();
        let nb = (now - ChronoDuration::days(1))
            .format("%Y%m%d%H%M%SZ")
            .to_string();
        let na = (now + ChronoDuration::days(days_valid))
            .format("%Y%m%d%H%M%SZ")
            .to_string();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let alg = seq(&[tlv(0x06, &[0x2B, 0x65, 0x70])]);
        let mut pk = vec![0x00u8];
        pk.extend_from_slice(kp.public_key().as_ref());
        let spki = seq(&[alg.clone(), tlv(0x03, &pk)]);
        let san_gn = seq(&[tlv(0x82, cn.as_bytes())]);
        let exts = tlv(
            0xA3,
            &seq(&[seq(&[tlv(0x06, &[0x55, 0x1D, 0x11]), tlv(0x04, &san_gn)])]),
        );
        let tbs = seq(&[
            tlv(0xA0, &tlv(0x02, &[0x02])),
            tlv(0x02, &[0x01]),
            alg.clone(),
            name("Acme Test CA"),
            seq(&[tlv(0x18, nb.as_bytes()), tlv(0x18, na.as_bytes())]),
            name(cn),
            spki,
            exts,
        ]);
        let sig = kp.sign(&tbs);
        let mut sig_bits = vec![0x00u8];
        sig_bits.extend_from_slice(sig.as_ref());
        let der = seq(&[tbs, alg, tlv(0x03, &sig_bits)]);
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(der)
        )
    }

    #[tokio::test]
    async fn x509_secret_metadata_populated_and_cleared_on_rotation() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let org = store
            .create_org(
                CreateOrgInput {
                    slug: "acme".to_owned(),
                    name: "Acme".to_owned(),
                },
                &actor,
            )
            .await
            .unwrap();

        let pem = build_test_cert_pem("edge.acme.test", 15);
        let meta = store
            .upsert_secret(
                &org.id,
                "edge-cert",
                UpsertSecretInput {
                    description: "TLS leaf".to_owned(),
                    scope_type: SecretScopeType::Org,
                    scope_id: org.id.clone(),
                    delivery_mode: SecretDeliveryMode::Vault,
                    value: Some(pem),
                    env_var_name: None,
                    metadata: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(meta.metadata["x509"]["subject"], "CN=edge.acme.test");
        assert_eq!(meta.metadata["x509"]["expiring_soon"], true);
        assert_eq!(meta.metadata["x509"]["san"][0], "edge.acme.test");

        let listed = store.list_secrets(&org.id).await.unwrap();
        assert_eq!(listed[0].metadata["x509"]["subject"], "CN=edge.acme.test");

        // Rotating to an opaque non-cert token must clear stale `x509` metadata.
        let rotated = store
            .upsert_secret(
                &org.id,
                "edge-cert",
                UpsertSecretInput {
                    description: "Rotated to token".to_owned(),
                    scope_type: SecretScopeType::Org,
                    scope_id: org.id.clone(),
                    delivery_mode: SecretDeliveryMode::Vault,
                    value: Some("opaque-token-value".to_owned()),
                    env_var_name: None,
                    metadata: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        assert!(rotated.metadata.get("x509").is_none());
    }

    #[tokio::test]
    async fn import_toml_extract_secrets_preview_and_round_trip_equivalence() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Alice".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();

        let rich_toml = r#"[server]
listen = "127.0.0.1:0"
drain_timeout_ms = 5000

[admin]
enabled = false
listen = "127.0.0.1:0"
ui = false

[state]
backend = "memory"

[telemetry]
enabled = false
backend = "otlp_http"
service_name = "shunt-rt"

[[plugins]]
name = "request-id"

[[plugins]]
name = "bearer-auth"
[plugins.config]
tokens = ["inline-bearer-token-123"]

[[upstreams]]
name = "orders"
endpoints = ["http://127.0.0.1:9001", "http://127.0.0.1:9002"]

[upstreams.health_check]
kind = "http"
path = "/healthz"
method = "GET"
expected_statuses = [200]
interval_ms = 1000
timeout_ms = 500

[[route_groups]]
id = "api_v2"
hosts = ["api.acme.test"]
path_prefix = "/v2"
upstream = "orders"

[[route_groups.plugins]]
name = "header-rewrite"
[route_groups.plugins.config]
request_set = { "x-grp" = "v2" }

[[routes]]
id = "exact_health"
path_exact = "/healthz"
methods = ["GET"]
upstream = "orders"

[[routes]]
id = "tpl_order"
group = "api_v2"
path_template = "/orders/{order_id}"
methods = ["GET"]

[[routes]]
id = "regex_legacy"
path_regex = "^/legacy/[0-9]+$"
upstream = "orders"

[[routes]]
id = "prefix_catchall"
path_prefix = "/public"
upstream = "orders"
"#;

        // 1. preview_only = true must validate & report extracted secrets WITHOUT mutating DB.
        let before_resources = store
            .list_topology_resources(&boot.cluster.id, None)
            .await
            .unwrap();
        let preview = store
            .import_toml_with_options(
                &boot.cluster.id,
                ImportTomlInput {
                    toml: rich_toml.to_owned(),
                    extract_secrets: true,
                    preview_only: true,
                },
                &actor,
            )
            .await
            .unwrap();
        assert!(
            preview.validation.valid,
            "{:?}",
            preview.validation.diagnostics
        );
        assert_eq!(preview.extracted_secrets.len(), 1);
        assert!(preview.extracted_secrets[0].created);
        assert!(
            preview.extracted_secrets[0]
                .env_or_secret_ref
                .starts_with("secret:")
        );
        assert!(
            store
                .list_secrets(&boot.organization.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .list_topology_resources(&boot.cluster.id, None)
                .await
                .unwrap()
                .len(),
            before_resources.len()
        );

        // 2. Apply import with extract_secrets = true -> stores Vault secret & rewrites draft.
        let applied = store
            .import_toml_with_options(
                &boot.cluster.id,
                ImportTomlInput {
                    toml: rich_toml.to_owned(),
                    extract_secrets: true,
                    preview_only: false,
                },
                &actor,
            )
            .await
            .unwrap();
        assert!(applied.validation.valid);
        assert!(
            !applied
                .validation
                .compiled_toml
                .contains("inline-bearer-token-123")
        );
        assert!(
            applied
                .validation
                .compiled_toml
                .contains(&applied.extracted_secrets[0].env_or_secret_ref)
        );
        assert_eq!(
            store
                .list_secrets(&boot.organization.id)
                .await
                .unwrap()
                .len(),
            1
        );

        // 3. Publish & deliver bundle -> delivery resolves Vault secret back to original plaintext.
        let rev = store
            .publish_revision(
                &boot.cluster.id,
                PublishRevisionInput {
                    ring_selector: "*".to_owned(),
                    notes: "roundtrip".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();
        let bundle = store
            .build_node_delivery_bundle(&boot.cluster.id, rev.revision)
            .await
            .unwrap();
        assert!(bundle.compiled_toml.contains("inline-bearer-token-123"));

        let orig_cfg: shunt_config::GatewayConfig = toml::from_str(rich_toml).unwrap();
        let delivered_cfg: shunt_config::GatewayConfig =
            toml::from_str(&bundle.compiled_toml).unwrap();
        assert_eq!(orig_cfg.routes.len(), delivered_cfg.routes.len());
        assert_eq!(orig_cfg.upstreams.len(), delivered_cfg.upstreams.len());
        assert_eq!(
            orig_cfg.route_groups.len(),
            delivered_cfg.route_groups.len()
        );
        assert_eq!(
            orig_cfg.routes.iter().map(|r| &r.id).collect::<Vec<_>>(),
            delivered_cfg
                .routes
                .iter()
                .map(|r| &r.id)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            delivered_cfg.plugins[1].config["tokens"][0],
            "inline-bearer-token-123"
        );
    }

    #[tokio::test]
    async fn multi_node_canary_vault_digest_drift_rollback_and_channel2_isolation() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Alice".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();

        store
            .upsert_secret(
                &boot.organization.id,
                "api-key",
                UpsertSecretInput {
                    description: "API Key".to_owned(),
                    scope_type: SecretScopeType::Org,
                    scope_id: boot.organization.id.clone(),
                    delivery_mode: SecretDeliveryMode::Vault,
                    value: Some("vault-resolved-secret-value".to_owned()),
                    env_var_name: None,
                    metadata: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::GlobalPlugin,
                "hdr",
                UpsertResourceInput {
                    spec: json!({
                        "name": "header-rewrite",
                        "config": { "request_set": { "x-api-key": "secret:api-key" } }
                    }),
                    sort_order: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let rev1 = store
            .publish_revision(
                &boot.cluster.id,
                PublishRevisionInput {
                    ring_selector: "*".to_owned(),
                    notes: "rev1 with vault secret".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();
        let bundle1 = store
            .build_node_delivery_bundle(&boot.cluster.id, rev1.revision)
            .await
            .unwrap();
        assert_ne!(
            rev1.digest, bundle1.digest,
            "redacted revision digest must differ from Vault-resolved bundle digest"
        );

        // Enroll 1 canary node and 2 stable nodes via bootstrap token (default_labels: ring=stable).
        let (canary_node, _, _) = store
            .register_node_with_bootstrap_token(
                &boot.bootstrap_token.plaintext_token,
                "prod",
                Some("canary-1".to_owned()),
                "0.3.0".to_owned(),
                BTreeMap::from([("ring".to_owned(), "canary".to_owned())]),
            )
            .await
            .unwrap();
        let (stable_1, _, _) = store
            .register_node_with_bootstrap_token(
                &boot.bootstrap_token.plaintext_token,
                "prod",
                Some("stable-1".to_owned()),
                "0.3.0".to_owned(),
                BTreeMap::new(),
            )
            .await
            .unwrap();
        let (stable_2, _, _) = store
            .register_node_with_bootstrap_token(
                &boot.bootstrap_token.plaintext_token,
                "prod",
                Some("stable-2".to_owned()),
                "0.3.0".to_owned(),
                BTreeMap::new(),
            )
            .await
            .unwrap();

        // Empty-label heartbeats must NOT wipe bootstrap default_labels (`ring=stable`), and
        // reporting the Vault-resolved bundle1.digest must derive NodeStatus::Synced!
        for n in [&canary_node, &stable_1, &stable_2] {
            store
                .record_node_heartbeat(
                    &n.id,
                    "0.3.0",
                    &BTreeMap::new(),
                    1,
                    &bundle1.digest,
                    None,
                    &BTreeMap::new(),
                    &json!({}),
                )
                .await
                .unwrap();
        }
        // Backdate cluster.updated_at & nodes.created_at by 120s (> 30s convergence window) to
        // prove Vault-resolved digest prevents false `Drifted` status.
        let old_ts = (Utc::now() - ChronoDuration::seconds(120)).to_rfc3339();
        on_db!(&store.pool, |p| {
            sqlx::query("UPDATE clusters SET updated_at = $1 WHERE id = $2")
                .bind(&old_ts)
                .bind(&boot.cluster.id)
                .execute(p)
                .await
                .unwrap();
            sqlx::query("UPDATE nodes SET created_at = $1 WHERE cluster_id = $2")
                .bind(&old_ts)
                .bind(&boot.cluster.id)
                .execute(p)
                .await
                .unwrap();
        });

        let nodes = store.list_cluster_nodes(&boot.cluster.id).await.unwrap();
        assert_eq!(nodes.len(), 3);
        for n in &nodes {
            assert_eq!(
                n.status,
                NodeStatus::Synced,
                "node {} should be Synced with Vault-resolved digest, got {:?}",
                n.name,
                n.status
            );
            if n.name.starts_with("stable") {
                assert_eq!(n.labels.get("ring").map(String::as_str), Some("stable"));
            }
        }

        // Publish Rev #2 targeting only `ring=canary`.
        let rev2 = store
            .publish_revision(
                &boot.cluster.id,
                PublishRevisionInput {
                    ring_selector: "ring=canary".to_owned(),
                    notes: "canary rev2".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();
        let nodes = store.list_cluster_nodes(&boot.cluster.id).await.unwrap();
        let c1 = nodes.iter().find(|n| n.name == "canary-1").unwrap();
        let s1 = nodes.iter().find(|n| n.name == "stable-1").unwrap();
        assert_eq!(c1.target_revision, Some(rev2.revision));
        assert_eq!(c1.status, NodeStatus::Converging);
        assert_eq!(s1.target_revision, Some(1));
        assert_eq!(s1.status, NodeStatus::Synced);

        // Reload error on stable-2 -> Drifted.
        store
            .record_node_heartbeat(
                &stable_2.id,
                "0.3.0",
                &BTreeMap::new(),
                1,
                &bundle1.digest,
                Some("bad TLS cert PEM"),
                &BTreeMap::new(),
                &json!({}),
            )
            .await
            .unwrap();
        let nodes = store.list_cluster_nodes(&boot.cluster.id).await.unwrap();
        let s2 = nodes.iter().find(|n| n.name == "stable-2").unwrap();
        assert_eq!(s2.status, NodeStatus::Drifted);
        assert_eq!(s2.last_reload_error.as_deref(), Some("bad TLS cert PEM"));

        // Seed Channel 2 entries & snapshot exact DB rows before promote/rollback.
        store
            .upsert_synced_state(
                &boot.cluster.id,
                "ai.virtual_keys",
                "vk_prod",
                json!({"enabled": true}),
                &actor,
            )
            .await
            .unwrap();
        store
            .upsert_synced_state(
                &boot.cluster.id,
                "mcp.kill_switch",
                "tool:bash",
                json!({"active": true}),
                &actor,
            )
            .await
            .unwrap();
        let (ch2_events_before, ch2_state_before) = on_db!(&store.pool, |p| {
            let evs: Vec<(i64, String, String, String, Option<String>)> = sqlx::query(
                "SELECT seq, namespace, item_key, op, payload_json FROM control_events WHERE cluster_id = $1 ORDER BY seq ASC",
            )
            .bind(&boot.cluster.id)
            .fetch_all(p)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get("seq"), r.get("namespace"), r.get("item_key"), r.get("op"), r.get("payload_json")))
            .collect();
            let st: Vec<(String, String, i64, String)> = sqlx::query(
                "SELECT namespace, item_key, seq, payload_json FROM control_state_current WHERE cluster_id = $1 ORDER BY namespace, item_key",
            )
            .bind(&boot.cluster.id)
            .fetch_all(p)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get("namespace"), r.get("item_key"), r.get("seq"), r.get("payload_json")))
            .collect();
            (evs, st)
        });

        // Promote Rev #2 to `*`, then rollback `*` to Rev #1.
        let promoted = store
            .rollback_or_promote_revision(&boot.cluster.id, 2, "*", "revision.promote", &actor)
            .await
            .unwrap();
        assert_eq!(promoted.ring_assignments.get("*"), Some(&2));

        let rolled_back = store
            .rollback_or_promote_revision(&boot.cluster.id, 1, "*", "revision.rollback", &actor)
            .await
            .unwrap();
        assert_eq!(
            rolled_back.ring_assignments,
            BTreeMap::from([("*".to_owned(), 1)])
        );

        let (ch2_events_after, ch2_state_after) = on_db!(&store.pool, |p| {
            let evs: Vec<(i64, String, String, String, Option<String>)> = sqlx::query(
                "SELECT seq, namespace, item_key, op, payload_json FROM control_events WHERE cluster_id = $1 ORDER BY seq ASC",
            )
            .bind(&boot.cluster.id)
            .fetch_all(p)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get("seq"), r.get("namespace"), r.get("item_key"), r.get("op"), r.get("payload_json")))
            .collect();
            let st: Vec<(String, String, i64, String)> = sqlx::query(
                "SELECT namespace, item_key, seq, payload_json FROM control_state_current WHERE cluster_id = $1 ORDER BY namespace, item_key",
            )
            .bind(&boot.cluster.id)
            .fetch_all(p)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get("namespace"), r.get("item_key"), r.get("seq"), r.get("payload_json")))
            .collect();
            (evs, st)
        });
        assert_eq!(ch2_events_before, ch2_events_after);
        assert_eq!(ch2_state_before, ch2_state_after);
    }

    #[tokio::test]
    async fn routes_reorder_diff_and_simulate_work_end_to_end() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Alice".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: true,
            })
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Upstream,
                "svc",
                UpsertResourceInput {
                    spec: json!({ "name": "svc", "endpoints": ["http://127.0.0.1:9000"] }),
                    sort_order: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Route,
                "broad_api",
                UpsertResourceInput {
                    spec: json!({ "id": "broad_api", "path_prefix": "/api", "upstream": "svc" }),
                    sort_order: Some(0),
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Route,
                "exact_health",
                UpsertResourceInput {
                    spec: json!({ "id": "exact_health", "path_exact": "/api/health", "upstream": "svc" }),
                    sort_order: Some(1),
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let routes_before = store
            .list_topology_resources(&boot.cluster.id, Some(TopologyResourceKind::Route))
            .await
            .unwrap();
        let etag = compute_routes_collection_etag(&routes_before);

        let stale = store
            .reorder_routes(
                &boot.cluster.id,
                &["exact_health".to_owned(), "broad_api".to_owned()],
                Some("\"stale\""),
                &actor,
            )
            .await;
        assert!(matches!(
            stale,
            Err(ConsoleError::PreconditionFailed { .. })
        ));

        let reordered = store
            .reorder_routes(
                &boot.cluster.id,
                &["exact_health".to_owned(), "broad_api".to_owned()],
                Some(&etag),
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(reordered[0].slug, "exact_health");
        assert_eq!(reordered[1].slug, "broad_api");

        let sim = store
            .simulate_cluster(
                &boot.cluster.id,
                SimulateClusterInput {
                    target: "draft".to_owned(),
                    method: "GET".to_owned(),
                    host: None,
                    path: "/api/health".to_owned(),
                    headers: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        assert_eq!(sim.matched_route_id.as_deref(), Some("exact_health"));
        assert_eq!(sim.match_kind.as_deref(), Some("exact"));

        let diff = store
            .diff_topology(&boot.cluster.id, "draft", Some("1"))
            .await
            .unwrap();
        assert_eq!(diff.revision, "draft");
        assert_eq!(diff.against, "1");
        assert!(diff.structured.summary.added >= 3);
        assert!(diff.unified_toml_diff.contains("exact_health"));
    }

    #[test]
    fn derive_node_status_handles_new_node_and_cluster_convergence_windows() {
        let now = Utc::now();
        let fresh = now.to_rfc3339();
        let stale = (now - ChronoDuration::seconds(45)).to_rfc3339();
        let empty = BTreeMap::new();

        // Newly enrolled node (active_revision == 0) gets 30s node_age window even on older cluster.
        assert_eq!(
            derive_node_status(
                &fresh,
                &stale,
                &fresh,
                now,
                0,
                "",
                Some(1),
                Some("sha256:abc"),
                None,
                &empty,
                &empty,
            ),
            NodeStatus::Converging
        );

        // Newly enrolled node past 30s node_age window on older cluster -> Drifted.
        assert_eq!(
            derive_node_status(
                &fresh,
                &stale,
                &stale,
                now,
                0,
                "",
                Some(1),
                Some("sha256:abc"),
                None,
                &empty,
                &empty,
            ),
            NodeStatus::Drifted
        );

        // Node already running rev 1 while target is rev 2: Converging if cluster_age <= 30,
        // Drifted once cluster_age > 30 even if node was created < 30s ago.
        assert_eq!(
            derive_node_status(
                &fresh,
                &fresh,
                &fresh,
                now,
                1,
                "sha256:old",
                Some(2),
                Some("sha256:new"),
                None,
                &empty,
                &empty,
            ),
            NodeStatus::Converging
        );
        assert_eq!(
            derive_node_status(
                &fresh,
                &stale,
                &fresh,
                now,
                1,
                "sha256:old",
                Some(2),
                Some("sha256:new"),
                None,
                &empty,
                &empty,
            ),
            NodeStatus::Drifted
        );
    }

    #[tokio::test]
    async fn diff_topology_minimal_draft_vs_published_revision_has_no_false_positives() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Alice".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Upstream,
                "up1",
                UpsertResourceInput {
                    spec: json!({ "name": "up1", "endpoints": ["http://127.0.0.1:9000"] }),
                    sort_order: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Route,
                "r_min",
                UpsertResourceInput {
                    spec: json!({ "id": "r_min", "path_exact": "/min", "upstream": "up1" }),
                    sort_order: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let rev1 = store
            .publish_revision(
                &boot.cluster.id,
                PublishRevisionInput {
                    ring_selector: "*".to_owned(),
                    notes: "rev1".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(rev1.revision, 1);

        let unchanged = store
            .diff_topology(&boot.cluster.id, "draft", Some("1"))
            .await
            .unwrap();
        assert_eq!(unchanged.unified_toml_diff, "");
        assert_eq!(unchanged.structured.summary.added, 0);
        assert_eq!(unchanged.structured.summary.removed, 0);
        assert_eq!(unchanged.structured.summary.modified, 0);
        assert!(
            unchanged.structured.changes.is_empty(),
            "expected no structured changes when draft matches revision 1, got: {:?}",
            unchanged.structured.changes
        );

        // Real edit on r_min must show accurate diff.
        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Route,
                "r_min",
                UpsertResourceInput {
                    spec: json!({ "id": "r_min", "path_exact": "/min-updated", "upstream": "up1" }),
                    sort_order: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let changed = store
            .diff_topology(&boot.cluster.id, "draft", Some("1"))
            .await
            .unwrap();
        assert!(changed.unified_toml_diff.contains("/min-updated"));
        assert_eq!(changed.structured.summary.added, 0);
        assert_eq!(changed.structured.summary.removed, 0);
        assert_eq!(changed.structured.summary.modified, 1);
        assert_eq!(changed.structured.changes.len(), 1);
        assert_eq!(changed.structured.changes[0].slug, "r_min");
    }

    #[tokio::test]
    async fn validate_and_simulate_cluster_succeed_with_unresolved_jwt_auth_secrets() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Alice".to_owned(),
                admin_password: "correct-horse-battery".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Upstream,
                "up1",
                UpsertResourceInput {
                    spec: json!({ "name": "up1", "endpoints": ["http://127.0.0.1:9000"] }),
                    sort_order: None,
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Route,
                "pubkey_route",
                UpsertResourceInput {
                    spec: json!({
                        "id": "pubkey_route",
                        "path_exact": "/pubkey",
                        "upstream": "up1",
                        "plugins": [{
                            "name": "jwt-auth",
                            "config": {
                                "keys": [{ "alg": "EdDSA", "public_key_pem": "secret:missing-pub-key" }]
                            }
                        }]
                    }),
                    sort_order: Some(0),
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::Route,
                "jwks_route",
                UpsertResourceInput {
                    spec: json!({
                        "id": "jwks_route",
                        "path_exact": "/jwks",
                        "upstream": "up1",
                        "plugins": [{
                            "name": "jwt-auth",
                            "config": {
                                "jwks_inline": "secret:missing-jwks"
                            }
                        }]
                    }),
                    sort_order: Some(1),
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let validation = store
            .validate_cluster_draft(&boot.cluster.id)
            .await
            .unwrap();
        assert!(
            validation.valid,
            "expected validate_cluster_draft to succeed with unresolved jwt-auth secrets, got: {:?}",
            validation.diagnostics
        );
        assert_eq!(validation.errors, 0);

        let sim_pubkey = store
            .simulate_cluster(
                &boot.cluster.id,
                SimulateClusterInput {
                    target: "draft".to_owned(),
                    method: "GET".to_owned(),
                    host: None,
                    path: "/pubkey".to_owned(),
                    headers: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        assert_eq!(sim_pubkey.matched_route_id.as_deref(), Some("pubkey_route"));

        let sim_jwks = store
            .simulate_cluster(
                &boot.cluster.id,
                SimulateClusterInput {
                    target: "draft".to_owned(),
                    method: "GET".to_owned(),
                    host: None,
                    path: "/jwks".to_owned(),
                    headers: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        assert_eq!(sim_jwks.matched_route_id.as_deref(), Some("jwks_route"));
    }

    #[tokio::test]
    async fn telemetry_delivery_digest_parity_rollback_and_sqlite_audit_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("console-tamper.db");
        let db_url = format!("sqlite://{}", db_path.display());

        let store = ConsoleStore::connect(ConsoleStoreConfig {
            database_url: db_url.clone(),
            master_key_encoded: None,
        })
        .await
        .unwrap();
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.test".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "super-secret-password".to_owned(),
                org_slug: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                cluster_slug: "prod".to_owned(),
                cluster_name: "Prod".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: true,
            })
            .await
            .unwrap();
        let actor = AuditActor::system("test");

        // Attach otel-trace + publish rev 2
        store
            .upsert_topology_resource(
                &boot.cluster.id,
                TopologyResourceKind::GlobalPlugin,
                "otel-trace",
                UpsertResourceInput {
                    spec: json!({
                        "name": "otel-trace",
                        "config": { "sample_rate": 1.0 }
                    }),
                    sort_order: Some(10),
                },
                None,
                &actor,
            )
            .await
            .unwrap();
        let rev2 = store
            .publish_revision(
                &boot.cluster.id,
                PublishRevisionInput {
                    ring_selector: "*".to_owned(),
                    notes: "enable otel-trace".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();

        let bundle2 = store
            .build_node_delivery_bundle(&boot.cluster.id, rev2.revision)
            .await
            .unwrap();
        let digest2 = store
            .get_revision_delivery_digest(&boot.cluster.id, &boot.organization.id, rev2.revision)
            .await
            .unwrap();
        assert_eq!(bundle2.digest, digest2);
        let parsed_delivered: shunt_config::GatewayConfig =
            toml::from_str(&bundle2.compiled_toml).unwrap();
        assert!(parsed_delivered.telemetry.enabled);
        assert_eq!(
            parsed_delivered.telemetry.endpoint.as_deref(),
            Some("/ingest/v1/traces")
        );
        assert_eq!(
            parsed_delivered
                .telemetry
                .resource_attributes
                .get("shunt.revision")
                .map(String::as_str),
            Some(rev2.revision.to_string().as_str())
        );

        // Publish rev 3 and write Channel 2 state, then rollback to rev 2
        let state_before = store
            .upsert_synced_state(
                &boot.cluster.id,
                "ai.virtual_keys",
                "vk_1",
                json!({ "id": "vk_1", "enabled": true }),
                &actor,
            )
            .await
            .unwrap();
        let _rev3 = store
            .publish_revision(
                &boot.cluster.id,
                PublishRevisionInput {
                    ring_selector: "*".to_owned(),
                    notes: "rev 3".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();
        let rolled = store
            .rollback_or_promote_revision(
                &boot.cluster.id,
                rev2.revision,
                "*",
                "revision.rollback",
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(rolled.ring_assignments.get("*"), Some(&rev2.revision));
        let (head_seq, entries) = store
            .get_namespace_full_sync(&boot.cluster.id, "ai.virtual_keys")
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(head_seq, state_before.seq);

        let verify_ok = store.verify_admin_audit_chain().await.unwrap();
        assert!(verify_ok.valid);
        assert!(verify_ok.checked_entries >= 4);

        // Tamper seq=2 directly in SQLite and verify detection
        on_db!(&store.pool, |p| {
            sqlx::query(
                "UPDATE admin_audit_log SET diff_json = '{\"tampered\":true}' WHERE seq = 2",
            )
            .execute(p)
            .await
            .unwrap();
        });
        let verify_tampered = store.verify_admin_audit_chain().await.unwrap();
        assert!(!verify_tampered.valid);
        assert_eq!(verify_tampered.first_tampered_seq, Some(2));
    }
}
