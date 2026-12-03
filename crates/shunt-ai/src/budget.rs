use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use shunt_plugin_sdk::{
    BufferedResponse, BuildContext, Bytes, Clock, DistributedStore, FailurePolicy, Flow,
    HeaderName, HeaderValue, HookMask, HookResult, HttpPlugin, PluginBuildError, PluginConfig,
    PluginFactory, RequestCtx, RequestSummary, ResponseHead, StatusCode, SyncedTableSnapshot,
};
use tracing::{info, warn};

use crate::alerts::{
    AiAlertEvent, AiAlertKind, AiAlertSeverity, ensure_alert_bus, push_alert_event,
    push_alert_event_ref,
};
use crate::generation::AiRecordedCost;
use crate::pricing::{
    ModelPricing, PricingCatalog, SyncedPricingCatalog, nano_usd_to_usd, usd_to_nano_usd,
};
use crate::token_rate_limit::apply_signed_delta;
use crate::tokens::estimate_request_tokens;
use crate::types::{
    AiEndUser, AiEndpointKind, AiKeyPolicy, AiRequestMeta, AiUsage, BudgetWindow, DetectedEndpoint,
    endpoint_error_response,
};
use crate::usage_tracker::AiMetrics;

fn default_true() -> bool {
    true
}

fn default_soft_warning_ratio() -> f64 {
    0.8
}

fn default_reject_status() -> u16 {
    429
}

fn default_reserve_output_tokens_cap() -> u64 {
    1024
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    #[default]
    VirtualKey,
    Team,
    Org,
    EndUser,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetMode {
    /// Reject requests when spend >= hard limit (`429` or `402`).
    #[default]
    Hard,
    /// Never reject; emit `x-shunt-budget-warning` header and log warnings.
    Soft,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct TeamBudgetConfig {
    pub limit_usd: f64,
    #[serde(default)]
    pub soft_limit_usd: Option<f64>,
    #[serde(default)]
    pub window: Option<BudgetWindow>,
}

/// JSON payload synchronized via Channel 2 (`ai.budgets`) for `"org:<slug>"` or
/// `"team:<org>/<team>"` (or `"team:<team>"`) budget ceilings.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct SyncedBudgetPayload {
    pub limit_usd: f64,
    #[serde(default)]
    pub soft_limit_usd: Option<f64>,
    #[serde(default)]
    pub window: Option<BudgetWindow>,
    #[serde(default)]
    pub mode: Option<BudgetMode>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct AiBudgetConfig {
    /// Primary spend tracking scope (`"virtual_key"` default, `"team"`, `"org"`, `"end_user"`, or `"global"`).
    pub scope: BudgetScope,
    /// Default hard budget limit in USD per window (overridden by `AiKeyPolicy::budget_usd`).
    pub default_limit_usd: Option<f64>,
    /// Default soft warning threshold as a fraction of hard limit in `(0.0, 1.0]` (default: `0.8`).
    #[serde(default = "default_soft_warning_ratio")]
    pub soft_warning_ratio: f64,
    /// Default budget accumulation window (default: `"daily"`).
    pub window: BudgetWindow,
    /// Enforcement mode (`"hard"` default or `"soft"`).
    pub mode: BudgetMode,
    /// HTTP status returned on hard budget rejection (`429` default or `402`).
    #[serde(default = "default_reject_status")]
    pub reject_status: u16,
    /// Include bundled frontier/open model pricing table (default: true).
    #[serde(default = "default_true")]
    pub use_builtin_pricing: bool,
    /// User-supplied exact or wildcard model pricing overrides (USD per 1M tokens).
    #[serde(default)]
    pub pricing: HashMap<String, ModelPricing>,
    /// Optional path to an external JSON pricing catalog (Shunt or LiteLLM format).
    #[serde(default)]
    pub pricing_file: Option<PathBuf>,
    /// Optional fallback pricing when a model is not found in `pricing` or built-ins.
    #[serde(default)]
    pub default_pricing: Option<ModelPricing>,
    /// Optional per-team aggregate budgets enforced in addition to per-key budgets.
    #[serde(default)]
    pub team_budgets: HashMap<String, TeamBudgetConfig>,
    /// Optional per-organization aggregate budgets enforced in addition to team/key budgets.
    #[serde(default)]
    pub org_budgets: HashMap<String, TeamBudgetConfig>,
    /// Optional per-end-user rolling spend budget (USD) enforced when `AiEndUser` is present.
    #[serde(default)]
    pub end_user_budget_usd: Option<f64>,
    /// Optional budget window for `end_user_budget_usd` (defaults to `window`).
    #[serde(default)]
    pub end_user_budget_window: Option<BudgetWindow>,
    /// Atomically reserve estimated request cost pre-flight and reconcile against actual usage
    /// in `on_complete` (default: false) to prevent concurrent bursts from overshooting hard limits.
    #[serde(default)]
    pub preflight_reserve: bool,
    /// Cap on estimated output tokens reserved during `preflight_reserve` (default: `1024`).
    #[serde(default = "default_reserve_output_tokens_cap")]
    pub reserve_output_tokens_cap: u64,
    /// Use the gateway's configured distributed store (e.g., Redis/Valkey) when available (default: true).
    #[serde(default = "default_true")]
    pub distributed: bool,
    /// Optional Channel 2 `SyncedTable` namespace (e.g., `"ai.budgets"`) for live org/team budgets.
    #[serde(default)]
    pub sync_namespace: Option<String>,
    /// Optional Channel 2 `SyncedTable` namespace (e.g., `"ai.pricing"`) for live model pricing overrides.
    #[serde(default)]
    pub pricing_sync_namespace: Option<String>,
}

impl Default for AiBudgetConfig {
    fn default() -> Self {
        Self {
            scope: BudgetScope::VirtualKey,
            default_limit_usd: None,
            soft_warning_ratio: default_soft_warning_ratio(),
            window: BudgetWindow::Daily,
            mode: BudgetMode::Hard,
            reject_status: default_reject_status(),
            use_builtin_pricing: true,
            pricing: HashMap::new(),
            pricing_file: None,
            default_pricing: None,
            team_budgets: HashMap::new(),
            org_budgets: HashMap::new(),
            end_user_budget_usd: None,
            end_user_budget_window: None,
            preflight_reserve: false,
            reserve_output_tokens_cap: default_reserve_output_tokens_cap(),
            distributed: true,
            sync_namespace: None,
            pricing_sync_namespace: None,
        }
    }
}

#[derive(Debug, Clone)]
struct BudgetTarget {
    label: String,
    local_key: String,
    dist_key: String,
    window: Duration,
    window_id: u64,
    hard_limit_nano: u64,
    soft_limit_nano: u64,
    mode: BudgetMode,
}

/// Per-request budget inspection result attached to `RequestCtx::extensions`.
#[derive(Debug, Clone)]
pub struct AiBudgetState {
    targets: Vec<BudgetTarget>,
    primary_limit_nano: Option<u64>,
    primary_spent_nano: u64,
    warning_reason: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
struct LedgerEntry {
    window_id: u64,
    spent_nano_usd: u64,
}

/// Default maximum number of budget keys retained in [`SpendLedgerTable`].
pub const DEFAULT_MAX_LEDGER_ENTRIES: usize = 65_536;

/// Persistent, bounded-cardinality in-memory spend ledger stored in `StateStore` across hot reloads.
#[derive(Debug)]
pub struct SpendLedgerTable {
    entries: RwLock<HashMap<String, LedgerEntry>>,
    max_entries: usize,
}

impl Default for SpendLedgerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SpendLedgerTable {
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_MAX_LEDGER_ENTRIES)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries
            .read()
            .expect("SpendLedgerTable poisoned")
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn ensure_capacity(guard: &mut HashMap<String, LedgerEntry>, key: &str, max_entries: usize) {
        if guard.contains_key(key) || guard.len() < max_entries {
            return;
        }
        // First reclaim zero-spend entries (e.g., fully refunded pre-flight holds).
        guard.retain(|_, e| e.spent_nano_usd > 0);
        while guard.len() >= max_entries {
            let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, e)| (e.window_id, e.spent_nano_usd))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.remove(&evict_key);
        }
    }

    pub fn current_spend(&self, key: &str, window_id: u64) -> u64 {
        self.entries
            .read()
            .expect("SpendLedgerTable poisoned")
            .get(key)
            .filter(|e| e.window_id == window_id)
            .map(|e| e.spent_nano_usd)
            .unwrap_or(0)
    }

    pub fn add_spend(&self, key: &str, window_id: u64, delta_nano: u64) -> u64 {
        let mut guard = self.entries.write().expect("SpendLedgerTable poisoned");
        Self::ensure_capacity(&mut guard, key, self.max_entries);
        let entry = guard.entry(key.to_owned()).or_insert(LedgerEntry {
            window_id,
            spent_nano_usd: 0,
        });
        if entry.window_id != window_id {
            entry.window_id = window_id;
            entry.spent_nano_usd = 0;
        }
        entry.spent_nano_usd = entry.spent_nano_usd.saturating_add(delta_nano);
        entry.spent_nano_usd
    }

    /// Atomically adjusts spend for `key` in `window_id` by a signed nano-USD delta (clamped at 0).
    pub fn adjust_spend(&self, key: &str, window_id: u64, delta_nano: i64) -> u64 {
        let mut guard = self.entries.write().expect("SpendLedgerTable poisoned");
        Self::ensure_capacity(&mut guard, key, self.max_entries);
        let entry = guard.entry(key.to_owned()).or_insert(LedgerEntry {
            window_id,
            spent_nano_usd: 0,
        });
        if entry.window_id != window_id {
            entry.window_id = window_id;
            entry.spent_nano_usd = 0;
        }
        entry.spent_nano_usd = apply_signed_delta(entry.spent_nano_usd, delta_nano);
        entry.spent_nano_usd
    }

    /// Atomically checks and reserves `reserve_nano` for `key` in `window_id`.
    /// When `enforce_hard` is `true`, rejects with `Err(current_spent)` if `current + reserve_nano > hard_limit_nano`
    /// (or if `current >= hard_limit_nano` when `reserve_nano == 0`).
    pub fn try_reserve_spend(
        &self,
        key: &str,
        window_id: u64,
        reserve_nano: u64,
        hard_limit_nano: u64,
        enforce_hard: bool,
    ) -> Result<u64, u64> {
        let mut guard = self.entries.write().expect("SpendLedgerTable poisoned");
        Self::ensure_capacity(&mut guard, key, self.max_entries);
        let entry = guard.entry(key.to_owned()).or_insert(LedgerEntry {
            window_id,
            spent_nano_usd: 0,
        });
        if entry.window_id != window_id {
            entry.window_id = window_id;
            entry.spent_nano_usd = 0;
        }
        let cur = entry.spent_nano_usd;
        if enforce_hard
            && ((reserve_nano == 0 && cur >= hard_limit_nano)
                || (reserve_nano > 0 && cur.saturating_add(reserve_nano) > hard_limit_nano))
        {
            return Err(cur);
        }
        entry.spent_nano_usd = cur.saturating_add(reserve_nano);
        Ok(entry.spent_nano_usd)
    }
}

#[derive(Debug)]
struct BudgetHoldInner {
    ledger: Arc<SpendLedgerTable>,
    distributed: Option<Arc<dyn DistributedStore>>,
    targets: Vec<BudgetTarget>,
    reserved_nano: u64,
    reconciled: AtomicBool,
}

impl Drop for BudgetHoldInner {
    fn drop(&mut self) {
        if self.reserved_nano == 0 || self.reconciled.swap(true, Ordering::AcqRel) {
            return;
        }
        let refund = -(self.reserved_nano.min(i64::MAX as u64) as i64);
        if let Some(dist) = &self.distributed {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let dist = Arc::clone(dist);
                let targets = self.targets.clone();
                handle.spawn(async move {
                    for t in targets {
                        let _ = dist.adjust_counter(&t.dist_key, refund, t.window).await;
                    }
                });
            }
        } else {
            for t in &self.targets {
                self.ledger.adjust_spend(&t.local_key, t.window_id, refund);
            }
        }
    }
}

/// Leak-free RAII pre-flight budget hold stored in `RequestCtx::extensions`.
///
/// Reconciled explicitly in `on_complete` with `(actual_cost - reserved_cost)`; if dropped early
/// (e.g., short-circuit, stream abort, or panic), automatically refunds the reserved amount.
#[derive(Debug, Clone)]
pub struct BudgetHoldGuard(Arc<BudgetHoldInner>);

impl BudgetHoldGuard {
    fn new(
        ledger: Arc<SpendLedgerTable>,
        distributed: Option<Arc<dyn DistributedStore>>,
        targets: Vec<BudgetTarget>,
        reserved_nano: u64,
    ) -> Self {
        Self(Arc::new(BudgetHoldInner {
            ledger,
            distributed,
            targets,
            reserved_nano,
            reconciled: AtomicBool::new(false),
        }))
    }

    fn take_for_reconcile(&self) -> Option<(Vec<BudgetTarget>, u64)> {
        if self.0.reconciled.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some((self.0.targets.clone(), self.0.reserved_nano))
    }
}

#[derive(Debug, Clone)]
struct CompiledTeamBudget {
    hard_limit_nano: u64,
    soft_limit_nano: u64,
    window: BudgetWindow,
    mode: Option<BudgetMode>,
    enabled: bool,
}

#[derive(Debug, Default)]
struct CompiledSyncedBudgets {
    orgs: HashMap<String, CompiledTeamBudget>,
    teams_scoped: HashMap<String, HashMap<String, CompiledTeamBudget>>,
    teams_unscoped: HashMap<String, CompiledTeamBudget>,
}

fn compile_synced_budgets(
    snap: &SyncedTableSnapshot,
    default_window: BudgetWindow,
    soft_warning_ratio: f64,
) -> CompiledSyncedBudgets {
    let mut out = CompiledSyncedBudgets::default();
    for (raw_key, raw_val) in snap.iter() {
        let payload: SyncedBudgetPayload = match serde_json::from_value((**raw_val).clone()) {
            Ok(p) => p,
            Err(err) => {
                warn!(
                    namespace = "ai.budgets",
                    key = %raw_key,
                    error = %err,
                    "skipping malformed synced budget entry"
                );
                continue;
            }
        };
        if !payload.limit_usd.is_finite() || payload.limit_usd < 0.0 {
            warn!(
                namespace = "ai.budgets",
                key = %raw_key,
                limit_usd = payload.limit_usd,
                "skipping synced budget entry with invalid limit_usd"
            );
            continue;
        }
        let hard_limit_nano = usd_to_nano_usd(payload.limit_usd);
        let soft_limit_nano = match payload.soft_limit_usd {
            Some(s) if s.is_finite() && s >= 0.0 => usd_to_nano_usd(s).min(hard_limit_nano),
            Some(s) => {
                warn!(
                    namespace = "ai.budgets",
                    key = %raw_key,
                    soft_limit_usd = s,
                    "skipping synced budget entry with invalid soft_limit_usd"
                );
                continue;
            }
            None => usd_to_nano_usd(payload.limit_usd * soft_warning_ratio),
        };
        let entry = CompiledTeamBudget {
            hard_limit_nano,
            soft_limit_nano,
            window: payload.window.unwrap_or(default_window),
            mode: payload.mode,
            enabled: payload.enabled.unwrap_or(true),
        };
        let key = raw_key.trim();
        if let Some(org_slug) = key
            .strip_prefix("org:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.orgs.insert(org_slug.to_owned(), entry);
        } else if let Some(rest) = key.strip_prefix("team:") {
            if let Some((org_slug, team_slug)) = rest.split_once('/') {
                let org_slug = org_slug.trim();
                let team_slug = team_slug.trim();
                if !org_slug.is_empty() && !team_slug.is_empty() {
                    out.teams_scoped
                        .entry(org_slug.to_owned())
                        .or_default()
                        .insert(team_slug.to_owned(), entry);
                } else {
                    warn!(
                        namespace = "ai.budgets",
                        key = %raw_key,
                        "skipping synced budget entry with empty org or team slug"
                    );
                }
            } else {
                let team_slug = rest.trim();
                if !team_slug.is_empty() {
                    out.teams_unscoped.insert(team_slug.to_owned(), entry);
                } else {
                    warn!(
                        namespace = "ai.budgets",
                        key = %raw_key,
                        "skipping synced budget entry with empty team slug"
                    );
                }
            }
        } else {
            warn!(
                namespace = "ai.budgets",
                key = %raw_key,
                "skipping unrecognized synced budget key (expected `org:<slug>` or `team:<org>/<team>`)"
            );
        }
    }
    out
}

/// Factory for the `ai-budget` plugin.
pub struct AiBudgetFactory {
    metrics: Arc<AiMetrics>,
    shared_ledgers: Mutex<HashMap<String, Arc<SpendLedgerTable>>>,
}

impl AiBudgetFactory {
    pub fn new(metrics: Arc<AiMetrics>) -> Self {
        Self {
            metrics,
            shared_ledgers: Mutex::new(HashMap::new()),
        }
    }
}

impl PluginFactory for AiBudgetFactory {
    fn name(&self) -> &str {
        "ai-budget"
    }

    fn build(
        &self,
        config: &PluginConfig,
        ctx: &BuildContext,
    ) -> Result<Arc<dyn HttpPlugin>, PluginBuildError> {
        let cfg: AiBudgetConfig = config.deserialize(self.name())?;

        if let Some(lim) = cfg.default_limit_usd
            && (!lim.is_finite() || lim < 0.0)
        {
            return Err(PluginBuildError::BuildFailed {
                plugin: self.name().to_owned(),
                message: "`default_limit_usd` must be a non-negative finite number".to_owned(),
            });
        }
        if !cfg.soft_warning_ratio.is_finite()
            || cfg.soft_warning_ratio <= 0.0
            || cfg.soft_warning_ratio > 1.0
        {
            return Err(PluginBuildError::BuildFailed {
                plugin: self.name().to_owned(),
                message: "`soft_warning_ratio` must be in (0.0, 1.0]".to_owned(),
            });
        }
        let reject_status = match cfg.reject_status {
            402 => StatusCode::PAYMENT_REQUIRED,
            429 => StatusCode::TOO_MANY_REQUESTS,
            other => {
                return Err(PluginBuildError::BuildFailed {
                    plugin: self.name().to_owned(),
                    message: format!("`reject_status` must be 429 or 402, got {other}"),
                });
            }
        };

        let sync_namespace = cfg
            .sync_namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let pricing_sync_namespace = cfg
            .pricing_sync_namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let base_catalog = PricingCatalog::new_with_file(
            cfg.pricing,
            cfg.use_builtin_pricing,
            cfg.default_pricing,
            cfg.pricing_file.as_deref(),
        )
        .map_err(|msg| PluginBuildError::BuildFailed {
            plugin: self.name().to_owned(),
            message: msg,
        })?;
        let pricing_table = pricing_sync_namespace
            .as_deref()
            .and_then(|ns| ctx.synced_table(ns));
        let catalog = SyncedPricingCatalog::new(base_catalog, pricing_table.as_deref());

        let compile_group_budgets = |map: HashMap<String, TeamBudgetConfig>,
                                     prefix: &str|
         -> Result<
            HashMap<String, CompiledTeamBudget>,
            PluginBuildError,
        > {
            let mut out = HashMap::with_capacity(map.len());
            for (name, tb) in map {
                if !tb.limit_usd.is_finite() || tb.limit_usd < 0.0 {
                    return Err(PluginBuildError::BuildFailed {
                        plugin: self.name().to_owned(),
                        message: format!("{prefix}.{name}.limit_usd must be non-negative finite"),
                    });
                }
                let hard_limit_nano = usd_to_nano_usd(tb.limit_usd);
                let soft_limit_nano = match tb.soft_limit_usd {
                    Some(s) if s.is_finite() && s >= 0.0 => usd_to_nano_usd(s).min(hard_limit_nano),
                    Some(_) => {
                        return Err(PluginBuildError::BuildFailed {
                            plugin: self.name().to_owned(),
                            message: format!(
                                "{prefix}.{name}.soft_limit_usd must be non-negative finite"
                            ),
                        });
                    }
                    None => usd_to_nano_usd(tb.limit_usd * cfg.soft_warning_ratio),
                };
                out.insert(
                    name,
                    CompiledTeamBudget {
                        hard_limit_nano,
                        soft_limit_nano,
                        window: tb.window.unwrap_or(cfg.window),
                        mode: None,
                        enabled: true,
                    },
                );
            }
            Ok(out)
        };

        let team_budgets = compile_group_budgets(cfg.team_budgets, "team_budgets")?;
        let org_budgets = compile_group_budgets(cfg.org_budgets, "org_budgets")?;

        let synced_budgets = sync_namespace.as_ref().and_then(|ns| {
            ctx.synced_table(ns).map(|table| {
                let store = Arc::new(ArcSwap::from_pointee(CompiledSyncedBudgets::default()));
                let store_for_cb = Arc::clone(&store);
                let default_win = cfg.window;
                let soft_ratio = cfg.soft_warning_ratio;
                table.subscribe(Arc::new(move |snap| {
                    let compiled = compile_synced_budgets(snap, default_win, soft_ratio);
                    store_for_cb.store(Arc::new(compiled));
                }));
                store
            })
        });

        if let Some(eu) = cfg.end_user_budget_usd
            && (!eu.is_finite() || eu < 0.0)
        {
            return Err(PluginBuildError::BuildFailed {
                plugin: self.name().to_owned(),
                message: "`end_user_budget_usd` must be a non-negative finite number".to_owned(),
            });
        }

        // Synced Channel 2 budgets (`ai.budgets`) represent cluster-wide org/team/virtual-key
        // ceilings, so all routes subscribed to the same `sync_namespace` share one spend ledger.
        let (budget_scope_id, ledger) = if let Some(ref ns) = sync_namespace {
            let mut guard = self
                .shared_ledgers
                .lock()
                .expect("shared_ledgers lock poisoned");
            let shared = guard
                .entry(ns.clone())
                .or_insert_with(|| Arc::new(SpendLedgerTable::new()));
            (format!("sync:{ns}"), Arc::clone(shared))
        } else {
            (
                ctx.scope_id().to_owned(),
                ctx.state_handle()
                    .get_or_init("ai_budget_ledger", SpendLedgerTable::new),
            )
        };
        let distributed = if cfg.distributed {
            ctx.distributed_store()
        } else {
            None
        };

        Ok(Arc::new(AiBudgetPlugin {
            scope_id: budget_scope_id,
            route_scope_id: ctx.scope_id().to_owned(),
            scope: cfg.scope,
            default_limit_usd: cfg.default_limit_usd,
            soft_warning_ratio: cfg.soft_warning_ratio,
            default_window: cfg.window,
            mode: cfg.mode,
            reject_status,
            catalog,
            team_budgets,
            org_budgets,
            synced_budgets,
            end_user_budget_usd: cfg.end_user_budget_usd,
            end_user_budget_window: cfg.end_user_budget_window.unwrap_or(cfg.window),
            preflight_reserve: cfg.preflight_reserve,
            reserve_output_tokens_cap: cfg.reserve_output_tokens_cap,
            clock: ctx.clock(),
            ledger,
            distributed,
            metrics: Arc::clone(&self.metrics),
        }))
    }
}

/// Cost attribution & spend budget enforcement plugin (`ai-budget`).
///
/// Tracks exact integer nano-USD spend per virtual key / per-model / team / org / end-user / global
/// window, emits `shunt_ai_cost_usd_total` Prometheus metrics, adds `x-shunt-budget-*` headers,
/// supports opt-in atomic pre-flight budget holds with reconciliation, and enforces soft warnings
/// or hard `429`/`402` rejections locally or across Redis replicas.
pub struct AiBudgetPlugin {
    scope_id: String,
    route_scope_id: String,
    scope: BudgetScope,
    default_limit_usd: Option<f64>,
    soft_warning_ratio: f64,
    default_window: BudgetWindow,
    mode: BudgetMode,
    reject_status: StatusCode,
    catalog: SyncedPricingCatalog,
    team_budgets: HashMap<String, CompiledTeamBudget>,
    org_budgets: HashMap<String, CompiledTeamBudget>,
    synced_budgets: Option<Arc<ArcSwap<CompiledSyncedBudgets>>>,
    end_user_budget_usd: Option<f64>,
    end_user_budget_window: BudgetWindow,
    preflight_reserve: bool,
    reserve_output_tokens_cap: u64,
    clock: Arc<dyn Clock>,
    ledger: Arc<SpendLedgerTable>,
    distributed: Option<Arc<dyn DistributedStore>>,
    metrics: Arc<AiMetrics>,
}

enum ExplicitBudget<'a> {
    Enabled {
        scope_key: String,
        budget: &'a CompiledTeamBudget,
    },
    Disabled,
}

impl AiBudgetPlugin {
    fn estimate_preflight_cost_nano(
        &self,
        ctx: &RequestCtx,
        endpoint: AiEndpointKind,
        body: &[u8],
    ) -> u64 {
        let meta = ctx.get_ext::<AiRequestMeta>();
        let requested_model = meta.map(|m| m.requested_model.as_str()).unwrap_or("");
        let target_model = meta
            .and_then(|m| m.targets.first())
            .map(|t| t.model.as_str())
            .unwrap_or(requested_model);
        let Some(pricing) = self.catalog.lookup(target_model, requested_model) else {
            return 0;
        };
        let est = estimate_request_tokens(endpoint, body);
        let est_out = match endpoint {
            AiEndpointKind::Embeddings | AiEndpointKind::Rerank | AiEndpointKind::Moderations => 0,
            _ => match est.requested_max_output {
                Some(m) if self.reserve_output_tokens_cap > 0 => {
                    m.min(self.reserve_output_tokens_cap)
                }
                Some(m) => m,
                None => self.reserve_output_tokens_cap,
            },
        };
        pricing.cost_nano_usd(est.input_tokens, 0, est_out)
    }

    fn resolve_explicit_team_budget<'a>(
        &'a self,
        synced: Option<&'a CompiledSyncedBudgets>,
        org: Option<&str>,
        team: &str,
    ) -> Option<ExplicitBudget<'a>> {
        let synced_team = synced.and_then(|s| {
            org.and_then(|o| {
                s.teams_scoped
                    .get(o)
                    .and_then(|m| m.get(team))
                    .map(|tb| (format!("{o}/{team}"), tb))
            })
            .or_else(|| s.teams_unscoped.get(team).map(|tb| (team.to_owned(), tb)))
        });
        if let Some((scope_key, tb)) = synced_team {
            return Some(if tb.enabled {
                ExplicitBudget::Enabled {
                    scope_key,
                    budget: tb,
                }
            } else {
                ExplicitBudget::Disabled
            });
        }
        self.team_budgets
            .get(team)
            .map(|tb| ExplicitBudget::Enabled {
                scope_key: team.to_owned(),
                budget: tb,
            })
    }

    fn resolve_explicit_org_budget<'a>(
        &'a self,
        synced: Option<&'a CompiledSyncedBudgets>,
        org: &str,
    ) -> Option<ExplicitBudget<'a>> {
        if let Some(ob) = synced.and_then(|s| s.orgs.get(org)) {
            return Some(if ob.enabled {
                ExplicitBudget::Enabled {
                    scope_key: org.to_owned(),
                    budget: ob,
                }
            } else {
                ExplicitBudget::Disabled
            });
        }
        self.org_budgets.get(org).map(|ob| ExplicitBudget::Enabled {
            scope_key: org.to_owned(),
            budget: ob,
        })
    }

    fn push_scoped_target(
        &self,
        targets: &mut Vec<BudgetTarget>,
        now_ms: u64,
        kind: (&str, &str),
        scope_key: &str,
        budget: &CompiledTeamBudget,
    ) {
        let (label_prefix, ledger_prefix) = kind;
        let dur = budget.window.as_duration();
        let win_ms = dur.as_millis().max(1) as u64;
        let window_id = now_ms / win_ms;
        targets.push(BudgetTarget {
            label: format!("{label_prefix}:{scope_key}"),
            local_key: format!("{ledger_prefix}:{scope_key}"),
            dist_key: format!(
                "ai_budget:{}:{ledger_prefix}:{scope_key}:{}",
                self.scope_id,
                budget.window.label()
            ),
            window: dur,
            window_id,
            hard_limit_nano: budget.hard_limit_nano,
            soft_limit_nano: budget.soft_limit_nano,
            mode: budget.mode.unwrap_or(self.mode),
        });
    }

    fn resolve_targets(&self, ctx: &RequestCtx) -> Vec<BudgetTarget> {
        let now_ms = self.clock.now_ms();
        let policy = ctx.get_ext::<AiKeyPolicy>();
        let org = policy.and_then(|p| p.org.as_deref());
        let team = policy.and_then(|p| p.team.as_deref());
        let end_user = ctx.get_ext::<AiEndUser>().map(|u| u.0.as_str());
        let requested_model = ctx
            .get_ext::<AiRequestMeta>()
            .map(|m| m.requested_model.as_str());
        let synced_guard = self.synced_budgets.as_ref().map(|s| s.load());
        let synced_ref = synced_guard.as_deref().map(Arc::as_ref);
        let mut targets = Vec::with_capacity(4);

        // 1. Primary budget target (key, team, org, end_user, or global)
        let primary_limit_usd = policy.and_then(|p| p.budget_usd).or(self.default_limit_usd);
        let primary_window = policy
            .and_then(|p| p.budget_window)
            .unwrap_or(self.default_window);
        let primary_budget = primary_limit_usd.map(|limit_usd| {
            let hard_limit_nano = usd_to_nano_usd(limit_usd);
            let soft_limit_nano = policy
                .and_then(|p| p.budget_soft_limit_usd)
                .map(|s| usd_to_nano_usd(s).min(hard_limit_nano))
                .unwrap_or_else(|| usd_to_nano_usd(limit_usd * self.soft_warning_ratio));
            CompiledTeamBudget {
                hard_limit_nano,
                soft_limit_nano,
                window: primary_window,
                mode: Some(self.mode),
                enabled: true,
            }
        });

        let push_primary_fallback = |targets: &mut Vec<BudgetTarget>, subject: String| {
            if let Some(ref b) = primary_budget {
                let dur = b.window.as_duration();
                let win_ms = dur.as_millis().max(1) as u64;
                let window_id = now_ms / win_ms;
                let local_key = format!("primary:{subject}");
                let dist_key =
                    format!("ai_budget:{}:{subject}:{}", self.scope_id, b.window.label());
                targets.push(BudgetTarget {
                    label: subject,
                    local_key,
                    dist_key,
                    window: dur,
                    window_id,
                    hard_limit_nano: b.hard_limit_nano,
                    soft_limit_nano: b.soft_limit_nano,
                    mode: self.mode,
                });
            }
        };

        let (mut handled_team, mut handled_org, mut handled_end_user) = (false, false, false);

        match self.scope {
            BudgetScope::VirtualKey => {
                let subject = policy
                    .map(|p| format!("key:{}", p.key_id))
                    .unwrap_or_else(|| format!("ip:{}", ctx.client_addr.ip()));
                push_primary_fallback(&mut targets, subject);
            }
            BudgetScope::Team => {
                if let Some(team_slug) = team {
                    handled_team = true;
                    match self.resolve_explicit_team_budget(synced_ref, org, team_slug) {
                        Some(ExplicitBudget::Enabled { scope_key, budget }) => {
                            self.push_scoped_target(
                                &mut targets,
                                now_ms,
                                ("team", "team_agg"),
                                &scope_key,
                                budget,
                            );
                        }
                        Some(ExplicitBudget::Disabled) => {}
                        None => {
                            if let Some(ref b) = primary_budget {
                                self.push_scoped_target(
                                    &mut targets,
                                    now_ms,
                                    ("team", "team_agg"),
                                    team_slug,
                                    b,
                                );
                            }
                        }
                    }
                } else {
                    let subject = policy
                        .map(|p| format!("key:{}", p.key_id))
                        .unwrap_or_else(|| "global".to_owned());
                    push_primary_fallback(&mut targets, subject);
                }
            }
            BudgetScope::Org => {
                if let Some(org_slug) = org {
                    handled_org = true;
                    match self.resolve_explicit_org_budget(synced_ref, org_slug) {
                        Some(ExplicitBudget::Enabled { scope_key, budget }) => {
                            self.push_scoped_target(
                                &mut targets,
                                now_ms,
                                ("org", "org_agg"),
                                &scope_key,
                                budget,
                            );
                        }
                        Some(ExplicitBudget::Disabled) => {}
                        None => {
                            if let Some(ref b) = primary_budget {
                                self.push_scoped_target(
                                    &mut targets,
                                    now_ms,
                                    ("org", "org_agg"),
                                    org_slug,
                                    b,
                                );
                            }
                        }
                    }
                } else if let Some(team_slug) = team {
                    handled_team = true;
                    match self.resolve_explicit_team_budget(synced_ref, None, team_slug) {
                        Some(ExplicitBudget::Enabled { scope_key, budget }) => {
                            self.push_scoped_target(
                                &mut targets,
                                now_ms,
                                ("team", "team_agg"),
                                &scope_key,
                                budget,
                            );
                        }
                        Some(ExplicitBudget::Disabled) => {}
                        None => {
                            if let Some(ref b) = primary_budget {
                                self.push_scoped_target(
                                    &mut targets,
                                    now_ms,
                                    ("team", "team_agg"),
                                    team_slug,
                                    b,
                                );
                            }
                        }
                    }
                } else {
                    let subject = policy
                        .map(|p| format!("key:{}", p.key_id))
                        .unwrap_or_else(|| "global".to_owned());
                    push_primary_fallback(&mut targets, subject);
                }
            }
            BudgetScope::EndUser => {
                if let Some(eu) = end_user {
                    handled_end_user = true;
                    if let Some(eu_limit) = self.end_user_budget_usd {
                        let b = CompiledTeamBudget {
                            hard_limit_nano: usd_to_nano_usd(eu_limit),
                            soft_limit_nano: usd_to_nano_usd(eu_limit * self.soft_warning_ratio),
                            window: self.end_user_budget_window,
                            mode: Some(self.mode),
                            enabled: true,
                        };
                        self.push_scoped_target(&mut targets, now_ms, ("user", "user_agg"), eu, &b);
                    } else if let Some(ref b) = primary_budget {
                        self.push_scoped_target(&mut targets, now_ms, ("user", "user_agg"), eu, b);
                    }
                } else {
                    let subject = policy
                        .map(|p| format!("key:{}", p.key_id))
                        .unwrap_or_else(|| format!("ip:{}", ctx.client_addr.ip()));
                    push_primary_fallback(&mut targets, subject);
                }
            }
            BudgetScope::Global => {
                push_primary_fallback(&mut targets, format!("global:{}", self.route_scope_id));
            }
        }

        // 2. Per-key per-model budget override (`model_limits.<pat>.budget_usd`)
        if let Some(p) = policy
            && let Some(model) = requested_model
            && let Some((pat, ml)) = p.limit_for_model(model)
            && let Some(m_limit_usd) = ml.budget_usd
        {
            let m_window = ml.budget_window.unwrap_or(primary_window);
            let hard_limit_nano = usd_to_nano_usd(m_limit_usd);
            let soft_limit_nano = ml
                .budget_soft_limit_usd
                .map(|s| usd_to_nano_usd(s).min(hard_limit_nano))
                .unwrap_or_else(|| usd_to_nano_usd(m_limit_usd * self.soft_warning_ratio));
            let subject = format!("key:{}:model:{pat}", p.key_id);
            let dur = m_window.as_duration();
            let win_ms = dur.as_millis().max(1) as u64;
            let window_id = now_ms / win_ms;
            targets.push(BudgetTarget {
                label: subject.clone(),
                local_key: format!("key_model:{subject}"),
                dist_key: format!("ai_budget:{}:{subject}:{}", self.scope_id, m_window.label()),
                window: dur,
                window_id,
                hard_limit_nano,
                soft_limit_nano,
                mode: self.mode,
            });
        }

        // 3. Additional per-team aggregate budget (Channel 2 `ai.budgets` overrides static `team_budgets`)
        if !handled_team
            && let Some(team_slug) = team
            && let Some(ExplicitBudget::Enabled { scope_key, budget }) =
                self.resolve_explicit_team_budget(synced_ref, org, team_slug)
        {
            self.push_scoped_target(
                &mut targets,
                now_ms,
                ("team", "team_agg"),
                &scope_key,
                budget,
            );
        }

        // 4. Additional per-organization aggregate budget (Channel 2 `ai.budgets` overrides static `org_budgets`)
        if !handled_org
            && let Some(org_slug) = org
            && let Some(ExplicitBudget::Enabled { scope_key, budget }) =
                self.resolve_explicit_org_budget(synced_ref, org_slug)
        {
            self.push_scoped_target(&mut targets, now_ms, ("org", "org_agg"), &scope_key, budget);
        }

        // 5. Additional per-end-user rolling budget
        if !handled_end_user
            && let (Some(eu), Some(eu_limit)) = (end_user, self.end_user_budget_usd)
        {
            let b = CompiledTeamBudget {
                hard_limit_nano: usd_to_nano_usd(eu_limit),
                soft_limit_nano: usd_to_nano_usd(eu_limit * self.soft_warning_ratio),
                window: self.end_user_budget_window,
                mode: Some(self.mode),
                enabled: true,
            };
            self.push_scoped_target(&mut targets, now_ms, ("user", "user_agg"), eu, &b);
        }

        targets
    }

    #[allow(clippy::result_large_err)]
    fn evaluate_spends(
        &self,
        endpoint: AiEndpointKind,
        targets: Vec<BudgetTarget>,
        spends: &[u64],
        key_id: Option<&str>,
        team: Option<&str>,
    ) -> Result<(AiBudgetState, Vec<AiAlertEvent>), (BufferedResponse, Vec<AiAlertEvent>)> {
        let mut warning_reason: Option<&'static str> = None;
        let mut alerts = Vec::new();

        for (target, &spent) in targets.iter().zip(spends.iter()) {
            if spent >= target.hard_limit_nano {
                let limit_usd = nano_usd_to_usd(target.hard_limit_nano);
                let spent_usd = nano_usd_to_usd(spent);
                match target.mode {
                    BudgetMode::Hard => {
                        alerts.push(AiAlertEvent {
                            kind: AiAlertKind::BudgetHardExceeded,
                            severity: AiAlertSeverity::Critical,
                            dedup_key: format!("hard::{}::{}", target.label, target.window_id),
                            title: format!("AI spend budget exceeded for {}", target.label),
                            message: format!(
                                "Hard spend budget exceeded for `{}` (${spent_usd:.6} / ${limit_usd:.6} USD)",
                                target.label
                            ),
                            subject: Some(target.label.clone()),
                            provider: None,
                            model: None,
                            key_id: key_id.map(str::to_owned),
                            team: team.map(str::to_owned),
                            details: serde_json::json!({
                                "spent_usd": spent_usd,
                                "limit_usd": limit_usd,
                                "mode": "hard",
                            }),
                        });
                        let mut resp = endpoint_error_response(
                            endpoint,
                            self.reject_status,
                            "budget_exceeded",
                            Some("budget_exceeded"),
                            &format!(
                                "Spend budget exceeded for `{}` (${spent_usd:.6} / ${limit_usd:.6} USD)",
                                target.label
                            ),
                        );
                        attach_budget_headers(
                            &mut resp.headers,
                            target.hard_limit_nano,
                            spent,
                            Some("hard_limit_exceeded"),
                        );
                        return Err((resp, alerts));
                    }
                    BudgetMode::Soft => {
                        warn!(
                            plugin = "ai-budget",
                            subject = %target.label,
                            spent_usd,
                            limit_usd,
                            "budget hard limit exceeded in soft mode"
                        );
                        alerts.push(AiAlertEvent {
                            kind: AiAlertKind::BudgetHardExceeded,
                            severity: AiAlertSeverity::Warning,
                            dedup_key: format!("hard_soft::{}::{}", target.label, target.window_id),
                            title: format!("AI spend budget exceeded (soft mode) for {}", target.label),
                            message: format!(
                                "Spend budget exceeded in soft mode for `{}` (${spent_usd:.6} / ${limit_usd:.6} USD)",
                                target.label
                            ),
                            subject: Some(target.label.clone()),
                            provider: None,
                            model: None,
                            key_id: key_id.map(str::to_owned),
                            team: team.map(str::to_owned),
                            details: serde_json::json!({
                                "spent_usd": spent_usd,
                                "limit_usd": limit_usd,
                                "mode": "soft",
                            }),
                        });
                        warning_reason = Some("hard_limit_exceeded_soft_mode");
                    }
                }
            } else if spent >= target.soft_limit_nano {
                let soft_usd = nano_usd_to_usd(target.soft_limit_nano);
                let limit_usd = nano_usd_to_usd(target.hard_limit_nano);
                let spent_usd = nano_usd_to_usd(spent);
                warn!(
                    plugin = "ai-budget",
                    subject = %target.label,
                    spent_usd,
                    soft_limit_usd = soft_usd,
                    limit_usd,
                    "budget soft warning threshold reached"
                );
                alerts.push(AiAlertEvent {
                    kind: AiAlertKind::BudgetSoftWarning,
                    severity: AiAlertSeverity::Warning,
                    dedup_key: format!("soft::{}::{}", target.label, target.window_id),
                    title: format!("AI spend budget soft limit reached for {}", target.label),
                    message: format!(
                        "Spend soft warning threshold reached for `{}` (${spent_usd:.6} / ${limit_usd:.6} USD, soft limit ${soft_usd:.6})",
                        target.label
                    ),
                    subject: Some(target.label.clone()),
                    provider: None,
                    model: None,
                    key_id: key_id.map(str::to_owned),
                    team: team.map(str::to_owned),
                    details: serde_json::json!({
                        "spent_usd": spent_usd,
                        "soft_limit_usd": soft_usd,
                        "limit_usd": limit_usd,
                    }),
                });
                if warning_reason.is_none() {
                    warning_reason = Some("soft_limit_reached");
                }
            }
        }

        let primary_limit_nano = targets.first().map(|t| t.hard_limit_nano);
        let primary_spent_nano = spends.first().copied().unwrap_or(0);
        Ok((
            AiBudgetState {
                targets,
                primary_limit_nano,
                primary_spent_nano,
                warning_reason,
            },
            alerts,
        ))
    }
}

fn attach_budget_headers(
    headers: &mut shunt_plugin_sdk::HeaderMap,
    limit_nano: u64,
    spent_nano: u64,
    warning: Option<&'static str>,
) {
    let rem_nano = limit_nano.saturating_sub(spent_nano);
    if let Ok(v) = HeaderValue::from_str(&format!("{:.6}", nano_usd_to_usd(limit_nano))) {
        headers.insert(HeaderName::from_static("x-shunt-budget-limit-usd"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("{:.6}", nano_usd_to_usd(spent_nano))) {
        headers.insert(HeaderName::from_static("x-shunt-budget-spent-usd"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("{:.6}", nano_usd_to_usd(rem_nano))) {
        headers.insert(HeaderName::from_static("x-shunt-budget-remaining-usd"), v);
    }
    if let Some(w) = warning {
        headers.insert(
            HeaderName::from_static("x-shunt-budget-warning"),
            HeaderValue::from_static(w),
        );
    }
}

impl HttpPlugin for AiBudgetPlugin {
    fn name(&self) -> &str {
        "ai-budget"
    }

    fn hook_mask(&self) -> HookMask {
        HookMask::REQUEST_BODY_BUFFERED | HookMask::ON_RESPONSE_HEADERS | HookMask::ON_COMPLETE
    }

    fn on_request_body_buffered<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        body: &'a mut Bytes,
    ) -> HookResult<'a, Flow> {
        let endpoint = ctx
            .get_ext::<DetectedEndpoint>()
            .map(|d| d.0)
            .unwrap_or(AiEndpointKind::ChatCompletions);
        if endpoint.is_models_discovery() {
            return HookResult::Ready(Flow::Continue);
        }

        // Pre-attach the interior-mutable cost slot so `ai-usage-tracker` can record attributed
        // spend into `GET /v1/generation?id=...` records in `on_complete`.
        if ctx.get_ext::<AiRecordedCost>().is_none() {
            ctx.insert_ext(AiRecordedCost::default());
        }

        let targets = self.resolve_targets(ctx);
        if targets.is_empty() {
            return HookResult::Ready(Flow::Continue);
        }

        // Pre-attach the per-request alert bus so post-response `on_complete` charges
        // crossing soft/hard thresholds can also emit alerts without `&mut RequestCtx`.
        let _ = ensure_alert_bus(ctx);
        let (key_id, team) = ctx
            .get_ext::<AiKeyPolicy>()
            .map(|p| (Some(p.key_id.clone()), p.team.clone()))
            .unwrap_or((None, None));
        let reserve_nano = if self.preflight_reserve {
            self.estimate_preflight_cost_nano(ctx, endpoint, body)
        } else {
            0
        };
        let any_hard_target = targets.iter().any(|t| t.mode == BudgetMode::Hard);

        if let Some(dist) = &self.distributed {
            let dist = Arc::clone(dist);
            let ledger = Arc::clone(&self.ledger);
            return HookResult::pending(async move {
                if self.preflight_reserve && reserve_nano > 0 && any_hard_target {
                    let mut reserved_targets: Vec<BudgetTarget> = Vec::with_capacity(targets.len());
                    let mut spends = Vec::with_capacity(targets.len());
                    let reserve_i64 = reserve_nano.min(i64::MAX as u64) as i64;
                    for t in &targets {
                        if t.mode == BudgetMode::Hard {
                            match dist
                                .try_consume_quota(
                                    &t.dist_key,
                                    reserve_nano,
                                    t.hard_limit_nano,
                                    t.window,
                                )
                                .await
                            {
                                Ok(out) if out.allowed => {
                                    reserved_targets.push(t.clone());
                                    spends.push(out.current);
                                }
                                Ok(out) => {
                                    let refund = -reserve_i64;
                                    for prev in reserved_targets {
                                        let _ = dist
                                            .adjust_counter(&prev.dist_key, refund, prev.window)
                                            .await;
                                    }
                                    let limit_usd = nano_usd_to_usd(t.hard_limit_nano);
                                    let spent_usd = nano_usd_to_usd(out.current);
                                    let mut resp = endpoint_error_response(
                                        endpoint,
                                        self.reject_status,
                                        "budget_exceeded",
                                        Some("budget_exceeded"),
                                        &format!(
                                            "Spend budget exceeded for `{}` (${spent_usd:.6} + reserved ${:.6} > ${limit_usd:.6} USD)",
                                            t.label,
                                            nano_usd_to_usd(reserve_nano)
                                        ),
                                    );
                                    attach_budget_headers(
                                        &mut resp.headers,
                                        t.hard_limit_nano,
                                        out.current,
                                        Some("hard_limit_exceeded"),
                                    );
                                    return Flow::Respond(resp);
                                }
                                Err(err) => {
                                    warn!(
                                        plugin = "ai-budget",
                                        backend = dist.backend_name(),
                                        error = %err,
                                        "distributed pre-flight budget hold failed"
                                    );
                                    let refund = -reserve_i64;
                                    for prev in reserved_targets {
                                        let _ = dist
                                            .adjust_counter(&prev.dist_key, refund, prev.window)
                                            .await;
                                    }
                                    if dist.failure_policy() == FailurePolicy::FailClosed {
                                        return Flow::Respond(endpoint_error_response(
                                            endpoint,
                                            StatusCode::SERVICE_UNAVAILABLE,
                                            "server_error",
                                            Some("budget_store_unavailable"),
                                            "Distributed budget store unavailable",
                                        ));
                                    }
                                    return Flow::Continue;
                                }
                            }
                        } else {
                            match dist
                                .adjust_counter(&t.dist_key, reserve_i64, t.window)
                                .await
                            {
                                Ok(val) => {
                                    reserved_targets.push(t.clone());
                                    spends.push(val.max(0) as u64);
                                }
                                Err(err) => {
                                    warn!(
                                        plugin = "ai-budget",
                                        backend = dist.backend_name(),
                                        error = %err,
                                        "distributed pre-flight budget hold failed"
                                    );
                                    let refund = -reserve_i64;
                                    for prev in reserved_targets {
                                        let _ = dist
                                            .adjust_counter(&prev.dist_key, refund, prev.window)
                                            .await;
                                    }
                                    if dist.failure_policy() == FailurePolicy::FailClosed {
                                        return Flow::Respond(endpoint_error_response(
                                            endpoint,
                                            StatusCode::SERVICE_UNAVAILABLE,
                                            "server_error",
                                            Some("budget_store_unavailable"),
                                            "Distributed budget store unavailable",
                                        ));
                                    }
                                    return Flow::Continue;
                                }
                            }
                        }
                    }
                    let primary_limit_nano = targets.first().map(|t| t.hard_limit_nano);
                    let primary_spent_nano = spends.first().copied().unwrap_or(0);
                    let warning_reason = if targets
                        .iter()
                        .zip(spends.iter())
                        .any(|(t, &s)| t.mode == BudgetMode::Soft && s >= t.hard_limit_nano)
                    {
                        Some("hard_limit_exceeded_soft_mode")
                    } else if targets
                        .iter()
                        .zip(spends.iter())
                        .any(|(t, &s)| s >= t.soft_limit_nano)
                    {
                        Some("soft_limit_reached")
                    } else {
                        None
                    };
                    ctx.insert_ext(BudgetHoldGuard::new(
                        ledger,
                        Some(dist),
                        reserved_targets,
                        reserve_nano,
                    ));
                    ctx.insert_ext(AiBudgetState {
                        targets,
                        primary_limit_nano,
                        primary_spent_nano,
                        warning_reason,
                    });
                    return Flow::Continue;
                }

                let mut spends = Vec::with_capacity(targets.len());
                for t in &targets {
                    match dist.get_counter(&t.dist_key).await {
                        Ok(val) => spends.push(val.max(0) as u64),
                        Err(err) => {
                            warn!(
                                plugin = "ai-budget",
                                backend = dist.backend_name(),
                                error = %err,
                                "distributed budget lookup failed"
                            );
                            if dist.failure_policy() == FailurePolicy::FailClosed {
                                return Flow::Respond(endpoint_error_response(
                                    endpoint,
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "server_error",
                                    Some("budget_store_unavailable"),
                                    "Distributed budget store unavailable",
                                ));
                            }
                            return Flow::Continue;
                        }
                    }
                }
                match self.evaluate_spends(
                    endpoint,
                    targets,
                    &spends,
                    key_id.as_deref(),
                    team.as_deref(),
                ) {
                    Ok((state, alerts)) => {
                        for ev in alerts {
                            push_alert_event(ctx, ev);
                        }
                        ctx.insert_ext(state);
                        Flow::Continue
                    }
                    Err((resp, alerts)) => {
                        for ev in alerts {
                            push_alert_event(ctx, ev);
                        }
                        Flow::Respond(resp)
                    }
                }
            });
        }

        // Synchronous local fast path with optional atomic pre-flight budget holds.
        if self.preflight_reserve && reserve_nano > 0 {
            let mut reserved_targets: Vec<BudgetTarget> = Vec::with_capacity(targets.len());
            let mut spends_after = Vec::with_capacity(targets.len());
            for t in &targets {
                let target_enforce_hard = t.mode == BudgetMode::Hard;
                match self.ledger.try_reserve_spend(
                    &t.local_key,
                    t.window_id,
                    reserve_nano,
                    t.hard_limit_nano,
                    target_enforce_hard,
                ) {
                    Ok(after) => {
                        reserved_targets.push(t.clone());
                        spends_after.push(after);
                    }
                    Err(cur) => {
                        let refund = -(reserve_nano.min(i64::MAX as u64) as i64);
                        for prev in &reserved_targets {
                            self.ledger
                                .adjust_spend(&prev.local_key, prev.window_id, refund);
                        }
                        let limit_usd = nano_usd_to_usd(t.hard_limit_nano);
                        let spent_usd = nano_usd_to_usd(cur);
                        push_alert_event(
                            ctx,
                            AiAlertEvent {
                                kind: AiAlertKind::BudgetHardExceeded,
                                severity: AiAlertSeverity::Critical,
                                dedup_key: format!("hard::{}::{}", t.label, t.window_id),
                                title: format!("AI spend budget exceeded for {}", t.label),
                                message: format!(
                                    "Pre-flight budget hold rejected for `{}` (${spent_usd:.6} + reserved ${:.6} > ${limit_usd:.6} USD)",
                                    t.label,
                                    nano_usd_to_usd(reserve_nano)
                                ),
                                subject: Some(t.label.clone()),
                                provider: None,
                                model: None,
                                key_id,
                                team,
                                details: serde_json::json!({
                                    "spent_usd": spent_usd,
                                    "reserved_usd": nano_usd_to_usd(reserve_nano),
                                    "limit_usd": limit_usd,
                                    "mode": "hard_preflight",
                                }),
                            },
                        );
                        let mut resp = endpoint_error_response(
                            endpoint,
                            self.reject_status,
                            "budget_exceeded",
                            Some("budget_exceeded"),
                            &format!(
                                "Spend budget exceeded for `{}` (${spent_usd:.6} + reserved ${:.6} > ${limit_usd:.6} USD)",
                                t.label,
                                nano_usd_to_usd(reserve_nano)
                            ),
                        );
                        attach_budget_headers(
                            &mut resp.headers,
                            t.hard_limit_nano,
                            cur,
                            Some("hard_limit_exceeded"),
                        );
                        return HookResult::Ready(Flow::Respond(resp));
                    }
                }
            }
            let primary_limit_nano = targets.first().map(|t| t.hard_limit_nano);
            let primary_spent_nano = spends_after.first().copied().unwrap_or(0);
            let warning_reason = if targets
                .iter()
                .zip(spends_after.iter())
                .any(|(t, &s)| t.mode == BudgetMode::Soft && s >= t.hard_limit_nano)
            {
                Some("hard_limit_exceeded_soft_mode")
            } else if targets
                .iter()
                .zip(spends_after.iter())
                .any(|(t, &s)| s >= t.soft_limit_nano)
            {
                Some("soft_limit_reached")
            } else {
                None
            };
            ctx.insert_ext(BudgetHoldGuard::new(
                Arc::clone(&self.ledger),
                None,
                reserved_targets,
                reserve_nano,
            ));
            ctx.insert_ext(AiBudgetState {
                targets,
                primary_limit_nano,
                primary_spent_nano,
                warning_reason,
            });
            return HookResult::Ready(Flow::Continue);
        }

        // Standard non-reserving synchronous local fast path.
        let spends: Vec<u64> = targets
            .iter()
            .map(|t| self.ledger.current_spend(&t.local_key, t.window_id))
            .collect();
        match self.evaluate_spends(
            endpoint,
            targets,
            &spends,
            key_id.as_deref(),
            team.as_deref(),
        ) {
            Ok((state, alerts)) => {
                for ev in alerts {
                    push_alert_event(ctx, ev);
                }
                ctx.insert_ext(state);
                HookResult::Ready(Flow::Continue)
            }
            Err((resp, alerts)) => {
                for ev in alerts {
                    push_alert_event(ctx, ev);
                }
                HookResult::Ready(Flow::Respond(resp))
            }
        }
    }

    fn on_response_headers<'a>(
        &'a self,
        ctx: &'a mut RequestCtx,
        res: &'a mut ResponseHead,
    ) -> HookResult<'a, Flow> {
        if let Some(state) = ctx.get_ext::<AiBudgetState>()
            && let Some(lim) = state.primary_limit_nano
        {
            attach_budget_headers(
                &mut res.headers,
                lim,
                state.primary_spent_nano,
                state.warning_reason,
            );
        }
        HookResult::Ready(Flow::Continue)
    }

    fn on_complete<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        summary: &'a RequestSummary,
    ) -> HookResult<'a, ()> {
        // Always claim any pre-flight hold so short-circuits/errors refund deterministically.
        let preflight_hold = ctx
            .get_ext::<BudgetHoldGuard>()
            .and_then(BudgetHoldGuard::take_for_reconcile);

        if ctx
            .get_ext::<DetectedEndpoint>()
            .map(|d| d.0.is_models_discovery())
            .unwrap_or(false)
        {
            return HookResult::Ready(());
        }

        let meta = ctx.get_ext::<AiRequestMeta>();
        let active_target = meta.and_then(AiRequestMeta::active_target);
        let usage = ctx.get_ext::<AiUsage>();

        let (cost_nano, provider, served_model) = if summary.attempts > 0
            && let Some(u) = usage
        {
            let prompt = u.prompt_tokens.unwrap_or(0);
            let cached = u.cached_prompt_tokens.unwrap_or(0);
            let cache_write = u.cache_creation_prompt_tokens.unwrap_or(0);
            let completion = u.completion_tokens.unwrap_or(0);
            let provider = u
                .provider
                .clone()
                .or_else(|| active_target.map(|t| t.provider.clone()))
                .unwrap_or_else(|| "unknown".to_owned());
            let requested_model = meta
                .map(|m| m.requested_model.as_str())
                .unwrap_or("unknown");
            let served_model = u
                .served_model
                .as_deref()
                .or_else(|| active_target.map(|t| t.model.as_str()))
                .unwrap_or(requested_model)
                .to_owned();
            let cost = if prompt > 0 || completion > 0 {
                self.catalog
                    .lookup(&served_model, requested_model)
                    .map(|p| p.cost_nano_usd_detailed(prompt, cached, cache_write, completion))
                    .unwrap_or(0)
            } else {
                0
            };
            (cost, provider, served_model)
        } else {
            (0, "unknown".to_owned(), "unknown".to_owned())
        };

        let policy = ctx.get_ext::<AiKeyPolicy>();
        if cost_nano > 0 {
            let key_label = policy.map(|p| p.key_id.as_str()).unwrap_or("anonymous");
            let team_label = policy.and_then(|p| p.team.as_deref()).unwrap_or("default");

            self.metrics
                .record_cost(&provider, &served_model, key_label, team_label, cost_nano);

            if let Some(slot) = ctx.get_ext::<AiRecordedCost>() {
                slot.set_nano_usd(cost_nano);
            }

            ctx.annotate_float("shunt.ai.cost_usd", nano_usd_to_usd(cost_nano));

            if let Some(u) = usage {
                info!(
                    request_id = summary.request_id,
                    provider = %provider,
                    model = %served_model,
                    key_id = %key_label,
                    team = %team_label,
                    prompt_tokens = u.prompt_tokens.unwrap_or(0),
                    cached_prompt_tokens = u.cached_prompt_tokens.unwrap_or(0),
                    cache_creation_prompt_tokens = u.cache_creation_prompt_tokens.unwrap_or(0),
                    completion_tokens = u.completion_tokens.unwrap_or(0),
                    cost_usd = nano_usd_to_usd(cost_nano),
                    "ai_cost"
                );
            }
        }

        // Compute net signed ledger delta (reconciling pre-flight hold if present, else +cost_nano).
        let (targets, signed_delta): (Vec<BudgetTarget>, i64) =
            if let Some((held_targets, reserved_nano)) = preflight_hold {
                let actual_i64 = cost_nano.min(i64::MAX as u64) as i64;
                let reserved_i64 = reserved_nano.min(i64::MAX as u64) as i64;
                (held_targets, actual_i64.saturating_sub(reserved_i64))
            } else if cost_nano > 0 {
                let targets = ctx
                    .get_ext::<AiBudgetState>()
                    .map(|s| s.targets.clone())
                    .unwrap_or_default();
                (targets, cost_nano.min(i64::MAX as u64) as i64)
            } else {
                (Vec::new(), 0)
            };

        if targets.is_empty() || signed_delta == 0 {
            return HookResult::Ready(());
        }

        if let Some(dist) = &self.distributed {
            let dist = Arc::clone(dist);
            return HookResult::pending(async move {
                for t in targets {
                    if let Err(err) = dist
                        .adjust_counter(&t.dist_key, signed_delta, t.window)
                        .await
                    {
                        warn!(
                            plugin = "ai-budget",
                            subject = %t.label,
                            error = %err,
                            "distributed budget adjustment failed"
                        );
                    }
                }
            });
        }

        for t in &targets {
            let prev = self.ledger.current_spend(&t.local_key, t.window_id);
            let after = self
                .ledger
                .adjust_spend(&t.local_key, t.window_id, signed_delta);
            if prev < t.hard_limit_nano && after >= t.hard_limit_nano {
                let limit_usd = nano_usd_to_usd(t.hard_limit_nano);
                let spent_usd = nano_usd_to_usd(after);
                push_alert_event_ref(
                    ctx,
                    AiAlertEvent {
                        kind: AiAlertKind::BudgetHardExceeded,
                        severity: AiAlertSeverity::Critical,
                        dedup_key: format!("hard::{}::{}", t.label, t.window_id),
                        title: format!("AI spend budget reached hard limit for {}", t.label),
                        message: format!(
                            "Spend for `{}` reached hard budget limit (${spent_usd:.6} / ${limit_usd:.6} USD)",
                            t.label
                        ),
                        subject: Some(t.label.clone()),
                        provider: Some(provider.clone()),
                        model: Some(served_model.clone()),
                        key_id: policy.map(|p| p.key_id.clone()),
                        team: policy.and_then(|p| p.team.clone()),
                        details: serde_json::json!({
                            "spent_usd": spent_usd,
                            "limit_usd": limit_usd,
                            "request_cost_usd": nano_usd_to_usd(cost_nano),
                        }),
                    },
                );
            } else if prev < t.soft_limit_nano && after >= t.soft_limit_nano {
                let soft_usd = nano_usd_to_usd(t.soft_limit_nano);
                let limit_usd = nano_usd_to_usd(t.hard_limit_nano);
                let spent_usd = nano_usd_to_usd(after);
                push_alert_event_ref(
                    ctx,
                    AiAlertEvent {
                        kind: AiAlertKind::BudgetSoftWarning,
                        severity: AiAlertSeverity::Warning,
                        dedup_key: format!("soft::{}::{}", t.label, t.window_id),
                        title: format!("AI spend budget soft limit crossed for {}", t.label),
                        message: format!(
                            "Spend for `{}` crossed soft limit (${spent_usd:.6} / ${limit_usd:.6} USD, soft limit ${soft_usd:.6})",
                            t.label
                        ),
                        subject: Some(t.label.clone()),
                        provider: Some(provider.clone()),
                        model: Some(served_model.clone()),
                        key_id: policy.map(|p| p.key_id.clone()),
                        team: policy.and_then(|p| p.team.clone()),
                        details: serde_json::json!({
                            "spent_usd": spent_usd,
                            "soft_limit_usd": soft_usd,
                            "limit_usd": limit_usd,
                            "request_cost_usd": nano_usd_to_usd(cost_nano),
                        }),
                    },
                );
            }
        }
        HookResult::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashSet};
    use std::net::SocketAddr;

    use serde_json::json;
    use shunt_plugin_sdk::{
        HeaderMap, ManualClock, StateStore, SyncedDeltaOp, SyncedTableRegistry, Version,
    };

    fn test_ctx(id: u64, org: Option<&str>, team: Option<&str>) -> RequestCtx {
        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let mut ctx = RequestCtx::new(id, addr, None);
        ctx.insert_ext(DetectedEndpoint(AiEndpointKind::ChatCompletions));
        ctx.insert_ext(AiKeyPolicy {
            key_id: format!("k-{id}"),
            team: team.map(str::to_owned),
            org: org.map(str::to_owned),
            allowed_models: Vec::new(),
            allowed_providers: Vec::new(),
            provider_overrides: HashMap::new(),
            rpm: None,
            tpm: None,
            max_parallel_requests: None,
            budget_usd: None,
            budget_soft_limit_usd: None,
            budget_window: None,
            model_limits: HashMap::new(),
            metadata: BTreeMap::new(),
        });
        ctx
    }

    fn record_usage_and_complete(
        plugin: &dyn HttpPlugin,
        ctx: &mut RequestCtx,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        ctx.insert_ext(AiRequestMeta::new(
            AiEndpointKind::ChatCompletions,
            model.to_owned(),
            false,
            Vec::new(),
        ));
        ctx.insert_ext(AiUsage {
            provider: Some("openai".to_owned()),
            served_model: Some(model.to_owned()),
            prompt_tokens: Some(prompt_tokens),
            cached_prompt_tokens: None,
            cache_creation_prompt_tokens: None,
            completion_tokens: Some(completion_tokens),
            reasoning_tokens: None,
            total_tokens: Some(prompt_tokens + completion_tokens),
            first_token_at: None,
            finish_reason: Some("stop".to_owned()),
            response_id: None,
            chunk_count: 1,
        });
        let summary = RequestSummary {
            request_id: ctx.request_id,
            route_id: None,
            upstream: Some("openai".to_owned()),
            endpoint: None,
            status: Some(StatusCode::OK),
            attempts: 1,
            request_bytes: 100,
            response_bytes: 200,
            total_duration: Duration::from_millis(10),
            ttfb: Some(Duration::from_millis(5)),
            aborted_mid_stream: false,
            error: None,
            hook_timings: Vec::new(),
        };
        let HookResult::Ready(()) = plugin.on_complete(ctx, &summary) else {
            panic!("expected synchronous on_complete");
        };
    }

    #[test]
    fn sync_namespace_builds_without_registry_for_dry_run_validation() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let ctx = BuildContext::new("ai-gateway", state, touched);
        let cfg = PluginConfig::new(json!({
            "sync_namespace": "ai.budgets",
            "pricing_sync_namespace": "ai.pricing"
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();
        assert_eq!(
            plugin.hook_mask(),
            HookMask::REQUEST_BODY_BUFFERED | HookMask::ON_RESPONSE_HEADERS | HookMask::ON_COMPLETE
        );
    }

    #[test]
    fn synced_budgets_org_team_fallback_mode_disable_and_delete() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let synced = Arc::new(SyncedTableRegistry::new());
        let clock = Arc::new(ManualClock::new());
        let ctx = BuildContext::new("ai-gateway", state, touched)
            .with_clock(clock)
            .with_synced_tables(Some(Arc::clone(&synced)));

        let cfg = PluginConfig::new(json!({
            "sync_namespace": "ai.budgets",
            "pricing_sync_namespace": "ai.pricing",
            "mode": "hard",
            "reject_status": 402,
            "team_budgets": {
                "search": { "limit_usd": 100.0 }
            },
            "org_budgets": {
                "acme": { "limit_usd": 100.0 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        let budgets_table = synced.get_or_create("ai.budgets");
        let pricing_table = synced.get_or_create("ai.pricing");

        // 1. Live `ai.pricing` delta: $1000 / 1M input & output => 1000 tokens = $1.00.
        pricing_table.apply_delta(
            1,
            "test-model",
            SyncedDeltaOp::Upsert(json!({
                "input_per_million_usd": 1000.0,
                "output_per_million_usd": 1000.0
            })),
        );

        // 2. Malformed JSON / invalid limit_usd in `ai.budgets` are skipped without affecting valid entries.
        budgets_table.apply_delta(
            1,
            "team:bad/entry",
            SyncedDeltaOp::Upsert(json!({ "limit_usd": -10.0 })),
        );
        budgets_table.apply_delta(
            2,
            "org:malformed",
            SyncedDeltaOp::Upsert(json!({ "not_limit": true })),
        );

        // 3. `team:acme/search` (limit $1.50) overrides `team:search` fallback ($50) and static `team_budgets.search` ($100).
        budgets_table.apply_delta(
            3,
            "team:search",
            SyncedDeltaOp::Upsert(json!({ "limit_usd": 50.0 })),
        );
        budgets_table.apply_delta(
            4,
            "team:acme/search",
            SyncedDeltaOp::Upsert(json!({ "limit_usd": 1.5, "soft_limit_usd": 1.0 })),
        );
        budgets_table.apply_delta(
            5,
            "org:acme",
            SyncedDeltaOp::Upsert(json!({ "limit_usd": 10.0 })),
        );

        // First request for org=acme, team=search: spend = 0 -> allowed, completes with $2.00 cost.
        let mut rctx1 = test_ctx(1, Some("acme"), Some("search"));
        let mut body1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        let HookResult::Ready(Flow::Continue) =
            plugin.on_request_body_buffered(&mut rctx1, &mut body1)
        else {
            panic!("first request should continue");
        };
        record_usage_and_complete(plugin.as_ref(), &mut rctx1, "test-model", 1000, 1000);

        // Second request for org=acme, team=search: team_agg:acme/search is $2.00 >= $1.50 -> 402 rejected.
        let mut rctx2 = test_ctx(2, Some("acme"), Some("search"));
        let mut body2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        match plugin.on_request_body_buffered(&mut rctx2, &mut body2) {
            HookResult::Ready(Flow::Respond(resp)) => {
                assert_eq!(resp.status, StatusCode::PAYMENT_REQUIRED)
            }
            other => panic!(
                "expected 402 rejection, got {:?}",
                matches!(other, HookResult::Ready(Flow::Continue))
            ),
        }

        // Unscoped team (`org = None`, `team = "search"`): uses `team:search` fallback ($50.0), so allowed!
        let mut rctx_unscoped = test_ctx(3, None, Some("search"));
        let mut body_u = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx_unscoped, &mut body_u),
            HookResult::Ready(Flow::Continue)
        ));

        // 4. Per-entry `mode: "soft"` overrides plugin `mode: "hard"`: request proceeds with warning header!
        budgets_table.apply_delta(
            6,
            "team:acme/search",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.5,
                "mode": "soft"
            })),
        );
        let mut rctx3 = test_ctx(4, Some("acme"), Some("search"));
        let mut body3 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx3, &mut body3),
            HookResult::Ready(Flow::Continue)
        ));
        let mut res_head = ResponseHead {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
        };
        assert!(matches!(
            plugin.on_response_headers(&mut rctx3, &mut res_head),
            HookResult::Ready(Flow::Continue)
        ));
        assert_eq!(
            res_head
                .headers
                .get("x-shunt-budget-warning")
                .and_then(|v| v.to_str().ok()),
            Some("hard_limit_exceeded_soft_mode")
        );

        // 5. `enabled: Some(false)` disables that synced ceiling and does NOT fall back to static `team_budgets`.
        budgets_table.apply_delta(
            7,
            "team:acme/search",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 0.001,
                "mode": "hard",
                "enabled": false
            })),
        );
        let mut rctx4 = test_ctx(5, Some("acme"), Some("search"));
        let mut body4 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx4, &mut body4),
            HookResult::Ready(Flow::Continue)
        ));
        assert!(
            !rctx4
                .get_ext::<AiBudgetState>()
                .unwrap()
                .targets
                .iter()
                .any(|t| t.label.starts_with("team:"))
        );

        // 6. `SyncedDeltaOp::Delete` removes the synced entry and reverts to `team:search` (if present) or static `team_budgets`.
        budgets_table.apply_delta(8, "team:acme/search", SyncedDeltaOp::Delete);
        budgets_table.apply_delta(9, "team:search", SyncedDeltaOp::Delete);
        let mut rctx5 = test_ctx(6, Some("acme"), Some("search"));
        let mut body5 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx5, &mut body5),
            HookResult::Ready(Flow::Continue)
        ));
        let reverted_team_target = rctx5
            .get_ext::<AiBudgetState>()
            .unwrap()
            .targets
            .iter()
            .find(|t| t.label == "team:search")
            .cloned()
            .expect("should revert to static team_budgets.search");
        assert_eq!(reverted_team_target.hard_limit_nano, usd_to_nano_usd(100.0));
    }

    #[test]
    fn synced_budget_per_entry_hard_mode_and_preflight_reserve_override_soft_default() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let synced = Arc::new(SyncedTableRegistry::new());
        let clock = Arc::new(ManualClock::new());
        let ctx = BuildContext::new("ai-gateway", state, touched)
            .with_clock(clock)
            .with_synced_tables(Some(Arc::clone(&synced)));

        let cfg = PluginConfig::new(json!({
            "sync_namespace": "ai.budgets",
            "mode": "soft",
            "preflight_reserve": true,
            "reserve_output_tokens_cap": 1000,
            "reject_status": 429,
            "pricing": {
                "gpt-4o": { "input_per_million_usd": 1000.0, "output_per_million_usd": 1000.0 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        let budgets_table = synced.get_or_create("ai.budgets");
        // Team ceiling overrides plugin `mode: soft` with `mode: hard` and limit $0.50.
        budgets_table.apply_delta(
            1,
            "team:acme/ops",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 0.50,
                "mode": "hard"
            })),
        );

        let mut rctx = test_ctx(10, Some("acme"), Some("ops"));
        rctx.insert_ext(AiRequestMeta::new(
            AiEndpointKind::ChatCompletions,
            "gpt-4o".to_owned(),
            false,
            Vec::new(),
        ));
        // Estimated reserve: 1000 output tokens at $1000/1M = $1.00 > $0.50 -> rejected pre-flight!
        let mut body = Bytes::from_static(
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        );
        match plugin.on_request_body_buffered(&mut rctx, &mut body) {
            HookResult::Ready(Flow::Respond(resp)) => {
                assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS)
            }
            _ => panic!("expected pre-flight 429 rejection when synced target mode is hard"),
        }
    }

    #[test]
    fn standalone_shunt_toml_budget_backward_compatibility() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let ctx = BuildContext::new("ai-gateway", state, touched);
        let cfg = PluginConfig::new(json!({
            "default_limit_usd": 10.0,
            "team_budgets": { "eng": { "limit_usd": 5.0 } },
            "org_budgets": { "acme": { "limit_usd": 20.0 } },
            "use_builtin_pricing": true,
            "pricing": {
                "custom-x": { "input_per_million_usd": 2.0, "output_per_million_usd": 4.0 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        let mut rctx = test_ctx(20, Some("acme"), Some("eng"));
        let mut body = Bytes::from_static(br#"{"model":"custom-x","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx, &mut body),
            HookResult::Ready(Flow::Continue)
        ));
        let st = rctx.get_ext::<AiBudgetState>().unwrap();
        assert!(st.targets.iter().any(|t| t.label == "team:eng"));
        assert!(st.targets.iter().any(|t| t.label == "org:acme"));
    }

    fn test_ctx_with_budget(
        id: u64,
        org: Option<&str>,
        team: Option<&str>,
        budget_usd: Option<f64>,
    ) -> RequestCtx {
        let mut ctx = test_ctx(id, org, team);
        if let Some(p) = ctx.get_ext_mut::<AiKeyPolicy>() {
            p.budget_usd = budget_usd;
        }
        ctx
    }

    #[test]
    fn scope_org_with_default_and_policy_limit_enforces_synced_org_budget_disable_and_delete() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let synced = Arc::new(SyncedTableRegistry::new());
        let clock = Arc::new(ManualClock::new());
        let ctx = BuildContext::new("ai-gateway", state, touched)
            .with_clock(clock)
            .with_synced_tables(Some(Arc::clone(&synced)));

        let cfg = PluginConfig::new(json!({
            "scope": "org",
            "default_limit_usd": 100.0,
            "sync_namespace": "ai.budgets",
            "pricing_sync_namespace": "ai.pricing",
            "mode": "hard",
            "reject_status": 402,
            "org_budgets": {
                "alpha": { "limit_usd": 1.5 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        let pricing_table = synced.get_or_create("ai.pricing");
        pricing_table.apply_delta(
            1,
            "test-model",
            SyncedDeltaOp::Upsert(json!({
                "input_per_million_usd": 1000.0,
                "output_per_million_usd": 1000.0
            })),
        );

        let budgets_table = synced.get_or_create("ai.budgets");
        budgets_table.apply_delta(
            1,
            "org:alpha",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": true
            })),
        );

        // 1. Even with default_limit_usd=100.0 and policy.budget_usd=50.0, synced org:alpha=$1.00 wins.
        let mut rctx1 = test_ctx_with_budget(1, Some("alpha"), Some("eng"), Some(50.0));
        let mut body1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx1, &mut body1),
            HookResult::Ready(Flow::Continue)
        ));
        let st1 = rctx1.get_ext::<AiBudgetState>().unwrap();
        assert_eq!(st1.primary_limit_nano, Some(usd_to_nano_usd(1.0)));
        assert_eq!(
            st1.targets
                .iter()
                .filter(|t| t.label == "org:alpha")
                .count(),
            1
        );
        record_usage_and_complete(plugin.as_ref(), &mut rctx1, "test-model", 1000, 1000);

        let mut rctx2 = test_ctx_with_budget(2, Some("alpha"), Some("eng"), Some(50.0));
        let mut body2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        match plugin.on_request_body_buffered(&mut rctx2, &mut body2) {
            HookResult::Ready(Flow::Respond(resp)) => {
                assert_eq!(resp.status, StatusCode::PAYMENT_REQUIRED);
                assert_eq!(
                    resp.headers
                        .get("x-shunt-budget-limit-usd")
                        .and_then(|v| v.to_str().ok()),
                    Some("1.000000")
                );
            }
            _ => panic!("expected 402 rejection on synced org:alpha=$1.00"),
        }

        // 2. `enabled: false` blocks fallback to static org_budgets.alpha, default_limit_usd, and policy.budget_usd.
        budgets_table.apply_delta(
            2,
            "org:alpha",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": false
            })),
        );
        let mut rctx3 = test_ctx_with_budget(3, Some("alpha"), Some("eng"), Some(50.0));
        let mut body3 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut rctx3, &mut body3),
            HookResult::Ready(Flow::Continue)
        ));
        assert!(rctx3.get_ext::<AiBudgetState>().is_none());

        // 3. `SyncedDeltaOp::Delete` reverts to static org_budgets.alpha ($1.50) with accumulated $2.00 preserved.
        budgets_table.apply_delta(3, "org:alpha", SyncedDeltaOp::Delete);
        let mut rctx4 = test_ctx_with_budget(4, Some("alpha"), Some("eng"), Some(50.0));
        let mut body4 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        match plugin.on_request_body_buffered(&mut rctx4, &mut body4) {
            HookResult::Ready(Flow::Respond(resp)) => {
                assert_eq!(resp.status, StatusCode::PAYMENT_REQUIRED);
                assert_eq!(
                    resp.headers
                        .get("x-shunt-budget-limit-usd")
                        .and_then(|v| v.to_str().ok()),
                    Some("1.500000")
                );
            }
            _ => panic!("expected 402 rejection after Delete restored org_budgets.alpha=$1.50"),
        }

        // 4. Unified ledger continuity for org without static `org_budgets`: fallback -> Upsert -> Delete.
        let cfg_fallback = PluginConfig::new(json!({
            "scope": "org",
            "default_limit_usd": 3.0,
            "sync_namespace": "ai.budgets",
            "pricing_sync_namespace": "ai.pricing",
            "mode": "hard",
            "reject_status": 402
        }));
        let plugin_fb = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg_fallback, &ctx)
            .unwrap();

        let mut fb1 = test_ctx(10, Some("beta"), None);
        let mut fb_body1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin_fb.on_request_body_buffered(&mut fb1, &mut fb_body1),
            HookResult::Ready(Flow::Continue)
        ));
        assert_eq!(
            fb1.get_ext::<AiBudgetState>().unwrap().primary_limit_nano,
            Some(usd_to_nano_usd(3.0))
        );
        record_usage_and_complete(plugin_fb.as_ref(), &mut fb1, "test-model", 1000, 1000);

        // Upsert org:beta=$5.00 sees the prior $2.00 fallback spend via unified `org_agg:beta` key.
        budgets_table.apply_delta(
            4,
            "org:beta",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 5.0,
                "mode": "hard",
                "enabled": true
            })),
        );
        let mut fb2 = test_ctx(11, Some("beta"), None);
        let mut fb_body2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin_fb.on_request_body_buffered(&mut fb2, &mut fb_body2),
            HookResult::Ready(Flow::Continue)
        ));
        let st_fb2 = fb2.get_ext::<AiBudgetState>().unwrap();
        assert_eq!(st_fb2.primary_limit_nano, Some(usd_to_nano_usd(5.0)));
        assert_eq!(st_fb2.primary_spent_nano, usd_to_nano_usd(2.0));
        record_usage_and_complete(plugin_fb.as_ref(), &mut fb2, "test-model", 1000, 1000);

        // Delete org:beta reverts cleanly to default_limit_usd ($3.00) with $4.00 spend preserved -> 402!
        budgets_table.apply_delta(5, "org:beta", SyncedDeltaOp::Delete);
        let mut fb3 = test_ctx(12, Some("beta"), None);
        let mut fb_body3 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        match plugin_fb.on_request_body_buffered(&mut fb3, &mut fb_body3) {
            HookResult::Ready(Flow::Respond(resp)) => {
                assert_eq!(resp.status, StatusCode::PAYMENT_REQUIRED);
                assert_eq!(
                    resp.headers
                        .get("x-shunt-budget-limit-usd")
                        .and_then(|v| v.to_str().ok()),
                    Some("3.000000")
                );
            }
            _ => panic!("expected 402 after Delete reverted org:beta to default_limit_usd=$3.00"),
        }
    }

    #[test]
    fn scope_team_with_default_limit_handles_scoped_unscoped_disable_and_delete() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let synced = Arc::new(SyncedTableRegistry::new());
        let clock = Arc::new(ManualClock::new());
        let ctx = BuildContext::new("ai-gateway", state, touched)
            .with_clock(clock)
            .with_synced_tables(Some(Arc::clone(&synced)));

        let cfg = PluginConfig::new(json!({
            "scope": "team",
            "default_limit_usd": 100.0,
            "sync_namespace": "ai.budgets",
            "pricing_sync_namespace": "ai.pricing",
            "mode": "hard",
            "reject_status": 402,
            "team_budgets": {
                "eng": { "limit_usd": 1.5 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        let pricing_table = synced.get_or_create("ai.pricing");
        pricing_table.apply_delta(
            1,
            "test-model",
            SyncedDeltaOp::Upsert(json!({
                "input_per_million_usd": 1000.0,
                "output_per_million_usd": 1000.0
            })),
        );

        let budgets_table = synced.get_or_create("ai.budgets");
        // 1. Scoped `team:alpha/eng` must NOT emit a fallback `team:eng` target alongside `team:alpha/eng`.
        budgets_table.apply_delta(
            1,
            "team:alpha/eng",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": true
            })),
        );

        let mut r1 = test_ctx_with_budget(1, Some("alpha"), Some("eng"), Some(50.0));
        let mut b1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r1, &mut b1),
            HookResult::Ready(Flow::Continue)
        ));
        let st1 = r1.get_ext::<AiBudgetState>().unwrap();
        assert_eq!(st1.primary_limit_nano, Some(usd_to_nano_usd(1.0)));
        assert!(st1.targets.iter().any(|t| t.label == "team:alpha/eng"));
        assert!(!st1.targets.iter().any(|t| t.label == "team:eng"));
        record_usage_and_complete(plugin.as_ref(), &mut r1, "test-model", 1000, 1000);

        let mut r2 = test_ctx_with_budget(2, Some("alpha"), Some("eng"), Some(50.0));
        let mut b2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r2, &mut b2),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));

        // 2. `enabled: false` on `team:alpha/eng` must NOT fall back to `team:eng` or static `team_budgets.eng`.
        budgets_table.apply_delta(
            2,
            "team:alpha/eng",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": false
            })),
        );
        let mut r3 = test_ctx_with_budget(3, Some("alpha"), Some("eng"), Some(50.0));
        let mut b3 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r3, &mut b3),
            HookResult::Ready(Flow::Continue)
        ));
        assert!(r3.get_ext::<AiBudgetState>().is_none());

        // 3. Delete `team:alpha/eng` and upsert unscoped `team:eng` ($1.00): not shadowed by default_limit_usd.
        budgets_table.apply_delta(3, "team:alpha/eng", SyncedDeltaOp::Delete);
        budgets_table.apply_delta(
            4,
            "team:eng",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": true
            })),
        );
        let mut r4 = test_ctx_with_budget(4, Some("alpha"), Some("eng"), Some(50.0));
        let mut b4 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r4, &mut b4),
            HookResult::Ready(Flow::Continue)
        ));
        assert_eq!(
            r4.get_ext::<AiBudgetState>().unwrap().primary_limit_nano,
            Some(usd_to_nano_usd(1.0))
        );
        record_usage_and_complete(plugin.as_ref(), &mut r4, "test-model", 1000, 1000);

        let mut r5 = test_ctx_with_budget(5, None, Some("eng"), Some(50.0));
        let mut b5 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r5, &mut b5),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));

        // 4. `enabled: false` on `team:eng` disables static `team_budgets.eng` + `default_limit_usd`.
        budgets_table.apply_delta(
            5,
            "team:eng",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": false
            })),
        );
        let mut r6 = test_ctx_with_budget(6, None, Some("eng"), Some(50.0));
        let mut b6 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r6, &mut b6),
            HookResult::Ready(Flow::Continue)
        ));
        assert!(r6.get_ext::<AiBudgetState>().is_none());

        // 5. `SyncedDeltaOp::Delete` on `team:eng` reverts to static `team_budgets.eng` ($1.50) with $2.00 spend.
        budgets_table.apply_delta(6, "team:eng", SyncedDeltaOp::Delete);
        let mut r7 = test_ctx_with_budget(7, None, Some("eng"), Some(50.0));
        let mut b7 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r7, &mut b7),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));
    }

    #[test]
    fn scope_org_with_missing_org_falls_back_to_team_without_shadowing() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let synced = Arc::new(SyncedTableRegistry::new());
        let clock = Arc::new(ManualClock::new());
        let ctx = BuildContext::new("ai-gateway", state, touched)
            .with_clock(clock)
            .with_synced_tables(Some(Arc::clone(&synced)));

        let cfg = PluginConfig::new(json!({
            "scope": "org",
            "default_limit_usd": 100.0,
            "sync_namespace": "ai.budgets",
            "pricing_sync_namespace": "ai.pricing",
            "mode": "hard",
            "reject_status": 402,
            "team_budgets": {
                "eng": { "limit_usd": 1.5 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        synced.get_or_create("ai.pricing").apply_delta(
            1,
            "test-model",
            SyncedDeltaOp::Upsert(json!({
                "input_per_million_usd": 1000.0,
                "output_per_million_usd": 1000.0
            })),
        );
        let budgets_table = synced.get_or_create("ai.budgets");
        budgets_table.apply_delta(
            1,
            "team:eng",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": true
            })),
        );

        let mut r1 = test_ctx(1, None, Some("eng"));
        let mut b1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r1, &mut b1),
            HookResult::Ready(Flow::Continue)
        ));
        let st1 = r1.get_ext::<AiBudgetState>().unwrap();
        assert_eq!(st1.targets.len(), 1);
        assert_eq!(st1.targets[0].label, "team:eng");
        assert_eq!(st1.primary_limit_nano, Some(usd_to_nano_usd(1.0)));
        record_usage_and_complete(plugin.as_ref(), &mut r1, "test-model", 1000, 1000);

        let mut r2 = test_ctx(2, None, Some("eng"));
        let mut b2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r2, &mut b2),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));

        budgets_table.apply_delta(
            2,
            "team:eng",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 1.0,
                "mode": "hard",
                "enabled": false
            })),
        );
        let mut r3 = test_ctx(3, None, Some("eng"));
        let mut b3 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r3, &mut b3),
            HookResult::Ready(Flow::Continue)
        ));
        assert!(r3.get_ext::<AiBudgetState>().is_none());

        budgets_table.apply_delta(3, "team:eng", SyncedDeltaOp::Delete);
        let mut r4 = test_ctx(4, None, Some("eng"));
        let mut b4 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r4, &mut b4),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));
    }

    #[test]
    fn scope_end_user_prefers_end_user_budget_usd_over_default_and_policy_limits() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let clock = Arc::new(ManualClock::new());
        let ctx = BuildContext::new("ai-gateway", state, touched).with_clock(clock);

        let cfg = PluginConfig::new(json!({
            "scope": "end_user",
            "default_limit_usd": 100.0,
            "end_user_budget_usd": 1.0,
            "end_user_budget_window": "hourly",
            "mode": "hard",
            "reject_status": 402,
            "pricing": {
                "test-model": { "input_per_million_usd": 1000.0, "output_per_million_usd": 1000.0 }
            }
        }));
        let plugin = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg, &ctx)
            .unwrap();

        let mut r1 = test_ctx_with_budget(1, None, None, Some(50.0));
        r1.insert_ext(AiEndUser("alice".to_owned()));
        let mut b1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r1, &mut b1),
            HookResult::Ready(Flow::Continue)
        ));
        let st1 = r1.get_ext::<AiBudgetState>().unwrap();
        assert_eq!(st1.targets.len(), 1);
        assert_eq!(st1.targets[0].label, "user:alice");
        assert_eq!(st1.targets[0].hard_limit_nano, usd_to_nano_usd(1.0));
        assert_eq!(st1.targets[0].window, Duration::from_secs(3600));
        record_usage_and_complete(plugin.as_ref(), &mut r1, "test-model", 1000, 1000);

        let mut r2 = test_ctx_with_budget(2, None, None, Some(50.0));
        r2.insert_ext(AiEndUser("alice".to_owned()));
        let mut b2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin.on_request_body_buffered(&mut r2, &mut b2),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));

        // Without `end_user_budget_usd`, `scope = "end_user"` falls back to `default_limit_usd` / `policy.budget_usd`.
        let cfg_fb = PluginConfig::new(json!({
            "scope": "end_user",
            "default_limit_usd": 1.0,
            "mode": "hard",
            "reject_status": 402,
            "pricing": {
                "test-model": { "input_per_million_usd": 1000.0, "output_per_million_usd": 1000.0 }
            }
        }));
        let plugin_fb = AiBudgetFactory::new(Arc::new(AiMetrics::default()))
            .build(&cfg_fb, &ctx)
            .unwrap();

        let mut fb1 = test_ctx(3, None, None);
        fb1.insert_ext(AiEndUser("bob".to_owned()));
        let mut fb_b1 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin_fb.on_request_body_buffered(&mut fb1, &mut fb_b1),
            HookResult::Ready(Flow::Continue)
        ));
        assert_eq!(
            fb1.get_ext::<AiBudgetState>().unwrap().primary_limit_nano,
            Some(usd_to_nano_usd(1.0))
        );
        record_usage_and_complete(plugin_fb.as_ref(), &mut fb1, "test-model", 1000, 1000);

        let mut fb2 = test_ctx(4, None, None);
        fb2.insert_ext(AiEndUser("bob".to_owned()));
        let mut fb_b2 = Bytes::from_static(br#"{"model":"test-model","messages":[]}"#);
        assert!(matches!(
            plugin_fb.on_request_body_buffered(&mut fb2, &mut fb_b2),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));
    }

    #[test]
    fn synced_namespace_shares_spend_ledger_across_distinct_routes() {
        let state = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let synced = Arc::new(SyncedTableRegistry::new());
        let clock = Arc::new(ManualClock::new());
        let factory = AiBudgetFactory::new(Arc::new(AiMetrics::default()));

        let ctx_chat = BuildContext::new("route:ai_chat", Arc::clone(&state), Arc::clone(&touched))
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
            .with_synced_tables(Some(Arc::clone(&synced)));
        let ctx_resp = BuildContext::new("route:ai_responses", state, touched)
            .with_clock(clock)
            .with_synced_tables(Some(Arc::clone(&synced)));

        let plugin_chat = factory
            .build(
                &PluginConfig::new(json!({
                    "sync_namespace": "ai.budgets",
                    "pricing_sync_namespace": "ai.pricing",
                    "scope": "virtual_key",
                    "mode": "hard",
                })),
                &ctx_chat,
            )
            .unwrap();
        let plugin_resp = factory
            .build(
                &PluginConfig::new(json!({
                    "sync_namespace": "ai.budgets",
                    "pricing_sync_namespace": "ai.pricing",
                    "scope": "virtual_key",
                    "mode": "hard",
                    "reject_status": 402,
                })),
                &ctx_resp,
            )
            .unwrap();

        synced.get_or_create("ai.pricing").apply_delta(
            1,
            "gpt-4o-mini",
            SyncedDeltaOp::Upsert(json!({
                "input_per_million_usd": 10.0,
                "output_per_million_usd": 0.0
            })),
        );
        synced.get_or_create("ai.budgets").apply_delta(
            1,
            "team:acme/search",
            SyncedDeltaOp::Upsert(json!({
                "limit_usd": 0.01,
                "window": "daily",
                "mode": "hard",
                "enabled": true
            })),
        );

        let mut r1 = test_ctx_with_budget(1, Some("acme"), Some("search"), Some(1.0));
        let mut b1 = Bytes::from_static(br#"{"model":"gpt-4o-mini","messages":[]}"#);
        assert!(matches!(
            plugin_chat.on_request_body_buffered(&mut r1, &mut b1),
            HookResult::Ready(Flow::Continue)
        ));
        record_usage_and_complete(plugin_chat.as_ref(), &mut r1, "gpt-4o-mini", 1000, 0);

        let mut r2 = test_ctx_with_budget(2, Some("acme"), Some("search"), Some(1.0));
        let mut b2 = Bytes::from_static(br#"{"model":"gpt-4o-mini","input":"hi"}"#);
        assert!(matches!(
            plugin_resp.on_request_body_buffered(&mut r2, &mut b2),
            HookResult::Ready(Flow::Respond(resp)) if resp.status == StatusCode::PAYMENT_REQUIRED
        ));
    }
}
