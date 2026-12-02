use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use shunt_ai::{
    ModelLimitOverride, ModelPricing, PricingCatalog, SyncedBudgetPayload, TargetSpec,
    parse_external_pricing_json, wildcard_match,
};
use sqlx::Row;

use crate::crypto::{compute_etag, generate_secret_token, new_id, validate_slug};
use crate::db::{ConsoleStore, check_if_match, now_rfc3339, on_db, on_tx};
use crate::error::ConsoleError;
use crate::models::{
    AiBudgetMutationResult, AiBudgetRecord, AiPricingMutationResult, AiPricingOverride,
    AiUsageEventInput, AiUsageEventRecord, AiVirtualKey, AuditActor, CatalogPricingEntry,
    ConvergenceStatus, CreateVirtualKeyInput, CreatedVirtualKey, FinopsBreakdownRow, FinopsFilter,
    FinopsSummary, FinopsTimeseriesBucket, ImportPricingResult, NodeStatus, PricingCatalogResponse,
    RevokeVirtualKeyResult, RotateVirtualKeyResult, Team, UpdateVirtualKeyInput,
    UpsertAiBudgetInput,
};

const BUILTIN_PRICING_PATTERNS: &[&str] = &[
    "gpt-4o",
    "gpt-4o-*",
    "gpt-4o-mini",
    "gpt-4o-mini-*",
    "gpt-4.1",
    "gpt-4.1-mini",
    "gpt-4.1-nano",
    "o3-mini",
    "o3-mini-*",
    "text-embedding-3-small",
    "text-embedding-3-large",
    "claude-sonnet-4*",
    "claude-opus-4*",
    "claude-3-7-sonnet*",
    "claude-3-5-sonnet*",
    "claude-3-5-haiku*",
    "anthropic.claude-3-5-sonnet*",
    "anthropic.claude-3-5-haiku*",
    "gemini-2.5-pro*",
    "gemini-2.5-flash*",
    "gemini-2.0-flash*",
    "text-embedding-004",
    "deepseek-chat",
    "deepseek-reasoner",
];

struct VirtualKeyRow {
    id: String,
    org_id: String,
    cluster_id: Option<String>,
    team_id: Option<String>,
    owner_user_id: Option<String>,
    name: String,
    key_prefix: String,
    current_key_hash: String,
    previous_key_hash: Option<String>,
    previous_key_expires_at: Option<String>,
    enabled: bool,
    expires_at: Option<String>,
    allowed_models_json: String,
    allowed_providers_json: String,
    provider_overrides_json: String,
    rpm: Option<u64>,
    tpm: Option<u64>,
    max_parallel_requests: Option<u64>,
    budget_usd: Option<f64>,
    budget_soft_limit_usd: Option<f64>,
    budget_window: Option<String>,
    model_limits_json: String,
    metadata_json: String,
    revoked_at: Option<String>,
    etag: String,
    created_by: String,
    created_at: String,
    updated_at: String,
}

impl VirtualKeyRow {
    fn from_row<R: Row>(r: R) -> Self
    where
        for<'a> &'a str: sqlx::ColumnIndex<R>,
        for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
        for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
        for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
        for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
        for<'a> Option<f64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    {
        Self {
            id: r.get("id"),
            org_id: r.get("org_id"),
            cluster_id: r.get("cluster_id"),
            team_id: r.get("team_id"),
            owner_user_id: r.get("owner_user_id"),
            name: r.get("name"),
            key_prefix: r.get("key_prefix"),
            current_key_hash: r.get("current_key_hash"),
            previous_key_hash: r.get("previous_key_hash"),
            previous_key_expires_at: r.get("previous_key_expires_at"),
            enabled: r.get::<i64, _>("enabled") != 0,
            expires_at: r.get("expires_at"),
            allowed_models_json: r.get("allowed_models_json"),
            allowed_providers_json: r.get("allowed_providers_json"),
            provider_overrides_json: r.get("provider_overrides_json"),
            rpm: r.get::<Option<i64>, _>("rpm").map(|v| v.max(0) as u64),
            tpm: r.get::<Option<i64>, _>("tpm").map(|v| v.max(0) as u64),
            max_parallel_requests: r
                .get::<Option<i64>, _>("max_parallel_requests")
                .map(|v| v.max(0) as u64),
            budget_usd: r.get("budget_usd"),
            budget_soft_limit_usd: r.get("budget_soft_limit_usd"),
            budget_window: r.get("budget_window"),
            model_limits_json: r.get("model_limits_json"),
            metadata_json: r.get("metadata_json"),
            revoked_at: r.get("revoked_at"),
            etag: r.get("etag"),
            created_by: r.get("created_by"),
            created_at: r.get("created_at"),
            updated_at: r.get("updated_at"),
        }
    }

    fn has_active_grace(&self, now: DateTime<Utc>) -> bool {
        let Some(_) = self.previous_key_hash else {
            return false;
        };
        let Some(ref exp) = self.previous_key_expires_at else {
            return false;
        };
        DateTime::parse_from_rfc3339(exp)
            .map(|dt| dt.with_timezone(&Utc) > now)
            .unwrap_or(false)
    }

    fn to_public(&self, team_slug: Option<String>, now: DateTime<Utc>) -> AiVirtualKey {
        let in_grace = self.revoked_at.is_none() && self.has_active_grace(now);
        AiVirtualKey {
            id: self.id.clone(),
            org_id: self.org_id.clone(),
            cluster_id: self.cluster_id.clone(),
            team_id: self.team_id.clone(),
            team_slug,
            owner_user_id: self.owner_user_id.clone(),
            name: self.name.clone(),
            key_prefix: self.key_prefix.clone(),
            enabled: self.enabled,
            expires_at: self.expires_at.clone(),
            in_grace_rotation: in_grace,
            grace_expires_at: if in_grace {
                self.previous_key_expires_at.clone()
            } else {
                None
            },
            allowed_models: serde_json::from_str(&self.allowed_models_json).unwrap_or_default(),
            allowed_providers: serde_json::from_str(&self.allowed_providers_json)
                .unwrap_or_default(),
            provider_overrides: serde_json::from_str(&self.provider_overrides_json)
                .unwrap_or_default(),
            rpm: self.rpm,
            tpm: self.tpm,
            max_parallel_requests: self.max_parallel_requests,
            budget_usd: self.budget_usd,
            budget_soft_limit_usd: self.budget_soft_limit_usd,
            budget_window: self
                .budget_window
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            model_limits: serde_json::from_str(&self.model_limits_json).unwrap_or_default(),
            metadata: serde_json::from_str(&self.metadata_json).unwrap_or_default(),
            revoked_at: self.revoked_at.clone(),
            etag: self.etag.clone(),
            created_by: self.created_by.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }

    fn to_synced_payload(
        &self,
        org_slug: &str,
        team_slug: Option<&str>,
        now: DateTime<Utc>,
    ) -> Value {
        let mut hashes = vec![self.current_key_hash.clone()];
        if self.has_active_grace(now)
            && let Some(ref prev) = self.previous_key_hash
        {
            hashes.push(prev.clone());
        }
        let allowed_models: Vec<String> =
            serde_json::from_str(&self.allowed_models_json).unwrap_or_default();
        let allowed_providers: Vec<String> =
            serde_json::from_str(&self.allowed_providers_json).unwrap_or_default();
        let provider_overrides: BTreeMap<String, Vec<Value>> =
            serde_json::from_str(&self.provider_overrides_json).unwrap_or_default();
        let model_limits: BTreeMap<String, Value> =
            serde_json::from_str(&self.model_limits_json).unwrap_or_default();
        let metadata: BTreeMap<String, String> =
            serde_json::from_str(&self.metadata_json).unwrap_or_default();
        let budget_window: Option<Value> = self
            .budget_window
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());

        json!({
            "id": self.id,
            "key_hashes": hashes,
            "org": org_slug,
            "team": team_slug,
            "enabled": self.enabled && self.revoked_at.is_none(),
            "expires_at": self.expires_at,
            "allowed_models": allowed_models,
            "allowed_providers": allowed_providers,
            "provider_overrides": provider_overrides,
            "rpm": self.rpm,
            "tpm": self.tpm,
            "max_parallel_requests": self.max_parallel_requests,
            "budget_usd": self.budget_usd,
            "budget_soft_limit_usd": self.budget_soft_limit_usd,
            "budget_window": budget_window,
            "model_limits": model_limits,
            "metadata": metadata,
        })
    }
}

/// Checks whether a candidate model or provider pattern is covered by an allowlist.
pub fn is_pattern_covered(candidate: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let cand = candidate.trim();
    if cand.is_empty() {
        return false;
    }
    for allowed in allowlist {
        let a = allowed.trim();
        if a == "*" || a == cand {
            return true;
        }
        if !cand.contains('*') && wildcard_match(a, cand) {
            return true;
        }
        if let Some(prefix) = a.strip_suffix('*')
            && !prefix.contains('*')
            && cand.starts_with(prefix)
            && !cand[prefix.len()..].contains('*')
        {
            return true;
        }
    }
    false
}

/// Enforces team-level budget and model/provider allowlist ceilings on self-service `Developer` keys.
pub fn enforce_team_key_ceilings(
    team: &Team,
    budget_usd: Option<f64>,
    allowed_models: &[String],
    allowed_providers: &[String],
) -> Result<(), ConsoleError> {
    if let Some(max_key) = team.max_key_budget_usd {
        match budget_usd {
            Some(b) if b <= max_key => {}
            Some(b) => {
                return Err(ConsoleError::Forbidden(format!(
                    "key budget_usd ({b}) exceeds team `{}` max_key_budget_usd ({max_key})",
                    team.slug
                )));
            }
            None => {
                return Err(ConsoleError::Forbidden(format!(
                    "team `{}` requires an explicit budget_usd <= {max_key} (max_key_budget_usd)",
                    team.slug
                )));
            }
        }
    }
    if let Some(team_cap) = team.budget_usd {
        match budget_usd {
            Some(b) if b <= team_cap => {}
            Some(b) => {
                return Err(ConsoleError::Forbidden(format!(
                    "key budget_usd ({b}) exceeds team `{}` budget_usd ({team_cap})",
                    team.slug
                )));
            }
            None => {
                return Err(ConsoleError::Forbidden(format!(
                    "team `{}` requires an explicit budget_usd <= {team_cap} (team budget_usd)",
                    team.slug
                )));
            }
        }
    }
    if !team.allowed_models.is_empty() {
        if allowed_models.is_empty() {
            return Err(ConsoleError::Forbidden(format!(
                "team `{}` restricts allowed_models; key must specify a subset of {:?}",
                team.slug, team.allowed_models
            )));
        }
        for m in allowed_models {
            if !is_pattern_covered(m, &team.allowed_models) {
                return Err(ConsoleError::Forbidden(format!(
                    "model `{m}` is outside team `{}` allowed_models ({:?})",
                    team.slug, team.allowed_models
                )));
            }
        }
    }
    if !team.allowed_providers.is_empty() {
        if allowed_providers.is_empty() {
            return Err(ConsoleError::Forbidden(format!(
                "team `{}` restricts allowed_providers; key must specify a subset of {:?}",
                team.slug, team.allowed_providers
            )));
        }
        for prov in allowed_providers {
            if !is_pattern_covered(prov, &team.allowed_providers) {
                return Err(ConsoleError::Forbidden(format!(
                    "provider `{prov}` is outside team `{}` allowed_providers ({:?})",
                    team.slug, team.allowed_providers
                )));
            }
        }
    }
    Ok(())
}

fn parse_budget_window_value(v: Option<&Value>) -> Result<Option<Value>, ConsoleError> {
    let Some(val) = v else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        return match trimmed {
            "" => Ok(None),
            "hourly" | "daily" | "monthly" => Ok(Some(Value::String(trimmed.to_owned()))),
            other => Err(ConsoleError::BadRequest(format!(
                "unsupported budget_window `{other}`; expected `hourly`, `daily`, `monthly`, or `{{\"seconds\": N}}`"
            ))),
        };
    }
    if let Some(obj) = val.as_object()
        && obj.len() == 1
        && let Some(secs) = obj.get("seconds").and_then(Value::as_u64)
        && secs > 0
    {
        return Ok(Some(json!({ "seconds": secs })));
    }
    Err(ConsoleError::BadRequest(
        "invalid budget_window; expected `hourly`, `daily`, `monthly`, or `{\"seconds\": N}`"
            .to_owned(),
    ))
}

fn parse_expires_at_value(v: Option<&Value>) -> Result<Option<String>, ConsoleError> {
    let Some(val) = v else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(secs) = val.as_u64() {
        let dt = DateTime::from_timestamp(secs as i64, 0).ok_or_else(|| {
            ConsoleError::BadRequest(format!("invalid unix timestamp for expires_at: {secs}"))
        })?;
        return Ok(Some(dt.to_rfc3339()));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let dt = DateTime::parse_from_rfc3339(trimmed).map_err(|e| {
            ConsoleError::BadRequest(format!("invalid RFC 3339 expires_at `{trimmed}`: {e}"))
        })?;
        return Ok(Some(dt.with_timezone(&Utc).to_rfc3339()));
    }
    Err(ConsoleError::BadRequest(
        "expires_at must be an RFC 3339 timestamp string or Unix epoch seconds".to_owned(),
    ))
}

fn validate_non_zero_limit(name: &str, v: Option<u64>) -> Result<(), ConsoleError> {
    if v == Some(0) {
        return Err(ConsoleError::BadRequest(format!(
            "`{name}` must be >= 1 when provided (0 is not allowed)"
        )));
    }
    Ok(())
}

fn validate_non_neg_finite(name: &str, v: Option<f64>) -> Result<(), ConsoleError> {
    if let Some(val) = v
        && (!val.is_finite() || val < 0.0)
    {
        return Err(ConsoleError::BadRequest(format!(
            "`{name}` must be a non-negative finite number"
        )));
    }
    Ok(())
}

fn validate_provider_overrides(
    overrides: &BTreeMap<String, Vec<Value>>,
) -> Result<(), ConsoleError> {
    for (pat, specs) in overrides {
        if pat.trim().is_empty() {
            return Err(ConsoleError::BadRequest(
                "provider_overrides model pattern cannot be empty".to_owned(),
            ));
        }
        for spec in specs {
            serde_json::from_value::<TargetSpec>(spec.clone()).map_err(|e| {
                ConsoleError::BadRequest(format!(
                    "invalid provider_overrides target for `{pat}`: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

fn validate_model_limits(limits: &BTreeMap<String, Value>) -> Result<(), ConsoleError> {
    for (pat, val) in limits {
        if pat.trim().is_empty() {
            return Err(ConsoleError::BadRequest(
                "model_limits pattern cannot be empty".to_owned(),
            ));
        }
        let parsed: ModelLimitOverride = serde_json::from_value(val.clone()).map_err(|e| {
            ConsoleError::BadRequest(format!("invalid model_limits entry for `{pat}`: {e}"))
        })?;
        validate_non_zero_limit("model_limits.rpm", parsed.rpm)?;
        validate_non_zero_limit("model_limits.tpm", parsed.tpm)?;
        validate_non_zero_limit(
            "model_limits.max_parallel_requests",
            parsed.max_parallel_requests,
        )?;
        validate_non_neg_finite("model_limits.budget_usd", parsed.budget_usd)?;
        validate_non_neg_finite(
            "model_limits.budget_soft_limit_usd",
            parsed.budget_soft_limit_usd,
        )?;
    }
    Ok(())
}

impl ConsoleStore {
    pub async fn get_org_by_id(
        &self,
        org_id: &str,
    ) -> Result<crate::models::Organization, ConsoleError> {
        let item = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, slug, name, etag, created_at, updated_at FROM organizations WHERE id = $1",
            )
            .bind(org_id)
            .fetch_optional(p)
            .await?
            .map(|r| crate::models::Organization {
                id: r.get("id"),
                slug: r.get("slug"),
                name: r.get("name"),
                etag: r.get("etag"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
        });
        item.ok_or_else(|| ConsoleError::NotFound(format!("organization `{org_id}` not found")))
    }

    pub async fn compute_namespace_convergence(
        &self,
        cluster_id: &str,
        namespace: &str,
        target_seq: u64,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let nodes = self.list_cluster_nodes(cluster_id).await?;
        let online: Vec<_> = nodes
            .iter()
            .filter(|n| n.status != NodeStatus::Offline)
            .collect();
        let converged = online
            .iter()
            .filter(|n| n.synced_seqs.get(namespace).copied().unwrap_or(0) >= target_seq)
            .count();
        Ok(ConvergenceStatus {
            converged_nodes: converged,
            total_online_nodes: online.len(),
            target_seq,
        })
    }

    async fn resolve_vk_target_clusters(
        &self,
        org_id: &str,
        cluster_id: Option<&str>,
    ) -> Result<Vec<String>, ConsoleError> {
        if let Some(cid) = cluster_id {
            return Ok(vec![cid.to_owned()]);
        }
        let clusters = self.list_clusters(Some(org_id)).await?;
        Ok(clusters.into_iter().map(|c| c.id).collect())
    }

    async fn sync_vk_to_clusters(
        &self,
        org_id: &str,
        org_slug: &str,
        team_slug: Option<&str>,
        row: &VirtualKeyRow,
        actor: &AuditActor,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let clusters = self
            .resolve_vk_target_clusters(org_id, row.cluster_id.as_deref())
            .await?;
        if clusters.is_empty() {
            return Ok(ConvergenceStatus::default());
        }
        let now = Utc::now();
        let payload = row.to_synced_payload(org_slug, team_slug, now);
        let mut converged_total = 0usize;
        let mut online_total = 0usize;
        let mut max_seq = 0u64;
        for cid in clusters {
            let ev = self
                .upsert_synced_state(&cid, "ai.virtual_keys", &row.id, payload.clone(), actor)
                .await?;
            let conv = self
                .compute_namespace_convergence(&cid, "ai.virtual_keys", ev.seq)
                .await?;
            converged_total += conv.converged_nodes;
            online_total += conv.total_online_nodes;
            max_seq = max_seq.max(conv.target_seq);
        }
        Ok(ConvergenceStatus {
            converged_nodes: converged_total,
            total_online_nodes: online_total,
            target_seq: max_seq,
        })
    }

    async fn delete_vk_from_clusters(
        &self,
        org_id: &str,
        cluster_id: Option<&str>,
        key_id: &str,
        actor: &AuditActor,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let clusters = self.resolve_vk_target_clusters(org_id, cluster_id).await?;
        if clusters.is_empty() {
            return Ok(ConvergenceStatus::default());
        }
        let mut converged_total = 0usize;
        let mut online_total = 0usize;
        let mut max_seq = 0u64;
        for cid in clusters {
            let ev = self
                .delete_synced_state(&cid, "ai.virtual_keys", key_id, actor)
                .await?;
            let conv = self
                .compute_namespace_convergence(&cid, "ai.virtual_keys", ev.seq)
                .await?;
            converged_total += conv.converged_nodes;
            online_total += conv.total_online_nodes;
            max_seq = max_seq.max(conv.target_seq);
        }
        Ok(ConvergenceStatus {
            converged_nodes: converged_total,
            total_online_nodes: online_total,
            target_seq: max_seq,
        })
    }

    async fn load_vk_row(&self, org_id: &str, key_id: &str) -> Result<VirtualKeyRow, ConsoleError> {
        let row = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, team_id, owner_user_id, name, key_prefix,
                        current_key_hash, previous_key_hash, previous_key_expires_at,
                        enabled, expires_at, allowed_models_json, allowed_providers_json,
                        provider_overrides_json, rpm, tpm, max_parallel_requests,
                        budget_usd, budget_soft_limit_usd, budget_window, model_limits_json,
                        metadata_json, revoked_at, etag, created_by, created_at, updated_at
                 FROM ai_virtual_keys WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(key_id)
            .fetch_optional(p)
            .await?
            .map(VirtualKeyRow::from_row)
        });
        row.ok_or_else(|| ConsoleError::NotFound(format!("virtual key `{key_id}` not found")))
    }

    async fn resolve_team_slug_map(
        &self,
        org_id: &str,
    ) -> Result<HashMap<String, String>, ConsoleError> {
        let pairs: Vec<(String, String)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query("SELECT id, slug FROM teams WHERE org_id = $1")
                .bind(org_id)
                .fetch_all(p)
                .await?;
            rows.into_iter()
                .map(|r| (r.get("id"), r.get("slug")))
                .collect()
        });
        Ok(pairs.into_iter().collect())
    }

    pub async fn list_virtual_keys(
        &self,
        org_id: &str,
        team_id_filter: Option<&str>,
        owner_filter: Option<&str>,
    ) -> Result<Vec<AiVirtualKey>, ConsoleError> {
        let team_slugs = self.resolve_team_slug_map(org_id).await?;
        let rows: Vec<VirtualKeyRow> = on_db!(&self.pool, |p| {
            let rs = sqlx::query(
                "SELECT id, org_id, cluster_id, team_id, owner_user_id, name, key_prefix,
                        current_key_hash, previous_key_hash, previous_key_expires_at,
                        enabled, expires_at, allowed_models_json, allowed_providers_json,
                        provider_overrides_json, rpm, tpm, max_parallel_requests,
                        budget_usd, budget_soft_limit_usd, budget_window, model_limits_json,
                        metadata_json, revoked_at, etag, created_by, created_at, updated_at
                 FROM ai_virtual_keys WHERE org_id = $1 ORDER BY created_at DESC",
            )
            .bind(org_id)
            .fetch_all(p)
            .await?;
            rs.into_iter().map(VirtualKeyRow::from_row).collect()
        });
        let now = Utc::now();
        Ok(rows
            .into_iter()
            .filter(|r| {
                if let Some(tid) = team_id_filter
                    && r.team_id.as_deref() != Some(tid)
                {
                    return false;
                }
                if let Some(oid) = owner_filter
                    && r.owner_user_id.as_deref() != Some(oid)
                {
                    return false;
                }
                true
            })
            .map(|r| {
                let ts = r
                    .team_id
                    .as_deref()
                    .and_then(|id| team_slugs.get(id).cloned());
                r.to_public(ts, now)
            })
            .collect())
    }

    pub async fn get_virtual_key(
        &self,
        org_id: &str,
        key_id: &str,
    ) -> Result<AiVirtualKey, ConsoleError> {
        let row = self.load_vk_row(org_id, key_id).await?;
        let team_slug = if let Some(ref tid) = row.team_id {
            self.get_team_by_id(tid).await.ok().map(|t| t.slug)
        } else {
            None
        };
        Ok(row.to_public(team_slug, Utc::now()))
    }

    pub async fn list_user_virtual_key_ids(
        &self,
        org_id: &str,
        user_id: &str,
    ) -> Result<Vec<String>, ConsoleError> {
        let ids: Vec<String> = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT id FROM ai_virtual_keys WHERE org_id = $1 AND owner_user_id = $2",
            )
            .bind(org_id)
            .bind(user_id)
            .fetch_all(p)
            .await?
        });
        Ok(ids)
    }

    pub async fn create_virtual_key(
        &self,
        org_id: &str,
        input: CreateVirtualKeyInput,
        actor: &AuditActor,
    ) -> Result<CreatedVirtualKey, ConsoleError> {
        let org = self.get_org_by_id(org_id).await?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(ConsoleError::BadRequest(
                "virtual key `name` is required".to_owned(),
            ));
        }
        validate_non_zero_limit("rpm", input.rpm)?;
        validate_non_zero_limit("tpm", input.tpm)?;
        validate_non_zero_limit("max_parallel_requests", input.max_parallel_requests)?;
        validate_non_neg_finite("budget_usd", input.budget_usd)?;
        validate_non_neg_finite("budget_soft_limit_usd", input.budget_soft_limit_usd)?;
        validate_provider_overrides(&input.provider_overrides)?;
        validate_model_limits(&input.model_limits)?;
        let budget_window = parse_budget_window_value(input.budget_window.as_ref())?;
        let expires_at = parse_expires_at_value(input.expires_at.as_ref())?;

        let cluster_id = match input
            .cluster
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(c_ref) => {
                let c = match self.get_cluster_by_id(c_ref).await {
                    Ok(c) => c,
                    Err(_) => self.get_cluster_by_slug(c_ref).await?,
                };
                if c.org_id != org_id {
                    return Err(ConsoleError::Forbidden(
                        "cluster does not belong to organization".to_owned(),
                    ));
                }
                Some(c.id)
            }
            None => None,
        };

        fn clean_opt(s: Option<&str>) -> Option<&str> {
            s.map(str::trim).filter(|v| !v.is_empty())
        }
        let owner_user_id = clean_opt(input.owner_user_id.as_deref()).map(ToOwned::to_owned);
        if let Some(ref uid) = owner_user_id {
            let user_exists: Option<String> = on_db!(&self.pool, |p| {
                sqlx::query_scalar("SELECT id FROM users WHERE id = $1 LIMIT 1")
                    .bind(uid)
                    .fetch_optional(p)
                    .await?
            });
            if user_exists.is_none() {
                return Err(ConsoleError::BadRequest(format!(
                    "owner_user_id `{uid}` does not exist"
                )));
            }
            let in_org: Option<String> = on_db!(&self.pool, |p| {
                sqlx::query_scalar(
                    "SELECT user_id FROM role_bindings
                     WHERE user_id = $1 AND (org_id = $2 OR org_id IS NULL)
                     LIMIT 1",
                )
                .bind(uid)
                .bind(org_id)
                .fetch_optional(p)
                .await?
            });
            if in_org.is_none() {
                return Err(ConsoleError::BadRequest(format!(
                    "owner_user_id `{uid}` does not belong to organization"
                )));
            }
        }

        let tid_clean = clean_opt(input.team_id.as_deref());
        let tslug_clean = clean_opt(input.team.as_deref());
        let team_opt = match (tid_clean, tslug_clean) {
            (None, None) => None,
            (Some(t_ref), None) | (None, Some(t_ref)) => {
                let t = match self.get_team_by_id(t_ref).await {
                    Ok(t) if t.org_id == org_id => t,
                    _ => self.get_team_by_slug(org_id, t_ref).await?,
                };
                Some(t)
            }
            (Some(id_ref), Some(slug_ref)) => {
                let t_by_id = match self.get_team_by_id(id_ref).await {
                    Ok(t) if t.org_id == org_id => t,
                    _ => self.get_team_by_slug(org_id, id_ref).await?,
                };
                let t_by_slug = match self.get_team_by_id(slug_ref).await {
                    Ok(t) if t.org_id == org_id => t,
                    _ => self.get_team_by_slug(org_id, slug_ref).await?,
                };
                if t_by_id.id != t_by_slug.id {
                    return Err(ConsoleError::BadRequest(
                        "conflicting `team_id` and `team` parameters".to_owned(),
                    ));
                }
                Some(t_by_id)
            }
        };

        let (plaintext_key, current_key_hash, key_prefix) = generate_secret_token("sk-shunt-")?;
        let id = match input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(custom_id) => {
                validate_slug(custom_id, "virtual_key")?;
                let exists: Option<String> = on_db!(&self.pool, |p| {
                    sqlx::query_scalar("SELECT id FROM ai_virtual_keys WHERE id = $1 LIMIT 1")
                        .bind(custom_id)
                        .fetch_optional(p)
                        .await?
                });
                if exists.is_some() {
                    return Err(ConsoleError::Conflict(format!(
                        "virtual key `{custom_id}` already exists"
                    )));
                }
                custom_id.to_owned()
            }
            None => new_id("vk"),
        };
        let now = now_rfc3339();
        let etag = compute_etag(format!("{id}:{name}:{now}").as_bytes());
        let allowed_models_json = serde_json::to_string(&input.allowed_models)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_providers_json = serde_json::to_string(&input.allowed_providers)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let provider_overrides_json = serde_json::to_string(&input.provider_overrides)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let model_limits_json = serde_json::to_string(&input.model_limits)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let metadata_json = serde_json::to_string(&input.metadata)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let budget_window_json = budget_window
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let enabled_i64 = if input.enabled { 1i64 } else { 0i64 };
        let team_id = team_opt.as_ref().map(|t| t.id.clone());
        let team_slug = team_opt.as_ref().map(|t| t.slug.clone());

        on_db!(&self.pool, |p| {
            sqlx::query(
                "INSERT INTO ai_virtual_keys
                 (id, org_id, cluster_id, team_id, owner_user_id, name, key_prefix,
                  current_key_hash, previous_key_hash, previous_key_expires_at, enabled,
                  expires_at, allowed_models_json, allowed_providers_json, provider_overrides_json,
                  rpm, tpm, max_parallel_requests, budget_usd, budget_soft_limit_usd,
                  budget_window, model_limits_json, metadata_json, revoked_at, etag,
                  created_by, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, NULL, $9, $10, $11, $12, $13,
                         $14, $15, $16, $17, $18, $19, $20, $21, NULL, $22, $23, $24, $24)",
            )
            .bind(&id)
            .bind(org_id)
            .bind(&cluster_id)
            .bind(&team_id)
            .bind(&owner_user_id)
            .bind(name)
            .bind(&key_prefix)
            .bind(&current_key_hash)
            .bind(enabled_i64)
            .bind(&expires_at)
            .bind(&allowed_models_json)
            .bind(&allowed_providers_json)
            .bind(&provider_overrides_json)
            .bind(input.rpm.map(|v| v as i64))
            .bind(input.tpm.map(|v| v as i64))
            .bind(input.max_parallel_requests.map(|v| v as i64))
            .bind(input.budget_usd)
            .bind(input.budget_soft_limit_usd)
            .bind(&budget_window_json)
            .bind(&model_limits_json)
            .bind(&metadata_json)
            .bind(&etag)
            .bind(&actor.actor_id)
            .bind(&now)
            .execute(p)
            .await?;
        });

        let row = self.load_vk_row(org_id, &id).await?;
        let convergence = self
            .sync_vk_to_clusters(org_id, &org.slug, team_slug.as_deref(), &row, actor)
            .await?;

        self.append_audit(
            actor,
            Some(org_id),
            cluster_id.as_deref(),
            "virtual_key.create",
            "virtual_key",
            &id,
            Some(json!({
                "name": name,
                "key_prefix": key_prefix,
                "team_id": team_id,
                "owner_user_id": owner_user_id,
                "budget_usd": input.budget_usd
            })),
        )
        .await?;

        Ok(CreatedVirtualKey {
            key: row.to_public(team_slug, Utc::now()),
            plaintext_key,
            convergence,
        })
    }

    pub async fn update_virtual_key(
        &self,
        org_id: &str,
        key_id: &str,
        input: UpdateVirtualKeyInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<(AiVirtualKey, ConvergenceStatus), ConsoleError> {
        let org = self.get_org_by_id(org_id).await?;
        let existing = self.load_vk_row(org_id, key_id).await?;
        if existing.revoked_at.is_some() {
            return Err(ConsoleError::Conflict(format!(
                "virtual key `{key_id}` is already revoked"
            )));
        }
        check_if_match(if_match, &existing.etag)?;

        let name = match input.name {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    return Err(ConsoleError::BadRequest(
                        "virtual key `name` cannot be empty".to_owned(),
                    ));
                }
                t.to_owned()
            }
            None => existing.name.clone(),
        };

        let tid_opt = input.team_id.as_deref().map(str::trim);
        let tslug_opt = input.team.as_deref().map(str::trim);
        let resolve_team_in_org = |t_ref: &str| {
            let t_ref = t_ref.to_owned();
            async move {
                match self.get_team_by_id(&t_ref).await {
                    Ok(t) if t.org_id == org_id => Ok(t),
                    _ => self.get_team_by_slug(org_id, &t_ref).await,
                }
            }
        };
        let (team_id, team_slug) = match (tid_opt, tslug_opt) {
            (None, None) => {
                let slug = if let Some(ref tid) = existing.team_id {
                    self.get_team_by_id(tid).await.ok().map(|t| t.slug)
                } else {
                    None
                };
                (existing.team_id.clone(), slug)
            }
            (Some(""), None) | (None, Some("")) | (Some(""), Some("")) => (None, None),
            (Some(""), Some(_)) | (Some(_), Some("")) => {
                return Err(ConsoleError::BadRequest(
                    "conflicting `team_id` and `team` parameters: cannot both clear and set team"
                        .to_owned(),
                ));
            }
            (Some(t_ref), None) | (None, Some(t_ref)) => {
                let t = resolve_team_in_org(t_ref).await?;
                (Some(t.id), Some(t.slug))
            }
            (Some(id_ref), Some(slug_ref)) => {
                let t_by_id = resolve_team_in_org(id_ref).await?;
                let t_by_slug = resolve_team_in_org(slug_ref).await?;
                if t_by_id.id != t_by_slug.id {
                    return Err(ConsoleError::BadRequest(
                        "conflicting `team_id` and `team` parameters".to_owned(),
                    ));
                }
                (Some(t_by_id.id), Some(t_by_id.slug))
            }
        };

        let enabled = input.enabled.unwrap_or(existing.enabled);
        let expires_at = match input.expires_at {
            Some(ref v) => parse_expires_at_value(Some(v))?,
            None => existing.expires_at.clone(),
        };
        let allowed_models: Vec<String> = match input.allowed_models {
            Some(v) => v,
            None => serde_json::from_str(&existing.allowed_models_json).unwrap_or_default(),
        };
        let allowed_providers: Vec<String> = match input.allowed_providers {
            Some(v) => v,
            None => serde_json::from_str(&existing.allowed_providers_json).unwrap_or_default(),
        };
        let provider_overrides: BTreeMap<String, Vec<Value>> = match input.provider_overrides {
            Some(v) => {
                validate_provider_overrides(&v)?;
                v
            }
            None => serde_json::from_str(&existing.provider_overrides_json).unwrap_or_default(),
        };
        let rpm = input.rpm.or(existing.rpm);
        let tpm = input.tpm.or(existing.tpm);
        let max_parallel_requests = input
            .max_parallel_requests
            .or(existing.max_parallel_requests);
        validate_non_zero_limit("rpm", rpm)?;
        validate_non_zero_limit("tpm", tpm)?;
        validate_non_zero_limit("max_parallel_requests", max_parallel_requests)?;

        let budget_usd = input.budget_usd.or(existing.budget_usd);
        let budget_soft_limit_usd = input
            .budget_soft_limit_usd
            .or(existing.budget_soft_limit_usd);
        validate_non_neg_finite("budget_usd", budget_usd)?;
        validate_non_neg_finite("budget_soft_limit_usd", budget_soft_limit_usd)?;

        let budget_window_json = match input.budget_window {
            Some(ref v) => parse_budget_window_value(Some(v))?
                .map(|w| serde_json::to_string(&w))
                .transpose()
                .map_err(|e| ConsoleError::Internal(e.to_string()))?,
            None => existing.budget_window.clone(),
        };
        let model_limits: BTreeMap<String, Value> = match input.model_limits {
            Some(v) => {
                validate_model_limits(&v)?;
                v
            }
            None => serde_json::from_str(&existing.model_limits_json).unwrap_or_default(),
        };
        let metadata: BTreeMap<String, String> = match input.metadata {
            Some(v) => v,
            None => serde_json::from_str(&existing.metadata_json).unwrap_or_default(),
        };

        let allowed_models_json = serde_json::to_string(&allowed_models)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_providers_json = serde_json::to_string(&allowed_providers)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let provider_overrides_json = serde_json::to_string(&provider_overrides)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let model_limits_json = serde_json::to_string(&model_limits)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let metadata_json =
            serde_json::to_string(&metadata).map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let now = now_rfc3339();
        let new_etag = compute_etag(
            format!(
                "{key_id}:{name}:{enabled}:{allowed_models_json}:{allowed_providers_json}:{budget_usd:?}:{now}"
            )
            .as_bytes(),
        );

        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE ai_virtual_keys
                 SET team_id = $1, name = $2, enabled = $3, expires_at = $4,
                     allowed_models_json = $5, allowed_providers_json = $6,
                     provider_overrides_json = $7, rpm = $8, tpm = $9,
                     max_parallel_requests = $10, budget_usd = $11, budget_soft_limit_usd = $12,
                     budget_window = $13, model_limits_json = $14, metadata_json = $15,
                     etag = $16, updated_at = $17
                 WHERE id = $18 AND org_id = $19",
            )
            .bind(&team_id)
            .bind(&name)
            .bind(if enabled { 1i64 } else { 0i64 })
            .bind(&expires_at)
            .bind(&allowed_models_json)
            .bind(&allowed_providers_json)
            .bind(&provider_overrides_json)
            .bind(rpm.map(|v| v as i64))
            .bind(tpm.map(|v| v as i64))
            .bind(max_parallel_requests.map(|v| v as i64))
            .bind(budget_usd)
            .bind(budget_soft_limit_usd)
            .bind(&budget_window_json)
            .bind(&model_limits_json)
            .bind(&metadata_json)
            .bind(&new_etag)
            .bind(&now)
            .bind(key_id)
            .bind(org_id)
            .execute(p)
            .await?;
        });

        let updated = self.load_vk_row(org_id, key_id).await?;
        let convergence = self
            .sync_vk_to_clusters(org_id, &org.slug, team_slug.as_deref(), &updated, actor)
            .await?;

        self.append_audit(
            actor,
            Some(org_id),
            updated.cluster_id.as_deref(),
            "virtual_key.update",
            "virtual_key",
            key_id,
            Some(json!({
                "name": name,
                "enabled": enabled,
                "budget_usd": budget_usd
            })),
        )
        .await?;

        Ok((updated.to_public(team_slug, Utc::now()), convergence))
    }

    pub async fn rotate_virtual_key(
        &self,
        org_id: &str,
        key_id: &str,
        grace_window_secs: u64,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<RotateVirtualKeyResult, ConsoleError> {
        let org = self.get_org_by_id(org_id).await?;
        let existing = self.load_vk_row(org_id, key_id).await?;
        if existing.revoked_at.is_some() {
            return Err(ConsoleError::Conflict(format!(
                "cannot rotate revoked virtual key `{key_id}`"
            )));
        }
        check_if_match(if_match, &existing.etag)?;

        let (plaintext_key, new_hash, new_prefix) = generate_secret_token("sk-shunt-")?;
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let (prev_hash, grace_expires_at) = if grace_window_secs == 0 {
            (None, None)
        } else {
            let exp = (now_dt + ChronoDuration::seconds(grace_window_secs as i64)).to_rfc3339();
            (Some(existing.current_key_hash.clone()), Some(exp))
        };
        let new_etag = compute_etag(format!("{key_id}:rotate:{new_prefix}:{now}").as_bytes());

        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE ai_virtual_keys
                 SET key_prefix = $1, current_key_hash = $2, previous_key_hash = $3,
                     previous_key_expires_at = $4, etag = $5, updated_at = $6
                 WHERE id = $7 AND org_id = $8",
            )
            .bind(&new_prefix)
            .bind(&new_hash)
            .bind(&prev_hash)
            .bind(&grace_expires_at)
            .bind(&new_etag)
            .bind(&now)
            .bind(key_id)
            .bind(org_id)
            .execute(p)
            .await?;
        });

        let updated = self.load_vk_row(org_id, key_id).await?;
        let team_slug = if let Some(ref tid) = updated.team_id {
            self.get_team_by_id(tid).await.ok().map(|t| t.slug)
        } else {
            None
        };
        let convergence = self
            .sync_vk_to_clusters(org_id, &org.slug, team_slug.as_deref(), &updated, actor)
            .await?;

        self.append_audit(
            actor,
            Some(org_id),
            updated.cluster_id.as_deref(),
            "virtual_key.rotate",
            "virtual_key",
            key_id,
            Some(json!({
                "new_prefix": new_prefix,
                "grace_window_secs": grace_window_secs,
                "grace_expires_at": grace_expires_at
            })),
        )
        .await?;

        Ok(RotateVirtualKeyResult {
            key: updated.to_public(team_slug, Utc::now()),
            plaintext_key,
            grace_expires_at,
            convergence,
        })
    }

    pub async fn revoke_virtual_key(
        &self,
        org_id: &str,
        key_id: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<RevokeVirtualKeyResult, ConsoleError> {
        let existing = self.load_vk_row(org_id, key_id).await?;
        check_if_match(if_match, &existing.etag)?;
        let now = now_rfc3339();
        let new_etag = compute_etag(format!("{key_id}:revoke:{now}").as_bytes());

        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE ai_virtual_keys
                 SET enabled = 0, revoked_at = $1, previous_key_hash = NULL,
                     previous_key_expires_at = NULL, etag = $2, updated_at = $1
                 WHERE id = $3 AND org_id = $4",
            )
            .bind(&now)
            .bind(&new_etag)
            .bind(key_id)
            .bind(org_id)
            .execute(p)
            .await?;
        });

        let convergence = self
            .delete_vk_from_clusters(org_id, existing.cluster_id.as_deref(), key_id, actor)
            .await?;

        self.append_audit(
            actor,
            Some(org_id),
            existing.cluster_id.as_deref(),
            "virtual_key.revoke",
            "virtual_key",
            key_id,
            Some(json!({
                "key_prefix": existing.key_prefix,
                "converged_nodes": convergence.converged_nodes,
                "total_online_nodes": convergence.total_online_nodes
            })),
        )
        .await?;

        let updated = self.load_vk_row(org_id, key_id).await?;
        let team_slug = if let Some(ref tid) = updated.team_id {
            self.get_team_by_id(tid).await.ok().map(|t| t.slug)
        } else {
            None
        };

        Ok(RevokeVirtualKeyResult {
            key: updated.to_public(team_slug, Utc::now()),
            convergence,
        })
    }

    /// Background reaper clearing expired `previous_key_hash` grace windows, bumping ETag,
    /// recording `virtual_key.grace_expire` audit entries, and emitting `[current_key_hash]` to Channel 2.
    pub async fn reap_expired_virtual_key_rotations(&self) -> Result<usize, ConsoleError> {
        let candidates: Vec<VirtualKeyRow> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, team_id, owner_user_id, name, key_prefix,
                        current_key_hash, previous_key_hash, previous_key_expires_at,
                        enabled, expires_at, allowed_models_json, allowed_providers_json,
                        provider_overrides_json, rpm, tpm, max_parallel_requests,
                        budget_usd, budget_soft_limit_usd, budget_window, model_limits_json,
                        metadata_json, revoked_at, etag, created_by, created_at, updated_at
                 FROM ai_virtual_keys
                 WHERE previous_key_hash IS NOT NULL
                   AND previous_key_expires_at IS NOT NULL
                   AND revoked_at IS NULL",
            )
            .fetch_all(p)
            .await?;
            rows.into_iter().map(VirtualKeyRow::from_row).collect()
        });

        let now_dt = Utc::now();
        let actor = AuditActor::system("virtual-key-reaper");
        let mut reaped = 0usize;

        for row in candidates {
            let Some(ref exp_str) = row.previous_key_expires_at else {
                continue;
            };
            let expired = DateTime::parse_from_rfc3339(exp_str)
                .map(|dt| dt.with_timezone(&Utc) <= now_dt)
                .unwrap_or(true);
            if !expired {
                continue;
            }

            let now = now_rfc3339();
            let new_etag = compute_etag(format!("{}:grace_expire:{now}", row.id).as_bytes());
            let affected = on_db!(&self.pool, |p| {
                sqlx::query(
                    "UPDATE ai_virtual_keys
                     SET previous_key_hash = NULL, previous_key_expires_at = NULL,
                         etag = $1, updated_at = $2
                     WHERE id = $3 AND previous_key_hash IS NOT NULL",
                )
                .bind(&new_etag)
                .bind(&now)
                .bind(&row.id)
                .execute(p)
                .await?
                .rows_affected()
            });
            if affected == 0 {
                continue;
            }

            let org = self.get_org_by_id(&row.org_id).await?;
            let refreshed = self.load_vk_row(&row.org_id, &row.id).await?;
            let team_slug = if let Some(ref tid) = refreshed.team_id {
                self.get_team_by_id(tid).await.ok().map(|t| t.slug)
            } else {
                None
            };
            let _ = self
                .sync_vk_to_clusters(
                    &row.org_id,
                    &org.slug,
                    team_slug.as_deref(),
                    &refreshed,
                    &actor,
                )
                .await?;

            self.append_audit(
                &actor,
                Some(&row.org_id),
                row.cluster_id.as_deref(),
                "virtual_key.grace_expire",
                "virtual_key",
                &row.id,
                Some(json!({ "expired_at": exp_str })),
            )
            .await?;

            reaped += 1;
        }

        Ok(reaped)
    }

    // =========================================================================
    // Channel 2 `ai.budgets`
    // =========================================================================

    pub async fn list_ai_budgets(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<AiBudgetRecord>, ConsoleError> {
        let items = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, scope_type, scope_slug, item_key, team_id,
                        limit_usd, soft_limit_usd, budget_window, mode, enabled, etag,
                        updated_by, created_at, updated_at
                 FROM ai_budgets WHERE cluster_id = $1 ORDER BY scope_type ASC, scope_slug ASC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_ai_budget).collect()
        });
        Ok(items)
    }

    pub async fn upsert_ai_budget(
        &self,
        cluster_id: &str,
        scope_type: &str,
        scope_slug: &str,
        input: UpsertAiBudgetInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<AiBudgetMutationResult, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let org = self.get_org_by_id(&cluster.org_id).await?;

        if !input.limit_usd.is_finite() || input.limit_usd < 0.0 {
            return Err(ConsoleError::BadRequest(
                "`limit_usd` must be a non-negative finite number".to_owned(),
            ));
        }
        validate_non_neg_finite("soft_limit_usd", input.soft_limit_usd)?;
        if let Some(soft) = input.soft_limit_usd
            && soft > input.limit_usd
        {
            return Err(ConsoleError::BadRequest(format!(
                "`soft_limit_usd` ({soft}) cannot exceed `limit_usd` ({})",
                input.limit_usd
            )));
        }
        let mode = match input.mode.as_deref().map(str::trim) {
            None | Some("") | Some("hard") => "hard".to_owned(),
            Some("soft") => "soft".to_owned(),
            Some(other) => {
                return Err(ConsoleError::BadRequest(format!(
                    "unsupported budget mode `{other}`; expected `hard` or `soft`"
                )));
            }
        };
        let window_val = parse_budget_window_value(input.window.as_ref())?
            .unwrap_or_else(|| Value::String("daily".to_owned()));
        let window_str = match &window_val {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap_or_else(|_| "daily".to_owned()),
        };

        let (item_key, team_id) = match scope_type {
            "org" => {
                if scope_slug != org.slug {
                    return Err(ConsoleError::NotFound(format!(
                        "organization `{scope_slug}` does not own cluster `{}`",
                        cluster.slug
                    )));
                }
                (format!("org:{scope_slug}"), None)
            }
            "team" => {
                let team = self.get_team_by_slug(&org.id, scope_slug).await?;
                (format!("team:{}/{}", org.slug, team.slug), Some(team.id))
            }
            other => {
                return Err(ConsoleError::BadRequest(format!(
                    "unsupported budget scope_type `{other}`"
                )));
            }
        };

        let existing: Option<(String, String, String)> = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, etag, created_at FROM ai_budgets
                 WHERE cluster_id = $1 AND scope_type = $2 AND scope_slug = $3",
            )
            .bind(cluster_id)
            .bind(scope_type)
            .bind(scope_slug)
            .fetch_optional(p)
            .await?
            .map(|r| (r.get("id"), r.get("etag"), r.get("created_at")))
        });

        let now = now_rfc3339();
        let etag = compute_etag(
            format!(
                "{cluster_id}:{item_key}:{}:{:?}:{window_str}:{mode}:{}:{now}",
                input.limit_usd, input.soft_limit_usd, input.enabled
            )
            .as_bytes(),
        );
        let enabled_i64 = if input.enabled { 1i64 } else { 0i64 };

        let (id, created_at) = if let Some((id, cur_etag, created_at)) = existing {
            check_if_match(if_match, &cur_etag)?;
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "UPDATE ai_budgets
                     SET limit_usd = $1, soft_limit_usd = $2, budget_window = $3,
                         mode = $4, enabled = $5, etag = $6, updated_by = $7, updated_at = $8
                     WHERE id = $9",
                )
                .bind(input.limit_usd)
                .bind(input.soft_limit_usd)
                .bind(&window_str)
                .bind(&mode)
                .bind(enabled_i64)
                .bind(&etag)
                .bind(&actor.actor_id)
                .bind(&now)
                .bind(&id)
                .execute(p)
                .await?;
            });
            (id, created_at)
        } else {
            let id = new_id("bud");
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "INSERT INTO ai_budgets
                     (id, org_id, cluster_id, scope_type, scope_slug, item_key, team_id,
                      limit_usd, soft_limit_usd, budget_window, mode, enabled, etag,
                      updated_by, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15)",
                )
                .bind(&id)
                .bind(&org.id)
                .bind(cluster_id)
                .bind(scope_type)
                .bind(scope_slug)
                .bind(&item_key)
                .bind(&team_id)
                .bind(input.limit_usd)
                .bind(input.soft_limit_usd)
                .bind(&window_str)
                .bind(&mode)
                .bind(enabled_i64)
                .bind(&etag)
                .bind(&actor.actor_id)
                .bind(&now)
                .execute(p)
                .await?;
            });
            (id, now.clone())
        };

        let synced_payload = SyncedBudgetPayload {
            limit_usd: input.limit_usd,
            soft_limit_usd: input.soft_limit_usd,
            window: serde_json::from_value(window_val.clone()).ok(),
            mode: serde_json::from_value(Value::String(mode.clone())).ok(),
            enabled: Some(input.enabled),
        };
        let payload_val = serde_json::to_value(&synced_payload)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let ev = self
            .upsert_synced_state(cluster_id, "ai.budgets", &item_key, payload_val, actor)
            .await?;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "ai.budgets", ev.seq)
            .await?;

        self.append_audit(
            actor,
            Some(&org.id),
            Some(cluster_id),
            "ai_budget.upsert",
            "ai_budget",
            &item_key,
            Some(json!({
                "limit_usd": input.limit_usd,
                "soft_limit_usd": input.soft_limit_usd,
                "window": window_val,
                "mode": mode,
                "enabled": input.enabled
            })),
        )
        .await?;

        Ok(AiBudgetMutationResult {
            budget: AiBudgetRecord {
                id,
                org_id: org.id,
                cluster_id: cluster_id.to_owned(),
                scope_type: scope_type.to_owned(),
                scope_slug: scope_slug.to_owned(),
                item_key,
                team_id,
                limit_usd: input.limit_usd,
                soft_limit_usd: input.soft_limit_usd,
                budget_window: window_val,
                mode,
                enabled: input.enabled,
                etag,
                updated_by: actor.actor_id.clone(),
                created_at,
                updated_at: now,
            },
            convergence,
        })
    }

    pub async fn delete_ai_budget(
        &self,
        cluster_id: &str,
        scope_type: &str,
        scope_slug: &str,
        actor: &AuditActor,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let row: Option<(String, String)> = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, item_key FROM ai_budgets
                 WHERE cluster_id = $1 AND scope_type = $2 AND scope_slug = $3",
            )
            .bind(cluster_id)
            .bind(scope_type)
            .bind(scope_slug)
            .fetch_optional(p)
            .await?
            .map(|r| (r.get("id"), r.get("item_key")))
        });
        let Some((id, item_key)) = row else {
            return Err(ConsoleError::NotFound(format!(
                "budget `{scope_type}:{scope_slug}` not found"
            )));
        };

        on_db!(&self.pool, |p| {
            sqlx::query("DELETE FROM ai_budgets WHERE id = $1")
                .bind(&id)
                .execute(p)
                .await?;
        });

        let ev = self
            .delete_synced_state(cluster_id, "ai.budgets", &item_key, actor)
            .await?;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "ai.budgets", ev.seq)
            .await?;

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "ai_budget.delete",
            "ai_budget",
            &item_key,
            None,
        )
        .await?;

        Ok(convergence)
    }

    // =========================================================================
    // Channel 2 `ai.pricing`
    // =========================================================================

    pub fn builtin_pricing_entries() -> Vec<CatalogPricingEntry> {
        let Ok(catalog) = PricingCatalog::new(HashMap::new(), true, None) else {
            return Vec::new();
        };
        BUILTIN_PRICING_PATTERNS
            .iter()
            .filter_map(|&pat| {
                let pricing = catalog.lookup(pat, pat)?;
                let val = serde_json::to_value(pricing).ok()?;
                Some(CatalogPricingEntry {
                    model_pattern: pat.to_owned(),
                    pricing: val,
                    source: "builtin".to_owned(),
                })
            })
            .collect()
    }

    pub async fn list_ai_pricing(
        &self,
        cluster_id: &str,
    ) -> Result<PricingCatalogResponse, ConsoleError> {
        let overrides = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, model_pattern, pricing_json, source, etag,
                        updated_by, created_at, updated_at
                 FROM ai_pricing_overrides WHERE cluster_id = $1 ORDER BY model_pattern ASC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(row_to_ai_pricing).collect()
        });
        Ok(PricingCatalogResponse {
            overrides,
            builtin: Self::builtin_pricing_entries(),
        })
    }

    pub async fn cluster_pricing_catalog(
        &self,
        cluster_id: &str,
    ) -> Result<PricingCatalog, ConsoleError> {
        let list = self.list_ai_pricing(cluster_id).await?;
        let mut overrides = HashMap::new();
        for item in list.overrides {
            if let Ok(mp) = serde_json::from_value::<ModelPricing>(item.pricing) {
                overrides.insert(item.model_pattern, mp);
            }
        }
        PricingCatalog::new(HashMap::new(), true, None)
            .and_then(|base| base.with_synced_overrides(overrides))
            .map_err(ConsoleError::Internal)
    }

    pub async fn upsert_ai_pricing_override(
        &self,
        cluster_id: &str,
        model_pattern: &str,
        pricing_val: Value,
        source: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<AiPricingMutationResult, ConsoleError> {
        let pattern = model_pattern.trim();
        if pattern.is_empty() {
            return Err(ConsoleError::BadRequest(
                "model_pattern cannot be empty".to_owned(),
            ));
        }
        let parsed: ModelPricing = serde_json::from_value(pricing_val).map_err(|e| {
            ConsoleError::BadRequest(format!("invalid ModelPricing for `{pattern}`: {e}"))
        })?;
        parsed.validate(pattern).map_err(ConsoleError::BadRequest)?;
        let canonical_val =
            serde_json::to_value(parsed).map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let pricing_json = serde_json::to_string(&canonical_val)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let existing: Option<(String, String, String)> = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, etag, created_at FROM ai_pricing_overrides
                 WHERE cluster_id = $1 AND model_pattern = $2",
            )
            .bind(cluster_id)
            .bind(pattern)
            .fetch_optional(p)
            .await?
            .map(|r| (r.get("id"), r.get("etag"), r.get("created_at")))
        });

        let now = now_rfc3339();
        let etag = compute_etag(format!("{cluster_id}:{pattern}:{pricing_json}:{now}").as_bytes());
        let (id, created_at) = if let Some((id, cur_etag, created_at)) = existing {
            check_if_match(if_match, &cur_etag)?;
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "UPDATE ai_pricing_overrides
                     SET pricing_json = $1, source = $2, etag = $3, updated_by = $4, updated_at = $5
                     WHERE id = $6",
                )
                .bind(&pricing_json)
                .bind(source)
                .bind(&etag)
                .bind(&actor.actor_id)
                .bind(&now)
                .bind(&id)
                .execute(p)
                .await?;
            });
            (id, created_at)
        } else {
            let id = new_id("prc");
            on_db!(&self.pool, |p| {
                sqlx::query(
                    "INSERT INTO ai_pricing_overrides
                     (id, org_id, cluster_id, model_pattern, pricing_json, source, etag,
                      updated_by, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
                )
                .bind(&id)
                .bind(&cluster.org_id)
                .bind(cluster_id)
                .bind(pattern)
                .bind(&pricing_json)
                .bind(source)
                .bind(&etag)
                .bind(&actor.actor_id)
                .bind(&now)
                .execute(p)
                .await?;
            });
            (id, now.clone())
        };

        let ev = self
            .upsert_synced_state(
                cluster_id,
                "ai.pricing",
                pattern,
                canonical_val.clone(),
                actor,
            )
            .await?;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "ai.pricing", ev.seq)
            .await?;

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "ai_pricing.upsert",
            "ai_pricing",
            pattern,
            Some(json!({ "source": source })),
        )
        .await?;

        Ok(AiPricingMutationResult {
            pricing: AiPricingOverride {
                id,
                org_id: cluster.org_id,
                cluster_id: cluster_id.to_owned(),
                model_pattern: pattern.to_owned(),
                pricing: canonical_val,
                source: source.to_owned(),
                etag,
                updated_by: actor.actor_id.clone(),
                created_at,
                updated_at: now,
            },
            convergence,
        })
    }

    pub async fn bulk_upsert_ai_pricing_overrides(
        &self,
        cluster_id: &str,
        entries: BTreeMap<String, Value>,
        source: &str,
        actor: &AuditActor,
    ) -> Result<(Vec<AiPricingOverride>, ConvergenceStatus), ConsoleError> {
        let mut results = Vec::with_capacity(entries.len());
        let mut last_conv = ConvergenceStatus::default();
        for (model, val) in entries {
            let res = self
                .upsert_ai_pricing_override(cluster_id, &model, val, source, None, actor)
                .await?;
            last_conv = res.convergence;
            results.push(res.pricing);
        }
        Ok((results, last_conv))
    }

    pub async fn import_ai_pricing_json(
        &self,
        cluster_id: &str,
        raw_json: &str,
        actor: &AuditActor,
    ) -> Result<ImportPricingResult, ConsoleError> {
        let parsed = parse_external_pricing_json(raw_json).map_err(ConsoleError::BadRequest)?;
        if parsed.is_empty() {
            return Err(ConsoleError::BadRequest(
                "external pricing JSON contained no valid model pricing entries".to_owned(),
            ));
        }
        let mut entries = BTreeMap::new();
        for (model, pricing) in parsed {
            let val =
                serde_json::to_value(pricing).map_err(|e| ConsoleError::Internal(e.to_string()))?;
            entries.insert(model, val);
        }
        let models: Vec<String> = entries.keys().cloned().collect();
        let (_, convergence) = self
            .bulk_upsert_ai_pricing_overrides(cluster_id, entries, "import", actor)
            .await?;

        Ok(ImportPricingResult {
            imported_count: models.len(),
            models,
            convergence,
        })
    }

    pub async fn delete_ai_pricing_override(
        &self,
        cluster_id: &str,
        model_pattern: &str,
        actor: &AuditActor,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let affected = on_db!(&self.pool, |p| {
            sqlx::query(
                "DELETE FROM ai_pricing_overrides WHERE cluster_id = $1 AND model_pattern = $2",
            )
            .bind(cluster_id)
            .bind(model_pattern)
            .execute(p)
            .await?
            .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::NotFound(format!(
                "pricing override `{model_pattern}` not found"
            )));
        }

        let ev = self
            .delete_synced_state(cluster_id, "ai.pricing", model_pattern, actor)
            .await?;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "ai.pricing", ev.seq)
            .await?;

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "ai_pricing.delete",
            "ai_pricing",
            model_pattern,
            None,
        )
        .await?;

        Ok(convergence)
    }

    // =========================================================================
    // FinOps Ingestion Contract (M2 <-> M4) & Exact Nano-USD Rollups
    // =========================================================================

    /// Atomically persists AI usage events and updates `ai_spend_rollups_hourly` and
    /// `ai_spend_rollups_daily` inside a single SQL transaction with exact `i64` conservation.
    ///
    /// Duplicate event IDs are idempotently ignored (`ON CONFLICT (id) DO NOTHING`) without
    /// double-counting rollups.
    pub async fn ingest_ai_usage_events(
        &self,
        events: &[AiUsageEventInput],
    ) -> Result<usize, ConsoleError> {
        if events.is_empty() {
            return Ok(0);
        }

        struct PreparedEvent<'a> {
            ev: &'a AiUsageEventInput,
            ts_utc: String,
            ts_epoch: i64,
            hour_bucket: String,
            day_bucket: String,
            error_count: i64,
            cache_hits: i64,
            tags_json: String,
        }

        let mut prepared = Vec::with_capacity(events.len());
        for ev in events {
            if ev.id.trim().is_empty() {
                return Err(ConsoleError::BadRequest(
                    "AiUsageEventInput.id cannot be empty".to_owned(),
                ));
            }
            let dt = DateTime::parse_from_rfc3339(&ev.ts)
                .map_err(|e| {
                    ConsoleError::BadRequest(format!("invalid event timestamp `{}`: {e}", ev.ts))
                })?
                .with_timezone(&Utc);
            let ts_epoch = dt.timestamp();
            let hour_bucket = dt.format("%Y-%m-%dT%H:00:00Z").to_string();
            let day_bucket = dt.format("%Y-%m-%dT00:00:00Z").to_string();
            let error_count = if ev.status_code >= 400 { 1 } else { 0 };
            let cache_hits = if matches!(
                ev.cache_status.as_str(),
                "hit" | "semantic_hit" | "coalesced"
            ) {
                1
            } else {
                0
            };
            let tags_json = serde_json::to_string(&ev.tags)
                .map_err(|e| ConsoleError::Internal(e.to_string()))?;

            prepared.push(PreparedEvent {
                ev,
                ts_utc: dt.to_rfc3339(),
                ts_epoch,
                hour_bucket,
                day_bucket,
                error_count,
                cache_hits,
                tags_json,
            });
        }

        let mut wtx = self.begin_write_tx().await?;
        let inserted: usize = on_tx!(&mut wtx, |tx| {
            let mut count = 0usize;
            for item in &prepared {
                let ev = item.ev;
                let rows = sqlx::query(
                    "INSERT INTO ai_usage_events
                     (id, ts, ts_epoch, org_id, cluster_id, trace_id, request_id, team_id, key_id,
                      end_user, endpoint_kind, model_requested, model_served, provider_id, status_code,
                      input_tokens, output_tokens, cached_tokens, reasoning_tokens, cost_nano_usd,
                      saved_cost_nano_usd, ttft_ms, total_ms, cache_status, failover_count,
                      guardrail_action, tags_json)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                             $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27)
                     ON CONFLICT (id) DO NOTHING",
                )
                .bind(&ev.id)
                .bind(&item.ts_utc)
                .bind(item.ts_epoch)
                .bind(&ev.org_id)
                .bind(&ev.cluster_id)
                .bind(&ev.trace_id)
                .bind(&ev.request_id)
                .bind(&ev.team_id)
                .bind(&ev.key_id)
                .bind(&ev.end_user)
                .bind(&ev.endpoint_kind)
                .bind(&ev.model_requested)
                .bind(&ev.model_served)
                .bind(&ev.provider_id)
                .bind(ev.status_code)
                .bind(ev.input_tokens)
                .bind(ev.output_tokens)
                .bind(ev.cached_tokens)
                .bind(ev.reasoning_tokens)
                .bind(ev.cost_nano_usd)
                .bind(ev.saved_cost_nano_usd)
                .bind(ev.ttft_ms)
                .bind(ev.total_ms)
                .bind(&ev.cache_status)
                .bind(ev.failover_count)
                .bind(&ev.guardrail_action)
                .bind(&item.tags_json)
                .execute(&mut **tx)
                .await?
                .rows_affected();

                if rows == 0 {
                    continue;
                }
                count += 1;

                sqlx::query(
                    "INSERT INTO ai_spend_rollups_hourly
                     (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id,
                      request_count, error_count, cache_hits, input_tokens, output_tokens,
                      cached_tokens, cost_nano_usd, saved_cost_nano_usd, total_latency_ms, max_latency_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, $10, $11, $12, $13, $14, $15, $15)
                     ON CONFLICT (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id)
                     DO UPDATE SET
                         request_count       = ai_spend_rollups_hourly.request_count + excluded.request_count,
                         error_count         = ai_spend_rollups_hourly.error_count + excluded.error_count,
                         cache_hits          = ai_spend_rollups_hourly.cache_hits + excluded.cache_hits,
                         input_tokens        = ai_spend_rollups_hourly.input_tokens + excluded.input_tokens,
                         output_tokens       = ai_spend_rollups_hourly.output_tokens + excluded.output_tokens,
                         cached_tokens       = ai_spend_rollups_hourly.cached_tokens + excluded.cached_tokens,
                         cost_nano_usd       = ai_spend_rollups_hourly.cost_nano_usd + excluded.cost_nano_usd,
                         saved_cost_nano_usd = ai_spend_rollups_hourly.saved_cost_nano_usd + excluded.saved_cost_nano_usd,
                         total_latency_ms    = ai_spend_rollups_hourly.total_latency_ms + excluded.total_latency_ms,
                         max_latency_ms      = CASE
                             WHEN excluded.max_latency_ms > ai_spend_rollups_hourly.max_latency_ms
                             THEN excluded.max_latency_ms
                             ELSE ai_spend_rollups_hourly.max_latency_ms
                         END",
                )
                .bind(&item.hour_bucket)
                .bind(&ev.org_id)
                .bind(&ev.cluster_id)
                .bind(&ev.team_id)
                .bind(&ev.key_id)
                .bind(&ev.model_served)
                .bind(&ev.provider_id)
                .bind(item.error_count)
                .bind(item.cache_hits)
                .bind(ev.input_tokens)
                .bind(ev.output_tokens)
                .bind(ev.cached_tokens)
                .bind(ev.cost_nano_usd)
                .bind(ev.saved_cost_nano_usd)
                .bind(ev.total_ms)
                .execute(&mut **tx)
                .await?;

                sqlx::query(
                    "INSERT INTO ai_spend_rollups_daily
                     (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id,
                      request_count, error_count, cache_hits, input_tokens, output_tokens,
                      cached_tokens, cost_nano_usd, saved_cost_nano_usd, total_latency_ms, max_latency_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, $10, $11, $12, $13, $14, $15, $15)
                     ON CONFLICT (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id)
                     DO UPDATE SET
                         request_count       = ai_spend_rollups_daily.request_count + excluded.request_count,
                         error_count         = ai_spend_rollups_daily.error_count + excluded.error_count,
                         cache_hits          = ai_spend_rollups_daily.cache_hits + excluded.cache_hits,
                         input_tokens        = ai_spend_rollups_daily.input_tokens + excluded.input_tokens,
                         output_tokens       = ai_spend_rollups_daily.output_tokens + excluded.output_tokens,
                         cached_tokens       = ai_spend_rollups_daily.cached_tokens + excluded.cached_tokens,
                         cost_nano_usd       = ai_spend_rollups_daily.cost_nano_usd + excluded.cost_nano_usd,
                         saved_cost_nano_usd = ai_spend_rollups_daily.saved_cost_nano_usd + excluded.saved_cost_nano_usd,
                         total_latency_ms    = ai_spend_rollups_daily.total_latency_ms + excluded.total_latency_ms,
                         max_latency_ms      = CASE
                             WHEN excluded.max_latency_ms > ai_spend_rollups_daily.max_latency_ms
                             THEN excluded.max_latency_ms
                             ELSE ai_spend_rollups_daily.max_latency_ms
                         END",
                )
                .bind(&item.day_bucket)
                .bind(&ev.org_id)
                .bind(&ev.cluster_id)
                .bind(&ev.team_id)
                .bind(&ev.key_id)
                .bind(&ev.model_served)
                .bind(&ev.provider_id)
                .bind(item.error_count)
                .bind(item.cache_hits)
                .bind(ev.input_tokens)
                .bind(ev.output_tokens)
                .bind(ev.cached_tokens)
                .bind(ev.cost_nano_usd)
                .bind(ev.saved_cost_nano_usd)
                .bind(ev.total_ms)
                .execute(&mut **tx)
                .await?;
            }
            count
        });
        wtx.commit().await?;

        Ok(inserted)
    }

    /// Idempotently backfills `saved_cost_nano_usd` onto an existing `ai_usage_events` row (e.g.
    /// when `ai-audit` ingested a cache-hit record before the OTLP span carrying `shunt.ai.saved_cost_usd`
    /// arrived) and increments `ai_spend_rollups_hourly` + `ai_spend_rollups_daily` identically so
    /// nano-USD conservation holds.
    pub async fn backfill_ai_usage_saved_cost(
        &self,
        updates: &[(String, i64)],
    ) -> Result<usize, ConsoleError> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut wtx = self.begin_write_tx().await?;
        let mut updated = 0usize;
        on_tx!(&mut wtx, |tx| {
            for (event_id, saved_nano) in updates {
                if *saved_nano <= 0 {
                    continue;
                }
                let row = sqlx::query(
                    "SELECT ts, org_id, cluster_id, team_id, key_id, model_served, provider_id,
                            saved_cost_nano_usd, cache_status
                     FROM ai_usage_events
                     WHERE id = $1",
                )
                .bind(event_id)
                .fetch_optional(&mut **tx)
                .await?;
                let Some(r) = row else {
                    continue;
                };
                let existing_saved: i64 = r.get("saved_cost_nano_usd");
                if existing_saved > 0 {
                    continue;
                }
                let ts: String = r.get("ts");
                let org_id: String = r.get("org_id");
                let cluster_id: String = r.get("cluster_id");
                let team_id: String = r.get("team_id");
                let key_id: String = r.get("key_id");
                let model_served: String = r.get("model_served");
                let provider_id: String = r.get("provider_id");
                let cur_cache_status: String = r.get("cache_status");

                let affected = sqlx::query(
                    "UPDATE ai_usage_events
                     SET saved_cost_nano_usd = $1,
                         cache_status = CASE WHEN cache_status = 'miss' THEN 'hit' ELSE cache_status END
                     WHERE id = $2 AND saved_cost_nano_usd = 0",
                )
                .bind(*saved_nano)
                .bind(event_id)
                .execute(&mut **tx)
                .await?
                .rows_affected();

                if affected == 0 {
                    continue;
                }
                updated += 1;

                let dt = DateTime::parse_from_rfc3339(&ts)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                let hour_bucket = dt.format("%Y-%m-%dT%H:00:00Z").to_string();
                let day_bucket = dt.format("%Y-%m-%dT00:00:00Z").to_string();
                let hit_delta: i64 = if matches!(
                    cur_cache_status.as_str(),
                    "hit" | "semantic_hit" | "coalesced"
                ) {
                    0
                } else {
                    1
                };

                sqlx::query(
                    "INSERT INTO ai_spend_rollups_hourly
                     (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id,
                      cache_hits, saved_cost_nano_usd)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id)
                     DO UPDATE SET
                         cache_hits = ai_spend_rollups_hourly.cache_hits + excluded.cache_hits,
                         saved_cost_nano_usd = ai_spend_rollups_hourly.saved_cost_nano_usd + excluded.saved_cost_nano_usd",
                )
                .bind(&hour_bucket)
                .bind(&org_id)
                .bind(&cluster_id)
                .bind(&team_id)
                .bind(&key_id)
                .bind(&model_served)
                .bind(&provider_id)
                .bind(hit_delta)
                .bind(*saved_nano)
                .execute(&mut **tx)
                .await?;

                sqlx::query(
                    "INSERT INTO ai_spend_rollups_daily
                     (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id,
                      cache_hits, saved_cost_nano_usd)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id)
                     DO UPDATE SET
                         cache_hits = ai_spend_rollups_daily.cache_hits + excluded.cache_hits,
                         saved_cost_nano_usd = ai_spend_rollups_daily.saved_cost_nano_usd + excluded.saved_cost_nano_usd",
                )
                .bind(&day_bucket)
                .bind(&org_id)
                .bind(&cluster_id)
                .bind(&team_id)
                .bind(&key_id)
                .bind(&model_served)
                .bind(&provider_id)
                .bind(hit_delta)
                .bind(*saved_nano)
                .execute(&mut **tx)
                .await?;
            }
        });
        wtx.commit().await?;
        Ok(updated)
    }

    pub async fn list_ai_usage_events_for_traces(
        &self,
        cluster_id: &str,
        trace_ids: &[String],
    ) -> Result<Vec<AiUsageEventRecord>, ConsoleError> {
        if trace_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut placeholders = Vec::with_capacity(trace_ids.len());
        for i in 0..trace_ids.len() {
            placeholders.push(format!("${}", i + 2));
        }
        let sql = format!(
            "SELECT id, ts, ts_epoch, org_id, cluster_id, trace_id, request_id, team_id, key_id,
                    end_user, endpoint_kind, model_requested, model_served, provider_id, status_code,
                    input_tokens, output_tokens, cached_tokens, reasoning_tokens, cost_nano_usd,
                    saved_cost_nano_usd, ttft_ms, total_ms, cache_status, failover_count,
                    guardrail_action, tags_json
             FROM ai_usage_events
             WHERE cluster_id = $1 AND trace_id IN ({})
             ORDER BY ts_epoch ASC, id ASC",
            placeholders.join(", ")
        );
        let items = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql).bind(cluster_id);
            for tid in trace_ids {
                q = q.bind(tid);
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter().map(row_to_usage_event).collect()
        });
        Ok(items)
    }

    pub async fn query_finops_summary(
        &self,
        filter: &FinopsFilter,
    ) -> Result<FinopsSummary, ConsoleError> {
        let events = self.query_finops_events_unbounded(filter, false).await?;
        let total_requests = events.len() as i64;
        let mut error_count = 0i64;
        let mut cache_hits = 0i64;
        let mut input_tokens = 0i64;
        let mut output_tokens = 0i64;
        let mut cached_tokens = 0i64;
        let mut cost_nano_usd = 0i64;
        let mut saved_cost_nano_usd = 0i64;
        let mut total_latency_ms = 0i64;
        let mut min_epoch = i64::MAX;
        let mut max_epoch = i64::MIN;

        for ev in &events {
            if ev.status_code >= 400 {
                error_count += 1;
            }
            if matches!(
                ev.cache_status.as_str(),
                "hit" | "semantic_hit" | "coalesced"
            ) {
                cache_hits += 1;
            }
            input_tokens = input_tokens.saturating_add(ev.input_tokens);
            output_tokens = output_tokens.saturating_add(ev.output_tokens);
            cached_tokens = cached_tokens.saturating_add(ev.cached_tokens);
            cost_nano_usd = cost_nano_usd.saturating_add(ev.cost_nano_usd);
            saved_cost_nano_usd = saved_cost_nano_usd.saturating_add(ev.saved_cost_nano_usd);
            total_latency_ms = total_latency_ms.saturating_add(ev.total_ms);
            min_epoch = min_epoch.min(ev.ts_epoch);
            max_epoch = max_epoch.max(ev.ts_epoch);
        }

        let cache_hit_rate = if total_requests > 0 {
            (cache_hits as f64) / (total_requests as f64)
        } else {
            0.0
        };
        let avg_latency_ms = if total_requests > 0 {
            (total_latency_ms as f64) / (total_requests as f64)
        } else {
            0.0
        };

        let span_secs = if total_requests > 0 && max_epoch > min_epoch {
            (max_epoch - min_epoch).max(3600)
        } else {
            86_400
        };
        let projected_monthly_cost_nano_usd = if cost_nano_usd > 0 {
            ((cost_nano_usd as i128) * (30 * 86_400) / (span_secs as i128)).min(i64::MAX as i128)
                as i64
        } else {
            0
        };

        Ok(FinopsSummary {
            org_id: filter.org_id.clone(),
            total_requests,
            error_count,
            cache_hits,
            cache_hit_rate,
            input_tokens,
            output_tokens,
            cached_tokens,
            cost_nano_usd,
            saved_cost_nano_usd,
            cost_usd: (cost_nano_usd as f64) / 1_000_000_000.0,
            saved_cost_usd: (saved_cost_nano_usd as f64) / 1_000_000_000.0,
            avg_latency_ms,
            projected_monthly_cost_nano_usd,
        })
    }

    pub async fn query_finops_timeseries(
        &self,
        filter: &FinopsFilter,
        granularity: &str,
    ) -> Result<Vec<FinopsTimeseriesBucket>, ConsoleError> {
        let daily = granularity.eq_ignore_ascii_case("daily");
        if !daily && !granularity.eq_ignore_ascii_case("hourly") {
            return Err(ConsoleError::BadRequest(format!(
                "unsupported FinOps granularity `{granularity}`; expected `hourly` or `daily`"
            )));
        }

        if filter.tag_key.is_none() && filter.tag_value.is_none() {
            return self.query_finops_timeseries_rollups(filter, daily).await;
        }

        let events = self.query_finops_events_unbounded(filter, false).await?;
        let mut buckets: BTreeMap<String, FinopsTimeseriesBucket> = BTreeMap::new();
        for ev in events {
            let dt = DateTime::from_timestamp(ev.ts_epoch, 0).unwrap_or_else(Utc::now);
            let bts = if daily {
                dt.format("%Y-%m-%dT00:00:00Z").to_string()
            } else {
                dt.format("%Y-%m-%dT%H:00:00Z").to_string()
            };
            let entry = buckets
                .entry(bts.clone())
                .or_insert_with(|| FinopsTimeseriesBucket {
                    bucket_ts: bts,
                    request_count: 0,
                    error_count: 0,
                    cache_hits: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    cached_tokens: 0,
                    cost_nano_usd: 0,
                    saved_cost_nano_usd: 0,
                    cost_usd: 0.0,
                    saved_cost_usd: 0.0,
                });
            entry.request_count += 1;
            if ev.status_code >= 400 {
                entry.error_count += 1;
            }
            if matches!(
                ev.cache_status.as_str(),
                "hit" | "semantic_hit" | "coalesced"
            ) {
                entry.cache_hits += 1;
            }
            entry.input_tokens += ev.input_tokens;
            entry.output_tokens += ev.output_tokens;
            entry.cached_tokens += ev.cached_tokens;
            entry.cost_nano_usd += ev.cost_nano_usd;
            entry.saved_cost_nano_usd += ev.saved_cost_nano_usd;
            entry.cost_usd = (entry.cost_nano_usd as f64) / 1_000_000_000.0;
            entry.saved_cost_usd = (entry.saved_cost_nano_usd as f64) / 1_000_000_000.0;
        }
        Ok(buckets.into_values().collect())
    }

    async fn query_finops_timeseries_rollups(
        &self,
        filter: &FinopsFilter,
        daily: bool,
    ) -> Result<Vec<FinopsTimeseriesBucket>, ConsoleError> {
        let table = if daily {
            "ai_spend_rollups_daily"
        } else {
            "ai_spend_rollups_hourly"
        };
        let (where_sql, binds) = build_rollup_where(filter, daily);
        let sql = finops_timeseries_rollups_sql(table, &where_sql);

        let rows = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &binds {
                q = q.bind(b);
            }
            let rs = q.fetch_all(p).await?;
            rs.into_iter()
                .map(|r| {
                    let cost_nano: i64 = r.get("cost_nano_usd");
                    let saved_nano: i64 = r.get("saved_cost_nano_usd");
                    FinopsTimeseriesBucket {
                        bucket_ts: r.get("bucket_ts"),
                        request_count: r.get("request_count"),
                        error_count: r.get("error_count"),
                        cache_hits: r.get("cache_hits"),
                        input_tokens: r.get("input_tokens"),
                        output_tokens: r.get("output_tokens"),
                        cached_tokens: r.get("cached_tokens"),
                        cost_nano_usd: cost_nano,
                        saved_cost_nano_usd: saved_nano,
                        cost_usd: (cost_nano as f64) / 1_000_000_000.0,
                        saved_cost_usd: (saved_nano as f64) / 1_000_000_000.0,
                    }
                })
                .collect()
        });
        Ok(rows)
    }

    pub async fn query_finops_breakdown(
        &self,
        filter: &FinopsFilter,
        group_by: &str,
    ) -> Result<Vec<FinopsBreakdownRow>, ConsoleError> {
        let col = match group_by {
            "team" | "team_id" => "team_id",
            "key" | "key_id" => "key_id",
            "model" | "model_served" => "model_served",
            "provider" | "provider_id" => "provider_id",
            "cluster" | "cluster_id" => "cluster_id",
            "end_user" => "end_user",
            other => {
                return Err(ConsoleError::BadRequest(format!(
                    "unsupported FinOps group_by `{other}`; expected team, key, model, provider, cluster, or end_user"
                )));
            }
        };

        if col != "end_user" && filter.tag_key.is_none() && filter.tag_value.is_none() {
            let (where_sql, binds) = build_rollup_where(filter, false);
            let limit = filter.limit.clamp(1, 500);
            let sql = finops_breakdown_rollups_sql(col, &where_sql, limit);

            let rows = on_db!(&self.pool, |p| {
                let mut q = sqlx::query(&sql);
                for b in &binds {
                    q = q.bind(b);
                }
                let rs = q.fetch_all(p).await?;
                rs.into_iter()
                    .map(|r| {
                        let cost_nano: i64 = r.get("cost_nano_usd");
                        let saved_nano: i64 = r.get("saved_cost_nano_usd");
                        FinopsBreakdownRow {
                            key: r.get("grp_key"),
                            request_count: r.get("request_count"),
                            error_count: r.get("error_count"),
                            cache_hits: r.get("cache_hits"),
                            input_tokens: r.get("input_tokens"),
                            output_tokens: r.get("output_tokens"),
                            cached_tokens: r.get("cached_tokens"),
                            cost_nano_usd: cost_nano,
                            saved_cost_nano_usd: saved_nano,
                            cost_usd: (cost_nano as f64) / 1_000_000_000.0,
                            saved_cost_usd: (saved_nano as f64) / 1_000_000_000.0,
                        }
                    })
                    .collect()
            });
            return Ok(rows);
        }

        let events = self.query_finops_events_unbounded(filter, false).await?;
        let mut map: BTreeMap<String, FinopsBreakdownRow> = BTreeMap::new();
        for ev in events {
            let k = match col {
                "team_id" => ev.team_id.clone(),
                "key_id" => ev.key_id.clone(),
                "model_served" => ev.model_served.clone(),
                "provider_id" => ev.provider_id.clone(),
                "end_user" => ev.end_user.clone(),
                _ => ev.cluster_id.clone(),
            };
            let entry = map.entry(k.clone()).or_insert_with(|| FinopsBreakdownRow {
                key: k,
                request_count: 0,
                error_count: 0,
                cache_hits: 0,
                input_tokens: 0,
                output_tokens: 0,
                cached_tokens: 0,
                cost_nano_usd: 0,
                saved_cost_nano_usd: 0,
                cost_usd: 0.0,
                saved_cost_usd: 0.0,
            });
            entry.request_count += 1;
            if ev.status_code >= 400 {
                entry.error_count += 1;
            }
            if matches!(
                ev.cache_status.as_str(),
                "hit" | "semantic_hit" | "coalesced"
            ) {
                entry.cache_hits += 1;
            }
            entry.input_tokens += ev.input_tokens;
            entry.output_tokens += ev.output_tokens;
            entry.cached_tokens += ev.cached_tokens;
            entry.cost_nano_usd += ev.cost_nano_usd;
            entry.saved_cost_nano_usd += ev.saved_cost_nano_usd;
            entry.cost_usd = (entry.cost_nano_usd as f64) / 1_000_000_000.0;
            entry.saved_cost_usd = (entry.saved_cost_nano_usd as f64) / 1_000_000_000.0;
        }
        let mut rows: Vec<FinopsBreakdownRow> = map.into_values().collect();
        rows.sort_by(|a, b| {
            b.cost_nano_usd
                .cmp(&a.cost_nano_usd)
                .then_with(|| a.key.cmp(&b.key))
        });
        rows.truncate(filter.limit.clamp(1, 500) as usize);
        Ok(rows)
    }

    pub async fn query_finops_events(
        &self,
        filter: &FinopsFilter,
    ) -> Result<Vec<AiUsageEventRecord>, ConsoleError> {
        self.query_finops_events_unbounded(filter, true).await
    }

    async fn query_finops_events_unbounded(
        &self,
        filter: &FinopsFilter,
        apply_limit: bool,
    ) -> Result<Vec<AiUsageEventRecord>, ConsoleError> {
        let mut clauses = vec!["org_id = $1".to_owned()];
        let mut text_binds: Vec<String> = vec![filter.org_id.clone()];
        let mut int_binds: Vec<(usize, i64)> = Vec::new();
        let mut idx = 2usize;

        enum BindVal {
            Text(String),
            Int(i64),
        }
        let mut ordered_binds: Vec<BindVal> = vec![BindVal::Text(filter.org_id.clone())];
        let _ = (&mut text_binds, &mut int_binds);

        if let Some(from) = filter.from_epoch {
            clauses.push(format!("ts_epoch >= ${idx}"));
            ordered_binds.push(BindVal::Int(from));
            idx += 1;
        }
        if let Some(to) = filter.to_epoch {
            clauses.push(format!("ts_epoch <= ${idx}"));
            ordered_binds.push(BindVal::Int(to));
            idx += 1;
        }
        if let Some(ref cid) = filter.cluster_id {
            clauses.push(format!("cluster_id = ${idx}"));
            ordered_binds.push(BindVal::Text(cid.clone()));
            idx += 1;
        }
        if let Some(ref tid) = filter.team_id {
            clauses.push(format!("team_id = ${idx}"));
            ordered_binds.push(BindVal::Text(tid.clone()));
            idx += 1;
        }
        if let Some(ref kid) = filter.key_id {
            clauses.push(format!("key_id = ${idx}"));
            ordered_binds.push(BindVal::Text(kid.clone()));
            idx += 1;
        }
        if let Some(ref model) = filter.model_served {
            clauses.push(format!("model_served = ${idx}"));
            ordered_binds.push(BindVal::Text(model.clone()));
            idx += 1;
        }
        if let Some(ref prov) = filter.provider_id {
            clauses.push(format!("provider_id = ${idx}"));
            ordered_binds.push(BindVal::Text(prov.clone()));
            idx += 1;
        }

        // Developer scope restriction when querying without an explicit team/key filter
        if filter.team_id.is_none()
            && filter.key_id.is_none()
            && (filter.developer_team_id.is_some() || filter.developer_key_ids.is_some())
        {
            let mut scope_parts = Vec::new();
            if let Some(ref dev_tid) = filter.developer_team_id {
                scope_parts.push(format!("team_id = ${idx}"));
                ordered_binds.push(BindVal::Text(dev_tid.clone()));
                idx += 1;
            }
            if let Some(ref dev_keys) = filter.developer_key_ids
                && !dev_keys.is_empty()
            {
                let mut ph = Vec::with_capacity(dev_keys.len());
                for k in dev_keys {
                    ph.push(format!("${idx}"));
                    ordered_binds.push(BindVal::Text(k.clone()));
                    idx += 1;
                }
                scope_parts.push(format!("key_id IN ({})", ph.join(", ")));
            }
            if scope_parts.is_empty() {
                return Ok(Vec::new());
            }
            clauses.push(format!("({})", scope_parts.join(" OR ")));
        }

        let limit_clause = if apply_limit && filter.tag_key.is_none() && filter.tag_value.is_none()
        {
            let lim = filter.limit.clamp(1, 5000);
            let off = filter.offset.max(0);
            format!("LIMIT {lim} OFFSET {off}")
        } else {
            String::new()
        };

        let sql = format!(
            "SELECT id, ts, ts_epoch, org_id, cluster_id, trace_id, request_id, team_id, key_id,
                    end_user, endpoint_kind, model_requested, model_served, provider_id, status_code,
                    input_tokens, output_tokens, cached_tokens, reasoning_tokens, cost_nano_usd,
                    saved_cost_nano_usd, ttft_ms, total_ms, cache_status, failover_count,
                    guardrail_action, tags_json
             FROM ai_usage_events
             WHERE {}
             ORDER BY ts_epoch DESC, id ASC
             {limit_clause}",
            clauses.join(" AND ")
        );

        let mut rows: Vec<AiUsageEventRecord> = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql);
            for b in &ordered_binds {
                q = match b {
                    BindVal::Text(s) => q.bind(s),
                    BindVal::Int(i) => q.bind(*i),
                };
            }
            let rs = q.fetch_all(p).await?;
            rs.into_iter().map(row_to_usage_event).collect()
        });

        if filter.tag_key.is_some() || filter.tag_value.is_some() {
            rows.retain(|ev| {
                if let Some(ref tk) = filter.tag_key {
                    match ev.tags.get(tk) {
                        Some(v) => filter.tag_value.as_ref().is_none_or(|tv| tv == v),
                        None => false,
                    }
                } else if let Some(ref tv) = filter.tag_value {
                    ev.tags.values().any(|v| v == tv)
                } else {
                    true
                }
            });
            if apply_limit {
                let off = filter.offset.max(0) as usize;
                let lim = filter.limit.clamp(1, 5000) as usize;
                rows = rows.into_iter().skip(off).take(lim).collect();
            }
        }

        Ok(rows)
    }
}

fn finops_timeseries_rollups_sql(table: &str, where_sql: &str) -> String {
    format!(
        "SELECT bucket_ts,
                CAST(COALESCE(SUM(request_count), 0) AS BIGINT) AS request_count,
                CAST(COALESCE(SUM(error_count), 0) AS BIGINT) AS error_count,
                CAST(COALESCE(SUM(cache_hits), 0) AS BIGINT) AS cache_hits,
                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT) AS input_tokens,
                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT) AS output_tokens,
                CAST(COALESCE(SUM(cached_tokens), 0) AS BIGINT) AS cached_tokens,
                CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT) AS cost_nano_usd,
                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT) AS saved_cost_nano_usd
         FROM {table}
         WHERE {where_sql}
         GROUP BY bucket_ts
         ORDER BY bucket_ts ASC"
    )
}

fn finops_breakdown_rollups_sql(col: &str, where_sql: &str, limit: i64) -> String {
    format!(
        "SELECT {col} AS grp_key,
                CAST(COALESCE(SUM(request_count), 0) AS BIGINT) AS request_count,
                CAST(COALESCE(SUM(error_count), 0) AS BIGINT) AS error_count,
                CAST(COALESCE(SUM(cache_hits), 0) AS BIGINT) AS cache_hits,
                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT) AS input_tokens,
                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT) AS output_tokens,
                CAST(COALESCE(SUM(cached_tokens), 0) AS BIGINT) AS cached_tokens,
                CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT) AS cost_nano_usd,
                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT) AS saved_cost_nano_usd
         FROM ai_spend_rollups_hourly
         WHERE {where_sql}
         GROUP BY {col}
         ORDER BY cost_nano_usd DESC, grp_key ASC
         LIMIT {limit}"
    )
}

fn build_rollup_where(filter: &FinopsFilter, daily: bool) -> (String, Vec<String>) {
    let mut clauses = vec!["org_id = $1".to_owned()];
    let mut binds = vec![filter.org_id.clone()];
    let mut idx = 2usize;

    let fmt = if daily {
        "%Y-%m-%dT00:00:00Z"
    } else {
        "%Y-%m-%dT%H:00:00Z"
    };

    if let Some(from) = filter.from_epoch
        && let Some(dt) = DateTime::from_timestamp(from, 0)
    {
        clauses.push(format!("bucket_ts >= ${idx}"));
        binds.push(dt.format(fmt).to_string());
        idx += 1;
    }
    if let Some(to) = filter.to_epoch
        && let Some(dt) = DateTime::from_timestamp(to, 0)
    {
        clauses.push(format!("bucket_ts <= ${idx}"));
        binds.push(dt.format(fmt).to_string());
        idx += 1;
    }
    if let Some(ref cid) = filter.cluster_id {
        clauses.push(format!("cluster_id = ${idx}"));
        binds.push(cid.clone());
        idx += 1;
    }
    if let Some(ref tid) = filter.team_id {
        clauses.push(format!("team_id = ${idx}"));
        binds.push(tid.clone());
        idx += 1;
    }
    if let Some(ref kid) = filter.key_id {
        clauses.push(format!("key_id = ${idx}"));
        binds.push(kid.clone());
        idx += 1;
    }
    if let Some(ref model) = filter.model_served {
        clauses.push(format!("model_served = ${idx}"));
        binds.push(model.clone());
        idx += 1;
    }
    if let Some(ref prov) = filter.provider_id {
        clauses.push(format!("provider_id = ${idx}"));
        binds.push(prov.clone());
        idx += 1;
    }

    if filter.team_id.is_none()
        && filter.key_id.is_none()
        && (filter.developer_team_id.is_some() || filter.developer_key_ids.is_some())
    {
        let mut scope_parts = Vec::new();
        if let Some(ref dev_tid) = filter.developer_team_id {
            scope_parts.push(format!("team_id = ${idx}"));
            binds.push(dev_tid.clone());
            idx += 1;
        }
        if let Some(ref dev_keys) = filter.developer_key_ids
            && !dev_keys.is_empty()
        {
            let mut ph = Vec::with_capacity(dev_keys.len());
            for k in dev_keys {
                ph.push(format!("${idx}"));
                binds.push(k.clone());
                idx += 1;
            }
            scope_parts.push(format!("key_id IN ({})", ph.join(", ")));
        }
        if scope_parts.is_empty() {
            clauses.push("1 = 0".to_owned());
        } else {
            clauses.push(format!("({})", scope_parts.join(" OR ")));
        }
    }

    (clauses.join(" AND "), binds)
}

fn row_to_ai_budget<R: Row>(r: R) -> AiBudgetRecord
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<f64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let raw_win: String = r.get("budget_window");
    let budget_window = if raw_win.starts_with('{') {
        serde_json::from_str(&raw_win).unwrap_or(Value::String(raw_win))
    } else {
        Value::String(raw_win)
    };
    AiBudgetRecord {
        id: r.get("id"),
        org_id: r.get("org_id"),
        cluster_id: r.get("cluster_id"),
        scope_type: r.get("scope_type"),
        scope_slug: r.get("scope_slug"),
        item_key: r.get("item_key"),
        team_id: r.get("team_id"),
        limit_usd: r.get("limit_usd"),
        soft_limit_usd: r.get("soft_limit_usd"),
        budget_window,
        mode: r.get("mode"),
        enabled: r.get::<i64, _>("enabled") != 0,
        etag: r.get("etag"),
        updated_by: r.get("updated_by"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_ai_pricing<R: Row>(r: R) -> AiPricingOverride
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    AiPricingOverride {
        id: r.get("id"),
        org_id: r.get("org_id"),
        cluster_id: r.get("cluster_id"),
        model_pattern: r.get("model_pattern"),
        pricing: serde_json::from_str(&r.get::<String, _>("pricing_json")).unwrap_or(Value::Null),
        source: r.get("source"),
        etag: r.get("etag"),
        updated_by: r.get("updated_by"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_usage_event<R: Row>(r: R) -> AiUsageEventRecord
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    AiUsageEventRecord {
        id: r.get("id"),
        ts: r.get("ts"),
        ts_epoch: r.get("ts_epoch"),
        org_id: r.get("org_id"),
        cluster_id: r.get("cluster_id"),
        trace_id: r.get("trace_id"),
        request_id: r.get("request_id"),
        team_id: r.get("team_id"),
        key_id: r.get("key_id"),
        end_user: r.get("end_user"),
        endpoint_kind: r.get("endpoint_kind"),
        model_requested: r.get("model_requested"),
        model_served: r.get("model_served"),
        provider_id: r.get("provider_id"),
        status_code: r.get("status_code"),
        input_tokens: r.get("input_tokens"),
        output_tokens: r.get("output_tokens"),
        cached_tokens: r.get("cached_tokens"),
        reasoning_tokens: r.get("reasoning_tokens"),
        cost_nano_usd: r.get("cost_nano_usd"),
        saved_cost_nano_usd: r.get("saved_cost_nano_usd"),
        ttft_ms: r.get("ttft_ms"),
        total_ms: r.get("total_ms"),
        cache_status: r.get("cache_status"),
        failover_count: r.get("failover_count"),
        guardrail_action: r.get("guardrail_action"),
        tags: serde_json::from_str(&r.get::<String, _>("tags_json")).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::db::{ConsoleStoreConfig, CreateClusterInput, InitialBootstrapInput};
    use crate::models::UpsertTeamInput;

    async fn memory_store() -> ConsoleStore {
        ConsoleStore::connect(ConsoleStoreConfig {
            database_url: "sqlite::memory:".to_owned(),
            master_key_encoded: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn virtual_key_rotation_grace_window_and_reaper() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Admin".to_owned(),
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

        let team = store
            .upsert_team(
                &boot.organization.id,
                "ml",
                UpsertTeamInput {
                    name: "ML".to_owned(),
                    budget_usd: Some(500.0),
                    soft_limit_usd: Some(400.0),
                    budget_window: Some("monthly".to_owned()),
                    max_key_budget_usd: Some(100.0),
                    allowed_models: Some(vec!["gpt-4o*".to_owned()]),
                    allowed_providers: Some(vec!["openai".to_owned()]),
                },
                None,
                &actor,
            )
            .await
            .unwrap();

        let created = store
            .create_virtual_key(
                &boot.organization.id,
                CreateVirtualKeyInput {
                    id: None,
                    name: "dev-key".to_owned(),
                    cluster: Some(boot.cluster.slug.clone()),
                    team_id: Some(team.id.clone()),
                    team: None,
                    owner_user_id: Some(boot.user.id.clone()),
                    enabled: true,
                    expires_at: None,
                    allowed_models: vec!["gpt-4o-mini".to_owned()],
                    allowed_providers: vec!["openai".to_owned()],
                    provider_overrides: BTreeMap::new(),
                    rpm: Some(60),
                    tpm: Some(100_000),
                    max_parallel_requests: Some(4),
                    budget_usd: Some(50.0),
                    budget_soft_limit_usd: Some(40.0),
                    budget_window: Some(json!("daily")),
                    model_limits: BTreeMap::new(),
                    metadata: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
                },
                &actor,
            )
            .await
            .unwrap();

        assert!(created.plaintext_key.starts_with("sk-shunt-"));
        assert!(!created.key.in_grace_rotation);

        // Rotate with 1s grace window -> Channel 2 payload contains 2 hashes!
        let rotated = store
            .rotate_virtual_key(&boot.organization.id, &created.key.id, 1, None, &actor)
            .await
            .unwrap();
        assert!(rotated.plaintext_key.starts_with("sk-shunt-"));
        assert_ne!(rotated.plaintext_key, created.plaintext_key);
        assert!(rotated.key.in_grace_rotation);

        let (_, items) = store
            .get_namespace_full_sync(&boot.cluster.id, "ai.virtual_keys")
            .await
            .unwrap();
        let synced = items.get(&created.key.id).unwrap();
        assert_eq!(synced["key_hashes"].as_array().unwrap().len(), 2);
        assert!(synced.get("api_key").is_none());

        // Backdate grace expiry & reap -> Channel 2 payload drops to 1 hash, ETag bumps, audit logged!
        let expired_ts = (Utc::now() - ChronoDuration::seconds(5)).to_rfc3339();
        on_db!(&store.pool, |p| {
            sqlx::query("UPDATE ai_virtual_keys SET previous_key_expires_at = $1 WHERE id = $2")
                .bind(&expired_ts)
                .bind(&created.key.id)
                .execute(p)
                .await
                .unwrap();
        });

        let reaped = store.reap_expired_virtual_key_rotations().await.unwrap();
        assert_eq!(reaped, 1);

        let after_reap = store
            .get_virtual_key(&boot.organization.id, &created.key.id)
            .await
            .unwrap();
        assert!(!after_reap.in_grace_rotation);
        assert_ne!(after_reap.etag, rotated.key.etag);

        let (_, items_after) = store
            .get_namespace_full_sync(&boot.cluster.id, "ai.virtual_keys")
            .await
            .unwrap();
        let synced_after = items_after.get(&created.key.id).unwrap();
        assert_eq!(synced_after["key_hashes"].as_array().unwrap().len(), 1);

        let audits = store.list_admin_audit(20).await.unwrap();
        assert!(
            audits
                .iter()
                .any(|a| a.action == "virtual_key.grace_expire")
        );
        // Plaintext virtual key must NEVER appear in audit log or DB.
        for a in &audits {
            let s = serde_json::to_string(a).unwrap();
            assert!(!s.contains(&created.plaintext_key));
            assert!(!s.contains(&rotated.plaintext_key));
        }

        // Immediate cutover rotation (grace = 0) -> only 1 hash
        let imm = store
            .rotate_virtual_key(&boot.organization.id, &created.key.id, 0, None, &actor)
            .await
            .unwrap();
        assert!(!imm.key.in_grace_rotation);
        assert!(imm.grace_expires_at.is_none());
        let (_, items_imm) = store
            .get_namespace_full_sync(&boot.cluster.id, "ai.virtual_keys")
            .await
            .unwrap();
        assert_eq!(
            items_imm.get(&created.key.id).unwrap()["key_hashes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Revoke -> deleted from control_state_current
        store
            .revoke_virtual_key(&boot.organization.id, &created.key.id, None, &actor)
            .await
            .unwrap();
        let (_, items_rev) = store
            .get_namespace_full_sync(&boot.cluster.id, "ai.virtual_keys")
            .await
            .unwrap();
        assert!(!items_rev.contains_key(&created.key.id));
    }

    #[test]
    fn rbac_team_ceiling_enforcement() {
        let team = Team {
            id: "team_1".to_owned(),
            org_id: "org_1".to_owned(),
            slug: "ml".to_owned(),
            name: "ML".to_owned(),
            budget_usd: Some(200.0),
            soft_limit_usd: Some(150.0),
            budget_window: "monthly".to_owned(),
            max_key_budget_usd: Some(50.0),
            allowed_models: vec!["gpt-4o*".to_owned()],
            allowed_providers: vec!["openai".to_owned()],
            etag: "\"1\"".to_owned(),
            created_at: String::new(),
            updated_at: String::new(),
        };

        assert!(
            enforce_team_key_ceilings(
                &team,
                Some(50.0),
                &["gpt-4o-mini".to_owned()],
                &["openai".to_owned()],
            )
            .is_ok()
        );
        // Missing budget_usd when max_key_budget_usd is set -> 403
        assert!(matches!(
            enforce_team_key_ceilings(
                &team,
                None,
                &["gpt-4o-mini".to_owned()],
                &["openai".to_owned()],
            ),
            Err(ConsoleError::Forbidden(_))
        ));
        // Exceeding max_key_budget_usd -> 403
        assert!(matches!(
            enforce_team_key_ceilings(
                &team,
                Some(51.0),
                &["gpt-4o-mini".to_owned()],
                &["openai".to_owned()],
            ),
            Err(ConsoleError::Forbidden(_))
        ));
        // Wildcard bypass attempt `"*"` or disallowed model -> 403
        assert!(matches!(
            enforce_team_key_ceilings(&team, Some(10.0), &["*".to_owned()], &["openai".to_owned()]),
            Err(ConsoleError::Forbidden(_))
        ));
        assert!(matches!(
            enforce_team_key_ceilings(
                &team,
                Some(10.0),
                &["claude-3-5-sonnet".to_owned()],
                &["openai".to_owned()],
            ),
            Err(ConsoleError::Forbidden(_))
        ));
        // Disallowed provider -> 403
        assert!(matches!(
            enforce_team_key_ceilings(
                &team,
                Some(10.0),
                &["gpt-4o".to_owned()],
                &["anthropic".to_owned()],
            ),
            Err(ConsoleError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn team_cascade_and_delivery_digest_parity() {
        let store = memory_store().await;
        let actor = AuditActor::system("test");
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@acme.dev".to_owned(),
                admin_name: "Admin".to_owned(),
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

        let _cls2 = store
            .create_cluster(
                &boot.organization.id,
                CreateClusterInput {
                    slug: "staging".to_owned(),
                    name: "Staging".to_owned(),
                    description: String::new(),
                    environment: "staging".to_owned(),
                    import_toml: Some(
                        r#"
[server]
listen = "127.0.0.1:0"

[[upstreams]]
name = "up_openai"
endpoints = ["http://127.0.0.1:9000"]

[[routes]]
id = "ai"
path_prefix = "/v1"
upstream = "up_openai"

[[routes.plugins]]
name = "ai-virtual-keys"

[[routes.plugins]]
name = "ai-model-router"
[routes.plugins.config]
default_targets = [{ provider = "openai", upstream = "up_openai", model = "gpt-4o" }]

[[routes.plugins]]
name = "ai-budget"

[[routes.plugins]]
name = "ai-provider-adapter"
[routes.plugins.config.providers.openai]
dialect = "openai_compatible"
"#
                        .to_owned(),
                    ),
                },
                &actor,
            )
            .await
            .unwrap();

        let cls2 = store.get_cluster_by_slug("staging").await.unwrap();
        let rev = store
            .publish_revision(
                &cls2.id,
                crate::db::PublishRevisionInput {
                    ring_selector: "*".to_owned(),
                    notes: "ai sync defaults".to_owned(),
                    strict: false,
                },
                &actor,
            )
            .await
            .unwrap();
        assert!(!rev.compiled_toml.contains("ai.virtual_keys"));

        let bundle = store
            .build_node_delivery_bundle(&cls2.id, rev.revision)
            .await
            .unwrap();
        let digest = store
            .get_revision_delivery_digest(&cls2.id, &boot.organization.id, rev.revision)
            .await
            .unwrap();
        assert_eq!(bundle.digest, digest);
        assert_ne!(rev.digest, bundle.digest);
        assert!(bundle.compiled_toml.contains("ai.virtual_keys"));
        assert!(bundle.compiled_toml.contains("ai.budgets"));
        assert!(bundle.compiled_toml.contains("ai.pricing"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn finops_exact_nano_usd_conservation_across_events_hourly_and_daily(
            specs in prop::collection::vec(
                (
                    0i64..=10_000_000_000i64,
                    0i64..=5_000_000_000i64,
                    0i64..=50_000i64,
                    0i64..=50_000i64,
                    0usize..4usize,
                    0usize..3usize,
                    0usize..3usize,
                    0i64..=172_800i64,
                ),
                1..25
            )
        ) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let store = memory_store().await;
                let base_ts = DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc);
                let teams = ["", "team_a", "team_b", "team_c"];
                let keys = ["", "vk_1", "vk_2"];
                let caches = ["miss", "hit", "semantic_hit"];

                let mut inputs = Vec::with_capacity(specs.len());
                let mut expected_cost = 0i64;
                let mut expected_saved = 0i64;
                let mut expected_in = 0i64;
                let mut expected_out = 0i64;
                let mut expected_hits = 0i64;

                for (i, (cost, saved, in_tok, out_tok, t_i, k_i, c_i, offset)) in specs.into_iter().enumerate() {
                    let ts = (base_ts + ChronoDuration::seconds(offset)).to_rfc3339();
                    let cache_status = caches[c_i].to_owned();
                    if cache_status != "miss" {
                        expected_hits += 1;
                    }
                    expected_cost += cost;
                    expected_saved += saved;
                    expected_in += in_tok;
                    expected_out += out_tok;

                    inputs.push(AiUsageEventInput {
                        id: format!("ev_{i}"),
                        ts,
                        org_id: "org_1".to_owned(),
                        cluster_id: "cls_1".to_owned(),
                        trace_id: format!("tr_{i}"),
                        request_id: format!("req_{i}"),
                        team_id: teams[t_i].to_owned(),
                        key_id: keys[k_i].to_owned(),
                        end_user: "u1".to_owned(),
                        endpoint_kind: "chat_completions".to_owned(),
                        model_requested: "gpt-4o".to_owned(),
                        model_served: "gpt-4o".to_owned(),
                        provider_id: "openai".to_owned(),
                        status_code: 200,
                        input_tokens: in_tok,
                        output_tokens: out_tok,
                        cached_tokens: 0,
                        reasoning_tokens: 0,
                        cost_nano_usd: cost,
                        saved_cost_nano_usd: saved,
                        ttft_ms: Some(120),
                        total_ms: 450,
                        cache_status,
                        failover_count: 0,
                        guardrail_action: "allow".to_owned(),
                        tags: BTreeMap::from([("cost_center".to_owned(), "CC-1".to_owned())]),
                    });
                }

                let inserted = store.ingest_ai_usage_events(&inputs).await.unwrap();
                prop_assert_eq!(inserted, inputs.len());

                // Duplicate replay must be idempotent (0 inserted, zero double counting).
                let dup = store.ingest_ai_usage_events(&inputs).await.unwrap();
                prop_assert_eq!(dup, 0);

                let (ev_cost, ev_saved, ev_in, ev_out): (i64, i64, i64, i64) = on_db!(&store.pool, |p| {
                    sqlx::query_as(
                        "SELECT CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT),
                                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT),
                                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT),
                                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT)
                         FROM ai_usage_events WHERE org_id = 'org_1'",
                    )
                    .fetch_one(p)
                    .await
                    .unwrap()
                });
                let (hr_req, hr_hits, hr_cost, hr_saved, hr_in, hr_out): (i64, i64, i64, i64, i64, i64) = on_db!(&store.pool, |p| {
                    sqlx::query_as(
                        "SELECT CAST(COALESCE(SUM(request_count), 0) AS BIGINT),
                                CAST(COALESCE(SUM(cache_hits), 0) AS BIGINT),
                                CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT),
                                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT),
                                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT),
                                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT)
                         FROM ai_spend_rollups_hourly WHERE org_id = 'org_1'",
                    )
                    .fetch_one(p)
                    .await
                    .unwrap()
                });
                let (dy_req, dy_hits, dy_cost, dy_saved, dy_in, dy_out): (i64, i64, i64, i64, i64, i64) = on_db!(&store.pool, |p| {
                    sqlx::query_as(
                        "SELECT CAST(COALESCE(SUM(request_count), 0) AS BIGINT),
                                CAST(COALESCE(SUM(cache_hits), 0) AS BIGINT),
                                CAST(COALESCE(SUM(cost_nano_usd), 0) AS BIGINT),
                                CAST(COALESCE(SUM(saved_cost_nano_usd), 0) AS BIGINT),
                                CAST(COALESCE(SUM(input_tokens), 0) AS BIGINT),
                                CAST(COALESCE(SUM(output_tokens), 0) AS BIGINT)
                         FROM ai_spend_rollups_daily WHERE org_id = 'org_1'",
                    )
                    .fetch_one(p)
                    .await
                    .unwrap()
                });

                prop_assert_eq!(ev_cost, expected_cost);
                prop_assert_eq!(hr_cost, expected_cost);
                prop_assert_eq!(dy_cost, expected_cost);
                prop_assert_eq!(ev_saved, expected_saved);
                prop_assert_eq!(hr_saved, expected_saved);
                prop_assert_eq!(dy_saved, expected_saved);
                prop_assert_eq!(ev_in, expected_in);
                prop_assert_eq!(hr_in, expected_in);
                prop_assert_eq!(dy_in, expected_in);
                prop_assert_eq!(ev_out, expected_out);
                prop_assert_eq!(hr_out, expected_out);
                prop_assert_eq!(dy_out, expected_out);
                prop_assert_eq!(hr_req, inputs.len() as i64);
                prop_assert_eq!(dy_req, inputs.len() as i64);
                prop_assert_eq!(hr_hits, expected_hits);
                prop_assert_eq!(dy_hits, expected_hits);
                Ok(())
            })?;
        }
    }

    #[test]
    fn finops_rollup_sum_queries_cast_to_bigint() {
        use sqlx::postgres::PgTypeInfo;

        assert!(<i64 as sqlx::Type<sqlx::Postgres>>::compatible(
            &PgTypeInfo::with_name("INT8")
        ));
        assert!(!<i64 as sqlx::Type<sqlx::Postgres>>::compatible(
            &PgTypeInfo::with_name("NUMERIC")
        ));

        let ts_sql = finops_timeseries_rollups_sql("ai_spend_rollups_hourly", "org_id = $1");
        let bd_sql = finops_breakdown_rollups_sql("model_served", "org_id = $1", 100);
        let cols = [
            "request_count",
            "error_count",
            "cache_hits",
            "input_tokens",
            "output_tokens",
            "cached_tokens",
            "cost_nano_usd",
            "saved_cost_nano_usd",
        ];
        for sql in [&ts_sql, &bd_sql] {
            assert_eq!(
                sql.matches("SUM(").count(),
                sql.matches("AS BIGINT)").count(),
                "every SUM(...) expression must be explicitly cast AS BIGINT: {sql}"
            );
            for col in cols {
                let expected = format!("CAST(COALESCE(SUM({col}), 0) AS BIGINT) AS {col}");
                assert!(
                    sql.contains(&expected),
                    "missing `{expected}` in FinOps rollup SQL: {sql}"
                );
            }
        }
    }
}
