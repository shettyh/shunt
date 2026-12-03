use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use shunt_mcp::{
    ApprovalRuleEntry, ArgumentRuleConfig, McpGuardrailsConfig, McpPolicyDryRunInput,
    evaluate_mcp_policy_dry_run,
};
use sqlx::Row;

use crate::crypto::{compute_etag, generate_secret_token, new_id, validate_slug};
use crate::db::{ConsoleStore, WriteTx, check_if_match, now_rfc3339, on_db, on_tx};
use crate::error::ConsoleError;
use crate::models::{
    AuditActor, ClusterBusEvent, ConvergenceStatus, CreateMcpApprovalRpcInput,
    CreateMcpKillSwitchInput, McpAgentAcl, McpAgentMutationResult, McpApprovalConsumeResponse,
    McpApprovalDecisionInput, McpApprovalDecisionResult, McpApprovalRecord, McpApprovalRpcResponse,
    McpCatalogEntry, McpCatalogReportRequest, McpCatalogReportResponse, McpIncidentRecord,
    McpKillSwitchMutationResult, McpKillSwitchRecord, McpRiskLevel, RecordMcpIncidentInput,
    ResolveMcpIncidentInput, UpsertMcpAgentInput,
};
use crate::rbac::Role;

const DEFAULT_PENDING_APPROVAL_TTL_SECS: i64 = 300;
const DEFAULT_SINGLE_USE_GRANT_TTL_SECS: u64 = 300;
const DEFAULT_SESSION_GRANT_TTL_SECS: u64 = 900;

/// Compiled MCP agent inputs returned by `load_mcp_agent_for_policy_test` and
/// `acl_to_policy_inputs` for `POST .../mcp/policy:test`.
#[derive(Debug, Clone)]
pub struct McpAgentPolicyInputs {
    pub enabled: bool,
    pub principal: shunt_mcp::McpPrincipal,
    pub require_approval_tools: Vec<ApprovalRuleEntry>,
    pub argument_rules: Vec<ArgumentRuleConfig>,
}

struct HoldWaiterGuard<'a> {
    store: &'a ConsoleStore,
    approval_id: String,
    released: bool,
}

impl<'a> HoldWaiterGuard<'a> {
    fn register(store: &'a ConsoleStore, approval_id: &str) -> Self {
        let mut map = store
            .active_hold_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *map.entry(approval_id.to_owned()).or_insert(0) += 1;
        Self {
            store,
            approval_id: approval_id.to_owned(),
            released: false,
        }
    }

    fn release(mut self) -> usize {
        self.released = true;
        Self::decrement(&self.store.active_hold_waiters, &self.approval_id)
    }

    fn decrement(lock: &std::sync::Mutex<HashMap<String, usize>>, approval_id: &str) -> usize {
        let mut map = lock.lock().unwrap_or_else(|e| e.into_inner());
        match map.get_mut(approval_id) {
            Some(cnt) if *cnt > 1 => {
                *cnt -= 1;
                *cnt
            }
            Some(_) => {
                map.remove(approval_id);
                0
            }
            None => 0,
        }
    }
}

impl Drop for HoldWaiterGuard<'_> {
    fn drop(&mut self) {
        if !self.released {
            Self::decrement(&self.store.active_hold_waiters, &self.approval_id);
        }
    }
}

fn parse_expires_input(
    expires_at: Option<&Value>,
    ttl_secs: Option<u64>,
) -> Result<(Option<String>, Option<i64>), ConsoleError> {
    if let Some(ttl) = ttl_secs {
        let clamped = ttl.clamp(1, 31_536_000) as i64;
        let epoch = Utc::now().timestamp() + clamped;
        let dt = DateTime::from_timestamp(epoch, 0)
            .ok_or_else(|| ConsoleError::BadRequest("invalid ttl_secs".to_owned()))?;
        return Ok((Some(dt.to_rfc3339()), Some(epoch)));
    }
    let Some(val) = expires_at else {
        return Ok((None, None));
    };
    if val.is_null() {
        return Ok((None, None));
    }
    if let Some(secs) = val.as_u64() {
        let epoch = i64::try_from(secs)
            .map_err(|_| ConsoleError::BadRequest("expires_at out of range".to_owned()))?;
        let dt = DateTime::from_timestamp(epoch, 0)
            .ok_or_else(|| ConsoleError::BadRequest("invalid expires_at timestamp".to_owned()))?;
        return Ok((Some(dt.to_rfc3339()), Some(epoch)));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok((None, None));
        }
        if let Ok(secs) = trimmed.parse::<u64>() {
            let epoch = i64::try_from(secs)
                .map_err(|_| ConsoleError::BadRequest("expires_at out of range".to_owned()))?;
            let dt = DateTime::from_timestamp(epoch, 0).ok_or_else(|| {
                ConsoleError::BadRequest("invalid expires_at timestamp".to_owned())
            })?;
            return Ok((Some(dt.to_rfc3339()), Some(epoch)));
        }
        let dt = DateTime::parse_from_rfc3339(trimmed)
            .map_err(|e| ConsoleError::BadRequest(format!("invalid expires_at RFC 3339: {e}")))?
            .with_timezone(&Utc);
        return Ok((Some(dt.to_rfc3339()), Some(dt.timestamp())));
    }
    Err(ConsoleError::BadRequest(
        "expires_at must be an RFC 3339 string or Unix epoch integer".to_owned(),
    ))
}

fn tokenize_mcp_words(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = raw.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if !cur.is_empty() && ch.is_ascii_uppercase() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() || next_is_lower {
                tokens.push(std::mem::take(&mut cur));
            }
        }
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn tokens_match_keyword(tokens: &[String], kw: &str) -> bool {
    if kw.contains('_') {
        let parts: Vec<&str> = kw.split('_').collect();
        tokens
            .windows(parts.len())
            .any(|w| w.iter().map(String::as_str).eq(parts.iter().copied()))
    } else {
        tokens.iter().any(|t| t == kw)
    }
}

fn classify_mcp_item_risk(kind: &str, name: &str, description: &str, raw: &Value) -> &'static str {
    let base_raw = name.rsplit("__").next().unwrap_or(name);
    let base_name = base_raw.to_ascii_lowercase();
    let name_tokens = tokenize_mcp_words(base_raw);
    let annotations = raw.get("annotations");

    if annotations
        .and_then(|a| a.get("destructiveHint"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return "destructive";
    }

    const DESTRUCTIVE_KEYWORDS: &[&str] = &[
        "delete",
        "remove",
        "drop",
        "destroy",
        "purge",
        "truncate",
        "exec",
        "shell",
        "run_command",
        "transfer",
        "merge_pr",
        "force_push",
        "kill",
        "terminate",
    ];
    if DESTRUCTIVE_KEYWORDS
        .iter()
        .any(|kw| tokens_match_keyword(&name_tokens, kw))
    {
        return "destructive";
    }

    if annotations
        .and_then(|a| a.get("readOnlyHint"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return "read_only";
    }

    if kind == "resource" || kind == "prompt" {
        return "read_only";
    }

    const READ_ONLY_PREFIXES: &[&str] = &[
        "list_",
        "get_",
        "read_",
        "search_",
        "fetch_",
        "describe_",
        "show_",
        "lookup_",
        "find_",
        "check_",
        "query_",
    ];
    let has_read_only_prefix = READ_ONLY_PREFIXES.iter().any(|p| base_name.starts_with(p))
        || name_tokens.first().is_some_and(|first| {
            matches!(
                first.as_str(),
                "list"
                    | "get"
                    | "read"
                    | "search"
                    | "fetch"
                    | "describe"
                    | "show"
                    | "lookup"
                    | "find"
                    | "check"
                    | "query"
            )
        });

    let desc_tokens = tokenize_mcp_words(description);
    const WRITE_KEYWORDS: &[&str] = &[
        "create", "update", "upsert", "write", "put", "post", "patch", "set", "send", "add",
        "edit", "modify", "insert", "comment", "commit", "open_pr", "publish",
    ];
    if WRITE_KEYWORDS.iter().any(|kw| {
        tokens_match_keyword(&name_tokens, kw)
            || (!has_read_only_prefix && tokens_match_keyword(&desc_tokens, kw))
    }) {
        return "write";
    }

    "read_only"
}

fn join_namespaced(server: &str, raw: &str) -> String {
    if raw.contains("__") {
        raw.to_owned()
    } else {
        format!("{server}__{raw}")
    }
}

fn normalize_sha256_hash(raw: &str) -> Result<String, ConsoleError> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(format!("sha256:{}", hex.to_ascii_lowercase()));
        }
        return Err(ConsoleError::BadRequest(format!(
            "invalid sha256 key hash `{trimmed}`"
        )));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(format!("sha256:{}", trimmed.to_ascii_lowercase()));
    }
    Err(ConsoleError::BadRequest(format!(
        "key_hashes entries must be `sha256:<64-hex>`: `{trimmed}`"
    )))
}

fn validate_tool_arg_rules(
    rules: &BTreeMap<String, Value>,
) -> Result<Vec<ArgumentRuleConfig>, ConsoleError> {
    let mut parsed = Vec::with_capacity(rules.len());
    for (tool, raw_rule) in rules {
        let mut obj = raw_rule.as_object().cloned().ok_or_else(|| {
            ConsoleError::BadRequest(format!("tool_arg_rules[`{tool}`] must be a JSON object"))
        })?;
        obj.entry("tool".to_owned())
            .or_insert_with(|| Value::String(tool.clone()));
        let cfg: ArgumentRuleConfig = serde_json::from_value(Value::Object(obj)).map_err(|e| {
            ConsoleError::BadRequest(format!("invalid tool_arg_rules[`{tool}`]: {e}"))
        })?;
        parsed.push(cfg);
    }
    if !parsed.is_empty() {
        evaluate_mcp_policy_dry_run(
            &McpGuardrailsConfig::default(),
            &McpPolicyDryRunInput {
                tool: "__validate__".to_owned(),
                arguments: json!({}),
                agent_argument_rules: parsed.clone(),
                ..McpPolicyDryRunInput::default()
            },
        )
        .map_err(|e| ConsoleError::BadRequest(format!("invalid tool_arg_rules regex: {e}")))?;
    }
    Ok(parsed)
}

fn validate_require_approval_tools(raw: &[Value]) -> Result<(), ConsoleError> {
    for (idx, item) in raw.iter().enumerate() {
        serde_json::from_value::<ApprovalRuleEntry>(item.clone()).map_err(|e| {
            ConsoleError::BadRequest(format!("invalid require_approval_tools[{idx}]: {e}"))
        })?;
    }
    Ok(())
}

struct AgentAclRow {
    id: String,
    org_id: String,
    cluster_id: String,
    agent_id: String,
    name: String,
    team_id: Option<String>,
    auth_kind: String,
    key_prefix: Option<String>,
    current_key_hash: Option<String>,
    auth_config_json: String,
    enabled: i64,
    allowed_servers_json: String,
    allowed_tools_json: String,
    denied_tools_json: String,
    hidden_tools_json: String,
    allowed_resources_json: String,
    allowed_prompts_json: String,
    allowed_methods_json: String,
    require_approval_tools_json: String,
    tool_arg_rules_json: String,
    rate_limits_json: String,
    metadata_json: String,
    etag: String,
    updated_by: String,
    created_at: String,
    updated_at: String,
}

impl AgentAclRow {
    fn from_row<R: Row>(r: R) -> Self
    where
        for<'r> &'r str: sqlx::ColumnIndex<R>,
        for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        for<'r> i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    {
        Self {
            id: r.get("id"),
            org_id: r.get("org_id"),
            cluster_id: r.get("cluster_id"),
            agent_id: r.get("agent_id"),
            name: r.get("name"),
            team_id: r.get("team_id"),
            auth_kind: r.get("auth_kind"),
            key_prefix: r.get("key_prefix"),
            current_key_hash: r.get("current_key_hash"),
            auth_config_json: r.get("auth_config_json"),
            enabled: r.get("enabled"),
            allowed_servers_json: r.get("allowed_servers_json"),
            allowed_tools_json: r.get("allowed_tools_json"),
            denied_tools_json: r.get("denied_tools_json"),
            hidden_tools_json: r.get("hidden_tools_json"),
            allowed_resources_json: r.get("allowed_resources_json"),
            allowed_prompts_json: r.get("allowed_prompts_json"),
            allowed_methods_json: r.get("allowed_methods_json"),
            require_approval_tools_json: r.get("require_approval_tools_json"),
            tool_arg_rules_json: r.get("tool_arg_rules_json"),
            rate_limits_json: r.get("rate_limits_json"),
            metadata_json: r.get("metadata_json"),
            etag: r.get("etag"),
            updated_by: r.get("updated_by"),
            created_at: r.get("created_at"),
            updated_at: r.get("updated_at"),
        }
    }

    fn to_public(&self, team_slug: Option<String>) -> McpAgentAcl {
        // Never expose `current_key_hash` in public REST responses; surface non-secret auth metadata.
        let mut auth_cfg: Value =
            serde_json::from_str(&self.auth_config_json).unwrap_or_else(|_| json!({}));
        if let Some(obj) = auth_cfg.as_object_mut() {
            let hash_count = obj
                .get("hashes")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or_else(|| usize::from(self.current_key_hash.is_some()));
            obj.remove("hashes");
            if hash_count > 0 {
                obj.insert("hash_count".to_owned(), json!(hash_count));
            }
        }
        McpAgentAcl {
            id: self.id.clone(),
            org_id: self.org_id.clone(),
            cluster_id: self.cluster_id.clone(),
            agent_id: self.agent_id.clone(),
            name: self.name.clone(),
            team_id: self.team_id.clone(),
            team_slug,
            auth_kind: self.auth_kind.clone(),
            key_prefix: self.key_prefix.clone(),
            auth_config: auth_cfg,
            enabled: self.enabled != 0,
            allowed_servers: serde_json::from_str(&self.allowed_servers_json).unwrap_or_default(),
            allowed_tools: serde_json::from_str(&self.allowed_tools_json).unwrap_or_default(),
            denied_tools: serde_json::from_str(&self.denied_tools_json).unwrap_or_default(),
            hidden_tools: serde_json::from_str(&self.hidden_tools_json).unwrap_or_default(),
            allowed_resources: serde_json::from_str(&self.allowed_resources_json)
                .unwrap_or_default(),
            allowed_prompts: serde_json::from_str(&self.allowed_prompts_json).unwrap_or_default(),
            allowed_methods: serde_json::from_str(&self.allowed_methods_json).unwrap_or_default(),
            require_approval_tools: serde_json::from_str(&self.require_approval_tools_json)
                .unwrap_or_default(),
            tool_arg_rules: serde_json::from_str(&self.tool_arg_rules_json).unwrap_or_default(),
            rate_limits: serde_json::from_str(&self.rate_limits_json).unwrap_or_else(|_| json!({})),
            metadata: serde_json::from_str(&self.metadata_json).unwrap_or_default(),
            etag: self.etag.clone(),
            updated_by: self.updated_by.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }

    fn to_synced_payload(&self, team_slug: Option<&str>) -> Value {
        let mut auth_obj = serde_json::from_str::<Value>(&self.auth_config_json)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        auth_obj.remove("hash_count");
        auth_obj.insert("kind".to_owned(), json!(self.auth_kind));
        let mut hashes: Vec<String> = auth_obj
            .get("hashes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(ref h) = self.current_key_hash
            && !hashes.contains(h)
        {
            hashes.insert(0, h.clone());
        }
        if !hashes.is_empty() {
            auth_obj.insert("hashes".to_owned(), json!(hashes));
        }

        let allowed_servers: Vec<String> =
            serde_json::from_str(&self.allowed_servers_json).unwrap_or_default();
        let allowed_tools: Vec<String> =
            serde_json::from_str(&self.allowed_tools_json).unwrap_or_default();
        let denied_tools: Vec<String> =
            serde_json::from_str(&self.denied_tools_json).unwrap_or_default();
        let hidden_tools: Vec<String> =
            serde_json::from_str(&self.hidden_tools_json).unwrap_or_default();
        let allowed_resources: Vec<String> =
            serde_json::from_str(&self.allowed_resources_json).unwrap_or_default();
        let allowed_prompts: Vec<String> =
            serde_json::from_str(&self.allowed_prompts_json).unwrap_or_default();
        let allowed_methods: Vec<String> =
            serde_json::from_str(&self.allowed_methods_json).unwrap_or_default();
        let require_approval_tools: Vec<Value> =
            serde_json::from_str(&self.require_approval_tools_json).unwrap_or_default();
        let tool_arg_rules: BTreeMap<String, Value> =
            serde_json::from_str(&self.tool_arg_rules_json).unwrap_or_default();
        let rate_limits: Value =
            serde_json::from_str(&self.rate_limits_json).unwrap_or_else(|_| json!({}));
        let metadata: BTreeMap<String, String> =
            serde_json::from_str(&self.metadata_json).unwrap_or_default();

        json!({
            "id": self.agent_id,
            "name": self.name,
            "team": team_slug,
            "agent_id": self.agent_id,
            "enabled": self.enabled != 0,
            "auth": Value::Object(auth_obj),
            "allowed_servers": allowed_servers,
            "allowed_tools": allowed_tools,
            "denied_tools": denied_tools,
            "hidden_tools": hidden_tools,
            "allowed_resources": allowed_resources,
            "allowed_prompts": allowed_prompts,
            "allowed_methods": allowed_methods,
            "require_approval_tools": require_approval_tools,
            "tool_arg_rules": tool_arg_rules,
            "rate_limits": rate_limits,
            "metadata": metadata,
        })
    }
}

fn approval_from_row<R: Row>(r: R) -> McpApprovalRecord
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<i64>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let args_json: String = r.get("arguments_redacted_json");
    let roles_json: String = r.get("approver_roles_json");
    let allow_session: i64 = r.get("allow_session_grant");
    let wait_secs: i64 = r.get("wait_timeout_secs");
    let expires_epoch: Option<i64> = r.get("expires_epoch");
    let max_uses: i64 = r.get("max_uses");
    let uses_count: i64 = r.get("uses_count");

    McpApprovalRecord {
        id: r.get("id"),
        org_id: r.get("org_id"),
        cluster_id: r.get("cluster_id"),
        principal_id: r.get("principal_id"),
        server_name: r.get("server_name"),
        tool_name: r.get("tool_name"),
        canonical_args_sha256: r.get("canonical_args_sha256"),
        arguments_redacted: serde_json::from_str(&args_json).unwrap_or_else(|_| json!({})),
        mode: r.get("mode"),
        wait_timeout_secs: u64::try_from(wait_secs.max(0)).unwrap_or(60),
        session_id: r.get("session_id"),
        approver_roles: serde_json::from_str(&roles_json).unwrap_or_default(),
        allow_session_grant: allow_session != 0,
        status: r.get("status"),
        grant_scope: r.get("grant_scope"),
        decided_by: r.get("decided_by"),
        decided_at: r.get("decided_at"),
        rationale: r.get("rationale"),
        expires_at: r.get("expires_at"),
        expires_epoch: expires_epoch.and_then(|e| u64::try_from(e).ok()),
        max_uses: u64::try_from(max_uses.max(0)).unwrap_or(1),
        uses_count: u64::try_from(uses_count.max(0)).unwrap_or(0),
        consumed_at: r.get("consumed_at"),
        consumed_by_node_id: r.get("consumed_by_node_id"),
        requested_by_node_id: r.get("requested_by_node_id"),
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn kill_switch_from_row<R: Row>(r: R) -> McpKillSwitchRecord
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<i64>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let active_i64: i64 = r.get("active");
    let expires_epoch: Option<i64> = r.get("expires_epoch");
    McpKillSwitchRecord {
        id: r.get("id"),
        org_id: r.get("org_id"),
        cluster_id: r.get("cluster_id"),
        scope: r.get("scope"),
        target: r.get("target"),
        reason: r.get("reason"),
        created_by: r.get("created_by"),
        expires_at: r.get("expires_at"),
        expires_epoch: expires_epoch.and_then(|e| u64::try_from(e).ok()),
        active: active_i64 != 0,
        lifted_by: r.get("lifted_by"),
        lifted_at: r.get("lifted_at"),
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn incident_from_row<R: Row>(r: R) -> McpIncidentRecord
where
    for<'r> &'r str: sqlx::ColumnIndex<R>,
    for<'r> String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    for<'r> Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let metadata_json: String = r.get("metadata_json");
    McpIncidentRecord {
        id: r.get("id"),
        org_id: r.get("org_id"),
        cluster_id: r.get("cluster_id"),
        node_id: r.get("node_id"),
        kind: r.get("kind"),
        severity: r.get("severity"),
        principal_id: r.get("principal_id"),
        session_id: r.get("session_id"),
        server_name: r.get("server_name"),
        tool_name: r.get("tool_name"),
        detail: r.get("detail"),
        metadata: serde_json::from_str(&metadata_json).unwrap_or_else(|_| json!({})),
        status: r.get("status"),
        kill_switch_id: r.get("kill_switch_id"),
        resolved_by: r.get("resolved_by"),
        resolved_at: r.get("resolved_at"),
        etag: r.get("etag"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

impl ConsoleStore {
    // =========================================================================
    // Channel 3 & Console MCP Catalog (`mcp_node_catalog_states`, `mcp_catalog_entries`)
    // =========================================================================

    pub async fn ingest_node_mcp_catalog(
        &self,
        node_id: &str,
        cluster_id: &str,
        req: McpCatalogReportRequest,
    ) -> Result<McpCatalogReportResponse, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let catalog_hash = req.catalog_hash.trim().to_owned();
        if catalog_hash.is_empty() {
            return Err(ConsoleError::BadRequest(
                "catalog_hash cannot be empty".to_owned(),
            ));
        }

        let existing_hash: Option<String> = on_db!(&self.pool, |p| {
            sqlx::query_scalar(
                "SELECT catalog_hash FROM mcp_node_catalog_states WHERE node_id = $1 AND cluster_id = $2",
            )
            .bind(node_id)
            .bind(cluster_id)
            .fetch_optional(p)
            .await?
        });

        if existing_hash.as_deref() == Some(catalog_hash.as_str()) {
            return Ok(McpCatalogReportResponse {
                deduplicated: true,
                updated_entries: 0,
                catalog_hash,
            });
        }

        let now = now_rfc3339();
        let mut normalized_items: Vec<(
            String,
            String,
            String,
            String,
            String,
            String,
            &'static str,
        )> = Vec::new();
        let mut reported_servers = HashSet::new();

        for srv in &req.servers {
            let server_name = srv.server.trim();
            if server_name.is_empty() {
                continue;
            }
            reported_servers.insert(server_name.to_owned());

            for tool in &srv.tools {
                let Some(item_name) = tool
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let namespaced = join_namespaced(server_name, item_name);
                let desc = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let schema_val = tool
                    .get("inputSchema")
                    .or_else(|| tool.get("input_schema"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let schema_json = serde_json::to_string(&schema_val)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                let risk = classify_mcp_item_risk("tool", item_name, &desc, tool);
                normalized_items.push((
                    server_name.to_owned(),
                    "tool".to_owned(),
                    item_name.to_owned(),
                    namespaced,
                    desc,
                    schema_json,
                    risk,
                ));
            }

            for res in &srv.resources {
                let Some(item_name) = res
                    .get("uri")
                    .or_else(|| res.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let desc = res
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let schema_json = serde_json::to_string(res)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                let risk = classify_mcp_item_risk("resource", item_name, &desc, res);
                normalized_items.push((
                    server_name.to_owned(),
                    "resource".to_owned(),
                    item_name.to_owned(),
                    item_name.to_owned(),
                    desc,
                    schema_json,
                    risk,
                ));
            }

            for prompt in &srv.prompts {
                let Some(item_name) = prompt
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let namespaced = join_namespaced(server_name, item_name);
                let desc = prompt
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let schema_val = prompt
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                let schema_json = serde_json::to_string(&schema_val)
                    .map_err(|e| ConsoleError::Internal(e.to_string()))?;
                let risk = classify_mcp_item_risk("prompt", item_name, &desc, prompt);
                normalized_items.push((
                    server_name.to_owned(),
                    "prompt".to_owned(),
                    item_name.to_owned(),
                    namespaced,
                    desc,
                    schema_json,
                    risk,
                ));
            }
        }

        let server_count = reported_servers.len() as i64;
        let item_count = normalized_items.len() as i64;

        let mut wtx = self.begin_write_tx().await?;
        let tx_existing_hash: Option<String> = on_tx!(&mut wtx, |tx| {
            sqlx::query_scalar(
                "SELECT catalog_hash FROM mcp_node_catalog_states WHERE node_id = $1 AND cluster_id = $2",
            )
            .bind(node_id)
            .bind(cluster_id)
            .fetch_optional(&mut **tx)
            .await?
        });
        if tx_existing_hash.as_deref() == Some(catalog_hash.as_str()) {
            return Ok(McpCatalogReportResponse {
                deduplicated: true,
                updated_entries: 0,
                catalog_hash,
            });
        }

        on_tx!(&mut wtx, |tx| {
            // Replace only this node's presence rows so other nodes' tools are never wiped.
            sqlx::query(
                "DELETE FROM mcp_node_catalog_items WHERE node_id = $1 AND cluster_id = $2",
            )
            .bind(node_id)
            .bind(cluster_id)
            .execute(&mut **tx)
            .await?;

            for (
                server_name,
                item_kind,
                item_name,
                namespaced_name,
                description,
                schema_json,
                risk_level,
            ) in &normalized_items
            {
                sqlx::query(
                    "INSERT INTO mcp_node_catalog_items
                        (node_id, cluster_id, server_name, item_kind, item_name, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT (node_id, server_name, item_kind, item_name) DO UPDATE SET
                        updated_at = excluded.updated_at",
                )
                .bind(node_id)
                .bind(cluster_id)
                .bind(server_name)
                .bind(item_kind)
                .bind(item_name)
                .bind(&now)
                .execute(&mut **tx)
                .await
                .map(|_| ())?;

                let id = new_id("mcpe");
                let etag = compute_etag(
                    format!("{cluster_id}:{server_name}:{item_kind}:{item_name}:{catalog_hash}")
                        .as_bytes(),
                );
                sqlx::query(
                    "INSERT INTO mcp_catalog_entries
                        (id, org_id, cluster_id, server_name, item_kind, item_name, namespaced_name,
                         description, schema_json, risk_level, risk_source, etag,
                         last_reported_by_node_id, last_catalog_hash, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'auto', $11, $12, $13, $14, $14)
                     ON CONFLICT (cluster_id, server_name, item_kind, item_name) DO UPDATE SET
                        namespaced_name = excluded.namespaced_name,
                        description = excluded.description,
                        schema_json = excluded.schema_json,
                        risk_level = CASE
                            WHEN mcp_catalog_entries.risk_source = 'manual' THEN mcp_catalog_entries.risk_level
                            ELSE excluded.risk_level
                        END,
                        etag = excluded.etag,
                        last_reported_by_node_id = excluded.last_reported_by_node_id,
                        last_catalog_hash = excluded.last_catalog_hash,
                        updated_at = excluded.updated_at",
                )
                .bind(&id)
                .bind(&cluster.org_id)
                .bind(cluster_id)
                .bind(server_name)
                .bind(item_kind)
                .bind(item_name)
                .bind(namespaced_name)
                .bind(description)
                .bind(schema_json)
                .bind(risk_level)
                .bind(&etag)
                .bind(node_id)
                .bind(&catalog_hash)
                .bind(&now)
                .execute(&mut **tx)
                .await
                .map(|_| ())?;
            }

            // Prune cluster catalog entries only when zero active nodes still report them.
            sqlx::query(
                "DELETE FROM mcp_catalog_entries
                 WHERE cluster_id = $1
                   AND NOT EXISTS (
                       SELECT 1 FROM mcp_node_catalog_items i
                       WHERE i.cluster_id = mcp_catalog_entries.cluster_id
                         AND i.server_name = mcp_catalog_entries.server_name
                         AND i.item_kind = mcp_catalog_entries.item_kind
                         AND i.item_name = mcp_catalog_entries.item_name
                   )",
            )
            .bind(cluster_id)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "INSERT INTO mcp_node_catalog_states (node_id, cluster_id, catalog_hash, server_count, item_count, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (node_id) DO UPDATE SET
                    cluster_id = excluded.cluster_id,
                    catalog_hash = excluded.catalog_hash,
                    server_count = excluded.server_count,
                    item_count = excluded.item_count,
                    updated_at = excluded.updated_at",
            )
            .bind(node_id)
            .bind(cluster_id)
            .bind(&catalog_hash)
            .bind(server_count)
            .bind(item_count)
            .bind(&now)
            .execute(&mut **tx)
            .await?;
        });
        wtx.commit().await?;

        Ok(McpCatalogReportResponse {
            deduplicated: false,
            updated_entries: normalized_items.len(),
            catalog_hash,
        })
    }

    pub async fn list_mcp_catalog(
        &self,
        cluster_id: &str,
        server_filter: Option<&str>,
        kind_filter: Option<&str>,
        risk_filter: Option<&str>,
        search_filter: Option<&str>,
    ) -> Result<Vec<McpCatalogEntry>, ConsoleError> {
        let mut entries: Vec<McpCatalogEntry> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, server_name, item_kind, item_name, namespaced_name,
                        description, schema_json, risk_level, risk_source, etag,
                        last_reported_by_node_id, last_catalog_hash, created_at, updated_at
                 FROM mcp_catalog_entries
                 WHERE cluster_id = $1
                 ORDER BY server_name ASC, item_kind ASC, item_name ASC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| {
                    let schema_str: String = r.get("schema_json");
                    McpCatalogEntry {
                        id: r.get("id"),
                        org_id: r.get("org_id"),
                        cluster_id: r.get("cluster_id"),
                        server_name: r.get("server_name"),
                        item_kind: r.get("item_kind"),
                        item_name: r.get("item_name"),
                        namespaced_name: r.get("namespaced_name"),
                        description: r.get("description"),
                        schema: serde_json::from_str(&schema_str).unwrap_or_else(|_| json!({})),
                        risk_level: r.get("risk_level"),
                        risk_source: r.get("risk_source"),
                        ungoverned: false,
                        etag: r.get("etag"),
                        last_reported_by_node_id: r.get("last_reported_by_node_id"),
                        last_catalog_hash: r.get("last_catalog_hash"),
                        created_at: r.get("created_at"),
                        updated_at: r.get("updated_at"),
                    }
                })
                .collect()
        });

        let srv_f = server_filter.map(str::trim).filter(|s| !s.is_empty());
        let kind_f = kind_filter.map(str::trim).filter(|s| !s.is_empty());
        let risk_f = risk_filter
            .and_then(McpRiskLevel::parse)
            .map(|r| r.as_str().to_owned());
        let search_f = search_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        entries.retain(|e| {
            if let Some(s) = srv_f
                && e.server_name != s
            {
                return false;
            }
            if let Some(k) = kind_f
                && e.item_kind != k
            {
                return false;
            }
            if let Some(ref r) = risk_f
                && e.risk_level != *r
            {
                return false;
            }
            if let Some(ref q) = search_f
                && !e.namespaced_name.to_ascii_lowercase().contains(q)
                && !e.item_name.to_ascii_lowercase().contains(q)
                && !e.description.to_ascii_lowercase().contains(q)
            {
                return false;
            }
            true
        });

        Ok(entries)
    }

    pub async fn update_mcp_catalog_risk(
        &self,
        cluster_id: &str,
        entry_id: &str,
        risk_level: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<McpCatalogEntry, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let risk = McpRiskLevel::parse(risk_level).ok_or_else(|| {
            ConsoleError::BadRequest(format!(
                "invalid risk_level `{risk_level}`; expected read_only, write, or destructive"
            ))
        })?;

        let existing: Option<McpCatalogEntry> = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, server_name, item_kind, item_name, namespaced_name,
                        description, schema_json, risk_level, risk_source, etag,
                        last_reported_by_node_id, last_catalog_hash, created_at, updated_at
                 FROM mcp_catalog_entries
                 WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(entry_id)
            .fetch_optional(p)
            .await?
            .map(|r| {
                let schema_str: String = r.get("schema_json");
                McpCatalogEntry {
                    id: r.get("id"),
                    org_id: r.get("org_id"),
                    cluster_id: r.get("cluster_id"),
                    server_name: r.get("server_name"),
                    item_kind: r.get("item_kind"),
                    item_name: r.get("item_name"),
                    namespaced_name: r.get("namespaced_name"),
                    description: r.get("description"),
                    schema: serde_json::from_str(&schema_str).unwrap_or_else(|_| json!({})),
                    risk_level: r.get("risk_level"),
                    risk_source: r.get("risk_source"),
                    ungoverned: false,
                    etag: r.get("etag"),
                    last_reported_by_node_id: r.get("last_reported_by_node_id"),
                    last_catalog_hash: r.get("last_catalog_hash"),
                    created_at: r.get("created_at"),
                    updated_at: r.get("updated_at"),
                }
            })
        });

        let mut entry = existing.ok_or_else(|| {
            ConsoleError::NotFound(format!("MCP catalog entry `{entry_id}` not found"))
        })?;
        check_if_match(if_match, &entry.etag)?;

        let now = now_rfc3339();
        let new_risk = risk.as_str().to_owned();
        let new_etag = compute_etag(format!("{entry_id}:{new_risk}:{now}").as_bytes());
        on_db!(&self.pool, |p| {
            sqlx::query(
                "UPDATE mcp_catalog_entries
                 SET risk_level = $1, risk_source = 'manual', etag = $2, updated_at = $3
                 WHERE cluster_id = $4 AND id = $5",
            )
            .bind(&new_risk)
            .bind(&new_etag)
            .bind(&now)
            .bind(cluster_id)
            .bind(entry_id)
            .execute(p)
            .await?;
        });

        self.append_audit(
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_catalog.risk_update",
            "mcp_catalog_entry",
            entry_id,
            Some(json!({
                "namespaced_name": entry.namespaced_name,
                "old_risk_level": entry.risk_level,
                "new_risk_level": new_risk,
            })),
        )
        .await?;

        entry.risk_level = new_risk;
        entry.risk_source = "manual".to_owned();
        entry.etag = new_etag;
        entry.updated_at = now;
        Ok(entry)
    }

    // =========================================================================
    // Agent ACLs (`mcp_agent_acls` + Channel 2 `mcp.agent_acls`)
    // =========================================================================

    async fn load_mcp_agent_row(
        &self,
        cluster_id: &str,
        agent_id: &str,
    ) -> Result<Option<AgentAclRow>, ConsoleError> {
        let row = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, agent_id, name, team_id, auth_kind, key_prefix,
                        current_key_hash, auth_config_json, enabled, allowed_servers_json,
                        allowed_tools_json, denied_tools_json, hidden_tools_json,
                        allowed_resources_json, allowed_prompts_json, allowed_methods_json,
                        require_approval_tools_json, tool_arg_rules_json, rate_limits_json,
                        metadata_json, etag, updated_by, created_at, updated_at
                 FROM mcp_agent_acls
                 WHERE cluster_id = $1 AND agent_id = $2",
            )
            .bind(cluster_id)
            .bind(agent_id)
            .fetch_optional(p)
            .await?
            .map(AgentAclRow::from_row)
        });
        Ok(row)
    }

    async fn load_mcp_agent_row_tx(
        wtx: &mut WriteTx<'_>,
        cluster_id: &str,
        agent_id: &str,
    ) -> Result<Option<AgentAclRow>, ConsoleError> {
        let row = on_tx!(wtx, |tx| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, agent_id, name, team_id, auth_kind, key_prefix,
                        current_key_hash, auth_config_json, enabled, allowed_servers_json,
                        allowed_tools_json, denied_tools_json, hidden_tools_json,
                        allowed_resources_json, allowed_prompts_json, allowed_methods_json,
                        require_approval_tools_json, tool_arg_rules_json, rate_limits_json,
                        metadata_json, etag, updated_by, created_at, updated_at
                 FROM mcp_agent_acls
                 WHERE cluster_id = $1 AND agent_id = $2",
            )
            .bind(cluster_id)
            .bind(agent_id)
            .fetch_optional(&mut **tx)
            .await?
            .map(AgentAclRow::from_row)
        });
        Ok(row)
    }

    pub async fn list_mcp_agents(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<McpAgentAcl>, ConsoleError> {
        let rows: Vec<AgentAclRow> = on_db!(&self.pool, |p| {
            let res = sqlx::query(
                "SELECT id, org_id, cluster_id, agent_id, name, team_id, auth_kind, key_prefix,
                        current_key_hash, auth_config_json, enabled, allowed_servers_json,
                        allowed_tools_json, denied_tools_json, hidden_tools_json,
                        allowed_resources_json, allowed_prompts_json, allowed_methods_json,
                        require_approval_tools_json, tool_arg_rules_json, rate_limits_json,
                        metadata_json, etag, updated_by, created_at, updated_at
                 FROM mcp_agent_acls
                 WHERE cluster_id = $1
                 ORDER BY agent_id ASC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            res.into_iter().map(AgentAclRow::from_row).collect()
        });

        let mut team_cache: BTreeMap<String, String> = BTreeMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let team_slug = if let Some(ref tid) = row.team_id {
                if let Some(cached) = team_cache.get(tid) {
                    Some(cached.clone())
                } else if let Ok(t) = self.get_team_by_id(tid).await {
                    team_cache.insert(tid.clone(), t.slug.clone());
                    Some(t.slug)
                } else {
                    None
                }
            } else {
                None
            };
            out.push(row.to_public(team_slug));
        }
        Ok(out)
    }

    pub async fn get_mcp_agent(
        &self,
        cluster_id: &str,
        agent_id: &str,
    ) -> Result<McpAgentAcl, ConsoleError> {
        let row = self
            .load_mcp_agent_row(cluster_id, agent_id)
            .await?
            .ok_or_else(|| ConsoleError::NotFound(format!("MCP agent `{agent_id}` not found")))?;
        let team_slug = if let Some(ref tid) = row.team_id {
            self.get_team_by_id(tid).await.ok().map(|t| t.slug)
        } else {
            None
        };
        Ok(row.to_public(team_slug))
    }

    /// Loads the compiled `shunt_mcp::McpPrincipal`, `enabled` flag, and per-agent
    /// approval/argument rules for `POST .../mcp/policy:test`.
    pub async fn load_mcp_agent_for_policy_test(
        &self,
        cluster_id: &str,
        agent_id: &str,
    ) -> Result<McpAgentPolicyInputs, ConsoleError> {
        let row = self
            .load_mcp_agent_row(cluster_id, agent_id)
            .await?
            .ok_or_else(|| ConsoleError::NotFound(format!("MCP agent `{agent_id}` not found")))?;
        let team_slug = if let Some(ref tid) = row.team_id {
            self.get_team_by_id(tid).await.ok().map(|t| t.slug)
        } else {
            None
        };
        let acl = row.to_public(team_slug);
        Self::acl_to_policy_inputs(&acl)
    }

    pub fn acl_to_policy_inputs(acl: &McpAgentAcl) -> Result<McpAgentPolicyInputs, ConsoleError> {
        let principal = shunt_mcp::McpPrincipal {
            id: acl.agent_id.clone(),
            team: acl.team_slug.clone(),
            agent_id: Some(acl.agent_id.clone()),
            allowed_servers: acl.allowed_servers.clone(),
            allowed_tools: acl.allowed_tools.clone(),
            denied_tools: acl.denied_tools.clone(),
            hidden_tools: acl.hidden_tools.clone(),
            allowed_resources: acl.allowed_resources.clone(),
            allowed_prompts: acl.allowed_prompts.clone(),
            allowed_methods: acl.allowed_methods.clone(),
            rpm: acl.rate_limits.get("rpm").and_then(Value::as_u64),
            tool_rpm: acl
                .rate_limits
                .get("tool_rpm")
                .or_else(|| acl.rate_limits.get("tools_call_rpm"))
                .and_then(Value::as_u64),
            max_calls_per_session: acl
                .rate_limits
                .get("max_calls_per_session")
                .and_then(Value::as_u64),
            max_parallel_calls: acl
                .rate_limits
                .get("max_parallel_calls")
                .and_then(Value::as_u64),
            metadata: acl.metadata.clone(),
        };
        let mut approval_rules = Vec::with_capacity(acl.require_approval_tools.len());
        for raw in &acl.require_approval_tools {
            let entry: ApprovalRuleEntry = serde_json::from_value(raw.clone()).map_err(|e| {
                ConsoleError::BadRequest(format!("invalid require_approval_tools entry: {e}"))
            })?;
            approval_rules.push(entry);
        }
        let arg_rules = validate_tool_arg_rules(&acl.tool_arg_rules)?;
        Ok(McpAgentPolicyInputs {
            enabled: acl.enabled,
            principal,
            require_approval_tools: approval_rules,
            argument_rules: arg_rules,
        })
    }

    pub async fn upsert_mcp_agent(
        &self,
        cluster_id: &str,
        agent_id: &str,
        input: UpsertMcpAgentInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<McpAgentMutationResult, ConsoleError> {
        validate_slug(agent_id, "agent_id")?;
        let cluster = self.get_cluster_by_id(cluster_id).await?;

        let resolved_team = if let Some(ref tid) = input.team_id {
            if tid.trim().is_empty() {
                Some((None, None))
            } else {
                let team = self.get_team_by_id(tid.trim()).await?;
                if team.org_id != cluster.org_id {
                    return Err(ConsoleError::BadRequest(
                        "team does not belong to cluster organization".to_owned(),
                    ));
                }
                Some((Some(team.id), Some(team.slug)))
            }
        } else if let Some(ref tslug) = input.team {
            if tslug.trim().is_empty() {
                Some((None, None))
            } else {
                let team = self.get_team_by_slug(&cluster.org_id, tslug.trim()).await?;
                Some((Some(team.id), Some(team.slug)))
            }
        } else {
            None
        };

        let mut wtx = self.begin_write_tx().await?;
        let existing = Self::load_mcp_agent_row_tx(&mut wtx, cluster_id, agent_id).await?;

        if let Some(ref row) = existing {
            check_if_match(if_match, &row.etag)?;
        } else if let Some(expected) = if_match.map(str::trim)
            && expected != "*"
        {
            return Err(ConsoleError::PreconditionFailed {
                expected: expected.to_owned(),
                actual: String::new(),
            });
        }

        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| existing.as_ref().map(|r| r.name.clone()))
            .unwrap_or_else(|| agent_id.to_owned());

        let auth_kind = input
            .auth_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| existing.as_ref().map(|r| r.auth_kind.clone()))
            .unwrap_or_else(|| "api_key_sha256".to_owned());
        if !matches!(
            auth_kind.as_str(),
            "api_key_sha256" | "jwt_subject" | "mtls_cn" | "identity_header"
        ) {
            return Err(ConsoleError::BadRequest(format!(
                "unsupported auth_kind `{auth_kind}`"
            )));
        }

        let (team_id, team_slug) = if let Some((tid, tslug)) = resolved_team {
            (tid, tslug)
        } else if let Some(ref ex) = existing {
            let slug = if let Some(ref tid) = ex.team_id {
                on_tx!(&mut wtx, |tx| {
                    sqlx::query_scalar::<_, String>("SELECT slug FROM teams WHERE id = $1")
                        .bind(tid)
                        .fetch_optional(&mut **tx)
                        .await?
                })
            } else {
                None
            };
            (ex.team_id.clone(), slug)
        } else {
            (None, None)
        };

        let enabled = input
            .enabled
            .unwrap_or_else(|| existing.as_ref().is_none_or(|r| r.enabled != 0));
        let allowed_servers = input.allowed_servers.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.allowed_servers_json).ok())
                .unwrap_or_default()
        });
        let allowed_tools = input.allowed_tools.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.allowed_tools_json).ok())
                .unwrap_or_default()
        });
        let denied_tools = input.denied_tools.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.denied_tools_json).ok())
                .unwrap_or_default()
        });
        let hidden_tools = input.hidden_tools.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.hidden_tools_json).ok())
                .unwrap_or_default()
        });
        let allowed_resources = input.allowed_resources.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.allowed_resources_json).ok())
                .unwrap_or_default()
        });
        let allowed_prompts = input.allowed_prompts.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.allowed_prompts_json).ok())
                .unwrap_or_default()
        });
        let allowed_methods = input.allowed_methods.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.allowed_methods_json).ok())
                .unwrap_or_default()
        });
        let require_approval_tools = input.require_approval_tools.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.require_approval_tools_json).ok())
                .unwrap_or_default()
        });
        validate_require_approval_tools(&require_approval_tools)?;

        let tool_arg_rules = input.tool_arg_rules.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.tool_arg_rules_json).ok())
                .unwrap_or_default()
        });
        validate_tool_arg_rules(&tool_arg_rules)?;

        let rate_limits = input.rate_limits.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.rate_limits_json).ok())
                .unwrap_or_else(|| json!({}))
        });
        let metadata = input.metadata.unwrap_or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&r.metadata_json).ok())
                .unwrap_or_default()
        });

        let mut auth_cfg_obj = input
            .auth_config
            .and_then(|v| v.as_object().cloned())
            .or_else(|| {
                existing
                    .as_ref()
                    .and_then(|r| serde_json::from_str::<Value>(&r.auth_config_json).ok())
                    .and_then(|v| v.as_object().cloned())
            })
            .unwrap_or_default();
        auth_cfg_obj.remove("hash_count");

        let mut normalized_hashes: Vec<String> = Vec::new();
        let mut hashes_explicit = false;
        if let Some(raw_hashes) = input.key_hashes {
            hashes_explicit = true;
            for h in raw_hashes {
                normalized_hashes.push(normalize_sha256_hash(&h)?);
            }
        } else if let Some(arr) = auth_cfg_obj.get("hashes").and_then(Value::as_array) {
            hashes_explicit = true;
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    ConsoleError::BadRequest(
                        "auth_config.hashes entries must be strings".to_owned(),
                    )
                })?;
                normalized_hashes.push(normalize_sha256_hash(s)?);
            }
        }

        let mut key_prefix = existing.as_ref().and_then(|r| r.key_prefix.clone());
        let mut current_key_hash = existing.as_ref().and_then(|r| r.current_key_hash.clone());
        let mut plaintext_key: Option<String> = None;

        let should_mint = input.mint_api_key == Some(true)
            || input.rotate_api_key == Some(true)
            || (existing.is_none()
                && auth_kind == "api_key_sha256"
                && normalized_hashes.is_empty()
                && input.mint_api_key != Some(false));

        if should_mint {
            if auth_kind != "api_key_sha256" {
                return Err(ConsoleError::BadRequest(
                    "mint_api_key/rotate_api_key requires auth_kind = `api_key_sha256`".to_owned(),
                ));
            }
            let (plaintext, hash, prefix) = generate_secret_token("shunt_mcp_")?;
            key_prefix = Some(prefix);
            current_key_hash = Some(hash.clone());
            normalized_hashes = vec![hash];
            plaintext_key = Some(plaintext);
        } else if hashes_explicit {
            current_key_hash = normalized_hashes.first().cloned();
            if existing.is_none() && key_prefix.is_none() && !normalized_hashes.is_empty() {
                key_prefix = Some("external".to_owned());
            }
        } else if let Some(ref ex) = existing {
            if let Some(arr) = serde_json::from_str::<Value>(&ex.auth_config_json)
                .ok()
                .and_then(|v| v.get("hashes").and_then(Value::as_array).cloned())
            {
                for item in arr {
                    if let Some(s) = item.as_str()
                        && let Ok(norm) = normalize_sha256_hash(s)
                        && !normalized_hashes.contains(&norm)
                    {
                        normalized_hashes.push(norm);
                    }
                }
            }
            if let Some(ref cur) = ex.current_key_hash
                && let Ok(norm) = normalize_sha256_hash(cur)
                && !normalized_hashes.contains(&norm)
            {
                normalized_hashes.insert(0, norm);
            }
            current_key_hash = ex
                .current_key_hash
                .clone()
                .or_else(|| normalized_hashes.first().cloned());
        }

        if !normalized_hashes.is_empty() {
            auth_cfg_obj.insert("hashes".to_owned(), json!(normalized_hashes));
        } else {
            auth_cfg_obj.remove("hashes");
        }

        let now = now_rfc3339();
        let row_id = existing
            .as_ref()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| new_id("mcpag"));
        let created_at = existing
            .as_ref()
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let auth_config_json = serde_json::to_string(&Value::Object(auth_cfg_obj))
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_servers_json = serde_json::to_string(&allowed_servers)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_tools_json = serde_json::to_string(&allowed_tools)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let denied_tools_json = serde_json::to_string(&denied_tools)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let hidden_tools_json = serde_json::to_string(&hidden_tools)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_resources_json = serde_json::to_string(&allowed_resources)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_prompts_json = serde_json::to_string(&allowed_prompts)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allowed_methods_json = serde_json::to_string(&allowed_methods)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let require_approval_tools_json = serde_json::to_string(&require_approval_tools)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let tool_arg_rules_json = serde_json::to_string(&tool_arg_rules)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let rate_limits_json = serde_json::to_string(&rate_limits)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let metadata_json =
            serde_json::to_string(&metadata).map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let etag = compute_etag(format!("{row_id}:{agent_id}:{now}").as_bytes());
        let enabled_i64 = i64::from(enabled);

        on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "INSERT INTO mcp_agent_acls
                    (id, org_id, cluster_id, agent_id, name, team_id, auth_kind, key_prefix,
                     current_key_hash, auth_config_json, enabled, allowed_servers_json,
                     allowed_tools_json, denied_tools_json, hidden_tools_json,
                     allowed_resources_json, allowed_prompts_json, allowed_methods_json,
                     require_approval_tools_json, tool_arg_rules_json, rate_limits_json,
                     metadata_json, etag, updated_by, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                         $17, $18, $19, $20, $21, $22, $23, $24, $25, $26)
                 ON CONFLICT (cluster_id, agent_id) DO UPDATE SET
                    name = excluded.name,
                    team_id = excluded.team_id,
                    auth_kind = excluded.auth_kind,
                    key_prefix = excluded.key_prefix,
                    current_key_hash = excluded.current_key_hash,
                    auth_config_json = excluded.auth_config_json,
                    enabled = excluded.enabled,
                    allowed_servers_json = excluded.allowed_servers_json,
                    allowed_tools_json = excluded.allowed_tools_json,
                    denied_tools_json = excluded.denied_tools_json,
                    hidden_tools_json = excluded.hidden_tools_json,
                    allowed_resources_json = excluded.allowed_resources_json,
                    allowed_prompts_json = excluded.allowed_prompts_json,
                    allowed_methods_json = excluded.allowed_methods_json,
                    require_approval_tools_json = excluded.require_approval_tools_json,
                    tool_arg_rules_json = excluded.tool_arg_rules_json,
                    rate_limits_json = excluded.rate_limits_json,
                    metadata_json = excluded.metadata_json,
                    etag = excluded.etag,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
            )
            .bind(&row_id)
            .bind(&cluster.org_id)
            .bind(cluster_id)
            .bind(agent_id)
            .bind(&name)
            .bind(&team_id)
            .bind(&auth_kind)
            .bind(&key_prefix)
            .bind(&current_key_hash)
            .bind(&auth_config_json)
            .bind(enabled_i64)
            .bind(&allowed_servers_json)
            .bind(&allowed_tools_json)
            .bind(&denied_tools_json)
            .bind(&hidden_tools_json)
            .bind(&allowed_resources_json)
            .bind(&allowed_prompts_json)
            .bind(&allowed_methods_json)
            .bind(&require_approval_tools_json)
            .bind(&tool_arg_rules_json)
            .bind(&rate_limits_json)
            .bind(&metadata_json)
            .bind(&etag)
            .bind(&actor.actor_id)
            .bind(&created_at)
            .bind(&now)
            .execute(&mut **tx)
            .await?;
        });

        let saved_row = Self::load_mcp_agent_row_tx(&mut wtx, cluster_id, agent_id)
            .await?
            .ok_or_else(|| ConsoleError::Internal("saved mcp_agent_acls row missing".to_owned()))?;
        let synced_payload = saved_row.to_synced_payload(team_slug.as_deref());
        let ev = Self::upsert_synced_state_tx(
            &mut wtx,
            cluster_id,
            "mcp.agent_acls",
            agent_id,
            &synced_payload,
            &now,
        )
        .await?;
        let sync_audit_diff = json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.upsert",
            "mcp.agent_acls",
            agent_id,
            Some(&sync_audit_diff),
        )
        .await?;
        let agent_audit_diff = json!({
            "enabled": enabled,
            "auth_kind": auth_kind,
            "minted_key": plaintext_key.is_some(),
            "seq": ev.seq,
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_agent.upsert",
            "mcp_agent",
            agent_id,
            Some(&agent_audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: "mcp.agent_acls".to_owned(),
            item_key: agent_id.to_owned(),
            op: "upsert".to_owned(),
            payload: Some(synced_payload),
        })
        .await;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "mcp.agent_acls", ev.seq)
            .await?;

        Ok(McpAgentMutationResult {
            agent: saved_row.to_public(team_slug),
            plaintext_key,
            convergence,
        })
    }

    pub async fn delete_mcp_agent(
        &self,
        cluster_id: &str,
        agent_id: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let now = now_rfc3339();
        let mut wtx = self.begin_write_tx().await?;
        let row = Self::load_mcp_agent_row_tx(&mut wtx, cluster_id, agent_id)
            .await?
            .ok_or_else(|| ConsoleError::NotFound(format!("MCP agent `{agent_id}` not found")))?;
        check_if_match(if_match, &row.etag)?;

        on_tx!(&mut wtx, |tx| {
            sqlx::query("DELETE FROM mcp_agent_acls WHERE cluster_id = $1 AND agent_id = $2")
                .bind(cluster_id)
                .bind(agent_id)
                .execute(&mut **tx)
                .await?;
        });

        let ev =
            Self::delete_synced_state_tx(&mut wtx, cluster_id, "mcp.agent_acls", agent_id, &now)
                .await?;
        let audit_diff = json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.delete",
            "mcp.agent_acls",
            agent_id,
            Some(&audit_diff),
        )
        .await?;
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_agent.delete",
            "mcp_agent",
            agent_id,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: "mcp.agent_acls".to_owned(),
            item_key: agent_id.to_owned(),
            op: "delete".to_owned(),
            payload: None,
        })
        .await;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "mcp.agent_acls", ev.seq)
            .await?;

        Ok(convergence)
    }

    // =========================================================================
    // Human-in-the-Loop Approvals (Channel 3 RPC + Inbox + Channel 2 `mcp.approvals`)
    // =========================================================================

    pub async fn get_mcp_approval(
        &self,
        cluster_id: &str,
        approval_id: &str,
    ) -> Result<McpApprovalRecord, ConsoleError> {
        let rec = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, principal_id, server_name, tool_name,
                        canonical_args_sha256, arguments_redacted_json, mode, wait_timeout_secs,
                        session_id, approver_roles_json, allow_session_grant, status, grant_scope,
                        decided_by, decided_at, rationale, expires_at, expires_epoch, max_uses,
                        uses_count, consumed_at, consumed_by_node_id, requested_by_node_id,
                        etag, created_at, updated_at
                 FROM mcp_approvals
                 WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(approval_id)
            .fetch_optional(p)
            .await?
            .map(approval_from_row)
        });
        rec.ok_or_else(|| ConsoleError::NotFound(format!("MCP approval `{approval_id}` not found")))
    }

    pub async fn list_mcp_approvals(
        &self,
        cluster_id: &str,
        status_filter: Option<&str>,
        principal_filter: Option<&str>,
    ) -> Result<Vec<McpApprovalRecord>, ConsoleError> {
        let mut items: Vec<McpApprovalRecord> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, principal_id, server_name, tool_name,
                        canonical_args_sha256, arguments_redacted_json, mode, wait_timeout_secs,
                        session_id, approver_roles_json, allow_session_grant, status, grant_scope,
                        decided_by, decided_at, rationale, expires_at, expires_epoch, max_uses,
                        uses_count, consumed_at, consumed_by_node_id, requested_by_node_id,
                        etag, created_at, updated_at
                 FROM mcp_approvals
                 WHERE cluster_id = $1
                 ORDER BY created_at DESC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(approval_from_row).collect()
        });

        let st_f = status_filter.map(str::trim).filter(|s| !s.is_empty());
        let pr_f = principal_filter.map(str::trim).filter(|s| !s.is_empty());
        items.retain(|a| {
            if let Some(s) = st_f
                && a.status != s
            {
                return false;
            }
            if let Some(pr) = pr_f
                && a.principal_id != pr
            {
                return false;
            }
            true
        });
        Ok(items)
    }

    async fn get_mcp_approval_tx(
        wtx: &mut WriteTx<'_>,
        cluster_id: &str,
        approval_id: &str,
    ) -> Result<Option<McpApprovalRecord>, ConsoleError> {
        let rec = on_tx!(wtx, |tx| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, principal_id, server_name, tool_name,
                        canonical_args_sha256, arguments_redacted_json, mode, wait_timeout_secs,
                        session_id, approver_roles_json, allow_session_grant, status, grant_scope,
                        decided_by, decided_at, rationale, expires_at, expires_epoch, max_uses,
                        uses_count, consumed_at, consumed_by_node_id, requested_by_node_id,
                        etag, created_at, updated_at
                 FROM mcp_approvals
                 WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(approval_id)
            .fetch_optional(&mut **tx)
            .await?
            .map(approval_from_row)
        });
        Ok(rec)
    }

    pub async fn request_or_reuse_mcp_approval(
        &self,
        cluster_id: &str,
        node_id: &str,
        req: CreateMcpApprovalRpcInput,
    ) -> Result<(McpApprovalRecord, bool), ConsoleError> {
        let (rec, created, _) = self
            .request_or_reuse_mcp_approval_inner(cluster_id, node_id, req, false)
            .await?;
        Ok((rec, created))
    }

    async fn request_or_reuse_mcp_approval_inner(
        &self,
        cluster_id: &str,
        node_id: &str,
        req: CreateMcpApprovalRpcInput,
        register_hold_wait: bool,
    ) -> Result<(McpApprovalRecord, bool, Option<HoldWaiterGuard<'_>>), ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let principal_id = req.principal_id.trim().to_owned();
        let tool_name = req.tool.trim().to_owned();
        let args_sha = req.canonical_args_sha256.trim().to_owned();
        if principal_id.is_empty() || tool_name.is_empty() || args_sha.is_empty() {
            return Err(ConsoleError::BadRequest(
                "principal_id, tool, and canonical_args_sha256 are required".to_owned(),
            ));
        }
        let server_name = req.server.as_deref().unwrap_or("").trim().to_owned();
        let mode = match req.mode.trim() {
            "" | "async" => "async",
            "hold_wait" => "hold_wait",
            other => {
                return Err(ConsoleError::BadRequest(format!(
                    "invalid approval mode `{other}`; expected `async` or `hold_wait`"
                )));
            }
        };
        let wait_timeout_secs = req.wait_timeout_secs.clamp(1, 300) as i64;
        let session_id = req
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let args_redacted_json = serde_json::to_string(&req.arguments_redacted)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let approver_roles_json = serde_json::to_string(&req.approver_roles)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;
        let allow_session_i64 = i64::from(req.allow_session_grant);

        for attempt in 0..3 {
            let now_epoch = Utc::now().timestamp();
            let now = now_rfc3339();
            let incoming_ttl = if mode == "hold_wait" {
                wait_timeout_secs + 30
            } else {
                DEFAULT_PENDING_APPROVAL_TTL_SECS
            };
            let incoming_expires_epoch = now_epoch + incoming_ttl;

            let mut wtx = self.begin_write_tx().await?;

            // Expire any matching un-reaped expired pending rows first so the partial unique
            // index (`WHERE status = 'pending'`) never blocks creating a fresh request.
            let stale_ids: Vec<String> = on_tx!(&mut wtx, |tx| {
                sqlx::query_scalar(
                    "SELECT id FROM mcp_approvals
                     WHERE cluster_id = $1 AND principal_id = $2 AND server_name = $3
                       AND tool_name = $4 AND canonical_args_sha256 = $5
                       AND COALESCE(session_id, '') = COALESCE($6, '')
                       AND status = 'pending'
                       AND expires_epoch IS NOT NULL
                       AND expires_epoch <= $7",
                )
                .bind(cluster_id)
                .bind(&principal_id)
                .bind(&server_name)
                .bind(&tool_name)
                .bind(&args_sha)
                .bind(&session_id)
                .bind(now_epoch)
                .fetch_all(&mut **tx)
                .await?
            });
            let mut expired_ids = Vec::new();
            for stale_id in stale_ids {
                let stale_etag = compute_etag(format!("{stale_id}:expired:{now}").as_bytes());
                let affected = on_tx!(&mut wtx, |tx| {
                    sqlx::query(
                        "UPDATE mcp_approvals
                         SET status = 'expired', etag = $1, updated_at = $2
                         WHERE id = $3 AND cluster_id = $4 AND status = 'pending'",
                    )
                    .bind(&stale_etag)
                    .bind(&now)
                    .bind(&stale_id)
                    .bind(cluster_id)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected()
                });
                if affected > 0 {
                    expired_ids.push(stale_id);
                }
            }

            let existing: Option<McpApprovalRecord> = on_tx!(&mut wtx, |tx| {
                sqlx::query(
                    "SELECT id, org_id, cluster_id, principal_id, server_name, tool_name,
                            canonical_args_sha256, arguments_redacted_json, mode, wait_timeout_secs,
                            session_id, approver_roles_json, allow_session_grant, status, grant_scope,
                            decided_by, decided_at, rationale, expires_at, expires_epoch, max_uses,
                            uses_count, consumed_at, consumed_by_node_id, requested_by_node_id,
                            etag, created_at, updated_at
                     FROM mcp_approvals
                     WHERE cluster_id = $1 AND principal_id = $2 AND server_name = $3
                       AND tool_name = $4 AND canonical_args_sha256 = $5
                       AND COALESCE(session_id, '') = COALESCE($6, '')
                       AND status = 'pending'
                       AND (expires_epoch IS NULL OR expires_epoch > $7)
                     ORDER BY created_at DESC
                     LIMIT 1",
                )
                .bind(cluster_id)
                .bind(&principal_id)
                .bind(&server_name)
                .bind(&tool_name)
                .bind(&args_sha)
                .bind(&session_id)
                .bind(now_epoch)
                .fetch_optional(&mut **tx)
                .await?
                .map(approval_from_row)
            });

            if let Some(mut existing_rec) = existing {
                let target_mode = if existing_rec.mode == "async" || mode == "async" {
                    "async"
                } else {
                    "hold_wait"
                };
                let target_wait = existing_rec.wait_timeout_secs.max(wait_timeout_secs as u64);
                let target_expires = existing_rec
                    .expires_epoch
                    .map(|e| (e as i64).max(incoming_expires_epoch))
                    .unwrap_or(incoming_expires_epoch);
                let needs_upgrade = target_mode != existing_rec.mode
                    || target_wait != existing_rec.wait_timeout_secs
                    || existing_rec
                        .expires_epoch
                        .is_some_and(|e| target_expires > e as i64);

                if needs_upgrade {
                    let up_expires_at = DateTime::from_timestamp(target_expires, 0)
                        .unwrap_or_else(Utc::now)
                        .to_rfc3339();
                    let up_etag = compute_etag(
                        format!(
                            "{}:pending:{target_mode}:{target_expires}:{now}",
                            existing_rec.id
                        )
                        .as_bytes(),
                    );
                    on_tx!(&mut wtx, |tx| {
                        sqlx::query(
                            "UPDATE mcp_approvals
                             SET mode = $1, wait_timeout_secs = $2, expires_at = $3,
                                 expires_epoch = $4, etag = $5, updated_at = $6
                             WHERE id = $7 AND cluster_id = $8 AND status = 'pending'",
                        )
                        .bind(target_mode)
                        .bind(target_wait as i64)
                        .bind(&up_expires_at)
                        .bind(target_expires)
                        .bind(&up_etag)
                        .bind(&now)
                        .bind(&existing_rec.id)
                        .bind(cluster_id)
                        .execute(&mut **tx)
                        .await?;
                    });
                    if let Some(reloaded) =
                        Self::get_mcp_approval_tx(&mut wtx, cluster_id, &existing_rec.id).await?
                    {
                        existing_rec = reloaded;
                    }
                }

                let guard = if register_hold_wait {
                    Some(HoldWaiterGuard::register(self, &existing_rec.id))
                } else {
                    None
                };
                wtx.commit().await?;

                for stale_id in expired_ids {
                    self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                        cluster_id: cluster_id.to_owned(),
                        approval_id: stale_id,
                        status: "expired".to_owned(),
                        scope: None,
                        rationale: None,
                        expires_at: None,
                    })
                    .await;
                }
                return Ok((existing_rec, false, guard));
            }

            let id = new_id("appr");
            let expires_epoch = incoming_expires_epoch;
            let expires_at = DateTime::from_timestamp(expires_epoch, 0)
                .unwrap_or_else(Utc::now)
                .to_rfc3339();
            let etag = compute_etag(format!("{id}:pending:{now}").as_bytes());

            let insert_res = on_tx!(&mut wtx, |tx| {
                sqlx::query(
                    "INSERT INTO mcp_approvals
                        (id, org_id, cluster_id, principal_id, server_name, tool_name,
                         canonical_args_sha256, arguments_redacted_json, mode, wait_timeout_secs,
                         session_id, approver_roles_json, allow_session_grant, status,
                         expires_at, expires_epoch, max_uses, uses_count, requested_by_node_id,
                         etag, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending',
                             $14, $15, 1, 0, $16, $17, $18, $18)",
                )
                .bind(&id)
                .bind(&cluster.org_id)
                .bind(cluster_id)
                .bind(&principal_id)
                .bind(&server_name)
                .bind(&tool_name)
                .bind(&args_sha)
                .bind(&args_redacted_json)
                .bind(mode)
                .bind(wait_timeout_secs)
                .bind(&session_id)
                .bind(&approver_roles_json)
                .bind(allow_session_i64)
                .bind(&expires_at)
                .bind(expires_epoch)
                .bind(node_id)
                .bind(&etag)
                .bind(&now)
                .execute(&mut **tx)
                .await
                .map(|_| ())
            });

            match insert_res {
                Ok(_) => {}
                Err(sqlx::Error::Database(ref db_err))
                    if db_err.is_unique_violation() && attempt < 2 =>
                {
                    drop(wtx);
                    continue;
                }
                Err(e) => return Err(e.into()),
            }

            let created = Self::get_mcp_approval_tx(&mut wtx, cluster_id, &id)
                .await?
                .ok_or_else(|| {
                    ConsoleError::Internal("inserted mcp_approvals row missing".to_owned())
                })?;
            let actor = AuditActor::system(format!("node:{node_id}"));
            let audit_diff = json!({
                "principal_id": principal_id,
                "tool": tool_name,
                "mode": mode,
                "canonical_args_sha256": args_sha,
            });
            Self::append_audit_tx(
                &mut wtx,
                &actor,
                Some(&cluster.org_id),
                Some(cluster_id),
                "mcp_approval.request",
                "mcp_approval",
                &id,
                Some(&audit_diff),
            )
            .await?;

            let guard = if register_hold_wait {
                Some(HoldWaiterGuard::register(self, &id))
            } else {
                None
            };
            wtx.commit().await?;

            for stale_id in expired_ids {
                self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                    cluster_id: cluster_id.to_owned(),
                    approval_id: stale_id,
                    status: "expired".to_owned(),
                    scope: None,
                    rationale: None,
                    expires_at: None,
                })
                .await;
            }
            self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                cluster_id: cluster_id.to_owned(),
                approval_id: id.clone(),
                status: "pending".to_owned(),
                scope: None,
                rationale: None,
                expires_at: Some(expires_epoch as u64),
            })
            .await;

            return Ok((created, true, guard));
        }

        Err(ConsoleError::Conflict(
            "concurrent pending approval collision".to_owned(),
        ))
    }

    pub async fn hold_wait_mcp_approval(
        &self,
        cluster_id: &str,
        node_id: &str,
        req: CreateMcpApprovalRpcInput,
    ) -> Result<McpApprovalRpcResponse, ConsoleError> {
        let wait_secs = req.wait_timeout_secs.clamp(1, 300);

        // CRITICAL: Subscribe BEFORE inserting/reusing the DB row so zero transitions are missed.
        let mut rx = self.subscribe_events();
        let (row, _, waiter_guard) = self
            .request_or_reuse_mcp_approval_inner(cluster_id, node_id, req, true)
            .await?;
        let approval_id = row.id.clone();

        // Re-check current DB state immediately after subscribing.
        let mut latest = self.get_mcp_approval(cluster_id, &approval_id).await?;
        if latest.status == "pending" {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Ok(ClusterBusEvent::McpApprovalUpdated {
                        cluster_id: ev_cid,
                        approval_id: ev_aid,
                        status,
                        ..
                    })) if ev_cid == cluster_id && ev_aid == approval_id && status != "pending" => {
                        latest = self.get_mcp_approval(cluster_id, &approval_id).await?;
                        if latest.status != "pending" {
                            break;
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                        latest = self.get_mcp_approval(cluster_id, &approval_id).await?;
                        if latest.status != "pending" {
                            break;
                        }
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                    Err(_) => {
                        latest = self.get_mcp_approval(cluster_id, &approval_id).await?;
                        break;
                    }
                }
            }
        }

        match latest.status.as_str() {
            "approved" => {
                drop(waiter_guard);
                if latest.grant_scope.as_deref() != Some("session_tool") {
                    // `shunt-mcp` Hold/Wait claims its local `replay_lock` directly on 200
                    // `{ status: "approved", scope: "single_use" }` without calling `/consume`.
                    // Atomically mark consumed and remove from Channel 2 `mcp.approvals`.
                    let now = now_rfc3339();
                    let new_etag = compute_etag(format!("{approval_id}:consumed:{now}").as_bytes());
                    let actor = AuditActor::system(format!("node:{node_id}"));
                    let mut wtx = self.begin_write_tx().await?;
                    let affected = on_tx!(&mut wtx, |tx| {
                        sqlx::query(
                            "UPDATE mcp_approvals
                             SET status = 'consumed', uses_count = uses_count + 1,
                                 consumed_at = $1, consumed_by_node_id = $2,
                                 etag = $3, updated_at = $1
                             WHERE id = $4 AND cluster_id = $5
                               AND status = 'approved' AND grant_scope = 'single_use'
                               AND uses_count < max_uses",
                        )
                        .bind(&now)
                        .bind(node_id)
                        .bind(&new_etag)
                        .bind(&approval_id)
                        .bind(cluster_id)
                        .execute(&mut **tx)
                        .await?
                        .rows_affected()
                    });
                    if affected == 0 {
                        return Ok(McpApprovalRpcResponse {
                            id: approval_id,
                            status: "denied".to_owned(),
                            scope: None,
                            rationale: Some(
                                "single-use approval grant was already consumed".to_owned(),
                            ),
                            expires_at: None,
                        });
                    }
                    let ev = Self::delete_synced_state_tx(
                        &mut wtx,
                        cluster_id,
                        "mcp.approvals",
                        &approval_id,
                        &now,
                    )
                    .await?;
                    let audit_diff = json!({ "seq": ev.seq });
                    Self::append_audit_tx(
                        &mut wtx,
                        &actor,
                        Some(&latest.org_id),
                        Some(cluster_id),
                        "synced_state.delete",
                        "mcp.approvals",
                        &approval_id,
                        Some(&audit_diff),
                    )
                    .await?;
                    wtx.commit().await?;

                    self.emit_event(ClusterBusEvent::StateDelta {
                        cluster_id: cluster_id.to_owned(),
                        seq: ev.seq,
                        namespace: "mcp.approvals".to_owned(),
                        item_key: approval_id.clone(),
                        op: "delete".to_owned(),
                        payload: None,
                    })
                    .await;
                    self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                        cluster_id: cluster_id.to_owned(),
                        approval_id: approval_id.clone(),
                        status: "consumed".to_owned(),
                        scope: Some("single_use".to_owned()),
                        rationale: latest.rationale.clone(),
                        expires_at: latest.expires_epoch,
                    })
                    .await;
                    Ok(McpApprovalRpcResponse {
                        id: approval_id,
                        status: "approved".to_owned(),
                        scope: Some("single_use".to_owned()),
                        rationale: latest.rationale,
                        expires_at: latest.expires_epoch,
                    })
                } else {
                    Ok(McpApprovalRpcResponse {
                        id: approval_id,
                        status: "approved".to_owned(),
                        scope: Some("session_tool".to_owned()),
                        rationale: latest.rationale,
                        expires_at: latest.expires_epoch,
                    })
                }
            }
            "denied" => Ok(McpApprovalRpcResponse {
                id: approval_id,
                status: "denied".to_owned(),
                scope: None,
                rationale: latest.rationale,
                expires_at: None,
            }),
            "expired" => Ok(McpApprovalRpcResponse {
                id: approval_id,
                status: "expired".to_owned(),
                scope: None,
                rationale: latest.rationale,
                expires_at: None,
            }),
            "consumed" => Ok(McpApprovalRpcResponse {
                id: approval_id,
                status: "denied".to_owned(),
                scope: None,
                rationale: Some("approval grant already consumed".to_owned()),
                expires_at: None,
            }),
            _ => {
                // Timed out while still pending: only expire if no other active hold_waiter
                // shares this approval AND it is an unshared hold_wait near its deadline.
                let remaining_waiters = waiter_guard.map(HoldWaiterGuard::release).unwrap_or(0);
                if remaining_waiters == 0 {
                    let now = now_rfc3339();
                    let expire_cutoff = Utc::now().timestamp() + 30;
                    let new_etag = compute_etag(format!("{approval_id}:expired:{now}").as_bytes());
                    let mut wtx = self.begin_write_tx().await?;
                    let affected = on_tx!(&mut wtx, |tx| {
                        sqlx::query(
                            "UPDATE mcp_approvals
                             SET status = 'expired', etag = $1, updated_at = $2
                             WHERE id = $3 AND cluster_id = $4
                               AND status = 'pending'
                               AND mode = 'hold_wait'
                               AND (expires_epoch IS NULL OR expires_epoch <= $5)",
                        )
                        .bind(&new_etag)
                        .bind(&now)
                        .bind(&approval_id)
                        .bind(cluster_id)
                        .bind(expire_cutoff)
                        .execute(&mut **tx)
                        .await?
                        .rows_affected()
                    });
                    wtx.commit().await?;
                    if affected > 0 {
                        self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                            cluster_id: cluster_id.to_owned(),
                            approval_id: approval_id.clone(),
                            status: "expired".to_owned(),
                            scope: None,
                            rationale: None,
                            expires_at: None,
                        })
                        .await;
                    }
                }
                Ok(McpApprovalRpcResponse {
                    id: approval_id,
                    status: "timeout".to_owned(),
                    scope: None,
                    rationale: None,
                    expires_at: None,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn decide_mcp_approval(
        &self,
        cluster_id: &str,
        approval_id: &str,
        approve: bool,
        input: McpApprovalDecisionInput,
        caller_roles: &[Role],
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<McpApprovalDecisionResult, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let rationale = input
            .rationale
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let scope = if approve {
            match input.scope.as_deref().map(str::trim) {
                None | Some("") | Some("single_use") => "single_use",
                Some("session_tool") => "session_tool",
                Some(other) => {
                    return Err(ConsoleError::BadRequest(format!(
                        "invalid approval scope `{other}`; expected `single_use` or `session_tool`"
                    )));
                }
            }
        } else {
            "single_use"
        };

        let now_epoch = Utc::now().timestamp();
        let now = now_rfc3339();
        let mut wtx = self.begin_write_tx().await?;

        let existing = Self::get_mcp_approval_tx(&mut wtx, cluster_id, approval_id)
            .await?
            .ok_or_else(|| {
                ConsoleError::NotFound(format!("MCP approval `{approval_id}` not found"))
            })?;
        check_if_match(if_match, &existing.etag)?;

        if !existing.approver_roles.is_empty() && !caller_roles.contains(&Role::SuperAdmin) {
            let role_ok = existing.approver_roles.iter().any(|required| {
                Role::parse(required.trim())
                    .map(|r| caller_roles.contains(&r))
                    .unwrap_or(false)
            });
            if !role_ok {
                return Err(ConsoleError::Forbidden(format!(
                    "caller lacks required approver role ({:?}) for this approval",
                    existing.approver_roles
                )));
            }
        }

        if existing.status == "expired"
            || (existing.status == "pending"
                && existing
                    .expires_epoch
                    .is_some_and(|exp| exp <= now_epoch as u64))
        {
            let mut expired_now = false;
            if existing.status == "pending" {
                let new_etag = compute_etag(format!("{approval_id}:expired:{now}").as_bytes());
                let affected = on_tx!(&mut wtx, |tx| {
                    sqlx::query(
                        "UPDATE mcp_approvals SET status = 'expired', etag = $1, updated_at = $2
                         WHERE id = $3 AND cluster_id = $4 AND status = 'pending'",
                    )
                    .bind(&new_etag)
                    .bind(&now)
                    .bind(approval_id)
                    .bind(cluster_id)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected()
                });
                expired_now = affected > 0;
            }
            wtx.commit().await?;
            if expired_now {
                self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                    cluster_id: cluster_id.to_owned(),
                    approval_id: approval_id.to_owned(),
                    status: "expired".to_owned(),
                    scope: None,
                    rationale: None,
                    expires_at: None,
                })
                .await;
            }
            return Err(ConsoleError::Gone(format!(
                "MCP approval `{approval_id}` has expired"
            )));
        }

        if existing.status != "pending" {
            return Err(ConsoleError::Conflict(format!(
                "MCP approval `{approval_id}` is already `{}`",
                existing.status
            )));
        }

        if !approve {
            let new_etag = compute_etag(format!("{approval_id}:denied:{now}").as_bytes());
            let affected = on_tx!(&mut wtx, |tx| {
                sqlx::query(
                    "UPDATE mcp_approvals
                     SET status = 'denied', decided_by = $1, decided_at = $2,
                         rationale = $3, etag = $4, updated_at = $2
                     WHERE id = $5 AND cluster_id = $6 AND status = 'pending'",
                )
                .bind(&actor.actor_id)
                .bind(&now)
                .bind(&rationale)
                .bind(&new_etag)
                .bind(approval_id)
                .bind(cluster_id)
                .execute(&mut **tx)
                .await?
                .rows_affected()
            });
            if affected == 0 {
                return Err(ConsoleError::Conflict(format!(
                    "MCP approval `{approval_id}` was concurrently modified"
                )));
            }

            let updated = Self::get_mcp_approval_tx(&mut wtx, cluster_id, approval_id)
                .await?
                .ok_or_else(|| {
                    ConsoleError::NotFound(format!("MCP approval `{approval_id}` not found"))
                })?;
            let audit_diff = json!({ "rationale": rationale });
            Self::append_audit_tx(
                &mut wtx,
                actor,
                Some(&cluster.org_id),
                Some(cluster_id),
                "mcp_approval.deny",
                "mcp_approval",
                approval_id,
                Some(&audit_diff),
            )
            .await?;
            wtx.commit().await?;

            self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                cluster_id: cluster_id.to_owned(),
                approval_id: approval_id.to_owned(),
                status: "denied".to_owned(),
                scope: None,
                rationale: updated.rationale.clone(),
                expires_at: None,
            })
            .await;

            return Ok(McpApprovalDecisionResult {
                approval: updated,
                convergence: ConvergenceStatus::default(),
            });
        }

        if scope == "session_tool" {
            if !existing.allow_session_grant {
                return Err(ConsoleError::BadRequest(
                    "session_tool grants are not permitted by this tool's policy".to_owned(),
                ));
            }
            if existing
                .session_id
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConsoleError::BadRequest(
                    "session_tool grant requires an active Mcp-Session-Id on the request"
                        .to_owned(),
                ));
            }
        }

        let default_ttl = if scope == "session_tool" {
            DEFAULT_SESSION_GRANT_TTL_SECS
        } else {
            DEFAULT_SINGLE_USE_GRANT_TTL_SECS
        };
        let ttl_secs = input.ttl_secs.unwrap_or(default_ttl).clamp(10, 86_400);
        let expires_epoch = now_epoch + ttl_secs as i64;
        let expires_at = DateTime::from_timestamp(expires_epoch, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        let new_etag = compute_etag(format!("{approval_id}:approved:{scope}:{now}").as_bytes());

        let affected = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "UPDATE mcp_approvals
                 SET status = 'approved', grant_scope = $1, decided_by = $2, decided_at = $3,
                     rationale = $4, expires_at = $5, expires_epoch = $6, max_uses = 1,
                     etag = $7, updated_at = $3
                 WHERE id = $8 AND cluster_id = $9 AND status = 'pending'",
            )
            .bind(scope)
            .bind(&actor.actor_id)
            .bind(&now)
            .bind(&rationale)
            .bind(&expires_at)
            .bind(expires_epoch)
            .bind(&new_etag)
            .bind(approval_id)
            .bind(cluster_id)
            .execute(&mut **tx)
            .await?
            .rows_affected()
        });
        if affected == 0 {
            return Err(ConsoleError::Conflict(format!(
                "MCP approval `{approval_id}` was concurrently modified"
            )));
        }

        let grant_payload = json!({
            "id": existing.id,
            "principal_id": existing.principal_id,
            "server": if existing.server_name.is_empty() { Value::Null } else { json!(existing.server_name) },
            "tool": existing.tool_name,
            "scope": scope,
            "canonical_args_sha256": existing.canonical_args_sha256,
            "session_id": existing.session_id,
            "expires_at": expires_epoch as u64,
            "max_uses": 1,
            "status": "approved",
        });

        let ev = Self::upsert_synced_state_tx(
            &mut wtx,
            cluster_id,
            "mcp.approvals",
            approval_id,
            &grant_payload,
            &now,
        )
        .await?;
        let sync_audit_diff = json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.upsert",
            "mcp.approvals",
            approval_id,
            Some(&sync_audit_diff),
        )
        .await?;
        let updated = Self::get_mcp_approval_tx(&mut wtx, cluster_id, approval_id)
            .await?
            .ok_or_else(|| {
                ConsoleError::NotFound(format!("MCP approval `{approval_id}` not found"))
            })?;
        let approve_audit_diff = json!({
            "scope": scope,
            "ttl_secs": ttl_secs,
            "rationale": rationale,
            "seq": ev.seq,
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_approval.approve",
            "mcp_approval",
            approval_id,
            Some(&approve_audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: "mcp.approvals".to_owned(),
            item_key: approval_id.to_owned(),
            op: "upsert".to_owned(),
            payload: Some(grant_payload),
        })
        .await;
        self.emit_event(ClusterBusEvent::McpApprovalUpdated {
            cluster_id: cluster_id.to_owned(),
            approval_id: approval_id.to_owned(),
            status: "approved".to_owned(),
            scope: Some(scope.to_owned()),
            rationale: updated.rationale.clone(),
            expires_at: Some(expires_epoch as u64),
        })
        .await;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "mcp.approvals", ev.seq)
            .await?;

        Ok(McpApprovalDecisionResult {
            approval: updated,
            convergence,
        })
    }

    pub async fn consume_mcp_approval(
        &self,
        cluster_id: &str,
        node_id: &str,
        approval_id: &str,
    ) -> Result<McpApprovalConsumeResponse, ConsoleError> {
        let now_epoch = Utc::now().timestamp();
        let now = now_rfc3339();
        let new_etag = compute_etag(format!("{approval_id}:consumed:{now}").as_bytes());
        let actor = AuditActor::system(format!("node:{node_id}"));

        let mut wtx = self.begin_write_tx().await?;
        let affected = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "UPDATE mcp_approvals
                 SET status = 'consumed', uses_count = uses_count + 1,
                     consumed_at = $1, consumed_by_node_id = $2,
                     etag = $3, updated_at = $1
                 WHERE id = $4 AND cluster_id = $5
                   AND status = 'approved'
                   AND grant_scope = 'single_use'
                   AND uses_count < max_uses
                   AND (expires_epoch IS NULL OR expires_epoch > $6)",
            )
            .bind(&now)
            .bind(node_id)
            .bind(&new_etag)
            .bind(approval_id)
            .bind(cluster_id)
            .bind(now_epoch)
            .execute(&mut **tx)
            .await?
            .rows_affected()
        });

        if affected == 0 {
            let rec = Self::get_mcp_approval_tx(&mut wtx, cluster_id, approval_id)
                .await?
                .ok_or_else(|| {
                    ConsoleError::NotFound(format!("MCP approval `{approval_id}` not found"))
                })?;
            drop(wtx);
            if rec.status == "expired"
                || rec.expires_epoch.is_some_and(|exp| exp <= now_epoch as u64)
            {
                return Err(ConsoleError::Gone(format!(
                    "MCP approval `{approval_id}` has expired"
                )));
            }
            return Err(ConsoleError::Conflict(format!(
                "MCP approval `{approval_id}` cannot be consumed (status=`{}`, scope=`{}`)",
                rec.status,
                rec.grant_scope.as_deref().unwrap_or("none")
            )));
        }

        let ev =
            Self::delete_synced_state_tx(&mut wtx, cluster_id, "mcp.approvals", approval_id, &now)
                .await?;
        let updated = Self::get_mcp_approval_tx(&mut wtx, cluster_id, approval_id)
            .await?
            .ok_or_else(|| {
                ConsoleError::NotFound(format!("MCP approval `{approval_id}` not found"))
            })?;
        let audit_diff = json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            &actor,
            Some(&updated.org_id),
            Some(cluster_id),
            "synced_state.delete",
            "mcp.approvals",
            approval_id,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: "mcp.approvals".to_owned(),
            item_key: approval_id.to_owned(),
            op: "delete".to_owned(),
            payload: None,
        })
        .await;
        self.emit_event(ClusterBusEvent::McpApprovalUpdated {
            cluster_id: cluster_id.to_owned(),
            approval_id: approval_id.to_owned(),
            status: "consumed".to_owned(),
            scope: updated.grant_scope.clone(),
            rationale: updated.rationale.clone(),
            expires_at: updated.expires_epoch,
        })
        .await;

        Ok(McpApprovalConsumeResponse {
            consumed: true,
            id: approval_id.to_owned(),
            uses_count: updated.uses_count,
        })
    }

    // =========================================================================
    // Kill-Switch & Active Incidents (`mcp_kill_switches`, `mcp_incidents`)
    // =========================================================================

    pub async fn list_mcp_kill_switches(
        &self,
        cluster_id: &str,
        include_inactive: bool,
    ) -> Result<Vec<McpKillSwitchRecord>, ConsoleError> {
        let mut items: Vec<McpKillSwitchRecord> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, scope, target, reason, created_by,
                        expires_at, expires_epoch, active, lifted_by, lifted_at,
                        etag, created_at, updated_at
                 FROM mcp_kill_switches
                 WHERE cluster_id = $1
                 ORDER BY created_at DESC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(kill_switch_from_row).collect()
        });

        let now_epoch = Utc::now().timestamp().max(0) as u64;
        if !include_inactive {
            items.retain(|r| r.active && r.expires_epoch.is_none_or(|e| e > now_epoch));
        }
        Ok(items)
    }

    pub async fn create_mcp_kill_switch(
        &self,
        cluster_id: &str,
        input: CreateMcpKillSwitchInput,
        actor: &AuditActor,
    ) -> Result<McpKillSwitchMutationResult, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let scope = match input.scope.trim() {
            "principal" | "session" | "server" | "tool" => input.scope.trim().to_owned(),
            other => {
                return Err(ConsoleError::BadRequest(format!(
                    "invalid kill-switch scope `{other}`; expected principal, session, server, or tool"
                )));
            }
        };
        let target = input.target.trim().to_owned();
        if target.is_empty() {
            return Err(ConsoleError::BadRequest(
                "kill-switch target cannot be empty".to_owned(),
            ));
        }
        let (expires_at, expires_epoch) =
            parse_expires_input(input.expires_at.as_ref(), input.ttl_secs)?;

        let id = new_id("ks");
        let now = now_rfc3339();
        let etag = compute_etag(format!("{id}:{scope}:{target}:{now}").as_bytes());
        let reason = input.reason.trim().to_owned();
        let synced_payload = json!({
            "id": id,
            "scope": scope,
            "target": target,
            "reason": reason,
            "created_by": actor.actor_id,
            "expires_at": expires_epoch.and_then(|e| u64::try_from(e).ok()),
        });

        let mut wtx = self.begin_write_tx().await?;
        on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "INSERT INTO mcp_kill_switches
                    (id, org_id, cluster_id, scope, target, reason, created_by,
                     expires_at, expires_epoch, active, etag, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, $10, $11, $11)",
            )
            .bind(&id)
            .bind(&cluster.org_id)
            .bind(cluster_id)
            .bind(&scope)
            .bind(&target)
            .bind(&reason)
            .bind(&actor.actor_id)
            .bind(&expires_at)
            .bind(expires_epoch)
            .bind(&etag)
            .bind(&now)
            .execute(&mut **tx)
            .await?;

            if let Some(ref inc_id) = input.incident_id {
                sqlx::query(
                    "UPDATE mcp_incidents
                     SET status = 'mitigated', kill_switch_id = $1, updated_at = $2
                     WHERE cluster_id = $3 AND id = $4",
                )
                .bind(&id)
                .bind(&now)
                .bind(cluster_id)
                .bind(inc_id.trim())
                .execute(&mut **tx)
                .await?;
            }
        });

        let ev = Self::upsert_synced_state_tx(
            &mut wtx,
            cluster_id,
            "mcp.kill_switch",
            &id,
            &synced_payload,
            &now,
        )
        .await?;
        let sync_audit_diff = json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.upsert",
            "mcp.kill_switch",
            &id,
            Some(&sync_audit_diff),
        )
        .await?;
        let ks_audit_diff = json!({
            "scope": scope,
            "target": target,
            "expires_at": expires_at,
            "seq": ev.seq,
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_kill_switch.create",
            "mcp_kill_switch",
            &id,
            Some(&ks_audit_diff),
        )
        .await?;
        let rule = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, scope, target, reason, created_by,
                        expires_at, expires_epoch, active, lifted_by, lifted_at,
                        etag, created_at, updated_at
                 FROM mcp_kill_switches WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(&id)
            .fetch_one(&mut **tx)
            .await
            .map(kill_switch_from_row)?
        });
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: "mcp.kill_switch".to_owned(),
            item_key: id.clone(),
            op: "upsert".to_owned(),
            payload: Some(synced_payload),
        })
        .await;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "mcp.kill_switch", ev.seq)
            .await?;

        Ok(McpKillSwitchMutationResult { rule, convergence })
    }

    pub async fn delete_mcp_kill_switch(
        &self,
        cluster_id: &str,
        id: &str,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<ConvergenceStatus, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let now = now_rfc3339();
        let new_etag = compute_etag(format!("{id}:lifted:{now}").as_bytes());
        let mut wtx = self.begin_write_tx().await?;

        let existing: Option<McpKillSwitchRecord> = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, scope, target, reason, created_by,
                        expires_at, expires_epoch, active, lifted_by, lifted_at,
                        etag, created_at, updated_at
                 FROM mcp_kill_switches WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .map(kill_switch_from_row)
        });

        let rec = existing.ok_or_else(|| {
            ConsoleError::NotFound(format!("MCP kill-switch rule `{id}` not found"))
        })?;
        check_if_match(if_match, &rec.etag)?;

        on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "UPDATE mcp_kill_switches
                 SET active = 0, lifted_by = $1, lifted_at = $2, etag = $3, updated_at = $2
                 WHERE cluster_id = $4 AND id = $5",
            )
            .bind(&actor.actor_id)
            .bind(&now)
            .bind(&new_etag)
            .bind(cluster_id)
            .bind(id)
            .execute(&mut **tx)
            .await?;
        });

        let ev =
            Self::delete_synced_state_tx(&mut wtx, cluster_id, "mcp.kill_switch", id, &now).await?;
        let sync_audit_diff = json!({ "seq": ev.seq });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "synced_state.delete",
            "mcp.kill_switch",
            id,
            Some(&sync_audit_diff),
        )
        .await?;
        let ks_audit_diff = json!({
            "scope": rec.scope,
            "target": rec.target,
            "seq": ev.seq,
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_kill_switch.delete",
            "mcp_kill_switch",
            id,
            Some(&ks_audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::StateDelta {
            cluster_id: cluster_id.to_owned(),
            seq: ev.seq,
            namespace: "mcp.kill_switch".to_owned(),
            item_key: id.to_owned(),
            op: "delete".to_owned(),
            payload: None,
        })
        .await;
        let convergence = self
            .compute_namespace_convergence(cluster_id, "mcp.kill_switch", ev.seq)
            .await?;

        Ok(convergence)
    }

    pub async fn list_mcp_incidents(
        &self,
        cluster_id: &str,
        status_filter: Option<&str>,
    ) -> Result<Vec<McpIncidentRecord>, ConsoleError> {
        let mut items: Vec<McpIncidentRecord> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id, node_id, kind, severity, principal_id,
                        session_id, server_name, tool_name, detail, metadata_json, status,
                        kill_switch_id, resolved_by, resolved_at, etag, created_at, updated_at
                 FROM mcp_incidents
                 WHERE cluster_id = $1
                 ORDER BY created_at DESC",
            )
            .bind(cluster_id)
            .fetch_all(p)
            .await?;
            rows.into_iter().map(incident_from_row).collect()
        });
        if let Some(st) = status_filter.map(str::trim).filter(|s| !s.is_empty()) {
            items.retain(|i| i.status == st);
        }
        Ok(items)
    }

    pub async fn list_mcp_agent_ids_for_teams(
        &self,
        cluster_id: &str,
        team_ids: &[String],
    ) -> Result<Vec<String>, ConsoleError> {
        if team_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut placeholders = Vec::with_capacity(team_ids.len());
        for i in 0..team_ids.len() {
            placeholders.push(format!("${}", i + 2));
        }
        let sql = format!(
            "SELECT agent_id
             FROM mcp_agent_acls
             WHERE cluster_id = $1 AND team_id IN ({})",
            placeholders.join(", ")
        );
        let items = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql).bind(cluster_id);
            for tid in team_ids {
                q = q.bind(tid);
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter()
                .map(|r| r.get::<String, _>("agent_id"))
                .collect::<Vec<_>>()
        });
        Ok(items)
    }

    pub async fn list_mcp_approvals_for_sessions(
        &self,
        cluster_id: &str,
        session_ids: &[String],
    ) -> Result<Vec<McpApprovalRecord>, ConsoleError> {
        if session_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut placeholders = Vec::with_capacity(session_ids.len());
        for i in 0..session_ids.len() {
            placeholders.push(format!("${}", i + 2));
        }
        let sql = format!(
            "SELECT id, org_id, cluster_id, principal_id, server_name, tool_name,
                    canonical_args_sha256, arguments_redacted_json, mode, wait_timeout_secs,
                    session_id, approver_roles_json, allow_session_grant, status, grant_scope,
                    decided_by, decided_at, rationale, expires_at, expires_epoch, max_uses,
                    uses_count, consumed_at, consumed_by_node_id, requested_by_node_id, etag,
                    created_at, updated_at
             FROM mcp_approvals
             WHERE cluster_id = $1 AND session_id IN ({})
             ORDER BY created_at ASC, id ASC",
            placeholders.join(", ")
        );
        let items = on_db!(&self.pool, |p| {
            let mut q = sqlx::query(&sql).bind(cluster_id);
            for sid in session_ids {
                q = q.bind(sid);
            }
            let rows = q.fetch_all(p).await?;
            rows.into_iter().map(approval_from_row).collect()
        });
        Ok(items)
    }

    pub async fn ensure_loop_breaker_incident(
        &self,
        cluster_id: &str,
        input: RecordMcpIncidentInput,
    ) -> Result<(), ConsoleError> {
        let existing = on_db!(&self.pool, |p| {
            sqlx::query(
                "SELECT id FROM mcp_incidents
                 WHERE cluster_id = $1
                   AND status = 'active'
                   AND kind = $2
                   AND COALESCE(principal_id, '') = COALESCE($3, '')
                   AND COALESCE(session_id, '') = COALESCE($4, '')
                   AND COALESCE(tool_name, '') = COALESCE($5, '')
                 LIMIT 1",
            )
            .bind(cluster_id)
            .bind(&input.kind)
            .bind(&input.principal_id)
            .bind(&input.session_id)
            .bind(&input.tool_name)
            .fetch_optional(p)
            .await?
            .map(|r| r.get::<String, _>("id"))
        });
        if existing.is_some() {
            return Ok(());
        }
        let _ = self
            .record_mcp_incident(cluster_id, input, &AuditActor::system("telemetry-ingest"))
            .await?;
        Ok(())
    }

    pub async fn record_mcp_incident(
        &self,
        cluster_id: &str,
        input: RecordMcpIncidentInput,
        actor: &AuditActor,
    ) -> Result<McpIncidentRecord, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let kind = input.kind.trim().to_owned();
        if kind.is_empty() {
            return Err(ConsoleError::BadRequest(
                "incident kind cannot be empty".to_owned(),
            ));
        }
        let severity = match input.severity.trim() {
            "low" | "medium" | "high" | "critical" => input.severity.trim().to_owned(),
            other => {
                return Err(ConsoleError::BadRequest(format!(
                    "invalid incident severity `{other}`"
                )));
            }
        };
        let id = new_id("inc");
        let now = now_rfc3339();
        let etag = compute_etag(format!("{id}:{kind}:{now}").as_bytes());
        let metadata_json = serde_json::to_string(&input.metadata)
            .map_err(|e| ConsoleError::Internal(e.to_string()))?;

        let mut wtx = self.begin_write_tx().await?;
        let rec = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "INSERT INTO mcp_incidents
                    (id, org_id, cluster_id, node_id, kind, severity, principal_id,
                     session_id, server_name, tool_name, detail, metadata_json, status,
                     etag, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'active', $13, $14, $14)",
            )
            .bind(&id)
            .bind(&cluster.org_id)
            .bind(cluster_id)
            .bind(&input.node_id)
            .bind(&kind)
            .bind(&severity)
            .bind(&input.principal_id)
            .bind(&input.session_id)
            .bind(&input.server_name)
            .bind(&input.tool_name)
            .bind(input.detail.trim())
            .bind(&metadata_json)
            .bind(&etag)
            .bind(&now)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "SELECT id, org_id, cluster_id, node_id, kind, severity, principal_id,
                        session_id, server_name, tool_name, detail, metadata_json, status,
                        kill_switch_id, resolved_by, resolved_at, etag, created_at, updated_at
                 FROM mcp_incidents WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(&id)
            .fetch_one(&mut **tx)
            .await
            .map(incident_from_row)?
        });

        let audit_diff = json!({
            "kind": kind,
            "severity": severity,
            "principal_id": rec.principal_id,
            "tool_name": rec.tool_name,
        });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_incident.record",
            "mcp_incident",
            &id,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::McpIncidentRecorded {
            cluster_id: cluster_id.to_owned(),
            incident_id: id,
            status: "active".to_owned(),
        })
        .await;

        Ok(rec)
    }

    pub async fn resolve_mcp_incident(
        &self,
        cluster_id: &str,
        incident_id: &str,
        input: ResolveMcpIncidentInput,
        if_match: Option<&str>,
        actor: &AuditActor,
    ) -> Result<McpIncidentRecord, ConsoleError> {
        let cluster = self.get_cluster_by_id(cluster_id).await?;
        let next_status = match input.status.as_deref().map(str::trim) {
            None | Some("") | Some("resolved") => "resolved",
            Some("mitigated") => "mitigated",
            Some(other) => {
                return Err(ConsoleError::BadRequest(format!(
                    "invalid incident resolution status `{other}`"
                )));
            }
        };
        let now = now_rfc3339();
        let new_etag = compute_etag(format!("{incident_id}:{next_status}:{now}").as_bytes());

        let mut wtx = self.begin_write_tx().await?;
        let existing: Option<McpIncidentRecord> = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "SELECT id, org_id, cluster_id, node_id, kind, severity, principal_id,
                        session_id, server_name, tool_name, detail, metadata_json, status,
                        kill_switch_id, resolved_by, resolved_at, etag, created_at, updated_at
                 FROM mcp_incidents WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(incident_id)
            .fetch_optional(&mut **tx)
            .await?
            .map(incident_from_row)
        });
        let rec = existing.ok_or_else(|| {
            ConsoleError::NotFound(format!("MCP incident `{incident_id}` not found"))
        })?;
        check_if_match(if_match, &rec.etag)?;

        let ks_id = input.kill_switch_id.or(rec.kill_switch_id);
        let updated = on_tx!(&mut wtx, |tx| {
            sqlx::query(
                "UPDATE mcp_incidents
                 SET status = $1, kill_switch_id = $2, resolved_by = $3, resolved_at = $4,
                     etag = $5, updated_at = $4
                 WHERE cluster_id = $6 AND id = $7",
            )
            .bind(next_status)
            .bind(&ks_id)
            .bind(&actor.actor_id)
            .bind(&now)
            .bind(&new_etag)
            .bind(cluster_id)
            .bind(incident_id)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "SELECT id, org_id, cluster_id, node_id, kind, severity, principal_id,
                        session_id, server_name, tool_name, detail, metadata_json, status,
                        kill_switch_id, resolved_by, resolved_at, etag, created_at, updated_at
                 FROM mcp_incidents WHERE cluster_id = $1 AND id = $2",
            )
            .bind(cluster_id)
            .bind(incident_id)
            .fetch_one(&mut **tx)
            .await
            .map(incident_from_row)?
        });

        let audit_diff = json!({ "status": next_status, "kill_switch_id": ks_id });
        Self::append_audit_tx(
            &mut wtx,
            actor,
            Some(&cluster.org_id),
            Some(cluster_id),
            "mcp_incident.resolve",
            "mcp_incident",
            incident_id,
            Some(&audit_diff),
        )
        .await?;
        wtx.commit().await?;

        self.emit_event(ClusterBusEvent::McpIncidentRecorded {
            cluster_id: cluster_id.to_owned(),
            incident_id: incident_id.to_owned(),
            status: next_status.to_owned(),
        })
        .await;

        Ok(updated)
    }

    // =========================================================================
    // Background Expiry Reaper (`mcp_approvals` + `mcp_kill_switches`)
    // =========================================================================

    pub async fn reap_expired_mcp_state(&self) -> Result<usize, ConsoleError> {
        let now_epoch = Utc::now().timestamp();
        let now = now_rfc3339();
        let actor = AuditActor::system("mcp-expiry-reaper");
        let mut reaped = 0usize;

        let expired_approvals: Vec<(String, String, String)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id
                 FROM mcp_approvals
                 WHERE status IN ('pending', 'approved')
                   AND expires_epoch IS NOT NULL
                   AND expires_epoch <= $1",
            )
            .bind(now_epoch)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get("id"), r.get("org_id"), r.get("cluster_id")))
                .collect()
        });

        for (id, org_id, cluster_id) in expired_approvals {
            let new_etag = compute_etag(format!("{id}:reaped:{now}").as_bytes());
            let mut wtx = self.begin_write_tx().await?;
            let current_status: Option<String> = on_tx!(&mut wtx, |tx| {
                sqlx::query_scalar(
                    "SELECT status FROM mcp_approvals
                     WHERE id = $1 AND status IN ('pending', 'approved')
                       AND expires_epoch IS NOT NULL AND expires_epoch <= $2",
                )
                .bind(&id)
                .bind(now_epoch)
                .fetch_optional(&mut **tx)
                .await?
            });
            let Some(prev_status) = current_status else {
                continue;
            };
            let affected = on_tx!(&mut wtx, |tx| {
                sqlx::query(
                    "UPDATE mcp_approvals
                     SET status = 'expired', etag = $1, updated_at = $2
                     WHERE id = $3 AND status IN ('pending', 'approved')
                       AND expires_epoch IS NOT NULL AND expires_epoch <= $4",
                )
                .bind(&new_etag)
                .bind(&now)
                .bind(&id)
                .bind(now_epoch)
                .execute(&mut **tx)
                .await?
                .rows_affected()
            });
            if affected == 0 {
                continue;
            }
            let sync_del_ev = if prev_status == "approved" {
                let ev =
                    Self::delete_synced_state_tx(&mut wtx, &cluster_id, "mcp.approvals", &id, &now)
                        .await?;
                let audit_diff = json!({ "seq": ev.seq });
                Self::append_audit_tx(
                    &mut wtx,
                    &actor,
                    Some(&org_id),
                    Some(&cluster_id),
                    "synced_state.delete",
                    "mcp.approvals",
                    &id,
                    Some(&audit_diff),
                )
                .await?;
                Some(ev)
            } else {
                None
            };
            wtx.commit().await?;

            if let Some(ev) = sync_del_ev {
                self.emit_event(ClusterBusEvent::StateDelta {
                    cluster_id: cluster_id.clone(),
                    seq: ev.seq,
                    namespace: "mcp.approvals".to_owned(),
                    item_key: id.clone(),
                    op: "delete".to_owned(),
                    payload: None,
                })
                .await;
            }
            self.emit_event(ClusterBusEvent::McpApprovalUpdated {
                cluster_id,
                approval_id: id,
                status: "expired".to_owned(),
                scope: None,
                rationale: None,
                expires_at: None,
            })
            .await;
            reaped += 1;
        }

        // Reconciliation sweep: remove any orphaned or non-'approved' entries in Channel 2
        // `control_state_current` under `mcp.approvals`.
        let stale_channel2_approvals: Vec<(String, String)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT c.cluster_id, c.item_key
                 FROM control_state_current c
                 LEFT JOIN mcp_approvals a
                   ON a.cluster_id = c.cluster_id AND a.id = c.item_key
                 WHERE c.namespace = 'mcp.approvals'
                   AND (a.id IS NULL OR a.status != 'approved')",
            )
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get("cluster_id"), r.get("item_key")))
                .collect()
        });

        for (cluster_id, item_key) in stale_channel2_approvals {
            let mut wtx = self.begin_write_tx().await?;
            let still_stale: Option<(Option<String>, Option<String>)> = on_tx!(&mut wtx, |tx| {
                sqlx::query(
                    "SELECT a.status AS app_status, cl.org_id AS org_id
                     FROM control_state_current c
                     LEFT JOIN mcp_approvals a
                       ON a.cluster_id = c.cluster_id AND a.id = c.item_key
                     LEFT JOIN clusters cl
                       ON cl.id = c.cluster_id
                     WHERE c.cluster_id = $1 AND c.namespace = 'mcp.approvals' AND c.item_key = $2",
                )
                .bind(&cluster_id)
                .bind(&item_key)
                .fetch_optional(&mut **tx)
                .await?
                .map(|r| (r.get("app_status"), r.get("org_id")))
            });
            let Some((app_status, org_id)) = still_stale else {
                continue;
            };
            if app_status.as_deref() == Some("approved") {
                continue;
            }
            let ev = Self::delete_synced_state_tx(
                &mut wtx,
                &cluster_id,
                "mcp.approvals",
                &item_key,
                &now,
            )
            .await?;
            let audit_diff = json!({ "seq": ev.seq, "reason": "reconcile_non_approved" });
            Self::append_audit_tx(
                &mut wtx,
                &actor,
                org_id.as_deref(),
                Some(&cluster_id),
                "synced_state.delete",
                "mcp.approvals",
                &item_key,
                Some(&audit_diff),
            )
            .await?;
            wtx.commit().await?;

            self.emit_event(ClusterBusEvent::StateDelta {
                cluster_id,
                seq: ev.seq,
                namespace: "mcp.approvals".to_owned(),
                item_key,
                op: "delete".to_owned(),
                payload: None,
            })
            .await;
            reaped += 1;
        }

        let expired_ks: Vec<(String, String, String)> = on_db!(&self.pool, |p| {
            let rows = sqlx::query(
                "SELECT id, org_id, cluster_id
                 FROM mcp_kill_switches
                 WHERE active = 1
                   AND expires_epoch IS NOT NULL
                   AND expires_epoch <= $1",
            )
            .bind(now_epoch)
            .fetch_all(p)
            .await?;
            rows.into_iter()
                .map(|r| (r.get("id"), r.get("org_id"), r.get("cluster_id")))
                .collect()
        });

        for (id, org_id, cluster_id) in expired_ks {
            let new_etag = compute_etag(format!("{id}:ks_expired:{now}").as_bytes());
            let mut wtx = self.begin_write_tx().await?;
            let affected = on_tx!(&mut wtx, |tx| {
                sqlx::query(
                    "UPDATE mcp_kill_switches
                     SET active = 0, etag = $1, updated_at = $2
                     WHERE id = $3 AND active = 1
                       AND expires_epoch IS NOT NULL AND expires_epoch <= $4",
                )
                .bind(&new_etag)
                .bind(&now)
                .bind(&id)
                .bind(now_epoch)
                .execute(&mut **tx)
                .await?
                .rows_affected()
            });
            if affected == 0 {
                continue;
            }
            let ev =
                Self::delete_synced_state_tx(&mut wtx, &cluster_id, "mcp.kill_switch", &id, &now)
                    .await?;
            let sync_audit_diff = json!({ "seq": ev.seq });
            Self::append_audit_tx(
                &mut wtx,
                &actor,
                Some(&org_id),
                Some(&cluster_id),
                "synced_state.delete",
                "mcp.kill_switch",
                &id,
                Some(&sync_audit_diff),
            )
            .await?;
            Self::append_audit_tx(
                &mut wtx,
                &actor,
                Some(&org_id),
                Some(&cluster_id),
                "mcp_kill_switch.expire",
                "mcp_kill_switch",
                &id,
                None,
            )
            .await?;
            wtx.commit().await?;

            self.emit_event(ClusterBusEvent::StateDelta {
                cluster_id,
                seq: ev.seq,
                namespace: "mcp.kill_switch".to_owned(),
                item_key: id,
                op: "delete".to_owned(),
                payload: None,
            })
            .await;
            reaped += 1;
        }

        Ok(reaped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ConsoleStoreConfig, InitialBootstrapInput};

    #[tokio::test]
    async fn consume_approval_returns_404_410_409_and_reaper_cleans_expired_state() {
        let store = ConsoleStore::connect(ConsoleStoreConfig {
            database_url: "sqlite::memory:".to_owned(),
            master_key_encoded: None,
        })
        .await
        .unwrap();
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@test.dev".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "password1234".to_owned(),
                org_slug: "org1".to_owned(),
                org_name: "Org 1".to_owned(),
                cluster_slug: "cls1".to_owned(),
                cluster_name: "Cluster 1".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();
        let cls_id = boot.cluster.id;
        let actor = AuditActor::system("test");

        // 404 on unknown approval
        let err_404 = store
            .consume_mcp_approval(&cls_id, "node_1", "appr_missing")
            .await
            .unwrap_err();
        assert!(matches!(err_404, ConsoleError::NotFound(_)));

        // Create pending approval -> 409 on consume while pending
        let (pending, _) = store
            .request_or_reuse_mcp_approval(
                &cls_id,
                "node_1",
                CreateMcpApprovalRpcInput {
                    principal_id: "agent_1".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__create_issue".to_owned(),
                    canonical_args_sha256: "sha256:aaaa".to_owned(),
                    arguments_redacted: json!({}),
                    mode: "async".to_owned(),
                    wait_timeout_secs: 60,
                    session_id: None,
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();
        let err_409 = store
            .consume_mcp_approval(&cls_id, "node_1", &pending.id)
            .await
            .unwrap_err();
        assert!(matches!(err_409, ConsoleError::Conflict(_)));

        // Approve and set expires_epoch in the past -> consume returns 410 Gone, then reaper cleans up.
        store
            .decide_mcp_approval(
                &cls_id,
                &pending.id,
                true,
                McpApprovalDecisionInput::default(),
                &[Role::SuperAdmin],
                None,
                &actor,
            )
            .await
            .unwrap();
        let past_epoch = Utc::now().timestamp() - 10;
        on_db!(&store.pool, |p| {
            sqlx::query("UPDATE mcp_approvals SET expires_epoch = $1 WHERE id = $2")
                .bind(past_epoch)
                .bind(&pending.id)
                .execute(p)
                .await
                .unwrap();
        });
        let err_410 = store
            .consume_mcp_approval(&cls_id, "node_1", &pending.id)
            .await
            .unwrap_err();
        assert!(matches!(err_410, ConsoleError::Gone(_)));

        let reaped = store.reap_expired_mcp_state().await.unwrap();
        assert_eq!(reaped, 1);
        let after = store.get_mcp_approval(&cls_id, &pending.id).await.unwrap();
        assert_eq!(after.status, "expired");
    }

    async fn pooled_sqlite_store() -> (
        tempfile::TempDir,
        std::sync::Arc<ConsoleStore>,
        crate::db::InitialBootstrapResult,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("console_pooled.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let store = std::sync::Arc::new(
            ConsoleStore::connect(ConsoleStoreConfig {
                database_url: url,
                master_key_encoded: None,
            })
            .await
            .unwrap(),
        );
        let boot = store
            .initial_bootstrap(InitialBootstrapInput {
                admin_email: "admin@pooled.dev".to_owned(),
                admin_name: "Admin".to_owned(),
                admin_password: "password1234".to_owned(),
                org_slug: "orgp".to_owned(),
                org_name: "Org Pooled".to_owned(),
                cluster_slug: "clsp".to_owned(),
                cluster_name: "Cluster Pooled".to_owned(),
                environment: "production".to_owned(),
                import_toml: None,
                auto_publish: false,
            })
            .await
            .unwrap();
        (dir, store, boot)
    }

    #[tokio::test]
    async fn pooled_sqlite_approve_vs_consume_80_iters_has_zero_busy_and_zero_leaked_grants() {
        let (_dir, store, boot) = pooled_sqlite_store().await;
        let cls_id = boot.cluster.id.clone();
        let actor = AuditActor::system("admin-race");

        for iter in 0..80usize {
            let (pending, created) = store
                .request_or_reuse_mcp_approval(
                    &cls_id,
                    "node_1",
                    CreateMcpApprovalRpcInput {
                        principal_id: "agent_race".to_owned(),
                        server: Some("github".to_owned()),
                        tool: "github__create_issue".to_owned(),
                        canonical_args_sha256: format!("sha256:{iter:064x}"),
                        arguments_redacted: json!({ "iter": iter }),
                        mode: "async".to_owned(),
                        wait_timeout_secs: 60,
                        session_id: None,
                        approver_roles: vec![],
                        allow_session_grant: false,
                    },
                )
                .await
                .unwrap();
            assert!(created);

            let appr_id = pending.id.clone();
            let store_a = std::sync::Arc::clone(&store);
            let cls_a = cls_id.clone();
            let id_a = appr_id.clone();
            let actor_a = actor.clone();
            let approve_fut = async move {
                store_a
                    .decide_mcp_approval(
                        &cls_a,
                        &id_a,
                        true,
                        McpApprovalDecisionInput::default(),
                        &[Role::SuperAdmin],
                        None,
                        &actor_a,
                    )
                    .await
            };

            let store_c = std::sync::Arc::clone(&store);
            let cls_c = cls_id.clone();
            let id_c = appr_id.clone();
            let consume_fut = async move {
                for _ in 0..150 {
                    match store_c.consume_mcp_approval(&cls_c, "node_1", &id_c).await {
                        Ok(res) => return Ok(Some(res)),
                        Err(ConsoleError::Conflict(_)) => {
                            tokio::task::yield_now().await;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(None)
            };

            let (approve_res, consume_res) = tokio::join!(approve_fut, consume_fut);
            approve_res.unwrap_or_else(|e| panic!("iter {iter} approve failed: {e:?}"));
            let consumed =
                consume_res.unwrap_or_else(|e| panic!("iter {iter} consume failed: {e:?}"));
            if consumed.is_none() {
                // Consume loop yielded before approve committed; consume once now.
                store
                    .consume_mcp_approval(&cls_id, "node_1", &appr_id)
                    .await
                    .unwrap_or_else(|e| panic!("iter {iter} post-approve consume failed: {e:?}"));
            }
        }

        let (_, synced_entries) = store
            .get_namespace_full_sync(&cls_id, "mcp.approvals")
            .await
            .unwrap();
        assert!(
            synced_entries.is_empty(),
            "expected zero leaked mcp.approvals entries after 80 approve/consume races, found: {synced_entries:?}"
        );

        // Verify `reap_expired_mcp_state` reconciliation sweep cleans orphaned and non-approved
        // `mcp.approvals` entries in `control_state_current`.
        let one_consumed = store
            .list_mcp_approvals(&cls_id, Some("consumed"), None)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        store
            .upsert_synced_state(
                &cls_id,
                "mcp.approvals",
                &one_consumed.id,
                json!({ "id": one_consumed.id, "status": "approved" }),
                &actor,
            )
            .await
            .unwrap();
        store
            .upsert_synced_state(
                &cls_id,
                "mcp.approvals",
                "appr_orphan_999",
                json!({ "id": "appr_orphan_999", "status": "approved" }),
                &actor,
            )
            .await
            .unwrap();
        let reaped = store.reap_expired_mcp_state().await.unwrap();
        assert!(
            reaped >= 2,
            "expected reaper to sweep >= 2 stale grants, got {reaped}"
        );
        let (_, after_sweep) = store
            .get_namespace_full_sync(&cls_id, "mcp.approvals")
            .await
            .unwrap();
        assert!(
            after_sweep.is_empty(),
            "reaper sweep left stale mcp.approvals entries: {after_sweep:?}"
        );
    }

    #[tokio::test]
    async fn hold_wait_timeout_preserves_shared_async_and_longer_hold_wait_while_expiring_unshared()
    {
        let (_dir, store, boot) = pooled_sqlite_store().await;
        let cls_id = boot.cluster.id.clone();
        let actor = AuditActor::system("admin-hw");

        // Case 1: Shared `async` (300s) approval survives a 1s `hold_wait` timeout.
        let (async_rec, _) = store
            .request_or_reuse_mcp_approval(
                &cls_id,
                "node_1",
                CreateMcpApprovalRpcInput {
                    principal_id: "agent_hw".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__delete_repo".to_owned(),
                    canonical_args_sha256: "sha256:case1".to_owned(),
                    arguments_redacted: json!({ "repo": "a/b" }),
                    mode: "async".to_owned(),
                    wait_timeout_secs: 300,
                    session_id: None,
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();
        let hw_timeout = store
            .hold_wait_mcp_approval(
                &cls_id,
                "node_2",
                CreateMcpApprovalRpcInput {
                    principal_id: "agent_hw".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__delete_repo".to_owned(),
                    canonical_args_sha256: "sha256:case1".to_owned(),
                    arguments_redacted: json!({ "repo": "a/b" }),
                    mode: "hold_wait".to_owned(),
                    wait_timeout_secs: 1,
                    session_id: None,
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(hw_timeout.id, async_rec.id);
        assert_eq!(hw_timeout.status, "timeout");
        let after_case1 = store
            .get_mcp_approval(&cls_id, &async_rec.id)
            .await
            .unwrap();
        assert_eq!(after_case1.status, "pending");
        assert_eq!(after_case1.mode, "async");

        // Case 2: Shared longer `hold_wait` (60s) survives a concurrent 1s `hold_wait` timeout
        // and still wakes on approval.
        let store_long = std::sync::Arc::clone(&store);
        let cls_long = cls_id.clone();
        let long_task = tokio::spawn(async move {
            store_long
                .hold_wait_mcp_approval(
                    &cls_long,
                    "node_1",
                    CreateMcpApprovalRpcInput {
                        principal_id: "agent_hw".to_owned(),
                        server: Some("github".to_owned()),
                        tool: "github__delete_repo".to_owned(),
                        canonical_args_sha256: "sha256:case2".to_owned(),
                        arguments_redacted: json!({ "repo": "c/d" }),
                        mode: "hold_wait".to_owned(),
                        wait_timeout_secs: 60,
                        session_id: None,
                        approver_roles: vec![],
                        allow_session_grant: false,
                    },
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let short_res = store
            .hold_wait_mcp_approval(
                &cls_id,
                "node_2",
                CreateMcpApprovalRpcInput {
                    principal_id: "agent_hw".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__delete_repo".to_owned(),
                    canonical_args_sha256: "sha256:case2".to_owned(),
                    arguments_redacted: json!({ "repo": "c/d" }),
                    mode: "hold_wait".to_owned(),
                    wait_timeout_secs: 1,
                    session_id: None,
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(short_res.status, "timeout");
        let after_short = store
            .get_mcp_approval(&cls_id, &short_res.id)
            .await
            .unwrap();
        assert_eq!(after_short.status, "pending");
        store
            .decide_mcp_approval(
                &cls_id,
                &short_res.id,
                true,
                McpApprovalDecisionInput::default(),
                &[Role::SuperAdmin],
                None,
                &actor,
            )
            .await
            .unwrap();
        let long_res = long_task.await.unwrap().unwrap();
        assert_eq!(long_res.id, short_res.id);
        assert_eq!(long_res.status, "approved");

        // Case 3: Unshared 1s `hold_wait` expires cleanly on timeout.
        let unshared = store
            .hold_wait_mcp_approval(
                &cls_id,
                "node_1",
                CreateMcpApprovalRpcInput {
                    principal_id: "agent_hw".to_owned(),
                    server: Some("github".to_owned()),
                    tool: "github__delete_repo".to_owned(),
                    canonical_args_sha256: "sha256:case3".to_owned(),
                    arguments_redacted: json!({ "repo": "e/f" }),
                    mode: "hold_wait".to_owned(),
                    wait_timeout_secs: 1,
                    session_id: None,
                    approver_roles: vec![],
                    allow_session_grant: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(unshared.status, "timeout");
        let after_case3 = store.get_mcp_approval(&cls_id, &unshared.id).await.unwrap();
        assert_eq!(after_case3.status, "expired");
    }

    #[tokio::test]
    async fn pooled_sqlite_barrier_12_concurrent_approval_requests_coalesce_and_recreate_after_expiry()
     {
        let (_dir, store, boot) = pooled_sqlite_store().await;
        let cls_id = boot.cluster.id.clone();

        for (label, sid) in [
            ("null_sid", None),
            ("with_sid", Some("sess_coal_1".to_owned())),
        ] {
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(12));
            let mut handles = Vec::with_capacity(12);
            for idx in 0..12 {
                let s = std::sync::Arc::clone(&store);
                let b = std::sync::Arc::clone(&barrier);
                let c = cls_id.clone();
                let s_id = sid.clone();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    s.request_or_reuse_mcp_approval(
                        &c,
                        &format!("node_{idx}"),
                        CreateMcpApprovalRpcInput {
                            principal_id: "agent_coal".to_owned(),
                            server: Some("github".to_owned()),
                            tool: "github__create_issue".to_owned(),
                            canonical_args_sha256: format!("sha256:coal_{label}"),
                            arguments_redacted: json!({ "label": label }),
                            mode: "async".to_owned(),
                            wait_timeout_secs: 60,
                            session_id: s_id,
                            approver_roles: vec![],
                            allow_session_grant: false,
                        },
                    )
                    .await
                }));
            }

            let mut ids = HashSet::new();
            for h in handles {
                let (rec, _) = h.await.unwrap().unwrap();
                ids.insert(rec.id);
            }
            assert_eq!(
                ids.len(),
                1,
                "12 concurrent requests ({label}) must coalesce into 1 approval ID, got {ids:?}"
            );
            let only_id = ids.into_iter().next().unwrap();

            let pending_cnt: i64 = on_db!(&store.pool, |p| {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM mcp_approvals
                     WHERE cluster_id = $1 AND principal_id = 'agent_coal'
                       AND canonical_args_sha256 = $2 AND status = 'pending'",
                )
                .bind(&cls_id)
                .bind(format!("sha256:coal_{label}"))
                .fetch_one(p)
                .await
                .unwrap()
            });
            assert_eq!(pending_cnt, 1);

            // Backdate `expires_epoch` without running reaper, then request again ->
            // must expire stale pending row and create a fresh one cleanly.
            let past_epoch = Utc::now().timestamp() - 5;
            on_db!(&store.pool, |p| {
                sqlx::query("UPDATE mcp_approvals SET expires_epoch = $1 WHERE id = $2")
                    .bind(past_epoch)
                    .bind(&only_id)
                    .execute(p)
                    .await
                    .unwrap();
            });
            let (fresh, created) = store
                .request_or_reuse_mcp_approval(
                    &cls_id,
                    "node_fresh",
                    CreateMcpApprovalRpcInput {
                        principal_id: "agent_coal".to_owned(),
                        server: Some("github".to_owned()),
                        tool: "github__create_issue".to_owned(),
                        canonical_args_sha256: format!("sha256:coal_{label}"),
                        arguments_redacted: json!({ "label": label }),
                        mode: "async".to_owned(),
                        wait_timeout_secs: 60,
                        session_id: sid,
                        approver_roles: vec![],
                        allow_session_grant: false,
                    },
                )
                .await
                .unwrap();
            assert!(created);
            assert_ne!(fresh.id, only_id);
            let old_after = store.get_mcp_approval(&cls_id, &only_id).await.unwrap();
            assert_eq!(old_after.status, "expired");
        }
    }

    #[tokio::test]
    async fn multi_node_catalog_preserves_cluster_union_and_manual_risk_under_conflicts() {
        let (_dir, store, boot) = pooled_sqlite_store().await;
        let cls_id = boot.cluster.id.clone();
        let actor = AuditActor::system("admin-cat");

        let (node_a, _, _) = store
            .register_node_with_bootstrap_token(
                &boot.bootstrap_token.plaintext_token,
                "clsp",
                Some("node-a".to_owned()),
                "0.1.0".to_owned(),
                BTreeMap::new(),
            )
            .await
            .unwrap();
        let (node_b, _, _) = store
            .register_node_with_bootstrap_token(
                &boot.bootstrap_token.plaintext_token,
                "clsp",
                Some("node-b".to_owned()),
                "0.1.0".to_owned(),
                BTreeMap::new(),
            )
            .await
            .unwrap();

        // node-a reports [T1, T2].
        store
            .ingest_node_mcp_catalog(
                &node_a.id,
                &cls_id,
                McpCatalogReportRequest {
                    catalog_hash: "sha256:node_a_v1".to_owned(),
                    servers: vec![crate::models::McpCatalogReportServer {
                        server: "github".to_owned(),
                        tools: vec![
                            json!({ "name": "t1", "description": "Read t1" }),
                            json!({ "name": "t2", "description": "Read t2" }),
                        ],
                        resources: vec![],
                        prompts: vec![],
                    }],
                },
            )
            .await
            .unwrap();

        // Set manual risk override on T2.
        let cat1 = store
            .list_mcp_catalog(&cls_id, Some("github"), None, None, None)
            .await
            .unwrap();
        let t2 = cat1.iter().find(|e| e.item_name == "t2").unwrap();
        store
            .update_mcp_catalog_risk(&cls_id, &t2.id, "destructive", Some(&t2.etag), &actor)
            .await
            .unwrap();

        // node-b reports conflicting [T1, T3] -> union [T1, T2, T3] preserved + T2 manual risk intact.
        store
            .ingest_node_mcp_catalog(
                &node_b.id,
                &cls_id,
                McpCatalogReportRequest {
                    catalog_hash: "sha256:node_b_v1".to_owned(),
                    servers: vec![crate::models::McpCatalogReportServer {
                        server: "github".to_owned(),
                        tools: vec![
                            json!({ "name": "t1", "description": "Read t1" }),
                            json!({ "name": "t3", "description": "Read t3" }),
                        ],
                        resources: vec![],
                        prompts: vec![],
                    }],
                },
            )
            .await
            .unwrap();

        let cat2 = store
            .list_mcp_catalog(&cls_id, Some("github"), None, None, None)
            .await
            .unwrap();
        let names2: HashSet<&str> = cat2.iter().map(|e| e.item_name.as_str()).collect();
        assert_eq!(names2, HashSet::from(["t1", "t2", "t3"]));
        let t2_after = cat2.iter().find(|e| e.item_name == "t2").unwrap();
        assert_eq!(t2_after.risk_level, "destructive");
        assert_eq!(t2_after.risk_source, "manual");

        // node-b reports empty tools for "github" (e.g., partial discovery error) ->
        // T3 (only on node-b) is pruned, while T1 and T2 (still on node-a) survive intact.
        store
            .ingest_node_mcp_catalog(
                &node_b.id,
                &cls_id,
                McpCatalogReportRequest {
                    catalog_hash: "sha256:node_b_empty".to_owned(),
                    servers: vec![crate::models::McpCatalogReportServer {
                        server: "github".to_owned(),
                        tools: vec![],
                        resources: vec![],
                        prompts: vec![],
                    }],
                },
            )
            .await
            .unwrap();

        let cat3 = store
            .list_mcp_catalog(&cls_id, Some("github"), None, None, None)
            .await
            .unwrap();
        let names3: HashSet<&str> = cat3.iter().map(|e| e.item_name.as_str()).collect();
        assert_eq!(names3, HashSet::from(["t1", "t2"]));
        let t2_after3 = cat3.iter().find(|e| e.item_name == "t2").unwrap();
        assert_eq!(t2_after3.risk_level, "destructive");
        assert_eq!(t2_after3.risk_source, "manual");

        // Only when node-a ALSO drops T2 does T2 get removed.
        store
            .ingest_node_mcp_catalog(
                &node_a.id,
                &cls_id,
                McpCatalogReportRequest {
                    catalog_hash: "sha256:node_a_v2".to_owned(),
                    servers: vec![crate::models::McpCatalogReportServer {
                        server: "github".to_owned(),
                        tools: vec![json!({ "name": "t1", "description": "Read t1" })],
                        resources: vec![],
                        prompts: vec![],
                    }],
                },
            )
            .await
            .unwrap();

        let cat4 = store
            .list_mcp_catalog(&cls_id, Some("github"), None, None, None)
            .await
            .unwrap();
        let names4: HashSet<&str> = cat4.iter().map(|e| e.item_name.as_str()).collect();
        assert_eq!(names4, HashSet::from(["t1"]));
    }

    #[test]
    fn classify_mcp_item_risk_avoids_substring_false_positives_and_detects_mutations() {
        let empty = json!({});

        // Read-only tools that contain substrings of write/destructive keywords (`set`, `add`, `put`, `commit`, `exec`)
        for tool in [
            "get_settings",
            "list_datasets",
            "get_address",
            "read_outputs",
            "list_commits",
            "lookup_user",
            "check_status",
            "get_execution_logs",
            "get_user",
            "list_issues",
            "fetch_profile",
            "describe_table",
            "show_metrics",
            "find_records",
            "query_status",
            "github__get_settings",
            "getSettings",
            "getExecutionLogs",
        ] {
            assert_eq!(
                classify_mcp_item_risk("tool", tool, "Read or inspect data", &empty),
                "read_only",
                "expected `{tool}` to classify as read_only"
            );
        }

        // Write tools
        for tool in [
            "create_issue",
            "update_secret",
            "write_config",
            "set_flag",
            "add_member",
            "put_object",
            "commit_changes",
            "open_pr",
            "github__create_issue",
            "createIssue",
        ] {
            assert_eq!(
                classify_mcp_item_risk("tool", tool, "Mutate state", &empty),
                "write",
                "expected `{tool}` to classify as write"
            );
        }

        // Destructive tools
        for tool in [
            "delete_issue",
            "delete_repo",
            "drop_table",
            "exec_shell",
            "run_command",
            "merge_pr",
            "force_push",
            "transfer_funds",
            "github__delete_issue",
            "deleteIssue",
        ] {
            assert_eq!(
                classify_mcp_item_risk("tool", tool, "Destructive operation", &empty),
                "destructive",
                "expected `{tool}` to classify as destructive"
            );
        }

        // Description word-boundary check should not escalate read-only prefixes or match `settings` as `set`
        assert_eq!(
            classify_mcp_item_risk(
                "tool",
                "lookup_config",
                "Create or update view in settings",
                &empty
            ),
            "read_only"
        );
        assert_eq!(
            classify_mcp_item_risk("tool", "ping_node", "Inspect node settings", &empty),
            "read_only"
        );
        assert_eq!(
            classify_mcp_item_risk("tool", "sync_node", "Update node config", &empty),
            "write"
        );
    }
}
