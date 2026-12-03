-- shunt-console AI Governance, Virtual Keys & FinOps schema (SQLite)

ALTER TABLE teams ADD COLUMN budget_usd DOUBLE PRECISION;
ALTER TABLE teams ADD COLUMN soft_limit_usd DOUBLE PRECISION;
ALTER TABLE teams ADD COLUMN budget_window TEXT NOT NULL DEFAULT 'monthly';
ALTER TABLE teams ADD COLUMN max_key_budget_usd DOUBLE PRECISION;
ALTER TABLE teams ADD COLUMN allowed_models_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE teams ADD COLUMN allowed_providers_json TEXT NOT NULL DEFAULT '[]';

ALTER TABLE role_bindings ADD COLUMN team_id TEXT REFERENCES teams(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_role_bindings_team ON role_bindings(team_id);

CREATE TABLE IF NOT EXISTS ai_virtual_keys (
    id                      TEXT PRIMARY KEY NOT NULL,
    org_id                  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id              TEXT REFERENCES clusters(id) ON DELETE CASCADE,
    team_id                 TEXT REFERENCES teams(id) ON DELETE SET NULL,
    owner_user_id           TEXT REFERENCES users(id) ON DELETE SET NULL,
    name                    TEXT NOT NULL,
    key_prefix              TEXT NOT NULL,
    current_key_hash        TEXT NOT NULL,
    previous_key_hash       TEXT,
    previous_key_expires_at TEXT,
    enabled                 INTEGER NOT NULL DEFAULT 1,
    expires_at              TEXT,
    allowed_models_json     TEXT NOT NULL DEFAULT '[]',
    allowed_providers_json  TEXT NOT NULL DEFAULT '[]',
    provider_overrides_json TEXT NOT NULL DEFAULT '{}',
    rpm                     INTEGER,
    tpm                     INTEGER,
    max_parallel_requests   INTEGER,
    budget_usd              DOUBLE PRECISION,
    budget_soft_limit_usd   DOUBLE PRECISION,
    budget_window           TEXT,
    model_limits_json       TEXT NOT NULL DEFAULT '{}',
    metadata_json           TEXT NOT NULL DEFAULT '{}',
    revoked_at              TEXT,
    etag                    TEXT NOT NULL,
    created_by              TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_virtual_keys_org ON ai_virtual_keys(org_id, cluster_id);
CREATE INDEX IF NOT EXISTS idx_ai_virtual_keys_team ON ai_virtual_keys(team_id);
CREATE INDEX IF NOT EXISTS idx_ai_virtual_keys_owner ON ai_virtual_keys(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_ai_virtual_keys_prev_exp ON ai_virtual_keys(previous_key_expires_at);

CREATE TABLE IF NOT EXISTS ai_budgets (
    id             TEXT PRIMARY KEY NOT NULL,
    org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id     TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    scope_type     TEXT NOT NULL,
    scope_slug     TEXT NOT NULL,
    item_key       TEXT NOT NULL,
    team_id        TEXT REFERENCES teams(id) ON DELETE CASCADE,
    limit_usd      DOUBLE PRECISION NOT NULL,
    soft_limit_usd DOUBLE PRECISION,
    budget_window  TEXT NOT NULL DEFAULT 'daily',
    mode           TEXT NOT NULL DEFAULT 'hard',
    enabled        INTEGER NOT NULL DEFAULT 1,
    etag           TEXT NOT NULL,
    updated_by     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    UNIQUE(cluster_id, scope_type, scope_slug),
    UNIQUE(cluster_id, item_key)
);
CREATE INDEX IF NOT EXISTS idx_ai_budgets_cluster ON ai_budgets(cluster_id);

CREATE TABLE IF NOT EXISTS ai_pricing_overrides (
    id            TEXT PRIMARY KEY NOT NULL,
    org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id    TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    model_pattern TEXT NOT NULL,
    pricing_json  TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT 'custom',
    etag          TEXT NOT NULL,
    updated_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(cluster_id, model_pattern)
);
CREATE INDEX IF NOT EXISTS idx_ai_pricing_cluster ON ai_pricing_overrides(cluster_id);

CREATE TABLE IF NOT EXISTS ai_usage_events (
    id                  TEXT PRIMARY KEY NOT NULL,
    ts                  TEXT NOT NULL,
    ts_epoch            INTEGER NOT NULL,
    org_id              TEXT NOT NULL,
    cluster_id          TEXT NOT NULL,
    trace_id            TEXT NOT NULL DEFAULT '',
    request_id          TEXT NOT NULL DEFAULT '',
    team_id             TEXT NOT NULL DEFAULT '',
    key_id              TEXT NOT NULL DEFAULT '',
    end_user            TEXT NOT NULL DEFAULT '',
    endpoint_kind       TEXT NOT NULL DEFAULT 'chat_completions',
    model_requested     TEXT NOT NULL DEFAULT '',
    model_served        TEXT NOT NULL DEFAULT '',
    provider_id         TEXT NOT NULL DEFAULT '',
    status_code         INTEGER NOT NULL DEFAULT 200,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cached_tokens       INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens    INTEGER NOT NULL DEFAULT 0,
    cost_nano_usd       INTEGER NOT NULL DEFAULT 0,
    saved_cost_nano_usd INTEGER NOT NULL DEFAULT 0,
    ttft_ms             INTEGER,
    total_ms            INTEGER NOT NULL DEFAULT 0,
    cache_status        TEXT NOT NULL DEFAULT 'miss',
    failover_count      INTEGER NOT NULL DEFAULT 0,
    guardrail_action    TEXT NOT NULL DEFAULT 'allow',
    tags_json           TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_events_org_ts ON ai_usage_events(org_id, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_ai_usage_events_cluster_ts ON ai_usage_events(cluster_id, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_ai_usage_events_team_ts ON ai_usage_events(org_id, team_id, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_ai_usage_events_key_ts ON ai_usage_events(org_id, key_id, ts_epoch DESC);

CREATE TABLE IF NOT EXISTS ai_spend_rollups_hourly (
    bucket_ts           TEXT NOT NULL DEFAULT '',
    org_id              TEXT NOT NULL DEFAULT '',
    cluster_id          TEXT NOT NULL DEFAULT '',
    team_id             TEXT NOT NULL DEFAULT '',
    key_id              TEXT NOT NULL DEFAULT '',
    model_served        TEXT NOT NULL DEFAULT '',
    provider_id         TEXT NOT NULL DEFAULT '',
    request_count       INTEGER NOT NULL DEFAULT 0,
    error_count         INTEGER NOT NULL DEFAULT 0,
    cache_hits          INTEGER NOT NULL DEFAULT 0,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cached_tokens       INTEGER NOT NULL DEFAULT 0,
    cost_nano_usd       INTEGER NOT NULL DEFAULT 0,
    saved_cost_nano_usd INTEGER NOT NULL DEFAULT 0,
    total_latency_ms    INTEGER NOT NULL DEFAULT 0,
    max_latency_ms      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id)
);
CREATE INDEX IF NOT EXISTS idx_ai_rollups_hourly_org_ts ON ai_spend_rollups_hourly(org_id, bucket_ts DESC);

CREATE TABLE IF NOT EXISTS ai_spend_rollups_daily (
    bucket_ts           TEXT NOT NULL DEFAULT '',
    org_id              TEXT NOT NULL DEFAULT '',
    cluster_id          TEXT NOT NULL DEFAULT '',
    team_id             TEXT NOT NULL DEFAULT '',
    key_id              TEXT NOT NULL DEFAULT '',
    model_served        TEXT NOT NULL DEFAULT '',
    provider_id         TEXT NOT NULL DEFAULT '',
    request_count       INTEGER NOT NULL DEFAULT 0,
    error_count         INTEGER NOT NULL DEFAULT 0,
    cache_hits          INTEGER NOT NULL DEFAULT 0,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cached_tokens       INTEGER NOT NULL DEFAULT 0,
    cost_nano_usd       INTEGER NOT NULL DEFAULT 0,
    saved_cost_nano_usd INTEGER NOT NULL DEFAULT 0,
    total_latency_ms    INTEGER NOT NULL DEFAULT 0,
    max_latency_ms      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_ts, org_id, cluster_id, team_id, key_id, model_served, provider_id)
);
CREATE INDEX IF NOT EXISTS idx_ai_rollups_daily_org_ts ON ai_spend_rollups_daily(org_id, bucket_ts DESC);
