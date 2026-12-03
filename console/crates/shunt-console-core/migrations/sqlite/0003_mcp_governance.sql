-- shunt-console MCP Governance, Catalog, Agent ACLs, Approvals & Kill-Switch schema (SQLite)

CREATE TABLE IF NOT EXISTS mcp_node_catalog_states (
    node_id      TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    cluster_id   TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    catalog_hash TEXT NOT NULL,
    server_count INTEGER NOT NULL DEFAULT 0,
    item_count   INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_node_catalog_cluster ON mcp_node_catalog_states(cluster_id);

CREATE TABLE IF NOT EXISTS mcp_node_catalog_items (
    node_id     TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    cluster_id  TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    server_name TEXT NOT NULL,
    item_kind   TEXT NOT NULL,
    item_name   TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (node_id, server_name, item_kind, item_name)
);
CREATE INDEX IF NOT EXISTS idx_mcp_node_catalog_items_lookup
    ON mcp_node_catalog_items(cluster_id, server_name, item_kind, item_name);

CREATE TABLE IF NOT EXISTS mcp_catalog_entries (
    id                       TEXT PRIMARY KEY NOT NULL,
    org_id                   TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id               TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    server_name              TEXT NOT NULL,
    item_kind                TEXT NOT NULL,
    item_name                TEXT NOT NULL,
    namespaced_name          TEXT NOT NULL,
    description              TEXT NOT NULL DEFAULT '',
    schema_json              TEXT NOT NULL DEFAULT '{}',
    risk_level               TEXT NOT NULL DEFAULT 'read_only',
    risk_source              TEXT NOT NULL DEFAULT 'auto',
    etag                     TEXT NOT NULL,
    last_reported_by_node_id TEXT,
    last_catalog_hash        TEXT NOT NULL DEFAULT '',
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    UNIQUE(cluster_id, server_name, item_kind, item_name)
);
CREATE INDEX IF NOT EXISTS idx_mcp_catalog_cluster_server ON mcp_catalog_entries(cluster_id, server_name, item_kind);
CREATE INDEX IF NOT EXISTS idx_mcp_catalog_cluster_risk ON mcp_catalog_entries(cluster_id, risk_level);

CREATE TABLE IF NOT EXISTS mcp_agent_acls (
    id                          TEXT PRIMARY KEY NOT NULL,
    org_id                      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id                  TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    agent_id                    TEXT NOT NULL,
    name                        TEXT NOT NULL,
    team_id                     TEXT REFERENCES teams(id) ON DELETE SET NULL,
    auth_kind                   TEXT NOT NULL DEFAULT 'api_key_sha256',
    key_prefix                  TEXT,
    current_key_hash            TEXT,
    auth_config_json            TEXT NOT NULL DEFAULT '{}',
    enabled                     INTEGER NOT NULL DEFAULT 1,
    allowed_servers_json        TEXT NOT NULL DEFAULT '[]',
    allowed_tools_json          TEXT NOT NULL DEFAULT '[]',
    denied_tools_json           TEXT NOT NULL DEFAULT '[]',
    hidden_tools_json           TEXT NOT NULL DEFAULT '[]',
    allowed_resources_json      TEXT NOT NULL DEFAULT '[]',
    allowed_prompts_json        TEXT NOT NULL DEFAULT '[]',
    allowed_methods_json        TEXT NOT NULL DEFAULT '[]',
    require_approval_tools_json TEXT NOT NULL DEFAULT '[]',
    tool_arg_rules_json         TEXT NOT NULL DEFAULT '{}',
    rate_limits_json            TEXT NOT NULL DEFAULT '{}',
    metadata_json               TEXT NOT NULL DEFAULT '{}',
    etag                        TEXT NOT NULL,
    updated_by                  TEXT NOT NULL,
    created_at                  TEXT NOT NULL,
    updated_at                  TEXT NOT NULL,
    UNIQUE(cluster_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_mcp_agent_acls_cluster ON mcp_agent_acls(cluster_id);

CREATE TABLE IF NOT EXISTS mcp_approvals (
    id                      TEXT PRIMARY KEY NOT NULL,
    org_id                  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id              TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    principal_id            TEXT NOT NULL,
    server_name             TEXT NOT NULL DEFAULT '',
    tool_name               TEXT NOT NULL,
    canonical_args_sha256   TEXT NOT NULL,
    arguments_redacted_json TEXT NOT NULL DEFAULT '{}',
    mode                    TEXT NOT NULL DEFAULT 'async',
    wait_timeout_secs       INTEGER NOT NULL DEFAULT 60,
    session_id              TEXT,
    approver_roles_json     TEXT NOT NULL DEFAULT '[]',
    allow_session_grant     INTEGER NOT NULL DEFAULT 0,
    status                  TEXT NOT NULL DEFAULT 'pending',
    grant_scope             TEXT,
    decided_by              TEXT,
    decided_at              TEXT,
    rationale               TEXT,
    expires_at              TEXT,
    expires_epoch           INTEGER,
    max_uses                INTEGER NOT NULL DEFAULT 1,
    uses_count              INTEGER NOT NULL DEFAULT 0,
    consumed_at             TEXT,
    consumed_by_node_id     TEXT,
    requested_by_node_id    TEXT,
    etag                    TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_approvals_cluster_status ON mcp_approvals(cluster_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_approvals_lookup ON mcp_approvals(cluster_id, principal_id, tool_name, canonical_args_sha256);
CREATE INDEX IF NOT EXISTS idx_mcp_approvals_expiry ON mcp_approvals(status, expires_epoch);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_approvals_pending_dedup
    ON mcp_approvals(cluster_id, principal_id, server_name, tool_name, canonical_args_sha256, COALESCE(session_id, ''))
    WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS mcp_kill_switches (
    id            TEXT PRIMARY KEY NOT NULL,
    org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id    TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    scope         TEXT NOT NULL,
    target        TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    created_by    TEXT NOT NULL,
    expires_at    TEXT,
    expires_epoch INTEGER,
    active        INTEGER NOT NULL DEFAULT 1,
    lifted_by     TEXT,
    lifted_at     TEXT,
    etag          TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_kill_switches_cluster ON mcp_kill_switches(cluster_id, active, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_kill_switches_expiry ON mcp_kill_switches(active, expires_epoch);

CREATE TABLE IF NOT EXISTS mcp_incidents (
    id             TEXT PRIMARY KEY NOT NULL,
    org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id     TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    node_id        TEXT,
    kind           TEXT NOT NULL,
    severity       TEXT NOT NULL DEFAULT 'high',
    principal_id   TEXT,
    session_id     TEXT,
    server_name    TEXT,
    tool_name      TEXT,
    detail         TEXT NOT NULL DEFAULT '',
    metadata_json  TEXT NOT NULL DEFAULT '{}',
    status         TEXT NOT NULL DEFAULT 'active',
    kill_switch_id TEXT,
    resolved_by    TEXT,
    resolved_at    TEXT,
    etag           TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_incidents_cluster_status ON mcp_incidents(cluster_id, status, created_at DESC);
