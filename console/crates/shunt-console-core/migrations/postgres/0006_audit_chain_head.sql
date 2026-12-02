-- RFC 0027: Persist tamper-evident hash chain head anchor so tail deletions
-- (`DELETE FROM admin_audit_log WHERE seq = MAX(seq)`) are caught on verify.
CREATE TABLE IF NOT EXISTS admin_audit_chain_head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq BIGINT NOT NULL,
    last_entry_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT INTO admin_audit_chain_head (id, last_seq, last_entry_hash, updated_at)
SELECT 1, seq, entry_hash, ts
FROM admin_audit_log
ORDER BY seq DESC
LIMIT 1
ON CONFLICT (id) DO NOTHING;
