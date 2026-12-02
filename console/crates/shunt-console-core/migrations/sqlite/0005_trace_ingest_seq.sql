ALTER TABLE trace_records ADD COLUMN ingest_seq INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_trace_records_cluster_ingest ON trace_records(cluster_id, ingest_seq ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_trace_records_ingest_seq ON trace_records(ingest_seq DESC);
