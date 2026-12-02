CREATE SEQUENCE IF NOT EXISTS trace_records_ingest_seq_seq;
ALTER TABLE trace_records ADD COLUMN IF NOT EXISTS ingest_seq BIGINT NOT NULL DEFAULT nextval('trace_records_ingest_seq_seq');
CREATE INDEX IF NOT EXISTS idx_trace_records_cluster_ingest ON trace_records(cluster_id, ingest_seq ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_trace_records_ingest_seq ON trace_records(ingest_seq DESC);
