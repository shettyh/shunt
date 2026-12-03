use std::time::Duration;

use chrono::Utc;
use sqlx::Row;

use crate::db::{on_db, on_tx};
use crate::db_telemetry::TelemetryStore;
use crate::error::ConsoleError;
use crate::models::{CompactionReport, TelemetryRetentionConfig};

impl TelemetryStore {
    /// Incrementally prunes expired/excess rows from `trace_records`, `security_audit_events`,
    /// and `metrics_rollups_1m` in bounded chunks with brief pauses between transactions so long
    /// table locks never starve control-plane or ingest operations.
    ///
    /// Strictly preserves `metrics_rollups_1h`, `metrics_rollups_1d`, `ai_spend_rollups_hourly`,
    /// `ai_spend_rollups_daily`, and `admin_audit_log`.
    pub async fn compact_telemetry_once(
        &self,
        cfg: &TelemetryRetentionConfig,
    ) -> Result<CompactionReport, ConsoleError> {
        let now_epoch = Utc::now().timestamp();
        let batch_size = cfg.batch_size.clamp(1, 5_000) as i64;
        let max_batches = cfg.max_batches_per_tick.max(1);
        let mut report = CompactionReport::default();

        // 1. trace_records TTL compaction
        if cfg.trace_retention_days > 0 {
            let cutoff = now_epoch - (cfg.trace_retention_days as i64) * 86_400;
            for _ in 0..max_batches {
                let mut wtx = self.begin_write_tx().await?;
                let deleted: u64 = on_tx!(&mut wtx, |tx| {
                    sqlx::query(
                        "DELETE FROM trace_records
                         WHERE id IN (
                             SELECT id FROM trace_records
                             WHERE ts_epoch < $1
                             ORDER BY ts_epoch ASC, id ASC
                             LIMIT $2
                         )",
                    )
                    .bind(cutoff)
                    .bind(batch_size)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected()
                });
                wtx.commit().await?;
                report.deleted_traces_ttl = report.deleted_traces_ttl.saturating_add(deleted);
                if (deleted as i64) < batch_size {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // 2. trace_records max-row cap compaction
        if cfg.trace_max_rows > 0 {
            for _ in 0..max_batches {
                let total_rows: i64 = on_db!(&self.pool, |p| {
                    sqlx::query_scalar("SELECT CAST(COUNT(*) AS BIGINT) FROM trace_records")
                        .fetch_one(p)
                        .await?
                });
                let excess = total_rows.saturating_sub(cfg.trace_max_rows as i64);
                if excess <= 0 {
                    break;
                }
                let chunk = excess.min(batch_size);
                let mut wtx = self.begin_write_tx().await?;
                let deleted: u64 = on_tx!(&mut wtx, |tx| {
                    sqlx::query(
                        "DELETE FROM trace_records
                         WHERE id IN (
                             SELECT id FROM trace_records
                             ORDER BY ts_epoch ASC, id ASC
                             LIMIT $1
                         )",
                    )
                    .bind(chunk)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected()
                });
                wtx.commit().await?;
                report.deleted_traces_cap = report.deleted_traces_cap.saturating_add(deleted);
                if deleted == 0 || (deleted as i64) < chunk {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // 3. security_audit_events TTL compaction
        if cfg.audit_retention_days > 0 {
            let cutoff = now_epoch - (cfg.audit_retention_days as i64) * 86_400;
            for _ in 0..max_batches {
                let mut wtx = self.begin_write_tx().await?;
                let deleted: u64 = on_tx!(&mut wtx, |tx| {
                    sqlx::query(
                        "DELETE FROM security_audit_events
                         WHERE id IN (
                             SELECT id FROM security_audit_events
                             WHERE ts_epoch < $1
                             ORDER BY ts_epoch ASC, id ASC
                             LIMIT $2
                         )",
                    )
                    .bind(cutoff)
                    .bind(batch_size)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected()
                });
                wtx.commit().await?;
                report.deleted_security_audit =
                    report.deleted_security_audit.saturating_add(deleted);
                if (deleted as i64) < batch_size {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // 4. metrics_rollups_1m TTL compaction (1-hour bounded slices; 1h/1d rollups preserved)
        if cfg.rollup_1m_retention_days > 0 {
            let cutoff = now_epoch - (cfg.rollup_1m_retention_days as i64) * 86_400;
            for _ in 0..max_batches {
                let min_epoch: Option<i64> = on_db!(&self.pool, |p| {
                    sqlx::query(
                        "SELECT MIN(bucket_epoch) AS min_ep
                         FROM metrics_rollups_1m
                         WHERE bucket_epoch < $1",
                    )
                    .bind(cutoff)
                    .fetch_one(p)
                    .await?
                    .try_get("min_ep")
                    .ok()
                    .flatten()
                });
                let Some(min_ep) = min_epoch else {
                    break;
                };
                let slice_end = min_ep.saturating_add(3600).min(cutoff);
                let mut wtx = self.begin_write_tx().await?;
                let deleted: u64 = on_tx!(&mut wtx, |tx| {
                    sqlx::query(
                        "DELETE FROM metrics_rollups_1m
                         WHERE bucket_epoch >= $1
                           AND bucket_epoch < $2
                           AND bucket_epoch < $3",
                    )
                    .bind(min_ep)
                    .bind(slice_end)
                    .bind(cutoff)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected()
                });
                wtx.commit().await?;
                report.deleted_rollups_1m = report.deleted_rollups_1m.saturating_add(deleted);
                if deleted == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use chrono::{DateTime, Utc};
    use serde_json::json;

    use super::*;
    use crate::db::{ConsoleStore, ConsoleStoreConfig, InitialBootstrapInput};
    use crate::db_telemetry::{AuditIngestEnvelope, OtlpExportTraceRequest};
    use crate::models::{AiUsageEventInput, FinopsFilter};

    #[tokio::test]
    async fn bounded_compactor_prunes_old_and_excess_rows_preserving_long_term_rollups() {
        let store = Arc::new(
            ConsoleStore::connect(ConsoleStoreConfig {
                database_url: "sqlite::memory:".to_owned(),
                master_key_encoded: None,
            })
            .await
            .unwrap(),
        );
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
                auto_publish: false,
            })
            .await
            .unwrap();
        let telemetry = TelemetryStore::from_store_lazy(Arc::clone(&store));

        let now = Utc::now().timestamp();
        let old_epoch = now - 20 * 86_400; // 20 days old
        let recent_epoch = now - 60; // 1 minute old

        // Ingest 3 old spans + 5 recent spans (with trace_max_rows=3, retention=7d)
        let mut spans = Vec::new();
        for i in 0..3 {
            let start_ns = (old_epoch as u64 + i) * 1_000_000_000;
            spans.push(json!({
                "traceId": format!("oldtrace{i:024}"),
                "spanId": format!("oldspan{i:09}"),
                "name": "GET /old",
                "kind": 2,
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": (start_ns + 5_000_000).to_string(),
                "attributes": [
                    {"key": "http.request.method", "value": {"stringValue": "GET"}},
                    {"key": "url.path", "value": {"stringValue": "/old"}},
                    {"key": "http.response.status_code", "value": {"intValue": 200}}
                ],
                "status": {"code": 1}
            }));
        }
        for i in 0..5 {
            let start_ns = (recent_epoch as u64 + i) * 1_000_000_000;
            spans.push(json!({
                "traceId": format!("newtrace{i:024}"),
                "spanId": format!("newspan{i:09}"),
                "name": "GET /new",
                "kind": 2,
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": (start_ns + 5_000_000).to_string(),
                "attributes": [
                    {"key": "http.request.method", "value": {"stringValue": "GET"}},
                    {"key": "url.path", "value": {"stringValue": "/new"}},
                    {"key": "http.response.status_code", "value": {"intValue": 200}}
                ],
                "status": {"code": 1}
            }));
        }
        let otlp_req: OtlpExportTraceRequest = serde_json::from_value(json!({
            "resourceSpans": [{ "scopeSpans": [{ "spans": spans }] }]
        }))
        .unwrap();
        telemetry
            .ingest_otlp_traces_batch(&boot.cluster.id, &boot.organization.id, "node-1", otlp_req)
            .await
            .unwrap();

        // Seed 2 old security audit events (100 days old) + 1 recent
        let very_old_ms = ((now - 100 * 86_400) as u64) * 1000;
        let recent_ms = (recent_epoch as u64) * 1000;
        let old_audit = AuditIngestEnvelope::parse_json_bytes(
            &serde_json::to_vec(&json!({
                "records": [
                    {
                        "schema_version": 1,
                        "timestamp_unix_ms": very_old_ms,
                        "request_id": 1,
                        "status": 403,
                        "guardrail_action": "block",
                        "redactions_applied": 0,
                        "aborted_mid_stream": false
                    },
                    {
                        "schema_version": 1,
                        "timestamp_unix_ms": very_old_ms + 1000,
                        "request_id": 2,
                        "status": 403,
                        "guardrail_action": "block",
                        "redactions_applied": 0,
                        "aborted_mid_stream": false
                    },
                    {
                        "schema_version": 1,
                        "timestamp_unix_ms": recent_ms,
                        "request_id": 3,
                        "status": 403,
                        "guardrail_action": "block",
                        "redactions_applied": 0,
                        "aborted_mid_stream": false
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        telemetry
            .ingest_audit_events_batch(&boot.cluster.id, &boot.organization.id, "node-1", old_audit)
            .await
            .unwrap();

        // Seed an old FinOps usage event so we verify ai_spend_rollups_hourly/daily are untouched
        let old_ts = DateTime::from_timestamp(old_epoch, 0).unwrap().to_rfc3339();
        store
            .ingest_ai_usage_events(&[AiUsageEventInput {
                id: "aiu-old-1".to_owned(),
                ts: old_ts,
                org_id: boot.organization.id.clone(),
                cluster_id: boot.cluster.id.clone(),
                trace_id: "oldtrace0".to_owned(),
                request_id: "1".to_owned(),
                team_id: String::new(),
                key_id: String::new(),
                end_user: String::new(),
                endpoint_kind: "chat_completions".to_owned(),
                model_requested: "gpt-4o-mini".to_owned(),
                model_served: "gpt-4o-mini".to_owned(),
                provider_id: "openai".to_owned(),
                status_code: 200,
                input_tokens: 100,
                output_tokens: 50,
                cached_tokens: 0,
                reasoning_tokens: 0,
                cost_nano_usd: 123_456,
                saved_cost_nano_usd: 0,
                ttft_ms: None,
                total_ms: 10,
                cache_status: "miss".to_owned(),
                failover_count: 0,
                guardrail_action: "allow".to_owned(),
                tags: BTreeMap::new(),
            }])
            .await
            .unwrap();

        let report = telemetry
            .compact_telemetry_once(&TelemetryRetentionConfig {
                trace_retention_days: 7,
                trace_max_rows: 3,
                audit_retention_days: 90,
                rollup_1m_retention_days: 7,
                batch_size: 2,
                max_batches_per_tick: 20,
            })
            .await
            .unwrap();

        assert_eq!(report.deleted_traces_ttl, 3);
        assert_eq!(report.deleted_traces_cap, 2); // 5 remaining -> capped to 3
        assert_eq!(report.deleted_security_audit, 2);
        assert!(report.deleted_rollups_1m >= 1);

        // Verify 3 recent traces remain
        let remaining_traces: i64 = on_db!(&telemetry.pool, |p| {
            sqlx::query_scalar("SELECT CAST(COUNT(*) AS BIGINT) FROM trace_records")
                .fetch_one(p)
                .await
                .unwrap()
        });
        assert_eq!(remaining_traces, 3);

        // Verify 1h and 1d rollups STILL contain all 8 requests (including the 3 old ones)
        let r1h_total: i64 = on_db!(&telemetry.pool, |p| {
            sqlx::query_scalar(
                "SELECT CAST(COALESCE(SUM(request_count), 0) AS BIGINT) FROM metrics_rollups_1h",
            )
            .fetch_one(p)
            .await
            .unwrap()
        });
        let r1d_total: i64 = on_db!(&telemetry.pool, |p| {
            sqlx::query_scalar(
                "SELECT CAST(COALESCE(SUM(request_count), 0) AS BIGINT) FROM metrics_rollups_1d",
            )
            .fetch_one(p)
            .await
            .unwrap()
        });
        assert_eq!(r1h_total, 8);
        assert_eq!(r1d_total, 8);

        // Verify FinOps rollups and admin_audit_log are untouched
        let finops = store
            .query_finops_summary(&FinopsFilter {
                org_id: boot.organization.id.clone(),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(finops.cost_nano_usd, 123_456);
        let audit_ok = store.verify_admin_audit_chain().await.unwrap();
        assert!(audit_ok.valid);
    }
}
