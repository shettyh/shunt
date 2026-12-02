use serde::Serialize;
use shunt_plugin_sdk::{Clock, StateStore};

use crate::alerts::{AlertStatsSnapshot, AlertStatsTable};
use crate::audit::{AuditStatsSnapshot, AuditStatsTable};
use crate::cache::{AiCacheTable, SemanticCacheSnapshot, SemanticCacheTable};
use crate::cloud_auth::{CloudTokenCache, CloudTokenSnapshot};
use crate::failover::{CooldownSnapshot, FailoverCircuitState};
use crate::generation::{AiGenerationStore, GenerationStoreSnapshot};
use crate::guardrails::{GuardrailStatsSnapshot, GuardrailStatsTable};
use crate::model_router::{AiShadowStatsSnapshot, AiShadowStatsTable};
use crate::presets::{KeyPoolSnapshot, KeyPoolTable};
use crate::routing::{
    HeadroomEntrySnapshot, LatencyEntrySnapshot, TargetHeadroomTable, TargetLatencyTable,
    TargetThroughputTable, ThroughputEntrySnapshot,
};
use crate::usage_tracker::{AiMetrics, AiMetricsSnapshot, AiModelBreakdown};

#[derive(Debug, Clone, Serialize)]
pub struct ScopedGuardrailSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: GuardrailStatsSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedAuditSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: AuditStatsSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedAlertSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: AlertStatsSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedKeyPoolSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: KeyPoolSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedCloudTokenSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: CloudTokenSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedCooldownSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: CooldownSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedLatencySnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: LatencyEntrySnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedThroughputSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: ThroughputEntrySnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedHeadroomSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: HeadroomEntrySnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedShadowStatsSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: AiShadowStatsSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedCacheSnapshot {
    pub scope: String,
    pub entries: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedSemanticCacheSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: SemanticCacheSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedGenerationStoreSnapshot {
    pub scope: String,
    #[serde(flatten)]
    pub entry: GenerationStoreSnapshot,
}

/// Complete read-only AI runtime state exposed via the Admin Inspector `/api/status` extension hook.
#[derive(Debug, Clone, Serialize)]
pub struct AiRuntimeInspect {
    pub totals: AiMetricsSnapshot,
    pub models: Vec<AiModelBreakdown>,
    pub cooldowns: Vec<ScopedCooldownSnapshot>,
    pub latency_targets: Vec<ScopedLatencySnapshot>,
    pub throughput_targets: Vec<ScopedThroughputSnapshot>,
    pub headroom_targets: Vec<ScopedHeadroomSnapshot>,
    pub shadow_stats: Vec<ScopedShadowStatsSnapshot>,
    pub caches: Vec<ScopedCacheSnapshot>,
    pub semantic_caches: Vec<ScopedSemanticCacheSnapshot>,
    pub generation_stores: Vec<ScopedGenerationStoreSnapshot>,
    pub key_pools: Vec<ScopedKeyPoolSnapshot>,
    pub cloud_tokens: Vec<ScopedCloudTokenSnapshot>,
    pub guardrails: Vec<ScopedGuardrailSnapshot>,
    pub audit_sinks: Vec<ScopedAuditSnapshot>,
    pub alert_sinks: Vec<ScopedAlertSnapshot>,
}

/// Collects a point-in-time read-only inspection payload covering AI usage totals,
/// per-model breakdowns, active failover cooldowns, EWMA smart-routing stats, and cache utilization.
///
/// Built purely on `shunt-plugin-sdk`'s generic `StateStore::collect_by_type` so neither
/// `shunt-engine` nor `shunt-config` knows anything about AI concepts.
pub fn inspect_ai_runtime(
    metrics: &AiMetrics,
    state_store: &StateStore,
    clock: &dyn Clock,
) -> serde_json::Value {
    let detailed = metrics.detailed_snapshot();
    let now = clock.now();
    let now_ms = clock.now_ms();

    let mut cooldowns = Vec::new();
    for (scope, _key, circuit) in state_store.collect_by_type::<FailoverCircuitState>() {
        for entry in circuit.snapshot_cooldowns(now) {
            cooldowns.push(ScopedCooldownSnapshot {
                scope: scope.clone(),
                entry,
            });
        }
    }

    let mut latency_targets = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<TargetLatencyTable>() {
        for entry in table.snapshot_entries(now_ms) {
            latency_targets.push(ScopedLatencySnapshot {
                scope: scope.clone(),
                entry,
            });
        }
    }

    let mut throughput_targets = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<TargetThroughputTable>() {
        for entry in table.snapshot_entries(now_ms) {
            throughput_targets.push(ScopedThroughputSnapshot {
                scope: scope.clone(),
                entry,
            });
        }
    }

    let mut headroom_targets = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<TargetHeadroomTable>() {
        for entry in table.snapshot_entries(now_ms) {
            headroom_targets.push(ScopedHeadroomSnapshot {
                scope: scope.clone(),
                entry,
            });
        }
    }

    let mut shadow_stats = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<AiShadowStatsTable>() {
        shadow_stats.push(ScopedShadowStatsSnapshot {
            scope,
            entry: table.snapshot(),
        });
    }

    let mut caches = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<AiCacheTable>() {
        let (entries, total_bytes) = table.snapshot_stats();
        caches.push(ScopedCacheSnapshot {
            scope,
            entries,
            total_bytes,
        });
    }

    let mut key_pools = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<KeyPoolTable>() {
        for entry in table.snapshot_pools(now) {
            key_pools.push(ScopedKeyPoolSnapshot {
                scope: scope.clone(),
                entry,
            });
        }
    }

    let mut cloud_tokens = Vec::new();
    for (scope, _key, cache) in state_store.collect_by_type::<CloudTokenCache>() {
        for entry in cache.snapshot_entries(now) {
            cloud_tokens.push(ScopedCloudTokenSnapshot {
                scope: scope.clone(),
                entry,
            });
        }
    }

    let mut guardrails = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<GuardrailStatsTable>() {
        guardrails.push(ScopedGuardrailSnapshot {
            scope,
            entry: table.snapshot(),
        });
    }

    let mut audit_sinks = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<AuditStatsTable>() {
        audit_sinks.push(ScopedAuditSnapshot {
            scope,
            entry: table.snapshot(),
        });
    }

    let mut alert_sinks = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<AlertStatsTable>() {
        alert_sinks.push(ScopedAlertSnapshot {
            scope,
            entry: table.snapshot(),
        });
    }

    let mut semantic_caches = Vec::new();
    for (scope, _key, table) in state_store.collect_by_type::<SemanticCacheTable>() {
        semantic_caches.push(ScopedSemanticCacheSnapshot {
            scope,
            entry: table.snapshot(),
        });
    }

    let mut generation_stores = Vec::new();
    for (scope, _key, store) in state_store.collect_by_type::<AiGenerationStore>() {
        generation_stores.push(ScopedGenerationStoreSnapshot {
            scope,
            entry: store.snapshot(),
        });
    }

    let report = AiRuntimeInspect {
        totals: detailed.totals,
        models: detailed.models,
        cooldowns,
        latency_targets,
        throughput_targets,
        headroom_targets,
        shadow_stats,
        caches,
        semantic_caches,
        generation_stores,
        key_pools,
        cloud_tokens,
        guardrails,
        audit_sinks,
        alert_sinks,
    };

    serde_json::to_value(&report).unwrap_or_else(|_| serde_json::json!({}))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use shunt_plugin_sdk::{BuildContext, ManualClock};

    use super::*;
    use crate::cache::CachedAiResponse;

    #[test]
    fn inspect_ai_runtime_collects_cooldowns_latency_and_cache() {
        let store = Arc::new(StateStore::new());
        let touched = Arc::new(RwLock::new(HashSet::new()));
        let clock = ManualClock::shared();
        clock.advance_ms(1_000);

        let build = BuildContext::new(
            "route:ai:ai-failover:0",
            Arc::clone(&store),
            Arc::clone(&touched),
        );
        let circuit = build
            .state_handle()
            .get_or_init("failover_circuit", FailoverCircuitState::default);
        circuit.record_failure("openai::gpt-4o", 1, Duration::from_secs(30), clock.now());

        let build_lat = BuildContext::new(
            "route:ai:ai-model-router:0",
            Arc::clone(&store),
            Arc::clone(&touched),
        );
        let lat = build_lat
            .state_handle()
            .get_or_init("ai_latency_table", TargetLatencyTable::default);
        lat.record_success("openai::openai::gpt-4o", 180.0, 0.3, clock.now_ms());

        let build_cache = BuildContext::new(
            "route:ai:ai-cache:0",
            Arc::clone(&store),
            Arc::clone(&touched),
        );
        let cache = build_cache
            .state_handle()
            .get_or_init("ai_cache_table", AiCacheTable::new);
        cache.insert(
            "k1".into(),
            CachedAiResponse {
                content_type: "application/json".into(),
                provider: "openai".into(),
                served_model: "gpt-4o".into(),
                body: b"{}".to_vec(),
                prompt_tokens: None,
                cached_prompt_tokens: None,
                cache_creation_prompt_tokens: None,
                completion_tokens: None,
            },
            clock.now(),
            Duration::from_secs(60),
            16,
            4096,
        );

        let metrics = AiMetrics::new();
        metrics.record_cache("hit", "chat", "gpt-4o");

        let val = inspect_ai_runtime(&metrics, &store, clock.as_ref());
        assert_eq!(val["totals"]["total_cache_hits"], 1);
        assert_eq!(val["cooldowns"].as_array().unwrap().len(), 1);
        assert_eq!(val["cooldowns"][0]["target"], "openai::gpt-4o");
        assert_eq!(val["cooldowns"][0]["in_cooldown"], true);
        assert_eq!(val["cooldowns"][0]["remaining_ms"], 30_000);
        assert_eq!(val["latency_targets"].as_array().unwrap().len(), 1);
        assert_eq!(val["caches"].as_array().unwrap().len(), 1);
        assert_eq!(val["caches"][0]["entries"], 1);
        assert_eq!(val["caches"][0]["total_bytes"], 2);
    }
}
