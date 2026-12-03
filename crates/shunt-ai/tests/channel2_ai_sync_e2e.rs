//! End-to-end integration tests for RFC 0025 Channel 2 `ai.budgets` and `ai.pricing` sync
//! across `ai-virtual-keys`, `ai-model-router`, `ai-budget`, and `ai-usage-tracker`, plus
//! standalone `shunt.toml` backward compatibility.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use shunt_ai::{AiMetrics, register_ai_plugins};
use shunt_config::{GatewayConfig, LoadedConfig, SnapshotCompiler};
use shunt_engine::{GatewayServer, RuntimeRegistry};
use shunt_plugin_sdk::{ManualClock, PluginRegistry, SyncedDeltaOp, SyncedTableRegistry};
use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};
use tokio::net::TcpListener;

const TEST_KEY_RAW: &str = "sk-shunt-channel2-e2e";
const TEST_KEY_SHA256: &str =
    "sha256:f818ca5b3425116cc6f915ac6b7448f032ac6ba76b9ebb50982516cbab7c12ec";

async fn spawn_mock_llm() -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<(String, Value)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let caps = Arc::clone(&cap_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let caps = Arc::clone(&caps);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let req_json: Value =
                            serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
                        let model = req_json
                            .get("model")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        caps.lock().unwrap().push((path, req_json));

                        let resp_body = json!({
                            "id": format!("chatcmpl-{}", caps.lock().unwrap().len()),
                            "object": "chat.completion",
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "message": { "role": "assistant", "content": "ok" },
                                "finish_reason": "stop"
                            }],
                            "usage": {
                                "prompt_tokens": 1000,
                                "completion_tokens": 1000,
                                "total_tokens": 2000
                            }
                        })
                        .to_string();

                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(resp_body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    (addr, captured, handle)
}

async fn send_req_with_host(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    host: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if let Some(h) = host {
        builder = builder.header(header::HOST, h);
    }
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        builder
            .body(Full::new(Bytes::from(serde_json::to_vec(&b).unwrap())))
            .unwrap()
    } else {
        builder.body(Full::new(Bytes::new())).unwrap()
    };
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw).to_string() }));
    (status, headers, parsed)
}

async fn send_req(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    send_req_with_host(addr, method, path, None, bearer, body).await
}

#[tokio::test]
async fn channel2_ai_budgets_and_pricing_sync_e2e() {
    let (llm_a_addr, _llm_a_caps, llm_a_srv) = spawn_mock_llm().await;
    let (llm_b_addr, _llm_b_caps, llm_b_srv) = spawn_mock_llm().await;

    let synced = Arc::new(SyncedTableRegistry::new());
    let clock = ManualClock::shared();
    let runtime = Arc::new(
        RuntimeRegistry::with_clock(Arc::clone(&clock) as Arc<dyn shunt_plugin_sdk::Clock>)
            .with_synced_tables(Arc::clone(&synced)),
    );

    let cfg: GatewayConfig = serde_json::from_value(json!({
        "server": { "listen": "127.0.0.1:0" },
        "upstreams": [
            { "name": "up_a", "endpoints": [format!("http://{llm_a_addr}")] },
            { "name": "up_b", "endpoints": [format!("http://{llm_b_addr}")] }
        ],
        "routes": [
            {
                // Separate route without `ai-budget` so `ai-usage-tracker` exercises its own
                // `SyncedPricingCatalog` fallback when populating `/v1/generation?id=...`.
                "id": "ai-tracker-only",
                "hosts": ["tracker.local"],
                "path_prefix": "/v1/",
                "upstream": "up_a",
                "plugins": [
                    {
                        "name": "ai-model-router",
                        "config": {
                            "pricing_sync_namespace": "ai.pricing",
                            "models": {
                                "tracked": [
                                    { "provider": "prov_a", "upstream": "up_a", "model": "model-tracked" }
                                ]
                            }
                        }
                    },
                    {
                        "name": "ai-provider-adapter",
                        "config": {
                            "providers": {
                                "prov_a": {
                                    "dialect": "openai_compatible",
                                    "auth": { "type": "bearer", "api_key": "sk-a" }
                                }
                            }
                        }
                    },
                    {
                        "name": "ai-usage-tracker",
                        "config": {
                            "log_usage": false,
                            "pricing_sync_namespace": "ai.pricing"
                        }
                    }
                ]
            },
            {
                "id": "ai-governed",
                "path_prefix": "/v1/",
                "upstream": "up_a",
                "plugins": [
                    {
                        "name": "ai-virtual-keys",
                        "config": {
                            "sync_namespace": "ai.virtual_keys"
                        }
                    },
                    {
                        "name": "ai-model-router",
                        "config": {
                            "strategy": "cost",
                            "include_routing_headers": true,
                            "enforce_context_window": true,
                            "pricing_sync_namespace": "ai.pricing",
                            "models": {
                                "smart": [
                                    { "provider": "prov_a", "upstream": "up_a", "model": "model-a" },
                                    { "provider": "prov_b", "upstream": "up_b", "model": "model-b" }
                                ],
                                "ctx-check": [
                                    { "provider": "prov_a", "upstream": "up_a", "model": "model-ctx" }
                                ]
                            }
                        }
                    },
                    {
                        "name": "ai-budget",
                        "config": {
                            "sync_namespace": "ai.budgets",
                            "pricing_sync_namespace": "ai.pricing",
                            "reject_status": 402,
                            "team_budgets": {
                                "eng": { "limit_usd": 50.0 }
                            }
                        }
                    },
                    {
                        "name": "ai-provider-adapter",
                        "config": {
                            "providers": {
                                "prov_a": {
                                    "dialect": "openai_compatible",
                                    "auth": { "type": "bearer", "api_key": "sk-a" }
                                },
                                "prov_b": {
                                    "dialect": "openai_compatible",
                                    "auth": { "type": "bearer", "api_key": "sk-b" }
                                }
                            }
                        }
                    },
                    {
                        "name": "ai-usage-tracker",
                        "config": {
                            "log_usage": false,
                            "pricing_sync_namespace": "ai.pricing"
                        }
                    }
                ]
            }
        ]
    }))
    .unwrap();

    let ai_metrics = Arc::new(AiMetrics::new());
    let mut plugins = PluginRegistry::new();
    register_builtin_plugins(&mut plugins, Arc::new(PrometheusMetrics::new()));
    register_ai_plugins(&mut plugins, ai_metrics);

    let compiler = SnapshotCompiler::new(Arc::new(plugins), runtime);
    let compiled = compiler
        .compile(&LoadedConfig {
            source_name: "channel2-e2e".to_owned(),
            config: cfg,
            digest: "c2-1".to_owned(),
        })
        .unwrap();

    let server = GatewayServer::new(compiled.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = server.local_addr();

    // Populate Channel 2 virtual key (SHA-256 hash only) for org=acme, team=eng.
    let vk_table = synced.get_or_create("ai.virtual_keys");
    vk_table.apply_delta(
        1,
        "vk-acme-eng",
        SyncedDeltaOp::Upsert(json!({
            "id": "vk-acme-eng",
            "key_hashes": [TEST_KEY_SHA256],
            "org": "acme",
            "team": "eng",
            "enabled": true
        })),
    );

    // 1. Initial `ai.pricing`: model-a ($1/1M) is cheaper than model-b ($10/1M),
    //    and model-ctx has max_input_tokens = 1000.
    let pricing_table = synced.get_or_create("ai.pricing");
    pricing_table.apply_delta(
        1,
        "model-a",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 1.0,
            "output_per_million_usd": 1.0
        })),
    );
    pricing_table.apply_delta(
        2,
        "model-b",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 10.0,
            "output_per_million_usd": 10.0
        })),
    );
    pricing_table.apply_delta(
        3,
        "model-ctx",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 1.0,
            "output_per_million_usd": 1.0,
            "max_input_tokens": 1000
        })),
    );
    pricing_table.apply_delta(
        4,
        "model-tracked",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 100.0,
            "output_per_million_usd": 200.0
        })),
    );

    // Check `GET /v1/models` reflects initial `ai.pricing`.
    let (st_m1, _, body_m1) =
        send_req(addr, Method::GET, "/v1/models", Some(TEST_KEY_RAW), None).await;
    assert_eq!(st_m1, StatusCode::OK);
    let smart_m1 = body_m1["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "smart")
        .unwrap();
    assert_eq!(smart_m1["pricing"]["input_per_million_usd"], 1.0);

    // `RoutingStrategy::Cost` selects `prov_a` initially.
    let (st_r1, hdr_r1, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "hello" }]
        })),
    )
    .await;
    assert_eq!(st_r1, StatusCode::OK);
    assert_eq!(
        hdr_r1
            .get("x-shunt-selected-provider")
            .and_then(|v| v.to_str().ok()),
        Some("prov_a")
    );

    // `ctx-check` allows short prompt when `max_input_tokens = 1000`.
    let (st_ctx1, _, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "ctx-check",
            "messages": [{ "role": "user", "content": "short prompt" }]
        })),
    )
    .await;
    assert_eq!(st_ctx1, StatusCode::OK);

    // 2. Push `ai.pricing` delta: make `model-b` cheaper ($0.10/1M) than `model-a`,
    //    and tighten `model-ctx` `max_input_tokens` to 10!
    pricing_table.apply_delta(
        5,
        "model-b",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 0.10,
            "output_per_million_usd": 0.10
        })),
    );
    pricing_table.apply_delta(
        6,
        "model-a",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 500.0,
            "output_per_million_usd": 500.0
        })),
    );
    pricing_table.apply_delta(
        7,
        "model-ctx",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 1.0,
            "output_per_million_usd": 1.0,
            "max_input_tokens": 10
        })),
    );

    // `GET /v1/models` reflects updated `model-a` pricing immediately.
    let (st_m2, _, body_m2) =
        send_req(addr, Method::GET, "/v1/models", Some(TEST_KEY_RAW), None).await;
    assert_eq!(st_m2, StatusCode::OK);
    let smart_m2 = body_m2["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "smart")
        .unwrap();
    assert_eq!(smart_m2["pricing"]["input_per_million_usd"], 500.0);

    // `RoutingStrategy::Cost` switches selection to `prov_b`!
    let (st_r2, hdr_r2, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "hello" }]
        })),
    )
    .await;
    assert_eq!(st_r2, StatusCode::OK);
    assert_eq!(
        hdr_r2
            .get("x-shunt-selected-provider")
            .and_then(|v| v.to_str().ok()),
        Some("prov_b")
    );

    // `ctx-check` now rejects with 400 `context_length_exceeded`!
    let (st_ctx2, _, body_ctx2) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "ctx-check",
            "messages": [{ "role": "user", "content": "This prompt is definitely longer than ten tokens in total length." }]
        })),
    )
    .await;
    assert_eq!(st_ctx2, StatusCode::BAD_REQUEST);
    assert_eq!(body_ctx2["error"]["code"], "context_length_exceeded");

    // 3. Verify `ai-usage-tracker` `/v1/generation?id=...` fallback cost tracks live `ai.pricing`.
    pricing_table.apply_delta(
        8,
        "model-tracked",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 1000.0,
            "output_per_million_usd": 2000.0
        })),
    );
    let (st_tr, hdr_tr, _) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("tracker.local"),
        None,
        Some(json!({
            "model": "tracked",
            "messages": [{ "role": "user", "content": "hi" }]
        })),
    )
    .await;
    assert_eq!(st_tr, StatusCode::OK);
    let gen_id = hdr_tr
        .get("x-shunt-generation-id")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let (st_gen, _, body_gen) = send_req_with_host(
        addr,
        Method::GET,
        &format!("/v1/generation?id={gen_id}"),
        Some("tracker.local"),
        None,
        None,
    )
    .await;
    assert_eq!(st_gen, StatusCode::OK);
    // 1000 input * $1000/1M ($1.00) + 1000 output * $2000/1M ($2.00) = $3.00.
    let gen_cost = body_gen["data"]["total_cost"].as_f64().unwrap();
    assert!(
        (gen_cost - 3.0).abs() < 1e-6,
        "expected $3.00, got {gen_cost}"
    );

    // 4. Push `ai.budgets` delta for `team:acme/eng` ($0.005 hard limit):
    //    `model-b` costs $0.10/1M * 2000 tokens = $0.0002 per req, or use `model-ctx` ($0.002/req)
    //    Wait: `smart` already accumulated $0.002 + $0.0002 on `team_agg:acme/eng`? No, previously
    //    `team:acme/eng` wasn't tracked yet! Let's set `model-b` to $1000/1M so 1 request = $2.00!
    pricing_table.apply_delta(
        9,
        "model-b",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 1000.0,
            "output_per_million_usd": 1000.0
        })),
    );
    let budgets_table = synced.get_or_create("ai.budgets");
    budgets_table.apply_delta(
        1,
        "team:acme/eng",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "hard"
        })),
    );

    // First request succeeds ($0 < $1.00) and records $2.00 spend on `team_agg:acme/eng`.
    let (st_b1, _, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "charge 1" }]
        })),
    )
    .await;
    assert_eq!(st_b1, StatusCode::OK);

    // Second request hits $2.00 >= $1.00 -> rejected with 402!
    let (st_b2, _, body_b2) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "charge 2" }]
        })),
    )
    .await;
    assert_eq!(st_b2, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body_b2["error"]["code"], "budget_exceeded");

    // `enabled: false` disables the synced ceiling without falling back to static `team_budgets.eng`.
    budgets_table.apply_delta(
        2,
        "team:acme/eng",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "hard",
            "enabled": false
        })),
    );
    let (st_dis, hdr_dis, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "disabled" }]
        })),
    )
    .await;
    assert_eq!(st_dis, StatusCode::OK);
    assert!(hdr_dis.get("x-shunt-budget-warning").is_none());

    // `mode: "soft"` emits `x-shunt-budget-warning: hard_limit_exceeded_soft_mode` and allows request.
    budgets_table.apply_delta(
        3,
        "team:acme/eng",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "soft",
            "enabled": true
        })),
    );
    let (st_soft, hdr_soft, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "soft" }]
        })),
    )
    .await;
    assert_eq!(st_soft, StatusCode::OK);
    assert_eq!(
        hdr_soft
            .get("x-shunt-budget-warning")
            .and_then(|v| v.to_str().ok()),
        Some("hard_limit_exceeded_soft_mode")
    );

    // `SyncedDeltaOp::Delete` reverts to static `team_budgets.eng` ($50.0 -> succeeds cleanly!).
    budgets_table.apply_delta(4, "team:acme/eng", SyncedDeltaOp::Delete);
    let (st_del, hdr_del, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some(TEST_KEY_RAW),
        Some(json!({
            "model": "smart",
            "messages": [{ "role": "user", "content": "after delete" }]
        })),
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    assert!(hdr_del.get("x-shunt-budget-warning").is_none());

    server.shutdown().await;
    llm_a_srv.abort();
    llm_b_srv.abort();
}

#[tokio::test]
async fn standalone_shunt_toml_without_channel2_works_identically() {
    let (llm_addr, _llm_caps, llm_srv) = spawn_mock_llm().await;

    let runtime = Arc::new(RuntimeRegistry::new());
    let cfg: GatewayConfig = serde_json::from_value(json!({
        "server": { "listen": "127.0.0.1:0" },
        "upstreams": [
            { "name": "up", "endpoints": [format!("http://{llm_addr}")] }
        ],
        "routes": [{
            "id": "ai-standalone",
            "path_prefix": "/v1/",
            "upstream": "up",
            "plugins": [
                {
                    "name": "ai-virtual-keys",
                    "config": {
                        "keys": [{
                            "id": "k1",
                            "api_key": "sk-standalone",
                            "org": "acme",
                            "team": "eng"
                        }]
                    }
                },
                {
                    "name": "ai-model-router",
                    "config": {
                        "models": {
                            "gpt-4o": [{ "provider": "openai", "upstream": "up", "model": "gpt-4o" }]
                        }
                    }
                },
                {
                    "name": "ai-budget",
                    "config": {
                        "reject_status": 402,
                        "team_budgets": { "eng": { "limit_usd": 1.0 } },
                        "pricing": {
                            "gpt-4o": {
                                "input_per_million_usd": 1000.0,
                                "output_per_million_usd": 1000.0
                            }
                        }
                    }
                },
                {
                    "name": "ai-provider-adapter",
                    "config": {
                        "providers": {
                            "openai": {
                                "dialect": "openai_compatible",
                                "auth": { "type": "bearer", "api_key": "sk-up" }
                            }
                        }
                    }
                },
                {
                    "name": "ai-usage-tracker",
                    "config": { "log_usage": false }
                }
            ]
        }]
    }))
    .unwrap();

    let ai_metrics = Arc::new(AiMetrics::new());
    let mut plugins = PluginRegistry::new();
    register_builtin_plugins(&mut plugins, Arc::new(PrometheusMetrics::new()));
    register_ai_plugins(&mut plugins, ai_metrics);

    let compiler = SnapshotCompiler::new(Arc::new(plugins), runtime);
    let compiled = compiler
        .compile(&LoadedConfig {
            source_name: "standalone".to_owned(),
            config: cfg,
            digest: "st-1".to_owned(),
        })
        .unwrap();

    let server = GatewayServer::new(compiled.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = server.local_addr();

    let (st1, _, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("sk-standalone"),
        Some(json!({
            "model": "gpt-4o",
            "messages": [{ "role": "user", "content": "hi" }]
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);

    let (st2, _, body2) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("sk-standalone"),
        Some(json!({
            "model": "gpt-4o",
            "messages": [{ "role": "user", "content": "hi2" }]
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body2["error"]["code"], "budget_exceeded");

    server.shutdown().await;
    llm_srv.abort();
}

#[tokio::test]
async fn channel2_scope_org_and_team_with_default_limit_sync_e2e() {
    let (llm_addr, _llm_caps, llm_srv) = spawn_mock_llm().await;

    let synced = Arc::new(SyncedTableRegistry::new());
    let clock = ManualClock::shared();
    let runtime = Arc::new(
        RuntimeRegistry::with_clock(Arc::clone(&clock) as Arc<dyn shunt_plugin_sdk::Clock>)
            .with_synced_tables(Arc::clone(&synced)),
    );

    let cfg: GatewayConfig = serde_json::from_value(json!({
        "server": { "listen": "127.0.0.1:0" },
        "upstreams": [
            { "name": "up", "endpoints": [format!("http://{llm_addr}")] }
        ],
        "routes": [
            {
                "id": "org-scope-route",
                "hosts": ["org-scope.local"],
                "path_prefix": "/v1/",
                "upstream": "up",
                "plugins": [
                    {
                        "name": "ai-virtual-keys",
                        "config": { "sync_namespace": "ai.virtual_keys" }
                    },
                    {
                        "name": "ai-model-router",
                        "config": {
                            "pricing_sync_namespace": "ai.pricing",
                            "models": {
                                "model-x": [{ "provider": "prov_a", "upstream": "up", "model": "model-x" }]
                            }
                        }
                    },
                    {
                        "name": "ai-budget",
                        "config": {
                            "scope": "org",
                            "default_limit_usd": 100.0,
                            "sync_namespace": "ai.budgets",
                            "pricing_sync_namespace": "ai.pricing",
                            "reject_status": 402,
                            "org_budgets": {
                                "alpha": { "limit_usd": 1.5 }
                            }
                        }
                    },
                    {
                        "name": "ai-provider-adapter",
                        "config": {
                            "providers": {
                                "prov_a": {
                                    "dialect": "openai_compatible",
                                    "auth": { "type": "bearer", "api_key": "sk-a" }
                                }
                            }
                        }
                    },
                    {
                        "name": "ai-usage-tracker",
                        "config": {
                            "log_usage": false,
                            "pricing_sync_namespace": "ai.pricing"
                        }
                    }
                ]
            },
            {
                "id": "team-scope-route",
                "hosts": ["team-scope.local"],
                "path_prefix": "/v1/",
                "upstream": "up",
                "plugins": [
                    {
                        "name": "ai-virtual-keys",
                        "config": { "sync_namespace": "ai.virtual_keys" }
                    },
                    {
                        "name": "ai-model-router",
                        "config": {
                            "pricing_sync_namespace": "ai.pricing",
                            "models": {
                                "model-x": [{ "provider": "prov_a", "upstream": "up", "model": "model-x" }]
                            }
                        }
                    },
                    {
                        "name": "ai-budget",
                        "config": {
                            "scope": "team",
                            "default_limit_usd": 100.0,
                            "sync_namespace": "ai.budgets",
                            "pricing_sync_namespace": "ai.pricing",
                            "reject_status": 402,
                            "team_budgets": {
                                "eng": { "limit_usd": 1.5 }
                            }
                        }
                    },
                    {
                        "name": "ai-provider-adapter",
                        "config": {
                            "providers": {
                                "prov_a": {
                                    "dialect": "openai_compatible",
                                    "auth": { "type": "bearer", "api_key": "sk-a" }
                                }
                            }
                        }
                    },
                    {
                        "name": "ai-usage-tracker",
                        "config": {
                            "log_usage": false,
                            "pricing_sync_namespace": "ai.pricing"
                        }
                    }
                ]
            }
        ]
    }))
    .unwrap();

    let ai_metrics = Arc::new(AiMetrics::new());
    let mut plugins = PluginRegistry::new();
    register_builtin_plugins(&mut plugins, Arc::new(PrometheusMetrics::new()));
    register_ai_plugins(&mut plugins, ai_metrics);

    let compiler = SnapshotCompiler::new(Arc::new(plugins), runtime);
    let compiled = compiler
        .compile(&LoadedConfig {
            source_name: "channel2-scope-e2e".to_owned(),
            config: cfg,
            digest: "c2-scope-1".to_owned(),
        })
        .unwrap();

    let server = GatewayServer::new(compiled.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = server.local_addr();

    synced.get_or_create("ai.virtual_keys").apply_delta(
        1,
        "vk-alpha-eng",
        SyncedDeltaOp::Upsert(json!({
            "id": "vk-alpha-eng",
            "key_hashes": [TEST_KEY_SHA256],
            "org": "alpha",
            "team": "eng",
            "enabled": true
        })),
    );
    // $1000/1M in/out => 1000 prompt + 1000 completion tokens = $2.00 per request.
    synced.get_or_create("ai.pricing").apply_delta(
        1,
        "model-x",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 1000.0,
            "output_per_million_usd": 1000.0
        })),
    );

    let budgets_table = synced.get_or_create("ai.budgets");
    let chat_body = json!({
        "model": "model-x",
        "messages": [{ "role": "user", "content": "hi" }]
    });

    // --- Route 1: scope = "org" + default_limit_usd = 100.0 ---
    budgets_table.apply_delta(
        1,
        "org:alpha",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "hard",
            "enabled": true
        })),
    );
    let (st_o1, hdr_o1, _) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("org-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_o1, StatusCode::OK);
    assert_eq!(
        hdr_o1
            .get("x-shunt-budget-limit-usd")
            .and_then(|v| v.to_str().ok()),
        Some("1.000000")
    );

    let (st_o2, _, body_o2) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("org-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_o2, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body_o2["error"]["code"], "budget_exceeded");

    // `enabled: false` disables synced org:alpha without falling back to org_budgets.alpha or default_limit_usd.
    budgets_table.apply_delta(
        2,
        "org:alpha",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "hard",
            "enabled": false
        })),
    );
    let (st_o3, hdr_o3, _) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("org-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_o3, StatusCode::OK);
    assert!(hdr_o3.get("x-shunt-budget-limit-usd").is_none());

    // `SyncedDeltaOp::Delete` reverts to static `org_budgets.alpha` ($1.50) with accumulated $2.00 spend preserved -> 402!
    budgets_table.apply_delta(3, "org:alpha", SyncedDeltaOp::Delete);
    let (st_o4, hdr_o4, body_o4) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("org-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_o4, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body_o4["error"]["code"], "budget_exceeded");
    assert_eq!(
        hdr_o4
            .get("x-shunt-budget-limit-usd")
            .and_then(|v| v.to_str().ok()),
        Some("1.500000")
    );

    // --- Route 2: scope = "team" + default_limit_usd = 100.0 with unscoped "team:eng" ---
    budgets_table.apply_delta(
        4,
        "team:eng",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "hard",
            "enabled": true
        })),
    );
    let (st_t1, hdr_t1, _) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("team-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_t1, StatusCode::OK);
    assert_eq!(
        hdr_t1
            .get("x-shunt-budget-limit-usd")
            .and_then(|v| v.to_str().ok()),
        Some("1.000000")
    );

    let (st_t2, _, body_t2) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("team-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_t2, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body_t2["error"]["code"], "budget_exceeded");

    budgets_table.apply_delta(
        5,
        "team:eng",
        SyncedDeltaOp::Upsert(json!({
            "limit_usd": 1.0,
            "mode": "hard",
            "enabled": false
        })),
    );
    let (st_t3, hdr_t3, _) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("team-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body.clone()),
    )
    .await;
    assert_eq!(st_t3, StatusCode::OK);
    assert!(hdr_t3.get("x-shunt-budget-limit-usd").is_none());

    budgets_table.apply_delta(6, "team:eng", SyncedDeltaOp::Delete);
    let (st_t4, hdr_t4, body_t4) = send_req_with_host(
        addr,
        Method::POST,
        "/v1/chat/completions",
        Some("team-scope.local"),
        Some(TEST_KEY_RAW),
        Some(chat_body),
    )
    .await;
    assert_eq!(st_t4, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body_t4["error"]["code"], "budget_exceeded");
    assert_eq!(
        hdr_t4
            .get("x-shunt-budget-limit-usd")
            .and_then(|v| v.to_str().ok()),
        Some("1.500000")
    );

    server.shutdown().await;
    llm_srv.abort();
}

#[tokio::test]
async fn channel2_model_router_use_builtin_pricing_false_sync_e2e() {
    let (llm_a_addr, _llm_a_caps, llm_a_srv) = spawn_mock_llm().await;
    let (llm_b_addr, _llm_b_caps, llm_b_srv) = spawn_mock_llm().await;

    let synced = Arc::new(SyncedTableRegistry::new());
    let runtime = Arc::new(RuntimeRegistry::new().with_synced_tables(Arc::clone(&synced)));

    let cfg: GatewayConfig = serde_json::from_value(json!({
        "server": { "listen": "127.0.0.1:0" },
        "upstreams": [
            { "name": "up_a", "endpoints": [format!("http://{llm_a_addr}")] },
            { "name": "up_b", "endpoints": [format!("http://{llm_b_addr}")] }
        ],
        "routes": [{
            "id": "no-builtin-pricing-route",
            "path_prefix": "/v1/",
            "upstream": "up_a",
            "plugins": [
                {
                    "name": "ai-model-router",
                    "config": {
                        "strategy": "cost",
                        "use_builtin_pricing": false,
                        "enforce_context_window": true,
                        "include_routing_headers": true,
                        "pricing_sync_namespace": "ai.pricing",
                        "pricing": {
                            "custom-priced": {
                                "input_per_million_usd": 5.0,
                                "output_per_million_usd": 5.0
                            }
                        },
                        "models": {
                            "gpt-4o-mini": [
                                { "provider": "prov_a", "upstream": "up_a", "model": "gpt-4o-mini" }
                            ],
                            "smart-cost": [
                                { "provider": "prov_a", "upstream": "up_a", "model": "gpt-4o-mini" },
                                { "provider": "prov_b", "upstream": "up_b", "model": "custom-priced" }
                            ]
                        }
                    }
                },
                {
                    "name": "ai-provider-adapter",
                    "config": {
                        "providers": {
                            "prov_a": {
                                "dialect": "openai_compatible",
                                "auth": { "type": "bearer", "api_key": "sk-a" }
                            },
                            "prov_b": {
                                "dialect": "openai_compatible",
                                "auth": { "type": "bearer", "api_key": "sk-b" }
                            }
                        }
                    }
                }
            ]
        }]
    }))
    .unwrap();

    let ai_metrics = Arc::new(AiMetrics::new());
    let mut plugins = PluginRegistry::new();
    register_builtin_plugins(&mut plugins, Arc::new(PrometheusMetrics::new()));
    register_ai_plugins(&mut plugins, ai_metrics);

    let compiler = SnapshotCompiler::new(Arc::new(plugins), runtime);
    let compiled = compiler
        .compile(&LoadedConfig {
            source_name: "no-builtin-e2e".to_owned(),
            config: cfg,
            digest: "nb-1".to_owned(),
        })
        .unwrap();

    let server = GatewayServer::new(compiled.snapshot)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = server.local_addr();

    let oversized_prompt = "token ".repeat(40);

    // 1. Before `ai.pricing` deltas:
    //    - `GET /v1/models` omits `pricing` and `context_length` for `gpt-4o-mini` (builtin suppressed).
    let (st_m0, _, body_m0) = send_req(addr, Method::GET, "/v1/models", None, None).await;
    assert_eq!(st_m0, StatusCode::OK);
    let mini_m0 = body_m0["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "gpt-4o-mini")
        .unwrap();
    assert!(
        mini_m0.get("pricing").is_none(),
        "expected no builtin pricing: {mini_m0}"
    );
    assert!(
        mini_m0.get("context_length").is_none(),
        "expected no builtin context_length: {mini_m0}"
    );

    //    - `RoutingStrategy::Cost` ranks unpriced `gpt-4o-mini` last and selects inline-priced `custom-priced` (prov_b).
    let (st_r0, hdr_r0, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        None,
        Some(json!({
            "model": "smart-cost",
            "messages": [{ "role": "user", "content": "hi" }]
        })),
    )
    .await;
    assert_eq!(st_r0, StatusCode::OK);
    assert_eq!(
        hdr_r0
            .get("x-shunt-selected-provider")
            .and_then(|v| v.to_str().ok()),
        Some("prov_b")
    );

    //    - Prompt passes on `gpt-4o-mini` with no builtin context limit enforced.
    let (st_c0, _, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        None,
        Some(json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": oversized_prompt }]
        })),
    )
    .await;
    assert_eq!(st_c0, StatusCode::OK);

    // 2. After `ai.pricing` Upsert for `gpt-4o-mini` ($0.15/$0.60, max_input_tokens: 15):
    let pricing_table = synced.get_or_create("ai.pricing");
    pricing_table.apply_delta(
        1,
        "gpt-4o-mini",
        SyncedDeltaOp::Upsert(json!({
            "input_per_million_usd": 0.15,
            "output_per_million_usd": 0.60,
            "max_input_tokens": 15
        })),
    );

    let (st_m1, _, body_m1) = send_req(addr, Method::GET, "/v1/models", None, None).await;
    assert_eq!(st_m1, StatusCode::OK);
    let mini_m1 = body_m1["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "gpt-4o-mini")
        .unwrap();
    assert_eq!(mini_m1["pricing"]["input_per_million_usd"], 0.15);
    assert_eq!(mini_m1["context_length"], 15);

    //    - `RoutingStrategy::Cost` switches to cheaper `gpt-4o-mini` (prov_a) for a short prompt.
    let (st_r1, hdr_r1, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        None,
        Some(json!({
            "model": "smart-cost",
            "messages": [{ "role": "user", "content": "hi" }]
        })),
    )
    .await;
    assert_eq!(st_r1, StatusCode::OK);
    assert_eq!(
        hdr_r1
            .get("x-shunt-selected-provider")
            .and_then(|v| v.to_str().ok()),
        Some("prov_a")
    );

    //    - Oversized prompt now hits `400 context_length_exceeded`.
    let (st_c1, _, body_c1) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        None,
        Some(json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": oversized_prompt }]
        })),
    )
    .await;
    assert_eq!(st_c1, StatusCode::BAD_REQUEST);
    assert_eq!(body_c1["error"]["code"], "context_length_exceeded");

    // 3. After `SyncedDeltaOp::Delete` for `gpt-4o-mini`, everything reverts cleanly to no-builtin state.
    pricing_table.apply_delta(2, "gpt-4o-mini", SyncedDeltaOp::Delete);

    let (st_m2, _, body_m2) = send_req(addr, Method::GET, "/v1/models", None, None).await;
    assert_eq!(st_m2, StatusCode::OK);
    let mini_m2 = body_m2["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "gpt-4o-mini")
        .unwrap();
    assert!(mini_m2.get("pricing").is_none());
    assert!(mini_m2.get("context_length").is_none());

    let (st_r2, hdr_r2, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        None,
        Some(json!({
            "model": "smart-cost",
            "messages": [{ "role": "user", "content": "hi" }]
        })),
    )
    .await;
    assert_eq!(st_r2, StatusCode::OK);
    assert_eq!(
        hdr_r2
            .get("x-shunt-selected-provider")
            .and_then(|v| v.to_str().ok()),
        Some("prov_b")
    );

    let (st_c2, _, _) = send_req(
        addr,
        Method::POST,
        "/v1/chat/completions",
        None,
        Some(json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": oversized_prompt }]
        })),
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK);

    server.shutdown().await;
    llm_a_srv.abort();
    llm_b_srv.abort();
}
