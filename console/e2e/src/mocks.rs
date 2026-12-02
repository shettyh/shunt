use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use futures_util::stream;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

// =============================================================================
// 1. Generic HTTP Echo Mock
// =============================================================================

#[derive(Debug, Clone)]
pub struct RecordedHttpRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub body_text: String,
}

#[derive(Debug, Clone)]
pub struct HttpMockBehavior {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub delay: Duration,
    pub static_body: Option<Vec<u8>>,
}

impl Default for HttpMockBehavior {
    fn default() -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            delay: Duration::ZERO,
            static_body: None,
        }
    }
}

#[derive(Clone)]
struct HttpEchoState {
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    behavior: Arc<Mutex<HttpMockBehavior>>,
}

pub struct HttpEchoMock {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    behavior: Arc<Mutex<HttpMockBehavior>>,
    task: JoinHandle<()>,
}

impl HttpEchoMock {
    pub async fn start() -> Self {
        crate::harness::ensure_nofile_limit();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let behavior = Arc::new(Mutex::new(HttpMockBehavior::default()));
        let state = HttpEchoState {
            requests: Arc::clone(&requests),
            behavior: Arc::clone(&behavior),
        };

        let app = Router::new()
            .route("/", any(handle_http_echo))
            .route("/{*path}", any(handle_http_echo))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind HttpEchoMock");
        let addr = listener.local_addr().expect("local_addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            addr,
            requests,
            behavior,
            task,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().expect("requests lock").clone()
    }

    pub fn clear_requests(&self) {
        self.requests.lock().expect("requests lock").clear();
    }

    pub fn set_behavior(&self, behavior: HttpMockBehavior) {
        *self.behavior.lock().expect("behavior lock") = behavior;
    }
}

impl Drop for HttpEchoMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_http_echo(State(state): State<HttpEchoState>, req: Request) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(ToOwned::to_owned);
    let headers = extract_headers_map(req.headers());
    let body_bytes = axum::body::to_bytes(req.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

    let recorded = RecordedHttpRequest {
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        headers: headers.clone(),
        body: body_bytes.to_vec(),
        body_text: body_text.clone(),
    };
    state.requests.lock().expect("requests lock").push(recorded);

    let behavior = state.behavior.lock().expect("behavior lock").clone();
    if !behavior.delay.is_zero() {
        tokio::time::sleep(behavior.delay).await;
    }

    let status = StatusCode::from_u16(behavior.status).unwrap_or(StatusCode::OK);
    let body = if let Some(static_body) = behavior.static_body {
        Bytes::from(static_body)
    } else {
        let payload = json!({
            "method": method,
            "path": path,
            "query": query,
            "headers": headers,
            "body_text": body_text,
        });
        Bytes::from(serde_json::to_vec(&payload).unwrap_or_default())
    };

    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    for (k, v) in behavior.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            resp.headers_mut().insert(name, val);
        }
    }
    resp
}

// =============================================================================
// 2. OpenAI & Anthropic LLM Mock Server
// =============================================================================

#[derive(Debug, Clone)]
pub struct RecordedLlmRequest {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct LlmMockRule {
    pub status: u16,
    pub delay: Duration,
    pub response_text: String,
    pub model: Option<String>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub cache_write_tokens: u64,
    pub headers: Vec<(String, String)>,
}

impl Default for LlmMockRule {
    fn default() -> Self {
        Self {
            status: 200,
            delay: Duration::ZERO,
            response_text: "mock-llm-ok".to_owned(),
            model: None,
            prompt_tokens: 120,
            completion_tokens: 40,
            cached_tokens: 0,
            cache_write_tokens: 0,
            headers: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct LlmMockState {
    requests: Arc<Mutex<Vec<RecordedLlmRequest>>>,
    rules: Arc<Mutex<VecDeque<LlmMockRule>>>,
    default_rule: Arc<Mutex<LlmMockRule>>,
}

pub struct LlmMockServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedLlmRequest>>>,
    rules: Arc<Mutex<VecDeque<LlmMockRule>>>,
    default_rule: Arc<Mutex<LlmMockRule>>,
    task: JoinHandle<()>,
}

impl LlmMockServer {
    pub async fn start() -> Self {
        crate::harness::ensure_nofile_limit();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let rules = Arc::new(Mutex::new(VecDeque::new()));
        let default_rule = Arc::new(Mutex::new(LlmMockRule::default()));
        let state = LlmMockState {
            requests: Arc::clone(&requests),
            rules: Arc::clone(&rules),
            default_rule: Arc::clone(&default_rule),
        };

        let app = Router::new()
            .route("/v1/chat/completions", post(handle_openai_chat))
            .route("/v1/responses", post(handle_openai_responses))
            .route("/v1/messages", post(handle_anthropic_messages))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind LlmMockServer");
        let addr = listener.local_addr().expect("local_addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            addr,
            requests,
            rules,
            default_rule,
            task,
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<RecordedLlmRequest> {
        self.requests.lock().expect("requests lock").clone()
    }

    pub fn clear_requests(&self) {
        self.requests.lock().expect("requests lock").clear();
    }

    pub fn enqueue_rule(&self, rule: LlmMockRule) {
        self.rules.lock().expect("rules lock").push_back(rule);
    }

    pub fn set_default_rule(&self, rule: LlmMockRule) {
        *self.default_rule.lock().expect("default_rule lock") = rule;
    }
}

impl Drop for LlmMockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn next_llm_rule(state: &LlmMockState) -> LlmMockRule {
    if let Some(r) = state.rules.lock().expect("rules lock").pop_front() {
        r
    } else {
        state
            .default_rule
            .lock()
            .expect("default_rule lock")
            .clone()
    }
}

async fn record_and_pop_llm(
    state: &LlmMockState,
    path: &str,
    headers: &HeaderMap,
    body_bytes: Bytes,
) -> (Value, LlmMockRule) {
    let body: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
    state
        .requests
        .lock()
        .expect("requests lock")
        .push(RecordedLlmRequest {
            path: path.to_owned(),
            headers: extract_headers_map(headers),
            body: body.clone(),
        });
    let rule = next_llm_rule(state);
    if !rule.delay.is_zero() {
        tokio::time::sleep(rule.delay).await;
    }
    (body, rule)
}

fn apply_extra_headers(resp: &mut Response, extra: &[(String, String)]) {
    for (k, v) in extra {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(name, val);
        }
    }
}

async fn handle_openai_chat(
    State(state): State<LlmMockState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let (body, rule) =
        record_and_pop_llm(&state, "/v1/chat/completions", &headers, body_bytes).await;
    let status = StatusCode::from_u16(rule.status).unwrap_or(StatusCode::OK);
    if !status.is_success() {
        let err = json!({ "error": { "message": rule.response_text, "type": "mock_error" } });
        let mut resp = (status, axum::Json(err)).into_response();
        apply_extra_headers(&mut resp, &rule.headers);
        return resp;
    }

    let model = rule
        .model
        .clone()
        .or_else(|| {
            body.get("model")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "gpt-4o-mini".to_owned());
    let stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let total = rule.prompt_tokens + rule.completion_tokens;

    if stream {
        let id = format!("chatcmpl-{}", Uuid::new_v4().simple());
        let chunk1 = json!({
            "id": id,
            "object": "chat.completion.chunk",
            "model": model,
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant", "content": rule.response_text },
                "finish_reason": Value::Null
            }]
        });
        let chunk2 = json!({
            "id": id,
            "object": "chat.completion.chunk",
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {},
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": rule.prompt_tokens,
                "completion_tokens": rule.completion_tokens,
                "total_tokens": total,
                "prompt_tokens_details": {
                    "cached_tokens": rule.cached_tokens
                }
            }
        });
        let events = vec![
            Ok::<Event, Infallible>(Event::default().data(chunk1.to_string())),
            Ok(Event::default().data(chunk2.to_string())),
            Ok(Event::default().data("[DONE]")),
        ];
        let mut resp = Sse::new(stream::iter(events)).into_response();
        apply_extra_headers(&mut resp, &rule.headers);
        return resp;
    }

    let resp_json = json!({
        "id": format!("chatcmpl-{}", Uuid::new_v4().simple()),
        "object": "chat.completion",
        "model": model,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": rule.response_text },
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": rule.prompt_tokens,
            "completion_tokens": rule.completion_tokens,
            "total_tokens": total,
            "prompt_tokens_details": {
                "cached_tokens": rule.cached_tokens
            }
        }
    });
    let mut resp = (StatusCode::OK, axum::Json(resp_json)).into_response();
    apply_extra_headers(&mut resp, &rule.headers);
    resp
}

async fn handle_openai_responses(
    State(state): State<LlmMockState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let (body, rule) = record_and_pop_llm(&state, "/v1/responses", &headers, body_bytes).await;
    let status = StatusCode::from_u16(rule.status).unwrap_or(StatusCode::OK);
    if !status.is_success() {
        let err = json!({ "error": { "message": rule.response_text, "type": "mock_error" } });
        let mut resp = (status, axum::Json(err)).into_response();
        apply_extra_headers(&mut resp, &rule.headers);
        return resp;
    }

    let model = rule
        .model
        .clone()
        .or_else(|| {
            body.get("model")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "gpt-4o".to_owned());
    let stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let total = rule.prompt_tokens + rule.completion_tokens;

    if stream {
        let delta_ev = json!({
            "type": "response.output_text.delta",
            "delta": rule.response_text,
        });
        let done_ev = json!({
            "type": "response.completed",
            "response": {
                "id": format!("resp_{}", Uuid::new_v4().simple()),
                "model": model,
                "status": "completed",
                "usage": {
                    "input_tokens": rule.prompt_tokens,
                    "output_tokens": rule.completion_tokens,
                    "total_tokens": total,
                    "input_tokens_details": { "cached_tokens": rule.cached_tokens }
                }
            }
        });
        let events = vec![
            Ok::<Event, Infallible>(
                Event::default()
                    .event("response.output_text.delta")
                    .data(delta_ev.to_string()),
            ),
            Ok(Event::default()
                .event("response.completed")
                .data(done_ev.to_string())),
        ];
        let mut resp = Sse::new(stream::iter(events)).into_response();
        apply_extra_headers(&mut resp, &rule.headers);
        return resp;
    }

    let resp_json = json!({
        "id": format!("resp_{}", Uuid::new_v4().simple()),
        "object": "response",
        "model": model,
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": rule.response_text }]
        }],
        "usage": {
            "input_tokens": rule.prompt_tokens,
            "output_tokens": rule.completion_tokens,
            "total_tokens": total,
            "input_tokens_details": { "cached_tokens": rule.cached_tokens }
        }
    });
    let mut resp = (StatusCode::OK, axum::Json(resp_json)).into_response();
    apply_extra_headers(&mut resp, &rule.headers);
    resp
}

async fn handle_anthropic_messages(
    State(state): State<LlmMockState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let (body, rule) = record_and_pop_llm(&state, "/v1/messages", &headers, body_bytes).await;
    let status = StatusCode::from_u16(rule.status).unwrap_or(StatusCode::OK);
    if !status.is_success() {
        let err = json!({ "type": "error", "error": { "type": "api_error", "message": rule.response_text } });
        let mut resp = (status, axum::Json(err)).into_response();
        apply_extra_headers(&mut resp, &rule.headers);
        return resp;
    }

    let model = rule
        .model
        .clone()
        .or_else(|| {
            body.get("model")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "claude-3-5-sonnet-20241022".to_owned());
    let stream = body.get("stream").and_then(Value::as_bool) == Some(true);

    if stream {
        let id = format!("msg_{}", Uuid::new_v4().simple());
        let msg_start = json!({
            "type": "message_start",
            "message": {
                "id": id,
                "type": "message",
                "role": "assistant",
                "model": model,
                "usage": {
                    "input_tokens": rule.prompt_tokens,
                    "output_tokens": 0,
                    "cache_read_input_tokens": rule.cached_tokens,
                    "cache_creation_input_tokens": rule.cache_write_tokens
                }
            }
        });
        let block_start = json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": { "type": "text", "text": "" }
        });
        let block_delta = json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": rule.response_text }
        });
        let msg_delta = json!({
            "type": "message_delta",
            "delta": { "stop_reason": "end_turn" },
            "usage": { "output_tokens": rule.completion_tokens }
        });
        let msg_stop = json!({ "type": "message_stop" });
        let events = vec![
            Ok::<Event, Infallible>(
                Event::default()
                    .event("message_start")
                    .data(msg_start.to_string()),
            ),
            Ok(Event::default()
                .event("content_block_start")
                .data(block_start.to_string())),
            Ok(Event::default()
                .event("content_block_delta")
                .data(block_delta.to_string())),
            Ok(Event::default()
                .event("message_delta")
                .data(msg_delta.to_string())),
            Ok(Event::default()
                .event("message_stop")
                .data(msg_stop.to_string())),
        ];
        let mut resp = Sse::new(stream::iter(events)).into_response();
        apply_extra_headers(&mut resp, &rule.headers);
        return resp;
    }

    let resp_json = json!({
        "id": format!("msg_{}", Uuid::new_v4().simple()),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{ "type": "text", "text": rule.response_text }],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": rule.prompt_tokens,
            "output_tokens": rule.completion_tokens,
            "cache_read_input_tokens": rule.cached_tokens,
            "cache_creation_input_tokens": rule.cache_write_tokens
        }
    });
    let mut resp = (StatusCode::OK, axum::Json(resp_json)).into_response();
    apply_extra_headers(&mut resp, &rule.headers);
    resp
}

// =============================================================================
// 3. MCP JSON-RPC 2.0 Mock Server
// =============================================================================

#[derive(Debug, Clone)]
pub struct RecordedMcpRequest {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct McpMockConfig {
    pub tools: Vec<Value>,
    pub resources: Vec<Value>,
    pub resource_templates: Vec<Value>,
    pub prompts: Vec<Value>,
    pub stateful: bool,
    pub session_id: String,
    pub delay: Duration,
    pub tool_errors: BTreeMap<String, (i64, String)>,
}

impl Default for McpMockConfig {
    fn default() -> Self {
        Self {
            tools: vec![
                json!({
                    "name": "list_issues",
                    "description": "List repository issues",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "repo": { "type": "string" } }
                    }
                }),
                json!({
                    "name": "delete_repo",
                    "description": "Delete repository",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "repo": { "type": "string" } },
                        "required": ["repo"]
                    }
                }),
            ],
            resources: vec![json!({
                "uri": "file:///docs/readme.md",
                "name": "readme",
                "mimeType": "text/markdown"
            })],
            resource_templates: Vec::new(),
            prompts: vec![json!({
                "name": "triage",
                "description": "Triage prompt",
                "arguments": [{ "name": "issue_id", "required": true }]
            })],
            stateful: false,
            session_id: format!("mock-mcp-sess-{}", Uuid::new_v4().simple()),
            delay: Duration::ZERO,
            tool_errors: BTreeMap::new(),
        }
    }
}

#[derive(Clone)]
struct McpMockState {
    requests: Arc<Mutex<Vec<RecordedMcpRequest>>>,
    config: Arc<Mutex<McpMockConfig>>,
}

pub struct McpMockServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedMcpRequest>>>,
    config: Arc<Mutex<McpMockConfig>>,
    task: JoinHandle<()>,
}

impl McpMockServer {
    pub async fn start(config: McpMockConfig) -> Self {
        crate::harness::ensure_nofile_limit();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let config = Arc::new(Mutex::new(config));
        let state = McpMockState {
            requests: Arc::clone(&requests),
            config: Arc::clone(&config),
        };

        let app = Router::new()
            .route("/mcp", post(handle_mcp_rpc))
            .route("/{*path}", post(handle_mcp_rpc))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind McpMockServer");
        let addr = listener.local_addr().expect("local_addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            addr,
            requests,
            config,
            task,
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn mcp_url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    pub fn requests(&self) -> Vec<RecordedMcpRequest> {
        self.requests.lock().expect("requests lock").clone()
    }

    pub fn clear_requests(&self) {
        self.requests.lock().expect("requests lock").clear();
    }

    pub fn set_config(&self, config: McpMockConfig) {
        *self.config.lock().expect("config lock") = config;
    }
}

impl Drop for McpMockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_mcp_rpc(State(state): State<McpMockState>, req: Request) -> Response {
    let path = req.uri().path().to_owned();
    let headers = extract_headers_map(req.headers());
    let body_bytes = axum::body::to_bytes(req.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);

    state
        .requests
        .lock()
        .expect("requests lock")
        .push(RecordedMcpRequest {
            path,
            headers: headers.clone(),
            body: body.clone(),
        });

    let cfg = state.config.lock().expect("config lock").clone();
    if !cfg.delay.is_zero() {
        tokio::time::sleep(cfg.delay).await;
    }

    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if cfg.stateful && method != "initialize" {
        let got = headers.get("mcp-session-id").map(String::as_str);
        if got != Some(cfg.session_id.as_str()) {
            let err = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "missing or invalid Mcp-Session-Id" }
            });
            return (StatusCode::BAD_REQUEST, axum::Json(err)).into_response();
        }
    }

    match method {
        "initialize" => {
            let res = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": { "name": "shunt-e2e-mcp-mock", "version": "0.1.0" }
                }
            });
            let mut resp = (StatusCode::OK, axum::Json(res)).into_response();
            if let Ok(val) = HeaderValue::from_str(&cfg.session_id) {
                resp.headers_mut().insert("mcp-session-id", val);
            }
            resp
        }
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "ping" => (
            StatusCode::OK,
            axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        )
            .into_response(),
        "tools/list" => (
            StatusCode::OK,
            axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": cfg.tools } })),
        )
            .into_response(),
        "resources/list" => (
            StatusCode::OK,
            axum::Json(
                json!({ "jsonrpc": "2.0", "id": id, "result": { "resources": cfg.resources } }),
            ),
        )
            .into_response(),
        "resources/templates/list" => (
            StatusCode::OK,
            axum::Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resourceTemplates": cfg.resource_templates }
            })),
        )
            .into_response(),
        "prompts/list" => (
            StatusCode::OK,
            axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": { "prompts": cfg.prompts } })),
        )
            .into_response(),
        "tools/call" => {
            let tool = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some((code, msg)) = cfg.tool_errors.get(tool) {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": code, "message": msg }
                });
                return (StatusCode::OK, axum::Json(err)).into_response();
            }
            let args = body
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let echo = json!({
                "tool": tool,
                "arguments": args,
                "received_headers": headers,
            });
            let res = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": echo.to_string() }],
                    "isError": false
                }
            });
            (StatusCode::OK, axum::Json(res)).into_response()
        }
        other => {
            let err = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method `{other}` not found") }
            });
            (StatusCode::OK, axum::Json(err)).into_response()
        }
    }
}

fn extract_headers_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    map
}
