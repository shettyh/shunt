use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

/// Response wrapper for `shunt-console` REST / CP HTTP calls.
#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl ApiResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body).map_err(|e| {
            format!(
                "failed to decode JSON (status {}): {e}; body={}",
                self.status,
                self.text()
            )
        })
    }

    pub fn value(&self) -> Value {
        self.json::<Value>().unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn header_values(&self, name: &str) -> Vec<String> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect()
    }

    pub fn etag(&self) -> Option<String> {
        self.header("etag").map(ToOwned::to_owned)
    }

    pub fn problem(&self) -> Value {
        self.value()
    }

    #[track_caller]
    pub fn assert_status(&self, expected: StatusCode) -> &Self {
        assert_eq!(
            self.status,
            expected,
            "expected HTTP {expected}, got {}; body={}",
            self.status,
            self.text()
        );
        self
    }

    #[track_caller]
    pub fn assert_problem(&self, expected: StatusCode, expected_type_substr: &str) -> Value {
        self.assert_status(expected);
        let ct = self.header("content-type").unwrap_or_default();
        assert!(
            ct.contains("application/problem+json"),
            "expected application/problem+json content-type, got `{ct}`"
        );
        let val = self.problem();
        let ty = val.get("type").and_then(Value::as_str).unwrap_or_default();
        assert!(
            ty.contains(expected_type_substr),
            "expected problem type containing `{expected_type_substr}`, got `{ty}` (body={val})"
        );
        val
    }
}

/// Cloneable async HTTP client with manual `shunt_console_session` cookie jar and Bearer token support.
#[derive(Clone)]
pub struct ConsoleClient {
    http: reqwest::Client,
    base_url: String,
    cookies: Arc<RwLock<BTreeMap<String, String>>>,
    last_set_cookies: Arc<RwLock<Vec<String>>>,
    bearer: Arc<RwLock<Option<String>>>,
}

impl ConsoleClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client build");
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            cookies: Arc::new(RwLock::new(BTreeMap::new())),
            last_set_cookies: Arc::new(RwLock::new(Vec::new())),
            bearer: Arc::new(RwLock::new(None)),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn with_bearer(&self, token: impl Into<String>) -> Self {
        Self {
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            cookies: Arc::new(RwLock::new(BTreeMap::new())),
            last_set_cookies: Arc::new(RwLock::new(Vec::new())),
            bearer: Arc::new(RwLock::new(Some(token.into()))),
        }
    }

    pub fn without_auth(&self) -> Self {
        Self {
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            cookies: Arc::new(RwLock::new(BTreeMap::new())),
            last_set_cookies: Arc::new(RwLock::new(Vec::new())),
            bearer: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_bearer(&self, token: Option<String>) {
        *self.bearer.write().expect("bearer lock poisoned") = token;
    }

    pub fn session_cookie(&self) -> Option<String> {
        self.cookies
            .read()
            .expect("cookies lock poisoned")
            .get("shunt_console_session")
            .cloned()
    }

    pub fn set_session_cookie(&self, token: Option<String>) {
        let mut jar = self.cookies.write().expect("cookies lock poisoned");
        match token {
            Some(v) => {
                jar.insert("shunt_console_session".to_owned(), v);
            }
            None => {
                jar.remove("shunt_console_session");
            }
        }
    }

    pub fn last_set_cookie_headers(&self) -> Vec<String> {
        self.last_set_cookies
            .read()
            .expect("last_set_cookies lock poisoned")
            .clone()
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<(String, Bytes)>,
    ) -> Result<ApiResponse, String> {
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path.to_owned()
        } else if path.starts_with('/') {
            format!("{}{}", self.base_url, path)
        } else {
            format!("{}/{}", self.base_url, path)
        };

        let mut req = self.http.request(method, &url);
        let mut has_explicit_auth = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("authorization") {
                has_explicit_auth = true;
            }
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| format!("invalid header name `{k}`: {e}"))?;
            let val =
                HeaderValue::from_str(v).map_err(|e| format!("invalid header value `{v}`: {e}"))?;
            req = req.header(name, val);
        }

        if !has_explicit_auth {
            let bearer = self.bearer.read().expect("bearer lock poisoned").clone();
            if let Some(tok) = bearer {
                req = req.header("authorization", format!("Bearer {tok}"));
            } else {
                let jar = self.cookies.read().expect("cookies lock poisoned");
                if !jar.is_empty() {
                    let cookie_hdr = jar
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    req = req.header("cookie", cookie_hdr);
                }
            }
        }

        if let Some((ct, bytes)) = body {
            req = req.header("content-type", ct).body(bytes);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("HTTP request to `{url}` failed: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();

        let set_cookies: Vec<String> = headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect();
        if !set_cookies.is_empty() {
            *self
                .last_set_cookies
                .write()
                .expect("last_set_cookies lock poisoned") = set_cookies.clone();
            let mut jar = self.cookies.write().expect("cookies lock poisoned");
            for raw in set_cookies {
                apply_set_cookie(&mut jar, &raw);
            }
        }

        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading response body from `{url}`: {e}"))?;

        Ok(ApiResponse {
            status,
            headers,
            body,
        })
    }

    pub async fn get(&self, path: &str) -> Result<ApiResponse, String> {
        self.request(Method::GET, path, &[], None).await
    }

    pub async fn get_with_headers(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<ApiResponse, String> {
        self.request(Method::GET, path, headers, None).await
    }

    pub async fn post_json<T: Serialize>(
        &self,
        path: &str,
        payload: &T,
    ) -> Result<ApiResponse, String> {
        let bytes = Bytes::from(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
        self.request(
            Method::POST,
            path,
            &[],
            Some(("application/json".to_owned(), bytes)),
        )
        .await
    }

    pub async fn post_empty(&self, path: &str) -> Result<ApiResponse, String> {
        self.request(Method::POST, path, &[], None).await
    }

    pub async fn put_json<T: Serialize>(
        &self,
        path: &str,
        payload: &T,
    ) -> Result<ApiResponse, String> {
        let bytes = Bytes::from(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
        self.request(
            Method::PUT,
            path,
            &[],
            Some(("application/json".to_owned(), bytes)),
        )
        .await
    }

    pub async fn put_json_if_match<T: Serialize>(
        &self,
        path: &str,
        etag: &str,
        payload: &T,
    ) -> Result<ApiResponse, String> {
        let bytes = Bytes::from(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
        self.request(
            Method::PUT,
            path,
            &[("if-match", etag)],
            Some(("application/json".to_owned(), bytes)),
        )
        .await
    }

    pub async fn patch_json<T: Serialize>(
        &self,
        path: &str,
        payload: &T,
    ) -> Result<ApiResponse, String> {
        let bytes = Bytes::from(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
        self.request(
            Method::PATCH,
            path,
            &[],
            Some(("application/json".to_owned(), bytes)),
        )
        .await
    }

    pub async fn delete(&self, path: &str) -> Result<ApiResponse, String> {
        self.request(Method::DELETE, path, &[], None).await
    }

    pub async fn delete_if_match(&self, path: &str, etag: &str) -> Result<ApiResponse, String> {
        self.request(Method::DELETE, path, &[("if-match", etag)], None)
            .await
    }

    pub async fn post_raw(
        &self,
        path: &str,
        content_type: &str,
        body: impl Into<Bytes>,
    ) -> Result<ApiResponse, String> {
        self.request(
            Method::POST,
            path,
            &[],
            Some((content_type.to_owned(), body.into())),
        )
        .await
    }

    pub async fn sse(
        &self,
        path: &str,
        extra_headers: &[(&str, &str)],
        last_event_id: Option<&str>,
    ) -> Result<SseStream, String> {
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path.to_owned()
        } else if path.starts_with('/') {
            format!("{}{}", self.base_url, path)
        } else {
            format!("{}/{}", self.base_url, path)
        };

        // Dedicated non-timeout client for long-lived SSE streams.
        let sse_http = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .expect("reqwest sse client build");
        let mut req = sse_http.get(&url).header("accept", "text/event-stream");
        let mut has_explicit_auth = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("authorization") {
                has_explicit_auth = true;
            }
            req = req.header(*k, *v);
        }
        if !has_explicit_auth {
            let bearer = self.bearer.read().expect("bearer lock poisoned").clone();
            if let Some(tok) = bearer {
                req = req.header("authorization", format!("Bearer {tok}"));
            } else {
                let jar = self.cookies.read().expect("cookies lock poisoned");
                if !jar.is_empty() {
                    let cookie_hdr = jar
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    req = req.header("cookie", cookie_hdr);
                }
            }
        }
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("SSE connect to `{url}` failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("SSE `{url}` returned HTTP {status}: {body}"));
        }

        Ok(SseStream::new(Box::pin(resp.bytes_stream())))
    }
}

fn apply_set_cookie(jar: &mut BTreeMap<String, String>, raw: &str) {
    let first = raw.split(';').next().unwrap_or("").trim();
    let Some((name, val)) = first.split_once('=') else {
        return;
    };
    let name = name.trim();
    let val = val.trim();
    let clears = raw.to_ascii_lowercase().contains("max-age=0") || val.is_empty();
    if clears {
        jar.remove(name);
    } else {
        jar.insert(name.to_owned(), val.to_owned());
    }
}

/// Parsed SSE frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
}

type ByteBoxStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

pub struct SseStream {
    stream: ByteBoxStream,
    buf: String,
    cur_event: Option<String>,
    cur_id: Option<String>,
    cur_data: Vec<String>,
    pending: std::collections::VecDeque<SseEvent>,
}

impl SseStream {
    fn new(stream: ByteBoxStream) -> Self {
        Self {
            stream,
            buf: String::new(),
            cur_event: None,
            cur_id: None,
            cur_data: Vec::new(),
            pending: std::collections::VecDeque::new(),
        }
    }

    fn drain_frames(&mut self) {
        while let Some(pos) = self.buf.find('\n') {
            let mut line = self.buf[..pos].to_owned();
            self.buf.drain(..=pos);
            if line.ends_with('\r') {
                line.pop();
            }
            if line.is_empty() {
                if !self.cur_data.is_empty() || self.cur_event.is_some() {
                    self.pending.push_back(SseEvent {
                        event: self.cur_event.take(),
                        id: self.cur_id.take(),
                        data: self.cur_data.join("\n"),
                    });
                    self.cur_data.clear();
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, val) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line.as_str(), ""),
            };
            match field {
                "event" => self.cur_event = Some(val.to_owned()),
                "id" => self.cur_id = Some(val.to_owned()),
                "data" => self.cur_data.push(val.to_owned()),
                _ => {}
            }
        }
    }

    pub async fn next_event(&mut self, timeout: Duration) -> Option<SseEvent> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(ev) = self.pending.pop_front() {
                return Some(ev);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match tokio::time::timeout(remaining, self.stream.next()).await {
                Ok(Some(Ok(chunk))) => {
                    self.buf.push_str(&String::from_utf8_lossy(&chunk));
                    self.drain_frames();
                }
                Ok(Some(Err(_))) | Ok(None) | Err(_) => return None,
            }
        }
    }

    pub async fn wait_for<F>(&mut self, timeout: Duration, mut pred: F) -> Result<SseEvent, String>
    where
        F: FnMut(&SseEvent) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "timed out waiting for SSE event after {:?}; seen={seen:?}",
                    timeout
                ));
            }
            match self.next_event(remaining).await {
                Some(ev) => {
                    if pred(&ev) {
                        return Ok(ev);
                    }
                    seen.push(ev);
                }
                None => {
                    return Err(format!(
                        "SSE stream ended or timed out waiting for event; seen={seen:?}"
                    ));
                }
            }
        }
    }
}

/// Input span descriptor for `OtlpTraceBuilder`.
#[derive(Debug, Clone)]
pub struct OtlpSpanInput {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: u32,
    pub start_ns: u64,
    pub end_ns: u64,
    pub status_code: u32,
    pub status_message: Option<String>,
    pub attributes: Vec<(String, Value)>,
}

/// Fluent builder producing OTLP/HTTP JSON `ExportTraceServiceRequest` payloads.
pub struct OtlpTraceBuilder {
    resource_attrs: Vec<(String, Value)>,
    scope_name: String,
    scope_version: String,
    spans: Vec<OtlpSpanInput>,
}

impl OtlpTraceBuilder {
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            resource_attrs: vec![(
                "service.name".to_owned(),
                Value::String(service_name.into()),
            )],
            scope_name: "shunt-e2e".to_owned(),
            scope_version: "0.1.0".to_owned(),
            spans: Vec::new(),
        }
    }

    pub fn resource_attr(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.resource_attrs.push((key.into(), value.into()));
        self
    }

    pub fn add_span(mut self, span: OtlpSpanInput) -> Self {
        self.spans.push(span);
        self
    }

    pub fn random_trace_id() -> String {
        Uuid::new_v4().simple().to_string()
    }

    pub fn random_span_id() -> String {
        Uuid::new_v4().simple().to_string()[..16].to_owned()
    }

    pub fn build(&self) -> Value {
        let res_attrs: Vec<Value> = self
            .resource_attrs
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": encode_any_value(v) }))
            .collect();
        let spans_json: Vec<Value> = self
            .spans
            .iter()
            .map(|s| {
                let attrs: Vec<Value> = s
                    .attributes
                    .iter()
                    .map(|(k, v)| json!({ "key": k, "value": encode_any_value(v) }))
                    .collect();
                let mut obj = json!({
                    "traceId": s.trace_id,
                    "spanId": s.span_id,
                    "flags": 1,
                    "name": s.name,
                    "kind": s.kind,
                    "startTimeUnixNano": s.start_ns.to_string(),
                    "endTimeUnixNano": s.end_ns.to_string(),
                    "attributes": attrs,
                    "status": {
                        "code": s.status_code,
                    }
                });
                if let Some(ref parent) = s.parent_span_id {
                    obj["parentSpanId"] = Value::String(parent.clone());
                }
                if let Some(ref msg) = s.status_message {
                    obj["status"]["message"] = Value::String(msg.clone());
                }
                obj
            })
            .collect();

        json!({
            "resourceSpans": [
                {
                    "resource": { "attributes": res_attrs },
                    "scopeSpans": [
                        {
                            "scope": { "name": self.scope_name, "version": self.scope_version },
                            "spans": spans_json,
                        }
                    ]
                }
            ]
        })
    }
}

fn encode_any_value(v: &Value) -> Value {
    match v {
        Value::String(s) => json!({ "stringValue": s }),
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({ "intValue": i.to_string() })
            } else {
                json!({ "doubleValue": n.as_f64().unwrap_or(0.0) })
            }
        }
        other => json!({ "stringValue": other.to_string() }),
    }
}

/// JSON-RPC 2.0 client for MCP gateway and mock endpoints.
#[derive(Clone)]
pub struct McpClient {
    http: reqwest::Client,
    endpoint_url: String,
    default_headers: Vec<(String, String)>,
    session_id: Option<String>,
    next_id: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Debug, Clone)]
pub struct McpRpcResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub json: Value,
}

impl McpRpcResponse {
    pub fn is_ok(&self) -> bool {
        self.json.get("result").is_some() && self.json.get("error").is_none()
    }

    pub fn result(&self) -> Option<&Value> {
        self.json.get("result")
    }

    pub fn error_code(&self) -> Option<i64> {
        self.json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64)
    }

    pub fn error_message(&self) -> Option<&str> {
        self.json
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
    }

    pub fn error_data(&self) -> Option<&Value> {
        self.json.get("error").and_then(|e| e.get("data"))
    }
}

impl McpClient {
    pub fn new(endpoint_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .expect("mcp reqwest client");
        Self {
            http,
            endpoint_url: endpoint_url.into(),
            default_headers: Vec::new(),
            session_id: None,
            next_id: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    pub fn with_bearer(mut self, token: impl Into<String>) -> Self {
        self.default_headers.push((
            "authorization".to_owned(),
            format!("Bearer {}", token.into()),
        ));
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.default_headers.push((name.into(), value.into()));
        self
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn set_session_id(&mut self, sid: Option<String>) {
        self.session_id = sid;
    }

    pub async fn raw(
        &mut self,
        body: &Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<McpRpcResponse, String> {
        let mut req = self
            .http
            .post(&self.endpoint_url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        for (k, v) in &self.default_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(ref sid) = self.session_id {
            req = req.header("mcp-session-id", sid.as_str());
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }

        let resp = req
            .json(body)
            .send()
            .await
            .map_err(|e| format!("MCP request failed: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            self.session_id = Some(sid.to_owned());
        }
        let text = resp.text().await.map_err(|e| e.to_string())?;
        let json = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }))
        };

        Ok(McpRpcResponse {
            status,
            headers,
            json,
        })
    }

    fn alloc_id(&self) -> u64 {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn initialize(&mut self) -> Result<McpRpcResponse, String> {
        let id = self.alloc_id();
        self.raw(
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "shunt-e2e", "version": "0.1.0" }
                }
            }),
            &[],
        )
        .await
    }

    pub async fn tools_list(&mut self) -> Result<McpRpcResponse, String> {
        let id = self.alloc_id();
        self.raw(
            &json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {} }),
            &[],
        )
        .await
    }

    pub async fn resources_list(&mut self) -> Result<McpRpcResponse, String> {
        let id = self.alloc_id();
        self.raw(
            &json!({ "jsonrpc": "2.0", "id": id, "method": "resources/list", "params": {} }),
            &[],
        )
        .await
    }

    pub async fn prompts_list(&mut self) -> Result<McpRpcResponse, String> {
        let id = self.alloc_id();
        self.raw(
            &json!({ "jsonrpc": "2.0", "id": id, "method": "prompts/list", "params": {} }),
            &[],
        )
        .await
    }

    pub async fn tools_call(&mut self, tool: &str, args: Value) -> Result<McpRpcResponse, String> {
        self.tools_call_with_headers(tool, args, &[]).await
    }

    pub async fn tools_call_with_headers(
        &mut self,
        tool: &str,
        args: Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<McpRpcResponse, String> {
        let id = self.alloc_id();
        self.raw(
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
            extra_headers,
        )
        .await
    }
}
