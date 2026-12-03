use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use shunt_console_core::{
    AuditIngestEnvelope, ConsoleError, OtlpExportTraceRequest, TelemetryStore, TraceRecordDto,
};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, broadcast, mpsc};
use tracing::warn;

use crate::AppState;
use crate::auth::AuthNode;
use crate::problem::{ApiError, ProblemDetails};

pub const MAX_INGEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const WORKER_MICROBATCH_LIMIT: usize = 64;

#[derive(Debug, Clone)]
pub enum IngestJob {
    Traces {
        node_id: String,
        cluster_id: String,
        org_id: String,
        payload: OtlpExportTraceRequest,
    },
    Audit {
        node_id: String,
        cluster_id: String,
        org_id: String,
        payload: AuditIngestEnvelope,
    },
}

/// `POST /ingest/v1/traces` — Isolated non-blocking OTLP/HTTP JSON trace receiver.
pub async fn ingest_traces(
    State(state): State<AppState>,
    auth: AuthNode,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    if let Some(resp) = reject_non_json_content_type(&headers) {
        return Ok(resp);
    }
    if body.len() > MAX_INGEST_BODY_BYTES {
        return Err(ApiError(ConsoleError::PayloadTooLarge(format!(
            "ingest payload exceeds {} bytes",
            MAX_INGEST_BODY_BYTES
        ))));
    }

    let raw_val: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid OTLP ExportTraceServiceRequest JSON: {e}"
        )))
    })?;
    let Some(obj) = raw_val.as_object() else {
        return Err(ApiError(ConsoleError::BadRequest(
            "OTLP trace payload must be a JSON object".to_owned(),
        )));
    };
    if !obj.contains_key("resourceSpans") && !obj.contains_key("resource_spans") {
        return Err(ApiError(ConsoleError::BadRequest(
            "OTLP ExportTraceServiceRequest missing `resourceSpans` array".to_owned(),
        )));
    }
    let req: OtlpExportTraceRequest = serde_json::from_value(raw_val).map_err(|e| {
        ApiError(ConsoleError::BadRequest(format!(
            "invalid OTLP ExportTraceServiceRequest schema: {e}"
        )))
    })?;

    let span_count: usize = req
        .resource_spans
        .iter()
        .flat_map(|rs| rs.scope_spans.iter())
        .map(|ss| ss.spans.len())
        .sum();
    if span_count == 0 {
        return Ok((StatusCode::ACCEPTED, Json(json!({ "accepted": 0 }))).into_response());
    }

    let org_id = state
        .telemetry
        .resolve_cluster_org(&auth.cluster_id)
        .await?;
    match state.ingest_tx.try_send(IngestJob::Traces {
        node_id: auth.node_id,
        cluster_id: auth.cluster_id,
        org_id,
        payload: req,
    }) {
        Ok(()) => Ok((
            StatusCode::ACCEPTED,
            Json(json!({ "accepted": span_count })),
        )
            .into_response()),
        Err(TrySendError::Full(_)) => Err(ApiError(ConsoleError::TooManyRequests(
            "telemetry ingest queue saturated; retry later".to_owned(),
        ))),
        Err(TrySendError::Closed(_)) => Err(ApiError(ConsoleError::Internal(
            "telemetry ingest worker unavailable".to_owned(),
        ))),
    }
}

/// `POST /ingest/v1/audit` — Isolated non-blocking `ai-audit` & `mcp-telemetry` receiver.
pub async fn ingest_audit(
    State(state): State<AppState>,
    auth: AuthNode,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    if let Some(resp) = reject_non_json_content_type(&headers) {
        return Ok(resp);
    }
    if body.len() > MAX_INGEST_BODY_BYTES {
        return Err(ApiError(ConsoleError::PayloadTooLarge(format!(
            "ingest payload exceeds {} bytes",
            MAX_INGEST_BODY_BYTES
        ))));
    }

    let envelope = AuditIngestEnvelope::parse_json_bytes(&body)?;
    let count = envelope.len();
    if count == 0 {
        return Ok((StatusCode::ACCEPTED, Json(json!({ "accepted": 0 }))).into_response());
    }

    let org_id = state
        .telemetry
        .resolve_cluster_org(&auth.cluster_id)
        .await?;
    match state.ingest_tx.try_send(IngestJob::Audit {
        node_id: auth.node_id,
        cluster_id: auth.cluster_id,
        org_id,
        payload: envelope,
    }) {
        Ok(()) => Ok((StatusCode::ACCEPTED, Json(json!({ "accepted": count }))).into_response()),
        Err(TrySendError::Full(_)) => Err(ApiError(ConsoleError::TooManyRequests(
            "audit ingest queue saturated; retry later".to_owned(),
        ))),
        Err(TrySendError::Closed(_)) => Err(ApiError(ConsoleError::Internal(
            "audit ingest worker unavailable".to_owned(),
        ))),
    }
}

/// Spawns `workers` isolated background tasks draining `rx`, persisting via [`TelemetryStore`],
/// bridging AI usage to FinOps, and fanning out newly inserted traces to `trace_bus`.
pub fn spawn_ingest_worker_pool(
    workers: usize,
    rx: mpsc::Receiver<IngestJob>,
    telemetry: Arc<TelemetryStore>,
    trace_bus: broadcast::Sender<TraceRecordDto>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let worker_count = workers.max(1);
    let shared_rx = Arc::new(Mutex::new(rx));
    let mut handles = Vec::with_capacity(worker_count);

    for worker_idx in 0..worker_count {
        let rx_ref = Arc::clone(&shared_rx);
        let store = Arc::clone(&telemetry);
        let bus = trace_bus.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let mut batch = Vec::with_capacity(WORKER_MICROBATCH_LIMIT);
                {
                    let mut guard = rx_ref.lock().await;
                    let Some(first) = guard.recv().await else {
                        break;
                    };
                    batch.push(first);
                    while batch.len() < WORKER_MICROBATCH_LIMIT {
                        match guard.try_recv() {
                            Ok(next) => batch.push(next),
                            Err(_) => break,
                        }
                    }
                }

                for job in batch {
                    match job {
                        IngestJob::Traces {
                            node_id,
                            cluster_id,
                            org_id,
                            payload,
                        } => {
                            match store
                                .ingest_otlp_traces_batch(&cluster_id, &org_id, &node_id, payload)
                                .await
                            {
                                Ok(inserted) => {
                                    for dto in inserted {
                                        let _ = bus.send(dto);
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        worker = worker_idx,
                                        cluster_id = %cluster_id,
                                        error = %err,
                                        "telemetry trace ingest worker failed"
                                    );
                                }
                            }
                        }
                        IngestJob::Audit {
                            node_id,
                            cluster_id,
                            org_id,
                            payload,
                        } => {
                            if let Err(err) = store
                                .ingest_audit_events_batch(&cluster_id, &org_id, &node_id, payload)
                                .await
                            {
                                warn!(
                                    worker = worker_idx,
                                    cluster_id = %cluster_id,
                                    error = %err,
                                    "audit ingest worker failed"
                                );
                            }
                        }
                    }
                }
            }
        }));
    }

    handles
}

fn reject_non_json_content_type(headers: &HeaderMap) -> Option<Response> {
    let raw = headers.get(header::CONTENT_TYPE)?;
    let Ok(ct) = raw.to_str() else {
        return Some(problem_415("invalid Content-Type header"));
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() || mime == "application/json" || mime.ends_with("+json") {
        return None;
    }
    Some(problem_415(&format!(
        "unsupported Content-Type `{mime}`; expected application/json"
    )))
}

fn problem_415(detail: &str) -> Response {
    let body = ProblemDetails {
        problem_type: "https://shunt.dev/problems/unsupported-media-type".to_owned(),
        title: "Unsupported Media Type".to_owned(),
        status: StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16(),
        detail: detail.to_owned(),
        diagnostics: Vec::new(),
    };
    let json = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    (
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        [(
            header::CONTENT_TYPE,
            "application/problem+json; charset=utf-8",
        )],
        json,
    )
        .into_response()
}
