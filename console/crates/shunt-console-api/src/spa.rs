use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;
use shunt_console_core::ConsoleError;

use crate::problem::ApiError;

#[derive(Embed)]
#[folder = "../../web/dist/"]
struct WebAssets;

/// Serves the embedded React SPA with strict security headers and client-side routing fallback.
pub async fn serve_spa(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let candidate = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(file) = WebAssets::get(candidate) {
        let is_hashed_asset = candidate.starts_with("assets/");
        return build_asset_response(candidate, file.data.into_owned(), is_hashed_asset);
    }

    // SPA client-side route fallback (never hijack `/api`, `/cp`, `/ingest`, or `/api/*`, `/cp/*`, `/ingest/*` 404s).
    let decoded_path = percent_decode_utf8_lossy(raw_path);
    let first_seg = decoded_path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    let is_reserved = first_seg.eq_ignore_ascii_case("api")
        || first_seg.eq_ignore_ascii_case("cp")
        || first_seg.eq_ignore_ascii_case("ingest");
    if !is_reserved && let Some(index) = WebAssets::get("index.html") {
        return build_asset_response("index.html", index.data.into_owned(), false);
    }

    if is_reserved {
        return ApiError(ConsoleError::NotFound(format!(
            "endpoint `{}` not found",
            uri.path()
        )))
        .into_response();
    }

    (StatusCode::NOT_FOUND, "not found").into_response()
}

fn percent_decode_utf8_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_asset_response(path: &str, bytes: Vec<u8>, immutable: bool) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-store"
        }),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}
