use axum::body::Body;
use bytes::Bytes;
use http::{HeaderMap, header};

use crate::{GatewayOptions, Rejection};

/// Maximum depth of dotted query parameters (`a.b.c`). Recursive messages would otherwise let a
/// long URL build a tree deep enough to overflow the stack.
pub const MAX_FIELD_DEPTH: usize = 32;

/// Reads a JSON request body, enforcing the size limit, timeout and content type. An empty
/// body is returned as-is.
pub async fn read_json_body(
    headers: &HeaderMap,
    body: Body,
    options: &GatewayOptions,
) -> Result<Bytes, Rejection> {
    let limit = options.max_body_bytes;
    let declared = headers.get(header::CONTENT_LENGTH);
    let declared = declared.and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
    if declared.is_some_and(|length| length > limit) {
        return Err(Rejection::BodyTooLarge);
    }
    let read = axum::body::to_bytes(body, limit);
    let read = match options.timeout {
        Some(timeout) => tokio::time::timeout(timeout, read)
            .await
            .map_err(|_| Rejection::BodyTimeout)?,
        None => read.await,
    };
    let bytes = read.map_err(|error| {
        let source = std::error::Error::source(&error);
        if source.is_some_and(|s| s.is::<http_body_util::LengthLimitError>()) {
            Rejection::BodyTooLarge
        } else {
            Rejection::bad_request("failed to read request body")
        }
    })?;
    if !bytes.is_empty() && !is_json(headers) {
        return Err(Rejection::UnsupportedMediaType);
    }
    Ok(bytes)
}

fn is_json(headers: &HeaderMap) -> bool {
    let value = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let essence = value
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    let essence = essence.to_ascii_lowercase();
    essence == "application/json"
        || (essence.starts_with("application/") && essence.ends_with("+json"))
}
