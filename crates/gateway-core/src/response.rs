use axum::body::Body;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use tonic::{Code, Status};

/// Why a request never reached the agent.
#[derive(Debug)]
pub enum Rejection {
    BadRequest(String),
    BodyTooLarge,
    BodyTimeout,
    UnsupportedMediaType,
}

impl Rejection {
    pub fn bad_request(error: impl std::fmt::Display) -> Self {
        Self::BadRequest(error.to_string())
    }

    pub fn into_response(self) -> Response<Body> {
        let (http, code, message) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, Code::InvalidArgument, m),
            Self::BodyTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                Code::ResourceExhausted,
                "request body too large".into(),
            ),
            Self::BodyTimeout => (
                StatusCode::REQUEST_TIMEOUT,
                Code::DeadlineExceeded,
                "timed out reading the request body".into(),
            ),
            Self::UnsupportedMediaType => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Code::InvalidArgument,
                "expected content-type: application/json".into(),
            ),
        };
        json(http, error_json(code, &message).to_string().into())
    }
}

/// `200 OK` with an already serialized JSON body.
pub fn json_response(body: Vec<u8>) -> Response<Body> {
    json(StatusCode::OK, body.into())
}

/// Maps a gRPC failure to HTTP following `google.rpc.Code`.
pub fn status_response(status: &Status) -> Response<Body> {
    let body = error_json(status.code(), status.message()).to_string();
    json(http_status(status.code()), body.into())
}

fn json(status: StatusCode, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn error_json(code: Code, message: &str) -> serde_json::Value {
    serde_json::json!({ "code": code as i32, "status": code_name(code), "message": message })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamFormat {
    NdJson,
    Sse,
}

impl StreamFormat {
    /// SSE when the client asks for `text/event-stream`, otherwise newline-delimited JSON.
    pub fn negotiate(headers: &HeaderMap) -> Self {
        let sse = headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.contains("text/event-stream"));
        if sse { Self::Sse } else { Self::NdJson }
    }

    fn event(self, json: &[u8]) -> Bytes {
        match self {
            Self::NdJson => [json, b"\n"].concat().into(),
            Self::Sse => [b"data: ", json, b"\n\n"].concat().into(),
        }
    }

    fn error(self, status: &Status) -> Bytes {
        let error = serde_json::json!({ "error": error_json(status.code(), status.message()) });
        match self {
            Self::NdJson => format!("{error}\n").into(),
            Self::Sse => format!("event: error\ndata: {error}\n\n").into(),
        }
    }
}

/// Streams messages as they arrive. The HTTP status is already sent by the time a stream can
/// fail, so a late error becomes a final `{"error": ...}` event.
pub fn stream_response<S, T>(
    format: StreamFormat,
    messages: S,
    encode: impl Fn(&T) -> Result<Vec<u8>, Status> + Send + 'static,
) -> Response<Body>
where
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    let mut failed = false;
    let chunks = messages
        .map(move |item| item.and_then(|message| encode(&message)))
        .take_while(move |item| {
            let go = !failed;
            failed |= item.is_err();
            std::future::ready(go)
        })
        .map(move |item| {
            Ok::<_, std::convert::Infallible>(match item {
                Ok(json) => format.event(&json),
                Err(status) => format.error(&status),
            })
        });
    let mut response = Response::new(Body::from_stream(chunks));
    let content_type = match format {
        StreamFormat::NdJson => "application/x-ndjson",
        StreamFormat::Sse => "text/event-stream",
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

fn http_status(code: Code) -> StatusCode {
    match code {
        Code::Ok => StatusCode::OK,
        Code::InvalidArgument | Code::FailedPrecondition | Code::OutOfRange => {
            StatusCode::BAD_REQUEST
        }
        Code::Unauthenticated => StatusCode::UNAUTHORIZED,
        Code::PermissionDenied => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::AlreadyExists | Code::Aborted => StatusCode::CONFLICT,
        Code::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        Code::Cancelled => StatusCode::from_u16(499).expect("valid status"),
        Code::Unimplemented => StatusCode::NOT_IMPLEMENTED,
        Code::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        Code::DeadlineExceeded => StatusCode::GATEWAY_TIMEOUT,
        Code::Unknown | Code::Internal | Code::DataLoss => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn code_name(code: Code) -> &'static str {
    match code {
        Code::Ok => "OK",
        Code::Cancelled => "CANCELLED",
        Code::Unknown => "UNKNOWN",
        Code::InvalidArgument => "INVALID_ARGUMENT",
        Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        Code::NotFound => "NOT_FOUND",
        Code::AlreadyExists => "ALREADY_EXISTS",
        Code::PermissionDenied => "PERMISSION_DENIED",
        Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        Code::FailedPrecondition => "FAILED_PRECONDITION",
        Code::Aborted => "ABORTED",
        Code::OutOfRange => "OUT_OF_RANGE",
        Code::Unimplemented => "UNIMPLEMENTED",
        Code::Internal => "INTERNAL",
        Code::Unavailable => "UNAVAILABLE",
        Code::DataLoss => "DATA_LOSS",
        Code::Unauthenticated => "UNAUTHENTICATED",
    }
}
