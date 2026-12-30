//! The HTTP contract, one function per case. Use [`conformance_suite!`](crate::conformance_suite)
//! to turn them into individually named tests for a gateway.
//!
//! Success bodies are compared exactly (proto3 JSON, default-valued fields omitted). Error
//! messages produced by a gateway or transport are free-form; the rest of the envelope is not.
use axum::{Router, body::Body};
use http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tonic::transport::Channel;
use tower::ServiceExt;

const JSON: &str = "application/json";
const NDJSON: &str = "application/x-ndjson";
const SSE: &str = "text/event-stream";

/// Generates one `#[tokio::test]` per case. `make_app` is a `fn(Channel) -> Router` whose
/// gateway applies a 1 second upstream timeout. The calling crate needs `tokio` with
/// `macros` and `rt` as a (dev-)dependency.
#[macro_export]
macro_rules! conformance_suite {
    (@cases $make_app:expr; $($case:ident),+ $(,)?) => {
        $(
            #[::tokio::test]
            async fn $case() {
                let make_app: fn($crate::Channel) -> $crate::Router = $make_app;
                $crate::suite::$case(make_app($crate::agent::channel().await)).await;
            }
        )+
    };
    ($make_app:expr) => {
        #[::tokio::test]
        async fn agent_down() {
            $crate::suite::agent_down($make_app).await;
        }

        $crate::conformance_suite!(@cases $make_app;
            path_param,
            percent_decoded_path,
            query_enum_and_bool,
            nested_and_repeated_query,
            single_repeated_query,
            string_query_that_looks_numeric,
            body_field,
            body_star,
            path_wins_over_query,
            unknown_query,
            unknown_json_field,
            malformed_json,
            wrong_type,
            bad_enum_query,
            body_too_large,
            content_length_is_accepted,
            stalled_body,
            get_ignores_the_body,
            wrong_content_type,
            grpc_not_found,
            grpc_unavailable,
            grpc_unauthenticated,
            grpc_authorized,
            grpc_invalid_argument,
            metadata_allowlist,
            deadline,
            stream_ndjson,
            stream_sse,
            stream_mid_error,
            stream_mid_error_sse,
            unannotated_ping,
            concurrent,
        );
    };
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    /// Media type without parameters.
    fn content_type(&self) -> &str {
        let value = self.headers.get(header::CONTENT_TYPE);
        let value = value.and_then(|v| v.to_str().ok()).unwrap_or_default();
        value.split(';').next().unwrap_or_default().trim()
    }

    fn json(&self) -> Value {
        assert_eq!(self.content_type(), JSON, "body: {}", self.body);
        parse(&self.body)
    }
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid JSON ({e}): {text:?}"))
}

async fn send(app: Router, request: Request<Body>) -> Reply {
    let response = app.oneshot(request).await.expect("router is infallible");
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.expect("response body").to_bytes();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8(bytes.to_vec()).expect("utf-8 body"),
    }
}

fn request(method: Method, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(body).expect("valid request")
}

async fn get(app: Router, uri: &str, headers: &[(&str, &str)]) -> Reply {
    send(app, request(Method::GET, uri, headers, Body::empty())).await
}

async fn post(app: Router, uri: &str, content_type: &str, body: impl Into<Body>) -> Reply {
    let headers = [("content-type", content_type)];
    send(app, request(Method::POST, uri, &headers, body.into())).await
}

async fn post_json(app: Router, uri: &str, body: Value) -> Reply {
    post(app, uri, JSON, body.to_string()).await
}

#[track_caller]
fn assert_ok(reply: &Reply, expected: Value) {
    assert_eq!(reply.status, StatusCode::OK, "body: {}", reply.body);
    assert_eq!(reply.json(), expected);
}

#[track_caller]
fn assert_error(reply: &Reply, http: u16, code: i32, name: &str, message: &str) {
    assert_eq!(reply.status.as_u16(), http, "body: {}", reply.body);
    assert_eq!(
        reply.json(),
        json!({ "code": code, "status": name, "message": message })
    );
}

/// For errors whose message is up to the gateway or transport.
#[track_caller]
fn assert_error_any_message(reply: &Reply, http: u16, code: i32, name: &str) {
    assert_eq!(reply.status.as_u16(), http, "body: {}", reply.body);
    let body = reply.json();
    let message = body["message"].as_str().unwrap_or_default();
    assert!(!message.is_empty(), "no error message: {body}");
    assert_eq!(
        body,
        json!({ "code": code, "status": name, "message": message })
    );
}

#[track_caller]
fn assert_bad_request(reply: &Reply) {
    assert_error_any_message(reply, 400, 3, "INVALID_ARGUMENT");
}

/// Rewrites a `+00:00` offset to the equivalent `Z`.
fn utc(mut agent: Value) -> Value {
    if let Some(time) = agent.get("createdAt").and_then(Value::as_str)
        && let Some(head) = time.strip_suffix("+00:00")
    {
        agent["createdAt"] = format!("{head}Z").into();
    }
    agent
}

fn agent_json(id: &str, view: &str) -> Value {
    json!({
        "agentId": id,
        "displayName": view,
        "totalRuns": "9007199254740993",
        "createdAt": "2024-01-02T03:04:05Z",
    })
}

#[track_caller]
fn assert_agent(reply: &Reply, expected: Value) {
    assert_eq!(reply.status, StatusCode::OK, "body: {}", reply.body);
    assert_eq!(utc(reply.json()), expected);
}

#[track_caller]
fn assert_tasks(reply: &Reply, echo: Value) {
    assert_ok(
        reply,
        json!({ "tasks": [{ "taskId": "t1", "title": "first" }], "echo": echo }),
    );
}

pub async fn path_param(app: Router) {
    let reply = get(app, "/v1/agents/a1", &[]).await;
    assert_agent(&reply, agent_json("a1", "VIEW_UNSPECIFIED"));
}

pub async fn percent_decoded_path(app: Router) {
    let reply = get(app, "/v1/agents/a%2Fb%20c", &[]).await;
    assert_agent(&reply, agent_json("a/b c", "VIEW_UNSPECIFIED"));
}

pub async fn query_enum_and_bool(app: Router) {
    let mut expected = agent_json("a1", "VIEW_FULL");
    expected["labels"] = json!({ "env": "demo" });
    for name in ["include_labels", "includeLabels"] {
        let uri = format!("/v1/agents/a1?view=VIEW_FULL&{name}=true");
        let reply = get(app.clone(), &uri, &[]).await;
        assert_agent(&reply, expected.clone());
    }
}

pub async fn nested_and_repeated_query(app: Router) {
    let uri = "/v1/agents/a1/tasks?page_size=5&tags=x&tags=y\
               &filter.state=TASK_STATE_DONE&filter.min_priority=7";
    let reply = get(app, uri, &[]).await;
    assert_tasks(
        &reply,
        json!({
            "agentId": "a1",
            "pageSize": 5,
            "tags": ["x", "y"],
            "filter": { "state": "TASK_STATE_DONE", "minPriority": "7" },
        }),
    );
}

pub async fn single_repeated_query(app: Router) {
    let reply = get(app, "/v1/agents/a1/tasks?tags=x", &[]).await;
    assert_tasks(&reply, json!({ "agentId": "a1", "tags": ["x"] }));
}

pub async fn string_query_that_looks_numeric(app: Router) {
    let reply = get(app.clone(), "/v1/agents/123", &[]).await;
    assert_agent(&reply, agent_json("123", "VIEW_UNSPECIFIED"));
    let reply = get(app, "/v1/agents/123/tasks?tags=1&tags=true", &[]).await;
    assert_tasks(&reply, json!({ "agentId": "123", "tags": ["1", "true"] }));
}

pub async fn body_field(app: Router) {
    let task = json!({
        "title": "build",
        "priority": 3,
        "tags": ["a", "b"],
        "payload": "aGVsbG8=",
        "url": "https://example.com/x",
    });
    let reply = post_json(app, "/v1/agents/a1/tasks?dry_run=true", task.clone()).await;
    let mut expected = task;
    expected["taskId"] = "a1/new".into();
    expected["state"] = "TASK_STATE_PENDING".into();
    assert_ok(&reply, expected);
}

pub async fn body_star(app: Router) {
    let body = json!({ "taskId": "t9", "inlineTask": { "title": "x", "shard": "42" } });
    let reply = post_json(app, "/v1/tasks:run", body).await;
    assert_eq!(reply.status, StatusCode::OK, "body: {}", reply.body);
    let mut body = reply.json();
    // Contents depend on the gRPC client; `metadata_allowlist` covers what matters.
    let metadata = body.as_object_mut().and_then(|o| o.remove("seenMetadata"));
    assert!(metadata.is_none_or(|m| m.is_object()));
    assert_eq!(
        body,
        json!({ "task": {
            "taskId": "t9",
            "title": "x",
            "state": "TASK_STATE_DONE",
            "shard": "42",
        }})
    );
}

pub async fn path_wins_over_query(app: Router) {
    let reply = get(app, "/v1/agents/a1?agent_id=evil", &[]).await;
    assert_agent(&reply, agent_json("a1", "VIEW_UNSPECIFIED"));
}

pub async fn unknown_query(app: Router) {
    assert_bad_request(&get(app, "/v1/agents/a1?nope=1", &[]).await);
}

pub async fn unknown_json_field(app: Router) {
    let body = json!({ "title": "x", "nope": 1 });
    assert_bad_request(&post_json(app, "/v1/agents/a1/tasks", body).await);
}

pub async fn malformed_json(app: Router) {
    assert_bad_request(&post(app, "/v1/agents/a1/tasks", JSON, r#"{"title": "x""#).await);
}

pub async fn wrong_type(app: Router) {
    let body = json!({ "title": "x", "priority": "abc" });
    assert_bad_request(&post_json(app, "/v1/agents/a1/tasks", body).await);
}

pub async fn bad_enum_query(app: Router) {
    assert_bad_request(&get(app, "/v1/agents/a1?view=VIEW_NOPE", &[]).await);
}

pub async fn body_too_large(app: Router) {
    let body = json!({ "title": "x".repeat(2 * 1024 * 1024) });
    let reply = post_json(app, "/v1/agents/a1/tasks", body).await;
    assert_error_any_message(&reply, 413, 8, "RESOURCE_EXHAUSTED");
}

/// Real clients send this header; requests built in a test do not.
pub async fn content_length_is_accepted(app: Router) {
    let body = r#"{"message":"hi"}"#;
    let length = body.len().to_string();
    let headers = [("content-type", JSON), ("content-length", &length)];
    let uri = "/demo.v1.AgentService/Ping";
    let reply = send(app, request(Method::POST, uri, &headers, body.into())).await;
    assert_ok(&reply, json!({ "message": "hi" }));
}

pub async fn stalled_body(app: Router) {
    let body = Body::from_stream(futures_util::stream::pending::<Result<&[u8], std::io::Error>>());
    let reply = post(app, "/v1/agents/a1/tasks", JSON, body).await;
    assert_error_any_message(&reply, 408, 4, "DEADLINE_EXCEEDED");
}

pub async fn get_ignores_the_body(app: Router) {
    let headers = [("content-type", JSON)];
    let body = r#"{"view":"VIEW_FULL"}"#.into();
    let reply = send(app, request(Method::GET, "/v1/agents/a1", &headers, body)).await;
    assert_agent(&reply, agent_json("a1", "VIEW_UNSPECIFIED"));
}

pub async fn wrong_content_type(app: Router) {
    let reply = post(app, "/v1/agents/a1/tasks", "text/plain", r#"{"title":"x"}"#).await;
    assert_error_any_message(&reply, 415, 3, "INVALID_ARGUMENT");
}

pub async fn grpc_not_found(app: Router) {
    let reply = get(app, "/v1/agents/missing", &[]).await;
    assert_error(&reply, 404, 5, "NOT_FOUND", "agent missing not found");
}

pub async fn grpc_unavailable(app: Router) {
    let reply = get(app, "/v1/agents/weird", &[]).await;
    assert_error(&reply, 503, 14, "UNAVAILABLE", "try later");
}

pub async fn grpc_unauthenticated(app: Router) {
    let reply = get(app, "/v1/agents/secret", &[]).await;
    let message = "missing or invalid bearer token";
    assert_error(&reply, 401, 16, "UNAUTHENTICATED", message);
}

pub async fn grpc_authorized(app: Router) {
    let headers = [("authorization", "Bearer t0ken")];
    let reply = get(app, "/v1/agents/secret", &headers).await;
    assert_agent(&reply, agent_json("secret", "VIEW_UNSPECIFIED"));
}

pub async fn grpc_invalid_argument(app: Router) {
    let reply = post_json(app, "/v1/agents/a1/tasks", json!({ "title": "" })).await;
    assert_error(&reply, 400, 3, "INVALID_ARGUMENT", "title is required");
}

pub async fn metadata_allowlist(app: Router) {
    let headers = [
        ("content-type", JSON),
        ("authorization", "Bearer abc"),
        ("x-request-id", "req-1"),
        ("x-internal-admin", "true"),
    ];
    let body = Body::from(json!({ "taskId": "t1" }).to_string());
    let reply = send(app, request(Method::POST, "/v1/tasks:run", &headers, body)).await;
    assert_eq!(reply.status, StatusCode::OK, "body: {}", reply.body);
    let body = reply.json();
    let seen = &body["seenMetadata"];
    assert_eq!(seen["authorization"], "Bearer abc", "{body}");
    assert_eq!(seen["x-request-id"], "req-1", "{body}");
    assert!(seen.get("x-internal-admin").is_none(), "leaked: {body}");
}

/// Takes the factory, not an app, because it needs a channel with nothing behind it.
pub async fn agent_down(make_app: fn(Channel) -> Router) {
    let channel = Channel::from_static("http://127.0.0.1:1").connect_lazy();
    let reply = get(make_app(channel), "/v1/agents/a1", &[]).await;
    assert_error_any_message(&reply, 503, 14, "UNAVAILABLE");
}

pub async fn deadline(app: Router) {
    let reply = get(app, "/v1/agents/slow", &[]).await;
    assert_error_any_message(&reply, 504, 4, "DEADLINE_EXCEEDED");
}

fn event(seq: i32) -> Value {
    json!({ "seq": seq, "text": "a1" })
}

fn crash() -> Value {
    json!({ "error": { "code": 13, "status": "INTERNAL", "message": "agent crashed" } })
}

async fn stream(app: Router, query: &str, accept: Option<&str>, content_type: &str) -> String {
    let headers: Vec<_> = accept.map(|a| ("accept", a)).into_iter().collect();
    let reply = get(app, &format!("/v1/agents/a1/events?{query}"), &headers).await;
    assert_eq!(reply.status, StatusCode::OK, "body: {}", reply.body);
    assert_eq!(reply.content_type(), content_type, "body: {}", reply.body);
    reply.body
}

fn ndjson(body: &str) -> Vec<Value> {
    assert!(body.ends_with('\n'), "unterminated last line: {body:?}");
    body.lines().map(parse).collect()
}

/// `(event name, data)` pairs; comments (keep-alives) are ignored.
fn sse(body: &str) -> Vec<(Option<String>, Value)> {
    let body = body.replace("\r\n", "\n");
    assert!(body.ends_with("\n\n"), "unterminated last event: {body:?}");
    let field = |line: &str, name: &str| {
        let value = line.strip_prefix(name)?.strip_prefix(':')?;
        Some(value.strip_prefix(' ').unwrap_or(value).to_owned())
    };
    body.split("\n\n")
        .filter_map(|block| {
            let name = block.lines().find_map(|l| field(l, "event"));
            let data: Vec<_> = block.lines().filter_map(|l| field(l, "data")).collect();
            (!data.is_empty()).then(|| (name, parse(&data.join("\n"))))
        })
        .collect()
}

pub async fn stream_ndjson(app: Router) {
    let body = stream(app, "count=3", None, NDJSON).await;
    assert_eq!(ndjson(&body), [event(1), event(2), event(3)]);
}

pub async fn stream_sse(app: Router) {
    let body = stream(app, "count=3", Some(SSE), SSE).await;
    assert_eq!(sse(&body), [1, 2, 3].map(|n| (None, event(n))));
}

pub async fn stream_mid_error(app: Router) {
    let body = stream(app, "count=5&fail_after=2", None, NDJSON).await;
    assert_eq!(ndjson(&body), [event(1), event(2), crash()]);
}

pub async fn stream_mid_error_sse(app: Router) {
    let body = stream(app, "count=5&fail_after=2", Some(SSE), SSE).await;
    assert_eq!(
        sse(&body),
        [
            (None, event(1)),
            (None, event(2)),
            (Some("error".to_owned()), crash()),
        ]
    );
}

pub async fn unannotated_ping(app: Router) {
    let body = json!({ "message": "hi" });
    let reply = post_json(app, "/demo.v1.AgentService/Ping", body.clone()).await;
    assert_ok(&reply, body);
}

pub async fn concurrent(app: Router) {
    let mut calls = tokio::task::JoinSet::new();
    for i in 0..200 {
        let app = app.clone();
        calls.spawn(async move {
            let id = format!("agent-{i}");
            let reply = get(app, &format!("/v1/agents/{id}"), &[]).await;
            assert_agent(&reply, agent_json(&id, "VIEW_UNSPECIFIED"));
        });
    }
    while let Some(result) = calls.join_next().await {
        result.expect("concurrent request failed");
    }
}
