//! The ways architecture B can be attached, and what it must refuse.
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    Router,
    body::Body,
    routing::{get_service, post_service},
};
use conformance::agent::{DemoAgent, channel};
use demo_proto::{
    FILE_DESCRIPTOR_SET,
    v1::{GetAgentRequest, agent_service_client::AgentServiceClient},
};
use http::{HeaderName, Request, StatusCode};
use serde_json::{Value, json};
use tower::{
    Layer, ServiceBuilder, ServiceExt, limit::ConcurrencyLimitLayer, timeout::TimeoutLayer,
};
use transcode_layer::{GatewayOptions, Transcoder};

fn transcoder() -> Transcoder {
    Transcoder::new(FILE_DESCRIPTOR_SET).unwrap()
}

async fn send(app: Router, method: &str, uri: &str, body: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn full_gateway() -> Router {
    Router::new().fallback_service(transcoder().layer().unwrap().layer(channel().await))
}

/// The shape asked for: one axum endpoint, attached through ServiceBuilder, on a custom path,
/// with ordinary tower middleware on both the HTTP and the gRPC side.
#[tokio::test]
async fn single_endpoints_via_service_builder() {
    let channel = channel().await;
    let get = ServiceBuilder::new()
        .layer(ConcurrencyLimitLayer::new(64))
        .layer(
            transcoder()
                .method("demo.v1.AgentService/GetAgent")
                .unwrap(),
        )
        .layer(TimeoutLayer::new(std::time::Duration::from_secs(2)))
        .service(channel.clone());
    let create = transcoder()
        .method_with_body("demo.v1.AgentService/CreateTask", "task")
        .unwrap();
    let ping = transcoder().method("demo.v1.AgentService/Ping").unwrap();
    let app = Router::new()
        .route(
            "/custom/{agent_id}",
            get_service(get).post_service(create.layer(channel.clone())),
        )
        .route("/ping", post_service(ping.layer(channel)));
    let app = Router::new().nest("/api", app);

    let (status, body) = send(app.clone(), "GET", "/api/custom/a%2F1?view=VIEW_FULL", "").await;
    assert_eq!((status, &body["agentId"]), (StatusCode::OK, &json!("a/1")));
    let (status, body) = send(app.clone(), "POST", "/api/custom/a1", r#"{"title":"x"}"#).await;
    assert_eq!(
        (status, &body["taskId"]),
        (StatusCode::OK, &json!("a1/new"))
    );
    let (status, body) = send(app, "POST", "/api/ping", r#"{"message":"hi"}"#).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"message": "hi"})));
}

/// No network hop: the generated tonic server is itself the wrapped endpoint.
#[tokio::test]
async fn wraps_an_in_process_tonic_server() {
    let app = Router::new()
        .fallback_service(transcoder().layer().unwrap().layer(DemoAgent.into_server()));
    let (status, body) = send(app.clone(), "GET", "/v1/agents/a1", "").await;
    assert_eq!((status, &body["agentId"]), (StatusCode::OK, &json!("a1")));
    let (status, _) = send(app, "GET", "/v1/agents/missing", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// One port, both protocols, over a real socket with a real tonic client.
#[tokio::test]
async fn native_grpc_is_opt_in() {
    for allowed in [true, false] {
        let layer = transcoder().native_grpc(allowed).layer().unwrap();
        let app = Router::new().fallback_service(layer.layer(channel().await));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (status, _) = send(app.clone(), "GET", "/v1/agents/a1", "").await;
        assert_eq!(status, StatusCode::OK, "JSON works either way");
        tokio::spawn(async move { axum::serve(listener, app).await });

        let mut client = AgentServiceClient::connect(url).await.unwrap();
        let mut get = async |id: &str| {
            client
                .get_agent(GetAgentRequest {
                    agent_id: id.into(),
                    ..Default::default()
                })
                .await
        };
        if allowed {
            assert_eq!(get("a1").await.unwrap().into_inner().agent_id, "a1");
            assert_eq!(
                get("missing").await.unwrap_err().code(),
                tonic::Code::NotFound
            );
        } else {
            assert!(get("a1").await.is_err());
        }
    }
}

#[tokio::test]
async fn unannotated_rpcs_stay_private_by_default() {
    let (status, _) = send(
        full_gateway().await,
        "POST",
        "/demo.v1.AgentService/Ping",
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wrong_verb_is_405_and_head_works() {
    let app = full_gateway().await;
    let (status, _) = send(app.clone(), "DELETE", "/v1/agents/a1", "").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        send(app, "HEAD", "/v1/agents/a1", "").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn body_field_cannot_set_sibling_fields() {
    let body = r#"{"title":"x"},"dryRun":true,"agentId":"evil""#;
    let (status, _) = send(full_gateway().await, "POST", "/v1/agents/a1/tasks", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn hostile_nesting_is_rejected() {
    let deep = "a.".repeat(20_000);
    let uri = format!("/v1/agents/a1?{deep}a=1");
    assert_eq!(
        send(full_gateway().await, "GET", &uri, "").await.0,
        StatusCode::BAD_REQUEST
    );
    let body = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let (status, _) = send(full_gateway().await, "POST", "/v1/tasks:run", &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn mistakes_fail_at_startup() {
    assert!(transcoder().method("demo.v1.AgentService/Nope").is_err());
    assert!(
        transcoder()
            .method_with_body("demo.v1.AgentService/CreateTask", "nope")
            .is_err()
    );
    assert!(Transcoder::new(b"garbage").is_err());
}

/// Descriptors for a service `t.S` with the given RPCs, all taking and returning `M`.
fn descriptors(rpcs: &str) -> Vec<u8> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mounting-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let proto = format!(
        r#"syntax = "proto3"; package t; import "google/api/annotations.proto";
        message Inner {{ string x = 1; }}
        message M {{ string id = 1; repeated string items = 2; Inner inner = 3; }}
        service S {{ {rpcs} }}"#
    );
    std::fs::write(dir.join("t.proto"), proto).unwrap();
    let google = concat!(env!("CARGO_MANIFEST_DIR"), "/../demo-proto/proto");
    let mut compiler = protox::Compiler::new([dir.as_path(), google.as_ref()]).unwrap();
    compiler.include_imports(true).open_file("t.proto").unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    compiler.encode_file_descriptor_set()
}

fn rpc(name: &str, rule: &str) -> String {
    format!("rpc {name}(M) returns (M) {{ option (google.api.http) = {{ {rule} }}; }}")
}

/// Stands in for the agent: replies with the request plus one more `items` entry, which describes
/// the call.
fn echo_agent(
    transcoder: Transcoder,
    describe: fn(&Request<tonic::body::Body>) -> String,
) -> Router {
    let agent = tower::service_fn(move |request: Request<tonic::body::Body>| async move {
        let item = describe(&request);
        let body = axum::body::Body::new(request.into_body());
        let mut frame = axum::body::to_bytes(body, usize::MAX)
            .await
            .unwrap()
            .to_vec();
        frame.extend([0x12, item.len() as u8]);
        frame.extend(item.bytes());
        let length = (frame.len() - 5) as u32;
        frame[1..5].copy_from_slice(&length.to_be_bytes());
        let response = http::Response::builder()
            .header("content-type", "application/grpc")
            .header("grpc-status", "0")
            .body(Body::from(frame));
        Ok::<_, std::convert::Infallible>(response.unwrap())
    });
    Router::new().fallback_service(transcoder.layer().unwrap().layer(agent))
}

fn rpc_path(request: &Request<tonic::body::Body>) -> String {
    request.uri().path().to_owned()
}

/// axum's own router answers 405 for `GET /things/search` here, because the static path shadows
/// the parameter for every verb. The layer's table must not.
#[tokio::test]
async fn overlapping_templates_route_by_verb() {
    let rpcs = [
        rpc("Get", r#"get: "/things/{id}""#),
        rpc("Search", r#"post: "/things/search" body: "*""#),
        rpc(
            "Named",
            r#"get: "/{id=shelves/*/books/*}:read" response_body: "items""#,
        ),
    ];
    let transcoder = Transcoder::new(&descriptors(&rpcs.concat())).unwrap();
    let app = echo_agent(transcoder, rpc_path);

    let (_, body) = send(app.clone(), "GET", "/things/search", "").await;
    assert_eq!(body, json!({"id": "search", "items": ["/t.S/Get"]}));
    let (_, body) = send(app.clone(), "POST", "/things/search", "{}").await;
    assert_eq!(body, json!({"items": ["/t.S/Search"]}));
    let (_, body) = send(app, "GET", "/shelves/1/books/2:read", "").await;
    assert_eq!(body, json!(["/t.S/Named"]));
}

#[tokio::test]
async fn path_wins_over_body() {
    let rpcs = rpc("Put", r#"put: "/things/{id}" body: "*""#);
    let app = echo_agent(Transcoder::new(&descriptors(&rpcs)).unwrap(), rpc_path);
    let (_, body) = send(app, "PUT", "/things/good", r#"{"id":"evil"}"#).await;
    assert_eq!(body["id"], "good");
}

#[test]
fn bad_routes_fail_at_startup() {
    let build = |rpcs: &[String]| {
        let built = Transcoder::new(&descriptors(&rpcs.concat()))
            .unwrap()
            .layer();
        built.map(|_| ()).map_err(|e| e.to_string())
    };
    let taken = build(&[
        rpc("One", r#"get: "/x/{id}""#),
        rpc("Two", r#"get: "/x/{inner.x}""#),
    ]);
    assert_eq!(
        taken,
        Err("t.S.Two: GET /x/{inner.x} is already bound to t.S.One".into())
    );
    let verbs = [
        rpc("One", r#"get: "/x/{id}""#),
        rpc("Two", r#"put: "/x/{id}""#),
    ];
    assert_eq!(build(&verbs), Ok(()));
    for path in ["/x/{nope}", "/x/{inner}", "/x/{items}", "/x/{id.x}"] {
        let error = build(&[rpc("One", &format!("get: \"{path}\""))]).unwrap_err();
        assert!(
            error.contains("not a single-value field"),
            "{path}: {error}"
        );
    }
}

#[tokio::test]
async fn options_are_applied() {
    let options = GatewayOptions::default()
        .forward_headers([HeaderName::from_static("x-tenant")])
        .max_body_bytes(20);
    let layer = transcoder().options(options).layer().unwrap();
    let app = Router::new().fallback_service(layer.layer(channel().await));
    let run = |body: &'static str| {
        let request = Request::post("/v1/tasks:run")
            .header("content-type", "application/json")
            .header("x-tenant", "t1")
            .header("authorization", "Bearer abc")
            .body(Body::from(body))
            .unwrap();
        app.clone().oneshot(request)
    };
    let response = run("{}").await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["seenMetadata"]["x-tenant"], "t1", "{body}");
    assert!(
        body["seenMetadata"].get("authorization").is_none(),
        "{body}"
    );
    let response = run(r#"{"taskId":"longer than 20"}"#).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Many servers apply `grpc-timeout` to a whole stream, which would cut long ones off.
#[tokio::test]
async fn grpc_timeout_is_only_sent_for_unary_calls() {
    let stream =
        r#"rpc Watch(M) returns (stream M) { option (google.api.http) = { get: "/watch" }; }"#;
    let rpcs = rpc("Get", r#"get: "/get""#) + stream;
    let options = GatewayOptions::default().timeout(std::time::Duration::from_secs(1));
    let transcoder = Transcoder::new(&descriptors(&rpcs))
        .unwrap()
        .options(options);
    let app = echo_agent(transcoder, |request| {
        request.headers().contains_key("grpc-timeout").to_string()
    });
    let (_, body) = send(app.clone(), "GET", "/get", "").await;
    assert_eq!(body, json!({"items": ["true"]}));
    let (_, body) = send(app, "GET", "/watch", "").await;
    assert_eq!(body, json!({"items": ["false"]}));
}

/// Only a lost connection becomes 503, not every error an agent failed to classify.
#[tokio::test]
async fn unknown_from_the_agent_stays_500() {
    let agent = tower::service_fn(async |_: Request<tonic::body::Body>| {
        let response = tonic::Status::unknown("bug").into_http::<Body>();
        Ok::<_, std::convert::Infallible>(response)
    });
    let app = Router::new().fallback_service(transcoder().layer().unwrap().layer(agent));
    let (status, body) = send(app, "GET", "/v1/agents/a1", "").await;
    assert_eq!(
        (status, &body["status"]),
        (StatusCode::INTERNAL_SERVER_ERROR, &json!("UNKNOWN"))
    );
}

#[tokio::test]
async fn dropped_upstream_connection_is_503() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    let channel = tonic::transport::Endpoint::from_shared(url)
        .unwrap()
        .connect_lazy();
    let app = Router::new().fallback_service(transcoder().layer().unwrap().layer(channel));
    let (status, body) = send(app, "GET", "/v1/agents/a1", "").await;
    assert_eq!(
        (status, &body["status"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("UNAVAILABLE"))
    );
}
