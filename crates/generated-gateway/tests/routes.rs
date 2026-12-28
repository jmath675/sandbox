//! Checks the wiring without an agent: a request that reaches the RPC fails with 503.
use axum::{body::Body, http::Request};
use demo_proto::v1::agent_service_client::AgentServiceClient;
use gateway_core::GatewayOptions;
use tonic::transport::Endpoint;
use tower::ServiceExt;

#[tokio::test]
async fn routes_reach_the_upstream() {
    // Port 1 has no listener.
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let client = AgentServiceClient::new(channel);
    let app = generated_gateway::agent_service_router(client, GatewayOptions::default());
    for (method, uri, body, status) in [
        ("GET", "/v1/agents/a1?view=VIEW_FULL", "", 503),
        (
            "GET",
            "/v1/agents/a1/tasks?filter.state=TASK_STATE_DONE&tags=x",
            "",
            503,
        ),
        ("POST", "/v1/agents/a1/tasks", r#"{"title":"t"}"#, 503),
        ("POST", "/v1/tasks:run", r#"{"taskId":"t"}"#, 503),
        ("GET", "/v1/agents/a1/events", "", 503),
        ("POST", "/demo.v1.AgentService/Ping", "{}", 503),
        ("DELETE", "/v1/agents/a1", "", 405),
        ("GET", "/v1/nope", "", 404),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{method} {uri}");
    }
}
