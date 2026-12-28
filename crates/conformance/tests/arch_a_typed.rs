//! Architecture A: one line per endpoint, message types inferred from the client method.
use std::time::Duration;

use axum::{
    Router,
    routing::{get_service, post_service},
};
use demo_proto::v1::agent_service_client::AgentServiceClient as Client;
use gateway_core::{GatewayOptions, rules::BodyRule};
use typed_handler::{server_streaming, unary};

conformance::conformance_suite!(|channel| {
    let client = Client::new(channel);
    let options = GatewayOptions::default().timeout(Duration::from_secs(1));
    macro_rules! call {
        ($kind:ident, $method:ident) => {
            $kind(client.clone(), Client::$method).options(options.clone())
        };
    }
    Router::new()
        .route(
            "/v1/agents/{agent_id}",
            get_service(call!(unary, get_agent)),
        )
        .route(
            "/v1/agents/{agent_id}/tasks",
            get_service(call!(unary, list_tasks))
                .post_service(call!(unary, create_task).body(BodyRule::Field("task".into()))),
        )
        .route("/v1/tasks:run", post_service(call!(unary, run_task)))
        .route(
            "/v1/agents/{agent_id}/events",
            get_service(call!(server_streaming, stream_events)),
        )
        .route(
            "/demo.v1.AgentService/Ping",
            post_service(call!(unary, ping)),
        )
});
