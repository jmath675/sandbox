//! Architecture C: routes generated from `google.api.http` annotations at build time.
use std::time::Duration;

use demo_proto::v1::agent_service_client::AgentServiceClient;
use gateway_core::GatewayOptions;

conformance::conformance_suite!(|channel| {
    let options = GatewayOptions::default().timeout(Duration::from_secs(1));
    generated_gateway::agent_service_router(AgentServiceClient::new(channel), options)
});
