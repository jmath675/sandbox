//! Routers generated from the demo protos' `google.api.http` annotations; see `build.rs`.
//!
//! ```ignore
//! let client = AgentServiceClient::new(channel);
//! let app = generated_gateway::agent_service_router(client, GatewayOptions::default());
//! ```
include!(concat!(env!("OUT_DIR"), "/gateway.rs"));
