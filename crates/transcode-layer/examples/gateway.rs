//! HTTP gateway on :3000 in front of the demo agent on :50051.
//!
//! cargo run -p conformance --bin demo-agent
//! cargo run -p transcode-layer --example gateway
use std::time::Duration;

use axum::{Router, routing::get_service};
use tonic::transport::Channel;
use tower::ServiceBuilder;
use transcode_layer::{GatewayOptions, Transcoder};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let agent = Channel::from_static("http://127.0.0.1:50051").connect_lazy();
    let transcoder = Transcoder::new(demo_proto::FILE_DESCRIPTOR_SET)?
        .options(GatewayOptions::default().timeout(Duration::from_secs(2)));

    // One endpoint on a custom path. Path parameters fill the fields of the same name.
    let get_agent = ServiceBuilder::new()
        .layer(transcoder.method("demo.v1.AgentService/GetAgent")?)
        .service(agent.clone());

    // Every RPC annotated with `google.api.http`, including ones added to the proto later.
    let annotated = ServiceBuilder::new()
        .layer(transcoder.layer()?)
        .service(agent);

    let app = Router::new()
        .route("/custom/{agent_id}", get_service(get_agent))
        .fallback_service(annotated);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
