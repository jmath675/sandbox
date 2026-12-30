//! Deployable HTTP to gRPC gateway.
//!
//! `AGENT_URL` is the gRPC service to call. `LISTEN` defaults to `0.0.0.0:8080`.
use std::{env, error::Error, time::Duration};

use axum::{Router, routing::get};
use tokio::{net::TcpListener, signal::unix};
use tonic::transport::Endpoint;
use tower::{ServiceBuilder, limit::GlobalConcurrencyLimitLayer};
use transcode_layer::{GatewayOptions, Transcoder};

// Parsed JSON can take 20 times its size in memory. With both limits the gateway peaked at 171 MB,
// so raise the memory limit in deploy/base/gateway.yaml along with either of them.
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CALLS: usize = 16;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let agent_url = env::var("AGENT_URL").map_err(|_| "AGENT_URL is not set")?;
    let listen = env::var("LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());

    // Lazy, so the gateway starts even when the agent is not up yet.
    let agent = Endpoint::from_shared(agent_url)?
        .connect_timeout(Duration::from_secs(2))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .connect_lazy();
    let transcoder = Transcoder::new(demo_proto::FILE_DESCRIPTOR_SET)?.options(
        GatewayOptions::default()
            .timeout(Duration::from_secs(10))
            .max_body_bytes(MAX_BODY_BYTES),
    );
    let api = ServiceBuilder::new()
        .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_CALLS))
        .layer(transcoder.layer()?)
        .service(agent);

    // The probe does not call the agent: an agent outage must not restart every gateway.
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .fallback_service(api);
    let listener = TcpListener::bind(&listen).await?;
    println!("gateway listening on {listen}");
    let mut terminate = unix::signal(unix::SignalKind::terminate())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            terminate.recv().await;
        })
        .await?;
    Ok(())
}
