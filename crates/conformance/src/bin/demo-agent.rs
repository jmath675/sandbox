use conformance::agent::DemoAgent;
use tokio::signal::unix;
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::var("LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:50051".into())
        .parse()?;
    let agent = DemoAgent.into_server();
    let (health, health_service) = tonic_health::server::health_reporter();
    health
        .set_serving::<demo_proto::v1::agent_service_server::AgentServiceServer<DemoAgent>>()
        .await;
    println!("demo agent listening on {addr}");
    let mut terminate = unix::signal(unix::SignalKind::terminate())?;
    Server::builder()
        .add_service(health_service)
        .add_service(agent)
        .serve_with_shutdown(addr, async move {
            terminate.recv().await;
        })
        .await?;
    Ok(())
}
