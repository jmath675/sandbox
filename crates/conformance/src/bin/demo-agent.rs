use conformance::agent::DemoAgent;
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "127.0.0.1:50051".parse()?;
    println!("demo agent listening on {addr}");
    Server::builder()
        .add_service(DemoAgent.into_server())
        .serve(addr)
        .await?;
    Ok(())
}
