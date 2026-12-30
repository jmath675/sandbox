use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use demo_proto::v1::{GetAgentRequest, agent_service_client::AgentServiceClient};
use secure_proxy::{Config, Mode, Proxy, pki::DevCa};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const SERVER: &str = "spiffe://demo/server";
const CLIENT: &str = "spiffe://demo/client";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("secure-proxy-{}-{n}", std::process::id())))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(mode: Mode, dir: &Path, name: &str, upstream: SocketAddr, allow: &str) -> Config {
    Config {
        mode,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream,
        cert: dir.join(format!("{name}.pem")),
        key: dir.join(format!("{name}.key")),
        trust_bundle: dir.join("ca.pem"),
        allow: vec![allow.into()],
        max_connections: 64,
        reload_seconds: 1,
    }
}

async fn start(config: Config) -> SocketAddr {
    let proxy = Proxy::bind(config).await.unwrap();
    let address = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());
    address
}

/// An echo service that counts connections, to prove rejected peers never reach it.
async fn echo() -> (SocketAddr, &'static AtomicUsize) {
    let hits: &'static AtomicUsize = Box::leak(Box::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (address, hits)
}

async fn round_trip(address: SocketAddr) -> bool {
    let exchange = async {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(b"ping").await?;
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        Ok::<_, std::io::Error>(&reply == b"ping")
    };
    let result = tokio::time::timeout(Duration::from_secs(5), exchange).await;
    result.expect("must fail fast, not hang").unwrap_or(false)
}

/// Issues both identities from one CA.
fn pki() -> TempDir {
    let dir = TempDir::new();
    let ca = DevCa::new().unwrap();
    ca.issue(&dir.0, "server", &[SERVER]).unwrap();
    ca.issue(&dir.0, "client", &[CLIENT]).unwrap();
    dir
}

#[tokio::test]
async fn grpc_works_unmodified_through_both_proxies() {
    let dir = pki();
    let agent = conformance::agent::spawn_agent().await;
    let inbound = start(config(Mode::Inbound, &dir.0, "server", agent, CLIENT)).await;
    let outbound = start(config(Mode::Outbound, &dir.0, "client", inbound, SERVER)).await;
    let mut client = AgentServiceClient::connect(format!("http://{outbound}"))
        .await
        .unwrap();
    let request = GetAgentRequest {
        agent_id: "a1".into(),
        ..Default::default()
    };
    assert_eq!(
        client
            .get_agent(request)
            .await
            .unwrap()
            .into_inner()
            .agent_id,
        "a1"
    );
}

#[tokio::test]
async fn plaintext_and_unlisted_clients_never_reach_the_service() {
    let dir = pki();
    let (service, hits) = echo().await;
    let inbound = start(config(Mode::Inbound, &dir.0, "server", service, CLIENT)).await;
    assert!(!round_trip(inbound).await, "plaintext must be refused");

    // Valid certificate from the right CA, but not an identity on the list.
    let other = start(config(Mode::Outbound, &dir.0, "server", inbound, SERVER)).await;
    assert!(!round_trip(other).await);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let good = start(config(Mode::Outbound, &dir.0, "client", inbound, SERVER)).await;
    assert!(round_trip(good).await);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn same_id_from_another_ca_is_refused_in_both_directions() {
    let (dir, rogue) = (pki(), pki());
    let (service, hits) = echo().await;

    let mut client = config(Mode::Outbound, &rogue.0, "client", service, SERVER);
    client.trust_bundle = dir.0.join("ca.pem");
    client.upstream = start(config(Mode::Inbound, &dir.0, "server", service, CLIENT)).await;
    assert!(!round_trip(start(client).await).await, "rogue client");

    let mut server = config(Mode::Inbound, &rogue.0, "server", service, CLIENT);
    server.trust_bundle = dir.0.join("ca.pem");
    let server = start(server).await;
    let client = config(Mode::Outbound, &dir.0, "client", server, SERVER);
    assert!(!round_trip(start(client).await).await, "rogue server");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn client_refuses_a_server_with_the_wrong_identity() {
    let dir = pki();
    let (service, hits) = echo().await;
    let inbound = start(config(Mode::Inbound, &dir.0, "server", service, CLIENT)).await;
    let wrong = config(
        Mode::Outbound,
        &dir.0,
        "client",
        inbound,
        "spiffe://demo/billing",
    );
    assert!(!round_trip(start(wrong).await).await);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn certificate_with_two_ids_is_refused() {
    let dir = TempDir::new();
    let ca = DevCa::new().unwrap();
    ca.issue(&dir.0, "server", &[SERVER]).unwrap();
    ca.issue(&dir.0, "client", &[CLIENT, "spiffe://demo/admin"])
        .unwrap();
    let (service, hits) = echo().await;
    let inbound = start(config(Mode::Inbound, &dir.0, "server", service, CLIENT)).await;
    assert!(
        !round_trip(start(config(Mode::Outbound, &dir.0, "client", inbound, SERVER)).await).await
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

/// Replace the whole PKI on disk while running: new connections must follow it, and the
/// connection opened before must survive.
#[tokio::test]
async fn certificates_rotate_without_restart() {
    let dir = pki();
    let (service, _) = echo().await;
    let inbound = start(config(Mode::Inbound, &dir.0, "server", service, CLIENT)).await;
    let outbound = start(config(Mode::Outbound, &dir.0, "client", inbound, SERVER)).await;
    let mut old = TcpStream::connect(outbound).await.unwrap();
    old.write_all(b"one!").await.unwrap();
    let mut reply = [0; 4];
    old.read_exact(&mut reply).await.unwrap();

    // A client that never reloads keeps certificates from the first CA.
    let mut stale = config(Mode::Outbound, &dir.0, "client", inbound, SERVER);
    stale.reload_seconds = 3600;
    let stale = start(stale).await;
    assert!(round_trip(stale).await);

    let ca = DevCa::new().unwrap();
    ca.issue(&dir.0, "server", &[SERVER]).unwrap();
    ca.issue(&dir.0, "client", &[CLIENT]).unwrap();
    let rotated = async {
        while round_trip(stale).await || !round_trip(outbound).await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), rotated)
        .await
        .expect("never rotated");
    old.write_all(b"two!").await.unwrap();
    old.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"two!");
}

#[tokio::test]
async fn unsafe_configurations_do_not_start() {
    let dir = pki();
    let base = config(
        Mode::Inbound,
        &dir.0,
        "server",
        "127.0.0.1:1".parse().unwrap(),
        CLIENT,
    );
    let refused = async |change: fn(&mut Config)| {
        let mut config = base.clone();
        change(&mut config);
        Proxy::bind(config).await.is_err()
    };
    assert!(Proxy::bind(base.clone()).await.is_ok());
    assert!(refused(|c| c.allow.clear()).await);
    assert!(refused(|c| c.allow = vec!["*".into()]).await);
    assert!(refused(|c| c.upstream = "10.0.0.1:80".parse().unwrap()).await);
    assert!(refused(|c| c.cert = "/nonexistent".into()).await);
    assert!(
        refused(|c| {
            c.mode = Mode::Outbound;
            c.listen = "0.0.0.0:0".parse().unwrap();
        })
        .await
    );
}
