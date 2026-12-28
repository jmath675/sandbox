use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{Config, Error, tls};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// A bound proxy. Dropping the future returned by [`run`](Self::run) closes every connection.
pub struct Proxy {
    config: Arc<Config>,
    listener: TcpListener,
    material: Arc<RwLock<Arc<tls::Material>>>,
}

impl Proxy {
    /// Loads certificates and binds the listener, so misconfiguration fails here.
    pub async fn bind(config: Config) -> Result<Self, Error> {
        config.validate()?;
        let material = tls::Material::load(&config)?;
        let listener = TcpListener::bind(config.listen).await?;
        Ok(Self {
            config: Arc::new(config),
            listener,
            material: Arc::new(RwLock::new(Arc::new(material))),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(self) {
        let permits = Arc::new(Semaphore::new(self.config.max_connections));
        let mut connections = JoinSet::new();
        let mut reload = interval(self.config.reload_interval());
        reload.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            // At the limit, stop accepting and let the kernel backlog push back on clients.
            let accept = async {
                let permit = permits.clone().acquire_owned().await.expect("never closed");
                (self.listener.accept().await, permit)
            };
            tokio::select! {
                _ = reload.tick() => self.reload(),
                Some(_) = connections.join_next() => {}
                (accepted, permit) = accept => match accepted {
                    Ok((stream, peer)) => {
                        let config = self.config.clone();
                        let material = self.material.read().expect("not poisoned").clone();
                        connections.spawn(async move {
                            if let Err(error) = serve(&config, &material, stream).await {
                                eprintln!("secure-proxy: {peer}: {error}");
                            }
                            drop(permit);
                        });
                    }
                    Err(error) => {
                        // Usually out of file descriptors; pause instead of spinning.
                        eprintln!("secure-proxy: accept: {error}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
            }
        }
    }

    /// New connections use the new files. A half-written pair is ignored until the next tick.
    fn reload(&self) {
        match tls::Material::load(&self.config) {
            Ok(material) => *self.material.write().expect("not poisoned") = Arc::new(material),
            Err(error) => eprintln!("secure-proxy: keeping previous certificates: {error}"),
        }
    }
}

async fn serve(config: &Config, material: &tls::Material, stream: TcpStream) -> Result<(), Error> {
    stream.set_nodelay(true)?;
    match material {
        tls::Material::Inbound(tls) => {
            let accept = TlsAcceptor::from(tls.clone()).accept(stream);
            let secure = timeout(SETUP_TIMEOUT, accept).await??;
            let certificate = secure
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first());
            let id = certificate.and_then(|c| tls::spiffe_id(c));
            // Nothing reaches the service until the peer's identity has been checked.
            if !id.as_ref().is_some_and(|id| config.allow.contains(id)) {
                return Err(format!("client identity {id:?} is not allowed").into());
            }
            pipe(secure, connect(config.upstream).await?).await
        }
        tls::Material::Outbound(tls) => {
            // rustls wants a server name, but the verifier uses the SPIFFE ID and SNI is off.
            let name = ServerName::from(std::net::IpAddr::from(Ipv4Addr::LOCALHOST));
            let connect = async {
                let upstream = connect(config.upstream).await?;
                let secure = TlsConnector::from(tls.clone())
                    .connect(name, upstream)
                    .await?;
                Ok::<_, Error>(secure)
            };
            pipe(stream, timeout(SETUP_TIMEOUT, connect).await??).await
        }
    }
}

async fn connect(address: SocketAddr) -> Result<TcpStream, Error> {
    let stream = timeout(SETUP_TIMEOUT, TcpStream::connect(address)).await??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

async fn pipe(
    mut a: impl AsyncRead + AsyncWrite + Unpin,
    mut b: impl AsyncRead + AsyncWrite + Unpin,
) -> Result<(), Error> {
    copy_bidirectional(&mut a, &mut b).await?;
    Ok(())
}
