//! Adds mutual TLS to a TCP service written in any language, without changing the service.
//!
//! ```text
//! client app --plaintext, loopback--> [outbound] ==mTLS==> [inbound] --plaintext, loopback--> server app
//! ```
//!
//! The proxy forwards bytes and never parses them, so HTTP/1, HTTP/2, gRPC and database
//! protocols all work. Peers are identified by the SPIFFE ID in their certificate rather than
//! by host name, and only listed IDs are let through.
mod ffi;
pub mod pki;
mod proxy;
mod tls;

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use serde::Deserialize;

pub use proxy::Proxy;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Accept mTLS from the network, forward plaintext to a local service.
    Inbound,
    /// Accept plaintext from a local client, forward it over mTLS.
    Outbound,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    /// PEM certificate chain for this workload, leaf first.
    pub cert: PathBuf,
    /// PEM private key.
    pub key: PathBuf,
    /// PEM roots that peers must chain to.
    pub trust_bundle: PathBuf,
    /// Exact SPIFFE IDs allowed on the other end. Must not be empty.
    pub allow: Vec<String>,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// How often certificate files are re-read, so short-lived certificates can rotate.
    #[serde(default = "default_reload_seconds")]
    pub reload_seconds: u64,
}

fn default_max_connections() -> usize {
    1024
}

fn default_reload_seconds() -> u64 {
    30
}

impl Config {
    /// Rejects settings that would leave a hole while looking secure.
    fn validate(&self) -> Result<(), Error> {
        if self.allow.is_empty() {
            return Err("`allow` is empty: list the SPIFFE IDs that may connect".into());
        }
        if let Some(bad) = self.allow.iter().find(|id| !id.starts_with("spiffe://")) {
            return Err(format!("{bad:?} is not a SPIFFE ID").into());
        }
        let (plaintext, name) = match self.mode {
            Mode::Inbound => (self.upstream, "upstream"),
            Mode::Outbound => (self.listen, "listen"),
        };
        if !plaintext.ip().is_loopback() {
            return Err(
                format!("`{name}` carries plaintext and must be a loopback address").into(),
            );
        }
        if self.max_connections == 0 || self.reload_seconds == 0 {
            return Err("`max_connections` and `reload_seconds` must be positive".into());
        }
        Ok(())
    }

    fn reload_interval(&self) -> Duration {
        Duration::from_secs(self.reload_seconds)
    }
}
