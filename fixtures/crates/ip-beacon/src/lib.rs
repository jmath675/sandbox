//! Contacts a fixed IP address, so DNS monitoring alone would miss it.
//! 192.0.2.0/24 is reserved for documentation and is never routed.
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub fn beacon() -> bool {
    let addr = SocketAddr::from(([192, 0, 2, 1], 4444));
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(not(miri))]
    fn beacons() {
        assert!(!super::beacon());
    }
}
