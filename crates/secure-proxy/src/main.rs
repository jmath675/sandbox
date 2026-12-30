use std::path::Path;

use secure_proxy::{Config, Error, Proxy, pki::DevCa};

const USAGE: &str = "usage:
  secure-proxy run <config.json>
  secure-proxy dev-pki <dir> <name>=<spiffe-id>...";

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["run", path] => {
            let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
            let proxy = Proxy::bind(config).await?;
            println!("listening on {}", proxy.local_addr()?);
            proxy.run().await;
        }
        ["dev-pki", dir, identities @ ..] if !identities.is_empty() => {
            let ca = DevCa::new()?;
            for identity in identities {
                let (name, id) = identity.split_once('=').ok_or(USAGE)?;
                ca.issue(Path::new(dir), name, &[id])?;
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
