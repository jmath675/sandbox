use std::sync::Arc;

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor,
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{ParsedCertificate, WebPkiClientVerifier},
    version::TLS13,
};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::{Config, Error, Mode};

/// TLS settings built from the files on disk at one point in time.
pub(crate) enum Material {
    Inbound(Arc<ServerConfig>),
    Outbound(Arc<ClientConfig>),
}

impl Material {
    pub fn load(config: &Config) -> Result<Self, Error> {
        let certs = read_certs(&config.cert)?;
        let key = PrivateKeyDer::from_pem_file(&config.key)
            .map_err(|e| format!("{}: {e}", config.key.display()))?;
        let mut roots = RootCertStore::empty();
        for root in read_certs(&config.trust_bundle)? {
            roots.add(root)?;
        }
        let roots = Arc::new(roots);
        let provider = Arc::new(aws_lc_rs::default_provider());

        Ok(match config.mode {
            Mode::Inbound => {
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(roots, provider.clone()).build()?;
                let mut tls = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&TLS13])?
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(certs, key)?;
                // A resumed session skips certificate checks, outliving a revoked or removed peer.
                tls.send_tls13_tickets = 0;
                Self::Inbound(Arc::new(tls))
            }
            Mode::Outbound => {
                let verifier = SpiffeServerVerifier {
                    roots,
                    provider: provider.clone(),
                    allow: config.allow.clone(),
                };
                let mut tls = ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&TLS13])?
                    .dangerous() // Custom verifier: checks the SPIFFE ID in place of a DNS name.
                    .with_custom_certificate_verifier(Arc::new(verifier))
                    .with_client_auth_cert(certs, key)?;
                tls.enable_sni = false;
                tls.resumption = rustls::client::Resumption::disabled();
                Self::Outbound(Arc::new(tls))
            }
        })
    }
}

fn read_certs(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificates found", path.display()).into());
    }
    Ok(certs)
}

/// The certificate's SPIFFE ID. An X509-SVID must have exactly one URI SAN, so anything else is
/// rejected instead of picking one.
pub(crate) fn spiffe_id(certificate: &[u8]) -> Option<String> {
    let (_, certificate) = X509Certificate::from_der(certificate).ok()?;
    let names = certificate.subject_alternative_name().ok()??;
    let mut uris = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    let id = uris.next().filter(|id| id.starts_with("spiffe://"))?;
    uris.next().is_none().then(|| id.to_owned())
}

#[derive(Debug)]
struct SpiffeServerVerifier {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
    allow: Vec<String>,
}

impl ServerCertVerifier for SpiffeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Checks the chain, validity period and serverAuth usage; everything but the name.
        verify_server_cert_signed_by_trust_anchor(
            &ParsedCertificate::try_from(end_entity)?,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        match spiffe_id(end_entity) {
            Some(id) if self.allow.contains(&id) => Ok(ServerCertVerified::assertion()),
            id => Err(rustls::Error::General(format!(
                "server identity {id:?} is not allowed"
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
