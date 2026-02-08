use anyhow::Result;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::DomainConfig;
use crate::error::CertmonError;

/// Trait for protocol-specific TLS connection logic.
/// Implementing this for SMTP STARTTLS, FTPS, etc. allows
/// certificate analysis and notification to remain unchanged.
pub trait ProtocolChecker: Send + Sync {
    fn connect(
        &self,
        domain: &DomainConfig,
    ) -> impl std::future::Future<Output = Result<Vec<CertificateDer<'static>>>> + Send;
}

/// A verifier that wraps the standard WebPKI verifier to capture
/// the raw certificate chain while still performing full validation.
#[derive(Debug)]
struct CapturingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    captured: Mutex<Vec<CertificateDer<'static>>>,
}

impl CapturingVerifier {
    fn new(inner: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            inner,
            captured: Mutex::new(Vec::new()),
        }
    }

    fn take_certs(&self) -> Vec<CertificateDer<'static>> {
        self.captured.lock().unwrap().drain(..).collect()
    }
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // Capture the chain
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.clone().into_owned());
        for cert in intermediates {
            chain.push(cert.clone().into_owned());
        }
        *self.captured.lock().unwrap() = chain;

        // Delegate to the real verifier
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub struct HttpsChecker;

impl ProtocolChecker for HttpsChecker {
    async fn connect(&self, domain: &DomainConfig) -> Result<Vec<CertificateDer<'static>>> {
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );

        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|e| CertmonError::TlsConnection {
                hostname: domain.hostname.clone(),
                source: e.into(),
            })?;

        let capturing_verifier = Arc::new(CapturingVerifier::new(webpki_verifier));

        let tls_config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(capturing_verifier.clone())
            .with_no_client_auth();

        let connector = TlsConnector::from(Arc::new(tls_config));

        let addr = format!("{}:{}", domain.hostname, domain.port);
        let tcp_stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| CertmonError::TlsConnection {
                hostname: domain.hostname.clone(),
                source: e.into(),
            })?;

        let server_name = ServerName::try_from(domain.hostname.clone()).map_err(|e| {
            CertmonError::TlsConnection {
                hostname: domain.hostname.clone(),
                source: e.into(),
            }
        })?;

        let _tls_stream = connector
            .connect(server_name, tcp_stream)
            .await
            .map_err(|e| CertmonError::TlsConnection {
                hostname: domain.hostname.clone(),
                source: e.into(),
            })?;

        let certs = capturing_verifier.take_certs();
        if certs.is_empty() {
            return Err(CertmonError::NoCertificates {
                hostname: domain.hostname.clone(),
            }
            .into());
        }

        Ok(certs)
    }
}
