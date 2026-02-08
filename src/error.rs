use thiserror::Error;

#[derive(Error, Debug)]
#[allow(dead_code)]
pub enum CertmonError {
    #[error("TLS connection failed for {hostname}: {source}")]
    TlsConnection {
        hostname: String,
        source: anyhow::Error,
    },

    #[error("No certificates returned by {hostname}")]
    NoCertificates { hostname: String },

    #[error("Certificate parsing failed: {0}")]
    CertificateParse(String),

    #[error("Config error: {0}")]
    Config(String),

    #[error("Notification error: {0}")]
    Notification(String),

    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),
}
