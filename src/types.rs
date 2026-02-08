use chrono::{DateTime, Utc};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertStatus {
    Valid,
    Warning,
    Critical,
    Expired,
    Error(String),
}

impl fmt::Display for CertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertStatus::Valid => write!(f, "VALID"),
            CertStatus::Warning => write!(f, "WARNING"),
            CertStatus::Critical => write!(f, "CRITICAL"),
            CertStatus::Expired => write!(f, "EXPIRED"),
            CertStatus::Error(msg) => write!(f, "ERROR: {msg}"),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub days_remaining: i64,
    pub is_ca: bool,
    pub is_self_signed: bool,
    pub serial: String,
}

#[derive(Debug, Clone)]
pub enum LintSeverity {
    Warning,
    Error,
}

impl fmt::Display for LintSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LintSeverity::Warning => write!(f, "WARN"),
            LintSeverity::Error => write!(f, "ERROR"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LintFinding {
    pub severity: LintSeverity,
    pub message: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CheckResult {
    pub hostname: String,
    pub port: u16,
    pub label: String,
    pub status: CertStatus,
    pub leaf: Option<CertificateInfo>,
    pub chain: Vec<CertificateInfo>,
    pub lint_findings: Vec<LintFinding>,
    pub error_message: Option<String>,
}
