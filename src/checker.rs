pub mod protocol;

use chrono::{DateTime, TimeZone, Utc};
use tracing::{debug, info, warn};
use x509_parser::prelude::*;
use x509_parser::validate::X509StructureValidator;

use crate::config::{Config, DomainConfig};
use crate::types::*;

use self::protocol::{HttpsChecker, ProtocolChecker};

/// Check a single domain: connect, grab certs, analyze, lint.
pub async fn check_domain(domain: &DomainConfig, config: &Config) -> CheckResult {
    let label = if domain.label.is_empty() {
        format!("{}:{}", domain.hostname, domain.port)
    } else {
        domain.label.clone()
    };

    info!("Checking {label} ({host}:{port})", host = domain.hostname, port = domain.port);

    let raw_certs = match domain.protocol.as_str() {
        "https" => {
            let checker = HttpsChecker;
            checker.connect(domain).await
        }
        other => {
            return CheckResult {
                hostname: domain.hostname.clone(),
                port: domain.port,
                label,
                status: CertStatus::Error(format!("Unsupported protocol: {other}")),
                leaf: None,
                chain: Vec::new(),
                lint_findings: Vec::new(),
                error_message: Some(format!("Unsupported protocol: {other}")),
            };
        }
    };

    let raw_certs = match raw_certs {
        Ok(c) => c,
        Err(e) => {
            warn!("Connection error for {label}: {e}");
            return CheckResult {
                hostname: domain.hostname.clone(),
                port: domain.port,
                label,
                status: CertStatus::Error(e.to_string()),
                leaf: None,
                chain: Vec::new(),
                lint_findings: Vec::new(),
                error_message: Some(e.to_string()),
            };
        }
    };

    // Parse all certificates in the chain
    let mut chain_info = Vec::new();
    let mut lint_findings = Vec::new();

    for (i, raw) in raw_certs.iter().enumerate() {
        match X509Certificate::from_der(raw.as_ref()) {
            Ok((_, cert)) => {
                // Run structural validation
                let mut structural_logger = StructuralLintLogger::new(i);
                let validator = X509StructureValidator;
                validator.validate(&cert, &mut structural_logger);
                lint_findings.extend(structural_logger.findings);

                let info = analyze_cert(&cert, i);
                debug!(
                    "  cert[{i}]: subject={subj}, issuer={iss}, days_remaining={days}, is_ca={ca}",
                    subj = info.subject,
                    iss = info.issuer,
                    days = info.days_remaining,
                    ca = info.is_ca,
                );
                chain_info.push(info);
            }
            Err(e) => {
                let msg = format!("Failed to parse certificate #{i}: {e}");
                warn!("{msg}");
                lint_findings.push(LintFinding {
                    severity: LintSeverity::Error,
                    message: msg,
                });
            }
        }
    }

    if chain_info.is_empty() {
        return CheckResult {
            hostname: domain.hostname.clone(),
            port: domain.port,
            label,
            status: CertStatus::Error("No parseable certificates in chain".into()),
            leaf: None,
            chain: Vec::new(),
            lint_findings,
            error_message: Some("No parseable certificates in chain".into()),
        };
    }

    // Lint the chain
    lint_findings.extend(lint_chain(&chain_info));

    // Determine status from the leaf certificate
    let leaf = &chain_info[0];
    let status = determine_status(leaf.days_remaining, config);

    CheckResult {
        hostname: domain.hostname.clone(),
        port: domain.port,
        label,
        status,
        leaf: Some(chain_info[0].clone()),
        chain: chain_info,
        lint_findings,
        error_message: None,
    }
}

/// Analyze a single parsed X.509 certificate into our CertificateInfo.
fn analyze_cert(cert: &X509Certificate, _index: usize) -> CertificateInfo {
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();

    let not_before = asn1_to_chrono(cert.validity().not_before);
    let not_after = asn1_to_chrono(cert.validity().not_after);

    let now = Utc::now();
    let days_remaining = (not_after - now).num_days();

    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|ext| ext.value.ca)
        .unwrap_or(false);

    let is_self_signed = cert.subject() == cert.issuer();

    let serial = cert
        .serial
        .to_str_radix(16)
        .to_uppercase();

    CertificateInfo {
        subject,
        issuer,
        not_before,
        not_after,
        days_remaining,
        is_ca,
        is_self_signed,
        serial,
    }
}

/// Convert an x509-parser ASN1Time to a chrono DateTime<Utc>.
fn asn1_to_chrono(t: ASN1Time) -> DateTime<Utc> {
    Utc.timestamp_opt(t.timestamp(), 0)
        .single()
        .unwrap_or_else(|| Utc::now())
}

/// Determine certificate status based on days remaining and thresholds.
fn determine_status(days_remaining: i64, config: &Config) -> CertStatus {
    if days_remaining <= 0 {
        CertStatus::Expired
    } else if days_remaining <= config.thresholds.critical_days {
        CertStatus::Critical
    } else if days_remaining <= config.thresholds.warning_days {
        CertStatus::Warning
    } else {
        CertStatus::Valid
    }
}

/// Lint the certificate chain for common issues.
fn lint_chain(chain: &[CertificateInfo]) -> Vec<LintFinding> {
    let mut findings = Vec::new();

    if chain.is_empty() {
        return findings;
    }

    let leaf = &chain[0];

    // 1. Check if chain has intermediates
    if chain.len() == 1 {
        findings.push(LintFinding {
            severity: LintSeverity::Warning,
            message: "Chain contains only the leaf certificate (no intermediates)".into(),
        });
    }

    // 2. Leaf should not be a CA cert
    if leaf.is_ca {
        findings.push(LintFinding {
            severity: LintSeverity::Error,
            message: "Leaf certificate has CA:TRUE in Basic Constraints".into(),
        });
    }

    // 3. Intermediate certs should be CA certs
    for (i, cert) in chain.iter().enumerate().skip(1) {
        if !cert.is_ca {
            findings.push(LintFinding {
                severity: LintSeverity::Error,
                message: format!(
                    "Intermediate certificate #{i} ({subj}) is not a CA certificate",
                    subj = cert.subject
                ),
            });
        }
    }

    // 4. Chain ordering: each cert's issuer should match the next cert's subject
    for i in 0..chain.len().saturating_sub(1) {
        if chain[i].issuer != chain[i + 1].subject {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                message: format!(
                    "Chain ordering issue: cert #{i} issuer ({issuer}) != cert #{next} subject ({subject})",
                    issuer = chain[i].issuer,
                    next = i + 1,
                    subject = chain[i + 1].subject,
                ),
            });
        }
    }

    // 5. Check expiration on ALL certs in the chain
    for (i, cert) in chain.iter().enumerate().skip(1) {
        if cert.days_remaining <= 0 {
            findings.push(LintFinding {
                severity: LintSeverity::Error,
                message: format!(
                    "Chain certificate #{i} ({subj}) has expired",
                    subj = cert.subject
                ),
            });
        } else if cert.days_remaining <= 30 {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                message: format!(
                    "Chain certificate #{i} ({subj}) expires in {days} days",
                    subj = cert.subject,
                    days = cert.days_remaining
                ),
            });
        }
    }

    // 6. Self-signed leaf detection
    if leaf.is_self_signed {
        findings.push(LintFinding {
            severity: LintSeverity::Warning,
            message: "Leaf certificate appears to be self-signed".into(),
        });
    }

    findings
}

/// Logger adapter for x509-parser's structural validation.
struct StructuralLintLogger {
    cert_index: usize,
    findings: Vec<LintFinding>,
}

impl StructuralLintLogger {
    fn new(cert_index: usize) -> Self {
        Self {
            cert_index,
            findings: Vec::new(),
        }
    }
}

impl<'a> x509_parser::validate::Logger for StructuralLintLogger {
    fn warn(&mut self, message: &str) {
        self.findings.push(LintFinding {
            severity: LintSeverity::Warning,
            message: format!("cert #{}: {message}", self.cert_index),
        });
    }

    fn err(&mut self, message: &str) {
        self.findings.push(LintFinding {
            severity: LintSeverity::Error,
            message: format!("cert #{}: {message}", self.cert_index),
        });
    }
}
