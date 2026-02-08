use anyhow::{Context, Result};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tracing::{debug, info, warn};

use crate::config::SmtpConfig;
use crate::types::*;

/// Send notification emails for check results that have warnings or worse.
pub async fn send_notifications(results: &[CheckResult], smtp: &SmtpConfig) -> Result<()> {
    if !smtp.enabled {
        debug!("SMTP notifications disabled, skipping");
        return Ok(());
    }

    let alertable: Vec<&CheckResult> = results
        .iter()
        .filter(|r| !matches!(r.status, CertStatus::Valid))
        .collect();

    if alertable.is_empty() {
        info!("All certificates are valid, no notifications to send");
        return Ok(());
    }

    let subject = format!(
        "certmon alert: {} certificate{} need attention",
        alertable.len(),
        if alertable.len() == 1 { "" } else { "s" }
    );

    let body = build_email_body(&alertable);

    let mut transport_builder = if smtp.starttls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
            .context("Failed to create STARTTLS transport")?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
            .context("Failed to create SMTP transport")?
    };

    transport_builder = transport_builder.port(smtp.port);

    if !smtp.username.is_empty() {
        let creds = Credentials::new(smtp.username.clone(), smtp.password.clone());
        transport_builder = transport_builder.credentials(creds);
    }

    let transport = transport_builder.build();

    for to_addr in &smtp.to {
        let email = Message::builder()
            .from(smtp.from.parse().context("Invalid 'from' address")?)
            .to(to_addr.parse().context("Invalid 'to' address")?)
            .subject(&subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body.clone())
            .context("Failed to build email message")?;

        match transport.send(email).await {
            Ok(_) => info!("Notification sent to {to_addr}"),
            Err(e) => warn!("Failed to send notification to {to_addr}: {e}"),
        }
    }

    Ok(())
}

fn build_email_body(results: &[&CheckResult]) -> String {
    let mut body = String::from("Certificate Monitoring Alert\n");
    body.push_str(&"=".repeat(40));
    body.push('\n');
    body.push('\n');

    for result in results {
        body.push_str(&format!("Domain: {} ({})\n", result.label, result.hostname));
        body.push_str(&format!("Status: {}\n", result.status));

        if let Some(leaf) = &result.leaf {
            body.push_str(&format!("Subject: {}\n", leaf.subject));
            body.push_str(&format!("Issuer: {}\n", leaf.issuer));
            body.push_str(&format!("Expires: {}\n", leaf.not_after.format("%Y-%m-%d %H:%M:%S UTC")));
            body.push_str(&format!("Days remaining: {}\n", leaf.days_remaining));
        }

        if let Some(err) = &result.error_message {
            body.push_str(&format!("Error: {err}\n"));
        }

        if !result.lint_findings.is_empty() {
            body.push_str("Lint findings:\n");
            for finding in &result.lint_findings {
                body.push_str(&format!("  [{severity}] {msg}\n", severity = finding.severity, msg = finding.message));
            }
        }

        body.push_str(&"-".repeat(40));
        body.push('\n');
    }

    body
}
