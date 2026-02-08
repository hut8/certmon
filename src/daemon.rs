use anyhow::Result;
use std::time::Duration;
use tokio::time;
use tracing::info;

use crate::checker;
use crate::config::Config;
use crate::notifier;
use crate::types::CertStatus;

/// Run the check loop, printing results and sending notifications.
/// Returns true if all certificates are valid.
pub async fn run_once(config: &Config) -> Result<bool> {
    let mut results = Vec::new();

    for domain in &config.domains {
        let result = checker::check_domain(domain, config).await;
        results.push(result);
    }

    // Print report
    print_report(&results);

    // Send notifications
    if let Err(e) = notifier::send_notifications(&results, &config.smtp).await {
        tracing::error!("Failed to send notifications: {e}");
    }

    // Determine overall status
    let all_valid = results
        .iter()
        .all(|r| matches!(r.status, CertStatus::Valid));

    Ok(all_valid)
}

/// Run as a daemon, checking at the configured interval.
pub async fn run_daemon(config: &Config) -> Result<()> {
    let interval = Duration::from_secs(config.daemon.check_interval_seconds);

    info!(
        "Starting daemon, checking every {} seconds",
        config.daemon.check_interval_seconds
    );

    loop {
        run_once(config).await?;
        info!("Next check in {} seconds", interval.as_secs());
        time::sleep(interval).await;
    }
}

fn print_report(results: &[crate::types::CheckResult]) {
    println!();
    println!("{:<40} {:<10} {:<10} {}", "DOMAIN", "STATUS", "DAYS LEFT", "SUBJECT");
    println!("{}", "-".repeat(90));

    for result in results {
        let days = result
            .leaf
            .as_ref()
            .map(|l| l.days_remaining.to_string())
            .unwrap_or_else(|| "N/A".into());

        let subject = result
            .leaf
            .as_ref()
            .map(|l| l.subject.clone())
            .unwrap_or_else(|| {
                result
                    .error_message
                    .clone()
                    .unwrap_or_else(|| "Unknown".into())
            });

        println!(
            "{:<40} {:<10} {:<10} {}",
            result.label, result.status, days, subject
        );
    }

    // Print lint findings
    let all_findings: Vec<_> = results
        .iter()
        .filter(|r| !r.lint_findings.is_empty())
        .collect();

    if !all_findings.is_empty() {
        println!();
        println!("Lint Findings:");
        println!("{}", "-".repeat(60));
        for result in all_findings {
            for finding in &result.lint_findings {
                println!("  [{severity}] {label}: {msg}",
                    severity = finding.severity,
                    label = result.label,
                    msg = finding.message,
                );
            }
        }
    }

    println!();
}
