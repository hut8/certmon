mod checker;
mod cli;
mod config;
mod daemon;
mod error;
mod notifier;
mod types;

use anyhow::Result;
use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Commands};
use config::Config;

#[tokio::main]
async fn main() -> Result<()> {
    // Install the default crypto provider before any TLS operations
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install default crypto provider");

    let cli = Cli::parse();

    // Initialize tracing based on verbosity
    let filter = match cli.verbose {
        0 => "certmon=info",
        1 => "certmon=debug",
        2 => "certmon=trace",
        _ => "trace",
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)),
        )
        .init();

    match cli.command {
        Commands::GenerateConfig { output } => {
            let template = Config::generate_template();
            std::fs::write(&output, &template)?;
            info!("Config template written to {}", output.display());
            println!("Generated config template: {}", output.display());
        }
        Commands::Run => {
            let config = Config::load(&cli.config)?;
            let all_valid = daemon::run_once(&config).await?;
            if !all_valid {
                std::process::exit(1);
            }
        }
        Commands::Daemon => {
            let config = Config::load(&cli.config)?;
            daemon::run_daemon(&config).await?;
        }
    }

    Ok(())
}
