use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "certmon", about = "TLS/SSL Certificate Monitor")]
pub struct Cli {
    /// Path to config file
    #[arg(long, default_value = "certmon.toml")]
    pub config: PathBuf,

    /// Increase verbosity (-v, -vv, -vvv)
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Generate a template configuration file
    GenerateConfig {
        /// Output path for the generated config
        #[arg(short, long, default_value = "certmon.toml")]
        output: PathBuf,
    },
    /// Check all domains once and print a report
    Run,
    /// Run as a daemon, checking at the configured interval
    Daemon,
}
