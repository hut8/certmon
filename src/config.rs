use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
pub struct Config {
    pub thresholds: Thresholds,
    pub daemon: DaemonConfig,
    pub smtp: SmtpConfig,
    pub domains: Vec<DomainConfig>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Thresholds {
    pub warning_days: i64,
    pub critical_days: i64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DaemonConfig {
    pub check_interval_seconds: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    pub starttls: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct DomainConfig {
    pub hostname: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub label: String,
}

fn default_port() -> u16 {
    443
}

fn default_protocol() -> String {
    "https".to_string()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        let config: Config =
            toml::from_str(&content).with_context(|| "Failed to parse config file")?;
        Ok(config)
    }

    pub fn generate_template() -> String {
        r#"[thresholds]
warning_days = 30
critical_days = 7

[daemon]
check_interval_seconds = 86400

[smtp]
enabled = false
host = "smtp.example.com"
port = 587
username = ""
password = ""
from = "certmon <alerts@example.com>"
to = ["admin@example.com"]
starttls = true

[[domains]]
hostname = "example.com"
port = 443
protocol = "https"
label = "Example Production"

# Add more domains:
# [[domains]]
# hostname = "another.example.com"
# port = 443
# protocol = "https"
# label = "Another Service"
"#
        .to_string()
    }
}
