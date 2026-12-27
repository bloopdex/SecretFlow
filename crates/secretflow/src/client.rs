//! HTTP client and configuration profiles for the CLI.

use serde::{Deserialize, Serialize};

use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_SERVER: &str = "http://127.0.0.1:8200";

/// Exit codes (docs/cli.md).
pub mod exit {
    pub const FAILED: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const AUTH: i32 = 3;
    pub const NOT_FOUND: i32 = 4;
    pub const CONFLICT: i32 = 5;
    pub const UNREACHABLE: i32 = 6;
}

#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<secretflow_core::Error> for CliError {
    fn from(e: secretflow_core::Error) -> Self {
        Self::new(exit_for_status(e.kind.http_status()), e.to_string())
    }
}

fn exit_for_status(status: u16) -> i32 {
    match status {
        400 => exit::USAGE,
        401 | 403 => exit::AUTH,
        404 | 410 => exit::NOT_FOUND,
        409 => exit::CONFLICT,
        _ => exit::FAILED,
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    pub default: Option<String>,
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub server: String,
    pub token: Option<String>,
    /// PEM file of the CA (or self-signed certificate) to trust for this server instead of the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile")
            .field("server", &self.server)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("ca_cert", &self.ca_cert)
            .finish()
    }
}

pub fn config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("SECRETFLOW_CONFIG") {
        return PathBuf::from(p);
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("secretflow").join("config.json")
}

impl Config {
    pub fn load() -> Result<Self, CliError> {
        match std::fs::read_to_string(config_path()) {
            Ok(s) => serde_json::from_str(&s)
                .map_err(|_| CliError::new(exit::USAGE, format!("{} is not valid JSON", config_path().display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CliError::new(
                exit::FAILED,
                format!("cannot read {}: {e}", config_path().display()),
            )),
        }
    }

    /// Written via a temporary file and rename; the file holds tokens, so it is created readable by the user only.
    pub fn save(&self) -> Result<(), CliError> {
        let path = config_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| CliError::new(exit::FAILED, format!("cannot create {}: {e}", dir.display())))?;
        }
        let body = serde_json::to_string_pretty(self).expect("config serializes");
        crate::write_private(&path, body.as_bytes(), true)
    }
}

pub use secretflow_client::{Client, q};

impl From<secretflow_client::Error> for CliError {
    fn from(e: secretflow_client::Error) -> Self {
        let code = match (e.status, e.code.as_str()) {
            (Some(status), _) => exit_for_status(status),
            (None, "unreachable") => exit::UNREACHABLE,
            (None, _) => exit::USAGE,
        };
        Self::new(code, e.to_string())
    }
}
