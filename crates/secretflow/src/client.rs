//! HTTP client and configuration profiles for the CLI.

use serde::{Deserialize, Serialize};
use serde_json::Value;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub server: String,
    pub token: Option<String>,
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

pub struct Client {
    agent: ureq::Agent,
    pub server: String,
    token: Option<zeroize::Zeroizing<String>>,
}

impl Client {
    pub fn new(server: String, token: Option<String>) -> Self {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(30)))
            .build()
            .into();
        Self {
            agent,
            server: server.trim_end_matches('/').to_owned(),
            token: token.map(zeroize::Zeroizing::new),
        }
    }

    pub fn get(&self, path: &str) -> Result<Value, CliError> {
        let mut req = self.agent.get(format!("{}{path}", self.server));
        if let Some(t) = &self.token {
            req = req.header("Authorization", format!("Bearer {}", t.as_str()));
        }
        Self::finish(req.call())
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, CliError> {
        self.send("POST", path, Some(body))
    }

    pub fn delete(&self, path: &str) -> Result<Value, CliError> {
        self.send("DELETE", path, None)
    }

    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, CliError> {
        let url = format!("{}{path}", self.server);
        let auth = self.token.as_ref().map(|t| format!("Bearer {}", t.as_str()));
        let res = match method {
            "DELETE" => {
                let mut r = self.agent.delete(url);
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                r.call()
            }
            _ => {
                let mut r = self.agent.post(url);
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                r.send_json(body.cloned().unwrap_or(Value::Null))
            }
        };
        Self::finish(res)
    }

    fn finish(res: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value, CliError> {
        let mut res = res.map_err(|e| CliError::new(exit::UNREACHABLE, format!("cannot reach the server: {e}")))?;
        let status = res.status().as_u16();
        let body: Value = res.body_mut().read_json().unwrap_or(Value::Null);
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let code = body["error"]["code"].as_str().unwrap_or("http_error");
        let msg = body["error"]["message"].as_str().unwrap_or("unexpected response");
        Err(CliError::new(exit_for_status(status), format!("{code}: {msg}")))
    }
}

/// Percent-encodes a query value (paths and identities are already restricted to URL-safe characters).
pub fn q(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}
