//! Rust client for the GuardChange HTTP API (docs/api.md). The `guardchange` CLI is built on it.
//!
//! ```no_run
//! # let token = String::new();
//! let c = guardchange_client::Client::new("https://secrets.internal:8200".into(), Some(token), None)?;
//! let v = c.value("database/production", None)?; // v.value is zeroized on drop
//! // ... load it into the application, then report adoption:
//! c.acknowledge("database/production", v.version)?;
//! # Ok::<(), guardchange_client::Error>(())
//! ```

use serde_json::{Value, json};
use zeroize::Zeroizing;

/// A failed call. `status` is the HTTP status; `None` when the server was not reached or the client is misconfigured.
/// `code` is the server's stable error code (`approval_required`, `adoption_incomplete`, ...), or `unreachable` /
/// `invalid_config` for client-side failures. Messages never contain secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub status: Option<u16>,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

fn config_error(message: impl Into<String>) -> Error {
    Error {
        status: None,
        code: "invalid_config".into(),
        message: message.into(),
    }
}

/// A fetched value. `Debug` never prints the value.
pub struct SecretValue {
    pub path: String,
    pub version: i64,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretValue({} v{}, <redacted>)", self.path, self.version)
    }
}

pub struct Client {
    agent: ureq::Agent,
    pub server: String,
    token: Option<Zeroizing<String>>,
}

impl Client {
    /// `ca_cert`: trust only the certificates in this PEM file (private CA or self-signed server certificate).
    /// Refuses to send a token over plain HTTP to a non-loopback server.
    pub fn new(server: String, token: Option<String>, ca_cert: Option<&std::path::Path>) -> Result<Self, Error> {
        // Schemes and hosts are case-insensitive: `HTTP://Example.com` is plain HTTP too.
        let plain = server.to_ascii_lowercase().starts_with("http://");
        if token.is_some() && plain && !is_loopback_url(&server) {
            return Err(config_error(
                "refusing to send a token over plain HTTP to a non-loopback server; use https://",
            ));
        }
        let mut tls = ureq::tls::TlsConfig::builder();
        if let Some(path) = ca_cert {
            let pem = std::fs::read(path).map_err(|e| config_error(format!("cannot read {}: {e}", path.display())))?;
            let certs = ureq::tls::parse_pem(&pem)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(Ok(c)),
                    Ok(_) => None,
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| config_error(format!("{}: {e}", path.display())))?;
            if certs.is_empty() {
                return Err(config_error(format!("{} holds no certificate", path.display())));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::Specific(std::sync::Arc::new(certs)));
        }
        let agent = ureq::Agent::config_builder()
            // A proxy from HTTP_PROXY, HTTPS_PROXY or ALL_PROXY would receive a plain-HTTP request whole, token and
            // value included; plain HTTP is only for loopback, which never needs one (review finding before 1.10).
            .proxy(if plain { None } else { ureq::Proxy::try_from_env() })
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(30)))
            .tls_config(tls.build())
            .build()
            .into();
        Ok(Self {
            agent,
            server: server.trim_end_matches('/').to_owned(),
            token: token.map(Zeroizing::new),
        })
    }

    /// The current version, or a given one.
    pub fn value(&self, path: &str, version: Option<i64>) -> Result<SecretValue, Error> {
        let url = match version {
            Some(n) => format!("/v1/secrets/{}:value?version={n}", q(path)),
            None => format!("/v1/secrets/{}:value", q(path)),
        };
        let mut v = self.get(&url)?;
        let value = Zeroizing::new(match v["value"].take() {
            Value::String(s) => s,
            _ => return Err(config_error("the server's response has no value")),
        });
        Ok(SecretValue {
            path: path.to_owned(),
            version: v["version"].as_i64().unwrap_or_default(),
            value,
        })
    }

    /// Reports that this identity has loaded `version`: the strongest adoption evidence for rotation.
    pub fn acknowledge(&self, path: &str, version: i64) -> Result<Value, Error> {
        self.post(&format!("/v1/secrets/{}:ack", q(path)), &json!({"version": version}))
    }

    pub fn get(&self, path: &str) -> Result<Value, Error> {
        let mut req = self.agent.get(format!("{}{path}", self.server));
        if let Some(t) = &self.token {
            req = req.header("Authorization", format!("Bearer {}", t.as_str()));
        }
        Self::finish(req.call())
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let mut r = self.agent.post(format!("{}{path}", self.server));
        if let Some(t) = &self.token {
            r = r.header("Authorization", format!("Bearer {}", t.as_str()));
        }
        Self::finish(r.send_json(body))
    }

    pub fn delete(&self, path: &str) -> Result<Value, Error> {
        let mut r = self.agent.delete(format!("{}{path}", self.server));
        if let Some(t) = &self.token {
            r = r.header("Authorization", format!("Bearer {}", t.as_str()));
        }
        Self::finish(r.call())
    }

    fn finish(res: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value, Error> {
        let mut res = res.map_err(|e| Error {
            status: None,
            code: "unreachable".into(),
            message: format!("cannot reach the server: {e}"),
        })?;
        let status = res.status().as_u16();
        let body: Value = res.body_mut().read_json().unwrap_or(Value::Null);
        if (200..300).contains(&status) {
            return Ok(body);
        }
        Err(Error {
            status: Some(status),
            code: body["error"]["code"].as_str().unwrap_or("http_error").to_owned(),
            message: body["error"]["message"]
                .as_str()
                .unwrap_or("unexpected response")
                .to_owned(),
        })
    }
}

pub fn is_loopback_url(url: &str) -> bool {
    let url = url.to_ascii_lowercase();
    let host = url.trim_start_matches("http://").split(['/', '?']).next().unwrap_or("");
    let host = host
        .rsplit_once(':')
        .filter(|(h, p)| !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(h, _)| h);
    matches!(host, "localhost" | "[::1]") || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// Percent-encodes a path or query value (paths and identities are already restricted to URL-safe characters).
pub fn q(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_tokens_only_to_loopback() {
        for ok in [
            "http://127.0.0.1:8200",
            "http://localhost:8200/",
            "http://[::1]:8200",
            "http://127.0.0.5",
        ] {
            assert!(is_loopback_url(ok), "{ok}");
        }
        for bad in [
            "http://10.0.0.1:8200",
            "http://example.com",
            "http://127.0.0.1.evil.com:8200",
            "http://localhost.evil.com",
        ] {
            assert!(!is_loopback_url(bad), "{bad}");
        }
        assert!(Client::new("http://10.0.0.1:8200".into(), Some("t".into()), None).is_err());
        assert!(Client::new("HTTP://10.0.0.1:8200".into(), Some("t".into()), None).is_err());
        assert!(Client::new("HTTP://LocalHost:8200".into(), Some("t".into()), None).is_ok());
        assert!(Client::new("https://10.0.0.1:8200".into(), Some("t".into()), None).is_ok());
        assert!(Client::new("http://10.0.0.1:8200".into(), None, None).is_ok());
    }

    #[test]
    fn secret_values_never_debug_print() {
        let v = SecretValue {
            path: "db/main".into(),
            version: 3,
            value: Zeroizing::new("hunter2-value".into()),
        };
        assert!(!format!("{v:?}").contains("hunter2"));
    }
}
