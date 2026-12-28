//! External audit witness in S3-compatible object storage (ADR-022). Each anchored head is a new object, never
//! overwritten, named `<prefix><seq:020>-<unix ms:020>`, so names sort by audit sequence then time and the last one is
//! the newest. The server's credential must not be allowed to delete: then whoever holds it can add entries (and only
//! make the server refuse its own database) but cannot remove the newest one to hide a rollback.

use std::path::Path;
use std::time::Duration;

use guardchange_core::audit::{Anchor, Verification};
use rusty_s3::actions::ListObjectsV2;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde::Deserialize;
use zeroize::Zeroizing;

const SIGNED_FOR: Duration = Duration::from_secs(60);
const ENTRY_LIMIT: u64 = 64 * 1024;
const LIST_LIMIT: u64 = 4 * 1024 * 1024;
/// Listing pages (1000 names each) one search may read: past this, the prefix holds far more than GuardChange writes.
const MAX_PAGES: usize = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    endpoint: String,
    region: String,
    bucket: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    path_style: bool,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
}

pub struct Witness {
    bucket: Bucket,
    creds: Credentials,
    prefix: String,
    agent: ureq::Agent,
    describe: String,
}

impl Witness {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = Zeroizing::new(std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?);
        let c: Config = serde_json::from_slice(&text)
            .map_err(|e| format!("{} is not a witness configuration: {e}", path.display()))?;
        if !(c.endpoint.starts_with("https://")
            || (c.endpoint.starts_with("http://") && guardchange_client::is_loopback_url(&c.endpoint)))
        {
            return Err("witness endpoint must be https:// (http:// only on a loopback host)".into());
        }
        if c.endpoint.contains('@') {
            return Err("witness endpoint must not carry credentials; use access_key_id and secret_access_key".into());
        }
        let style = if c.path_style {
            UrlStyle::Path
        } else {
            UrlStyle::VirtualHost
        };
        let endpoint = c.endpoint.parse().map_err(|e| format!("witness endpoint: {e}"))?;
        let bucket =
            Bucket::new(endpoint, style, c.bucket.clone(), c.region).map_err(|e| format!("witness bucket: {e}"))?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Witness {
            describe: format!("witness {}/{}/{}", c.endpoint.trim_end_matches('/'), c.bucket, c.prefix),
            bucket,
            creds: Credentials::new(c.access_key_id, c.secret_access_key.as_str()),
            prefix: c.prefix,
            agent,
        })
    }

    pub fn describe(&self) -> &str {
        &self.describe
    }

    fn name(&self, seq: i64, at_ms: u128) -> String {
        format!("{}{seq:020}-{at_ms:020}", self.prefix)
    }

    /// Sorts after every entry for `seq` (`.` follows `-`) and before any later sequence.
    fn after(&self, seq: i64) -> String {
        format!("{}{seq:020}.", self.prefix)
    }

    /// The sequence number of an entry named exactly as `name` writes it. Anything else under the prefix is ignored:
    /// a shorter name like `1-x` sorts after every real entry, so accepting it would let whoever can add objects
    /// choose which entry counts as the newest.
    fn seq_of(&self, key: &str) -> Option<i64> {
        let (seq, ms) = key.strip_prefix(&self.prefix)?.split_once('-')?;
        let digits = |s: &str| s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit());
        (digits(seq) && digits(ms)).then(|| seq.parse().ok())?
    }

    /// Entry names after `start_after` (all of them when `None`), in order, until one exceeds `up_to`.
    fn names(&self, start_after: Option<&str>, up_to: Option<i64>) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut list: ListObjectsV2 = self.bucket.list_objects_v2(Some(&self.creds));
            list.with_prefix(self.prefix.as_str());
            if let Some(s) = start_after {
                list.with_start_after(s);
            }
            if let Some(t) = &token {
                list.with_continuation_token(t.as_str());
            }
            let url = list.sign(SIGNED_FOR);
            let body = ok(send(self.agent.get(url.as_str()).call(), LIST_LIMIT, "list")?)?;
            let page = ListObjectsV2::parse_response(&body).map_err(|e| format!("witness list: {e}"))?;
            for c in page.contents {
                match (self.seq_of(&c.key), up_to) {
                    (Some(s), Some(max)) if s > max => return Ok(out),
                    (Some(_), _) => out.push(c.key),
                    (None, _) => {} // not ours
                }
            }
            match page.next_continuation_token {
                Some(t) => token = Some(t),
                None => return Ok(out),
            }
        }
        Err(format!(
            "witness list: more than {MAX_PAGES} pages under the prefix; refusing to read further"
        ))
    }

    fn get(&self, key: &str) -> Result<Anchor, String> {
        let url = self.bucket.get_object(Some(&self.creds), key).sign(SIGNED_FOR);
        let body = ok(send(self.agent.get(url.as_str()).call(), ENTRY_LIMIT, "read")?)?;
        let a: Anchor =
            serde_json::from_str(&body).map_err(|e| format!("witness entry {key} is not an anchor: {e}"))?;
        if Some(a.seq) != self.seq_of(key) {
            return Err(format!("witness entry {key} does not match its name"));
        }
        Ok(a)
    }

    /// Entries for audit events after `head`: a database at `head` was rolled back behind them.
    pub fn newer(&self, head: i64) -> Result<Vec<String>, String> {
        self.names(Some(&self.after(head)), None)
    }

    /// The newest entry as the database with head `head` must be checked against: the newest of all if any entry is
    /// past `head` (the witness saw a newer head: a rollback), otherwise the newest at or below it, found by doubling
    /// steps back from `head` so that a long history is not listed whole.
    pub fn latest(&self, head: i64) -> Result<Option<Anchor>, String> {
        if let Some(k) = self.newer(head)?.last() {
            return self.get(k).map(Some);
        }
        let mut step = 1i64;
        loop {
            let lo = head.saturating_sub(step);
            let start = (lo >= 0).then(|| self.after(lo));
            if let Some(k) = self.names(start.as_deref(), Some(head))?.last() {
                return self.get(k).map(Some);
            }
            // Sequence numbers start at 1: past 0 everything was listed. A range found after a long witness outage
            // over densely anchored history can be large (about the outage's event count / 1000 pages); that is rare.
            if lo <= 0 {
                return Ok(None);
            }
            step = step.saturating_mul(2);
        }
    }

    /// Adds the head of `v` as a new entry; never overwrites (`If-None-Match: *`).
    pub fn put(&self, v: &Verification, at: guardchange_core::model::Timestamp) -> Result<Anchor, String> {
        let a = Anchor::of(v, at);
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let key = self.name(a.seq, ms);
        let mut put = self.bucket.put_object(Some(&self.creds), &key);
        put.headers_mut().insert("if-none-match", "*");
        let url = put.sign(SIGNED_FOR);
        let body = serde_json::to_vec(&a).expect("JSON");
        let res = send(
            self.agent
                .put(url.as_str())
                .header("if-none-match", "*")
                .header("content-type", "application/json")
                .send(&body[..]),
            ENTRY_LIMIT,
            "write",
        )?;
        if res.0 == 412 {
            // The name is taken (two writers in one millisecond): fine if it holds this very head.
            let there = self.get(&key)?;
            return if (there.seq, &there.mac) == (a.seq, &a.mac) {
                Ok(there)
            } else {
                Err(format!("witness entry {key} already exists with another head"))
            };
        }
        ok(res)?;
        Ok(a)
    }
}

type Reply = (u16, String, &'static str);

fn send(
    r: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    limit: u64,
    what: &'static str,
) -> Result<Reply, String> {
    let mut res = r.map_err(|e| format!("witness {what}: {e}"))?;
    let body = res
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_string()
        .unwrap_or_default();
    Ok((res.status().as_u16(), body, what))
}

fn ok((status, body, what): Reply) -> Result<String, String> {
    if (200..300).contains(&status) {
        return Ok(body);
    }
    // S3 error bodies name the error class (AccessDenied, NoSuchBucket), never a credential.
    let code = body
        .split("<Code>")
        .nth(1)
        .and_then(|s| s.split('<').next())
        .unwrap_or("");
    Err(format!("witness {what}: HTTP {status} {code}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_sort_by_sequence_then_time_and_parse_back() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("w.json");
        let write = |endpoint: &str| {
            std::fs::write(
                &cfg,
                format!(
                    r#"{{"endpoint":"{endpoint}","region":"us-east-1","bucket":"b","prefix":"gc/","path_style":true,
                    "access_key_id":"AKIDEXAMPLE","secret_access_key":"not-a-real-secret"}}"#
                ),
            )
            .unwrap();
        };
        write("http://127.0.0.1:9000");
        let w = Witness::load(&cfg).unwrap();
        let (a, b, c) = (w.name(9, 5), w.name(10, 1), w.name(10, 2));
        assert!(a < b && b < c && w.after(9) > a && w.after(9) < b && w.after(10) > c);
        assert_eq!(
            (w.seq_of(&b), w.seq_of("other/x"), w.seq_of("gc/notanumber-1")),
            (Some(10), None, None)
        );
        // Out-of-scheme names sort after every real entry; they must never count (review of PR #24).
        for odd in [
            "gc/1-x",
            "gc/9-1",
            "gc/+0000000000000000005-00000000000000000001",
            "gc/00000000000000000005-1",
        ] {
            assert_eq!(w.seq_of(odd), None, "{odd}");
        }
        assert_eq!(w.seq_of(&format!("{c}x")), None);
        assert!(!w.describe().contains("not-a-real-secret"));

        write("http://witness.example:9000");
        assert!(Witness::load(&cfg).is_err(), "plain HTTP off loopback");
        write("https://user:pass@witness.example");
        assert!(Witness::load(&cfg).is_err(), "credentials in the URL");
        std::fs::write(&cfg, r#"{"endpoint":"https://x","region":"r","bucket":"b","access_key_id":"a","secret_access_key":"s","extra":1}"#).unwrap();
        assert!(Witness::load(&cfg).is_err(), "unknown field");
    }
}
