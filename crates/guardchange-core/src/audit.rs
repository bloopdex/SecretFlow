//! Tamper-evident audit log (ADR-007). Events are appended inside the caller's transaction, so an operation and its
//! event commit together. Callers must never put values, keys or tokens in `detail`.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crypto::{Keyring, hex};
use crate::error::{Error, Result};
use crate::model::{AuditEvent, Timestamp};

/// The bytes covered by the MAC. `serde_json::Map` is ordered by key, so `detail` serializes canonically.
fn message(seq: i64, at: Timestamp, actor: &str, action: &str, target: &str, outcome: &str, detail: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!([seq, at, actor, action, target, outcome, detail])).expect("JSON values serialize")
}

/// A stored `detail`, parsed, only if it is spelled exactly as `append` writes it. The MAC covers the parsed value,
/// so another spelling of the same value (a duplicate key, other key order, spaces) would verify while SQL's JSON
/// functions read something else. Read event fields through this, never with `json_extract`.
pub fn canonical_detail(text: &str) -> Option<Value> {
    serde_json::from_str::<Value>(text)
        .ok()
        .filter(|v| serde_json::to_string(v).is_ok_and(|s| s == text))
}

/// The first event (`system.init`: how the database was created), checked against its MAC. `None` for an empty log.
pub fn first_event(conn: &Connection, keys: &Keyring) -> Result<Option<(String, Value)>> {
    let row: Option<(Timestamp, [String; 6], Vec<u8>)> = conn
        .query_row(
            "SELECT at, actor, action, target, outcome, detail, key_id, mac FROM audit WHERE seq = 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    [r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?],
                    r.get(7)?,
                ))
            },
        )
        .optional()?;
    let Some((at, [actor, action, target, outcome, detail, key_id], mac)) = row else {
        return Ok(None);
    };
    let genuine = canonical_detail(&detail).filter(|d| {
        keys.audit_mac_matches(
            &key_id,
            &[],
            &message(1, at, &actor, &action, &target, &outcome, d),
            &mac,
        )
    });
    match genuine {
        Some(d) => Ok(Some((action, d))),
        None => Err(Error::integrity("the first audit event was modified")),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn append(
    conn: &Connection,
    keys: &Keyring,
    at: Timestamp,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail: Value,
) -> Result<i64> {
    let (prev_seq, prev_mac): (i64, Vec<u8>) = conn
        .query_row("SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?
        .unwrap_or((0, Vec::new()));
    let seq = prev_seq + 1;
    let (key_id, mac) = keys.audit_mac(&prev_mac, &message(seq, at, actor, action, target, outcome, &detail));
    conn.execute(
        "INSERT INTO audit (seq, at, actor, action, target, outcome, detail, key_id, mac)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![seq, at, actor, action, target, outcome, detail.to_string(), key_id, mac],
    )?;
    Ok(seq)
}

#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    pub ok: bool,
    pub events: i64,
    pub head_seq: i64,
    /// Export this with `head_seq`: it is the anchor that makes tail truncation detectable later.
    pub head_mac: String,
    pub first_failure: Option<i64>,
    pub problem: Option<String>,
}

/// Recomputes the whole chain. Detects edited, inserted, deleted-in-the-middle and reordered events.
/// `expect_seq`/`expect_mac`: a previously exported head. A shorter log means the tail was truncated; a different
/// MAC at that sequence number means the log was rewritten from there (truncated and regrown, or rolled back).
pub fn verify(
    conn: &Connection,
    keys: &Keyring,
    expect_seq: Option<i64>,
    expect_mac: Option<&str>,
) -> Result<Verification> {
    verify_range(conn, keys, 1, expect_seq, expect_mac)
}

/// Verifies the chain from event `from` to the head. The stored MAC of event `from - 1` is taken as the first link:
/// this proves the events from `from` on were neither edited, removed nor reordered, not that the earlier ones were not.
pub fn verify_from(conn: &Connection, keys: &Keyring, from: i64) -> Result<Verification> {
    verify_range(conn, keys, from.max(1), None, None)
}

pub const ANCHOR_FORMAT: &str = "guardchange-audit-anchor/v1";

/// The newest audit head, kept outside the database so that a database rolled back behind it is refused (ADR-015).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anchor {
    pub format: String,
    pub seq: i64,
    pub mac: String,
    pub at: Timestamp,
}

impl Anchor {
    pub fn of(v: &Verification, at: Timestamp) -> Self {
        Self {
            format: ANCHOR_FORMAT.to_owned(),
            seq: v.head_seq,
            mac: v.head_mac.clone(),
            at,
        }
    }
}

/// Whether the log extends `a`: the event at `a.seq` still has `a.mac`, and the events after it chain. `full` also
/// recomputes every event up to `a.seq`; without it only the stored MAC there is compared (the server's periodic
/// re-anchor, after a full check at startup).
pub fn check_anchor(conn: &Connection, keys: &Keyring, a: &Anchor, full: bool) -> Result<Verification> {
    if a.format != ANCHOR_FORMAT || a.seq < 1 {
        return Err(Error::invalid("not a guardchange audit anchor"));
    }
    if full {
        return verify(conn, keys, Some(a.seq), Some(&a.mac));
    }
    let stored: Option<Vec<u8>> = conn
        .query_row("SELECT mac FROM audit WHERE seq = ?1", [a.seq], |r| r.get(0))
        .optional()?;
    let problem = match stored {
        None => format!(
            "log ends at {}, anchor expects at least {}: rolled back or truncated",
            head_seq(conn)?,
            a.seq
        ),
        Some(m) if !hex(&m).eq_ignore_ascii_case(a.mac.trim()) => {
            "MAC differs from the anchor: the log was rewritten or rolled back from here".to_owned()
        }
        Some(_) => return verify_from(conn, keys, a.seq + 1),
    };
    Ok(Verification {
        ok: false,
        events: head_seq(conn)?,
        head_seq: head_seq(conn)?,
        head_mac: String::new(),
        first_failure: Some(a.seq),
        problem: Some(problem),
    })
}

pub fn head_seq(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM audit", [], |r| r.get(0))?)
}

fn verify_range(
    conn: &Connection,
    keys: &Keyring,
    from: i64,
    expect_seq: Option<i64>,
    expect_mac: Option<&str>,
) -> Result<Verification> {
    let mut prev: Vec<u8> = if from > 1 {
        conn.query_row("SELECT mac FROM audit WHERE seq = ?1", [from - 1], |r| r.get(0))
            .optional()?
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut st = conn.prepare(
        "SELECT seq, at, actor, action, target, outcome, detail, key_id, mac FROM audit WHERE seq >= ?1 ORDER BY seq",
    )?;
    let mut rows = st.query([from])?;
    let mut expected = from;
    let fail = |seq: i64, why: &str| (Some(seq), Some(why.to_owned()));
    let mut failure = (None, None);
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let detail: String = r.get(6)?;
        let key_id: String = r.get(7)?;
        let mac: Vec<u8> = r.get(8)?;
        if seq != expected {
            failure = fail(expected, "missing or reordered event");
            break;
        }
        let Some(detail) = canonical_detail(&detail) else {
            failure = fail(
                seq,
                "detail is not stored as GuardChange writes it: the event was modified",
            );
            break;
        };
        let msg = message(
            seq,
            r.get(1)?,
            &r.get::<_, String>(2)?,
            &r.get::<_, String>(3)?,
            &r.get::<_, String>(4)?,
            &r.get::<_, String>(5)?,
            &detail,
        );
        if !keys.audit_mac_matches(&key_id, &prev, &msg, &mac) {
            failure = fail(seq, "MAC mismatch: the event or its predecessor was modified");
            break;
        }
        prev = mac;
        if expect_seq == Some(seq)
            && let Some(m) = expect_mac
            && !hex(&prev).eq_ignore_ascii_case(m.trim())
        {
            failure = fail(
                seq,
                "MAC differs from the anchor: the log was rewritten from here (or the master key was rotated after the \
                 anchor was exported)",
            );
            break;
        }
        expected += 1;
    }
    let head_seq = expected - 1;
    if failure.0.is_none()
        && let Some(e) = expect_seq
        && head_seq < e
    {
        failure = (
            Some(head_seq + 1),
            Some(format!(
                "log ends at {head_seq}, anchor expects at least {e}: truncated"
            )),
        );
    }
    Ok(Verification {
        ok: failure.0.is_none(),
        events: head_seq,
        head_seq,
        head_mac: hex(&prev),
        first_failure: failure.0,
        problem: failure.1,
    })
}

pub fn list(conn: &Connection, after: i64, limit: i64, target_prefix: Option<&str>) -> Result<Vec<AuditEvent>> {
    let mut st = conn.prepare_cached(
        "SELECT seq, at, actor, action, target, outcome, detail FROM audit
         WHERE seq > ?1 AND (?3 IS NULL OR target = ?3 OR target LIKE ?3 || '/%' ESCAPE '\\')
         ORDER BY seq LIMIT ?2",
    )?;
    let prefix = target_prefix.map(|p| p.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let rows = st.query_map(params![after, limit, prefix], |r| {
        let detail: String = r.get(6)?;
        Ok(AuditEvent {
            seq: r.get(0)?,
            at: r.get(1)?,
            actor: r.get(2)?,
            action: r.get(3)?,
            target: r.get(4)?,
            outcome: r.get(5)?,
            detail: serde_json::from_str(&detail).unwrap_or(Value::Null),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Re-computes every MAC with the active key (master-key rotation). The caller must have verified the chain with the
/// old keys first, in the same transaction: re-chaining an unverified log would launder tampering.
pub fn rechain(conn: &Connection, keys: &Keyring) -> Result<i64> {
    let rows: Vec<(i64, i64, [String; 5])> = {
        let mut st = conn.prepare("SELECT seq, at, actor, action, target, outcome, detail FROM audit ORDER BY seq")?;
        st.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                [r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?],
            ))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let mut prev: Vec<u8> = Vec::new();
    for (seq, at, [actor, action, target, outcome, detail]) in &rows {
        let detail: Value = serde_json::from_str(detail).unwrap_or(Value::Null);
        let (key_id, mac) = keys.audit_mac(&prev, &message(*seq, *at, actor, action, target, outcome, &detail));
        conn.execute(
            "UPDATE audit SET key_id = ?2, mac = ?3 WHERE seq = ?1",
            params![seq, key_id, mac],
        )?;
        prev = mac;
    }
    Ok(rows.len() as i64)
}

/// Checks only the newest event: cheap, run at every open. A wrong master key fails here first.
pub fn verify_head(conn: &Connection, keys: &Keyring) -> Result<bool> {
    let mut st = conn.prepare(
        "SELECT seq, at, actor, action, target, outcome, detail, key_id, mac FROM audit ORDER BY seq DESC LIMIT 2",
    )?;
    let rows: Vec<_> = st
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                [
                    r.get::<_, String>(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ],
                r.get::<_, Vec<u8>>(8)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let Some((seq, at, [actor, action, target, outcome, detail, key_id], mac)) = rows.first() else {
        return Ok(true);
    };
    let prev = rows.get(1).map(|r| r.3.clone()).unwrap_or_default();
    let detail: Value = serde_json::from_str(detail).unwrap_or(Value::Null);
    Ok(keys.audit_mac_matches(
        key_id,
        &prev,
        &message(*seq, *at, actor, action, target, outcome, &detail),
        mac,
    ))
}
