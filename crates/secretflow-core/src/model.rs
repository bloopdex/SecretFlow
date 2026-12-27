//! The canonical domain model (docs/design.md). Every other module speaks these types.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::Error;

/// Maximum path length and depth. Paths are identities: they appear in URLs, grants and audit events.
pub const MAX_PATH_LEN: usize = 200;
pub const MAX_PATH_SEGMENTS: usize = 8;

/// A validated secret path such as `database/production`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct SecretPath(String);

impl SecretPath {
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.is_empty() || s.len() > MAX_PATH_LEN {
            return Err(Error::invalid("path must be 1-200 characters"));
        }
        let segments: Vec<&str> = s.split('/').collect();
        if segments.len() > MAX_PATH_SEGMENTS {
            return Err(Error::invalid("path has more than 8 segments"));
        }
        for seg in segments {
            if !valid_segment(seg) {
                return Err(Error::invalid(
                    "path segments must be non-empty and use only a-z, 0-9, '_', '-', '.' (not '.' or '..')",
                ));
            }
        }
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }
}

impl fmt::Display for SecretPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
}

/// Identity and environment names share one grammar: a single path segment.
pub fn validate_name(kind: &str, s: &str) -> Result<(), Error> {
    if s.len() <= 64 && valid_segment(s) {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "{kind} must be 1-64 characters of a-z, 0-9, '_', '-', '.'"
        )))
    }
}

/// Implements `as_str`/`parse` and serde for a C-like enum, so the database, the API and the CLI share one spelling.
macro_rules! named_enum {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            pub fn as_str(self) -> &'static str { match self { $($name::$variant => $text),+ } }
            pub fn parse(s: &str) -> Result<Self, Error> {
                match s {
                    $($text => Ok($name::$variant),)+
                    _ => Err(Error::invalid(format!(concat!("unknown ", stringify!($name), " '{}'"), s))),
                }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(self.as_str()) }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                $name::parse(&s).map_err(|e| serde::de::Error::custom(e.message))
            }
        }
    };
}

named_enum!(IdentityKind { User => "user", Application => "application", Service => "service" });
named_enum!(SecretState { Active => "active", Revoked => "revoked" });
named_enum!(VersionState { Staged => "staged", Current => "current", Previous => "previous", Revoked => "revoked" });
named_enum!(Action {
    Read => "read", List => "list", Write => "write", Rotate => "rotate",
    Revoke => "revoke", Admin => "admin", Audit => "audit",
});
named_enum!(RotationState {
    Staged => "staged", Adopting => "adopting", Adopted => "adopted",
    Completed => "completed", Cancelled => "cancelled",
});
named_enum!(Evidence { None => "none", Fetched => "fetched", Acknowledged => "acknowledged" });

/// Unix seconds. One time representation everywhere; formatted to RFC 3339 only at the edges.
pub type Timestamp = i64;

pub fn now() -> Timestamp {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn rfc3339(t: Timestamp) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| t.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct Identity {
    pub name: String,
    pub kind: IdentityKind,
    pub disabled: bool,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize)]
pub struct Secret {
    pub path: SecretPath,
    pub environment: String,
    pub description: String,
    pub owner: String,
    pub state: SecretState,
    pub max_age_days: Option<i64>,
    pub current_version: Option<i64>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    /// Revocation and forced completion need a second identity's approval (ADR-011).
    pub approval_required: bool,
}

/// A request for a second identity to approve a protected operation. `state`: pending, executed, rejected, expired.
#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: i64,
    pub path: SecretPath,
    pub operation: String,
    pub version: Option<i64>,
    pub reason: String,
    pub requested_by: String,
    pub state: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub decided_by: Option<String>,
    pub decided_at: Option<Timestamp>,
    /// For rotation operations: the rotation the request was made for. Approving fails if it is no longer open.
    pub rotation_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Version {
    pub number: i64,
    pub state: VersionState,
    pub created_by: String,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub id: i64,
    pub identity: String,
    pub actions: Vec<Action>,
    pub path: String,
    pub environment: Option<String>,
    pub expires_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Consumer {
    pub identity: String,
    pub explicit: bool,
    pub last_fetched_version: Option<i64>,
    pub last_fetched_at: Option<Timestamp>,
    pub last_acked_version: Option<i64>,
    pub last_acked_at: Option<Timestamp>,
}

impl Consumer {
    /// The strongest evidence this consumer has for `version`.
    pub fn evidence_for(&self, version: i64) -> Evidence {
        if self.last_acked_version.is_some_and(|v| v >= version) {
            Evidence::Acknowledged
        } else if self.last_fetched_version.is_some_and(|v| v >= version) {
            Evidence::Fetched
        } else {
            Evidence::None
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Rotation {
    pub id: i64,
    pub path: SecretPath,
    pub from_version: Option<i64>,
    pub to_version: i64,
    pub state: RotationState,
    pub reason: String,
    pub initiated_by: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub forced: bool,
    /// Adoption deadline. When it passes with consumers pending, the rotation is reported, never auto-revoked.
    pub adopt_by: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub at: Timestamp,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_grammar() {
        for ok in ["a", "database/production", "x.y/z-1/_q", "a/b/c/d/e/f/g/h"] {
            assert!(SecretPath::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            "A",
            "a/../b",
            "..",
            ".",
            "a b",
            "a:b",
            "a\\b",
            "é",
            "a/b/c/d/e/f/g/h/i",
            "a%2fb",
        ] {
            assert!(SecretPath::parse(bad).is_err(), "{bad}");
        }
        assert!(SecretPath::parse(&"a".repeat(201)).is_err());
    }

    #[test]
    fn evidence_prefers_acknowledgement_and_counts_newer_versions() {
        let mut c = Consumer {
            identity: "api".into(),
            explicit: true,
            last_fetched_version: None,
            last_fetched_at: None,
            last_acked_version: None,
            last_acked_at: None,
        };
        assert_eq!(c.evidence_for(2), Evidence::None);
        c.last_fetched_version = Some(1);
        assert_eq!(c.evidence_for(2), Evidence::None);
        c.last_fetched_version = Some(3);
        assert_eq!(c.evidence_for(2), Evidence::Fetched);
        c.last_acked_version = Some(2);
        assert_eq!(c.evidence_for(2), Evidence::Acknowledged);
    }

    #[test]
    fn enums_round_trip() {
        for a in Action::ALL {
            assert_eq!(Action::parse(a.as_str()).unwrap(), *a);
        }
        assert!(Action::parse("READ").is_err());
    }
}
