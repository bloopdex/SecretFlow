//! Where the audit head is kept outside the database: the anchor file (ADR-015) or the object-storage witness
//! (ADR-022). Either must be out of reach of whoever can replace the database.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use guardchange_core::audit::{Anchor, Verification};
use guardchange_core::model::now;
use guardchange_core::service::Service;

use crate::client::{CliError, exit};
use crate::witness::Witness;

pub enum Place {
    File(PathBuf),
    Witness(Arc<Witness>),
}

impl Place {
    /// `--anchor-file` or `--witness-file` (clap refuses both).
    pub fn from_args(file: Option<&PathBuf>, witness: Option<&PathBuf>) -> Result<Option<Self>, CliError> {
        Ok(match (file, witness) {
            (Some(f), _) => Some(Place::File(f.clone())),
            (None, Some(w)) => {
                Some(Place::Witness(Arc::new(Witness::load(w).map_err(|e| {
                    CliError::new(exit::USAGE, format!("audit witness: {e}"))
                })?)))
            }
            (None, None) => None,
        })
    }

    pub fn describe(&self) -> String {
        match self {
            Place::File(p) => p.display().to_string(),
            Place::Witness(w) => w.describe().to_owned(),
        }
    }

    pub fn is_witness(&self) -> bool {
        matches!(self, Place::Witness(_))
    }

    /// The anchor a database whose audit head is `head` must extend: the file's, or the witness's newest entry.
    pub fn read(&self, head: i64) -> Result<Option<Anchor>, CliError> {
        match self {
            Place::File(p) => read(p),
            Place::Witness(w) => w.latest(head).map_err(|e| CliError::new(exit::FAILED, e)),
        }
    }

    /// Anchors the head of `v`. Refuses a log that does not verify and, unless `backwards` (an audited reset), a head
    /// older than the one already anchored. A witness never goes backwards, even on a reset: entries newer than the
    /// head must be removed by a bucket administrator first.
    pub fn write(&self, v: &Verification, backwards: bool) -> Result<Anchor, CliError> {
        match self {
            Place::File(p) => write(p, v, backwards),
            Place::Witness(w) => {
                verified(v)?;
                self.forward_from(v.head_seq)?;
                w.put(v, now()).map_err(|e| CliError::new(exit::FAILED, e))
            }
        }
    }

    /// A witness refuses to anchor `head` while it holds entries for later events (a file can be reset backwards).
    pub fn forward_from(&self, head: i64) -> Result<(), CliError> {
        let Place::Witness(w) = self else { return Ok(()) };
        let newer = w.newer(head).map_err(|e| CliError::new(exit::FAILED, e))?;
        match (newer.first(), newer.last()) {
            (Some(first), Some(last)) => Err(CliError::new(
                exit::CONFLICT,
                format!(
                    "{} holds {} entries newer than this head ({head}), {first} to {last}: not anchoring backwards. \
                     If this database is the intended one, a bucket administrator must remove them (the server's \
                     credential cannot; docs/operations.md, Audit witness)",
                    w.describe(),
                    newer.len(),
                ),
            )),
            _ => Ok(()),
        }
    }
}

pub fn read(path: &Path) -> Result<Option<Anchor>, CliError> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| CliError::new(exit::FAILED, format!("{} is not an audit anchor: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::new(
            exit::FAILED,
            format!("cannot read {}: {e}", path.display()),
        )),
    }
}

fn verified(v: &Verification) -> Result<(), CliError> {
    if v.ok {
        return Ok(());
    }
    Err(CliError::new(
        exit::FAILED,
        format!(
            "not anchoring: the audit chain does not verify ({})",
            v.problem.as_deref().unwrap_or("unknown problem")
        ),
    ))
}

/// Anchors the head of `v` in a file. Owner-only, atomic.
fn write(path: &Path, v: &Verification, backwards: bool) -> Result<Anchor, CliError> {
    verified(v)?;
    if !backwards
        && let Ok(Some(current)) = read(path)
        && current.seq > v.head_seq
    {
        return Err(CliError::new(
            exit::CONFLICT,
            format!(
                "{} already anchors event {}, newer than this head ({}): not moving it backwards",
                path.display(),
                current.seq,
                v.head_seq
            ),
        ));
    }
    let a = Anchor::of(v, now());
    crate::write_private(path, &serde_json::to_vec_pretty(&a).expect("JSON"), true)?;
    Ok(a)
}

/// The database must extend the anchor, with the whole chain verified. A missing anchor (or an empty witness) is
/// refused too: otherwise deleting it would switch the check off.
pub fn require(svc: &Service, place: &Place) -> Result<Anchor, CliError> {
    let a = place.read(svc.audit_head()?)?.ok_or_else(|| {
        CliError::new(
            exit::FAILED,
            format!(
                "audit anchor {} {}. Create it with `guardchange server anchor`; if it was lost, recreate it with \
                 `--reset --reason ...` (docs/operations.md, Audit anchors)",
                place.describe(),
                if place.is_witness() {
                    "holds no entry"
                } else {
                    "does not exist"
                }
            ),
        )
    })?;
    let v = svc.check_anchor(&a, true)?;
    if !v.ok {
        return Err(refused(place, &v));
    }
    Ok(a)
}

pub fn refused(place: &Place, v: &Verification) -> CliError {
    CliError::new(
        exit::FAILED,
        format!(
            "the database does not extend the audit anchor {} ({}): it was rolled back or its log rewritten. Restore \
             the newest backup; if this database is the intended one, run `guardchange server anchor --reset --reason \
             ...` (docs/operations.md)",
            place.describe(),
            v.problem.as_deref().unwrap_or("unknown problem")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(seq: i64) -> Verification {
        Verification {
            ok: true,
            events: seq,
            head_seq: seq,
            head_mac: "ab".repeat(32),
            first_failure: None,
            problem: None,
        }
    }

    #[test]
    fn an_anchor_only_moves_forward_and_survives_a_stale_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.json");
        // What a process with this pid leaves when killed mid-write; a restarted container reuses the pid.
        std::fs::write(dir.path().join(format!(".anchor.json.tmp-{}", std::process::id())), "x").unwrap();
        write(&path, &head(5), false).unwrap();
        assert_eq!(read(&path).unwrap().unwrap().seq, 5);
        assert_eq!(write(&path, &head(4), false).unwrap_err().code, exit::CONFLICT);
        write(&path, &head(5), false).unwrap();
        write(&path, &head(3), true).unwrap(); // an audited reset
        let failed = Verification { ok: false, ..head(9) };
        assert!(write(&path, &failed, false).is_err());
        assert_eq!(read(&path).unwrap().unwrap().seq, 3);
    }
}
