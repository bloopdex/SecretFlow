//! The audit anchor file (ADR-015): the newest audit head, kept where whoever can replace the database cannot.

use std::path::Path;

use guardchange_core::audit::{Anchor, Verification};
use guardchange_core::model::now;
use guardchange_core::service::Service;

use crate::client::{CliError, exit};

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

/// Anchors the head of `v`. Owner-only, atomic. Refuses a log that does not verify and, unless `backwards` (an
/// audited reset), a head older than the one already anchored: an anchor only moves forward.
pub fn write(path: &Path, v: &Verification, backwards: bool) -> Result<Anchor, CliError> {
    if !v.ok {
        return Err(CliError::new(
            exit::FAILED,
            format!(
                "not anchoring: the audit chain does not verify ({})",
                v.problem.as_deref().unwrap_or("unknown problem")
            ),
        ));
    }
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

/// The database must extend the anchor in `path`, with the whole chain verified. A missing file is refused too:
/// otherwise deleting it would switch the check off.
pub fn require(svc: &Service, path: &Path) -> Result<Anchor, CliError> {
    let a = read(path)?.ok_or_else(|| {
        CliError::new(
            exit::FAILED,
            format!(
                "audit anchor {} does not exist. Create it with `guardchange server anchor --anchor-file ...`; if \
                 it was lost, recreate it with `--reset --reason ...` (docs/operations.md, Audit anchors)",
                path.display()
            ),
        )
    })?;
    let v = svc.check_anchor(&a, true)?;
    if !v.ok {
        return Err(refused(path, &v));
    }
    Ok(a)
}

pub fn refused(path: &Path, v: &Verification) -> CliError {
    CliError::new(
        exit::FAILED,
        format!(
            "the database does not extend the audit anchor {} ({}): it was rolled back or its log rewritten. Restore \
             the newest backup; if this database is the intended one, run `guardchange server anchor --reset --reason \
             ...` (docs/operations.md)",
            path.display(),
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
