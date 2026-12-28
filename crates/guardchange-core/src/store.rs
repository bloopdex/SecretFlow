//! SQLite persistence (ADR-004): connection setup, numbered migrations and row mapping. The store never sees
//! plaintext values; it receives `Sealed` blobs from `crypto`.

use rusqlite::{Connection, OptionalExtension, Row, params};
use std::path::Path;

use crate::crypto::Sealed;
use crate::error::{Error, Result};
use crate::model::*;

/// Each entry upgrades the schema by one version; `PRAGMA user_version` records how many have been applied.
/// Never edit a released migration: append a new one.
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE identities (
    name        TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    disabled    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL
) STRICT;
CREATE TABLE tokens (
    id          INTEGER PRIMARY KEY,
    identity    TEXT NOT NULL REFERENCES identities(name),
    digest      TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER,
    revoked     INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE grants (
    id          INTEGER PRIMARY KEY,
    identity    TEXT NOT NULL REFERENCES identities(name),
    actions     TEXT NOT NULL,
    path        TEXT NOT NULL,
    environment TEXT,
    expires_at  INTEGER,
    created_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL
) STRICT;
CREATE INDEX grants_identity ON grants(identity);
CREATE TABLE secrets (
    path         TEXT PRIMARY KEY,
    environment  TEXT NOT NULL,
    description  TEXT NOT NULL,
    owner        TEXT NOT NULL,
    state        TEXT NOT NULL,
    max_age_days INTEGER,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
) STRICT;
CREATE TABLE versions (
    path        TEXT NOT NULL REFERENCES secrets(path),
    number      INTEGER NOT NULL,
    state       TEXT NOT NULL,
    key_id      TEXT NOT NULL,
    dek         BLOB NOT NULL,
    value       BLOB NOT NULL,
    created_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER,
    PRIMARY KEY (path, number)
) STRICT;
CREATE UNIQUE INDEX versions_one_current ON versions(path) WHERE state = 'current';
CREATE TABLE consumers (
    path                 TEXT NOT NULL REFERENCES secrets(path),
    identity             TEXT NOT NULL REFERENCES identities(name),
    explicit             INTEGER NOT NULL,
    last_fetched_version INTEGER,
    last_fetched_at      INTEGER,
    last_acked_version   INTEGER,
    last_acked_at        INTEGER,
    PRIMARY KEY (path, identity)
) STRICT;
CREATE TABLE rotations (
    id              INTEGER PRIMARY KEY,
    path            TEXT NOT NULL REFERENCES secrets(path),
    from_version    INTEGER,
    to_version      INTEGER NOT NULL,
    state           TEXT NOT NULL,
    reason          TEXT NOT NULL,
    initiated_by    TEXT NOT NULL,
    idempotency_key TEXT,
    forced          INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX rotations_one_open ON rotations(path) WHERE state IN ('staged', 'adopting', 'adopted');
CREATE UNIQUE INDEX rotations_idempotency ON rotations(path, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE TABLE audit (
    seq     INTEGER PRIMARY KEY,
    at      INTEGER NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail  TEXT NOT NULL,
    key_id  TEXT NOT NULL,
    mac     BLOB NOT NULL
) STRICT;
"#,
    r#"
ALTER TABLE rotations ADD COLUMN adopt_by INTEGER;
ALTER TABLE rotations ADD COLUMN deadline_reported_at INTEGER;
"#,
    r#"
ALTER TABLE secrets ADD COLUMN approval_required INTEGER NOT NULL DEFAULT 0;
CREATE TABLE approvals (
    id           INTEGER PRIMARY KEY,
    path         TEXT NOT NULL REFERENCES secrets(path),
    operation    TEXT NOT NULL,
    version      INTEGER,
    reason       TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    state        TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    decided_by   TEXT,
    decided_at   INTEGER
) STRICT;
"#,
    r#"
ALTER TABLE approvals ADD COLUMN rotation_id INTEGER;
"#,
    r#"
ALTER TABLE tokens ADD COLUMN mac BLOB;
"#,
    // ADR-012: one row, pointing at the authz.sealed audit event that carries the same MAC.
    r#"
CREATE TABLE authz_seal (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    seq  INTEGER NOT NULL,
    mac  BLOB NOT NULL
) STRICT;
-- The token that issued this one for its own identity: revoking a token revokes what it issued.
ALTER TABLE tokens ADD COLUMN parent INTEGER;
"#,
    // ADR-016: the seal also covers the lifecycle state. No schema change; the upgrade re-seals in `Service::open`.
    "",
    // ADR-020: one row per exchanged OIDC token, keyed by its issuer-scoped jti digest, kept until both the JWT and
    // the token it bought have expired. Not sealed. IF NOT EXISTS: a database whose `user_version` alone was rewritten
    // still opens; SQLite stores the statement without the clause, so the schema check (ADR-012) is unchanged.
    r#"
CREATE TABLE IF NOT EXISTS oidc_exchanges (
    jti_digest TEXT PRIMARY KEY,
    token_id   INTEGER NOT NULL,
    keep_until INTEGER NOT NULL
) STRICT;
"#,
];

pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

pub fn open(path: &Path) -> Result<Connection> {
    // Owner-only before SQLite writes anything: the database, and on Windows its -wal and -shm, which SQLite creates
    // lazily and without copying the database's permissions (on Unix it gives them the database's mode).
    let suffixes: &[&str] = if cfg!(windows) { &["", "-wal", "-shm"] } else { &[""] };
    for ext in suffixes {
        let mut f = path.as_os_str().to_owned();
        f.push(ext);
        private(Path::new(&f))?;
    }
    let conn = Connection::open(path)?;
    configure(&conn)?;
    Ok(conn)
}

/// `create_private`, or `restrict` when the file exists. An empty database, -wal or -shm file is valid.
fn private(path: &Path) -> Result<()> {
    match create_private(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => restrict(path, 0o600),
        Err(e) => Err(Error::internal(format!("cannot create {}: {e}", path.display()))),
    }
}

/// Creates `path`, which must not exist, so that only the owner can ever open it: mode 0600 on Unix; on Windows an
/// exclusive handle (no sharing) is held while the ACL and owner are set, so nobody can open it in between and keep
/// a handle (ADR-013).
pub fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let file = opts.open(path)?;
    #[cfg(windows)]
    if let Err(e) = windows_acl::restrict(path) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(std::io::Error::other(e.message));
    }
    Ok(file)
}

/// Makes the directory entry of `path` durable: after a crash, a file that was synced and then created or renamed is
/// otherwise only probably there. Unix only; NTFS journals its metadata, and Windows cannot fsync a directory handle.
pub fn sync_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Owner-only access on Unix: the database holds sealed values, token digests and the authorization tables.
/// shortcut: no ACLs on Windows (docs/limitations.md); add them if Windows servers become a deployment target.
pub fn restrict(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| {
            Error::internal(format!(
                "cannot restrict permissions of {}: {}",
                path.display(),
                e.kind()
            ))
        })?;
    }
    #[cfg(windows)]
    {
        let _ = mode;
        windows_acl::restrict(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (path, mode);
    Ok(())
}

/// Why `path` is not owner-only, or `None` when it is; inspects, never changes (ADR-018). Unix: no group or other
/// bits. Windows: exactly one ACL entry, with full control, as `restrict` leaves it (ADR-013).
pub fn private_problem(path: &Path) -> Result<Option<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| Error::invalid(format!("cannot inspect {}: {}", path.display(), e.kind())))?
            .permissions()
            .mode();
        Ok((mode & 0o077 != 0).then(|| format!("mode {:o}: group or others have access", mode & 0o777)))
    }
    #[cfg(windows)]
    {
        windows_acl::problem(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(None)
    }
}

/// Windows (ADR-013): replaces the ACL with one entry, full control for the user running this process; on a
/// directory the entry is inherited by everything created in it. Others, including administrators, lose access, as
/// with mode 0600/0700 (administrators can still take ownership, as root can read anything).
#[cfg(windows)]
mod windows_acl {
    use crate::error::{Error, Result};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    // shortcut: runs icacls.exe and whoami.exe from System32 because the workspace forbids unsafe code (no Win32
    // FFI); move to a safe, maintained ACL crate if one appears.
    fn system32(exe: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join(exe)
    }

    fn current_sid() -> std::result::Result<String, String> {
        let out = Command::new(system32("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .map_err(|e| format!("cannot run whoami.exe: {}", e.kind()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let sid = text.trim().rsplit(',').next().unwrap_or("").trim_matches('"');
        if out.status.success() && sid.starts_with("S-1-") && sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            Ok(sid.to_owned())
        } else {
            Err("cannot determine the current user's SID (whoami /user)".into())
        }
    }

    pub fn restrict(path: &Path) -> Result<()> {
        static SID: OnceLock<std::result::Result<String, String>> = OnceLock::new();
        let sid = SID
            .get_or_init(current_sid)
            .as_ref()
            .map_err(|e| Error::internal(e.clone()))?;
        let inherit = if path.is_dir() { "(OI)(CI)" } else { "" };
        // Absolute, so that a relative path can never be read as an icacls option.
        let path = std::path::absolute(path).map_err(|e| Error::internal(format!("bad path: {}", e.kind())))?;
        // Then take ownership: an owner keeps the right to change the ACL, so a file or directory someone else
        // created first (say under C:\ProgramData) would otherwise stay theirs to reopen.
        let icacls = |args: &[&str]| {
            Command::new(system32("icacls.exe"))
                .arg(&path)
                .args(args)
                .output()
                .map_err(|e| Error::internal(format!("cannot run icacls.exe: {}", e.kind())))
        };
        let fail = |why: String| {
            Error::internal(format!(
                "cannot restrict the ACL of {} ({why}); keep GuardChange data on an NTFS volume",
                path.display()
            ))
        };
        let run = |args: &[&str]| -> Result<String> {
            let out = icacls(args)?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                Err(fail(format!("icacls exit {:?}", out.status.code())))
            }
        };
        let grant = format!("*{sid}:{inherit}(F)");
        run(&["/inheritance:r", "/grant:r", &grant, "/q"])?;
        run(&["/setowner", &format!("*{sid}"), "/q"])?;
        // /inheritance:r drops inherited entries and /grant:r replaces only ours: explicit entries for others (a
        // creator's default ACL, an earlier grant) survive. Remove them by the names icacls prints, then re-grant.
        let mut names = entries(&run(&[])?, &path.to_string_lossy());
        if names.len() != 1 {
            let mut args = vec!["/remove"];
            args.extend(names.iter().map(String::as_str));
            run(&args)?;
            run(&["/grant:r", &grant, "/q"])?;
            names = entries(&run(&[])?, &path.to_string_lossy());
        }
        // Verified, not assumed: exactly one entry, ours, full control.
        if names.len() == 1 {
            Ok(())
        } else {
            Err(fail(format!("{} entries remain", names.len())))
        }
    }

    pub fn problem(path: &Path) -> Result<Option<String>> {
        let path = std::path::absolute(path).map_err(|e| Error::internal(format!("bad path: {}", e.kind())))?;
        let out = Command::new(system32("icacls.exe"))
            .arg(&path)
            .output()
            .map_err(|e| Error::internal(format!("cannot run icacls.exe: {}", e.kind())))?;
        if !out.status.success() {
            return Err(Error::invalid(format!("cannot inspect the ACL of {}", path.display())));
        }
        // Principal names are localized, the `:(F)` form is not.
        let listing = String::from_utf8_lossy(&out.stdout);
        let acl: Vec<&str> = listing.lines().filter(|l| l.contains(":(")).collect();
        Ok(match acl.as_slice() {
            [one] if one.trim_end().ends_with("(F)") && !one.contains("(DENY)") => None,
            _ => Some(format!(
                "{} ACL entries; expected exactly one, full control for the owner",
                acl.len()
            )),
        })
    }

    /// The principals of an `icacls PATH` listing, as icacls accepts them back (`*SID` when a SID is unnamed).
    fn entries(listing: &str, path: &str) -> Vec<String> {
        listing
            .lines()
            .filter_map(|l| {
                let l = l.strip_prefix(path).unwrap_or(l);
                let name = l[..l.find(":(")?].trim();
                Some(if name.starts_with("S-1-") {
                    format!("*{name}")
                } else {
                    name.to_owned()
                })
            })
            .collect()
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn listing_names_are_parsed() {
            let listing = "C:\\d\\f.db NT AUTHORITY\\SYSTEM:(I)(F)\n             S-1-5-21-1-2-3-1001:(F)\n\nSuccessfully processed 1 files; Failed processing 0 files\n";
            assert_eq!(
                super::entries(listing, "C:\\d\\f.db"),
                ["NT AUTHORITY\\SYSTEM", "*S-1-5-21-1-2-3-1001"]
            );
        }
    }
}

fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Overwrite deleted content so revoked-and-deleted sealed blobs do not linger in free pages.
    conn.pragma_update(None, "secure_delete", "ON")?;
    // Schema objects (triggers, views) may not call functions with side effects; the schema itself is verified too.
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    Ok(())
}

pub fn schema_version(conn: &Connection) -> Result<i64> {
    Ok(conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

/// Applies pending migrations in one transaction. Refuses a database written by a newer GuardChange.
/// Returns the schema version the database had before.
pub fn migrate(conn: &mut Connection) -> Result<i64> {
    let tx = conn.transaction()?;
    let prior = migrate_in(&tx)?;
    tx.commit()?;
    Ok(prior)
}

/// `migrate` inside the caller's transaction, so that work depending on the upgrade commits with it.
pub fn migrate_in(tx: &Connection) -> Result<i64> {
    let current = schema_version(tx)?;
    if current > SCHEMA_VERSION {
        return Err(Error::conflict(
            "schema_too_new",
            format!(
                "database schema {current} is newer than this binary supports ({SCHEMA_VERSION}); upgrade GuardChange"
            ),
        ));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
    }
    Ok(current)
}

pub fn identity(conn: &Connection, name: &str) -> Result<Option<Identity>> {
    Ok(conn
        .query_row(
            "SELECT name, kind, disabled, created_at FROM identities WHERE name = ?1",
            [name],
            map_identity,
        )
        .optional()?)
}

pub fn map_identity(r: &Row) -> rusqlite::Result<Identity> {
    Ok(Identity {
        name: r.get(0)?,
        kind: parse_col(r, 1, IdentityKind::parse)?,
        disabled: r.get(2)?,
        created_at: r.get(3)?,
    })
}

pub fn grants_of(conn: &Connection, identity: &str) -> Result<Vec<Grant>> {
    let mut st = conn.prepare_cached(
        "SELECT id, identity, actions, path, environment, expires_at FROM grants WHERE identity = ?1 ORDER BY id",
    )?;
    let rows = st.query_map([identity], map_grant)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn map_grant(r: &Row) -> rusqlite::Result<Grant> {
    let actions: String = r.get(2)?;
    Ok(Grant {
        id: r.get(0)?,
        identity: r.get(1)?,
        actions: actions
            .split(',')
            .map(Action::parse)
            .collect::<Result<_>>()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, e.into()))?,
        path: r.get(3)?,
        environment: r.get(4)?,
        expires_at: r.get(5)?,
    })
}

const SECRET_COLS: &str = "s.path, s.environment, s.description, s.owner, s.state, s.max_age_days, \
     (SELECT number FROM versions v WHERE v.path = s.path AND v.state = 'current'), s.created_at, s.updated_at, \
     s.approval_required";

pub fn secret(conn: &Connection, path: &str) -> Result<Option<Secret>> {
    Ok(conn
        .query_row(
            &format!("SELECT {SECRET_COLS} FROM secrets s WHERE s.path = ?1"),
            [path],
            map_secret,
        )
        .optional()?)
}

pub fn all_secrets(conn: &Connection) -> Result<Vec<Secret>> {
    let mut st = conn.prepare_cached(&format!("SELECT {SECRET_COLS} FROM secrets s ORDER BY s.path"))?;
    let rows = st.query_map([], map_secret)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn map_secret(r: &Row) -> rusqlite::Result<Secret> {
    Ok(Secret {
        path: parse_col(r, 0, SecretPath::parse)?,
        environment: r.get(1)?,
        description: r.get(2)?,
        owner: r.get(3)?,
        state: parse_col(r, 4, SecretState::parse)?,
        max_age_days: r.get(5)?,
        current_version: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
        approval_required: r.get(9)?,
    })
}

const APPROVAL_COLS: &str = "id, path, operation, version, reason, requested_by, state, created_at, expires_at, decided_by, decided_at, rotation_id";

pub fn approval(conn: &Connection, id: i64) -> Result<Option<Approval>> {
    Ok(conn
        .query_row(
            &format!("SELECT {APPROVAL_COLS} FROM approvals WHERE id = ?1"),
            [id],
            map_approval,
        )
        .optional()?)
}

pub fn approvals(conn: &Connection, limit: i64) -> Result<Vec<Approval>> {
    let mut st = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLS} FROM approvals ORDER BY id DESC LIMIT ?1"
    ))?;
    let rows = st.query_map([limit], map_approval)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn map_approval(r: &Row) -> rusqlite::Result<Approval> {
    Ok(Approval {
        id: r.get(0)?,
        path: parse_col(r, 1, SecretPath::parse)?,
        operation: r.get(2)?,
        version: r.get(3)?,
        reason: r.get(4)?,
        requested_by: r.get(5)?,
        state: r.get(6)?,
        created_at: r.get(7)?,
        expires_at: r.get(8)?,
        decided_by: r.get(9)?,
        decided_at: r.get(10)?,
        rotation_id: r.get(11)?,
    })
}

pub fn versions(conn: &Connection, path: &str) -> Result<Vec<Version>> {
    let mut st = conn.prepare_cached(
        "SELECT number, state, created_by, created_at, expires_at FROM versions WHERE path = ?1 ORDER BY number DESC",
    )?;
    let rows = st.query_map([path], |r| {
        Ok(Version {
            number: r.get(0)?,
            state: parse_col(r, 1, VersionState::parse)?,
            created_by: r.get(2)?,
            created_at: r.get(3)?,
            expires_at: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn version_sealed(conn: &Connection, path: &str, number: i64) -> Result<Option<(VersionState, Sealed)>> {
    Ok(conn
        .query_row(
            "SELECT state, key_id, dek, value FROM versions WHERE path = ?1 AND number = ?2",
            params![path, number],
            |r| {
                Ok((
                    parse_col(r, 0, VersionState::parse)?,
                    Sealed {
                        key_id: r.get(1)?,
                        dek: r.get(2)?,
                        value: r.get(3)?,
                    },
                ))
            },
        )
        .optional()?)
}

#[allow(clippy::too_many_arguments)] // one column each; a struct would only be built to be unpacked here
pub fn insert_version(
    conn: &Connection,
    path: &str,
    number: i64,
    state: VersionState,
    sealed: &Sealed,
    by: &str,
    now: Timestamp,
    expires_at: Option<Timestamp>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO versions (path, number, state, key_id, dek, value, created_by, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            path,
            number,
            state.as_str(),
            sealed.key_id,
            sealed.dek,
            sealed.value,
            by,
            now,
            expires_at
        ],
    )?;
    Ok(())
}

pub fn set_version_state(conn: &Connection, path: &str, number: i64, state: VersionState) -> Result<()> {
    conn.execute(
        "UPDATE versions SET state = ?3 WHERE path = ?1 AND number = ?2",
        params![path, number, state.as_str()],
    )?;
    Ok(())
}

pub fn consumers(conn: &Connection, path: &str) -> Result<Vec<Consumer>> {
    let mut st = conn.prepare_cached(
        "SELECT identity, explicit, last_fetched_version, last_fetched_at, last_acked_version, last_acked_at
         FROM consumers WHERE path = ?1 ORDER BY identity",
    )?;
    let rows = st.query_map([path], |r| {
        Ok(Consumer {
            identity: r.get(0)?,
            explicit: r.get(1)?,
            last_fetched_version: r.get(2)?,
            last_fetched_at: r.get(3)?,
            last_acked_version: r.get(4)?,
            last_acked_at: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

const ROTATION_COLS: &str =
    "id, path, from_version, to_version, state, reason, initiated_by, created_at, updated_at, forced, adopt_by";

pub fn open_rotation(conn: &Connection, path: &str) -> Result<Option<Rotation>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {ROTATION_COLS} FROM rotations WHERE path = ?1 AND state IN ('staged', 'adopting', 'adopted')"
            ),
            [path],
            map_rotation,
        )
        .optional()?)
}

pub fn rotation_by_key(conn: &Connection, path: &str, key: &str) -> Result<Option<Rotation>> {
    Ok(conn
        .query_row(
            &format!("SELECT {ROTATION_COLS} FROM rotations WHERE path = ?1 AND idempotency_key = ?2"),
            [path, key],
            map_rotation,
        )
        .optional()?)
}

pub fn rotation(conn: &Connection, id: i64) -> Result<Option<Rotation>> {
    Ok(conn
        .query_row(
            &format!("SELECT {ROTATION_COLS} FROM rotations WHERE id = ?1"),
            [id],
            map_rotation,
        )
        .optional()?)
}

pub fn rotations(conn: &Connection, path: Option<&str>, limit: i64) -> Result<Vec<Rotation>> {
    let mut st = conn.prepare_cached(&format!(
        "SELECT {ROTATION_COLS} FROM rotations WHERE ?1 IS NULL OR path = ?1 ORDER BY id DESC LIMIT ?2"
    ))?;
    let rows = st.query_map(params![path, limit], map_rotation)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn map_rotation(r: &Row) -> rusqlite::Result<Rotation> {
    Ok(Rotation {
        id: r.get(0)?,
        path: parse_col(r, 1, SecretPath::parse)?,
        from_version: r.get(2)?,
        to_version: r.get(3)?,
        state: parse_col(r, 4, RotationState::parse)?,
        reason: r.get(5)?,
        initiated_by: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
        forced: r.get(9)?,
        adopt_by: r.get(10)?,
    })
}

pub fn set_rotation_state(conn: &Connection, id: i64, state: RotationState, now: Timestamp) -> Result<()> {
    conn.execute(
        "UPDATE rotations SET state = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, state.as_str(), now],
    )?;
    Ok(())
}

fn parse_col<T>(r: &Row, i: usize, f: impl Fn(&str) -> Result<T>) -> rusqlite::Result<T> {
    let s: String = r.get(i)?;
    f(&s).map_err(|e| rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, e.into()))
}

#[cfg(test)]
mod tests {
    /// One explicit entry, nothing inherited: the language-independent part of `icacls` output.
    #[cfg(windows)]
    pub fn acl_entries(path: &std::path::Path) -> Vec<String> {
        let out = std::process::Command::new("icacls").arg(path).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(":("))
            .map(|l| l.trim().to_owned())
            .collect()
    }

    #[cfg(windows)]
    #[test]
    fn the_database_and_its_wal_are_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sf.db");
        let c = super::open(&db).unwrap();
        c.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
        for p in [db.clone(), dir.path().join("sf.db-wal"), dir.path().join("sf.db-shm")] {
            let acl = acl_entries(&p);
            assert!(
                acl.len() == 1 && !acl[0].contains("(I)") && acl[0].ends_with(":(F)"),
                "{}: {acl:?}",
                p.display()
            );
        }
        let sub = dir.path().join("data");
        std::fs::create_dir(&sub).unwrap();
        super::restrict(&sub, 0o700).unwrap();
        std::fs::write(sub.join("child"), b"x").unwrap();
        let acl = acl_entries(&sub.join("child"));
        assert!(
            acl.len() == 1 && acl[0].ends_with(":(I)(F)"),
            "inherited owner-only: {acl:?}"
        );
    }

    /// CI regression: a directory or file can carry explicit entries for others (a creator's default ACL, an
    /// earlier grant). `/inheritance:r` and `/grant:r` alone leave those in place.
    #[cfg(windows)]
    #[test]
    fn explicit_entries_for_others_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("data");
        std::fs::create_dir(&sub).unwrap();
        let file = sub.join("f");
        std::fs::write(&file, b"x").unwrap();
        for (p, ace) in [(&sub, "*S-1-5-32-545:(OI)(CI)(R)"), (&file, "*S-1-5-32-545:(R)")] {
            // Explicit (not inherited) entries for BUILTIN\Users and SYSTEM, by SID so the test is locale-free.
            let ok = std::process::Command::new("icacls")
                .arg(p)
                .args(["/grant", ace, "/grant", "*S-1-5-18:(F)", "/q"])
                .status()
                .unwrap();
            assert!(ok.success());
            assert!(acl_entries(p).len() > 2);
            super::restrict(p, 0o700).unwrap();
            let acl = acl_entries(p);
            assert!(
                acl.len() == 1 && !acl[0].contains("(I)") && acl[0].ends_with("(F)"),
                "{}: {acl:?}",
                p.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_database_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sf.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _c = super::open(&db).unwrap();
        assert_eq!(std::fs::metadata(&db).unwrap().permissions().mode() & 0o777, 0o600);
    }

    use super::*;

    #[test]
    fn migrations_apply_once_and_refuse_newer_databases() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sf.db");
        let mut c = open(&p).unwrap();
        migrate(&mut c).unwrap();
        migrate(&mut c).unwrap();
        assert_eq!(schema_version(&c).unwrap(), SCHEMA_VERSION);
        c.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        assert_eq!(migrate(&mut c).unwrap_err().code, "schema_too_new");
    }

    #[test]
    fn a_first_schema_database_upgrades_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = open(&dir.path().join("sf.db")).unwrap();
        c.execute_batch(MIGRATIONS[0]).unwrap();
        c.pragma_update(None, "user_version", 1).unwrap();
        c.execute(
            "INSERT INTO rotations (path, to_version, state, reason, initiated_by, created_at, updated_at)
             VALUES ('a', 1, 'completed', '', 'x', 0, 0)",
            [],
        )
        .unwrap_err(); // foreign key: proves the v1 schema is live; the upgrade itself needs no rows
        migrate(&mut c).unwrap();
        assert_eq!(schema_version(&c).unwrap(), SCHEMA_VERSION);
        assert!(rotations(&c, None, 1).unwrap().is_empty());
    }
}
