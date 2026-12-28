//! Every use case. The service is the only caller of the store: it authenticates, asks `policy::authorize`, runs the
//! operation in one transaction and appends its audit event in that same transaction. Denied and failed operations
//! are audited in a transaction of their own (the operation's was rolled back or never started).

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use zeroize::Zeroizing;

use crate::audit;
use crate::crypto::{self, Keyring};
use crate::error::{Error, Kind, Result};
use crate::model::*;
use crate::policy::{self, Decision, Resource};
use crate::rotation::{self, Step};
use crate::store;

/// An authenticated caller.
#[derive(Debug, Clone, Serialize)]
pub struct Principal {
    pub name: String,
    pub kind: IdentityKind,
    #[serde(skip)]
    pub token_id: i64,
    #[serde(skip)]
    grants: Vec<Grant>,
}

pub struct Service {
    conn: Connection,
    keys: Keyring,
    /// Tests pin the clock; production reads the system clock.
    pub fixed_now: Option<Timestamp>,
    /// Set only while an approved or break-glass operation runs on this path (ADR-011).
    bypass: Option<SecretPath>,
    /// Failed authentications in the current minute: (minute, seen, not individually audited).
    auth_failures: (i64, u32, u32),
    /// `PRAGMA data_version` at the last authorization-seal check, and whether the seal verified (ADR-012).
    authz: (i64, bool),
}

/// Failed authentications audited one by one per minute; beyond this they are counted and summarized, so a client
/// without credentials cannot make every request cost a durable write.
pub const AUTH_FAILURES_AUDITED_PER_MINUTE: u32 = 20;

/// Days before `expires_at` at which a current version is reported as expiring.
pub const EXPIRY_WARNING_DAYS: i64 = 14;
/// Posture thresholds: a current version this old, a rotation open this long, a consumer silent this long.
pub const STALE_SECRET_DAYS: i64 = 90;
pub const STUCK_ROTATION_DAYS: i64 = 7;
pub const INACTIVE_CONSUMER_DAYS: i64 = 30;
const DAY: i64 = 86_400;
pub const GENERATED_VALUE_LEN: usize = 32;
/// Live tokens an identity without system `admin` may hold before it must revoke some to issue more.
pub const MAX_SELF_ISSUED_TOKENS: i64 = 50;
/// Tokens such an identity may issue itself in 24 hours. Revoked and expired rows stay in the sealed state, so the
/// live cap alone does not bound what each write re-seals (review L1 before 1.10).
pub const MAX_SELF_ISSUED_TOKENS_PER_DAY: i64 = 200;
/// Live tokens an identity may hold from OIDC exchanges (ADR-020).
pub const MAX_EXCHANGED_TOKENS: i64 = 500;
/// Bounds of an exchanged token's lifetime, in seconds (ADR-020).
pub const MIN_EXCHANGE_TTL: i64 = 60;
pub const MAX_EXCHANGE_TTL: i64 = 43_200;
/// Clock skew allowed on a JWT's `exp` and `nbf`: it is accepted until `exp + OIDC_LEEWAY`, so its replay record is
/// kept that long too.
pub const OIDC_LEEWAY: i64 = 60;

/// A verified OIDC token, mapped to an identity by a trust rule (ADR-020). Holds no credential.
#[derive(Debug)]
pub struct OidcExchange {
    pub identity: String,
    pub ttl_seconds: i64,
    pub issuer: String,
    pub subject: String,
    pub jti: String,
    pub jwt_expires_at: Timestamp,
    pub rule: String,
}
/// Open approval requests one identity may have at a time.
pub const MAX_PENDING_APPROVALS: i64 = 20;
/// Approval requests one identity may make in 24 hours, for the same reason as `MAX_SELF_ISSUED_TOKENS_PER_DAY`.
pub const MAX_APPROVAL_REQUESTS_PER_DAY: i64 = 100;
/// How long an approval request stays open.
pub const APPROVAL_TTL_DAYS: i64 = 1;

#[derive(Debug, Clone, Deserialize)]
pub struct NewApproval {
    pub path: String,
    /// `secret.revoke`, `version.revoke`, `rotation.force_complete`, `rotation.cancel` or `secret.unprotect`.
    pub operation: String,
    pub version: Option<i64>,
    pub reason: String,
}

#[derive(Clone, Default, Deserialize)]
pub struct NewValue {
    /// The new value, or `None` to generate one.
    pub value: Option<String>,
    /// Length of a generated value (default 32).
    pub generate_length: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateSecret {
    pub path: String,
    pub environment: String,
    #[serde(default)]
    pub description: String,
    pub max_age_days: Option<i64>,
    #[serde(flatten)]
    pub value: NewValue,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RotateRequest {
    #[serde(flatten)]
    pub value: NewValue,
    #[serde(default)]
    pub reason: String,
    pub idempotency_key: Option<String>,
    /// Leave the new version staged (default: promote at once and open the adoption window).
    #[serde(default)]
    pub stage_only: bool,
    /// Days consumers have to adopt the new version (1-365).
    pub adopt_within_days: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewGrant {
    pub identity: String,
    pub actions: Vec<Action>,
    pub path: String,
    pub environment: Option<String>,
    pub expires_at: Option<Timestamp>,
}

#[derive(Serialize)]
pub struct FetchedValue {
    pub path: SecretPath,
    pub version: i64,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for FetchedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FetchedValue({}@{}, <redacted>)", self.path, self.version)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsumerView {
    #[serde(flatten)]
    pub consumer: Consumer,
    /// Evidence for the current version.
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotationView {
    #[serde(flatten)]
    pub rotation: Rotation,
    pub consumers_total: usize,
    pub consumers_adopted: usize,
    /// Registered consumers with no evidence for the new version.
    pub pending: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretView {
    #[serde(flatten)]
    pub secret: Secret,
    pub versions: Vec<Version>,
    pub consumers: Vec<ConsumerView>,
    pub rotation: Option<RotationView>,
}

#[derive(Clone, Serialize)]
pub struct CreatedToken {
    pub id: i64,
    pub identity: String,
    pub expires_at: Option<Timestamp>,
    /// Shown once. Never stored.
    pub token: Zeroizing<String>,
}

// Hand-written so a stray `{:?}` cannot print a value or a token.
impl std::fmt::Debug for NewValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewValue")
            .field("value", &self.value.as_ref().map(|_| "<redacted>"))
            .field("generate_length", &self.generate_length)
            .finish()
    }
}

impl std::fmt::Debug for CreatedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedToken")
            .field("id", &self.id)
            .field("identity", &self.identity)
            .field("expires_at", &self.expires_at)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    pub id: i64,
    pub identity: String,
    pub description: String,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessReport {
    pub identity: Identity,
    pub grants: Vec<Grant>,
    pub path: Option<String>,
    pub environment: Option<String>,
    pub decisions: Vec<(Action, Decision)>,
}

/// `access review` (ADR-024): every identity, its tokens and grants, with what the audit log shows about their use.
#[derive(Debug, Clone, Serialize)]
pub struct AccessReview {
    pub at: Timestamp,
    pub unused_days: i64,
    /// The verified audit head the review was derived from.
    pub audit_head_seq: i64,
    pub identities: Vec<IdentityReview>,
    /// Identities holding identical grants (two or more each): the evidence a roles feature would need.
    pub shared_grant_sets: Vec<Vec<String>>,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityReview {
    pub identity: Identity,
    /// The last successful audited operation by this identity.
    pub last_activity: Option<Timestamp>,
    pub live_tokens: i64,
    pub tokens_without_expiry: i64,
    pub grants: Vec<GrantReview>,
    pub findings: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrantReview {
    #[serde(flatten)]
    pub grant: Grant,
    pub created_at: Timestamp,
    /// The last audited operation this grant allowed (alone or with another grant that also allowed it).
    pub last_used: Option<Timestamp>,
    /// False when some use of the grant leaves no attributable audit event (it holds list, audit, admin or rotate):
    /// `last_used` is then only what was seen, and no `unused` finding is made.
    pub observable: bool,
    pub findings: Vec<&'static str>,
}

/// `access simulate` (ADR-024): what would change if the identities in a grants file held exactly those grants.
#[derive(Debug, Clone, Serialize)]
pub struct Simulation {
    pub identities: Vec<String>,
    /// Named identities that are disabled: every decision stays denied.
    pub disabled: Vec<String>,
    pub changes: Vec<DecisionChange>,
    /// Current grants the file does not contain.
    pub remove: Vec<Grant>,
    /// Grants of the file not held now.
    pub add: Vec<NewGrant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecisionChange {
    pub identity: String,
    /// `None`: system-wide operations (identities, grants, the audit log).
    pub path: Option<String>,
    pub environment: Option<String>,
    pub action: Action,
    /// The decision after the change; before, it was the opposite.
    pub allowed: bool,
    /// The current grant that allows it now (when access is lost).
    pub current_grant: Option<i64>,
    /// The index in the file of the grant that would allow it (when access is gained), as `policy validate` counts.
    pub file_grant: Option<usize>,
}

/// The action an audited operation is authorized with, and whether it is system-wide. Approval requests and decisions
/// take the action of the operation they concern: `approval_op_action`.
fn op_action(op: &str) -> Option<(Action, bool)> {
    use Action::*;
    Some(match op {
        "secret.read" | "consumer.acknowledge" => (Read, false),
        "secret.describe" | "rotation.status" => (List, false),
        "secret.create" | "consumer.register" | "consumer.deregister" => (Write, false),
        "rotation.initiate" | "rotation.promote" | "rotation.cancel" => (Rotate, false),
        "rotation.complete" | "rotation.force_complete" | "secret.revoke" | "version.revoke" => (Revoke, false),
        "secret.protect" | "secret.unprotect" | "approval.bypass" | "approval.bypassed" => (Admin, false),
        "audit.list" | "audit.verify" => (Audit, true),
        "identity.create" | "identity.disable" | "identity.enable" | "identity.list" | "grant.create"
        | "grant.delete" | "grant.list" | "token.create" | "token.revoke" | "token.list" | "access.inspect"
        | "access.review" | "access.simulate" => (Admin, true),
        _ => return None,
    })
}

/// Keeps the latest time, not the last row's: a clock step backwards must not make use look older.
fn later<K: std::hash::Hash + Eq>(m: &mut std::collections::HashMap<K, Timestamp>, k: K, at: Timestamp) {
    let e = m.entry(k).or_insert(at);
    *e = (*e).max(at);
}

/// `approval.request`, `.approve` and `.reject` are authorized with the action of the operation in their detail.
fn approval_op_action(op: &str, detail: &str) -> Option<(Action, bool)> {
    if !matches!(op, "approval.request" | "approval.approve" | "approval.reject") {
        return None;
    }
    let d: Value = serde_json::from_str(detail).ok()?;
    Some((approval_action(d["operation"].as_str()?).ok()?, false))
}

/// Actions every use of which leaves an attributable audit event. Not `list` and `audit` (reads are not audited on
/// success), `admin` (listing identities, grants and tokens, inspecting access are not either) or `rotate` (reading a
/// staged version needs it, but the event is attributed to `read`). Only grants made of these get an `unused` finding.
fn observable(a: Action) -> bool {
    matches!(a, Action::Read | Action::Write | Action::Revoke)
}

#[derive(Debug, Clone, Serialize)]
pub struct ExpiringVersion {
    pub path: SecretPath,
    pub version: i64,
    pub expires_at: Timestamp,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub identity: String,
    pub kind: IdentityKind,
    pub server_version: &'static str,
    pub schema_version: i64,
    pub visible_secrets: usize,
    pub open_rotations: Vec<RotationView>,
    pub expiring: Vec<ExpiringVersion>,
    pub posture: Vec<Finding>,
}

/// A posture problem: `stale_secret`, `stuck_rotation`, `overdue_rotation` or `inactive_consumer`. Never carries
/// values.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub kind: &'static str,
    pub path: SecretPath,
    pub detail: String,
    /// When the condition started; None for a consumer that has never fetched.
    pub since: Option<Timestamp>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Service({:?})", self.keys)
    }
}

impl Service {
    /// Creates a new database with one admin identity and returns its first token (shown once).
    pub fn init(db: &Path, keys: Keyring, admin: &str) -> Result<(Self, CreatedToken)> {
        validate_identity_name(admin)?;
        let mut conn = store::open(db)?;
        store::migrate(&mut conn)?;
        conn.execute_batch(AUTHZ_DIRTY)?;
        conn.execute_batch(&authz_triggers())?;
        let initialized: bool = conn.query_row("SELECT EXISTS (SELECT 1 FROM identities)", [], |r| r.get(0))?;
        if initialized {
            return Err(Error::conflict(
                "already_initialized",
                "this database is already initialized",
            ));
        }
        let mut svc = Self::assemble(conn, keys)?;
        let now = svc.now();
        // A plain transaction: there is no seal to check yet; commit() creates the first one.
        let tx = svc.conn.transaction()?;
        tx.execute(
            "INSERT INTO identities (name, kind, created_at) VALUES (?1, 'user', ?2)",
            params![admin, now],
        )?;
        tx.execute(
            "INSERT INTO grants (identity, actions, path, created_by, created_at) VALUES (?1, 'admin', '**', 'system', ?2)",
            params![admin, now],
        )?;
        let token = insert_token(&tx, &svc.keys, admin, "initial admin token", None, now)?;
        audit::append(
            &tx,
            &svc.keys,
            now,
            "system",
            "system.init",
            admin,
            "ok",
            // `authz_sealed`, `lifecycle_sealed`: this database never existed without those seals, so it can never be
            // taken for a 1.0 or a 1.2 upgrade (ADR-012, ADR-016).
            json!({"admin": admin, "token": token.id, "tokens_sealed": true, "authz_sealed": true,
                   "lifecycle_sealed": true}),
        )?;
        commit(tx, &svc.keys, now)?;
        Ok((svc, token))
    }

    /// Opens an initialized database. Fails if the master key does not match (checked on the newest audit event).
    pub fn open(db: &Path, keys: Keyring) -> Result<Self> {
        if !db.exists() {
            return Err(Error::invalid(
                "database file does not exist; run `guardchange server init` first",
            ));
        }
        let mut conn = store::open(db)?;
        // Check the key before migrating: an upgrade started with the wrong key must change nothing.
        if store::schema_version(&conn)? > 0 && !audit::verify_head(&conn, &keys)? {
            return Err(wrong_master_key());
        }
        conn.execute_batch(AUTHZ_DIRTY)?;
        // The migration and the one-time upgrade seal commit together: an interrupted upgrade leaves the old schema.
        // IMMEDIATE: two processes opening the same old database do not both read the old schema and then collide.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prior = store::migrate_in(&tx)?;
        if prior < 6 {
            upgrade_seal(&tx, &keys, prior)?;
        } else if prior == 6 && !born_with(&tx, &keys, "lifecycle_sealed")? && seal_problem(&tx, &keys, true)?.is_none()
        {
            // ADR-016: an intact schema-6 seal is extended to the lifecycle rows as they are. A broken one is not:
            // it stays broken, for `server check` to report and an operator to restore or re-seal. Nor is a database
            // born with the lifecycle seal and made to look like schema 6 (truncated back to an old seal, its
            // `user_version` rewritten): that would seal whatever lifecycle rows a file writer left.
            seal_authz(&tx, &keys, now(), json!({"lifecycle": true, "from_schema": 6}))?;
        }
        tx.commit()?;
        conn.execute_batch(&authz_triggers())?;
        Self::assemble(conn, keys)
    }

    /// What `server check-config` learns about a database without changing it (ADR-018): opened read-only, nothing
    /// migrated or re-sealed. The same refusals as `open` for a missing file, a newer schema and a wrong key.
    pub fn preflight(db: &Path, keys: &Keyring, anchor: Option<&audit::Anchor>) -> Result<Preflight> {
        if !db.is_file() {
            return Err(Error::invalid(
                "database file does not exist; run `guardchange server init` first",
            ));
        }
        let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "trusted_schema", "OFF")?;
        let schema = store::schema_version(&conn)?;
        if schema == 0 {
            return Err(Error::invalid("not an initialized GuardChange database (schema 0)"));
        }
        if schema > store::SCHEMA_VERSION {
            return Err(Error::conflict(
                "schema_too_new",
                format!(
                    "database schema {schema} is newer than this binary supports ({}); upgrade GuardChange",
                    store::SCHEMA_VERSION
                ),
            ));
        }
        if !audit::verify_head(&conn, keys)? {
            return Err(wrong_master_key());
        }
        // An older schema is sealed over fewer rows: its seal is checked by the upgrade, not here.
        let seal_checked = schema == store::SCHEMA_VERSION;
        let seal_problem = if seal_checked {
            seal_problem(&conn, keys, false)?
        } else {
            None
        };
        let anchor = anchor.map(|a| audit::check_anchor(&conn, keys, a, true)).transpose()?;
        Ok(Preflight {
            schema,
            supported_schema: store::SCHEMA_VERSION,
            seal_checked,
            seal_problem,
            anchor,
        })
    }

    /// `conn` has the authorization triggers installed.
    fn assemble(conn: Connection, keys: Keyring) -> Result<Self> {
        Ok(Self {
            conn,
            keys,
            fixed_now: None,
            bypass: None,
            auth_failures: (0, 0, 0),
            // No data_version is negative: the first request verifies the seal.
            authz: (-1, false),
        })
    }

    /// Why the sealed authorization state does not verify (ADR-012), or `None` when it does.
    pub fn authz_problem(&self) -> Result<Option<&'static str>> {
        authz_problem(&self.conn, &self.keys)
    }

    /// Offline recovery after `authz_problem` reported tampering: accepts the current sealed rows as they are and seals
    /// them, audited with the operator's reason. Review identities, grants, tokens, approvals, and the lifecycle state
    /// (version states, consumers and their adoption evidence, rotations) first, or restore a backup instead. Token
    /// rows that fail their own MAC stay refused.
    pub fn reseal_authz(&mut self, reason: &str) -> Result<()> {
        require_reason(reason)?;
        if let Some(p) = schema_problem(&self.conn)? {
            // A planted trigger or view runs code inside the server: removing it is not a review decision.
            return Err(Error::integrity(format!("{p}; restore a backup instead of re-sealing")));
        }
        let now = self.now();
        let problem = authz_problem(&self.conn, &self.keys)?;
        let tx = self.conn.transaction()?;
        seal_authz(
            &tx,
            &self.keys,
            now,
            json!({"resealed_by_operator": true, "reason": reason, "problem": problem}),
        )?;
        tx.commit()?;
        self.authz = (-1, false);
        Ok(())
    }

    /// Readiness: the database answers and the seal verifies. Cheap when nothing changed since the last check.
    pub fn ready(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        check_authz(&tx, &self.keys, &mut self.authz)
    }

    pub fn now(&self) -> Timestamp {
        self.fixed_now.unwrap_or_else(now)
    }

    // ----- authentication and authorization -------------------------------------------------------------------

    pub fn authenticate(&mut self, token: &str) -> Result<Principal> {
        let now = self.now();
        // One read snapshot for the token row, the seal check and the grants: a write by another connection lands
        // either before all three or after them.
        let tx = self.conn.transaction()?;
        let found = tx
            .query_row(
                "SELECT t.id, t.identity, t.expires_at, t.revoked, i.kind, i.disabled, t.digest, t.mac
                 FROM tokens t JOIN identities i ON i.name = t.identity WHERE t.digest = ?1",
                [crypto::token_digest(token)],
                |r| {
                    let row = (
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, bool>(5)?,
                    );
                    let intact = self.keys.token_mac_matches(
                        &token_row(row.0, &row.1, &r.get::<_, String>(6)?, row.2, row.3),
                        &r.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
                    );
                    Ok(intact.then_some(row))
                },
            )
            .optional()?;
        check_authz(&tx, &self.keys, &mut self.authz)?;
        let reason = match &found {
            None => "unknown token",
            Some(None) => "token failed its integrity check",
            Some(Some((.., true, _, _))) => "token revoked",
            Some(Some((_, _, Some(exp), ..))) if *exp <= now => "token expired",
            Some(Some((.., true))) => "identity disabled",
            Some(Some(_)) => "",
        };
        // A row that fails its MAC names no one: its identity column is not trustworthy.
        let found = found.flatten();
        let grants = match &found {
            Some((_, name, ..)) if reason.is_empty() => store::grants_of(&tx, name)?,
            _ => Vec::new(),
        };
        tx.commit()?;
        match found {
            Some((id, name, _, _, kind, _)) if reason.is_empty() => Ok(Principal {
                grants,
                kind: IdentityKind::parse(&kind)?,
                name,
                token_id: id,
            }),
            other => {
                let actor = other.map(|o| o.1).unwrap_or_else(|| "anonymous".into());
                Err(self.auth_failed(
                    &actor,
                    "auth.authenticate",
                    "-",
                    &Error::unauthenticated(),
                    json!({"reason": reason}),
                ))
            }
        }
    }

    /// Audits a failed authentication or exchange within the per-minute budget; past it, only counts it.
    fn auth_failed(&mut self, actor: &str, action: &str, target: &str, err: &Error, detail: Value) -> Error {
        self.flush_auth_failures();
        self.auth_failures.1 += 1;
        if self.auth_failures.1 > AUTH_FAILURES_AUDITED_PER_MINUTE {
            self.auth_failures.2 += 1;
            return err.clone();
        }
        self.record_failure(actor, action, target, err, detail)
    }

    /// Records an OIDC token that failed verification (ADR-020). The client is told only that it is unauthenticated.
    pub fn refuse_exchange(&mut self, reason: &'static str) -> Error {
        let detail = json!({"reason": reason});
        self.auth_failed("anonymous", "token.exchange", "-", &Error::unauthenticated(), detail)
    }

    /// Issues a short-lived token for an identity a verified OIDC token maps to (ADR-020). The caller has verified the
    /// JWT; this records its `jti` so it cannot be exchanged twice, and prunes what has expired.
    pub fn exchange_oidc(&mut self, x: &OidcExchange) -> Result<CreatedToken> {
        if !(MIN_EXCHANGE_TTL..=MAX_EXCHANGE_TTL).contains(&x.ttl_seconds) {
            return Err(Error::invalid("exchange ttl out of range"));
        }
        let now = self.now();
        let expires_at = now + x.ttl_seconds;
        let digest = crypto::token_digest(&format!("{}\n{}", x.issuer, x.jti));
        let detail = json!({"issuer": x.issuer, "subject": x.subject, "rule": x.rule});
        let r = begin(&mut self.conn, &self.keys, &mut self.authz).and_then(|tx| {
            // The verifier accepts a JWT until `exp + OIDC_LEEWAY`, its replay record lasts exactly that long, and the
            // verification ran before this transaction: re-check here, on this clock, so the record is always there.
            if now >= x.jwt_expires_at + OIDC_LEEWAY {
                return Err(Error::new(
                    Kind::Unauthenticated,
                    "unauthenticated",
                    "the token has expired",
                ));
            }
            match store::identity(&tx, &x.identity)? {
                None => return Err(Error::not_found("identity")),
                Some(i) if i.disabled => return Err(Error::forbidden("identity disabled")),
                Some(_) => {}
            }
            // An admin token may issue tokens that never expire, for anyone: an exchange must stay short-lived.
            let system = Resource {
                path: None,
                environment: None,
            };
            if policy::authorize(&store::grants_of(&tx, &x.identity)?, Action::Admin, system, now).allowed {
                return Err(Error::forbidden(
                    "an exchange cannot issue a token of an admin identity",
                ));
            }
            let seen: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM oidc_exchanges WHERE jti_digest = ?1)",
                [&digest],
                |r| r.get(0),
            )?;
            if seen {
                return Err(Error::new(
                    Kind::Unauthenticated,
                    "oidc_replayed",
                    "this token was already exchanged",
                ));
            }
            let live: i64 = tx.query_row(
                "SELECT count(*) FROM oidc_exchanges o JOIN tokens t ON t.id = o.token_id
                 WHERE t.identity = ?1 AND NOT t.revoked AND t.expires_at > ?2",
                params![x.identity, now],
                |r| r.get(0),
            )?;
            if live >= MAX_EXCHANGED_TOKENS {
                return Err(Error::conflict(
                    "too_many_tokens",
                    format!("{} already has {live} live exchanged tokens", x.identity),
                ));
            }
            let t = insert_token(
                &tx,
                &self.keys,
                &x.identity,
                &format!("oidc: {}", x.rule),
                Some(expires_at),
                now,
            )?;
            tx.execute(
                "INSERT INTO oidc_exchanges (jti_digest, token_id, keep_until) VALUES (?1, ?2, ?3)",
                params![digest, t.id, (x.jwt_expires_at + OIDC_LEEWAY).max(expires_at)],
            )?;
            // After the insert: the new token holds the highest id, so no deleted id is ever handed out again.
            tx.execute(
                "DELETE FROM tokens WHERE id IN (SELECT token_id FROM oidc_exchanges WHERE keep_until <= ?1)
                 AND expires_at <= ?1 AND description LIKE 'oidc: %'",
                [now],
            )?;
            tx.execute("DELETE FROM oidc_exchanges WHERE keep_until <= ?1", [now])?;
            let mut detail = detail.clone();
            detail["token"] = t.id.into();
            detail["expires_at"] = expires_at.into();
            audit::append(
                &tx,
                &self.keys,
                now,
                &x.identity,
                "token.exchange",
                &x.identity,
                "ok",
                detail,
            )?;
            commit(tx, &self.keys, now)?;
            Ok(t)
        });
        // Resubmitting one valid JWT costs nothing, so every refusal shares the failed-authentication budget, and the
        // client learns only that it is unauthenticated (a replay says so); the reason is audited.
        r.map_err(|e| {
            let mut detail = detail;
            detail["reason"] = e.message.clone().into();
            // Refusals of a verified JWT: the client learns only that it is unauthenticated (a replay says so), and
            // they share the failed-authentication budget. Server faults (integrity, storage) pass through unchanged.
            let shown = match e.kind {
                _ if e.code == "oidc_replayed" => e.clone(),
                Kind::Unauthenticated | Kind::Forbidden | Kind::NotFound | Kind::Conflict | Kind::Invalid => {
                    Error::unauthenticated()
                }
                _ => {
                    detail["error"] = e.code.into();
                    return self.record_failure(&x.identity, "token.exchange", &x.identity, &e, detail);
                }
            };
            self.auth_failed(&x.identity, "token.exchange", &x.identity, &shown, detail);
            shown
        })
    }

    /// Once the minute of the counted failures is over, audits how many were not recorded one by one. The server calls
    /// this every minute too, so a burst is summarized even when no further failure follows.
    pub fn flush_auth_failures(&mut self) {
        let minute = self.now() / 60;
        if self.auth_failures.0 == minute {
            return;
        }
        let (from, _, suppressed) = std::mem::replace(&mut self.auth_failures, (minute, 0, 0));
        if suppressed > 0 {
            self.record_failure(
                "anonymous",
                "auth.failures_suppressed",
                "-",
                &Error::unauthenticated(),
                json!({"minute_start": from * 60, "count": suppressed}),
            );
        }
    }

    /// Audits a failed or denied operation in its own transaction and returns the error.
    fn record_failure(&mut self, actor: &str, action: &str, target: &str, err: &Error, detail: Value) -> Error {
        let now = self.now();
        let outcome = match err.kind {
            Kind::Forbidden | Kind::Unauthenticated => "denied",
            _ => err.code,
        };
        // Over a verified state only, like every write: a trigger planted in the file must not run on this connection.
        // A failure to audit a failure must not mask the original error; it is reported on stderr by the server.
        let r = begin(&mut self.conn, &self.keys, &mut self.authz).and_then(|tx| {
            audit::append(&tx, &self.keys, now, actor, action, target, outcome, detail)?;
            commit(tx, &self.keys, now)
        });
        if let Err(e) = r {
            eprintln!("guardchange: could not audit a failed operation: {e}");
        }
        err.clone()
    }

    fn deny(&mut self, p: &Principal, action: &str, target: &str, err: Error, d: Option<&Decision>) -> Error {
        let detail = json!({"reason": d.map(|d| d.reason.clone()).unwrap_or_else(|| err.message.clone())});
        self.record_failure(&p.name, action, target, &err, detail)
    }

    /// System-wide operations (identities, grants, the audit log).
    fn require_system(&mut self, p: &Principal, action: Action, op: &str, target: &str) -> Result<()> {
        let d = policy::authorize(
            &p.grants,
            action,
            Resource {
                path: None,
                environment: None,
            },
            self.now(),
        );
        if d.allowed {
            return Ok(());
        }
        let err = Error::forbidden(d.reason.clone());
        Err(self.deny(p, op, target, err, Some(&d)))
    }

    /// Loads a secret and checks `action` on it. Identities that may not even list the secret get `not_found`, the
    /// same answer as for a secret that does not exist (no existence oracle).
    fn load(&mut self, p: &Principal, path: &str, action: Action, op: &str) -> Result<Secret> {
        let path = SecretPath::parse(path)?;
        let Some(secret) = store::secret(&self.conn, path.as_str())? else {
            let err = Error::not_found("secret");
            return Err(self.deny(p, op, path.as_str(), err, None));
        };
        let res = Resource {
            path: Some(secret.path.as_str()),
            environment: Some(&secret.environment),
        };
        let now = self.now();
        let d = policy::authorize(&p.grants, action, res, now);
        if d.allowed {
            return Ok(secret);
        }
        let visible = policy::authorize(&p.grants, Action::List, res, now).allowed;
        let err = if visible {
            Error::forbidden(d.reason.clone())
        } else {
            Error::not_found("secret")
        };
        Err(self.deny(p, op, path.as_str(), err, Some(&d)))
    }

    fn visible(&self, p: &Principal, s: &Secret) -> bool {
        let res = Resource {
            path: Some(s.path.as_str()),
            environment: Some(&s.environment),
        };
        policy::authorize(&p.grants, Action::List, res, self.now()).allowed
    }

    /// Runs `f` in a transaction. On error the transaction rolls back and the failure is audited separately.
    fn write<T>(
        &mut self,
        p: &Principal,
        op: &str,
        target: &str,
        f: impl FnOnce(&rusqlite::Transaction, &Keyring, Timestamp) -> Result<T>,
    ) -> Result<T> {
        let now = self.now();
        // IMMEDIATE takes the write lock up front: concurrent writers queue (busy timeout) instead of failing on
        // a read-to-write upgrade, so check-then-insert sequences see each other's commits.
        let result = begin(&mut self.conn, &self.keys, &mut self.authz).and_then(|tx| {
            let v = f(&tx, &self.keys, now)?;
            commit(tx, &self.keys, now)?;
            Ok(v)
        });
        result.map_err(|e| {
            let detail = json!({"error": e.code});
            self.record_failure(&p.name, op, target, &e, detail)
        })
    }

    // ----- secrets ----------------------------------------------------------------------------------------------

    pub fn create_secret(&mut self, p: &Principal, req: CreateSecret) -> Result<SecretView> {
        let path = SecretPath::parse(&req.path)?;
        validate_name("environment", &req.environment)?;
        validate_description(&req.description)?;
        validate_max_age(req.max_age_days)?;
        let res = Resource {
            path: Some(path.as_str()),
            environment: Some(&req.environment),
        };
        let d = policy::authorize(&p.grants, Action::Write, res, self.now());
        if !d.allowed {
            let err = Error::forbidden(d.reason.clone());
            return Err(self.deny(p, "secret.create", path.as_str(), err, Some(&d)));
        }
        let (value, generated) = resolve_value(req.value)?;
        let owner = p.name.clone();
        self.write(p, "secret.create", path.as_str(), |tx, keys, now| {
            if store::secret(tx, path.as_str())?.is_some() {
                return Err(Error::conflict("secret_exists", "a secret already exists at this path"));
            }
            tx.execute(
                "INSERT INTO secrets (path, environment, description, owner, state, max_age_days, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?6)",
                params![path.as_str(), req.environment, req.description, owner, req.max_age_days, now],
            )?;
            let sealed = keys.seal(path.as_str(), 1, value.as_bytes())?;
            let expires = req.max_age_days.map(|d| now + d * DAY);
            store::insert_version(tx, path.as_str(), 1, VersionState::Current, &sealed, &owner, now, expires)?;
            audit::append(
                tx, keys, now, &owner, "secret.create", path.as_str(), "ok",
                json!({"environment": req.environment, "version": 1, "generated": generated}),
            )?;
            Ok(())
        })?;
        self.describe(p, path.as_str())
    }

    pub fn list_secrets(&self, p: &Principal) -> Result<Vec<Secret>> {
        Ok(store::all_secrets(&self.conn)?
            .into_iter()
            .filter(|s| self.visible(p, s))
            .collect())
    }

    pub fn describe(&mut self, p: &Principal, path: &str) -> Result<SecretView> {
        let secret = self.load(p, path, Action::List, "secret.describe")?;
        let path = secret.path.as_str();
        let current = secret.current_version;
        let consumers = store::consumers(&self.conn, path)?
            .into_iter()
            .map(|c| ConsumerView {
                evidence: current.map_or(Evidence::None, |v| c.evidence_for(v)),
                consumer: c,
            })
            .collect();
        let rotation = store::open_rotation(&self.conn, path)?
            .map(|r| rotation_view(&self.conn, r))
            .transpose()?;
        Ok(SecretView {
            versions: store::versions(&self.conn, path)?,
            consumers,
            rotation,
            secret,
        })
    }

    /// Returns a value. Records the fetch in the consumer registry (applications and services) and the audit log.
    pub fn fetch_value(&mut self, p: &Principal, path: &str, version: Option<i64>) -> Result<FetchedValue> {
        let secret = self.load(p, path, Action::Read, "secret.read")?;
        let path = secret.path.clone();
        let fail = |svc: &mut Self, err: Error, v: Option<i64>| {
            svc.record_failure(&p.name, "secret.read", path.as_str(), &err, json!({"version": v}))
        };
        if secret.state == SecretState::Revoked {
            return Err(fail(
                self,
                Error::new(Kind::Gone, "secret_revoked", "this secret has been revoked"),
                version,
            ));
        }
        let Some(number) = version.or(secret.current_version) else {
            return Err(fail(self, Error::not_found("version"), version));
        };
        let Some((state, sealed)) = store::version_sealed(&self.conn, path.as_str(), number)? else {
            return Err(fail(self, Error::not_found("version"), Some(number)));
        };
        match state {
            VersionState::Revoked => {
                let err = Error::new(Kind::Gone, "version_revoked", "this version has been revoked");
                return Err(fail(self, err, Some(number)));
            }
            VersionState::Staged => {
                let res = Resource {
                    path: Some(path.as_str()),
                    environment: Some(&secret.environment),
                };
                if !policy::authorize(&p.grants, Action::Rotate, res, self.now()).allowed {
                    let err = Error::forbidden("staged versions are readable only with the rotate action");
                    return Err(fail(self, err, Some(number)));
                }
            }
            VersionState::Current | VersionState::Previous => {}
        }
        let plain = match self.keys.open(path.as_str(), number, &sealed) {
            Ok(p) => p,
            Err(e) => return Err(fail(self, e, Some(number))),
        };
        let value = match std::str::from_utf8(&plain) {
            Ok(s) => Zeroizing::new(s.to_owned()),
            Err(_) => return Err(fail(self, Error::integrity("stored value is not UTF-8"), Some(number))),
        };
        // Reading a staged version (to apply it) is not adoption: only current/previous reads count as evidence.
        let track = p.kind != IdentityKind::User && state != VersionState::Staged;
        let name = p.name.clone();
        self.write(p, "secret.read", path.as_str(), |tx, keys, now| {
            if track {
                tx.execute(
                    "INSERT INTO consumers (path, identity, explicit, last_fetched_version, last_fetched_at)
                     VALUES (?1, ?2, 0, ?3, ?4)
                     ON CONFLICT (path, identity) DO UPDATE SET
                       last_fetched_version = max(coalesce(last_fetched_version, 0), excluded.last_fetched_version),
                       last_fetched_at = excluded.last_fetched_at",
                    params![path.as_str(), name, number, now],
                )?;
                refresh_rotation(tx, keys, now, path.as_str())?;
            }
            audit::append(
                tx,
                keys,
                now,
                &name,
                "secret.read",
                path.as_str(),
                "ok",
                json!({"version": number}),
            )?;
            Ok(())
        })?;
        Ok(FetchedValue {
            path,
            version: number,
            value,
        })
    }

    /// A consumer states it has loaded `version`. Requires `read` on the secret.
    pub fn acknowledge(&mut self, p: &Principal, path: &str, version: i64) -> Result<ConsumerView> {
        let secret = self.load(p, path, Action::Read, "consumer.acknowledge")?;
        let path = secret.path;
        let name = p.name.clone();
        self.write(p, "consumer.acknowledge", path.as_str(), |tx, keys, now| {
            match store::version_sealed(tx, path.as_str(), version)? {
                Some((VersionState::Current | VersionState::Previous, _)) => {}
                Some(_) => {
                    return Err(Error::conflict(
                        "version_state",
                        "only current or previous versions can be acknowledged",
                    ));
                }
                None => return Err(Error::not_found("version")),
            }
            tx.execute(
                "INSERT INTO consumers (path, identity, explicit, last_acked_version, last_acked_at)
                 VALUES (?1, ?2, 0, ?3, ?4)
                 ON CONFLICT (path, identity) DO UPDATE SET
                   last_acked_version = max(coalesce(last_acked_version, 0), excluded.last_acked_version),
                   last_acked_at = excluded.last_acked_at",
                params![path.as_str(), name, version, now],
            )?;
            refresh_rotation(tx, keys, now, path.as_str())?;
            audit::append(
                tx,
                keys,
                now,
                &name,
                "consumer.acknowledge",
                path.as_str(),
                "ok",
                json!({"version": version}),
            )?;
            let c = store::consumers(tx, path.as_str())?
                .into_iter()
                .find(|c| c.identity == name)
                .expect("just written");
            let current = store::secret(tx, path.as_str())?
                .and_then(|s| s.current_version)
                .unwrap_or(version);
            Ok(ConsumerView {
                evidence: c.evidence_for(current),
                consumer: c,
            })
        })
    }

    /// Registers a consumer explicitly, so it counts for adoption even before its first fetch.
    pub fn register_consumer(&mut self, p: &Principal, path: &str, identity: &str) -> Result<()> {
        let secret = self.load(p, path, Action::Write, "consumer.register")?;
        let path = secret.path;
        let actor = p.name.clone();
        let identity = identity.to_owned();
        self.write(p, "consumer.register", path.as_str(), |tx, keys, now| {
            if store::identity(tx, &identity)?.is_none() {
                return Err(Error::not_found("identity"));
            }
            tx.execute(
                "INSERT INTO consumers (path, identity, explicit) VALUES (?1, ?2, 1)
                 ON CONFLICT (path, identity) DO UPDATE SET explicit = 1",
                params![path.as_str(), identity],
            )?;
            refresh_rotation(tx, keys, now, path.as_str())?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "consumer.register",
                path.as_str(),
                "ok",
                json!({"identity": identity}),
            )?;
            Ok(())
        })
    }

    pub fn deregister_consumer(&mut self, p: &Principal, path: &str, identity: &str, reason: &str) -> Result<()> {
        require_reason(reason)?;
        let secret = self.load(p, path, Action::Write, "consumer.deregister")?;
        // Removing a straggler would let the adoption gate pass without a second person (ADR-011).
        self.guard(p, &secret, "consumer.deregister")?;
        let path = secret.path;
        let actor = p.name.clone();
        let identity = identity.to_owned();
        let reason = reason.to_owned();
        self.write(p, "consumer.deregister", path.as_str(), |tx, keys, now| {
            if tx.execute(
                "DELETE FROM consumers WHERE path = ?1 AND identity = ?2",
                params![path.as_str(), identity],
            )? == 0
            {
                return Err(Error::not_found("consumer"));
            }
            refresh_rotation(tx, keys, now, path.as_str())?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "consumer.deregister",
                path.as_str(),
                "ok",
                json!({"identity": identity, "reason": reason}),
            )?;
            Ok(())
        })
    }

    // ----- rotation ---------------------------------------------------------------------------------------------

    pub fn rotate(&mut self, p: &Principal, path: &str, req: RotateRequest) -> Result<RotationView> {
        let secret = self.load(p, path, Action::Rotate, "rotation.initiate")?;
        let path = secret.path.clone();
        if let Some(key) = &req.idempotency_key {
            if key.is_empty() || key.len() > 128 {
                return Err(Error::invalid("idempotency key must be 1-128 characters"));
            }
            if let Some(r) = store::rotation_by_key(&self.conn, path.as_str(), key)? {
                return rotation_view(&self.conn, r); // replay: same answer, no new work
            }
        }
        validate_description(&req.reason)?;
        if req.adopt_within_days.is_some_and(|d| !(1..=365).contains(&d)) {
            return Err(Error::invalid("adopt_within_days must be 1-365"));
        }
        let (value, generated) = resolve_value(req.value)?;
        let actor = p.name.clone();
        let id = self.write(p, "rotation.initiate", path.as_str(), |tx, keys, now| {
            if secret.state == SecretState::Revoked {
                return Err(Error::new(Kind::Gone, "secret_revoked", "this secret has been revoked"));
            }
            if store::open_rotation(tx, path.as_str())?.is_some() {
                return Err(Error::conflict("rotation_in_progress", "this secret already has an open rotation"));
            }
            let to: i64 = tx.query_row("SELECT max(number) + 1 FROM versions WHERE path = ?1", [path.as_str()], |r| r.get(0))?;
            let sealed = keys.seal(path.as_str(), to, value.as_bytes())?;
            let expires = secret.max_age_days.map(|d| now + d * DAY);
            store::insert_version(tx, path.as_str(), to, VersionState::Staged, &sealed, &actor, now, expires)?;
            let adopt_by = req.adopt_within_days.map(|d| now + d * DAY);
            tx.execute(
                "INSERT INTO rotations (path, from_version, to_version, state, reason, initiated_by, idempotency_key, created_at, updated_at, adopt_by)
                 VALUES (?1, ?2, ?3, 'staged', ?4, ?5, ?6, ?7, ?7, ?8)",
                params![path.as_str(), secret.current_version, to, req.reason, actor, req.idempotency_key, now, adopt_by],
            )?;
            let id = tx.last_insert_rowid();
            audit::append(
                tx, keys, now, &actor, "rotation.initiate", path.as_str(), "ok",
                json!({"rotation": id, "from": secret.current_version, "to": to, "generated": generated, "reason": req.reason, "adopt_by": adopt_by}),
            )?;
            if !req.stage_only {
                promote(tx, keys, now, &actor, id)?;
            }
            Ok(id)
        })
        .map_err(|e| match e.code {
            // The unique index caught a concurrent rotate that passed the check above.
            "constraint_violation" => Error::conflict("rotation_in_progress", "this secret already has an open rotation"),
            _ => e,
        })?;
        rotation_view(&self.conn, store::rotation(&self.conn, id)?.expect("just created"))
    }

    pub fn promote(&mut self, p: &Principal, path: &str) -> Result<RotationView> {
        let secret = self.load(p, path, Action::Rotate, "rotation.promote")?;
        let actor = p.name.clone();
        let path = secret.path;
        let id = self.write(p, "rotation.promote", path.as_str(), |tx, keys, now| {
            let r = store::open_rotation(tx, path.as_str())?.ok_or_else(|| Error::not_found("open rotation"))?;
            promote(tx, keys, now, &actor, r.id)?;
            Ok(r.id)
        })?;
        rotation_view(&self.conn, store::rotation(&self.conn, id)?.expect("exists"))
    }

    /// Recomputes adoption and returns the open rotation (or the most recent one).
    pub fn rotation_status(&mut self, p: &Principal, path: &str) -> Result<RotationView> {
        let secret = self.load(p, path, Action::List, "rotation.status")?;
        let path = secret.path;
        let now = self.now();
        let tx = begin(&mut self.conn, &self.keys, &mut self.authz)?;
        refresh_rotation(&tx, &self.keys, now, path.as_str())?;
        commit(tx, &self.keys, now)?;
        let r = store::rotations(&self.conn, Some(path.as_str()), 1)?
            .pop()
            .ok_or_else(|| Error::not_found("rotation"))?;
        rotation_view(&self.conn, r)
    }

    pub fn list_rotations(&self, p: &Principal, limit: i64) -> Result<Vec<RotationView>> {
        let mut out = Vec::new();
        for r in store::rotations(&self.conn, None, limit.clamp(1, 500))? {
            if store::secret(&self.conn, r.path.as_str())?.is_some_and(|s| self.visible(p, &s)) {
                out.push(rotation_view(&self.conn, r)?);
            }
        }
        Ok(out)
    }

    /// Revokes the old version and completes the rotation. Refused until every registered consumer has evidence for
    /// the new version, unless `force` (with a reason; the pending consumers are recorded).
    pub fn complete_rotation(&mut self, p: &Principal, path: &str, force: bool, reason: &str) -> Result<RotationView> {
        if force {
            require_reason(reason)?;
        }
        let secret = self.load(p, path, Action::Revoke, "rotation.complete")?;
        if force {
            self.guard(p, &secret, "rotation.force_complete")?;
        }
        let path = secret.path;
        let actor = p.name.clone();
        let reason = reason.to_owned();
        let id = self.write(p, "rotation.complete", path.as_str(), |tx, keys, now| {
            refresh_rotation(tx, keys, now, path.as_str())?;
            let r = store::open_rotation(tx, path.as_str())?.ok_or_else(|| Error::not_found("open rotation"))?;
            let view = rotation_view(tx, r.clone())?;
            let next = rotation::transition(r.state, Step::RevokeOld { forced: force }).map_err(|e| {
                if e.code == "adoption_incomplete" {
                    Error::conflict(
                        e.code,
                        format!(
                            "{} of {} consumers have no evidence for version {}: {}",
                            view.pending.len(),
                            view.consumers_total,
                            r.to_version,
                            view.pending.join(", ")
                        ),
                    )
                } else {
                    e
                }
            })?;
            let Some(next) = next else { return Ok(r.id) };
            if let Some(from) = r.from_version {
                store::set_version_state(tx, path.as_str(), from, VersionState::Revoked)?;
            }
            let forced = force && r.state != RotationState::Adopted;
            tx.execute("UPDATE rotations SET forced = ?2 WHERE id = ?1", params![r.id, forced])?;
            store::set_rotation_state(tx, r.id, next, now)?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "rotation.complete",
                path.as_str(),
                "ok",
                json!({"rotation": r.id, "revoked_version": r.from_version, "forced": forced, "reason": reason,
                       "pending_consumers": view.pending}),
            )?;
            Ok(r.id)
        })?;
        rotation_view(&self.conn, store::rotation(&self.conn, id)?.expect("exists"))
    }

    /// Abandons the open rotation: the new version is revoked and the old one is current again.
    pub fn cancel_rotation(&mut self, p: &Principal, path: &str, reason: &str) -> Result<RotationView> {
        require_reason(reason)?;
        let secret = self.load(p, path, Action::Rotate, "rotation.cancel")?;
        // Cancelling a promoted rotation brings the old (possibly compromised) version back: protected.
        if store::open_rotation(&self.conn, secret.path.as_str())?.is_some_and(|r| r.state != RotationState::Staged) {
            self.guard(p, &secret, "rotation.cancel")?;
        }
        let path = secret.path;
        let actor = p.name.clone();
        let reason = reason.to_owned();
        let id = self.write(p, "rotation.cancel", path.as_str(), |tx, keys, now| {
            let r = store::open_rotation(tx, path.as_str())?.ok_or_else(|| Error::not_found("open rotation"))?;
            let Some(next) = rotation::transition(r.state, Step::Cancel)? else {
                return Ok(r.id);
            };
            // Order matters: the unique index allows only one current version at any moment.
            store::set_version_state(tx, path.as_str(), r.to_version, VersionState::Revoked)?;
            if let Some(from) = r.from_version
                && r.state != RotationState::Staged
            {
                store::set_version_state(tx, path.as_str(), from, VersionState::Current)?;
            }
            store::set_rotation_state(tx, r.id, next, now)?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "rotation.cancel",
                path.as_str(),
                "ok",
                json!({"rotation": r.id, "revoked_version": r.to_version, "reason": reason}),
            )?;
            Ok(r.id)
        })?;
        rotation_view(&self.conn, store::rotation(&self.conn, id)?.expect("exists"))
    }

    // ----- revocation -------------------------------------------------------------------------------------------

    /// Revokes one non-current version that is not part of an open rotation.
    pub fn revoke_version(&mut self, p: &Principal, path: &str, number: i64, reason: &str) -> Result<()> {
        require_reason(reason)?;
        let secret = self.load(p, path, Action::Revoke, "version.revoke")?;
        self.guard(p, &secret, "version.revoke")?;
        let path = secret.path;
        let actor = p.name.clone();
        let reason = reason.to_owned();
        self.write(p, "version.revoke", path.as_str(), |tx, keys, now| {
            let state = store::version_sealed(tx, path.as_str(), number)?
                .ok_or_else(|| Error::not_found("version"))?
                .0;
            match state {
                VersionState::Current => {
                    return Err(Error::conflict(
                        "version_current",
                        "rotate first, or revoke the whole secret",
                    ));
                }
                VersionState::Revoked => return Ok(()),
                _ => {}
            }
            if let Some(r) = store::open_rotation(tx, path.as_str())?
                && (r.from_version == Some(number) || r.to_version == number)
            {
                return Err(Error::conflict(
                    "rotation_in_progress",
                    "this version belongs to the open rotation; complete or cancel the rotation",
                ));
            }
            store::set_version_state(tx, path.as_str(), number, VersionState::Revoked)?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "version.revoke",
                path.as_str(),
                "ok",
                json!({"version": number, "reason": reason}),
            )?;
            Ok(())
        })
    }

    /// Emergency: revokes every version, cancels any open rotation and marks the secret revoked.
    pub fn revoke_secret(&mut self, p: &Principal, path: &str, reason: &str) -> Result<()> {
        require_reason(reason)?;
        let secret = self.load(p, path, Action::Revoke, "secret.revoke")?;
        self.guard(p, &secret, "secret.revoke")?;
        let path = secret.path;
        let actor = p.name.clone();
        let reason = reason.to_owned();
        self.write(p, "secret.revoke", path.as_str(), |tx, keys, now| {
            if let Some(r) = store::open_rotation(tx, path.as_str())? {
                store::set_rotation_state(tx, r.id, RotationState::Cancelled, now)?;
            }
            tx.execute("UPDATE versions SET state = 'revoked' WHERE path = ?1", [path.as_str()])?;
            tx.execute(
                "UPDATE secrets SET state = 'revoked', updated_at = ?2 WHERE path = ?1",
                params![path.as_str(), now],
            )?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "secret.revoke",
                path.as_str(),
                "ok",
                json!({"reason": reason}),
            )?;
            Ok(())
        })
    }

    // ----- protection, approvals and break-glass (ADR-011) ------------------------------------------------------

    /// Refuses a protected operation unless it runs under an approval or break-glass.
    fn guard(&mut self, p: &Principal, secret: &Secret, op: &str) -> Result<()> {
        if !secret.approval_required || self.bypass.as_ref() == Some(&secret.path) {
            return Ok(());
        }
        let err = Error::conflict(
            "approval_required",
            if op == "consumer.deregister" {
                "this secret is protected: removing a consumer needs break-glass (or unprotect it by approval first)"
            } else {
                "this secret is protected: another identity must approve (`guardchange approval request`), or use \
                 break-glass"
            },
        );
        Err(self.record_failure(&p.name, op, secret.path.as_str(), &err, json!({})))
    }

    fn set_protection(&mut self, p: &Principal, path: &str, on: bool) -> Result<()> {
        let op = if on { "secret.protect" } else { "secret.unprotect" };
        let secret = self.load(p, path, Action::Admin, op)?;
        if !on {
            self.guard(p, &secret, op)?;
        }
        let path = secret.path;
        let actor = p.name.clone();
        self.write(p, op, path.as_str(), |tx, keys, now| {
            tx.execute(
                "UPDATE secrets SET approval_required = ?2, updated_at = ?3 WHERE path = ?1",
                params![path.as_str(), on, now],
            )?;
            audit::append(tx, keys, now, &actor, op, path.as_str(), "ok", json!({}))?;
            Ok(())
        })
    }

    /// Protects a secret: revocation, forced completion and unprotecting then need a second identity's approval.
    pub fn protect(&mut self, p: &Principal, path: &str) -> Result<()> {
        self.set_protection(p, path, true)
    }

    fn approval_view(&self, id: i64) -> Result<Approval> {
        let mut a = store::approval(&self.conn, id)?.ok_or_else(|| Error::not_found("approval"))?;
        if a.state == "pending" && a.expires_at <= self.now() {
            a.state = "expired".into();
        }
        Ok(a)
    }

    /// Loads an approval for a decision: the caller needs the operation's action on its path.
    fn decidable(&mut self, p: &Principal, id: i64, op: &str) -> Result<Approval> {
        let a = self.approval_view(id)?;
        // Same answer as a missing id, so approval ids do not reveal secrets the caller cannot see.
        self.load(p, a.path.as_str(), approval_action(&a.operation)?, op)
            .map_err(|e| {
                if e.code == "not_found" {
                    Error::not_found("approval")
                } else {
                    e
                }
            })?;
        if a.state != "pending" {
            let err = Error::conflict("approval_decided", format!("approval {id} is {}", a.state));
            return Err(self.record_failure(&p.name, op, a.path.as_str(), &err, json!({"approval": id})));
        }
        Ok(a)
    }

    pub fn request_approval(&mut self, p: &Principal, req: NewApproval) -> Result<Approval> {
        let action = approval_action(&req.operation)?;
        require_reason(&req.reason)?;
        if (req.operation == "version.revoke") != req.version.is_some() {
            return Err(Error::invalid(
                "version is required for version.revoke, and only for it",
            ));
        }
        let secret = self.load(p, &req.path, action, "approval.request")?;
        if !secret.approval_required {
            return Err(Error::invalid(
                "this secret is not protected; run the operation directly",
            ));
        }
        let path = secret.path;
        let rotation_id = if req.operation.starts_with("rotation.") {
            let r =
                store::open_rotation(&self.conn, path.as_str())?.ok_or_else(|| Error::not_found("open rotation"))?;
            Some(r.id)
        } else {
            None
        };
        let actor = p.name.clone();
        let id = self.write(p, "approval.request", path.as_str(), |tx, keys, now| {
            // Bounds what one identity can add to the sealed state (each change re-seals all of it).
            let pending: i64 = tx.query_row(
                "SELECT count(*) FROM approvals WHERE requested_by = ?1 AND state = 'pending' AND expires_at > ?2",
                params![actor, now],
                |r| r.get(0),
            )?;
            if pending >= MAX_PENDING_APPROVALS {
                return Err(Error::conflict(
                    "too_many_approvals",
                    format!("you already have {pending} open approval requests; withdraw some first"),
                ));
            }
            let today: i64 = tx.query_row(
                "SELECT count(*) FROM approvals WHERE requested_by = ?1 AND created_at > ?2",
                params![actor, now - DAY],
                |r| r.get(0),
            )?;
            if today >= MAX_APPROVAL_REQUESTS_PER_DAY {
                return Err(Error::conflict(
                    "too_many_approvals",
                    format!("you made {today} approval requests in the last 24 hours; try again later"),
                ));
            }
            tx.execute(
                "INSERT INTO approvals (path, operation, version, reason, requested_by, state, created_at, expires_at,
                                        rotation_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8)",
                params![
                    path.as_str(),
                    req.operation,
                    req.version,
                    req.reason,
                    actor,
                    now,
                    now + APPROVAL_TTL_DAYS * DAY,
                    rotation_id
                ],
            )?;
            let id = tx.last_insert_rowid();
            let detail =
                json!({"approval": id, "operation": req.operation, "version": req.version, "reason": req.reason});
            audit::append(tx, keys, now, &actor, "approval.request", path.as_str(), "ok", detail)?;
            Ok(id)
        })?;
        self.approval_view(id)
    }

    /// A second identity approves: the operation runs now, as the approver, and both names are on the record.
    pub fn approve(&mut self, p: &Principal, id: i64) -> Result<Approval> {
        let a = self.decidable(p, id, "approval.approve")?;
        if a.requested_by == p.name {
            let err = Error::new(
                Kind::Forbidden,
                "self_approval",
                "a request needs another identity's approval",
            );
            return Err(self.record_failure(
                &p.name,
                "approval.approve",
                a.path.as_str(),
                &err,
                json!({"approval": id}),
            ));
        }
        let stale = match a.rotation_id {
            Some(rid) => store::open_rotation(&self.conn, a.path.as_str())?.is_none_or(|r| r.id != rid),
            None => false,
        };
        // The requester must still be enabled and still hold the action: an approval adds a second person, it does
        // not revive access taken away after the request.
        let action = approval_action(&a.operation)?;
        let requester_ok = match store::identity(&self.conn, &a.requested_by)? {
            Some(i) if !i.disabled => {
                let secret = store::secret(&self.conn, a.path.as_str())?.ok_or_else(|| Error::not_found("secret"))?;
                let res = Resource {
                    path: Some(secret.path.as_str()),
                    environment: Some(&secret.environment),
                };
                policy::authorize(&store::grants_of(&self.conn, &i.name)?, action, res, self.now()).allowed
            }
            _ => false,
        };
        if stale || !requester_ok {
            let err = Error::conflict(
                "approval_stale",
                if stale {
                    "the rotation this request was made for is no longer open"
                } else {
                    "the requester no longer holds this permission"
                },
            );
            return Err(self.record_failure(
                &p.name,
                "approval.approve",
                a.path.as_str(),
                &err,
                json!({"approval": id}),
            ));
        }
        // Consumed before the operation runs, so a request is executed at most once: had the operation committed and
        // then this write failed, the request would stay pending and a later approval would repeat it (review L2
        // before 1.10). If the operation fails, the requester asks again.
        let decided = self.decide(p, &a, "executed", "approval.approve")?;
        let path = a.path.as_str().to_owned();
        self.bypass = Some(a.path.clone());
        let done = match a.operation.as_str() {
            "secret.revoke" => self.revoke_secret(p, &path, &a.reason),
            "version.revoke" => self.revoke_version(p, &path, a.version.unwrap_or_default(), &a.reason),
            "rotation.force_complete" => self.complete_rotation(p, &path, true, &a.reason).map(|_| ()),
            "rotation.cancel" => self.cancel_rotation(p, &path, &a.reason).map(|_| ()),
            _ => self.set_protection(p, &path, false),
        };
        self.bypass = None;
        done?;
        Ok(decided)
    }

    /// Rejects a pending request; the requester may withdraw their own.
    pub fn reject(&mut self, p: &Principal, id: i64) -> Result<Approval> {
        let a = self.decidable(p, id, "approval.reject")?;
        self.decide(p, &a, "rejected", "approval.reject")
    }

    fn decide(&mut self, p: &Principal, a: &Approval, state: &str, op: &str) -> Result<Approval> {
        let actor = p.name.clone();
        self.write(p, op, a.path.as_str(), |tx, keys, now| {
            let n = tx.execute(
                "UPDATE approvals SET state = ?2, decided_by = ?3, decided_at = ?4 WHERE id = ?1 AND state = 'pending'",
                params![a.id, state, actor, now],
            )?;
            if n != 1 {
                return Err(Error::conflict(
                    "approval_decided",
                    format!("approval {} was already decided", a.id),
                ));
            }
            let detail = json!({"approval": a.id, "operation": a.operation, "requested_by": a.requested_by});
            audit::append(tx, keys, now, &actor, op, a.path.as_str(), "ok", detail)?;
            Ok(())
        })?;
        self.approval_view(a.id)
    }

    /// Recent requests on secrets the caller can list, newest first.
    pub fn list_approvals(&self, p: &Principal) -> Result<Vec<Approval>> {
        let visible: std::collections::HashSet<_> = self.list_secrets(p)?.into_iter().map(|s| s.path).collect();
        let now = self.now();
        Ok(store::approvals(&self.conn, 200)?
            .into_iter()
            .filter(|a| visible.contains(&a.path))
            .map(|mut a| {
                if a.state == "pending" && a.expires_at <= now {
                    a.state = "expired".into();
                }
                a
            })
            .collect())
    }

    /// Emergency access: runs a protected operation without a second approver. Needs `admin` on the path and a
    /// reason, and is recorded as `approval.bypassed` before the operation runs.
    pub fn break_glass<T>(
        &mut self,
        p: &Principal,
        path: &str,
        operation: &str,
        reason: &str,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        require_reason(reason)?;
        let secret = self.load(p, path, Action::Admin, "approval.bypass")?;
        let actor = p.name.clone();
        self.write(p, "approval.bypass", secret.path.as_str(), |tx, keys, now| {
            let detail = json!({"operation": operation, "reason": reason});
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "approval.bypassed",
                secret.path.as_str(),
                "ok",
                detail,
            )?;
            Ok(())
        })?;
        self.bypass = Some(secret.path);
        let r = f(self);
        self.bypass = None;
        r
    }

    // ----- identities, tokens and grants ------------------------------------------------------------------------

    pub fn create_identity(&mut self, p: &Principal, name: &str, kind: IdentityKind) -> Result<Identity> {
        self.require_system(p, Action::Admin, "identity.create", name)?;
        validate_identity_name(name)?;
        let actor = p.name.clone();
        self.write(p, "identity.create", name, |tx, keys, now| {
            if store::identity(tx, name)?.is_some() {
                return Err(Error::conflict(
                    "identity_exists",
                    "an identity with this name already exists",
                ));
            }
            tx.execute(
                "INSERT INTO identities (name, kind, created_at) VALUES (?1, ?2, ?3)",
                params![name, kind.as_str(), now],
            )?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "identity.create",
                name,
                "ok",
                json!({"kind": kind}),
            )?;
            Ok(store::identity(tx, name)?.expect("just inserted"))
        })
    }

    pub fn list_identities(&mut self, p: &Principal) -> Result<Vec<Identity>> {
        self.require_system(p, Action::Admin, "identity.list", "-")?;
        let mut st = self
            .conn
            .prepare("SELECT name, kind, disabled, created_at FROM identities ORDER BY name")?;
        let rows = st.query_map([], store::map_identity)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn set_identity_disabled(&mut self, p: &Principal, name: &str, disabled: bool) -> Result<()> {
        self.require_system(p, Action::Admin, "identity.disable", name)?;
        if disabled && name == p.name {
            return Err(Error::conflict("self_lockout", "you cannot disable your own identity"));
        }
        let actor = p.name.clone();
        let op = if disabled {
            "identity.disable"
        } else {
            "identity.enable"
        };
        self.write(p, op, name, |tx, keys, now| {
            if tx.execute(
                "UPDATE identities SET disabled = ?2 WHERE name = ?1",
                params![name, disabled],
            )? == 0
            {
                return Err(Error::not_found("identity"));
            }
            audit::append(tx, keys, now, &actor, op, name, "ok", json!({}))?;
            Ok(())
        })
    }

    /// Admins create tokens for anyone; any identity may create tokens for itself.
    pub fn create_token(
        &mut self,
        p: &Principal,
        identity: &str,
        ttl_seconds: Option<i64>,
        description: &str,
    ) -> Result<CreatedToken> {
        // An exchanged token stays short-lived whatever grants its identity gains later (ADR-020): it issues only
        // for itself and never past its own expiry.
        let exchanged: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM oidc_exchanges WHERE token_id = ?1)",
            [p.token_id],
            |r| r.get(0),
        )?;
        if exchanged && identity != p.name {
            let err = Error::forbidden("an exchanged token cannot issue tokens for other identities");
            return Err(self.deny(p, "token.create", identity, err, None));
        }
        if identity != p.name {
            self.require_system(p, Action::Admin, "token.create", identity)?;
        }
        validate_description(description)?;
        if ttl_seconds.is_some_and(|t| t <= 0) {
            return Err(Error::invalid("ttl must be positive"));
        }
        let now = self.now();
        let expires_at = match ttl_seconds {
            Some(s) => Some(now.checked_add(s).ok_or_else(|| Error::invalid("ttl is too large"))?),
            None => None,
        };
        let system = Resource {
            path: None,
            environment: None,
        };
        if identity == p.name && (exchanged || !policy::authorize(&p.grants, Action::Admin, system, now).allowed) {
            // A short-lived credential must not be able to extend itself.
            let parent: Option<Timestamp> = self
                .conn
                .query_row("SELECT expires_at FROM tokens WHERE id = ?1", [p.token_id], |r| {
                    r.get(0)
                })
                .optional()?
                .flatten();
            if let Some(limit) = parent
                && expires_at.is_none_or(|e| e > limit)
            {
                return Err(Error::invalid(
                    "a self-issued token cannot outlive the token that creates it; set a shorter --ttl",
                ));
            }
            // Bounds what one identity can add to the sealed state (each change re-seals all of it).
            let live: i64 = self.conn.query_row(
                "SELECT count(*) FROM tokens WHERE identity = ?1 AND NOT revoked AND (expires_at IS NULL OR expires_at > ?2)
                 AND id NOT IN (SELECT token_id FROM oidc_exchanges)",
                params![identity, now],
                |r| r.get(0),
            )?;
            if live >= MAX_SELF_ISSUED_TOKENS {
                return Err(Error::conflict(
                    "too_many_tokens",
                    format!("this identity already has {live} live tokens; revoke some first"),
                ));
            }
            let today: i64 = self.conn.query_row(
                "SELECT count(*) FROM tokens WHERE identity = ?1 AND created_at > ?2
                 AND id NOT IN (SELECT token_id FROM oidc_exchanges)",
                params![identity, now - DAY],
                |r| r.get(0),
            )?;
            if today >= MAX_SELF_ISSUED_TOKENS_PER_DAY {
                return Err(Error::conflict(
                    "too_many_tokens",
                    format!("this identity issued {today} tokens in the last 24 hours; try again later"),
                ));
            }
        }
        let actor = p.name.clone();
        let parent = (identity == p.name).then_some(p.token_id);
        self.write(p, "token.create", identity, |tx, keys, now| {
            if store::identity(tx, identity)?.is_none() {
                return Err(Error::not_found("identity"));
            }
            let t = insert_token(tx, keys, identity, description, expires_at, now)?;
            // A token issued for one's own identity is revoked with the token that issued it (a stolen token
            // cannot leave descendants behind). Tokens an admin issues for others are independent.
            tx.execute("UPDATE tokens SET parent = ?2 WHERE id = ?1", params![t.id, parent])?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "token.create",
                identity,
                "ok",
                json!({"token": t.id, "expires_at": t.expires_at}),
            )?;
            Ok(t)
        })
    }

    pub fn list_tokens(&mut self, p: &Principal, identity: &str) -> Result<Vec<TokenInfo>> {
        if identity != p.name {
            self.require_system(p, Action::Admin, "token.list", identity)?;
        }
        let mut st = self.conn.prepare(
            "SELECT id, identity, description, created_at, expires_at, revoked FROM tokens WHERE identity = ?1 ORDER BY id",
        )?;
        let rows = st.query_map([identity], |r| {
            Ok(TokenInfo {
                id: r.get(0)?,
                identity: r.get(1)?,
                description: r.get(2)?,
                created_at: r.get(3)?,
                expires_at: r.get(4)?,
                revoked: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn revoke_token(&mut self, p: &Principal, id: i64) -> Result<()> {
        let owner: Option<String> = self
            .conn
            .query_row("SELECT identity FROM tokens WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        let owner = owner.ok_or_else(|| Error::not_found("token"))?;
        if owner != p.name {
            // The denial is audited; the caller sees the same answer as for a missing id.
            self.require_system(p, Action::Admin, "token.revoke", &owner)
                .map_err(|e| {
                    if e.code == "forbidden" {
                        Error::not_found("token")
                    } else {
                        e
                    }
                })?;
        }
        let actor = p.name.clone();
        self.write(p, "token.revoke", &owner, |tx, keys, now| {
            let tree: Vec<i64> = tx
                .prepare(
                    "WITH RECURSIVE tree(id) AS (SELECT ?1 UNION SELECT t.id FROM tokens t JOIN tree ON t.parent = tree.id)
                     SELECT id FROM tree ORDER BY id",
                )?
                .query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for t in &tree {
                tx.execute("UPDATE tokens SET revoked = 1 WHERE id = ?1", [t])?;
                // Sealing a revoked row unconditionally is safe: revoked tokens are refused either way.
                seal_tokens(tx, keys, Some(*t), false)?;
            }
            let issued: Vec<_> = tree.iter().filter(|t| **t != id).collect();
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "token.revoke",
                &owner,
                "ok",
                json!({"token": id, "issued_by_it": issued}),
            )?;
            Ok(())
        })
    }

    pub fn add_grant(&mut self, p: &Principal, g: NewGrant) -> Result<Grant> {
        self.require_system(p, Action::Admin, "grant.create", &g.identity)?;
        policy::validate_pattern(&g.path)?;
        if g.actions.is_empty() {
            return Err(Error::invalid("a grant needs at least one action"));
        }
        if let Some(e) = &g.environment {
            validate_name("environment", e)?;
        }
        let mut actions = g.actions.clone();
        actions.sort();
        actions.dedup();
        let actor = p.name.clone();
        self.write(p, "grant.create", &g.identity, |tx, keys, now| {
            if store::identity(tx, &g.identity)?.is_none() {
                return Err(Error::not_found("identity"));
            }
            let list: Vec<&str> = actions.iter().map(|a| a.as_str()).collect();
            tx.execute(
                "INSERT INTO grants (identity, actions, path, environment, expires_at, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    g.identity,
                    list.join(","),
                    g.path,
                    g.environment,
                    g.expires_at,
                    actor,
                    now
                ],
            )?;
            let grant = Grant {
                id: tx.last_insert_rowid(),
                identity: g.identity.clone(),
                actions: actions.clone(),
                path: g.path.clone(),
                environment: g.environment.clone(),
                expires_at: g.expires_at,
            };
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "grant.create",
                &g.identity,
                "ok",
                serde_json::to_value(&grant).expect("serializes"),
            )?;
            Ok(grant)
        })
    }

    pub fn remove_grant(&mut self, p: &Principal, id: i64) -> Result<()> {
        self.require_system(p, Action::Admin, "grant.delete", &id.to_string())?;
        let actor = p.name.clone();
        self.write(p, "grant.delete", &id.to_string(), |tx, keys, now| {
            let g = tx
                .query_row(
                    "SELECT id, identity, actions, path, environment, expires_at FROM grants WHERE id = ?1",
                    [id],
                    store::map_grant,
                )
                .optional()?
                .ok_or_else(|| Error::not_found("grant"))?;
            tx.execute("DELETE FROM grants WHERE id = ?1", [id])?;
            audit::append(
                tx,
                keys,
                now,
                &actor,
                "grant.delete",
                &g.identity,
                "ok",
                serde_json::to_value(&g).expect("serializes"),
            )?;
            Ok(())
        })
    }

    pub fn list_grants(&mut self, p: &Principal, identity: Option<&str>) -> Result<Vec<Grant>> {
        if identity != Some(p.name.as_str()) {
            self.require_system(p, Action::Admin, "grant.list", identity.unwrap_or("-"))?;
        }
        let mut st = self.conn.prepare(
            "SELECT id, identity, actions, path, environment, expires_at FROM grants WHERE ?1 IS NULL OR identity = ?1 ORDER BY id",
        )?;
        let rows = st.query_map([identity], store::map_grant)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Explains what `identity` may do, optionally on one path. Admins may inspect anyone; others only themselves.
    pub fn inspect(&mut self, p: &Principal, identity: &str, path: Option<&str>) -> Result<AccessReport> {
        if identity != p.name {
            self.require_system(p, Action::Admin, "access.inspect", identity)?;
        }
        let ident = store::identity(&self.conn, identity)?.ok_or_else(|| Error::not_found("identity"))?;
        let grants = store::grants_of(&self.conn, identity)?;
        let (path, environment) = match path {
            None => (None, None),
            Some(raw) => {
                let sp = SecretPath::parse(raw)?;
                // Only reveal the environment of secrets the caller can see.
                let env = store::secret(&self.conn, sp.as_str())?
                    .filter(|s| self.visible(p, s))
                    .map(|s| s.environment);
                (Some(sp.as_str().to_owned()), env)
            }
        };
        let now = self.now();
        let decisions = if ident.disabled {
            Action::ALL
                .iter()
                .map(|a| {
                    (
                        *a,
                        Decision {
                            allowed: false,
                            reason: "identity is disabled".into(),
                            grant: None,
                        },
                    )
                })
                .collect()
        } else {
            let res = Resource {
                path: path.as_deref(),
                environment: environment.as_deref(),
            };
            Action::ALL
                .iter()
                .map(|a| (*a, policy::authorize(&grants, *a, res, now)))
                .collect()
        };
        Ok(AccessReport {
            identity: ident,
            grants,
            path,
            environment,
            decisions,
        })
    }

    /// Access review (ADR-024): derived from the verified audit log by evaluating each successful operation again with
    /// the policy function against each grant; every grant that allows it is used. Audited, as evidence the review ran.
    pub fn access_review(&mut self, p: &Principal, unused_days: i64) -> Result<AccessReview> {
        if !(1..=3650).contains(&unused_days) {
            return Err(Error::invalid("unused_days is 1 to 3650"));
        }
        self.require_system(p, Action::Admin, "access.review", "-")?;
        // One read snapshot for the verification and every row the review reads, so nothing changes in between.
        let tx = self.conn.unchecked_transaction()?;
        let v = audit::verify(&tx, &self.keys, None, None)?;
        if !v.ok {
            // A review built from a tampered log would mislead: refuse, as the server refuses to run on one.
            return Err(Error::conflict(
                "audit_chain_broken",
                format!(
                    "the audit chain fails at event {}: {}; no review is built from it",
                    v.first_failure.unwrap_or_default(),
                    v.problem.unwrap_or_default()
                ),
            ));
        }
        let now = self.now();
        let since = now - unused_days * 86_400;
        let identities: Vec<Identity> = {
            let mut st = tx.prepare("SELECT name, kind, disabled, created_at FROM identities ORDER BY name")?;
            let rows = st.query_map([], store::map_identity)?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        // Grants in id order with their creation time: an event is attributed only to grants that existed then.
        let mut grants: std::collections::HashMap<String, Vec<(Grant, Timestamp)>> = Default::default();
        {
            let mut st = tx.prepare(
                "SELECT id, identity, actions, path, environment, expires_at, created_at FROM grants ORDER BY id",
            )?;
            let rows = st.query_map([], |r| Ok((store::map_grant(r)?, r.get::<_, Timestamp>(6)?)))?;
            for row in rows {
                let (g, at) = row?;
                grants.entry(g.identity.clone()).or_default().push((g, at));
            }
        }
        let environments: std::collections::HashMap<String, String> = store::all_secrets(&tx)?
            .into_iter()
            .map(|s| (s.path.as_str().to_owned(), s.environment))
            .collect();
        let mut last_activity: std::collections::HashMap<String, Timestamp> = Default::default();
        let mut last_used: std::collections::HashMap<i64, Timestamp> = Default::default();
        {
            let mut st = tx.prepare(
                "SELECT at, actor, action, target, detail FROM audit WHERE outcome = 'ok' AND seq <= ?1 ORDER BY seq",
            )?;
            let mut rows = st.query([v.head_seq])?;
            while let Some(r) = rows.next()? {
                let (at, actor, op, target, detail): (Timestamp, String, String, String, String) =
                    (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
                later(&mut last_activity, actor.clone(), at);
                let Some((action, system)) = op_action(&op).or_else(|| approval_op_action(&op, &detail)) else {
                    continue;
                };
                // Tokens an identity issues, lists or revokes for itself need no grant.
                if op.starts_with("token.") && target == actor {
                    continue;
                }
                let resource = if system {
                    Resource {
                        path: None,
                        environment: None,
                    }
                } else {
                    match environments.get(&target) {
                        Some(e) => Resource {
                            path: Some(&target),
                            environment: Some(e),
                        },
                        None => continue,
                    }
                };
                // Every grant that allowed it is credited, not only the first: a grant behind an expiring one is in
                // use too, and removing it as unused would cut access when the other expires.
                for (g, created) in grants.get(&actor).into_iter().flatten() {
                    if *created <= at && policy::authorize(std::slice::from_ref(g), action, resource, at).allowed {
                        later(&mut last_used, g.id, at);
                    }
                }
            }
        }
        let mut tokens: std::collections::HashMap<String, (i64, i64)> = Default::default();
        {
            let mut st = tx.prepare(
                "SELECT identity, count(*), coalesce(sum(expires_at IS NULL), 0) FROM tokens
                 WHERE revoked = 0 AND (expires_at IS NULL OR expires_at > ?1) GROUP BY identity",
            )?;
            let rows = st.query_map([now], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?))))?;
            for row in rows {
                let (name, counts) = row?;
                tokens.insert(name, counts);
            }
        }
        drop(tx); // read-only: ends the snapshot
        let mut sets: std::collections::BTreeMap<Vec<String>, Vec<String>> = Default::default();
        let mut findings = 0;
        let mut out = Vec::new();
        for identity in identities {
            let held = grants.remove(&identity.name).unwrap_or_default();
            let mut key: Vec<String> = held
                .iter()
                .map(|(g, _)| {
                    let actions: Vec<&str> = g.actions.iter().map(|a| a.as_str()).collect();
                    format!(
                        "{} {} {:?} {:?}",
                        actions.join(","),
                        g.path,
                        g.environment,
                        g.expires_at
                    )
                })
                .collect();
            key.sort();
            if !key.is_empty() {
                sets.entry(key).or_default().push(identity.name.clone());
            }
            let reviews: Vec<GrantReview> = held
                .into_iter()
                .map(|(grant, created_at)| {
                    let used = last_used.get(&grant.id).copied();
                    let observable = grant.actions.iter().all(|a| observable(*a));
                    let expired = grant.expires_at.is_some_and(|e| e <= now);
                    let mut f = Vec::new();
                    if expired {
                        f.push("expired");
                    } else if observable && created_at < since && used.is_none_or(|u| u < since) {
                        f.push("unused");
                    }
                    if grant.actions.contains(&Action::Admin) && grant.path == "**" {
                        f.push("admin_everywhere");
                    }
                    GrantReview {
                        grant,
                        created_at,
                        last_used: used,
                        observable,
                        findings: f,
                    }
                })
                .collect();
            let activity = last_activity.get(&identity.name).copied();
            let (live, open_ended) = tokens.get(&identity.name).copied().unwrap_or_default();
            let mut f = Vec::new();
            // Activity through a grant whose uses are not all audited would be invisible: no finding then.
            if !identity.disabled
                && identity.created_at < since
                && activity.is_none_or(|a| a < since)
                && reviews.iter().all(|g| g.observable)
            {
                f.push("inactive");
            }
            if identity.disabled && !reviews.is_empty() {
                f.push("disabled_with_grants");
            }
            if open_ended > 0 {
                f.push("token_without_expiry");
            }
            findings += f.len() + reviews.iter().map(|g| g.findings.len()).sum::<usize>();
            out.push(IdentityReview {
                identity,
                last_activity: activity,
                live_tokens: live,
                tokens_without_expiry: open_ended,
                grants: reviews,
                findings: f,
            });
        }
        let review = AccessReview {
            at: now,
            unused_days,
            audit_head_seq: v.head_seq,
            shared_grant_sets: sets.into_values().filter(|n| n.len() > 1).collect(),
            findings,
            identities: out,
        };
        let actor = p.name.clone();
        let detail = json!({"identities": review.identities.len(), "findings": findings, "unused_days": unused_days,
            "audit_head_seq": v.head_seq});
        self.write(p, "access.review", "-", |tx, keys, now| {
            audit::append(tx, keys, now, &actor, "access.review", "-", "ok", detail)?;
            Ok(())
        })?;
        Ok(review)
    }

    /// Policy simulation (ADR-024): each identity named in `proposed` gets exactly those grants; every decision that
    /// changes, on every secret and on system-wide operations. Read-only, like `inspect`.
    pub fn simulate(&mut self, p: &Principal, proposed: Vec<NewGrant>) -> Result<Simulation> {
        self.require_system(p, Action::Admin, "access.simulate", "-")?;
        if proposed.is_empty() {
            // An empty answer would read as "nothing changes" when nothing was evaluated.
            return Err(Error::invalid("the grants file names no identity"));
        }
        for (i, g) in proposed.iter().enumerate() {
            let check =
                |r: Result<()>| r.map_err(|e| Error::invalid(format!("grant {i} ({}): {}", g.identity, e.message)));
            check(validate_name("identity", &g.identity))?;
            check(policy::validate_pattern(&g.path))?;
            if let Some(e) = &g.environment {
                check(validate_name("environment", e))?;
            }
            if g.actions.is_empty() {
                check(Err(Error::invalid("a grant needs at least one action")))?;
            }
        }
        if proposed.len() > 1000 {
            return Err(Error::invalid("at most 1000 grants per simulation"));
        }
        let names: std::collections::BTreeSet<String> = proposed.iter().map(|g| g.identity.clone()).collect();
        for name in &names {
            if store::identity(&self.conn, name)?.is_none() {
                return Err(Error::invalid(format!("identity {name} does not exist")));
            }
        }
        let secrets = store::all_secrets(&self.conn)?;
        let now = self.now();
        let same = |a: &[Action], path: &str, env: &Option<String>, exp: Option<Timestamp>, g: &Grant| {
            let (mut x, mut y) = (a.to_vec(), g.actions.clone());
            x.sort();
            x.dedup();
            y.sort();
            y.dedup();
            x == y && path == g.path && *env == g.environment && exp == g.expires_at
        };
        let mut sim = Simulation {
            identities: names.iter().cloned().collect(),
            disabled: Vec::new(),
            changes: Vec::new(),
            remove: Vec::new(),
            add: Vec::new(),
        };
        for name in &names {
            let ident = store::identity(&self.conn, name)?
                .ok_or_else(|| Error::invalid(format!("identity {name} does not exist")))?;
            let before = store::grants_of(&self.conn, name)?;
            // Proposed grants get negative ids, so a decision names the file index it came from.
            let after: Vec<Grant> = proposed
                .iter()
                .enumerate()
                .filter(|(_, g)| &g.identity == name)
                .map(|(i, g)| Grant {
                    id: -(i as i64) - 1,
                    identity: g.identity.clone(),
                    actions: g.actions.clone(),
                    path: g.path.clone(),
                    environment: g.environment.clone(),
                    expires_at: g.expires_at,
                })
                .collect();
            sim.remove.extend(
                before
                    .iter()
                    .filter(|b| {
                        !after
                            .iter()
                            .any(|a| same(&a.actions, &a.path, &a.environment, a.expires_at, b))
                    })
                    .cloned(),
            );
            sim.add.extend(
                after
                    .iter()
                    .filter(|a| {
                        !before
                            .iter()
                            .any(|b| same(&a.actions, &a.path, &a.environment, a.expires_at, b))
                    })
                    .map(|a| proposed[(-a.id - 1) as usize].clone()),
            );
            if ident.disabled {
                sim.disabled.push(name.clone());
                continue;
            }
            let scopes = std::iter::once((None, None)).chain(
                secrets
                    .iter()
                    .map(|s| (Some(s.path.as_str()), Some(s.environment.as_str()))),
            );
            for (path, environment) in scopes {
                let res = Resource { path, environment };
                for action in Action::ALL {
                    let (b, a) = (
                        policy::authorize(&before, *action, res, now),
                        policy::authorize(&after, *action, res, now),
                    );
                    if b.allowed != a.allowed {
                        sim.changes.push(DecisionChange {
                            identity: name.clone(),
                            path: path.map(str::to_owned),
                            environment: environment.map(str::to_owned),
                            action: *action,
                            allowed: a.allowed,
                            current_grant: b.grant,
                            file_grant: a.grant.map(|id| (-id - 1) as usize),
                        });
                    }
                }
            }
        }
        Ok(sim)
    }

    // ----- audit and status -------------------------------------------------------------------------------------

    pub fn audit_list(
        &mut self,
        p: &Principal,
        after: i64,
        limit: i64,
        target: Option<&str>,
    ) -> Result<Vec<AuditEvent>> {
        self.require_system(p, Action::Audit, "audit.list", "-")?;
        audit::list(&self.conn, after, limit.clamp(1, 1000), target)
    }

    pub fn audit_verify(
        &mut self,
        p: &Principal,
        expect_seq: Option<i64>,
        expect_mac: Option<&str>,
    ) -> Result<audit::Verification> {
        if expect_seq.is_some_and(|s| s < 1) || (expect_mac.is_some() && expect_seq.is_none()) {
            // A check that silently compares nothing would read as a pass.
            return Err(Error::invalid(
                "an anchor is expect_seq >= 1, optionally with expect_mac",
            ));
        }
        self.require_system(p, Action::Audit, "audit.verify", "-")?;
        audit::verify(&self.conn, &self.keys, expect_seq, expect_mac)
    }

    pub fn status(&mut self, p: &Principal) -> Result<Status> {
        let now = self.now();
        let secrets = self.list_secrets(p)?;
        let mut expiring = Vec::new();
        let mut open_rotations = Vec::new();
        let mut posture = Vec::new();
        let mut find = |kind, path: &SecretPath, detail, since| {
            posture.push(Finding {
                kind,
                path: path.clone(),
                detail,
                since,
            })
        };
        for s in &secrets {
            if let Some(r) = store::open_rotation(&self.conn, s.path.as_str())? {
                let view = rotation_view(&self.conn, r)?;
                let r = &view.rotation;
                if r.created_at <= now - STUCK_ROTATION_DAYS * DAY {
                    let detail = format!(
                        "rotation to v{} {} for {} days, {} consumer(s) pending",
                        r.to_version,
                        r.state.as_str(),
                        (now - r.created_at) / DAY,
                        view.pending.len()
                    );
                    find("stuck_rotation", &s.path, detail, Some(r.created_at));
                }
                if let Some(d) = r.adopt_by.filter(|d| *d <= now && r.state != RotationState::Adopted) {
                    let detail = format!(
                        "adoption deadline for v{} passed, waiting for: {}",
                        r.to_version,
                        view.pending.join(", ")
                    );
                    find("overdue_rotation", &s.path, detail, Some(d));
                }
                open_rotations.push(view);
            }
            for c in store::consumers(&self.conn, s.path.as_str())? {
                let last = c.last_fetched_at.max(c.last_acked_at);
                if last.is_none_or(|t| t <= now - INACTIVE_CONSUMER_DAYS * DAY) {
                    let detail = match last {
                        Some(t) => format!("consumer {} has not fetched for {} days", c.identity, (now - t) / DAY),
                        None => format!("consumer {} has never fetched", c.identity),
                    };
                    find("inactive_consumer", &s.path, detail, last);
                }
            }
            let Some(cur) = s.current_version else { continue };
            let (exp, created): (Option<i64>, i64) = self.conn.query_row(
                "SELECT expires_at, created_at FROM versions WHERE path = ?1 AND number = ?2",
                params![s.path.as_str(), cur],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if created <= now - STALE_SECRET_DAYS * DAY {
                let detail = format!("v{cur} not rotated for {} days", (now - created) / DAY);
                find("stale_secret", &s.path, detail, Some(created));
            }
            if let Some(exp) = exp.filter(|e| *e <= now + EXPIRY_WARNING_DAYS * DAY) {
                expiring.push(ExpiringVersion {
                    path: s.path.clone(),
                    version: cur,
                    expires_at: exp,
                    expired: exp <= now,
                });
            }
        }
        Ok(Status {
            identity: p.name.clone(),
            kind: p.kind,
            server_version: env!("CARGO_PKG_VERSION"),
            schema_version: store::schema_version(&self.conn)?,
            visible_secrets: secrets.len(),
            open_rotations,
            expiring,
            posture,
        })
    }

    /// Opens every stored version and verifies the audit chain: the integrity check for a restored backup.
    pub fn check_integrity(&self) -> Result<IntegrityReport> {
        let mut st = self
            .conn
            .prepare("SELECT path, number, key_id, dek, value FROM versions ORDER BY path, number")?;
        let mut rows = st.query([])?;
        let (mut checked, mut failed) = (0, Vec::new());
        while let Some(r) = rows.next()? {
            let (path, number): (String, i64) = (r.get(0)?, r.get(1)?);
            let sealed = crypto::Sealed {
                key_id: r.get(2)?,
                dek: r.get(3)?,
                value: r.get(4)?,
            };
            checked += 1;
            if self.keys.open(&path, number, &sealed).is_err() {
                failed.push(format!("{path}@{number}"));
            }
        }
        let audit = audit::verify(&self.conn, &self.keys, None, None)?;
        let mut tokens_failed = Vec::new();
        let mut st = self
            .conn
            .prepare("SELECT id, identity, digest, expires_at, revoked, mac FROM tokens ORDER BY id")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let row = token_row(
                id,
                &r.get::<_, String>(1)?,
                &r.get::<_, String>(2)?,
                r.get(3)?,
                r.get(4)?,
            );
            if !self
                .keys
                .token_mac_matches(&row, &r.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default())
            {
                tokens_failed.push(id);
            }
        }
        let authz = authz_problem(&self.conn, &self.keys)?;
        Ok(IntegrityReport {
            ok: failed.is_empty() && audit.ok && tokens_failed.is_empty() && authz.is_none(),
            versions_checked: checked,
            versions_failed: failed,
            tokens_failed,
            authz,
            audit,
        })
    }

    /// Offline recovery (server stopped; needs the master key and the database file): a new token for an existing,
    /// enabled identity, audited as `system`. For a lost admin token, or after token rows failed their integrity check.
    pub fn recovery_token(&mut self, identity: &str, ttl_seconds: Option<i64>) -> Result<CreatedToken> {
        let now = self.now();
        let expires_at = match ttl_seconds {
            Some(s) if s > 0 => Some(now.checked_add(s).ok_or_else(|| Error::invalid("ttl is too large"))?),
            Some(_) => return Err(Error::invalid("ttl must be positive")),
            None => None,
        };
        match store::identity(&self.conn, identity)? {
            Some(i) if !i.disabled => {}
            Some(_) => return Err(Error::invalid("identity is disabled")),
            None => return Err(Error::not_found("identity")),
        }
        // Refused over a tampered authorization state: sealing a new token would also seal the tampering.
        let tx = begin(&mut self.conn, &self.keys, &mut self.authz)?;
        let t = insert_token(&tx, &self.keys, identity, "offline recovery token", expires_at, now)?;
        let detail = json!({"token": t.id, "expires_at": t.expires_at, "offline": true});
        audit::append(&tx, &self.keys, now, "system", "token.create", identity, "ok", detail)?;
        commit(tx, &self.keys, now)?;
        Ok(t)
    }

    /// Master-key rotation (offline, server stopped). The service must be opened with `Keyring::new(new, &[old])`.
    /// In one transaction: verify the whole audit chain under the old keys (refuse if broken), re-wrap every data key
    /// under the new KEK (values are not re-encrypted), re-seal token rows, re-chain the audit log under the new audit key, and record the
    /// rotation with the old head MAC. Afterwards only the new key opens the database; backups taken before still need
    /// the old one.
    pub fn rotate_master_key(&mut self) -> Result<RekeyReport> {
        let now = self.now();
        // Verifies the authorization seal under the old key first: re-sealing must not legitimize tampering.
        let tx = begin(&mut self.conn, &self.keys, &mut self.authz)?;
        let before = audit::verify(&tx, &self.keys, None, None)?;
        if !before.ok {
            return Err(Error::integrity(format!(
                "audit chain is broken at event {:?}; refusing to re-key (it would hide the tampering)",
                before.first_failure
            )));
        }
        let active = self.keys.active_key_id().to_owned();
        let rows: Vec<(String, i64, crypto::Sealed)> = {
            let mut st = tx.prepare("SELECT path, number, key_id, dek, value FROM versions WHERE key_id <> ?1")?;
            st.query_map([&active], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    crypto::Sealed {
                        key_id: r.get(2)?,
                        dek: r.get(3)?,
                        value: r.get(4)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        for (path, number, sealed) in &rows {
            let re = self.keys.rewrap(path, *number, sealed)?;
            tx.execute(
                "UPDATE versions SET key_id = ?3, dek = ?4 WHERE path = ?1 AND number = ?2",
                params![path, number, re.key_id, re.dek],
            )?;
        }
        let tokens = seal_tokens(&tx, &self.keys, None, true)?;
        let events = audit::rechain(&tx, &self.keys)?;
        audit::append(
            &tx,
            &self.keys,
            now,
            "system",
            "system.master_key_rotated",
            "-",
            "ok",
            json!({"new_key_id": active, "versions_rewrapped": rows.len(), "events_rechained": events, "tokens_resealed": tokens,
                   "previous_head_seq": before.head_seq, "previous_head_mac": before.head_mac}),
        )?;
        seal_authz(&tx, &self.keys, now, json!({}))?;
        commit(tx, &self.keys, now)?;
        Ok(RekeyReport {
            new_key_id: active,
            versions_rewrapped: rows.len(),
            events_rechained: events,
        })
    }

    /// A consistent copy of the database (values stay sealed; the master key is not included).
    pub fn backup(&self, dest: &Path) -> Result<()> {
        if dest.exists() {
            return Err(Error::conflict(
                "backup_exists",
                "the backup file already exists; refusing to overwrite",
            ));
        }
        let name = dest
            .to_str()
            .ok_or_else(|| Error::invalid("backup path must be valid UTF-8"))?;
        // Written under another name and renamed when complete: a backup killed or out of space midway never leaves a
        // truncated copy where tools that sync backups would take it.
        let partial = format!("{name}.partial");
        // VACUUM INTO accepts an empty file: create it owner-only first, so the copy is never readable by others.
        drop(store::create_private(Path::new(&partial)).map_err(|e| {
            let hint = if e.kind() == std::io::ErrorKind::AlreadyExists {
                " (a leftover from an interrupted backup; delete it)"
            } else {
                ""
            };
            Error::internal(format!("cannot create {partial}: {e}{hint}"))
        })?);
        let written = self
            .conn
            .execute("VACUUM INTO ?1", [&partial])
            .map_err(Error::from)
            .and_then(|_| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&partial)
                    .and_then(|f| f.sync_all())
                    .map_err(|e| Error::internal(format!("cannot sync {partial}: {e}")))
            })
            // shortcut: exists-then-rename can replace a file created in between by someone else; the name is the
            // operator's, so that race is theirs. A hard link would not clobber but fails on FAT and some shares.
            .and_then(|_| {
                if dest.exists() {
                    return Err(Error::conflict(
                        "backup_exists",
                        "the backup file already exists; refusing to overwrite",
                    ));
                }
                std::fs::rename(&partial, dest).map_err(|e| Error::internal(format!("cannot rename {partial}: {e}")))
            });
        if written.is_err() {
            let _ = std::fs::remove_file(&partial);
            return written;
        }
        // The copy is complete under its name; only its durability across a power loss is in doubt.
        store::sync_parent(dest).map_err(|e| {
            Error::internal(format!(
                "backup written to {name}, but its directory could not be synced ({e}); run verify-backup on it"
            ))
        })
    }

    /// Records `rotation.deadline_passed` once for each open rotation whose adoption deadline has passed with
    /// consumers still pending. Revokes nothing: that stays an operator decision (`complete --force`).
    pub fn sweep_deadlines(&mut self) -> Result<usize> {
        let now = self.now();
        let tx = begin(&mut self.conn, &self.keys, &mut self.authz)?;
        let paths: Vec<String> = tx
            .prepare(
                "SELECT path FROM rotations WHERE state IN ('staged', 'adopting', 'adopted')
                 AND adopt_by <= ?1 AND deadline_reported_at IS NULL",
            )?
            .query_map([now], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut reported = 0;
        for path in paths {
            refresh_rotation(&tx, &self.keys, now, &path)?;
            let Some(r) = store::open_rotation(&tx, &path)? else {
                continue;
            };
            if r.state == RotationState::Adopted {
                continue;
            }
            let view = rotation_view(&tx, r)?;
            let r = &view.rotation;
            audit::append(
                &tx,
                &self.keys,
                now,
                "system",
                "rotation.deadline_passed",
                &path,
                "ok",
                json!({"rotation": r.id, "to": r.to_version, "adopt_by": r.adopt_by, "pending": view.pending}),
            )?;
            tx.execute(
                "UPDATE rotations SET deadline_reported_at = ?2 WHERE id = ?1",
                params![r.id, now],
            )?;
            reported += 1;
        }
        commit(tx, &self.keys, now)?;
        Ok(reported)
    }

    /// The whole chain, verified; its head is what an anchor records (ADR-015).
    pub fn verify_audit_chain(&self) -> Result<audit::Verification> {
        audit::verify(&self.conn, &self.keys, None, None)
    }

    /// Whether the log extends an anchor written earlier (ADR-015); see `audit::check_anchor`.
    pub fn check_anchor(&self, a: &audit::Anchor, full: bool) -> Result<audit::Verification> {
        audit::check_anchor(&self.conn, &self.keys, a, full)
    }

    /// The newest audit sequence number, unverified: where to look for the witness entry to check (ADR-022).
    pub fn audit_head(&self) -> Result<i64> {
        audit::head_seq(&self.conn)
    }

    /// `audit_head` of a database file, opened read-only (`check-config`).
    pub fn audit_head_of(db: &Path) -> Result<i64> {
        let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        audit::head_seq(&conn)
    }

    pub fn record_system_event(&mut self, action: &str, detail: Value) -> Result<()> {
        let now = self.now();
        let tx = begin(&mut self.conn, &self.keys, &mut self.authz)?;
        audit::append(&tx, &self.keys, now, "system", action, "-", "ok", detail)?;
        commit(tx, &self.keys, now)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RekeyReport {
    pub new_key_id: String,
    pub versions_rewrapped: usize,
    pub events_rechained: i64,
}

fn wrong_master_key() -> Error {
    Error::new(
        Kind::Integrity,
        "wrong_master_key",
        "the master key does not match this database, or its newest audit event was modified",
    )
}

/// `Service::preflight`: `seal_problem` is `None` when the seal verifies or was not checked (upgrade pending).
#[derive(Debug, Clone, Serialize)]
pub struct Preflight {
    pub schema: i64,
    pub supported_schema: i64,
    pub seal_checked: bool,
    pub seal_problem: Option<&'static str>,
    pub anchor: Option<audit::Verification>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrityReport {
    pub ok: bool,
    pub versions_checked: i64,
    pub versions_failed: Vec<String>,
    /// Token rows whose MAC does not verify: planted or altered in the database file. They are refused.
    pub tokens_failed: Vec<i64>,
    /// Why the authorization seal does not verify (ADR-012); `None` when it does.
    pub authz: Option<&'static str>,
    pub audit: audit::Verification,
}

fn insert_token(
    conn: &Connection,
    keys: &Keyring,
    identity: &str,
    description: &str,
    expires_at: Option<Timestamp>,
    at: Timestamp,
) -> Result<CreatedToken> {
    let (token, digest) = crypto::new_token();
    conn.execute(
        "INSERT INTO tokens (identity, digest, description, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![identity, digest, description, at, expires_at],
    )?;
    let id = conn.last_insert_rowid();
    seal_tokens(conn, keys, Some(id), false)?;
    Ok(CreatedToken {
        id,
        identity: identity.to_owned(),
        expires_at,
        token,
    })
}

/// What a token row's MAC covers.
fn token_row(id: i64, identity: &str, digest: &str, expires_at: Option<Timestamp>, revoked: bool) -> String {
    let exp = expires_at.map_or_else(|| "-".to_owned(), |e| e.to_string());
    format!(
        "secretflow/token/v1\n{id}\n{identity}\n{digest}\n{exp}\n{}",
        u8::from(revoked)
    )
}

/// Writes the MAC of one token row (`only`) or all of them with the active key. With `check`, a row whose current
/// MAC does not verify is left as it is (still refused), so re-sealing never legitimizes a planted row.
fn seal_tokens(conn: &Connection, keys: &Keyring, only: Option<i64>, check: bool) -> Result<usize> {
    type Row = (i64, String, String, Option<Timestamp>, bool, Option<Vec<u8>>);
    let rows: Vec<Row> = conn
        .prepare("SELECT id, identity, digest, expires_at, revoked, mac FROM tokens WHERE ?1 IS NULL OR id = ?1")?
        .query_map([only], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut n = 0;
    for (id, identity, digest, exp, revoked, mac) in rows {
        let row = token_row(id, &identity, &digest, exp, revoked);
        if check && !keys.token_mac_matches(&row, mac.as_deref().unwrap_or(&[])) {
            continue;
        }
        let mac = keys.token_mac(&row);
        conn.execute("UPDATE tokens SET mac = ?2 WHERE id = ?1", params![id, mac])?;
        n += 1;
    }
    Ok(n)
}

// ----- authorization seal (ADR-012) ---------------------------------------------------------------------------

/// The rows sealed up to schema 6 (ADR-012): who may do what. Kept to verify a seal written before the upgrade.
const AUTHZ_ROWS_V1: &[&str] = &[
    "SELECT 'identity', name, kind, disabled FROM identities ORDER BY name",
    "SELECT 'grant', id, identity, actions, path, environment, expires_at FROM grants ORDER BY id",
    "SELECT 'token', id, identity, digest, expires_at, revoked, parent FROM tokens ORDER BY id",
    "SELECT 'approval', id, path, operation, version, reason, requested_by, state, expires_at, decided_by, rotation_id
     FROM approvals ORDER BY id",
    // Grants are scoped by environment, and protection gates approvals: both are authorization data.
    "SELECT 'secret', path, environment, approval_required FROM secrets ORDER BY path",
];

/// The rows sealed from schema 7 (ADR-016): the authorization rows, and the lifecycle state that decides what is
/// served and when an old version may be revoked. Sealed together, so a database writer without the master key can
/// neither change one nor put back an older copy of one (that would need the newer seal's audit event removed too).
/// Not sealed: timestamps and descriptions, and version columns stored after the value (reading them would walk the
/// value's overflow pages on every seal); values themselves are bound to their path and version by AEAD.
const AUTHZ_ROWS: &[&str] = &[
    "SELECT 'identity', name, kind, disabled FROM identities ORDER BY name",
    "SELECT 'grant', id, identity, actions, path, environment, expires_at FROM grants ORDER BY id",
    "SELECT 'token', id, identity, digest, expires_at, revoked, parent FROM tokens ORDER BY id",
    "SELECT 'approval', id, path, operation, version, reason, requested_by, state, expires_at, decided_by, rotation_id
     FROM approvals ORDER BY id",
    "SELECT 'secret', path, environment, approval_required, state, owner, max_age_days FROM secrets ORDER BY path",
    "SELECT 'version', path, number, state, key_id FROM versions ORDER BY path, number",
    "SELECT 'consumer', path, identity, explicit, last_fetched_version, last_acked_version FROM consumers
     ORDER BY path, identity",
    "SELECT 'rotation', id, path, from_version, to_version, state, reason, initiated_by, idempotency_key, forced,
     adopt_by, deadline_reported_at FROM rotations ORDER BY id",
];

const AUTHZ_DIRTY: &str = "CREATE TEMP TABLE authz_dirty (x INTEGER PRIMARY KEY);";

/// Connection-local triggers that flag any change to those rows, so every commit that made one re-seals, whichever
/// operation it was. Another connection does not have them: what it changes stays unsealed and fails the check.
fn authz_triggers() -> String {
    let mut sql = String::new();
    let flag = "BEGIN INSERT OR IGNORE INTO authz_dirty VALUES (1); END;\n";
    for table in ["identities", "grants", "tokens", "approvals"] {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            sql += &format!("CREATE TEMP TRIGGER authz_{table}_{event} AFTER {event} ON main.{table} {flag}");
        }
    }
    // Lifecycle rows change at rotation pace, so any change re-seals.
    for table in ["secrets", "versions", "rotations"] {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            sql += &format!("CREATE TEMP TRIGGER authz_{table}_{event} AFTER {event} ON main.{table} {flag}");
        }
    }
    // Every fetch updates its consumer row's timestamp: only a change of the sealed evidence re-seals.
    sql += &format!("CREATE TEMP TRIGGER authz_consumers_INSERT AFTER INSERT ON main.consumers {flag}");
    sql += &format!("CREATE TEMP TRIGGER authz_consumers_DELETE AFTER DELETE ON main.consumers {flag}");
    sql += &format!(
        "CREATE TEMP TRIGGER authz_consumers_UPDATE AFTER UPDATE ON main.consumers WHEN OLD.path IS NOT NEW.path
         OR OLD.identity IS NOT NEW.identity OR OLD.explicit IS NOT NEW.explicit
         OR OLD.last_fetched_version IS NOT NEW.last_fetched_version
         OR OLD.last_acked_version IS NOT NEW.last_acked_version {flag}"
    );
    sql
}

/// The canonical text the seal covers: a version line, the seal's audit sequence number, then one JSON array per row.
/// `v1`: the text a schema-6 seal covered (ADR-012), only to verify it once at the upgrade.
fn authz_state(conn: &Connection, seq: i64, v1: bool) -> Result<String> {
    use rusqlite::types::ValueRef;
    let (version, rows) = if v1 {
        ("secretflow/authz/v1", AUTHZ_ROWS_V1)
    } else {
        ("secretflow/authz/v2", AUTHZ_ROWS)
    };
    let mut out = format!("{version}\n{seq}\n");
    for sql in rows {
        let mut st = conn.prepare_cached(sql)?;
        let n = st.column_count();
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let mut cols = Vec::with_capacity(n);
            for i in 0..n {
                cols.push(match r.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(v) => v.into(),
                    ValueRef::Text(t) => std::str::from_utf8(t)
                        .map_err(|_| Error::integrity("an authorization row is not valid UTF-8"))?
                        .into(),
                    // STRICT tables cannot hold these in the sealed columns.
                    ValueRef::Real(_) | ValueRef::Blob(_) => {
                        return Err(Error::integrity("an authorization row has an unexpected type"));
                    }
                });
            }
            out.push_str(&Value::Array(cols).to_string());
            out.push('\n');
        }
    }
    Ok(out)
}

/// Seals the current authorization state inside the caller's transaction: an `authz.sealed` audit event carrying
/// the MAC, and the seal row pointing at that event.
fn seal_authz(tx: &Connection, keys: &Keyring, now: Timestamp, mut detail: Value) -> Result<()> {
    let seq = audit::head_seq(tx)? + 1;
    let mac = keys.authz_mac(&authz_state(tx, seq, false)?);
    detail["seal"] = crypto::hex(&mac).into();
    if audit::append(tx, keys, now, "system", "authz.sealed", "-", "ok", detail)? != seq {
        return Err(Error::internal("the audit sequence moved while sealing"));
    }
    tx.execute(
        "INSERT INTO authz_seal (id, seq, mac) VALUES (1, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, mac = excluded.mac",
        params![seq, mac],
    )?;
    tx.execute("DELETE FROM authz_dirty", [])?;
    Ok(())
}

fn authz_problem(conn: &Connection, keys: &Keyring) -> Result<Option<&'static str>> {
    seal_problem(conn, keys, false)
}

fn seal_problem(conn: &Connection, keys: &Keyring, v1: bool) -> Result<Option<&'static str>> {
    if let Some(p) = schema_problem(conn)? {
        return Ok(Some(p));
    }
    let seal: Option<(i64, Vec<u8>)> = conn
        .query_row("SELECT seq, mac FROM authz_seal WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((seq, mac)) = seal else {
        return Ok(Some("the authorization seal is missing"));
    };
    if !keys.authz_mac_matches(&authz_state(conn, seq, v1)?, &mac) {
        return Ok(Some(
            "identities, grants, tokens, approvals, secrets, versions, consumers or rotations were changed outside \
             GuardChange",
        ));
    }
    let event: Option<(String, Option<String>)> = conn
        .query_row("SELECT action, detail FROM audit WHERE seq = ?1", [seq], |r| {
            let detail: String = r.get(1)?;
            Ok((
                r.get(0)?,
                audit::canonical_detail(&detail).and_then(|d| d["seal"].as_str().map(String::from)),
            ))
        })
        .optional()?;
    if event != Some(("authz.sealed".into(), Some(crypto::hex(&mac)))) {
        return Ok(Some("the authorization seal does not match its audit event"));
    }
    // Putting back an older seal (with the rows it covered) needs every later seal event gone: the chain from the
    // seal on must verify and contain no newer seal. Only truncating the whole tail gets past this, and an exported
    // audit anchor catches that (ADR-007).
    if !audit::verify_from(conn, keys, seq)?.ok {
        return Ok(Some("the audit chain after the authorization seal does not verify"));
    }
    let newer: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM audit WHERE seq > ?1 AND action = 'authz.sealed')",
        [seq],
        |r| r.get(0),
    )?;
    if newer {
        return Ok(Some("the authorization state was rolled back to an older seal"));
    }
    Ok(None)
}

fn schema_problem(conn: &Connection) -> Result<Option<&'static str>> {
    Ok((schema_rows(conn)? != expected_schema())
        .then_some("the database schema was changed outside GuardChange (a trigger, view or altered table)"))
}

/// Re-verifies the seal only when another connection has committed since the last check: this connection's own
/// commits re-seal, so they do not change `data_version` and need no check. A failed check stays failed until the
/// data changes again.
fn check_authz(conn: &Connection, keys: &Keyring, seen: &mut (i64, bool)) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA data_version", [], |r| r.get(0))?;
    if version != seen.0 {
        let problem = authz_problem(conn, keys)?;
        if let Some(p) = problem {
            eprintln!("guardchange: authorization integrity check failed: {p}");
        }
        *seen = (version, problem.is_none());
    }
    if seen.1 {
        Ok(())
    } else if conn
        .query_row("SELECT key_id FROM audit ORDER BY seq DESC LIMIT 1", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
        .is_some_and(|id| !keys.holds(&id))
    {
        // The newest event was written under a key this process does not hold: the master key was rotated while it
        // ran. A writer without the key could fake this, but only to change which refusal is shown.
        Err(Error::new(
            Kind::Integrity,
            "wrong_master_key",
            "the master key no longer matches this database (rotated while this process ran?); restart it with the \
             current key",
        ))
    } else {
        Err(Error::new(
            Kind::Integrity,
            "authz_tampered",
            "the authorization or lifecycle state failed its integrity check; restore a backup, or review it and re-seal \
             (`guardchange server check`, docs/operations.md)",
        ))
    }
}

/// A write transaction (IMMEDIATE: it holds the write lock) over a verified authorization state.
fn begin<'c>(conn: &'c mut Connection, keys: &Keyring, seen: &mut (i64, bool)) -> Result<rusqlite::Transaction<'c>> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    check_authz(&tx, keys, seen)?;
    Ok(tx)
}

/// Commits, re-sealing first if the transaction changed the authorization state.
fn commit(tx: rusqlite::Transaction, keys: &Keyring, now: Timestamp) -> Result<()> {
    let dirty: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM authz_dirty)", [], |r| r.get(0))?;
    if dirty {
        seal_authz(&tx, keys, now, json!({}))?;
    }
    tx.commit()?;
    Ok(())
}

/// Upgrade from schema `prior` (< 6, no seal yet): seals token rows (schema < 5) and the authorization state once.
/// Only for a database that really is that old. A database writer can rewrite `user_version`, the seal table and the
/// tail of the log, but not the first event: it must be a `system.init` that does not say the database was born
/// sealed, and the whole chain must verify. What a 1.0 database held at that moment is trusted (ADR-012).
fn upgrade_seal(tx: &Connection, keys: &Keyring, prior: i64) -> Result<()> {
    let refuse = |why: &str| Err(Error::integrity(format!("refusing to seal authorization rows: {why}")));
    if prior == 0 {
        return Err(Error::invalid(
            "the database is not initialized; run `guardchange server init`",
        ));
    }
    let first: Option<(String, String)> = tx
        .query_row("SELECT action, detail FROM audit WHERE seq = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((action, detail)) = first else {
        return refuse("the audit log is empty");
    };
    let detail = audit::canonical_detail(&detail).unwrap_or(Value::Null);
    if action != "system.init" || detail["authz_sealed"] == true {
        return refuse("this database was created with an authorization seal, which was removed");
    }
    let sealed_before: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM audit WHERE action = 'authz.sealed')",
        [],
        |r| r.get(0),
    )?;
    if sealed_before {
        return refuse("an earlier authorization seal was removed");
    }
    let chain = audit::verify(tx, keys, None, None)?;
    if !chain.ok {
        return refuse(&format!("the audit chain is broken at event {:?}", chain.first_failure));
    }
    // 1.0 sealed token rows at open and recorded it; an interrupted 1.0 upgrade may not have.
    let tokens_sealed: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM audit WHERE action = 'system.tokens_sealed')",
        [],
        |r| r.get(0),
    )? || born_with(tx, keys, "tokens_sealed")?;
    if prior < 5 || !tokens_sealed {
        let n = seal_tokens(tx, keys, None, false)?;
        audit::append(
            tx,
            keys,
            now(),
            "system",
            "system.tokens_sealed",
            "-",
            "ok",
            json!({"tokens": n}),
        )?;
    }
    seal_authz(tx, keys, now(), json!({"initial": true, "from_schema": prior}))
}

/// Whether the database's first event, `system.init`, says it was created with this seal (`authz_sealed`,
/// `lifecycle_sealed`). A file writer can rewrite `user_version` and the tail of the log, but not the first event.
fn born_with(conn: &Connection, keys: &Keyring, marker: &str) -> Result<bool> {
    // Checked against its MAC: on the schema-6 path nothing else verifies the first event before this decides.
    Ok(audit::first_event(conn, keys)?.is_some_and(|(action, d)| action == "system.init" && d[marker] == true))
}

/// The schema a database at this version must have: computed once by migrating an empty in-memory database.
fn expected_schema() -> &'static [Vec<Value>] {
    static SCHEMA: std::sync::OnceLock<Vec<Vec<Value>>> = std::sync::OnceLock::new();
    SCHEMA.get_or_init(|| {
        let mut mem = Connection::open_in_memory().expect("in-memory SQLite");
        store::migrate(&mut mem).expect("migrations apply to an empty database");
        schema_rows(&mem).expect("in-memory schema reads")
    })
}

/// Every schema object except SQLite's internal tables and indexes (`sqlite_stat1` after an ANALYZE, autoindexes):
/// those cannot run code. A trigger or view, or a changed table definition, would run inside the server's own
/// statements, so any difference is refused.
fn schema_rows(conn: &Connection) -> Result<Vec<Vec<Value>>> {
    let mut st = conn.prepare(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_schema
         WHERE NOT (type IN ('table', 'index') AND name LIKE 'sqlite\\_%' ESCAPE '\\')
         ORDER BY type, name",
    )?;
    let rows = st.query_map([], |r| {
        Ok(vec![
            Value::from(r.get::<_, String>(0)?),
            Value::from(r.get::<_, String>(1)?),
            Value::from(r.get::<_, String>(2)?),
            r.get::<_, Option<String>>(3)?.map_or(Value::Null, Value::from),
        ])
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The promote step: staged → current, current → previous.
fn promote(tx: &Connection, keys: &Keyring, now: Timestamp, actor: &str, id: i64) -> Result<()> {
    let r = store::rotation(tx, id)?.ok_or_else(|| Error::not_found("rotation"))?;
    let Some(next) = rotation::transition(r.state, Step::Promote)? else {
        return Ok(());
    };
    if let Some(from) = r.from_version {
        store::set_version_state(tx, r.path.as_str(), from, VersionState::Previous)?;
    }
    store::set_version_state(tx, r.path.as_str(), r.to_version, VersionState::Current)?;
    store::set_rotation_state(tx, id, next, now)?;
    tx.execute(
        "UPDATE secrets SET updated_at = ?2 WHERE path = ?1",
        params![r.path.as_str(), now],
    )?;
    audit::append(
        tx,
        keys,
        now,
        actor,
        "rotation.promote",
        r.path.as_str(),
        "ok",
        json!({"rotation": id, "current": r.to_version}),
    )?;
    refresh_rotation(tx, keys, now, r.path.as_str())
}

/// Moves an open rotation between `adopting` and `adopted` according to the consumer registry.
fn refresh_rotation(tx: &Connection, keys: &Keyring, now: Timestamp, path: &str) -> Result<()> {
    let Some(r) = store::open_rotation(tx, path)? else {
        return Ok(());
    };
    if r.state == RotationState::Staged {
        return Ok(());
    }
    let all = store::consumers(tx, path)?
        .iter()
        .all(|c| c.evidence_for(r.to_version) != Evidence::None);
    let step = if all {
        Step::AllAdopted
    } else {
        Step::AdoptionIncomplete
    };
    if let Some(next) = rotation::transition(r.state, step)? {
        store::set_rotation_state(tx, r.id, next, now)?;
        audit::append(
            tx,
            keys,
            now,
            "system",
            "rotation.adoption",
            path,
            "ok",
            json!({"rotation": r.id, "state": next}),
        )?;
    }
    Ok(())
}

fn rotation_view(conn: &Connection, rotation: Rotation) -> Result<RotationView> {
    let consumers = store::consumers(conn, rotation.path.as_str())?;
    let pending: Vec<String> = consumers
        .iter()
        .filter(|c| c.evidence_for(rotation.to_version) == Evidence::None)
        .map(|c| c.identity.clone())
        .collect();
    Ok(RotationView {
        consumers_total: consumers.len(),
        consumers_adopted: consumers.len() - pending.len(),
        pending,
        rotation,
    })
}

fn resolve_value(v: NewValue) -> Result<(Zeroizing<String>, bool)> {
    match (v.value, v.generate_length) {
        (Some(_), Some(_)) => Err(Error::invalid("give either a value or a generated length, not both")),
        (Some(s), None) if s.is_empty() => Err(Error::invalid("a secret value cannot be empty")),
        (Some(s), None) => Ok((Zeroizing::new(s), false)),
        (None, len) => {
            let len = len.unwrap_or(GENERATED_VALUE_LEN);
            if !(16..=1024).contains(&len) {
                return Err(Error::invalid("generated length must be 16-1024"));
            }
            Ok((crypto::generate_value(len), true))
        }
    }
}

fn validate_description(s: &str) -> Result<()> {
    if s.len() > 500 || s.chars().any(char::is_control) {
        Err(Error::invalid(
            "description/reason must be at most 500 characters without control characters",
        ))
    } else {
        Ok(())
    }
}

fn validate_identity_name(name: &str) -> Result<()> {
    validate_name("identity name", name)?;
    if matches!(name, "system" | "anonymous") {
        // The audit log uses these as actors; an identity with either name could pass as the server.
        return Err(Error::invalid("identity names system and anonymous are reserved"));
    }
    Ok(())
}

fn approval_action(op: &str) -> Result<Action> {
    match op {
        "secret.revoke" | "version.revoke" | "rotation.force_complete" => Ok(Action::Revoke),
        "rotation.cancel" => Ok(Action::Rotate),
        "secret.unprotect" => Ok(Action::Admin),
        _ => Err(Error::invalid(
            "operation must be secret.revoke, version.revoke, rotation.force_complete, rotation.cancel or \
             secret.unprotect",
        )),
    }
}

fn require_reason(s: &str) -> Result<()> {
    validate_description(s)?;
    if s.trim().is_empty() {
        return Err(Error::invalid("a reason is required for this operation"));
    }
    Ok(())
}

fn validate_max_age(d: Option<i64>) -> Result<()> {
    match d {
        Some(d) if !(1..=3650).contains(&d) => Err(Error::invalid("max age must be 1-3650 days")),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;

    /// The access review attributes each audited operation through `op_action` (ADR-024): every operation this file
    /// authorizes with a literal action must be listed there with that action.
    #[test]
    fn op_action_matches_every_authorization_in_this_file() {
        let src = include_str!("service.rs");
        let mut seen = 0;
        for (i, _) in src.match_indices("Action::") {
            let rest = &src[i + 8..];
            let Some((name, tail)) = rest.split_once(", \"") else {
                continue;
            };
            let Some((op, _)) = tail.split_once('"') else { continue };
            let Ok(action) = Action::parse(&name.to_lowercase()) else {
                continue;
            };
            if !op.contains('.') || op.contains(' ') {
                continue;
            }
            seen += 1;
            let (a, system) = op_action(op).unwrap_or_else(|| panic!("{op} is not in op_action"));
            assert_eq!(a, action, "{op}");
            // `require_system(p, Action::X, "op"` is system-wide; `load(p, path, Action::X, op)` is on a path.
            let call = &src[i.saturating_sub(48)..i];
            if call.contains("require_system(") {
                assert!(system, "{op} is system-wide");
            } else if call.contains("load(") {
                assert!(!system, "{op} is on a path");
            }
        }
        assert!(seen > 20, "the scan found only {seen} authorizations");
        // Break-glass is checked as `approval.bypass` but its success event is `approval.bypassed`.
        assert_eq!(op_action("approval.bypassed"), op_action("approval.bypass"));
    }

    fn installation() -> (tempfile::TempDir, std::path::PathBuf, MasterKey, Service, Principal) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("x.db");
        let mk = MasterKey::generate();
        let (mut svc, tok) = Service::init(&db, Keyring::new(&mk, &[]), "root").unwrap();
        let admin = svc.authenticate(&tok.token).unwrap();
        svc.create_identity(&admin, "app", IdentityKind::Service).unwrap();
        let new = |v: &str| NewValue {
            value: Some(v.into()),
            generate_length: None,
        };
        svc.create_secret(
            &admin,
            CreateSecret {
                path: "a/b".into(),
                environment: "production".into(),
                description: String::new(),
                max_age_days: None,
                value: new("v1"),
            },
        )
        .unwrap();
        svc.register_consumer(&admin, "a/b", "app").unwrap();
        let req = RotateRequest {
            value: new("v2"),
            reason: "r".into(),
            ..Default::default()
        };
        svc.rotate(&admin, "a/b", req).unwrap();
        (dir, db, mk, svc, admin)
    }

    /// Whatever this connection changes in any sealed table is re-sealed at commit, even a change that touches no
    /// other table: a fresh open finds the seal intact. A consumer's timestamp alone does not re-seal.
    #[test]
    fn every_sealed_table_is_resealed_by_its_own_change() {
        for sql in [
            "UPDATE identities SET disabled = 1 WHERE name = 'app'",
            "UPDATE grants SET expires_at = 1",
            "UPDATE tokens SET expires_at = 1",
            "UPDATE secrets SET owner = 'someone'",
            "INSERT INTO secrets (path, environment, description, owner, state, created_at, updated_at)
             VALUES ('c/d', 'production', '', 'root', 'active', 0, 0)",
            "UPDATE versions SET state = 'revoked' WHERE number = 1",
            "INSERT INTO versions SELECT path, number + 10, 'revoked', key_id, dek, value, created_by, created_at,
             expires_at FROM versions WHERE number = 1",
            "UPDATE consumers SET last_acked_version = 2",
            "INSERT INTO consumers (path, identity, explicit, last_fetched_version) VALUES ('a/b', 'app', 0, 2)
             ON CONFLICT (path, identity) DO UPDATE SET last_fetched_version = excluded.last_fetched_version",
            "DELETE FROM consumers",
            "UPDATE rotations SET reason = 'other'",
            "INSERT INTO rotations (path, to_version, state, reason, initiated_by, created_at, updated_at)
             VALUES ('a/b', 1, 'cancelled', 'x', 'root', 0, 0)",
        ] {
            let (_dir, db, mk, mut svc, _) = installation();
            let tx = begin(&mut svc.conn, &svc.keys, &mut svc.authz).unwrap();
            tx.execute_batch(sql).unwrap();
            commit(tx, &svc.keys, 0).unwrap();
            let fresh = Service::open(&db, Keyring::new(&mk, &[])).unwrap();
            assert_eq!(fresh.authz_problem().unwrap(), None, "{sql}");
        }
        let (_dir, _, _, mut svc, _) = installation();
        let seals = |c: &Connection| -> i64 {
            c.query_row("SELECT COUNT(*) FROM audit WHERE action = 'authz.sealed'", [], |r| {
                r.get(0)
            })
            .unwrap()
        };
        let before = seals(&svc.conn);
        let tx = begin(&mut svc.conn, &svc.keys, &mut svc.authz).unwrap();
        tx.execute_batch("UPDATE consumers SET last_fetched_at = 5, last_acked_at = 5")
            .unwrap();
        commit(tx, &svc.keys, 0).unwrap();
        assert_eq!(seals(&svc.conn), before, "timestamps are not sealed");
    }

    /// ADR-020: a JWT buys one token; its `jti` is scoped by issuer; a disabled identity gets nothing; what has expired
    /// is pruned without a token id being handed out twice, and the seal still verifies afterwards.
    #[test]
    fn oidc_exchange_issues_once_and_prunes_what_expired() {
        let (_dir, db, mk, mut svc, admin) = installation();
        let now = svc.now();
        // The JWTs presented next expire then (a later JWT gets a later `exp`).
        let exp = std::cell::Cell::new(now + 300);
        let x = |iss: &str, jti: &str| OidcExchange {
            identity: "app".into(),
            ttl_seconds: 60,
            issuer: iss.into(),
            subject: "repo:o/r:ref:refs/heads/main".into(),
            jti: jti.into(),
            jwt_expires_at: exp.get(),
            rule: "ci".into(),
        };
        let t1 = svc.exchange_oidc(&x("https://a", "j1")).unwrap();
        assert_eq!(t1.expires_at, Some(now + 60));
        assert_eq!(svc.authenticate(&t1.token).unwrap().name, "app");
        assert_eq!(
            svc.exchange_oidc(&x("https://a", "j1")).unwrap_err().code,
            "oidc_replayed"
        );
        let t2 = svc.exchange_oidc(&x("https://b", "j1")).unwrap();
        // Refusals tell the client nothing more than "unauthenticated"; the audit has the reason.
        svc.set_identity_disabled(&admin, "app", true).unwrap();
        assert_eq!(
            svc.exchange_oidc(&x("https://a", "j2")).unwrap_err().code,
            "unauthenticated"
        );
        svc.set_identity_disabled(&admin, "app", false).unwrap();
        let mut to_root = x("https://a", "j2");
        to_root.identity = "root".into();
        assert_eq!(svc.exchange_oidc(&to_root).unwrap_err().code, "unauthenticated");
        let mut bad = x("https://a", "j2");
        bad.ttl_seconds = MAX_EXCHANGE_TTL + 1;
        assert!(svc.exchange_oidc(&bad).is_err());

        // Past the JWT's exp but within the verifier's leeway, the JWT is still accepted, so its record must remain.
        svc.fixed_now = Some(now + 301);
        svc.exchange_oidc(&x("https://a", "j-other")).unwrap();
        assert_eq!(
            svc.exchange_oidc(&x("https://a", "j1")).unwrap_err().code,
            "oidc_replayed"
        );

        // Past the leeway too: the next exchange prunes what expired, and its id is new.
        svc.fixed_now = Some(now + 300 + OIDC_LEEWAY + 1);
        exp.set(now + 900);
        let t3 = svc.exchange_oidc(&x("https://a", "j3")).unwrap();
        assert!(t3.id > t2.id);
        let ids: Vec<i64> = {
            let mut st = svc
                .conn
                .prepare("SELECT id FROM tokens WHERE description LIKE 'oidc:%'")
                .unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(ids, vec![t3.id]);
        let kept: i64 = svc
            .conn
            .query_row("SELECT count(*) FROM oidc_exchanges", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, 1);
        // Gone only once the verifier refuses the JWT by its `exp` anyway.
        assert!(svc.exchange_oidc(&x("https://a", "j1")).is_ok());

        // At the verifier's limit (`exp + leeway`), the exchange itself refuses: its replay record could be gone.
        let at_limit = svc.now();
        let mut late = x("https://a", "late");
        late.jwt_expires_at = at_limit - OIDC_LEEWAY;
        assert_eq!(svc.exchange_oidc(&late).unwrap_err().code, "unauthenticated");

        // Exchanged tokens do not count against the self-issued cap.
        for i in 0..MAX_SELF_ISSUED_TOKENS {
            svc.exchange_oidc(&x("https://a", &format!("cap-{i}"))).unwrap();
        }
        let own = svc.exchange_oidc(&x("https://a", "own")).unwrap();
        let p = svc.authenticate(&own.token).unwrap();
        svc.create_token(&p, "app", Some(30), "").unwrap();

        // Granted admin after the exchange, the token still cannot outlive itself or issue for anyone else.
        svc.add_grant(
            &admin,
            NewGrant {
                identity: "app".into(),
                actions: vec![Action::Admin],
                path: "**".into(),
                environment: None,
                expires_at: None,
            },
        )
        .unwrap();
        let p = svc.authenticate(&own.token).unwrap();
        assert_eq!(
            svc.create_token(&p, "app", None, "").unwrap_err().code,
            "invalid_request"
        );
        assert_eq!(
            svc.create_token(&p, "root", Some(30), "").unwrap_err().code,
            "forbidden"
        );
        svc.create_token(&p, "app", Some(30), "").unwrap();

        let events: Vec<String> = {
            let mut st = svc
                .conn
                .prepare("SELECT detail FROM audit WHERE action = 'token.exchange'")
                .unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert!(events.len() >= 5, "{events:?}");
        assert!(events.iter().all(|e| !e.contains("sft_")));
        drop(svc);
        assert_eq!(
            Service::open(&db, Keyring::new(&mk, &[]))
                .unwrap()
                .authz_problem()
                .unwrap(),
            None
        );
    }

    /// The same events chained again with the key, without the birth marker: a database created by 1.2.
    fn born_before_lifecycle_seal(svc: &mut Service) {
        let tx = svc.conn.transaction().unwrap();
        let events: Vec<(i64, String, String, String, String, String)> = {
            let mut st = tx
                .prepare("SELECT at, actor, action, target, outcome, detail FROM audit ORDER BY seq")
                .unwrap();
            st.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        tx.execute("DELETE FROM audit", []).unwrap();
        for (i, (at, actor, action, target, outcome, detail)) in events.into_iter().enumerate() {
            let mut d: Value = serde_json::from_str(&detail).unwrap();
            if i == 0 {
                d.as_object_mut().unwrap().remove("lifecycle_sealed");
            }
            audit::append(&tx, &svc.keys, at, &actor, &action, &target, &outcome, d).unwrap();
        }
        tx.commit().unwrap();
    }

    /// What 1.2 left: the newest seal over the v1 rows, at schema 6.
    fn sealed_as_schema_6(svc: &mut Service) {
        let tx = svc.conn.transaction().unwrap();
        let seq = audit::head_seq(&tx).unwrap() + 1;
        let mac = svc.keys.authz_mac(&authz_state(&tx, seq, true).unwrap());
        let detail = json!({"seal": crypto::hex(&mac)});
        audit::append(&tx, &svc.keys, 0, "system", "authz.sealed", "-", "ok", detail).unwrap();
        tx.execute("UPDATE authz_seal SET seq = ?1, mac = ?2", params![seq, mac])
            .unwrap();
        // Tables added after schema 6 did not exist yet.
        tx.execute_batch("DROP TABLE oidc_exchanges").unwrap();
        tx.pragma_update(None, "user_version", 6).unwrap();
        tx.commit().unwrap();
    }

    /// ADR-018: the preflight reads without writing. A current database has its seal checked; one awaiting an upgrade
    /// is reported as such and left at its schema; a wrong key and a tampered seal are reported as `open` would.
    #[test]
    fn preflight_reports_without_changing_the_database() {
        let (_dir, db, mk, mut svc, _) = installation();
        let keys = Keyring::new(&mk, &[]);
        let p = Service::preflight(&db, &keys, None).unwrap();
        assert!(p.seal_checked && p.seal_problem.is_none() && p.schema == store::SCHEMA_VERSION);
        let other = Keyring::new(&MasterKey::generate(), &[]);
        assert_eq!(
            Service::preflight(&db, &other, None).unwrap_err().code,
            "wrong_master_key"
        );
        let raw = Connection::open(&db).unwrap();
        raw.execute_batch("UPDATE identities SET kind = 'user' WHERE name = 'app'")
            .unwrap();
        assert!(Service::preflight(&db, &keys, None).unwrap().seal_problem.is_some());
        raw.execute_batch("UPDATE identities SET kind = 'service' WHERE name = 'app'")
            .unwrap();
        sealed_as_schema_6(&mut svc);
        drop(svc);
        // `raw` stays open, so writes would sit in the WAL: compare it too, and the state it holds.
        let wal = || std::fs::read(db.with_extension("db-wal")).unwrap_or_default();
        let state = || -> (i64, i64, i64) {
            raw.query_row(
                "SELECT (SELECT COUNT(*) FROM audit), (SELECT seq FROM authz_seal), (SELECT COUNT(*) FROM sqlite_master)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        let before = (std::fs::read(&db).unwrap(), wal(), state());
        let p = Service::preflight(&db, &keys, None).unwrap();
        assert!(p.schema == 6 && !p.seal_checked && p.seal_problem.is_none());
        assert!(
            (std::fs::read(&db).unwrap(), wal(), state()) == before,
            "the preflight wrote to the database"
        );
        assert_eq!(store::schema_version(&raw).unwrap(), 6);
        raw.pragma_update(None, "user_version", store::SCHEMA_VERSION + 1)
            .unwrap();
        assert_eq!(Service::preflight(&db, &keys, None).unwrap_err().code, "schema_too_new");
    }

    /// ADR-016 upgrade: a schema-6 database is sealed over the lifecycle rows too when it is opened, only if its
    /// schema-6 seal holds and it was not created with the lifecycle seal. The last case is a file writer's attempt
    /// to have rows they edited sealed: a 1.3 database truncated back to an old seal, `user_version` set to 6.
    #[test]
    fn a_schema_6_seal_is_extended_only_when_intact_and_genuine() {
        for (born_in_1_2, tampered, extended) in [(true, false, true), (true, true, false), (false, false, false)] {
            let (_dir, db, mk, mut svc, _) = installation();
            if born_in_1_2 {
                born_before_lifecycle_seal(&mut svc);
            }
            sealed_as_schema_6(&mut svc);
            drop(svc);
            let raw = Connection::open(&db).unwrap();
            if tampered {
                raw.execute_batch("UPDATE identities SET kind = 'user' WHERE name = 'app'")
                    .unwrap();
            }
            let svc = Service::open(&db, Keyring::new(&mk, &[])).unwrap();
            let case = format!("born in 1.2: {born_in_1_2}, tampered: {tampered}");
            assert_eq!(
                store::schema_version(&svc.conn).unwrap(),
                store::SCHEMA_VERSION,
                "{case}"
            );
            assert_eq!(svc.authz_problem().unwrap().is_none(), extended, "{case}");
            let lifecycle: i64 = raw
                .query_row(
                    "SELECT COUNT(*) FROM audit WHERE json_extract(detail, '$.lifecycle') = 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(lifecycle == 1, extended, "{case}");
        }

        // The first event rewritten to drop its birth marker, then made to look like schema 6: the open refuses, rather
        // than sealing whatever lifecycle rows a file writer left (review finding before 1.10).
        let (_dir, db, mk, mut svc, _) = installation();
        sealed_as_schema_6(&mut svc);
        drop(svc);
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "UPDATE audit SET detail = json_remove(detail, '$.lifecycle_sealed') WHERE seq = 1;
                 UPDATE identities SET kind = 'user' WHERE name = 'app';",
            )
            .unwrap();
        assert_eq!(
            Service::open(&db, Keyring::new(&mk, &[])).map(|_| ()).unwrap_err().code,
            "integrity_error"
        );

        // Only `user_version` rewritten on a database sealed over every row: nothing is re-sealed, and its seal holds.
        let (_dir, db, mk, svc, _) = installation();
        drop(svc);
        Connection::open(&db)
            .unwrap()
            .pragma_update(None, "user_version", 6)
            .unwrap();
        let svc = Service::open(&db, Keyring::new(&mk, &[])).unwrap();
        assert_eq!(svc.authz_problem().unwrap(), None);
    }
}
