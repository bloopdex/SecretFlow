//! End-to-end tests of the service against a real SQLite file: the security invariants of
//! docs/security/threat-model.md and the rotation rules of ADR-008.

use guardchange_core::crypto::{Keyring, MasterKey};
use guardchange_core::model::{Action, IdentityKind, RotationState, VersionState};
use guardchange_core::service::{CreateSecret, NewApproval, NewGrant, NewValue, Principal, RotateRequest, Service};
use std::path::PathBuf;

const VALUE: &str = "pg-password-c4f1d9e2b7a8";

struct Env {
    _dir: tempfile::TempDir,
    db: PathBuf,
    key: String,
    svc: Service,
    admin: Principal,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sf.db");
        let mk = MasterKey::generate();
        let key = mk.encode().to_string();
        let (mut svc, tok) = Service::init(&db, Keyring::new(&mk, &[]), "root").unwrap();
        let admin = svc.authenticate(&tok.token).unwrap();
        Env {
            _dir: dir,
            db,
            key,
            svc,
            admin,
        }
    }

    fn keyring(&self) -> Keyring {
        Keyring::new(&MasterKey::decode(&self.key).unwrap(), &[])
    }

    /// An identity with a token and grants; returns its principal.
    fn identity(&mut self, name: &str, kind: IdentityKind, grants: &[(&[Action], &str, Option<&str>)]) -> Principal {
        self.svc.create_identity(&self.admin, name, kind).unwrap();
        for (actions, path, env) in grants {
            self.svc
                .add_grant(
                    &self.admin,
                    NewGrant {
                        identity: name.into(),
                        actions: actions.to_vec(),
                        path: (*path).into(),
                        environment: env.map(Into::into),
                        expires_at: None,
                    },
                )
                .unwrap();
        }
        let t = self.svc.create_token(&self.admin, name, None, "test").unwrap();
        self.svc.authenticate(&t.token).unwrap()
    }

    fn create(&mut self, path: &str, value: &str) {
        self.svc
            .create_secret(
                &self.admin,
                CreateSecret {
                    path: path.into(),
                    environment: "production".into(),
                    description: String::new(),
                    max_age_days: Some(30),
                    value: NewValue {
                        value: Some(value.into()),
                        generate_length: None,
                    },
                },
            )
            .unwrap();
    }

    fn rotate_to(&mut self, path: &str, value: &str) -> guardchange_core::service::RotationView {
        self.svc
            .rotate(
                &self.admin,
                path,
                RotateRequest {
                    value: NewValue {
                        value: Some(value.into()),
                        generate_length: None,
                    },
                    reason: "scheduled".into(),
                    ..Default::default()
                },
            )
            .unwrap()
    }

    fn db_bytes(&self) -> Vec<u8> {
        let mut all = std::fs::read(&self.db).unwrap();
        // WAL content is part of the database until checkpointed.
        if let Ok(wal) = std::fs::read(self.db.with_extension("db-wal")) {
            all.extend(wal);
        }
        all
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn values_and_tokens_never_reach_disk_audit_or_metadata() {
    let mut e = Env::new();
    e.create("database/production", VALUE);
    let app = e.identity(
        "api",
        IdentityKind::Application,
        &[(&[Action::Read], "database/*", Some("production"))],
    );
    let tok = e.svc.create_token(&e.admin, "api", None, "second").unwrap();
    assert_eq!(
        *e.svc.fetch_value(&app, "database/production", None).unwrap().value,
        VALUE
    );

    let bytes = e.db_bytes();
    assert!(!contains(&bytes, VALUE), "plaintext value found in the database file");
    assert!(!contains(&bytes, &tok.token), "token found in the database file");

    let events = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    let audit = serde_json::to_string(&events).unwrap();
    assert!(!audit.contains(VALUE) && !audit.contains(tok.token.as_str()));

    let meta = serde_json::to_string(&e.svc.describe(&e.admin, "database/production").unwrap()).unwrap();
    assert!(!meta.contains(VALUE));
    let fetched = e.svc.fetch_value(&app, "database/production", None).unwrap();
    assert!(!format!("{fetched:?}").contains(VALUE), "Debug must redact the value");
}

#[test]
fn authorization_is_scoped_and_hides_existence() {
    let mut e = Env::new();
    e.create("database/production", VALUE);
    e.create("payments/stripe", "sk_test_x");
    let app = e.identity(
        "api",
        IdentityKind::Application,
        &[(&[Action::Read], "database/*", Some("production"))],
    );
    let viewer = e.identity("viewer", IdentityKind::User, &[(&[Action::List], "**", None)]);
    let staging = e.identity(
        "stg",
        IdentityKind::Service,
        &[(&[Action::Read, Action::List], "**", Some("staging"))],
    );

    assert!(e.svc.fetch_value(&app, "database/production", None).is_ok());
    // No grant at all: same answer as a missing secret.
    assert_eq!(
        e.svc.fetch_value(&app, "payments/stripe", None).unwrap_err().code,
        "not_found"
    );
    assert_eq!(
        e.svc.fetch_value(&app, "payments/nope", None).unwrap_err().code,
        "not_found"
    );
    // Can see it, cannot read it: forbidden.
    assert_eq!(
        e.svc.fetch_value(&viewer, "payments/stripe", None).unwrap_err().code,
        "forbidden"
    );
    // Environment restriction.
    assert_eq!(
        e.svc
            .fetch_value(&staging, "database/production", None)
            .unwrap_err()
            .code,
        "not_found"
    );
    assert!(e.svc.list_secrets(&staging).unwrap().is_empty());
    assert_eq!(e.svc.list_secrets(&viewer).unwrap().len(), 2);
    // Non-admins cannot manage identities or grants, or read the audit log.
    assert_eq!(
        e.svc
            .create_identity(&app, "evil", IdentityKind::User)
            .unwrap_err()
            .code,
        "forbidden"
    );
    assert_eq!(e.svc.audit_list(&viewer, 0, 10, None).unwrap_err().code, "forbidden");
    let grant = NewGrant {
        identity: "api".into(),
        actions: vec![Action::Admin],
        path: "**".into(),
        environment: None,
        expires_at: None,
    };
    assert_eq!(e.svc.add_grant(&app, grant).unwrap_err().code, "forbidden");
    // Path tricks are rejected before any lookup.
    for bad in [
        "database/../payments/stripe",
        "Database/production",
        "database//production",
        "database/production/",
    ] {
        assert_eq!(
            e.svc.fetch_value(&app, bad, None).unwrap_err().code,
            "invalid_request",
            "{bad}"
        );
    }
    // Denials are audited.
    let denied = e
        .svc
        .audit_list(&e.admin, 0, 1000, None)
        .unwrap()
        .into_iter()
        .filter(|a| a.outcome == "denied")
        .count();
    assert!(denied >= 4, "{denied}");
}

#[test]
fn revocation_waits_for_every_consumer_to_adopt() {
    let mut e = Env::new();
    e.create("database/production", VALUE);
    let api = e.identity(
        "api",
        IdentityKind::Application,
        &[(&[Action::Read], "database/**", None)],
    );
    let worker = e.identity(
        "worker",
        IdentityKind::Service,
        &[(&[Action::Read], "database/**", None)],
    );
    e.svc.fetch_value(&api, "database/production", None).unwrap();
    // `worker` is offline: registered explicitly, never fetched.
    e.svc
        .register_consumer(&e.admin, "database/production", "worker")
        .unwrap();

    let r = e.rotate_to("database/production", "new-password-2");
    assert_eq!(r.rotation.state, RotationState::Adopting);
    assert_eq!((r.rotation.from_version, r.rotation.to_version), (Some(1), 2));
    assert_eq!(r.pending, vec!["api", "worker"]);

    // The old version stays readable during the overlap window.
    assert_eq!(
        *e.svc.fetch_value(&api, "database/production", Some(1)).unwrap().value,
        VALUE
    );

    let err = e
        .svc
        .complete_rotation(&e.admin, "database/production", false, "")
        .unwrap_err();
    assert_eq!(err.code, "adoption_incomplete");
    assert!(err.message.contains("api") && err.message.contains("worker"));

    assert_eq!(
        *e.svc.fetch_value(&api, "database/production", None).unwrap().value,
        "new-password-2"
    );
    e.svc.acknowledge(&worker, "database/production", 2).unwrap();
    let s = e.svc.rotation_status(&e.admin, "database/production").unwrap();
    assert_eq!(s.rotation.state, RotationState::Adopted);
    assert!(s.pending.is_empty());

    let done = e
        .svc
        .complete_rotation(&e.admin, "database/production", false, "")
        .unwrap();
    assert_eq!(done.rotation.state, RotationState::Completed);
    assert!(!done.rotation.forced);
    let err = e.svc.fetch_value(&api, "database/production", Some(1)).unwrap_err();
    assert_eq!(err.code, "version_revoked");
    // A consumer still asking for the old version shows up in the audit log.
    let ev = e
        .svc
        .audit_list(&e.admin, 0, 1000, Some("database/production"))
        .unwrap();
    assert!(
        ev.iter()
            .any(|a| a.actor == "api" && a.action == "secret.read" && a.outcome == "version_revoked")
    );
}

#[test]
fn forced_completion_records_reason_and_stragglers() {
    let mut e = Env::new();
    e.create("api/key", VALUE);
    let api = e.identity("api", IdentityKind::Application, &[(&[Action::Read], "api/key", None)]);
    e.svc.fetch_value(&api, "api/key", None).unwrap();
    e.rotate_to("api/key", "v2-value-xxxxxxxx");
    assert_eq!(
        e.svc
            .complete_rotation(&e.admin, "api/key", true, " ")
            .unwrap_err()
            .code,
        "invalid_request"
    );
    let r = e
        .svc
        .complete_rotation(&e.admin, "api/key", true, "leaked in CI logs")
        .unwrap();
    assert!(r.rotation.forced);
    let ev = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    let done = ev.iter().find(|a| a.action == "rotation.complete").unwrap();
    assert_eq!(done.detail["pending_consumers"], serde_json::json!(["api"]));
    assert_eq!(done.detail["reason"], "leaked in CI logs");
}

#[test]
fn cancel_restores_the_old_version_and_rotations_are_exclusive_and_idempotent() {
    let mut e = Env::new();
    e.create("db/x", VALUE);
    let req = |key: &str| RotateRequest {
        idempotency_key: Some(key.into()),
        reason: "r".into(),
        ..Default::default()
    };
    let first = e.svc.rotate(&e.admin, "db/x", req("k1")).unwrap();
    let replay = e.svc.rotate(&e.admin, "db/x", req("k1")).unwrap();
    assert_eq!(first.rotation.id, replay.rotation.id);
    assert_eq!(
        e.svc.rotate(&e.admin, "db/x", req("k2")).unwrap_err().code,
        "rotation_in_progress"
    );

    let c = e.svc.cancel_rotation(&e.admin, "db/x", "provider outage").unwrap();
    assert_eq!(c.rotation.state, RotationState::Cancelled);
    let v = e.svc.describe(&e.admin, "db/x").unwrap();
    assert_eq!(v.secret.current_version, Some(1));
    assert_eq!(
        v.versions.iter().find(|v| v.number == 2).unwrap().state,
        VersionState::Revoked
    );
    assert_eq!(*e.svc.fetch_value(&e.admin, "db/x", None).unwrap().value, VALUE);
    // A new rotation is possible again and gets the next number.
    assert_eq!(e.rotate_to("db/x", "third-value").rotation.to_version, 3);
}

#[test]
fn concurrent_rotations_admit_exactly_one() {
    let e = Env::new();
    let mut s = Service::open(&e.db, e.keyring()).unwrap();
    s.create_secret(
        &e.admin,
        CreateSecret {
            path: "db/race".into(),
            environment: "prod".into(),
            description: String::new(),
            max_age_days: None,
            value: NewValue {
                value: Some(VALUE.into()),
                generate_length: None,
            },
        },
    )
    .unwrap();
    let results: Vec<_> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (db, admin, key) = (&e.db, &e.admin, &e.key);
                sc.spawn(move || {
                    let mut s = Service::open(db, Keyring::new(&MasterKey::decode(key).unwrap(), &[])).unwrap();
                    s.rotate(
                        admin,
                        "db/race",
                        RotateRequest {
                            reason: "race".into(),
                            ..Default::default()
                        },
                    )
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok, 1, "{results:?}");
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|e| e.code == "rotation_in_progress")
    );
    let v = s.describe(&e.admin, "db/race").unwrap();
    assert_eq!(
        v.versions.iter().filter(|v| v.state == VersionState::Current).count(),
        1
    );
    assert!(s.check_integrity().unwrap().ok);
}

/// The MAC covers the parsed detail, so another spelling of the same JSON must not verify: SQL reads it differently
/// (with a duplicate key SQLite takes the first, serde the last), which let a forged birth marker re-seal planted
/// token rows on upgrade (review finding H1 before 1.10).
#[test]
fn audit_chain_refuses_another_spelling_of_the_same_detail() {
    let mut e = Env::new();
    let conn = rusqlite::Connection::open(&e.db).unwrap();
    let detail: String = conn
        .query_row("SELECT detail FROM audit WHERE seq = 1", [], |r| r.get(0))
        .unwrap();
    assert!(detail.contains(r#""tokens_sealed":true"#), "{detail}");
    let forged = detail.replacen('{', r#"{"tokens_sealed":false,"#, 1);
    let parsed: serde_json::Value = serde_json::from_str(&forged).unwrap();
    assert_eq!(parsed.to_string(), detail, "the forged text parses to the same value");
    let sqlite_sees_sealed: bool = conn
        .query_row("SELECT json_extract(?1, '$.tokens_sealed') = 1", [&forged], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(!sqlite_sees_sealed, "SQLite reads the first duplicate");
    for spelling in [forged, format!(" {detail}")] {
        conn.execute("UPDATE audit SET detail = ?1 WHERE seq = 1", [&spelling])
            .unwrap();
        let v = e.svc.audit_verify(&e.admin, None, None).unwrap();
        assert_eq!((v.ok, v.first_failure), (false, Some(1)), "{spelling}");
    }
    conn.execute("UPDATE audit SET detail = ?1 WHERE seq = 1", [&detail])
        .unwrap();
    assert!(e.svc.audit_verify(&e.admin, None, None).unwrap().ok);
}

#[test]
fn audit_chain_detects_tampering_and_wrong_keys() {
    let mut e = Env::new();
    e.create("a/b", VALUE);
    e.rotate_to("a/b", "second-value");
    let v = e.svc.audit_verify(&e.admin, None, None).unwrap();
    assert!(v.ok, "{v:?}");
    let head = v.head_seq;

    let conn = rusqlite::Connection::open(&e.db).unwrap();
    let actor: String = conn
        .query_row("SELECT actor FROM audit WHERE seq = 2", [], |r| r.get(0))
        .unwrap();
    conn.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 2", [])
        .unwrap();
    let v = e.svc.audit_verify(&e.admin, None, None).unwrap();
    assert_eq!((v.ok, v.first_failure), (false, Some(2)));
    conn.execute("UPDATE audit SET actor = ?1 WHERE seq = 2", [actor])
        .unwrap();
    assert!(e.svc.audit_verify(&e.admin, None, None).unwrap().ok);

    conn.execute("DELETE FROM audit WHERE seq = 3", []).unwrap();
    assert_eq!(e.svc.audit_verify(&e.admin, None, None).unwrap().first_failure, Some(3));

    // Truncating the tail is only visible against an exported anchor.
    let e2 = Env::new();
    let c2 = rusqlite::Connection::open(&e2.db).unwrap();
    let mut svc2 = Service::open(&e2.db, e2.keyring()).unwrap();
    svc2.create_identity(&e2.admin, "x", IdentityKind::User).unwrap();
    let anchor = svc2.audit_verify(&e2.admin, None, None).unwrap().head_seq;
    c2.execute("DELETE FROM audit WHERE seq = ?1", [anchor]).unwrap();
    assert!(svc2.audit_verify(&e2.admin, None, None).unwrap().ok);
    assert!(!svc2.audit_verify(&e2.admin, Some(anchor), None).unwrap().ok);

    // Truncated and regrown to the same length: only the anchor's MAC tells.
    let e3 = Env::new();
    let c3 = rusqlite::Connection::open(&e3.db).unwrap();
    let mut svc3 = Service::open(&e3.db, e3.keyring()).unwrap();
    svc3.create_identity(&e3.admin, "x", IdentityKind::User).unwrap();
    // The newest event must not be an authz.sealed one: removing that is caught by the seal itself (ADR-012).
    svc3.record_system_event("test.marker", serde_json::json!({})).unwrap();
    for (seq, mac) in [(Some(0), None), (None, Some("00"))] {
        assert_eq!(
            svc3.audit_verify(&e3.admin, seq, mac).unwrap_err().code,
            "invalid_request",
            "an anchor that compares nothing is refused"
        );
    }
    let h3 = svc3.audit_verify(&e3.admin, None, None).unwrap();
    let (seq, mac) = (h3.head_seq, h3.head_mac.to_uppercase());
    assert!(svc3.audit_verify(&e3.admin, Some(seq), Some(&mac)).unwrap().ok);
    c3.execute("DELETE FROM audit WHERE seq = ?1", [seq]).unwrap();
    svc3.create_identity(&e3.admin, "y", IdentityKind::User).unwrap();
    assert!(
        svc3.audit_verify(&e3.admin, Some(seq), None).unwrap().ok,
        "length alone is fooled"
    );
    let v = svc3.audit_verify(&e3.admin, Some(seq), Some(&mac)).unwrap();
    assert_eq!((v.ok, v.first_failure), (false, Some(seq)));
    let _ = head;

    let wrong = Keyring::new(&MasterKey::generate(), &[]);
    assert_eq!(Service::open(&e2.db, wrong).unwrap_err().code, "wrong_master_key");
}

#[test]
fn tokens_expire_revoke_and_follow_their_identity() {
    let mut e = Env::new();
    e.svc.fixed_now = Some(1_000_000);
    e.svc.create_identity(&e.admin, "ci", IdentityKind::Service).unwrap();
    let t = e.svc.create_token(&e.admin, "ci", Some(60), "short").unwrap();
    assert!(e.svc.authenticate(&t.token).is_ok());
    e.svc.fixed_now = Some(1_000_060);
    assert_eq!(e.svc.authenticate(&t.token).unwrap_err().code, "unauthenticated");

    let t2 = e.svc.create_token(&e.admin, "ci", None, "long").unwrap();
    let ci = e.svc.authenticate(&t2.token).unwrap();
    e.svc.revoke_token(&ci, t2.id).unwrap(); // own token
    assert!(e.svc.authenticate(&t2.token).is_err());

    let t3 = e.svc.create_token(&e.admin, "ci", None, "again").unwrap();
    e.svc.set_identity_disabled(&e.admin, "ci", true).unwrap();
    assert!(e.svc.authenticate(&t3.token).is_err());
    assert_eq!(
        e.svc.set_identity_disabled(&e.admin, "root", true).unwrap_err().code,
        "self_lockout"
    );
    assert!(e.svc.authenticate("sft_not-a-real-token").is_err());
    let ev = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    assert!(
        ev.iter()
            .filter(|a| a.action == "auth.authenticate" && a.outcome == "denied")
            .count()
            >= 4
    );
}

#[test]
fn grants_expire_and_access_inspect_explains() {
    let mut e = Env::new();
    e.create("database/production", VALUE);
    e.svc.fixed_now = Some(model_now());
    e.svc.create_identity(&e.admin, "temp", IdentityKind::User).unwrap();
    let g = NewGrant {
        identity: "temp".into(),
        actions: vec![Action::Read, Action::List],
        path: "database/*".into(),
        environment: None,
        expires_at: Some(model_now() + 3600),
    };
    e.svc.add_grant(&e.admin, g).unwrap();
    let t = e.svc.create_token(&e.admin, "temp", None, "").unwrap();
    let temp = e.svc.authenticate(&t.token).unwrap();
    assert!(e.svc.fetch_value(&temp, "database/production", None).is_ok());
    let report = e.svc.inspect(&e.admin, "temp", Some("database/production")).unwrap();
    let read = report.decisions.iter().find(|(a, _)| *a == Action::Read).unwrap();
    assert!(read.1.allowed && read.1.reason.contains("allows read"));
    e.svc.fixed_now = Some(model_now() + 3600);
    assert_eq!(
        e.svc.fetch_value(&temp, "database/production", None).unwrap_err().code,
        "not_found"
    );
    let report = e.svc.inspect(&temp, "temp", Some("database/production")).unwrap();
    assert!(report.decisions.iter().all(|(_, d)| !d.allowed));
    // Inspecting someone else needs admin.
    assert_eq!(e.svc.inspect(&temp, "root", None).unwrap_err().code, "forbidden");
}

fn model_now() -> i64 {
    guardchange_core::model::now()
}

#[test]
fn expiring_versions_are_reported() {
    let mut e = Env::new();
    e.create("db/old", VALUE); // max age 30 days
    let st = e.svc.status(&e.admin).unwrap();
    assert!(st.expiring.is_empty());
    e.svc.fixed_now = Some(model_now() + 20 * 86_400);
    assert_eq!(e.svc.status(&e.admin).unwrap().expiring.len(), 1);
    e.svc.fixed_now = Some(model_now() + 31 * 86_400);
    assert!(e.svc.status(&e.admin).unwrap().expiring[0].expired);
}

#[test]
fn posture_reports_stale_secrets_stuck_rotations_and_inactive_consumers() {
    const DAY: i64 = 86_400;
    let mut e = Env::new();
    let t0 = model_now();
    e.svc.fixed_now = Some(t0);
    e.create("db/main", VALUE);
    e.create("db/other", VALUE);
    let app = e.identity("worker", IdentityKind::Application, &[(&[Action::Read], "db/**", None)]);
    e.svc.fetch_value(&app, "db/main", None).unwrap();
    e.svc.register_consumer(&e.admin, "db/other", "worker").unwrap();
    let findings = |e: &mut Env| {
        let st = e.svc.status(&e.admin).unwrap();
        assert!(!serde_json::to_string(&st).unwrap().contains(VALUE));
        let mut k: Vec<_> = st
            .posture
            .iter()
            .map(|f| format!("{} {}", f.kind, f.path.as_str()))
            .collect();
        k.sort();
        k
    };
    assert_eq!(findings(&mut e), ["inactive_consumer db/other"]); // registered, never fetched

    e.rotate_to("db/other", "pg-password-0b9e8d7c6a5f");
    e.svc.fixed_now = Some(t0 + 100 * DAY);
    assert_eq!(
        findings(&mut e),
        [
            "inactive_consumer db/main",
            "inactive_consumer db/other",
            "stale_secret db/main",
            "stale_secret db/other",
            "stuck_rotation db/other",
        ]
    );
    e.svc.fetch_value(&app, "db/main", None).unwrap();
    assert!(!findings(&mut e).contains(&"inactive_consumer db/main".to_string()));
}

#[test]
fn adoption_deadline_is_reported_and_audited_once_but_never_revokes() {
    const DAY: i64 = 86_400;
    let mut e = Env::new();
    let t0 = model_now();
    e.svc.fixed_now = Some(t0);
    e.create("db/main", VALUE);
    e.identity("worker", IdentityKind::Application, &[(&[Action::Read], "db/**", None)]);
    e.svc.register_consumer(&e.admin, "db/main", "worker").unwrap();
    let req = |days| RotateRequest {
        value: NewValue {
            value: Some("pg-password-0b9e8d7c6a5f".into()),
            generate_length: None,
        },
        adopt_within_days: Some(days),
        ..Default::default()
    };
    assert_eq!(
        e.svc.rotate(&e.admin, "db/main", req(0)).unwrap_err().code,
        "invalid_request"
    );
    let r = e.svc.rotate(&e.admin, "db/main", req(3)).unwrap();
    assert_eq!(r.rotation.adopt_by, Some(t0 + 3 * DAY));
    assert_eq!(e.svc.sweep_deadlines().unwrap(), 0);

    e.svc.fixed_now = Some(t0 + 4 * DAY);
    let st = e.svc.status(&e.admin).unwrap();
    assert!(
        st.posture
            .iter()
            .any(|f| f.kind == "overdue_rotation" && f.detail.contains("worker"))
    );
    assert_eq!(e.svc.sweep_deadlines().unwrap(), 1);
    assert_eq!(e.svc.sweep_deadlines().unwrap(), 0, "reported once");
    let events = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    let passed: Vec<_> = events
        .iter()
        .filter(|a| a.action == "rotation.deadline_passed")
        .collect();
    assert_eq!(passed.len(), 1);
    assert_eq!(passed[0].actor, "system");
    let d = e.svc.describe(&e.admin, "db/main").unwrap();
    assert_eq!(
        d.versions.iter().find(|v| v.number == 1).unwrap().state,
        VersionState::Previous,
        "the old version stays usable"
    );
    assert_eq!(d.rotation.unwrap().rotation.state, RotationState::Adopting);
    assert!(e.svc.audit_verify(&e.admin, None, None).unwrap().ok);
}

#[test]
fn reading_a_staged_version_is_not_adoption() {
    let mut e = Env::new();
    e.create("db/main", VALUE);
    let bot = e.identity(
        "rotator",
        IdentityKind::Service,
        &[(&[Action::Read, Action::Rotate], "db/**", None)],
    );
    let staged = RotateRequest {
        value: NewValue {
            value: Some("pg-password-0b9e8d7c6a5f".into()),
            generate_length: None,
        },
        stage_only: true,
        ..Default::default()
    };
    let r = e.svc.rotate(&bot, "db/main", staged).unwrap();
    e.svc.fetch_value(&bot, "db/main", Some(r.rotation.to_version)).unwrap();
    assert!(e.svc.describe(&e.admin, "db/main").unwrap().consumers.is_empty());
    e.svc.fetch_value(&bot, "db/main", None).unwrap(); // a current read does register it
    assert_eq!(e.svc.describe(&e.admin, "db/main").unwrap().consumers.len(), 1);
}

#[test]
fn protected_secrets_need_a_second_identity_or_audited_break_glass() {
    let mut e = Env::new();
    for p in ["db/main", "db/other", "db/third"] {
        e.create(p, VALUE);
    }
    let alice = e.identity(
        "alice",
        IdentityKind::User,
        &[(&[Action::Revoke, Action::List], "db/**", None)],
    );
    let bob = e.identity(
        "bob",
        IdentityKind::User,
        &[(&[Action::Revoke, Action::List, Action::Admin], "db/**", None)],
    );
    let carol = e.identity(
        "carol",
        IdentityKind::User,
        &[(&[Action::Revoke, Action::List], "web/**", None)],
    );
    assert_eq!(e.svc.protect(&alice, "db/main").unwrap_err().code, "forbidden");
    for p in ["db/main", "db/other", "db/third"] {
        e.svc.protect(&e.admin, p).unwrap();
    }
    assert_eq!(
        e.svc.revoke_secret(&alice, "db/main", "leak").unwrap_err().code,
        "approval_required"
    );
    assert_eq!(
        e.svc
            .complete_rotation(&alice, "db/main", true, "stuck")
            .unwrap_err()
            .code,
        "approval_required"
    );

    let req = |path: &str, operation: &str| NewApproval {
        path: path.into(),
        operation: operation.into(),
        version: None,
        reason: "leaked in CI logs".into(),
    };
    let a = e.svc.request_approval(&alice, req("db/main", "secret.revoke")).unwrap();
    assert_eq!(a.state, "pending");
    assert_eq!(e.svc.approve(&alice, a.id).unwrap_err().code, "self_approval");
    assert_eq!(e.svc.approve(&carol, a.id).unwrap_err().code, "not_found", "no oracle");
    assert!(e.svc.list_approvals(&carol).unwrap().is_empty());
    let done = e.svc.approve(&bob, a.id).unwrap();
    assert_eq!(
        (done.state.as_str(), done.decided_by.as_deref()),
        ("executed", Some("bob"))
    );
    assert_eq!(
        e.svc.fetch_value(&e.admin, "db/main", None).unwrap_err().code,
        "secret_revoked"
    );
    assert_eq!(e.svc.approve(&bob, a.id).unwrap_err().code, "approval_decided");

    // Unprotecting is itself protected; it needs admin on both sides.
    assert_eq!(
        e.svc
            .request_approval(&alice, req("db/third", "secret.unprotect"))
            .unwrap_err()
            .code,
        "forbidden"
    );
    let u = e
        .svc
        .request_approval(&e.admin, req("db/third", "secret.unprotect"))
        .unwrap();
    e.svc.approve(&bob, u.id).unwrap();
    assert!(!e.svc.describe(&e.admin, "db/third").unwrap().secret.approval_required);

    // Requests expire.
    let b = e
        .svc
        .request_approval(&alice, req("db/other", "secret.revoke"))
        .unwrap();
    e.svc.fixed_now = Some(model_now() + 2 * 86_400);
    assert_eq!(e.svc.approve(&bob, b.id).unwrap_err().code, "approval_decided");
    assert_eq!(e.svc.list_approvals(&bob).unwrap()[0].state, "expired");

    // Break-glass: admin on the path and a reason; recorded before the operation.
    let glass = |e: &mut Env, who: &Principal| {
        let who2 = who.clone();
        e.svc
            .break_glass(who, "db/other", "secret.revoke", "incident 42", move |s| {
                s.revoke_secret(&who2, "db/other", "incident 42")
            })
    };
    assert_eq!(glass(&mut e, &alice).unwrap_err().code, "forbidden");
    let admin = e.admin.clone();
    glass(&mut e, &admin).unwrap();
    let actions: Vec<_> = e
        .svc
        .audit_list(&e.admin, 0, 1000, None)
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    for want in [
        "secret.protect",
        "approval.request",
        "approval.approve",
        "secret.unprotect",
        "approval.bypassed",
    ] {
        assert!(actions.iter().any(|a| a == want), "missing {want}");
    }
    assert!(e.svc.audit_verify(&e.admin, None, None).unwrap().ok);
}

/// An approval is consumed before its operation runs: if the operation fails, the request cannot be approved again
/// and replayed later; the requester asks again (review L2 before 1.10).
#[test]
fn an_approval_is_used_once_even_when_its_operation_fails() {
    let mut e = Env::new();
    e.create("db/main", VALUE);
    e.svc.protect(&e.admin, "db/main").unwrap();
    let grants: &[(&[Action], &str, Option<&str>)] = &[(&[Action::Revoke, Action::List], "db/**", None)];
    let alice = e.identity("alice", IdentityKind::User, grants);
    let bob = e.identity("bob", IdentityKind::User, grants);
    e.rotate_to("db/main", "second-value");
    let a = e
        .svc
        .request_approval(
            &alice,
            NewApproval {
                path: "db/main".into(),
                operation: "version.revoke".into(),
                version: Some(1),
                reason: "leaked in CI logs".into(),
            },
        )
        .unwrap();
    // Version 1 belongs to the open rotation, so the revocation itself is refused.
    assert_eq!(e.svc.approve(&bob, a.id).unwrap_err().code, "rotation_in_progress");
    assert_eq!(e.svc.approve(&bob, a.id).unwrap_err().code, "approval_decided");
    assert_eq!(e.svc.list_approvals(&bob).unwrap()[0].state, "executed");
}

#[test]
fn approvals_cover_every_protected_path_and_go_stale() {
    let mut e = Env::new();
    e.create("db/main", VALUE);
    e.identity("app", IdentityKind::Service, &[(&[Action::Read], "db/**", None)]);
    e.svc.register_consumer(&e.admin, "db/main", "app").unwrap();
    let alice = e.identity(
        "alice",
        IdentityKind::User,
        &[(&[Action::Rotate, Action::List], "db/**", None)],
    );
    let bob = e.identity(
        "bob",
        IdentityKind::User,
        &[(&[Action::Rotate, Action::List], "db/**", None)],
    );
    e.svc.protect(&e.admin, "db/main").unwrap();

    // Neither removing a consumer nor cancelling a promoted rotation slips past the guard.
    assert_eq!(
        e.svc
            .deregister_consumer(&e.admin, "db/main", "app", "gone")
            .unwrap_err()
            .code,
        "approval_required"
    );
    e.rotate_to("db/main", "second-value");
    assert_eq!(
        e.svc.cancel_rotation(&alice, "db/main", "oops").unwrap_err().code,
        "approval_required"
    );

    let req = || NewApproval {
        path: "db/main".into(),
        operation: "rotation.cancel".into(),
        version: None,
        reason: "bad value".into(),
    };
    // An approval is bound to the rotation it was asked for.
    let stale = e.svc.request_approval(&alice, req()).unwrap();
    let admin = e.admin.clone();
    e.svc
        .break_glass(&admin, "db/main", "rotation.cancel", "incident 7", |s| {
            s.cancel_rotation(&admin, "db/main", "incident 7")
        })
        .unwrap();
    e.rotate_to("db/main", "third-value");
    assert_eq!(e.svc.approve(&bob, stale.id).unwrap_err().code, "approval_stale");

    // The requester must still hold the permission when the approval lands.
    let a = e.svc.request_approval(&alice, req()).unwrap();
    e.svc.set_identity_disabled(&e.admin, "alice", true).unwrap();
    assert_eq!(e.svc.approve(&bob, a.id).unwrap_err().code, "approval_stale");
    e.svc.set_identity_disabled(&e.admin, "alice", false).unwrap();
    let done = e.svc.approve(&bob, a.id).unwrap();
    assert_eq!(done.state, "executed");
    assert!(e.svc.describe(&e.admin, "db/main").unwrap().rotation.is_none());
}

#[test]
fn tokens_cannot_outlive_their_issuer_or_probe_other_identities() {
    let mut e = Env::new();
    e.identity("alice", IdentityKind::User, &[]);
    let bob = e.identity("bob", IdentityKind::User, &[]);
    let short = e.svc.create_token(&e.admin, "alice", Some(3600), "short").unwrap();
    assert!(
        !format!("{short:?}").contains(short.token.as_str()),
        "Debug never prints the token"
    );
    let alice = e.svc.authenticate(&short.token).unwrap();
    for ttl in [None, Some(7200)] {
        assert_eq!(
            e.svc.create_token(&alice, "alice", ttl, "x").unwrap_err().code,
            "invalid_request"
        );
    }
    e.svc.create_token(&alice, "alice", Some(60), "ok").unwrap();
    assert_eq!(
        e.svc
            .create_token(&e.admin, "alice", Some(i64::MAX), "x")
            .unwrap_err()
            .code,
        "invalid_request",
        "no overflow"
    );
    // Someone else's token id answers like a missing one.
    assert_eq!(e.svc.revoke_token(&bob, short.id).unwrap_err().code, "not_found");
    assert_eq!(e.svc.revoke_token(&bob, 9_999).unwrap_err().code, "not_found");
    for name in ["system", "anonymous"] {
        assert_eq!(
            e.svc
                .create_identity(&e.admin, name, IdentityKind::User)
                .unwrap_err()
                .code,
            "invalid_request"
        );
        let db = e._dir.path().join(format!("{name}.db"));
        let keys = Keyring::new(&MasterKey::generate(), &[]);
        assert_eq!(Service::init(&db, keys, name).unwrap_err().code, "invalid_request");
    }
    let v = NewValue {
        value: Some(VALUE.into()),
        generate_length: None,
    };
    assert!(!format!("{v:?}").contains(VALUE));
}

#[test]
fn a_database_writer_cannot_change_authorization() {
    // ADR-012. Each edit below is what a writer of the database file can do without the master key. Every one makes
    // the next request fail closed; putting the row back exactly as it was restores service.
    let mut e = Env::new();
    e.create("app/db", VALUE);
    let reader = e.identity("reader", IdentityKind::Service, &[(&[Action::List], "app/**", None)]);
    let reader_token = e.svc.create_token(&e.admin, "reader", None, "reader").unwrap();
    let revoked = e.svc.create_token(&e.admin, "reader", None, "to revoke").unwrap();
    e.svc.revoke_token(&e.admin, revoked.id).unwrap();
    e.svc.protect(&e.admin, "app/db").unwrap();
    assert_eq!(e.svc.authz_problem().unwrap(), None);
    let raw = rusqlite::Connection::open(&e.db).unwrap();
    let sql = |s: &str| raw.execute_batch(s).unwrap();
    let tampered = |e: &mut Env, token: &str, why: &str| {
        let code = e.svc.authenticate(token).err().map(|x| x.code);
        assert_eq!(code, Some("authz_tampered"), "{why}");
    };

    // Widening one's own grants: refused at authentication, and for a principal authenticated before.
    sql(
        "INSERT INTO grants (identity, actions, path, created_by, created_at) VALUES ('reader', 'admin', '**', 'x', 0)",
    );
    tampered(&mut e, &reader_token.token, "case 1");
    // A principal authenticated before keeps the grants it had; any write, even the admin's, is refused.
    assert_eq!(
        e.svc.fetch_value(&reader, "app/db", None).unwrap_err().code,
        "forbidden"
    );
    assert_eq!(
        e.svc.fetch_value(&e.admin, "app/db", None).unwrap_err().code,
        "authz_tampered"
    );
    assert_eq!(
        e.svc
            .create_identity(&e.admin, "later", IdentityKind::User)
            .unwrap_err()
            .code,
        "authz_tampered",
        "nothing is written, so nothing is sealed over the tampering"
    );
    assert!(e.svc.check_integrity().unwrap().authz.is_some());
    sql("DELETE FROM grants WHERE created_by = 'x'");
    let p = e.svc.authenticate(&reader_token.token).unwrap();
    assert_eq!(
        e.svc.fetch_value(&p, "app/db", None).unwrap_err().code,
        "forbidden",
        "only list, as granted"
    );

    for (edit, undo) in [
        (
            "UPDATE grants SET path = '**' WHERE identity = 'reader'",
            "UPDATE grants SET path = 'app/**' WHERE identity = 'reader'",
        ),
        (
            "UPDATE identities SET kind = 'user' WHERE name = 'reader'",
            "UPDATE identities SET kind = 'service' WHERE name = 'reader'",
        ),
        (
            "UPDATE identities SET disabled = 1 WHERE name = 'root'",
            "UPDATE identities SET disabled = 0 WHERE name = 'root'",
        ),
        (
            "UPDATE tokens SET revoked = 0 WHERE description = 'to revoke'",
            "UPDATE tokens SET revoked = 1 WHERE description = 'to revoke'",
        ),
        (
            "UPDATE tokens SET expires_at = 1 WHERE description = 'reader'",
            "UPDATE tokens SET expires_at = NULL WHERE description = 'reader'",
        ),
        (
            "UPDATE secrets SET approval_required = 0",
            "UPDATE secrets SET approval_required = 1",
        ),
        (
            "INSERT INTO approvals (id, path, operation, reason, requested_by, state, created_at, expires_at)
             VALUES (99, 'app/db', 'secret.revoke', 'x', 'root', 'pending', 0, 9999999999)",
            "DELETE FROM approvals WHERE id = 99",
        ),
    ] {
        sql(edit);
        tampered(&mut e, &reader_token.token, edit);
        sql(undo);
        assert!(e.svc.authenticate(&reader_token.token).is_ok(), "after undoing: {edit}");
    }

    // Rollback: an older copy of the rows with the seal that covered them. The newer seal event gives it away.
    // TEMP tables: a table added to the database itself would be caught by the schema check first.
    sql(
        "CREATE TEMP TABLE old_tokens AS SELECT * FROM tokens; CREATE TEMP TABLE old_seal AS SELECT * FROM authz_seal;",
    );
    let before = e.svc.audit_verify(&e.admin, None, None).unwrap();
    e.svc.revoke_token(&e.admin, reader_token.id).unwrap();
    e.svc.fetch_value(&e.admin, "app/db", None).unwrap(); // later activity: the newer seal is not the last event
    let anchor = e.svc.audit_verify(&e.admin, None, None).unwrap();
    sql("DELETE FROM tokens; INSERT INTO tokens SELECT * FROM old_tokens;
         DELETE FROM authz_seal; INSERT INTO authz_seal SELECT * FROM old_seal;");
    tampered(&mut e, &reader_token.token, "case 3");
    assert_eq!(
        e.svc.authz_problem().unwrap(),
        Some("the authorization state was rolled back to an older seal")
    );
    // Removing only the newer seal events breaks the chain after the old seal.
    sql("DELETE FROM audit WHERE seq > (SELECT seq FROM old_seal) AND action = 'authz.sealed'");
    tampered(&mut e, &reader_token.token, "case 4");
    // Truncating the whole tail back to the old seal is the documented limit: only an exported anchor catches it.
    sql(&format!("DELETE FROM audit WHERE seq > {}", before.head_seq));
    assert!(e.svc.authenticate(&reader_token.token).is_ok());
    let v = e
        .svc
        .audit_verify(&e.admin, Some(anchor.head_seq), Some(&anchor.head_mac))
        .unwrap();
    assert!(!v.ok, "the anchor shows the truncation");

    // A removed seal is reported, not mistaken for an upgrade.
    sql("DELETE FROM authz_seal");
    tampered(&mut e, &reader_token.token, "case 5");
    assert_eq!(
        e.svc.authz_problem().unwrap(),
        Some("the authorization seal is missing")
    );
}

#[test]
fn an_operator_reseal_does_not_legitimize_planted_tokens() {
    let mut e = Env::new();
    let root = e.svc.create_token(&e.admin, "root", None, "second").unwrap();
    let revoked = e.svc.create_token(&e.admin, "root", None, "revoked").unwrap();
    e.svc.revoke_token(&e.admin, revoked.id).unwrap();
    let raw = rusqlite::Connection::open(&e.db).unwrap();
    // A planted row (the digest of a token the writer chose) with another row's MAC copied over, and an un-revoke.
    let planted = "sft_planted-by-a-database-writer";
    let digest = guardchange_core::crypto::token_digest(planted);
    raw.execute(
        "INSERT INTO tokens (identity, digest, description, created_at, mac)
         SELECT 'root', ?1, 'x', 0, mac FROM tokens WHERE id = ?2",
        rusqlite::params![digest, root.id],
    )
    .unwrap();
    raw.execute("UPDATE tokens SET revoked = 0 WHERE id = ?1", [revoked.id])
        .unwrap();
    assert_eq!(e.svc.authenticate(&root.token).unwrap_err().code, "authz_tampered");
    assert_eq!(e.svc.reseal_authz("  ").unwrap_err().code, "invalid_request");
    e.svc.reseal_authz("reviewed after an incident").unwrap();
    // The seal accepts the rows; each token row still needs its own MAC.
    assert!(e.svc.authenticate(&root.token).is_ok());
    assert_eq!(e.svc.authenticate(planted).unwrap_err().code, "unauthenticated");
    assert_eq!(e.svc.authenticate(&revoked.token).unwrap_err().code, "unauthenticated");
    let report = e.svc.check_integrity().unwrap();
    assert!(!report.ok && report.authz.is_none() && report.tokens_failed.len() == 2);
    let events = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    assert!(events.iter().any(|a| a.action == "authz.sealed"
        && a.detail["resealed_by_operator"] == true
        && a.detail["problem"].is_string()));
}

#[test]
fn upgrading_a_1_0_database_seals_it_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sf.db");
    let mk = MasterKey::generate();
    let keys = || Keyring::new(&mk, &[]);
    let (mut svc, root) = Service::init(&db, keys(), "root").unwrap();
    let admin = svc.authenticate(&root.token).unwrap();
    svc.create_identity(&admin, "ci", IdentityKind::Service).unwrap();
    drop(svc);
    // A schema-4 database, as 0.x left it: no token MACs, no seal, and audit events without either marker.
    let downgrade = "DROP TABLE authz_seal; ALTER TABLE tokens DROP COLUMN parent; ALTER TABLE tokens DROP COLUMN mac; PRAGMA user_version = 4;";
    let legacy = |extra: &str| {
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute_batch(&format!(
            "{downgrade} {extra}
             CREATE TABLE t AS SELECT * FROM audit WHERE action <> 'authz.sealed';
             DELETE FROM audit;
             INSERT INTO audit SELECT row_number() OVER (ORDER BY seq), at, actor, action, target, outcome, detail,
                 key_id, mac FROM t;
             DROP TABLE t;"
        ))
        .unwrap();
        guardchange_core::audit::rechain(&raw, &keys()).unwrap();
    };
    legacy(
        "UPDATE audit SET detail = json_remove(detail, '$.tokens_sealed', '$.authz_sealed') WHERE action = 'system.init';",
    );
    // The wrong key changes nothing, so a later open with the right key still seals.
    let wrong = Keyring::new(&MasterKey::generate(), &[]);
    assert_eq!(Service::open(&db, wrong).unwrap_err().code, "wrong_master_key");
    let raw = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(guardchange_core::store::schema_version(&raw).unwrap(), 4);
    drop(raw);
    let mut svc = Service::open(&db, keys()).unwrap();
    assert_eq!(svc.authz_problem().unwrap(), None);
    let admin = svc.authenticate(&root.token).expect("tokens survive the upgrade");
    let initial: Vec<_> = svc
        .audit_list(&admin, 0, 1000, None)
        .unwrap()
        .into_iter()
        .filter(|a| a.action == "system.tokens_sealed" || a.detail["initial"] == true)
        .collect();
    assert_eq!(initial.len(), 2, "{initial:?}");
    assert_eq!(
        Service::open(&db, keys())
            .unwrap()
            .audit_list(&admin, 0, 1000, None)
            .unwrap()
            .len(),
        svc.audit_list(&admin, 0, 1000, None).unwrap().len(),
        "a second open seals nothing"
    );
    drop(svc);

    // Replaying the downgrade is not an upgrade (the seal events are still in the log): open refuses, the data is
    // untouched, and the way back is a backup.
    let backup = dir.path().join("before-replay.db");
    Service::open(&db, keys()).unwrap().backup(&backup).unwrap();
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(downgrade)
        .unwrap();
    assert_eq!(
        Service::open(&db, keys()).map(|_| ()).unwrap_err().code,
        "integrity_error"
    );
    for ext in ["db-wal", "db-shm"] {
        let _ = std::fs::remove_file(db.with_extension(ext));
    }
    std::fs::copy(&backup, &db).unwrap();
    assert!(
        Service::open(&db, keys()).unwrap().authenticate(&root.token).is_ok(),
        "restored"
    );

    // Seal deleted and every token MAC wiped, schema intact, a planted row: everything is refused; the operator can
    // re-seal, and then only a recovery token gets in.
    let planted = "sft_planted-by-a-database-writer";
    let digest = guardchange_core::crypto::token_digest(planted);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(&format!(
            "DELETE FROM authz_seal; UPDATE tokens SET mac = NULL;
             INSERT INTO tokens (identity, digest, description, created_at) VALUES ('root', '{digest}', 'x', 0);"
        ))
        .unwrap();
    let mut svc = Service::open(&db, keys()).unwrap();
    assert_eq!(svc.authz_problem().unwrap(), Some("the authorization seal is missing"));
    assert_eq!(svc.authenticate(&root.token).unwrap_err().code, "authz_tampered");
    assert_eq!(svc.recovery_token("root", Some(60)).unwrap_err().code, "authz_tampered");
    svc.reseal_authz("restored by hand").unwrap();
    assert_eq!(svc.authenticate(planted).unwrap_err().code, "unauthenticated");
    assert_eq!(svc.authenticate(&root.token).unwrap_err().code, "unauthenticated");
    let report = svc.check_integrity().unwrap();
    assert!(
        !report.ok && report.tokens_failed.len() == 2,
        "{:?}",
        report.tokens_failed
    );
    let fresh = svc.recovery_token("root", Some(3600)).unwrap();
    assert!(svc.authenticate(&fresh.token).is_ok());
}

#[test]
fn a_sealed_database_cannot_be_passed_off_as_a_1_0_upgrade() {
    // Review finding C1: without the key, a writer rewinds a 1.1 database to look like 1.0 (no seal table, schema 5)
    // so that the next open would seal planted rows as the "initial" state.
    let rewind = "DROP TABLE authz_seal; ALTER TABLE tokens DROP COLUMN parent; PRAGMA user_version = 5;";
    let plant = "INSERT INTO grants (identity, actions, path, created_by, created_at) VALUES ('root', 'admin', 'x/**', 'x', 0);";
    for (extra, why) in [
        ("", "system.init says the database was born sealed"),
        ("DELETE FROM audit WHERE seq > 1;", "only the first event kept"),
        ("DELETE FROM audit;", "an empty audit log"),
    ] {
        let e = Env::new();
        rusqlite::Connection::open(&e.db)
            .unwrap()
            .execute_batch(&format!("{rewind} {plant} {extra}"))
            .unwrap();
        let keys = e.keyring();
        let db = e.db.clone();
        drop(e.svc);
        let err = Service::open(&db, keys).map(|_| ()).unwrap_err();
        assert_eq!(err.code, "integrity_error", "{why}: {err:?}");
        let raw = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(
            guardchange_core::store::schema_version(&raw).unwrap(),
            5,
            "{why}: nothing was migrated or sealed"
        );
    }
}

#[test]
fn a_planted_trigger_or_view_is_refused_before_it_can_run() {
    // Review finding C2: a trigger in the file would fire inside the server's own (sealing) transactions.
    for plant in [
        "CREATE TRIGGER evil AFTER INSERT ON audit BEGIN INSERT INTO grants (identity, actions, path, created_by, created_at) VALUES ('mallory', 'admin', '**', 'x', 0); END;",
        "CREATE VIEW v AS SELECT 1;",
        "CREATE INDEX extra ON grants(path);",
    ] {
        let mut e = Env::new();
        let t = e.svc.create_token(&e.admin, "root", None, "t").unwrap();
        rusqlite::Connection::open(&e.db).unwrap().execute_batch(plant).unwrap();
        assert_eq!(
            e.svc.authenticate(&t.token).unwrap_err().code,
            "authz_tampered",
            "{plant}"
        );
        assert_eq!(
            e.svc
                .create_identity(&e.admin, "mallory", IdentityKind::User)
                .unwrap_err()
                .code,
            "authz_tampered"
        );
        e.svc.flush_auth_failures(); // audits only over a verified state: the trigger never runs here
        assert_eq!(
            e.svc.reseal_authz("looks fine").unwrap_err().code,
            "integrity_error",
            "{plant}"
        );
        let raw = rusqlite::Connection::open(&e.db).unwrap();
        let planted: i64 = raw
            .query_row("SELECT count(*) FROM grants WHERE identity = 'mallory'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(planted, 0, "{plant}");
    }
}

#[test]
fn a_secret_environment_is_part_of_the_seal() {
    // Review finding C3: grants are scoped by environment, so moving a secret into another one is a privilege change.
    let mut e = Env::new();
    e.create("app/db", VALUE); // production
    let staging = e.identity(
        "staging",
        IdentityKind::Service,
        &[(&[Action::Read, Action::List], "**", Some("staging"))],
    );
    let t = e.svc.create_token(&e.admin, "staging", None, "t").unwrap();
    assert_eq!(
        e.svc.fetch_value(&staging, "app/db", None).unwrap_err().code,
        "not_found"
    );
    rusqlite::Connection::open(&e.db)
        .unwrap()
        .execute_batch("UPDATE secrets SET environment = 'staging' WHERE path = 'app/db'")
        .unwrap();
    assert_eq!(e.svc.authenticate(&t.token).unwrap_err().code, "authz_tampered");
    // Even a principal authenticated before the edit gets no value: the read is a write, which checks the seal.
    assert_eq!(
        e.svc.fetch_value(&staging, "app/db", None).unwrap_err().code,
        "authz_tampered"
    );
}

#[test]
fn revoking_a_token_revokes_the_tokens_it_issued_for_itself() {
    // Review finding C5: a stolen token must not leave valid descendants behind.
    let mut e = Env::new();
    let ci = e.identity("ci", IdentityKind::Service, &[(&[Action::Read], "app/**", None)]);
    let child = e.svc.create_token(&ci, "ci", None, "minted").unwrap();
    let child_p = e.svc.authenticate(&child.token).unwrap();
    let grandchild = e.svc.create_token(&child_p, "ci", None, "minted again").unwrap();
    let admin_issued = e.svc.create_token(&e.admin, "ci", None, "independent").unwrap();
    e.svc.revoke_token(&e.admin, ci.token_id).unwrap();
    for t in [&child, &grandchild] {
        assert_eq!(e.svc.authenticate(&t.token).unwrap_err().code, "unauthenticated");
    }
    assert!(
        e.svc.authenticate(&admin_issued.token).is_ok(),
        "tokens an admin issued are independent"
    );
    let ev = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    assert!(
        ev.iter()
            .any(|a| a.action == "token.revoke" && a.detail["issued_by_it"].as_array().is_some_and(|v| v.len() == 2))
    );
    // Self-issue is capped (review finding C6).
    let ci2 = e.svc.authenticate(&admin_issued.token).unwrap();
    let mut last = Ok(());
    for _ in 0..guardchange_core::service::MAX_SELF_ISSUED_TOKENS {
        last = e.svc.create_token(&ci2, "ci", None, "loop").map(|_| ());
    }
    assert_eq!(last.unwrap_err().code, "too_many_tokens");
}

/// Revoked, expired and decided rows stay in the sealed state, so the live caps alone do not bound how much one
/// identity makes every write re-seal: creation is capped per 24 hours as well (review L1 before 1.10).
#[test]
fn self_issued_tokens_and_approval_requests_are_capped_per_day() {
    use guardchange_core::service::{MAX_APPROVAL_REQUESTS_PER_DAY, MAX_SELF_ISSUED_TOKENS_PER_DAY};
    let mut e = Env::new();
    e.create("db/main", VALUE);
    e.svc.protect(&e.admin, "db/main").unwrap();
    let alice = e.identity(
        "alice",
        IdentityKind::User,
        &[(&[Action::Revoke, Action::List], "db/**", None)],
    );
    let start = model_now();
    // Short-lived tokens, each expired before the next: never more than one live, yet each leaves a row. Alice's
    // first token, issued by the admin, counts too.
    for i in 0..MAX_SELF_ISSUED_TOKENS_PER_DAY - 1 {
        e.svc.fixed_now = Some(start + 2 * i);
        e.svc.create_token(&alice, "alice", Some(1), "loop").unwrap();
    }
    e.svc.fixed_now = Some(start + 2 * MAX_SELF_ISSUED_TOKENS_PER_DAY);
    let err = e.svc.create_token(&alice, "alice", Some(1), "loop").unwrap_err();
    assert_eq!(err.code, "too_many_tokens", "{}", err.message);
    assert!(err.message.contains("24 hours"), "{}", err.message);
    e.svc.fixed_now = Some(start + 2 * MAX_SELF_ISSUED_TOKENS_PER_DAY + 86_400);
    e.svc.create_token(&alice, "alice", Some(1), "loop").unwrap();

    let req = || NewApproval {
        path: "db/main".into(),
        operation: "secret.revoke".into(),
        version: None,
        reason: "leaked in CI logs".into(),
    };
    // Requested and withdrawn: never more than one open, yet each leaves a row.
    for _ in 0..MAX_APPROVAL_REQUESTS_PER_DAY {
        let a = e.svc.request_approval(&alice, req()).unwrap();
        e.svc.reject(&alice, a.id).unwrap();
    }
    let err = e.svc.request_approval(&alice, req()).unwrap_err();
    assert_eq!(err.code, "too_many_approvals", "{}", err.message);
    assert!(err.message.contains("24 hours"), "{}", err.message);
}

#[test]
fn pending_approval_requests_are_capped_per_requester() {
    // Review finding C6: each request grows the sealed state, so one identity cannot add without bound.
    use guardchange_core::service::MAX_PENDING_APPROVALS;
    let mut e = Env::new();
    e.create("db/main", VALUE);
    e.svc.protect(&e.admin, "db/main").unwrap();
    let alice = e.identity(
        "alice",
        IdentityKind::User,
        &[(&[Action::Revoke, Action::List], "db/**", None)],
    );
    let req = || NewApproval {
        path: "db/main".into(),
        operation: "secret.revoke".into(),
        version: None,
        reason: "leaked in CI logs".into(),
    };
    let mut first = None;
    for _ in 0..MAX_PENDING_APPROVALS {
        first.get_or_insert(e.svc.request_approval(&alice, req()).unwrap().id);
    }
    assert_eq!(
        e.svc.request_approval(&alice, req()).unwrap_err().code,
        "too_many_approvals"
    );
    // Withdrawing one (a requester may reject their own request) frees a slot.
    e.svc.reject(&alice, first.unwrap()).unwrap();
    e.svc.request_approval(&alice, req()).unwrap();
}

#[test]
fn failed_authentication_floods_are_summarized_not_written_one_by_one() {
    use guardchange_core::service::AUTH_FAILURES_AUDITED_PER_MINUTE as LIMIT;
    let mut e = Env::new();
    let start = model_now() / 60 * 60;
    e.svc.fixed_now = Some(start);
    for _ in 0..LIMIT + 5 {
        assert_eq!(e.svc.authenticate("sft_wrong").unwrap_err().code, "unauthenticated");
    }
    let count = |e: &mut Env, action: &str| {
        let admin = e.admin.clone();
        e.svc
            .audit_list(&admin, 0, 1000, None)
            .unwrap()
            .into_iter()
            .filter(|a| a.action == action)
            .collect::<Vec<_>>()
    };
    assert_eq!(count(&mut e, "auth.authenticate").len(), LIMIT as usize);
    e.svc.flush_auth_failures();
    assert!(
        count(&mut e, "auth.failures_suppressed").is_empty(),
        "same minute: nothing to flush yet"
    );
    e.svc.fixed_now = Some(start + 60);
    e.svc.flush_auth_failures();
    let summary = count(&mut e, "auth.failures_suppressed");
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].detail["count"], 5);
    // A new minute audits failures one by one again.
    e.svc.authenticate("sft_wrong").unwrap_err();
    assert_eq!(count(&mut e, "auth.authenticate").len(), LIMIT as usize + 1);
}

#[test]
fn corrupted_storage_fails_closed_and_is_reported() {
    let mut e = Env::new();
    e.create("db/main", VALUE);
    e.create("db/other", VALUE);
    let raw = rusqlite::Connection::open(&e.db).unwrap();
    let mut blob: Vec<u8> = raw
        .query_row("SELECT value FROM versions WHERE path = 'db/main'", [], |r| r.get(0))
        .unwrap();
    blob[30] ^= 0x01; // one flipped bit in the stored ciphertext
    raw.execute("UPDATE versions SET value = ?1 WHERE path = 'db/main'", [blob])
        .unwrap();
    drop(raw);

    let err = e.svc.fetch_value(&e.admin, "db/main", None).unwrap_err();
    assert_eq!(err.code, "integrity_error");
    assert!(!err.message.contains(VALUE));
    assert_eq!(
        *e.svc.fetch_value(&e.admin, "db/other", None).unwrap().value,
        VALUE,
        "one bad row is contained"
    );
    let report = e.svc.check_integrity().unwrap();
    assert!(!report.ok && report.versions_failed == ["db/main@1"]);
    let failures = e.svc.audit_list(&e.admin, 0, 1000, Some("db/main")).unwrap();
    assert!(
        failures.iter().any(|a| a.action == "secret.read" && a.outcome != "ok"),
        "the failed read is audited"
    );

    // A database file that is not SQLite is refused at open, without a panic.
    drop(e.svc);
    std::fs::write(&e.db, b"definitely not a database, just garbage bytes for the header").unwrap();
    for ext in ["db-wal", "db-shm"] {
        let _ = std::fs::remove_file(e.db.with_extension(ext));
    }
    assert!(Service::open(&e.db, Keyring::new(&MasterKey::decode(&e.key).unwrap(), &[])).is_err());
}

#[test]
fn emergency_revocation_and_backup_restore() {
    let mut e = Env::new();
    e.create("db/a", VALUE);
    e.create("db/b", "other-value-123");
    let backup = e.db.with_file_name("backup.db");
    e.svc.backup(&backup).unwrap();
    assert_eq!(e.svc.backup(&backup).unwrap_err().code, "backup_exists");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let bytes = std::fs::read(&backup).unwrap();
    assert!(!contains(&bytes, VALUE), "plaintext in backup");

    e.svc.revoke_secret(&e.admin, "db/a", "compromised").unwrap();
    assert_eq!(
        e.svc.fetch_value(&e.admin, "db/a", None).unwrap_err().code,
        "secret_revoked"
    );
    assert_eq!(
        e.svc
            .rotate(&e.admin, "db/a", RotateRequest::default())
            .unwrap_err()
            .code,
        "secret_revoked"
    );

    // The backup opens with the key, verifies, and still holds the pre-revocation state.
    let mut restored = Service::open(&backup, e.keyring()).unwrap();
    let report = restored.check_integrity().unwrap();
    assert!(report.ok && report.versions_checked == 2, "{report:?}");
    assert_eq!(*restored.fetch_value(&e.admin, "db/a", None).unwrap().value, VALUE);
    // Without the key the backup is useless.
    assert!(Service::open(&backup, Keyring::new(&MasterKey::generate(), &[])).is_err());
}

#[test]
fn values_are_validated_and_generated() {
    let mut e = Env::new();
    let mk = |v: NewValue| CreateSecret {
        path: "g/x".into(),
        environment: "prod".into(),
        description: String::new(),
        max_age_days: None,
        value: v,
    };
    let both = NewValue {
        value: Some("a".into()),
        generate_length: Some(20),
    };
    assert!(e.svc.create_secret(&e.admin, mk(both)).is_err());
    assert!(
        e.svc
            .create_secret(
                &e.admin,
                mk(NewValue {
                    value: Some(String::new()),
                    generate_length: None
                })
            )
            .is_err()
    );
    assert!(
        e.svc
            .create_secret(
                &e.admin,
                mk(NewValue {
                    value: None,
                    generate_length: Some(8)
                })
            )
            .is_err()
    );
    e.svc.create_secret(&e.admin, mk(NewValue::default())).unwrap();
    let v = e.svc.fetch_value(&e.admin, "g/x", None).unwrap();
    assert_eq!(v.value.len(), 32);
    assert_eq!(
        e.svc.create_secret(&e.admin, mk(NewValue::default())).unwrap_err().code,
        "secret_exists"
    );
}

#[test]
fn master_key_rotation_rewraps_rechains_and_retires_the_old_key() {
    let mut e = Env::new();
    e.create("db/a", VALUE);
    e.rotate_to("db/a", "second-value");
    let old = MasterKey::decode(&e.key).unwrap();
    let new = MasterKey::generate();
    let new_text = new.encode().to_string();
    let tok = e.svc.create_token(&e.admin, "root", None, "survives").unwrap();
    let anchor = e.svc.audit_verify(&e.admin, None, None).unwrap().head_seq;
    drop(e.svc);

    let mut svc = Service::open(&e.db, Keyring::new(&new, &[MasterKey::decode(&e.key).unwrap()])).unwrap();
    let r = svc.rotate_master_key().unwrap();
    assert_eq!(r.versions_rewrapped, 2);
    drop(svc);

    // Only the new key opens it now; values, versions and the whole audit chain are intact.
    assert_eq!(
        Service::open(&e.db, Keyring::new(&old, &[])).unwrap_err().code,
        "wrong_master_key"
    );
    let mut svc = Service::open(&e.db, Keyring::new(&MasterKey::decode(&new_text).unwrap(), &[])).unwrap();
    assert!(svc.check_integrity().unwrap().ok);
    assert!(
        svc.authenticate(&tok.token).is_ok(),
        "tokens are re-sealed under the new key"
    );
    assert_eq!(*svc.fetch_value(&e.admin, "db/a", Some(1)).unwrap().value, VALUE);
    let v = svc.audit_verify(&e.admin, Some(anchor), None).unwrap();
    assert!(v.ok && v.head_seq > anchor, "{v:?}");
    let ev = svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    assert!(ev.iter().any(|a| a.action == "system.master_key_rotated"));
}

#[test]
fn master_key_rotation_refuses_a_tampered_audit_log() {
    let mut e = Env::new();
    e.create("db/a", VALUE);
    drop(e.svc);
    rusqlite::Connection::open(&e.db)
        .unwrap()
        .execute("UPDATE audit SET actor = 'mallory' WHERE seq = 1", [])
        .unwrap();
    let new = MasterKey::generate();
    let mut svc = Service::open(&e.db, Keyring::new(&new, &[MasterKey::decode(&e.key).unwrap()])).unwrap();
    assert_eq!(svc.rotate_master_key().unwrap_err().code, "integrity_error");
    // Nothing changed: the old key still opens the database.
    drop(svc);
    assert!(Service::open(&e.db, Keyring::new(&MasterKey::decode(&e.key).unwrap(), &[])).is_ok());
}

#[test]
fn rotation_steps_survive_a_restart_between_them() {
    // Each step is its own transaction: a process that dies after staging resumes from the persisted state.
    let mut e = Env::new();
    e.create("db/a", VALUE);
    let api = e.identity("api", IdentityKind::Service, &[(&[Action::Read], "db/a", None)]);
    e.svc.fetch_value(&api, "db/a", None).unwrap();
    let staged = e
        .svc
        .rotate(
            &e.admin,
            "db/a",
            RotateRequest {
                stage_only: true,
                idempotency_key: Some("k".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(staged.rotation.state, RotationState::Staged);
    drop(e.svc);

    let mut svc = Service::open(&e.db, Keyring::new(&MasterKey::decode(&e.key).unwrap(), &[])).unwrap();
    // Consumers still get v1 while v2 is staged; a retried rotate with the same key is the same rotation.
    assert_eq!(svc.fetch_value(&api, "db/a", None).unwrap().version, 1);
    assert_eq!(
        svc.rotate(
            &e.admin,
            "db/a",
            RotateRequest {
                idempotency_key: Some("k".into()),
                ..Default::default()
            }
        )
        .unwrap()
        .rotation
        .id,
        staged.rotation.id
    );
    assert_eq!(
        svc.complete_rotation(&e.admin, "db/a", true, "x").unwrap_err().code,
        "not_promoted"
    );
    assert_eq!(
        svc.promote(&e.admin, "db/a").unwrap().rotation.state,
        RotationState::Adopting
    );
    assert_eq!(
        svc.promote(&e.admin, "db/a").unwrap().rotation.state,
        RotationState::Adopting,
        "promote is idempotent"
    );
    drop(svc);

    let mut svc = Service::open(&e.db, Keyring::new(&MasterKey::decode(&e.key).unwrap(), &[])).unwrap();
    assert_eq!(svc.fetch_value(&api, "db/a", None).unwrap().version, 2);
    assert_eq!(
        svc.complete_rotation(&e.admin, "db/a", false, "")
            .unwrap()
            .rotation
            .state,
        RotationState::Completed
    );
}

/// ADR-015. The full check recomputes the whole chain; the periodic one reads only the events after the anchor.
#[test]
fn an_anchor_detects_rollback_truncation_and_rewrites() {
    use guardchange_core::audit::Anchor;
    let setup = || {
        let mut e = Env::new();
        e.create("a/b", VALUE);
        let a = Anchor::of(&e.svc.verify_audit_chain().unwrap(), 0);
        e.svc.record_system_event("test.marker", serde_json::json!({})).unwrap();
        let conn = rusqlite::Connection::open(&e.db).unwrap();
        (e, a, conn)
    };
    let both = |e: &Env, a: &Anchor| [true, false].map(|full| e.svc.check_anchor(a, full).unwrap());

    let (e, a, conn) = setup();
    for v in both(&e, &a) {
        assert!(v.ok && v.head_seq == a.seq + 1, "{v:?}");
    }
    // An edit under the anchor: only the full check recomputes those events (the server runs it at startup).
    conn.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 2", [])
        .unwrap();
    let [full, periodic] = both(&e, &a);
    assert_eq!((full.ok, full.first_failure, periodic.ok), (false, Some(2), true));

    // An edit after the anchor, the anchored event rewritten, the log truncated before it: both checks.
    for (edit, why) in [
        ("UPDATE audit SET actor = 'mallory' WHERE seq = ?1 + 1", "MAC mismatch"),
        ("UPDATE audit SET mac = X'00' WHERE seq = ?1", "MAC"),
        ("DELETE FROM audit WHERE seq >= ?1", "truncated"),
    ] {
        let (e, a, conn) = setup();
        conn.execute(edit, [a.seq]).unwrap();
        for v in both(&e, &a) {
            assert!(!v.ok && v.problem.as_deref().unwrap().contains(why), "{edit}: {v:?}");
        }
    }

    // A whole log rewritten consistently (rolled back and regrown, here another installation): every event chains,
    // only the MAC at the anchored sequence number differs.
    let (other, _, _) = setup();
    let (_, a, _) = setup();
    for v in both(&other, &a) {
        assert!(
            !v.ok && v.problem.as_deref().unwrap().contains("MAC differs from the anchor"),
            "{v:?}"
        );
    }

    let (e, mut a, _) = setup();
    a.format = "something-else".into();
    assert_eq!(e.svc.check_anchor(&a, true).unwrap_err().code, "invalid_request");
}

/// ADR-016. The lifecycle rows are sealed with the authorization rows: what is served, and when an old version may be
/// revoked, cannot be changed by a database writer either. A fetch that only refreshes timestamps does not re-seal.
#[test]
fn a_database_writer_cannot_change_lifecycle_state() {
    let mut e = Env::new();
    e.create("app/db", VALUE);
    e.create("app/other", VALUE);
    let app = e.identity("app", IdentityKind::Service, &[(&[Action::Read], "app/**", None)]);
    let token = e.svc.create_token(&e.admin, "app", None, "app").unwrap().token;
    e.svc.register_consumer(&e.admin, "app/db", "app").unwrap();
    e.svc.fetch_value(&app, "app/db", None).unwrap();
    e.rotate_to("app/db", "second-value"); // adopting: app has not fetched version 2
    let raw = rusqlite::Connection::open(&e.db).unwrap();
    let get = |q: &str| -> String { raw.query_row(q, [], |r| r.get(0)).unwrap() };
    let (v1_state, owner, key_id) = (
        get("SELECT state FROM versions WHERE path = 'app/db' AND number = 1"),
        get("SELECT owner FROM secrets WHERE path = 'app/db'"),
        get("SELECT key_id FROM versions WHERE path = 'app/db' AND number = 2"),
    );
    raw.execute_batch("CREATE TEMP TABLE c AS SELECT * FROM consumers; CREATE TEMP TABLE r AS SELECT * FROM rotations")
        .unwrap();
    for (edit, undo) in [
        // Faked adoption evidence would let the rotation complete and revoke the version app still uses.
        (
            "UPDATE consumers SET last_fetched_version = 2".to_owned(),
            "UPDATE consumers SET last_fetched_version = 1".to_owned(),
        ),
        (
            "UPDATE consumers SET explicit = 0".into(),
            "UPDATE consumers SET explicit = 1".into(),
        ),
        (
            "DELETE FROM consumers".into(),
            "INSERT INTO consumers SELECT * FROM temp.c".into(),
        ),
        (
            "UPDATE rotations SET state = 'adopted'".into(),
            "UPDATE rotations SET state = 'adopting'".into(),
        ),
        (
            "UPDATE versions SET state = 'revoked' WHERE number = 1 AND path = 'app/db'".into(),
            format!("UPDATE versions SET state = '{v1_state}' WHERE number = 1 AND path = 'app/db'"),
        ),
        (
            "UPDATE versions SET key_id = 'x' WHERE number = 2 AND path = 'app/db'".into(),
            format!("UPDATE versions SET key_id = '{key_id}' WHERE number = 2 AND path = 'app/db'"),
        ),
        (
            "UPDATE secrets SET state = 'revoked' WHERE path = 'app/db'".into(),
            "UPDATE secrets SET state = 'active' WHERE path = 'app/db'".into(),
        ),
        (
            "UPDATE secrets SET owner = 'mallory' WHERE path = 'app/db'".into(),
            format!("UPDATE secrets SET owner = '{owner}' WHERE path = 'app/db'"),
        ),
        (
            "UPDATE secrets SET max_age_days = 3650 WHERE path = 'app/db'".into(),
            "UPDATE secrets SET max_age_days = 30 WHERE path = 'app/db'".into(),
        ),
        (
            "UPDATE consumers SET last_acked_version = 2".into(),
            "UPDATE consumers SET last_acked_version = NULL".into(),
        ),
        (
            "INSERT INTO consumers (path, identity, explicit) VALUES ('app/other', 'app', 1)".into(),
            "DELETE FROM consumers WHERE path = 'app/other'".into(),
        ),
        (
            "UPDATE rotations SET adopt_by = 1".into(),
            "UPDATE rotations SET adopt_by = (SELECT adopt_by FROM temp.r)".into(),
        ),
        (
            "UPDATE rotations SET forced = 1".into(),
            "UPDATE rotations SET forced = 0".into(),
        ),
        (
            "UPDATE rotations SET to_version = 1".into(),
            "UPDATE rotations SET to_version = 2".into(),
        ),
    ] {
        raw.execute_batch(&edit).unwrap();
        assert_eq!(
            e.svc.authenticate(&token).err().map(|x| x.code),
            Some("authz_tampered"),
            "{edit}"
        );
        raw.execute_batch(&undo).unwrap();
        assert!(e.svc.authenticate(&token).is_ok(), "after undoing: {edit}");
    }

    let seals = || -> i64 {
        raw.query_row("SELECT COUNT(*) FROM audit WHERE action = 'authz.sealed'", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let n = seals();
    e.svc.fetch_value(&app, "app/db", None).unwrap();
    assert_eq!(seals(), n + 1, "new evidence (and the rotation it completes) is sealed");
    e.svc.fetch_value(&app, "app/db", None).unwrap();
    assert_eq!(seals(), n + 1, "a repeated fetch only refreshes timestamps");

    // Every lifecycle operation re-seals what it changed: a fresh open finds the seal intact.
    e.svc.acknowledge(&app, "app/db", 2).unwrap();
    e.svc
        .complete_rotation(&e.admin, "app/db", false, "all adopted")
        .unwrap();
    e.svc
        .rotate(
            &e.admin,
            "app/db",
            RotateRequest {
                value: NewValue {
                    value: Some("third-value".into()),
                    generate_length: None,
                },
                reason: "staged".into(),
                stage_only: true,
                ..Default::default()
            },
        )
        .unwrap();
    e.svc.cancel_rotation(&e.admin, "app/db", "not needed").unwrap();
    e.svc.revoke_secret(&e.admin, "app/other", "decommissioned").unwrap();
    e.svc.sweep_deadlines().unwrap();
    let reopened = Service::open(&e.db, e.keyring()).unwrap();
    assert_eq!(reopened.authz_problem().unwrap(), None);
}

/// ADR-024: use is credited to every grant that allowed it (an overlapping grant behind an expiring one is in use); findings for unused grants, idle identities and tokens
/// without expiry; a list-only grant is not observable; the review is audited, admin-only, and refused on a broken chain.
#[test]
fn access_review_credits_every_grant_that_allowed_a_use() {
    const DAY: i64 = 86_400;
    let mut e = Env::new();
    let t0 = model_now();
    e.svc.fixed_now = Some(t0);
    e.create("db/a", VALUE);
    let read = &[Action::Read][..];
    // Both read grants allow reads of db/a, so both are in use; list leaves no audit evidence.
    let app = e.identity(
        "app",
        IdentityKind::Service,
        &[
            (read, "db/*", None),
            (read, "db/a", None),
            (&[Action::List], "other/*", None),
        ],
    );
    e.identity("idle", IdentityKind::User, &[(read, "db/*", None)]);
    e.svc.fixed_now = Some(t0 + 100 * DAY);
    e.svc.fetch_value(&app, "db/a", None).unwrap();
    // A grant created after an event cannot have decided it, even when it covers it.
    let early = e.identity("early", IdentityKind::Service, &[(read, "db/*", None)]);
    e.svc.fetch_value(&early, "db/a", None).unwrap();
    let first = e.svc.list_grants(&e.admin, Some("early")).unwrap()[0].id;
    e.svc.remove_grant(&e.admin, first).unwrap();
    e.svc.fixed_now = Some(t0 + 100 * DAY + 1);
    e.svc
        .add_grant(
            &e.admin,
            NewGrant {
                identity: "early".into(),
                actions: vec![Action::Read],
                path: "db/*".into(),
                environment: None,
                expires_at: None,
            },
        )
        .unwrap();

    let r = e.svc.access_review(&e.admin, 90).unwrap();
    let of = |n: &str| r.identities.iter().find(|i| i.identity.name == n).unwrap();
    let a = of("app");
    assert_eq!(a.grants[0].last_used, Some(t0 + 100 * DAY));
    assert!(a.grants[0].findings.is_empty(), "{:?}", a.grants[0]);
    assert_eq!(
        (a.grants[1].last_used, a.grants[1].findings.as_slice()),
        (Some(t0 + 100 * DAY), &[][..])
    );
    assert!(
        !a.grants[2].observable && a.grants[2].findings.is_empty(),
        "{:?}",
        a.grants[2]
    );
    assert!(!a.findings.contains(&"inactive"), "{:?}", a.findings);
    let idle = of("idle");
    assert!(idle.findings.contains(&"inactive"), "{:?}", idle.findings);
    assert_eq!(idle.grants[0].findings, ["unused"]);
    assert!(of("root").grants[0].findings.contains(&"admin_everywhere"));
    assert_eq!(of("early").grants[0].last_used, None);
    assert_eq!(of("early").last_activity, Some(t0 + 100 * DAY));
    assert_eq!(r.shared_grant_sets, [vec!["early".to_string(), "idle".to_string()]]);
    assert_eq!(
        r.findings,
        r.identities
            .iter()
            .map(|i| i.findings.len() + i.grants.iter().map(|g| g.findings.len()).sum::<usize>())
            .sum::<usize>()
    );

    // Identical grants are reported together: the evidence a roles feature would need.
    e.identity("idle2", IdentityKind::User, &[(read, "db/*", None)]);
    let r = e.svc.access_review(&e.admin, 90).unwrap();
    assert_eq!(
        r.shared_grant_sets,
        [vec!["early".to_string(), "idle".to_string(), "idle2".to_string()]]
    );

    let events = e.svc.audit_list(&e.admin, 0, 1000, None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|ev| ev.action == "access.review" && ev.outcome == "ok")
            .count(),
        2
    );
    assert_eq!(e.svc.access_review(&app, 90).unwrap_err().code, "forbidden");
    assert_eq!(e.svc.access_review(&e.admin, 0).unwrap_err().code, "invalid_request");

    let conn = rusqlite::Connection::open(&e.db).unwrap();
    conn.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 2", [])
        .unwrap();
    assert_eq!(
        e.svc.access_review(&e.admin, 90).unwrap_err().code,
        "audit_chain_broken"
    );
}

/// ADR-024: a simulation lists every decision a grants file would change and the grants to remove and add, changes
/// nothing, and refuses invalid grants, unknown identities and non-admins.
#[test]
fn access_simulation_lists_changed_decisions_and_the_grant_diff() {
    let mut e = Env::new();
    e.create("db/a", VALUE);
    e.create("web/b", VALUE);
    let app = e.identity("app", IdentityKind::Service, &[(&[Action::Read][..], "db/*", None)]);
    let g = |actions: &[Action], path: &str| NewGrant {
        identity: "app".into(),
        actions: actions.to_vec(),
        path: path.into(),
        environment: None,
        expires_at: None,
    };

    let sim = e.svc.simulate(&e.admin, vec![g(&[Action::Read], "web/*")]).unwrap();
    assert_eq!(sim.changes.len(), 2, "{:?}", sim.changes);
    let lost = sim.changes.iter().find(|c| !c.allowed).unwrap();
    assert_eq!(
        (lost.path.as_deref(), lost.action, lost.file_grant),
        (Some("db/a"), Action::Read, None)
    );
    assert!(lost.current_grant.is_some());
    let gained = sim.changes.iter().find(|c| c.allowed).unwrap();
    assert_eq!(
        (gained.path.as_deref(), gained.action, gained.file_grant),
        (Some("web/b"), Action::Read, Some(0))
    );
    assert_eq!((sim.remove.len(), sim.add.len()), (1, 1));

    let same = e.svc.simulate(&e.admin, vec![g(&[Action::Read], "db/*")]).unwrap();
    assert!(
        same.changes.is_empty() && same.remove.is_empty() && same.add.is_empty(),
        "{same:?}"
    );
    let admin = e.svc.simulate(&e.admin, vec![g(&[Action::Admin], "**")]).unwrap();
    assert!(
        admin
            .changes
            .iter()
            .any(|c| c.path.is_none() && c.action == Action::Admin && c.allowed)
    );

    assert!(
        e.svc.fetch_value(&app, "db/a", None).is_ok(),
        "a simulation changed a grant"
    );
    assert!(e.svc.fetch_value(&app, "web/b", None).is_err());
    assert_eq!(
        e.svc.simulate(&e.admin, vec![g(&[], "db/*")]).unwrap_err().code,
        "invalid_request"
    );
    let nobody = NewGrant {
        identity: "nobody".into(),
        ..g(&[Action::Read], "x")
    };
    assert_eq!(
        e.svc.simulate(&e.admin, vec![nobody]).unwrap_err().code,
        "invalid_request"
    );
    assert_eq!(
        e.svc
            .simulate(&app, vec![g(&[Action::Read], "web/*")])
            .unwrap_err()
            .code,
        "forbidden"
    );
}

/// ADR-024 review findings: uses that leave no attributable audit event never produce `unused` or `inactive`; an
/// approval request is attributed to the grant that allowed it.
#[test]
fn access_review_makes_no_unused_finding_it_cannot_back() {
    const DAY: i64 = 86_400;
    let mut e = Env::new();
    let t0 = model_now();
    e.svc.fixed_now = Some(t0);
    e.create("db/main", VALUE);
    e.svc.protect(&e.admin, "db/main").unwrap();
    // An auditor that only lists grants (not audited on success) and a poller that only lists secrets.
    let auditor = e.identity("auditor", IdentityKind::User, &[(&[Action::Admin][..], "**", None)]);
    let poller = e.identity("poller", IdentityKind::Service, &[(&[Action::List][..], "db/*", None)]);
    // A requester whose revoke grant is used only to ask for a second identity's approval.
    let requester = e.identity(
        "requester",
        IdentityKind::User,
        &[(&[Action::Revoke][..], "db/*", None)],
    );
    e.svc.fixed_now = Some(t0 + 100 * DAY);
    e.svc.list_grants(&auditor, None).unwrap();
    assert_eq!(e.svc.list_secrets(&poller).unwrap().len(), 1);
    let req = NewApproval {
        path: "db/main".into(),
        operation: "secret.revoke".into(),
        version: None,
        reason: "leaked".into(),
    };
    e.svc.request_approval(&requester, req).unwrap();

    let r = e.svc.access_review(&e.admin, 90).unwrap();
    let of = |n: &str| r.identities.iter().find(|i| i.identity.name == n).unwrap();
    for name in ["auditor", "poller"] {
        let i = of(name);
        assert!(!i.findings.contains(&"inactive"), "{name}: {:?}", i.findings);
        assert!(
            !i.grants[0].observable && !i.grants[0].findings.contains(&"unused"),
            "{name}: {:?}",
            i.grants[0]
        );
    }
    let q = of("requester");
    assert_eq!(q.grants[0].last_used, Some(t0 + 100 * DAY), "{:?}", q.grants[0]);
    assert!(
        q.grants[0].findings.is_empty() && q.findings.iter().all(|f| *f != "inactive"),
        "{q:?}"
    );
    assert_eq!(
        e.svc.simulate(&e.admin, Vec::new()).unwrap_err().code,
        "invalid_request"
    );
}
