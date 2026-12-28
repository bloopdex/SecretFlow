//! End-to-end: the real binary as server and CLI, over HTTP, through the whole lifecycle. Also checks that the
//! server's log output never contains a secret value or a token.

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_guardchange");
const VALUE: &str = "e2e-db-password-91f3a7";

/// Only the current user can open `path`: mode 0600/0700 on Unix; on Windows exactly one ACL entry with full control
/// (ADR-013). icacls prints principal names in the system language, but the `:(F)` form is fixed.
fn assert_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert!(mode == 0o600 || mode == 0o700, "{}: {mode:o}", path.display());
    }
    #[cfg(windows)]
    {
        let out = Command::new("icacls").arg(path).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let entries: Vec<_> = text.lines().filter(|l| l.contains(":(")).collect();
        assert!(
            entries.len() == 1 && entries[0].trim_end().ends_with("(F)"),
            "{}: {entries:?}",
            path.display()
        );
    }
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Cli<'a> {
    dir: &'a Path,
    server: String,
}

impl Cli<'_> {
    fn run(&self, token: &str, args: &[&str], stdin: Option<&str>) -> Output {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("GUARDCHANGE_CONFIG", self.dir.join("config.json"))
            .env("GUARDCHANGE_SERVER", &self.server)
            .env("GUARDCHANGE_TOKEN", token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.server.starts_with("http://") {
            // A proxy must never see a plain-HTTP request (it would carry the token in clear): one that cannot be
            // reached makes every call here fail if the client used it.
            for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
                c.env(v, "http://127.0.0.1:9");
            }
            c.env_remove("NO_PROXY").env_remove("no_proxy");
        }
        let mut child = c.spawn().unwrap();
        if let Some(s) = stdin {
            child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    }

    fn ok(&self, token: &str, args: &[&str]) -> String {
        let o = self.run(token, args, None);
        assert!(
            o.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    fn code(&self, token: &str, args: &[&str]) -> i32 {
        self.run(token, args, None).status.code().unwrap()
    }
}

#[test]
fn full_lifecycle_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let init = Command::new(BIN)
        .args(["server", "init", "--admin", "root", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let root = String::from_utf8(init.stdout).unwrap();
    // stdout is the token alone, so `TOKEN=$(guardchange server init ...)` works.
    assert!(
        root.starts_with("sft_") && root.trim_end() == root.trim(),
        "init stdout is not just the token"
    );
    let root = root.trim().to_owned();
    for p in ["", "master.key", "guardchange.db"] {
        assert_owner_only(&data.join(p));
    }
    // A second init must not overwrite anything.
    assert!(
        !Command::new(BIN)
            .args(["server", "init", "--data-dir"])
            .arg(&data)
            .output()
            .unwrap()
            .status
            .success()
    );

    let port = free_port();
    let log = dir.path().join("server.log");
    let server = Server(
        Command::new(BIN)
            .args(["server", "run", "--listen", &format!("127.0.0.1:{port}"), "--data-dir"])
            .arg(&data)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let cli = Cli {
        dir: dir.path(),
        server: format!("http://127.0.0.1:{port}"),
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while cli.run("", &["status"], None).status.code() == Some(6) {
        assert!(Instant::now() < deadline, "server did not start");
        std::thread::sleep(Duration::from_millis(100));
    }

    // Unauthenticated and wrong tokens are refused with the auth exit code.
    assert_eq!(cli.code("", &["status"]), 3);
    assert_eq!(cli.code("sft_wrong", &["secret", "list"]), 3);

    let o = cli.run(
        &root,
        &[
            "secret",
            "create",
            "database/production",
            "--env",
            "production",
            "--max-age-days",
            "90",
            "--value-stdin",
        ],
        Some(&format!("{VALUE}\n")),
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    cli.ok(&root, &["identity", "create", "api", "--kind", "application"]);
    cli.ok(
        &root,
        &[
            "grant",
            "add",
            "api",
            "--actions",
            "read",
            "--path",
            "database/*",
            "--env",
            "production",
        ],
    );
    let api = cli.ok(&root, &["token", "create", "api"]).trim().to_owned();

    assert_eq!(cli.ok(&api, &["secret", "get", "database/production"]), VALUE);
    assert_eq!(cli.code(&api, &["secret", "list"]), 0);
    assert_eq!(cli.code(&api, &["identity", "list"]), 3);
    assert_eq!(cli.code(&api, &["secret", "get", "payments/none"]), 4);

    // Rotation: revocation waits for the api consumer.
    let rot = cli.ok(
        &root,
        &[
            "--json",
            "secret",
            "rotate",
            "database/production",
            "--generate",
            "40",
            "--reason",
            "quarterly",
        ],
    );
    let rot: serde_json::Value = serde_json::from_str(&rot).unwrap();
    assert_eq!(rot["state"], "adopting");
    assert_eq!(rot["pending"], serde_json::json!(["api"]));
    assert_eq!(cli.code(&root, &["rotation", "complete", "database/production"]), 5);
    let new = cli.ok(&api, &["secret", "get", "database/production"]);
    assert_eq!(new.len(), 40);
    assert!(
        cli.ok(&root, &["rotation", "status", "database/production"])
            .contains("state adopted")
    );
    cli.ok(&root, &["rotation", "complete", "database/production"]);
    assert_eq!(
        cli.code(&api, &["secret", "get", "database/production", "--version", "1"]),
        4
    );

    // Environment injection and file delivery.
    let shell: Vec<&str> = if cfg!(windows) {
        vec!["cmd", "/C", "echo %DB_PASSWORD%"]
    } else {
        vec!["sh", "-c", "printf %s \"$DB_PASSWORD\""]
    };
    let mut args = vec!["run", "-e", "DB_PASSWORD=database/production", "--"];
    args.extend(shell);
    assert_eq!(cli.ok(&api, &args).trim(), new);
    let file = dir.path().join("db.pass");
    cli.ok(
        &api,
        &["render", "database/production", "--out", file.to_str().unwrap()],
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), new);
    assert_owner_only(&file);
    assert_eq!(
        cli.code(
            &api,
            &["render", "database/production", "--out", file.to_str().unwrap()]
        ),
        5
    );

    // Agent: writes the current version; acknowledges only after the reload command succeeds.
    let synced = dir.path().join("agent.pass");
    let target = format!("database/production={}", synced.display());
    let agent = |reload: &str| cli.run(&api, &["agent", "--once", "--render", &target, "--", BIN, reload], None);
    let evidence = || {
        let list = cli.ok(&root, &["consumer", "list", "database/production"]);
        list.lines()
            .find(|l| l.starts_with("api "))
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(agent("no-such-command").status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&synced).unwrap(), new);
    assert!(!evidence().contains("acknowledged"), "{}", evidence());
    assert!(agent("--version").status.success());
    assert!(evidence().contains("acknowledged"), "{}", evidence());

    // Provider rotation: apply fails at verify, the version stays staged, a rerun resumes with the same value.
    cli.ok(
        &root,
        &[
            "secret",
            "create",
            "provider/db",
            "--env",
            "production",
            "--generate",
            "24",
        ],
    );
    let (script, provider): (_, Vec<String>) = if cfg!(windows) {
        let p = dir.path().join("provider.cmd");
        let body =
            "@findstr \"^\" > \"%~f0.%1\"\r\n@if \"%1\"==\"verify\" if exist \"%~f0.fail\" exit /b 1\r\n@exit /b 0\r\n";
        std::fs::write(&p, body).unwrap();
        (p.clone(), vec![p.to_str().unwrap().into()])
    } else {
        let p = dir.path().join("provider.sh");
        std::fs::write(&p, "cat > \"$0.$1\"\n[ \"$1\" != verify ] || [ ! -e \"$0.fail\" ]\n").unwrap();
        (p.clone(), vec!["sh".into(), p.to_str().unwrap().into()])
    };
    let captured = |phase: &str| {
        let f = format!("{}.{phase}", script.display());
        std::fs::read_to_string(f).unwrap().trim().to_owned()
    };
    let mut run = vec!["rotation", "run", "provider/db", "--"];
    run.extend(provider.iter().map(String::as_str));
    std::fs::write(format!("{}.fail", script.display()), "").unwrap();
    let failed = cli.run(&root, &run, None);
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stderr).contains("stays staged"));
    let provided = captured("apply");
    assert_eq!(provided.len(), 32); // rotation run default
    assert!(
        cli.ok(&root, &["rotation", "status", "provider/db"])
            .contains("state staged")
    );
    std::fs::remove_file(format!("{}.fail", script.display())).unwrap();
    let promoted = cli.ok(&root, &run);
    assert!(promoted.contains("state adopted"), "{promoted}"); // no registered consumers
    assert_eq!(captured("apply"), provided, "resumed with the staged value");
    assert_eq!(captured("verify"), provided);
    assert_eq!(cli.ok(&root, &["secret", "get", "provider/db"]).trim(), provided);
    assert_eq!(cli.code(&root, &run), 5, "already promoted");

    // Two-person rule on a protected secret, and audited break-glass.
    cli.ok(&root, &["identity", "create", "ops", "--kind", "user"]);
    cli.ok(
        &root,
        &[
            "grant",
            "add",
            "ops",
            "--actions",
            "list,revoke",
            "--path",
            "guarded/**",
        ],
    );
    let ops = cli.ok(&root, &["token", "create", "ops"]).trim().to_owned();
    for p in ["guarded/a", "guarded/b"] {
        cli.ok(
            &root,
            &["secret", "create", p, "--env", "production", "--generate", "16"],
        );
        cli.ok(&root, &["secret", "protect", p]);
    }
    assert_eq!(
        cli.code(&root, &["secret", "revoke", "guarded/a", "--reason", "leak"]),
        5
    );
    let req = [
        "approval",
        "request",
        "guarded/a",
        "--operation",
        "secret.revoke",
        "--reason",
        "leak",
        "--json",
    ];
    let id = serde_json::from_str::<serde_json::Value>(&cli.ok(&root, &req)).unwrap()["id"].to_string();
    assert_eq!(
        cli.code(&root, &["approval", "approve", &id]),
        3,
        "self-approval is refused"
    );
    assert!(cli.ok(&ops, &["approval", "approve", &id]).contains("executed"));
    assert_ne!(cli.code(&root, &["secret", "get", "guarded/a"]), 0);
    let glass = ["secret", "revoke", "guarded/b", "--reason", "incident", "--break-glass"];
    assert_eq!(cli.code(&ops, &glass), 3, "break-glass needs admin");
    cli.ok(&root, &glass);
    assert!(
        cli.ok(&root, &["audit", "list", "--limit", "1000"])
            .contains("approval.bypassed")
    );

    // The dashboard is served with a CSP that forbids inline code and foreign origins.
    let mut http = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    http.write_all(b"GET /ui/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut page = String::new();
    std::io::Read::read_to_string(&mut http, &mut page).unwrap();
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(
        page.to_lowercase()
            .contains("content-security-policy: default-src 'none'; script-src 'self'")
    );

    // Readiness and metrics (ADR-017): a scraper identity without grants reads counters that name no secret or
    // identity; readiness turns 503 while the seal is broken under the running server and recovers when undone.
    let get = |path: &str, token: &str| {
        let mut http = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let auth = if token.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {token}\r\n")
        };
        http.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n").as_bytes())
            .unwrap();
        let mut res = String::new();
        std::io::Read::read_to_string(&mut http, &mut res).unwrap();
        res
    };
    assert!(get("/v1/ready", "").starts_with("HTTP/1.1 200"));
    assert!(get("/v1/metrics", "").starts_with("HTTP/1.1 401"));
    assert!(get("/v1/metrics", "sft_wrong").starts_with("HTTP/1.1 401"));
    cli.ok(&root, &["identity", "create", "prometheus", "--kind", "service"]);
    let scraper = cli.ok(&root, &["token", "create", "prometheus"]).trim().to_owned();
    let m = get("/v1/metrics", &scraper);
    assert!(
        m.starts_with("HTTP/1.1 200") && m.contains("text/plain; version=0.0.4"),
        "{m}"
    );
    assert!(m.contains("guardchange_http_responses_total{code=\"401\"}"), "{m}");
    assert!(m.contains(&format!(
        "guardchange_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    )));
    let body = m.split("\r\n\r\n").nth(1).unwrap();
    for leak in ["database", "production", "api", "root", "prometheus", "sft_", VALUE] {
        assert!(!body.contains(leak), "metrics mention {leak}");
    }
    let db = rusqlite::Connection::open(data.join("guardchange.db")).unwrap();
    db.execute_batch("UPDATE identities SET disabled = 1 WHERE name = 'api'")
        .unwrap();
    let r = get("/v1/ready", "");
    assert!(
        r.starts_with("HTTP/1.1 503") && r.contains("not_ready") && !r.contains("authz"),
        "{r}"
    );
    db.execute_batch("UPDATE identities SET disabled = 0 WHERE name = 'api'")
        .unwrap();
    assert!(get("/v1/ready", "").starts_with("HTTP/1.1 200"));
    drop(db);

    // Access explanation, audit, verification.
    let inspect = cli.ok(&root, &["access", "inspect", "api", "--path", "database/production"]);
    assert!(
        inspect.contains("read    allow") && inspect.contains("write   deny"),
        "{inspect}"
    );
    // Access review and simulation (ADR-024).
    let review: serde_json::Value =
        serde_json::from_str(&cli.ok(&root, &["--json", "access", "review", "--unused-days", "30"])).unwrap();
    let api_review = review["identities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["identity"]["name"] == "api")
        .unwrap();
    assert!(api_review["grants"][0]["last_used"].is_i64(), "{api_review}");
    assert!(cli.ok(&root, &["access", "review"]).contains("admin_everywhere"));
    assert_eq!(cli.code(&api, &["access", "review"]), 3);
    let proposed = dir.path().join("proposed.json");
    std::fs::write(
        &proposed,
        r#"[{"identity": "api", "actions": ["read"], "path": "payments/*", "environment": "production", "expires_at": 4102444800}]"#,
    )
    .unwrap();
    let sim = cli.ok(&root, &["access", "simulate", proposed.to_str().unwrap()]);
    assert!(
        sim.contains("database/production")
            && sim.contains("lost")
            && sim.contains("remove: guardchange grant remove")
            && sim.contains("--expires-in-seconds "),
        "{sim}"
    );
    assert_eq!(
        cli.code(&api, &["secret", "get", "database/production"]),
        0,
        "a simulation changed a grant"
    );
    assert_eq!(cli.code(&api, &["access", "simulate", proposed.to_str().unwrap()]), 3);
    let audit = cli.ok(&root, &["audit", "list", "--limit", "1000"]);
    assert!(audit.contains("rotation.complete") && audit.contains("denied"));
    assert!(cli.ok(&root, &["audit", "verify"]).contains("audit chain intact"));

    // Offline policy validation.
    let pol = dir.path().join("grants.json");
    std::fs::write(&pol, r#"[{"identity":"api","actions":["read"],"path":"database/**"},{"identity":"x","actions":["read"],"path":"a/**/b"}]"#).unwrap();
    assert_eq!(cli.code(&root, &["policy", "validate", pol.to_str().unwrap()]), 2);

    // SIGTERM (systemctl stop) shuts down gracefully: exit status 0, not killed by the signal.
    #[cfg(unix)]
    {
        let mut server = server;
        let pid = server.0.id().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
        assert!(
            server.0.wait().unwrap().success(),
            "server did not exit cleanly on SIGTERM"
        );
    }
    #[cfg(not(unix))]
    drop(server);
    // Backup and integrity check work offline on the data directory.
    let backup = dir.path().join("backup.db");
    let b = Command::new(BIN)
        .args(["server", "backup", "--data-dir"])
        .arg(&data)
        .arg("--out")
        .arg(&backup)
        .output()
        .unwrap();
    assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
    assert_owner_only(&backup);
    for p in ["guardchange.db-wal", "guardchange.db-shm"]
        .map(|n| data.join(n))
        .iter()
        .filter(|p| p.exists())
    {
        assert_owner_only(p);
    }
    let c = Command::new(BIN)
        .args(["server", "check", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    assert!(c.status.success() && String::from_utf8_lossy(&c.stdout).starts_with("OK"));

    // An edit made to the database file directly (ADR-012), here an operator disabling an identity by hand: check
    // reports it, the server refuses to start, and an audited re-seal after review accepts it.
    let server_cmd = |args: &[&str]| {
        Command::new(BIN)
            .arg("server")
            .args(args)
            .arg("--data-dir")
            .arg(&data)
            .output()
            .unwrap()
    };
    rusqlite::Connection::open(data.join("guardchange.db"))
        .unwrap()
        .execute_batch("UPDATE identities SET disabled = 1 WHERE name = 'api'")
        .unwrap();
    let c = server_cmd(&["check"]);
    assert!(!c.status.success() && String::from_utf8_lossy(&c.stdout).contains("authorization seal BROKEN"));
    let run = server_cmd(&["run", "--listen", "127.0.0.1:0"]);
    assert!(!run.status.success() && String::from_utf8_lossy(&run.stderr).contains("refusing to start"));
    assert!(
        server_cmd(&["reseal", "--reason", "api disabled by hand during an incident"])
            .status
            .success()
    );
    assert!(server_cmd(&["check"]).status.success());

    // Master-key rotation: afterwards only the new key opens the data; a failed attempt leaves no new key file behind.
    let new_key = dir.path().join("new.key");
    let rk = Command::new(BIN)
        .args(["server", "rotate-master-key", "--data-dir"])
        .arg(&data)
        .arg("--new-master-key-file")
        .arg(&new_key)
        .output()
        .unwrap();
    assert!(rk.status.success(), "{}", String::from_utf8_lossy(&rk.stderr));
    let check_with = |key: &Path| {
        Command::new(BIN)
            .args(["server", "check", "--data-dir"])
            .arg(&data)
            .arg("--master-key-file")
            .arg(key)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(check_with(&new_key));
    assert!(!check_with(&data.join("master.key")));
    let again = dir.path().join("again.key");
    let failed = Command::new(BIN)
        .args(["server", "rotate-master-key", "--data-dir"])
        .arg(&data) // the default key is now the wrong one
        .arg("--new-master-key-file")
        .arg(&again)
        .output()
        .unwrap();
    assert!(!failed.status.success() && !again.exists());

    let logs = std::fs::read_to_string(&log).unwrap();
    assert!(logs.contains("guardchange::access"), "access log missing");
    for leaked in [VALUE, new.as_str(), root.as_str(), api.as_str(), provided.as_str()] {
        assert!(!logs.contains(leaked), "server log contains a secret");
    }
}

#[test]
fn a_1x_installation_keeps_working_under_the_new_name() {
    // ADR-014: a SecretFlow 1.x data directory (secretflow.db) driven only by SECRETFLOW_* variables.
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let init = Command::new(BIN)
        .args(["server", "init", "--admin", "root", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let root = String::from_utf8(init.stdout).unwrap().trim().to_owned();
    for ext in ["", "-wal", "-shm"] {
        let from = data.join(format!("guardchange.db{ext}"));
        if from.exists() {
            std::fs::rename(&from, data.join(format!("secretflow.db{ext}"))).unwrap();
        }
    }
    let legacy_only = |args: &[&str]| {
        let mut c = Command::new(BIN);
        for v in [
            "CONFIG",
            "SERVER",
            "TOKEN",
            "DATA_DIR",
            "LISTEN",
            "MASTER_KEY_FILE",
            "LOG",
        ] {
            c.env_remove(format!("GUARDCHANGE_{v}"));
        }
        c.args(args)
            .env("SECRETFLOW_DATA_DIR", &data)
            .env("SECRETFLOW_CONFIG", dir.path().join("config.json"));
        c
    };
    let check = legacy_only(&["server", "check"]).output().unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
    // A second init sees the legacy database and refuses, instead of creating guardchange.db next to it.
    assert!(!legacy_only(&["server", "init"]).output().unwrap().status.success());
    assert!(!data.join("guardchange.db").exists());

    let port = free_port();
    let _server = Server(
        legacy_only(&["server", "run"])
            .env("SECRETFLOW_LISTEN", format!("127.0.0.1:{port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let status = |token: &str| {
        legacy_only(&["status"])
            .env("SECRETFLOW_SERVER", format!("http://127.0.0.1:{port}"))
            .env("SECRETFLOW_TOKEN", token)
            .output()
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while status("").status.code() == Some(6) {
        assert!(Instant::now() < deadline, "server did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    let o = status(&root);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(status("sft_wrong").status.code(), Some(3));
}

#[test]
fn native_tls_and_plain_http_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let init = Command::new(BIN)
        .args(["server", "init", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    let token = String::from_utf8(init.stdout).unwrap().trim().to_owned();

    // Plain HTTP on a non-loopback address is refused before anything is bound.
    let refused = Command::new(BIN)
        .args(["server", "run", "--listen", "0.0.0.0:0", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    assert_eq!(
        refused.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();

    let port = free_port();
    let _server = Server(
        Command::new(BIN)
            .args(["server", "run", "--listen", &format!("127.0.0.1:{port}"), "--tls-cert"])
            .arg(&cert)
            .arg("--tls-key")
            .arg(&key)
            .arg("--data-dir")
            .arg(&data)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let https = Cli {
        dir: dir.path(),
        server: format!("https://localhost:{port}"),
    };
    let ca = cert.to_str().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while https.run(&token, &["--ca-cert", ca, "status"], None).status.code() == Some(6) {
        assert!(Instant::now() < deadline, "TLS server did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        https
            .ok(&token, &["--ca-cert", ca, "status"])
            .contains("identity  admin")
    );
    // The self-signed certificate is not trusted without --ca-cert: the connection fails, no token is sent in clear.
    assert_eq!(https.code(&token, &["status"]), 6);
    // Plain HTTP to the TLS port gets no API response.
    let plain = Cli {
        dir: dir.path(),
        server: format!("http://127.0.0.1:{port}"),
    };
    assert_ne!(plain.code(&token, &["status"]), 0);
}

/// ADR-015: a database replaced by an older, internally consistent copy passes every in-database check; the anchor
/// file outside it catches the rollback, also when the log was regrown past the anchor.
#[test]
fn a_database_rolled_back_behind_its_anchor_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let anchor = dir.path().join("anchor.json");
    let server = |args: &[&str]| {
        Command::new(BIN)
            .arg("server")
            .args(args)
            .arg("--data-dir")
            .arg(&data)
            .env("GUARDCHANGE_ANCHOR_FILE", &anchor)
            .output()
            .unwrap()
    };
    let ok = |args: &[&str]| {
        let o = server(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let refused = |args: &[&str], why: &str| {
        let o = server(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            !o.status.success() && text.contains(why),
            "{args:?} was not refused with {why:?}: {text}"
        );
    };
    let anchored = || -> i64 {
        let a: serde_json::Value = serde_json::from_slice(&std::fs::read(&anchor).unwrap()).unwrap();
        assert_eq!(a["format"], "guardchange-audit-anchor/v1");
        a["seq"].as_i64().unwrap()
    };
    let db = data.join("guardchange.db");
    let head = || -> i64 {
        rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("SELECT MAX(seq) FROM audit", [], |r| r.get(0))
            .unwrap()
    };
    ok(&["init", "--admin", "root"]);

    // Configured but missing: refused, or deleting the file would switch the check off.
    refused(&["run", "--listen", "127.0.0.1:0"], "does not exist");
    refused(&["check"], "does not exist");
    ok(&["anchor"]);
    assert_owner_only(&anchor);
    // An anchor the server cannot rewrite (read-only directory, a unit without ReadWritePaths) stops it at startup,
    // instead of leaving rollback detection stale behind a log line (ADR-019).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        // Root writes anyway, and `run` would then serve forever: only meaningful when the directory refuses us.
        if std::fs::write(dir.path().join("probe"), b"").is_err() {
            refused(&["run", "--listen", "127.0.0.1:0"], "anchor");
        }
        mode(0o700);
    }
    ok(&["anchor"]); // the head is the anchor itself: nothing to check after it
    let first = anchored();
    assert_eq!(head(), first);
    let old = dir.path().join("old.db");
    ok(&["backup", "--out", old.to_str().unwrap()]);
    ok(&["issue-token", "root"]);
    ok(&["anchor"]);
    assert!(anchored() > first);

    // The running server keeps the anchor current (the first re-anchor runs at startup).
    let before = anchored();
    let port = free_port();
    let running = Server(
        Command::new(BIN)
            .args(["server", "run", "--listen", &format!("127.0.0.1:{port}"), "--data-dir"])
            .arg(&data)
            .env("GUARDCHANGE_ANCHOR_FILE", &anchor)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    // Read errors are retried: on Windows the atomic replace can briefly block a reader.
    while std::fs::read(&anchor)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|a| a["seq"].as_i64())
        .is_none_or(|s| s <= before)
    {
        assert!(Instant::now() < deadline, "the server did not re-anchor");
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(running);
    let newest = anchored();
    assert_eq!(head(), newest, "the anchor holds the head");

    // Roll back to the older copy, as someone who can replace the database file but not the anchor would.
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(data.join(format!("guardchange.db{ext}")));
    }
    std::fs::copy(&old, &db).unwrap();
    let plain = Command::new(BIN)
        .args(["server", "check", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    assert!(plain.status.success(), "without the anchor the older copy looks intact");
    refused(&["check"], "audit anchor NOT extended");
    refused(&["run", "--listen", "127.0.0.1:0"], "does not extend the audit anchor");
    refused(&["anchor"], "does not extend the audit anchor");
    // Rotating would re-chain the older copy and anchor it: refused before any new key exists.
    let rejected_key = dir.path().join("rejected.key");
    refused(
        &[
            "rotate-master-key",
            "--new-master-key-file",
            rejected_key.to_str().unwrap(),
        ],
        "does not extend the audit anchor",
    );
    assert!(!rejected_key.exists());

    // Regrown past the anchored sequence number: the MAC there differs.
    while head() <= newest {
        ok(&["issue-token", "root"]);
    }
    refused(&["check"], "MAC differs from the anchor");
    refused(&["run", "--listen", "127.0.0.1:0"], "does not extend the audit anchor");

    // A deliberate restore is accepted with a reason, and the accepted rollback stays on record.
    ok(&["anchor", "--reset", "--reason", "restored the pre-incident backup"]);
    assert!(ok(&["check"]).contains("audit anchor extended"));
    let count = |action: &str| -> i64 {
        rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM audit WHERE action = ?1", [action], |r| r.get(0))
            .unwrap()
    };
    assert_eq!((count("system.anchor_created"), count("system.anchor_reset")), (1, 1));

    // A damaged anchor file is refused like a missing one; only an audited reset replaces it.
    std::fs::write(&anchor, "{ not an anchor").unwrap();
    refused(&["run", "--listen", "127.0.0.1:0"], "is not an audit anchor");
    refused(&["anchor"], "is not an audit anchor");
    refused(&["anchor", "--reset", "--reason", " "], "--reason must say why");
    ok(&["anchor", "--reset", "--reason", "anchor volume restored from tape"]);
    assert_eq!(count("system.anchor_reset"), 2);
    assert!(ok(&["check"]).contains("audit anchor extended"));

    // Master-key rotation re-chains every MAC: it checks the anchor first and re-anchors after.
    let new_key = dir.path().join("new.key");
    ok(&["rotate-master-key", "--new-master-key-file", new_key.to_str().unwrap()]);
    assert!(ok(&["check", "--master-key-file", new_key.to_str().unwrap()]).contains("audit anchor extended"));
}

/// `server verify-backup` checks a backup through a private temporary copy: the backup is never changed, nothing is
/// left behind, and a wrong key, a tampered or a foreign file fail.
#[test]
fn a_backup_is_verified_without_being_changed() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let server = |args: &[&str]| {
        Command::new(BIN)
            .arg("server")
            .args(args)
            .arg("--data-dir")
            .arg(&data)
            .output()
            .unwrap()
    };
    assert!(server(&["init"]).status.success());
    let backup = dir.path().join("b.db");
    assert!(server(&["backup", "--out", backup.to_str().unwrap()]).status.success());
    let verify = |file: &Path, extra: &[&str]| {
        let mut args = vec!["verify-backup", "--backup", file.to_str().unwrap()];
        args.extend(extra);
        let o = server(&args);
        (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        )
    };
    let leftovers = || {
        std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("guardchange-verify-")
            })
            .count()
    };
    let (before, temps) = (std::fs::read(&backup).unwrap(), leftovers());
    let (ok, text) = verify(&backup, &[]);
    assert!(ok && text.starts_with("OK"), "{text}");
    assert!(std::fs::read(&backup).unwrap() == before, "the backup was changed");
    assert_eq!(leftovers(), temps, "a temporary copy was left behind");

    let other_key = dir.path().join("other.key");
    assert!(
        Command::new(BIN)
            .args(["server", "init", "--data-dir"])
            .arg(dir.path().join("other"))
            .arg("--master-key-file")
            .arg(&other_key)
            .output()
            .unwrap()
            .status
            .success()
    );
    let (ok, text) = verify(&backup, &["--master-key-file", other_key.to_str().unwrap()]);
    assert!(!ok && text.contains("master key"), "{text}");

    let tampered = dir.path().join("tampered.db");
    std::fs::copy(&backup, &tampered).unwrap();
    rusqlite::Connection::open(&tampered)
        .unwrap()
        .execute_batch("UPDATE grants SET path = 'other/**'")
        .unwrap();
    let (ok, text) = verify(&tampered, &[]);
    assert!(!ok && text.contains("authorization seal BROKEN"), "{text}");

    let foreign = dir.path().join("foreign.db");
    std::fs::write(&foreign, "not a database at all").unwrap();
    assert!(!verify(&foreign, &[]).0);
    assert!(!verify(&dir.path().join("missing.db"), &[]).0);
    assert_eq!(leftovers(), temps, "a temporary copy was left behind after a failure");
}

/// ADR-018: `server check-config` reports what `run` would refuse and what is unsafe, exits 1 on a failure and 0 on
/// warnings alone, never prints key material, and changes nothing.
#[test]
fn check_config_reports_problems_without_changing_anything() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let key = dir.path().join("keys").join("master.key");
    std::fs::create_dir(key.parent().unwrap()).unwrap();
    let server = |args: &[&str]| {
        Command::new(BIN)
            .arg("server")
            .args(args)
            .arg("--data-dir")
            .arg(&data)
            .arg("--master-key-file")
            .arg(&key)
            .output()
            .unwrap()
    };
    let init = server(&["init", "--admin", "root"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let token = String::from_utf8(init.stdout).unwrap().trim().to_owned();
    let key_text = std::fs::read_to_string(&key).unwrap();
    let key_secret = key_text.trim().rsplit(':').next().unwrap().to_owned();
    let db = data.join("guardchange.db");
    // (exit code, {check: [statuses]}); the output never carries the key or a token.
    let check = |extra: &[&str]| {
        let mut args = vec!["check-config", "--json"];
        if !extra.contains(&"--listen") {
            args.extend(["--listen", "127.0.0.1:0"]);
        }
        args.extend_from_slice(extra);
        let o = server(&args);
        let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(
            !text.contains(&key_secret) && !text.contains(&token),
            "check-config printed a secret"
        );
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{extra:?}: {text}"));
        let mut by = std::collections::BTreeMap::<String, Vec<String>>::new();
        for c in v["checks"].as_array().unwrap() {
            by.entry(c["check"].as_str().unwrap().into())
                .or_default()
                .push(c["status"].as_str().unwrap().into());
        }
        assert_eq!(v["ok"].as_bool().unwrap(), o.status.code() == Some(0));
        (o.status.code().unwrap(), by)
    };
    let st = |by: &std::collections::BTreeMap<String, Vec<String>>, c: &str| by.get(c).cloned().unwrap_or_default();

    // Unchanged: the database file, and no WAL content (the process that wrote it has exited, so none is left over).
    let wal = data.join("guardchange.db-wal");
    let before = std::fs::read(&db).unwrap();
    let (code, by) = check(&[]);
    assert!(
        std::fs::metadata(&wal).map_or(0, |m| m.len()) == 0,
        "check-config wrote to the WAL"
    );
    assert_eq!(code, 0, "{by:?}");
    for c in ["listen", "data_dir", "master_key", "database", "seal"] {
        assert_eq!(st(&by, c), ["ok"], "{c}: {by:?}");
    }
    assert_eq!(st(&by, "anchor"), ["warn"], "no anchor configured is a warning");
    assert!(
        std::fs::read(&db).unwrap() == before,
        "check-config changed the database"
    );

    // What `run` refuses fails here too.
    let o = server(&["check-config", "--listen", "0.0.0.0:8200"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("fail  listen"));
    // The proxy declaration is parsed strictly: a typo is a usage error, never plain HTTP; false does not conflict
    // with TLS options.
    let proxy = |value: Option<&str>, args: &[&str]| {
        let mut c = Command::new(BIN);
        c.args(["server", "check-config", "--listen", "0.0.0.0:0", "--data-dir"])
            .arg(&data)
            .arg("--master-key-file")
            .arg(&key)
            .args(args)
            .env_remove("GUARDCHANGE_BEHIND_TLS_PROXY");
        if let Some(v) = value {
            c.env("GUARDCHANGE_BEHIND_TLS_PROXY", v);
        }
        c.output().unwrap().status.code()
    };
    assert_eq!(proxy(Some("true"), &[]), Some(0));
    assert_eq!(proxy(None, &["--behind-tls-proxy"]), Some(0));
    assert_eq!(proxy(Some("false"), &[]), Some(1));
    assert_eq!(proxy(None, &["--behind-tls-proxy=false"]), Some(1));
    assert_eq!(proxy(Some("ture"), &[]), Some(2));
    let missing = ["--tls-cert", "missing.pem", "--tls-key", "missing.key"];
    assert_eq!(
        proxy(Some("false"), &missing),
        Some(1),
        "fails on the files, not a usage conflict"
    );
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().to_string();
    let (code, by) = check(&["--listen", &port]);
    assert!(
        code == 0 && st(&by, "listen") == ["warn"],
        "a port in use only warns: {by:?}"
    );
    drop(busy);

    let anchor = dir.path().join("anchor.json");
    let anchor_arg = ["--anchor-file", anchor.to_str().unwrap()];
    let (code, by) = check(&anchor_arg);
    assert!(
        code == 1 && st(&by, "anchor") == ["fail"],
        "a missing anchor fails: {by:?}"
    );
    let nested = data.join("sub").join("anchor.json");
    std::fs::create_dir(nested.parent().unwrap()).unwrap();
    let (_, by) = check(&["--anchor-file", nested.to_str().unwrap()]);
    assert!(
        st(&by, "anchor").contains(&"warn".into()),
        "an anchor under the data directory warns: {by:?}"
    );
    assert!(
        server(&["anchor", "--anchor-file", anchor.to_str().unwrap()])
            .status
            .success()
    );
    let (code, by) = check(&anchor_arg);
    assert!(code == 0 && st(&by, "anchor") == ["ok"], "{by:?}");
    // Rolled back behind the anchor: a copy from before newer events.
    let old = dir.path().join("old.db");
    assert!(server(&["backup", "--out", old.to_str().unwrap()]).status.success());
    assert!(server(&["issue-token", "root"]).status.success());
    assert!(
        server(&["anchor", "--anchor-file", anchor.to_str().unwrap()])
            .status
            .success()
    );
    let current = std::fs::read(&db).unwrap();
    for ext in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(data.join(format!("guardchange.db{ext}")));
    }
    std::fs::copy(&old, &db).unwrap();
    let (code, by) = check(&anchor_arg);
    assert!(
        code == 1 && st(&by, "anchor") == ["fail"],
        "a rolled-back database fails: {by:?}"
    );
    std::fs::write(&db, current).unwrap();

    // A database edit that breaks the seal.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("UPDATE identities SET disabled = 1 WHERE name = 'root'")
        .unwrap();
    let (code, by) = check(&[]);
    assert!(code == 1 && st(&by, "seal") == ["fail"], "{by:?}");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("UPDATE identities SET disabled = 0 WHERE name = 'root'")
        .unwrap();
    assert_eq!(check(&[]).0, 0);

    // A wrong key fails on the database.
    let other = dir.path().join("other.key");
    assert!(
        Command::new(BIN)
            .args(["server", "init", "--data-dir"])
            .arg(dir.path().join("other"))
            .arg("--master-key-file")
            .arg(&other)
            .output()
            .unwrap()
            .status
            .success()
    );
    std::fs::write(&key, std::fs::read(&other).unwrap()).unwrap();
    let (code, by) = check(&[]);
    assert!(
        code == 1 && st(&by, "database") == ["fail"],
        "a wrong key fails: {by:?}"
    );
    std::fs::write(&key, &key_text).unwrap();
    assert_eq!(check(&[]).0, 0);

    // A master key others can read is a warning: `run` accepts it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    assert!(
        Command::new("icacls")
            .arg(&key)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let (code, by) = check(&[]);
    assert!(code == 0 && st(&by, "master_key") == ["warn"], "{by:?}");
}

/// ADR-020 over HTTP with the real binary: `check-config` validates the trust file, a workload JWT is exchanged once
/// for a short-lived token of the mapped identity (which reads with that identity's grants), a replay and a forgery
/// are refused without saying why, the exchange is audited, and the JWT never reaches the log. Without a trust file
/// the endpoint does not exist.
#[test]
fn oidc_tokens_are_exchanged_once_for_the_mapped_identity() {
    use base64::Engine;
    let b64 = |s: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let init = Command::new(BIN)
        .args(["server", "init", "--admin", "root", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    let root = String::from_utf8(init.stdout).unwrap().trim().to_owned();

    let issuer = "https://issuer.e2e.test";
    let sub = "repo:o/r:ref:refs/heads/main";
    let key = |kid: &str| {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let raw = kp.public_key_raw().to_vec();
        let jwk =
            serde_json::json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(&raw[1..33]), "y": b64(&raw[33..65])});
        (jsonwebtoken::EncodingKey::from_ec_der(&kp.serialize_der()), jwk)
    };
    let (signer, jwk) = key("k1");
    let (forger, _) = key("k1");
    let trust = dir.path().join("trust.json");
    let rules =
        serde_json::json!([{"name": "deploy-main", "identity": "deploy", "claims": {"sub": sub}, "ttl_seconds": 120}]);
    let write_trust = |rules: &serde_json::Value| {
        let t = serde_json::json!({"issuers": [{"issuer": issuer, "audience": "guardchange", "algorithms": ["ES256"],
                                                "jwks": {"keys": [jwk]}, "rules": rules}]});
        std::fs::write(&trust, t.to_string()).unwrap();
    };
    let check = || {
        let o = Command::new(BIN)
            .args([
                "server",
                "check-config",
                "--json",
                "--listen",
                "127.0.0.1:0",
                "--data-dir",
            ])
            .arg(&data)
            .arg("--oidc-trust-file")
            .arg(&trust)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        let c = v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == "oidc")
            .cloned()
            .unwrap();
        (
            c["status"].as_str().unwrap().to_owned(),
            c["detail"].as_str().unwrap().to_owned(),
        )
    };
    write_trust(&serde_json::json!([{"name": "wide", "identity": "deploy", "claims": {"repository": "o/r"}}]));
    let (status, detail) = check();
    assert_eq!(status, "fail");
    assert!(detail.contains("sub"), "{detail}");
    write_trust(&rules);
    assert_eq!(check().0, "ok");

    let start = |trust_file: bool| {
        let port = free_port();
        let mut c = Command::new(BIN);
        c.args(["server", "run", "--listen", &format!("127.0.0.1:{port}"), "--data-dir"])
            .arg(&data);
        if trust_file {
            c.arg("--oidc-trust-file").arg(&trust);
        }
        let log = dir.path().join(format!("server-{port}.log"));
        let s = Server(
            c.stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let cli = Cli {
            dir: dir.path(),
            server: format!("http://127.0.0.1:{port}"),
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while cli.run("", &["status"], None).status.code() == Some(6) {
            assert!(Instant::now() < deadline, "server did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        (s, cli, log)
    };
    let jwt = |k: &jsonwebtoken::EncodingKey, jti: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        h.kid = Some("k1".into());
        let claims = serde_json::json!({"iss": issuer, "aud": "guardchange", "sub": sub, "exp": now + 300,
                                        "iat": now, "jti": jti});
        let t = jsonwebtoken::encode(&h, &claims, k).unwrap();
        let f = dir.path().join(format!("{jti}.jwt"));
        std::fs::write(&f, format!("{t}\n")).unwrap();
        (t, f.to_str().unwrap().to_owned())
    };

    let (server, cli, log) = start(true);
    let o = cli.run(
        &root,
        &["secret", "create", "app/db", "--env", "production", "--value-stdin"],
        Some(&format!("{VALUE}\n")),
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    cli.ok(&root, &["identity", "create", "deploy", "--kind", "service"]);
    cli.ok(
        &root,
        &["grant", "add", "deploy", "--actions", "read", "--path", "app/db"],
    );

    let (raw, file) = jwt(&signer, "run-1");
    let exchanged = cli.run("", &["token", "exchange", "--jwt-file", &file], None);
    assert!(
        exchanged.status.success(),
        "{}",
        String::from_utf8_lossy(&exchanged.stderr)
    );
    let token = String::from_utf8(exchanged.stdout).unwrap().trim().to_owned();
    assert!(token.starts_with("sft_"));
    assert!(String::from_utf8_lossy(&exchanged.stderr).contains("deploy"));
    assert_eq!(cli.ok(&token, &["secret", "get", "app/db"]), VALUE);
    // The token has the identity's grants and no more.
    assert_ne!(cli.code(&token, &["identity", "list"]), 0);

    let replay = cli.run("", &["token", "exchange", "--jwt-file", &file], None);
    assert_eq!(replay.status.code(), Some(3), "a replay is refused");
    let (_, forged) = jwt(&forger, "run-2");
    let refused = cli.run("", &["token", "exchange", "--jwt-file", &forged], None);
    assert_eq!(refused.status.code(), Some(3));
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !said.contains("signature"),
        "the reason is not told to the client: {said}"
    );
    // From stdin, and the identity filter: no rule maps to root.
    let (_, other) = jwt(&signer, "run-3");
    let jwt3 = std::fs::read_to_string(&other).unwrap();
    assert_eq!(
        cli.run(
            "",
            &["token", "exchange", "--jwt-file", "-", "--identity", "root"],
            Some(&jwt3)
        )
        .status
        .code(),
        Some(3)
    );

    let audit = cli.ok(&root, &["audit", "list", "--limit", "1000", "--json"]);
    assert!(
        audit.contains("token.exchange") && audit.contains("deploy-main"),
        "{audit}"
    );
    assert!(audit.contains("bad signature"), "the reason is audited");
    drop(server);
    let logged = std::fs::read_to_string(&log).unwrap() + &audit;
    assert!(
        !logged.contains(&raw) && !logged.contains(&token),
        "a JWT or token reached the log or audit"
    );

    // Never over plain HTTP off loopback: the JWT is a credential.
    let remote = Cli {
        dir: dir.path(),
        server: "http://192.0.2.1:8200".into(),
    };
    assert_eq!(
        remote
            .run("", &["token", "exchange", "--jwt-file", &file], None)
            .status
            .code(),
        Some(2)
    );

    let (_server, cli, _) = start(false);
    let (_, file) = jwt(&signer, "run-4");
    assert_eq!(
        cli.run("", &["token", "exchange", "--jwt-file", &file], None)
            .status
            .code(),
        Some(4)
    );
}

/// ADR-022: an anchor file and an audit witness are never combined, whether each comes from a flag or a variable. The
/// binary must refuse rather than silently use one of them.
#[test]
fn an_anchor_file_and_a_witness_are_refused_together() {
    let dir = tempfile::tempdir().unwrap();
    let (a, w) = ("anchor.json", "witness.json");
    let commands: [&[&str]; 5] = [
        &["run"],
        &["check-config"],
        &["check"],
        &["anchor"],
        &["rotate-master-key", "--new-master-key-file", "new.key"],
    ];
    for cmd in commands {
        type Way<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);
        let ways: [Way; 4] = [
            (&["--anchor-file", a, "--witness-file", w], &[]),
            (&["--anchor-file", a], &[("GUARDCHANGE_WITNESS_FILE", w)]),
            (&["--witness-file", w], &[("GUARDCHANGE_ANCHOR_FILE", a)]),
            (&[], &[("GUARDCHANGE_ANCHOR_FILE", a), ("GUARDCHANGE_WITNESS_FILE", w)]),
        ];
        for (flags, vars) in ways {
            let o = Command::new(BIN)
                .current_dir(dir.path())
                .env_remove("GUARDCHANGE_ANCHOR_FILE")
                .env_remove("GUARDCHANGE_WITNESS_FILE")
                .envs(vars.iter().copied())
                .arg("server")
                .args(cmd)
                .args(flags)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(2), "{cmd:?} {flags:?} {vars:?}: {err}");
            assert!(err.contains("cannot be used with"), "{cmd:?} {flags:?} {vars:?}: {err}");
        }
    }
}

/// An offline command run where no database is, with the default `--data-dir .`, fails without touching the
/// directory's ACL. It used to restrict the working directory to the current user first (review finding before 1.10).
#[cfg(windows)]
#[test]
fn an_offline_command_leaves_a_directory_without_a_database_alone() {
    let dir = tempfile::tempdir().unwrap();
    let acl = || String::from_utf8_lossy(&Command::new("icacls").arg(dir.path()).output().unwrap().stdout).into_owned();
    let before = acl();
    let out = Command::new(BIN)
        .args(["server", "check"])
        .current_dir(dir.path())
        .env_remove("GUARDCHANGE_DATA_DIR")
        .env_remove("SECRETFLOW_DATA_DIR")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(acl(), before);
}
