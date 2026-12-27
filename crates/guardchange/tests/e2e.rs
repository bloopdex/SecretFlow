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

    // Access explanation, audit, verification.
    let inspect = cli.ok(&root, &["access", "inspect", "api", "--path", "database/production"]);
    assert!(
        inspect.contains("read    allow") && inspect.contains("write   deny"),
        "{inspect}"
    );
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
