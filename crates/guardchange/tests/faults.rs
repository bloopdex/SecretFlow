//! Fault injection (M5): hard kills at spread-out moments, and writers in several processes at once. Whatever the
//! timing, the database must open with exactly one master key and pass `server check`, a backup must never be
//! left half-written under its final name, and nothing a caller was told succeeded may be lost.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use guardchange_core::crypto::{Keyring, MasterKey};
use guardchange_core::service::{CreateSecret, NewValue, Service};

const BIN: &str = env!("CARGO_BIN_EXE_guardchange");

struct Install {
    data: PathBuf,
    key: PathBuf,
    token: String,
}

impl Install {
    fn new(dir: &Path) -> Self {
        let (data, key) = (dir.join("data"), dir.join("keys").join("old.key"));
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        let o = Command::new(BIN)
            .args(["server", "init", "--data-dir"])
            .arg(&data)
            .arg("--master-key-file")
            .arg(&key)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let token = String::from_utf8(o.stdout).unwrap().trim().to_owned();
        Install { data, key, token }
    }

    fn service(&self, key: &Path) -> Service {
        let key = MasterKey::read(key).unwrap();
        Service::open(&self.data.join("guardchange.db"), Keyring::new(&key, &[])).unwrap()
    }

    /// `count` secrets of `size` bytes each, written directly through the core (the CLI would take minutes).
    fn seed(&self, count: usize, size: usize) {
        let mut svc = self.service(&self.key);
        let p = svc.authenticate(&self.token).unwrap();
        for i in 0..count {
            let req = CreateSecret {
                path: format!("seed/s{i}"),
                environment: "production".into(),
                description: String::new(),
                max_age_days: None,
                value: NewValue {
                    value: Some(format!("{i:06}{}", "x".repeat(size))),
                    generate_length: None,
                },
            };
            svc.create_secret(&p, req).unwrap();
        }
    }

    fn server(&self, key: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.arg("server")
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--master-key-file")
            .arg(key)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn check(&self, key: &Path) -> Output {
        self.server(key, &["check"]).output().unwrap()
    }

    fn opens_with(&self, key: &Path) -> bool {
        key.exists() && self.check(key).status.success()
    }

    /// A copy of the whole installation, so each kill starts from the same state.
    fn copy_to(&self, dir: &Path) -> Install {
        let (data, key) = (dir.join("data"), dir.join("keys").join("old.key"));
        for (from, to) in [
            (&self.data, &data),
            (
                &self.key.parent().unwrap().to_path_buf(),
                &key.parent().unwrap().to_path_buf(),
            ),
        ] {
            std::fs::create_dir_all(to).unwrap();
            for e in std::fs::read_dir(from).unwrap() {
                let e = e.unwrap();
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
        Install {
            data,
            key,
            token: self.token.clone(),
        }
    }
}

/// Runs `c` and kills it hard (SIGKILL, TerminateProcess) after `after`, unless it finished first.
fn kill_after(c: &mut Command, after: Duration) -> bool {
    let mut child: Child = c.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        if start.elapsed() >= after {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn timed(c: &mut Command) -> Duration {
    let start = Instant::now();
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    start.elapsed()
}

#[test]
fn a_master_key_rotation_killed_at_any_moment_leaves_exactly_one_working_key() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Install::new(&dir.path().join("seed"));
    seed.seed(300, 64);

    let probe = seed.copy_to(&dir.path().join("probe"));
    let new = probe.key.with_file_name("new.key");
    let full = timed(&mut probe.server(
        &probe.key,
        &["rotate-master-key", "--new-master-key-file", new.to_str().unwrap()],
    ));
    assert!(probe.opens_with(&new) && !probe.opens_with(&probe.key));

    let (mut old_kept, mut new_taken) = (0, 0);
    // Steps 0 to 12 kill at 0 % to 120 % of a full run; step 13 is never killed, so both outcomes are always checked.
    for step in 0..=13u32 {
        let run = seed.copy_to(&dir.path().join(format!("run{step}")));
        let new = run.key.with_file_name("new.key");
        let finished = kill_after(
            &mut run.server(
                &run.key,
                &["rotate-master-key", "--new-master-key-file", new.to_str().unwrap()],
            ),
            if step == 13 { Duration::MAX } else { full * step / 10 },
        );
        let (old_ok, new_ok) = (run.opens_with(&run.key), run.opens_with(&new));
        assert!(
            old_ok != new_ok,
            "step {step}: old key opens: {old_ok}, new key opens: {new_ok}"
        );
        assert!(
            !finished || new_ok,
            "step {step}: a finished rotation must leave the new key working"
        );
        if old_ok {
            old_kept += 1
        } else {
            new_taken += 1
        }
        let mut svc = run.service(if old_ok { &run.key } else { &new });
        let p = svc.authenticate(&run.token).unwrap();
        assert!(
            svc.fetch_value(&p, "seed/s299", None)
                .unwrap()
                .value
                .starts_with("000299")
        );
    }
    assert!(old_kept > 0 && new_taken > 0, "{old_kept} {new_taken}");
    eprintln!("rotation killed: old key kept {old_kept} times, new key in force {new_taken} times (full run {full:?})");
}

#[test]
fn a_backup_killed_at_any_moment_leaves_no_partial_copy_under_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let inst = Install::new(dir.path());
    inst.seed(200, 60 * 1024);
    let out = |i: u32| dir.path().join(format!("b{i}.db"));
    let full = timed(&mut inst.server(&inst.key, &["backup", "--out", out(100).to_str().unwrap()]));
    let mut mid_write = 0;
    for step in 0..=12u32 {
        kill_after(
            &mut inst.server(&inst.key, &["backup", "--out", out(step).to_str().unwrap()]),
            full * step / 10,
        );
        let partial = dir.path().join(format!("b{step}.db.partial"));
        if partial.exists() && !out(step).exists() {
            mid_write += 1;
            // A leftover is never taken for a backup nor silently deleted: the same name is refused until removed.
            let o = inst
                .server(&inst.key, &["backup", "--out", out(step).to_str().unwrap()])
                .output()
                .unwrap();
            assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains(".partial"));
            assert!(partial.exists() && !out(step).exists());
        }
        if out(step).exists() {
            let o = inst
                .server(&inst.key, &["verify-backup", "--backup", out(step).to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "step {step}: a backup file that does not verify: {}",
                String::from_utf8_lossy(&o.stdout)
            );
        }
        assert!(
            inst.check(&inst.key).status.success(),
            "step {step}: the live database was harmed"
        );
    }
    assert!(
        mid_write > 0,
        "no kill landed while the copy was being written (full run {full:?})"
    );
}

#[test]
fn two_master_key_rotations_at_once_leave_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let inst = Install::new(dir.path());
    inst.seed(200, 64);
    let (a, b) = (inst.key.with_file_name("a.key"), inst.key.with_file_name("b.key"));
    let mut ra = inst
        .server(
            &inst.key,
            &["rotate-master-key", "--new-master-key-file", a.to_str().unwrap()],
        )
        .spawn()
        .unwrap();
    let mut rb = inst
        .server(
            &inst.key,
            &["rotate-master-key", "--new-master-key-file", b.to_str().unwrap()],
        )
        .spawn()
        .unwrap();
    let (oa, ob) = (ra.wait().unwrap().success(), rb.wait().unwrap().success());
    assert!(oa != ob, "exactly one rotation must succeed: {oa} {ob}");
    let (winner, loser) = if oa { (&a, &b) } else { (&b, &a) };
    assert!(inst.opens_with(winner));
    assert!(!loser.exists(), "the losing rotation left a key that protects nothing");
    assert!(!inst.opens_with(&inst.key));
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Install {
    fn start(&self, key: &Path) -> (Server, String) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listen = format!("127.0.0.1:{port}");
        let child = self
            .server(key, &["run", "--listen", &listen])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let s = Server(child);
        let start = Instant::now();
        while std::net::TcpStream::connect(&listen).is_err() {
            assert!(start.elapsed() < Duration::from_secs(20), "server did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        (s, format!("http://{listen}"))
    }

    fn cli(&self, url: &str, args: &[&str], stdin: &str) -> Output {
        use std::io::Write;
        let mut c = Command::new(BIN)
            .args(args)
            .env("GUARDCHANGE_CONFIG", self.data.with_file_name("no-config.json"))
            .env("GUARDCHANGE_SERVER", url)
            .env("GUARDCHANGE_TOKEN", &self.token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    }
}

/// Clients write through the server while an offline admin command writes the same database from another process;
/// then the server is killed hard. Every acknowledged write must survive, and the seal and audit chain must hold.
#[test]
fn a_server_killed_during_concurrent_writes_loses_nothing_it_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let inst = std::sync::Arc::new(Install::new(dir.path()));
    let (mut server, url) = inst.start(&inst.key);
    let killing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writers: Vec<_> = (0..4)
        .map(|w| {
            let (inst, url, killing) = (inst.clone(), url.clone(), killing.clone());
            std::thread::spawn(move || {
                let mut acknowledged = Vec::new();
                for i in 0..400 {
                    let path = format!("load/w{w}-{i}");
                    let o = inst.cli(
                        &url,
                        &["secret", "create", &path, "--env", "production", "--value-stdin"],
                        &format!("value-{w}-{i}"),
                    );
                    if o.status.success() {
                        acknowledged.push(path);
                    } else if killing.load(std::sync::atomic::Ordering::SeqCst) {
                        break; // the server is going: a request cut off midway may fail any way
                    } else if String::from_utf8_lossy(&o.stderr).contains("busy") {
                        continue; // the offline writer holds the lock: refused, nothing written
                    } else {
                        panic!("{path}: {}", String::from_utf8_lossy(&o.stderr));
                    }
                }
                acknowledged
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(1500));
    // Another process writes the authorization state while the server does.
    // Under sustained writes SQLite may starve the second process past its 5 s busy timeout. It then refuses with
    // `busy` and changes nothing; retrying, as the message says, is the operator's answer, and must succeed.
    let mut tries = 0;
    loop {
        let o = inst
            .server(&inst.key, &["issue-token", "admin", "--ttl-seconds", "600"])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        if o.status.success() {
            break;
        }
        tries += 1;
        assert!(err.contains("busy") && tries < 10, "offline issue-token: {err}");
    }
    std::thread::sleep(Duration::from_millis(1500));
    killing.store(true, std::sync::atomic::Ordering::SeqCst);
    server.0.kill().unwrap();
    server.0.wait().unwrap();
    let acknowledged: Vec<String> = writers.into_iter().flat_map(|w| w.join().unwrap()).collect();
    assert!(
        acknowledged.len() >= 8,
        "too few writes landed before the kill: {}",
        acknowledged.len()
    );

    let o = inst.check(&inst.key);
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let mut svc = inst.service(&inst.key);
    let p = svc.authenticate(&inst.token).unwrap();
    for path in &acknowledged {
        let v = svc
            .fetch_value(&p, path, None)
            .unwrap_or_else(|e| panic!("{path} was acknowledged but is gone: {e}"));
        assert_eq!(v.value.as_str(), format!("value-{}", &path[6..]));
    }
    eprintln!("{} acknowledged writes survived the kill", acknowledged.len());
}

/// `rotate-master-key` is documented for a stopped server. Run under a live one, the server must fail closed (refuse,
/// not write under the old key) and the database must stay whole under the new key.
#[test]
fn a_master_key_rotation_under_a_running_server_corrupts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let inst = Install::new(dir.path());
    inst.seed(20, 64);
    let (_server, url) = inst.start(&inst.key);
    assert!(inst.cli(&url, &["secret", "get", "seed/s1"], "").status.success());
    let new = inst.key.with_file_name("new.key");
    let o = inst
        .server(
            &inst.key,
            &["rotate-master-key", "--new-master-key-file", new.to_str().unwrap()],
        )
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let read = inst.cli(&url, &["secret", "get", "seed/s1"], "");
    assert!(
        !read.status.success() && String::from_utf8_lossy(&read.stderr).contains("wrong_master_key"),
        "the old server must refuse, naming the key change: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    let write = inst.cli(
        &url,
        &[
            "secret",
            "create",
            "after/rotation",
            "--env",
            "production",
            "--value-stdin",
        ],
        "v",
    );
    assert!(
        !write.status.success() && String::from_utf8_lossy(&write.stderr).contains("wrong_master_key"),
        "the old server must refuse writes, naming the key change: {}",
        String::from_utf8_lossy(&write.stderr)
    );
    let o = inst.check(&new);
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}
