//! Phase 9 benchmarks. Release build only:
//!   cargo build --release && cargo run --release --example bench -- target/release/guardchange[.exe]
//! Disposable data in a temporary directory; prints a Markdown table for docs/benchmarks.md.

use guardchange_core::crypto::{Keyring, MasterKey};
use guardchange_core::model::{Action, IdentityKind};
use guardchange_core::service::{CreateSecret, NewGrant, NewValue, RotateRequest, Service};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn row(what: &str, n: usize, total: Duration) {
    let per = total / n as u32;
    let rate = n as f64 / total.as_secs_f64();
    println!("| {what} | {n} | {per:.2?} | {rate:.0}/s |");
}

fn pct(mut v: Vec<Duration>, p: f64) -> Duration {
    v.sort();
    v[((v.len() as f64 - 1.0) * p) as usize]
}

fn main() {
    let bin = std::env::args()
        .nth(1)
        .expect("usage: bench <path to the guardchange binary>");
    let dir = tempfile::tempdir().unwrap();
    println!("| Measurement | Operations | Per operation | Throughput |\n|---|---|---|---|");

    // Envelope encryption alone: fresh DEK, two AEAD operations per seal.
    let keys = Keyring::new(&MasterKey::generate(), &[]);
    let n = 20_000;
    let t = Instant::now();
    let sealed: Vec<_> = (0..n)
        .map(|i| keys.seal("bench/x", i, b"0123456789abcdef0123456789abcdef").unwrap())
        .collect();
    row("seal 32-byte value", n as usize, t.elapsed());
    let t = Instant::now();
    for (i, s) in sealed.iter().enumerate() {
        keys.open("bench/x", i as i64, s).unwrap();
    }
    row("open 32-byte value", n as usize, t.elapsed());

    // Service, in process: every fetch is an audited, durable (synchronous=FULL) write transaction.
    let db = dir.path().join("guardchange.db");
    let mk = MasterKey::generate();
    let (mut svc, tok) = Service::init(&db, Keyring::new(&mk, &[]), "root").unwrap();
    let admin = svc.authenticate(&tok.token).unwrap();
    let t = Instant::now();
    for i in 0..200 {
        let req = CreateSecret {
            path: format!("bench/s{i}"),
            environment: "bench".into(),
            description: String::new(),
            max_age_days: None,
            value: NewValue {
                value: None,
                generate_length: Some(32),
            },
        };
        svc.create_secret(&admin, req).unwrap();
    }
    row("create secret (service)", 200, t.elapsed());
    svc.create_identity(&admin, "app", IdentityKind::Application).unwrap();
    let grant = NewGrant {
        identity: "app".into(),
        actions: vec![Action::Read],
        path: "bench/**".into(),
        environment: None,
        expires_at: None,
    };
    svc.add_grant(&admin, grant).unwrap();
    let app_tok = svc.create_token(&admin, "app", None, "bench").unwrap();
    let app = svc.authenticate(&app_tok.token).unwrap();
    let t = Instant::now();
    for i in 0..2000 {
        svc.fetch_value(&app, &format!("bench/s{}", i % 200), None).unwrap();
    }
    row("fetch value (service, audited)", 2000, t.elapsed());
    let t = Instant::now();
    for i in 0..100 {
        let path = format!("bench/s{i}");
        let req = RotateRequest {
            value: NewValue {
                value: None,
                generate_length: Some(32),
            },
            reason: "bench".into(),
            ..Default::default()
        };
        svc.rotate(&admin, &path, req).unwrap();
        svc.fetch_value(&app, &path, None).unwrap();
        svc.complete_rotation(&admin, &path, false, "").unwrap();
    }
    row("rotation: rotate + adopt + complete", 100, t.elapsed());
    let t = Instant::now();
    svc.check_integrity().unwrap();
    row("integrity check (all versions + audit chain)", 1, t.elapsed());

    // ADR-012 costs. Every authorization change re-MACs all authorization rows: measure it with ~1,000 tokens.
    for _ in 0..800 {
        svc.create_token(&admin, "app", None, "bench").unwrap();
    }
    let t = Instant::now();
    for _ in 0..200 {
        svc.create_token(&admin, "app", None, "bench").unwrap();
    }
    row(
        "authorization change, sealed (create token; ~1,000 token rows)",
        200,
        t.elapsed(),
    );
    // A commit by another connection makes the next request re-verify the seal (rows + audit since the seal).
    let other = rusqlite::Connection::open(&db).unwrap();
    let mut verify = Duration::ZERO;
    for i in 0..50 {
        other
            .execute(
                "UPDATE secrets SET description = ?1 WHERE path = 'bench/s0'",
                [format!("{i}")],
            )
            .unwrap();
        let t = Instant::now();
        svc.authenticate(&app_tok.token).unwrap();
        verify += t.elapsed();
    }
    row(
        "authenticate after a foreign write (full seal re-verification)",
        50,
        verify,
    );
    let t = Instant::now();
    for _ in 0..2000 {
        svc.authenticate(&app_tok.token).unwrap();
    }
    row("authenticate, no foreign write (seal cached)", 2000, t.elapsed());
    drop(svc);

    // The real binary: startup to first healthy response, then concurrent fetches over HTTP.
    let key_file = dir.path().join("master.key");
    std::fs::write(&key_file, mk.encode().as_bytes()).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let server = format!("http://127.0.0.1:{port}");
    let t = Instant::now();
    let mut child = Command::new(&bin)
        .args(["server", "run", "--listen", &format!("127.0.0.1:{port}"), "--data-dir"])
        .arg(dir.path())
        .arg("--master-key-file")
        .arg(&key_file)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Probing a closed port costs ~1 s per refusal on Windows, so wait for the server's own log line instead.
    let mut log = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("listening") {
        line.clear();
        assert!(
            std::io::BufRead::read_line(&mut log, &mut line).unwrap() > 0,
            "server exited"
        );
    }
    let startup = t.elapsed();
    guardchange_client::Client::new(server.clone(), None, None)
        .unwrap()
        .get("/v1/health")
        .unwrap();
    row("server startup (open, verify audit head, bind)", 1, startup);
    std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));

    let threads = 4;
    let per = 500;
    let t = Instant::now();
    let latencies: Vec<Duration> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|w| {
                let (server, token) = (server.clone(), app_tok.token.to_string());
                s.spawn(move || {
                    let c = guardchange_client::Client::new(server, Some(token), None).unwrap();
                    (0..per)
                        .map(|i| {
                            let t = Instant::now();
                            c.value(&format!("bench/s{}", (w * per + i) % 200), None).unwrap();
                            t.elapsed()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    row(
        &format!("HTTP fetch, {threads} concurrent clients"),
        threads * per,
        t.elapsed(),
    );
    println!(
        "\nHTTP fetch latency: p50 {:.2?}, p99 {:.2?}, max {:.2?}",
        pct(latencies.clone(), 0.50),
        pct(latencies.clone(), 0.99),
        pct(latencies, 1.0)
    );
    let _ = child.kill();
    let _ = child.wait();
}
