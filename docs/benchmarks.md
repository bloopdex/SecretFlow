# Benchmarks

Measured 2026-12-27 with `cargo run --release --example bench -- target/release/secretflow.exe` (source:
crates/secretflow/examples/bench.rs). Machine: Windows 11, Intel Core i5-14400F, 16 GB RAM, rustc 1.99.1, release
build, data on a local disk (the storage medium of that volume was not isolated). Single run; treat the numbers as
orders of magnitude, and rerun the example on your own hardware.

| Measurement | Operations | Per operation | Throughput |
|---|---|---|---|
| seal 32-byte value | 20000 | 2.88µs | 346988/s |
| open 32-byte value | 20000 | 2.51µs | 397688/s |
| create secret (service) | 200 | 947.25µs | 1056/s |
| fetch value (service, audited) | 2000 | 965.77µs | 1035/s |
| rotation: rotate + adopt + complete | 100 | 2.85ms | 351/s |
| integrity check (all versions + audit chain) | 1 | 3.91ms | 256/s |
| server startup (open, verify audit head, bind) | 1 | 41.36ms | 24/s |
| HTTP fetch, 4 concurrent clients | 2000 | 1.03ms | 967/s |

HTTP fetch latency (4 concurrent clients, loopback, plain HTTP): p50 3.87 ms, p99 8.29 ms, max 9.68 ms.

## Reading the numbers

- **Encryption is not the cost.** Sealing or opening a value takes about 3 µs: a fresh data key and two
  XChaCha20-Poly1305 operations.
- **Every fetch is a durable write.** Reading a value appends an audit event and updates the consumer registry in one
  transaction with `synchronous=FULL`, so throughput is bound by fsync latency (about 1,000 fetches/s here). This is
  deliberate: an unaudited read, or adoption evidence lost in a crash, would weaken the two guarantees the product is
  built on. Applications should fetch at startup and on rotation (`secretflow agent` polls every 60 s by default), not
  per request.
- **Writes serialize.** SQLite has one writer, so concurrent clients do not raise throughput beyond the fsync bound;
  they raise latency (p50 3.9 ms with 4 clients). See docs/limitations.md.
- **Startup** (open the database, verify the audit head with the master key, bind) takes about 40 ms.
- **A full rotation** (stage, promote, adopt, revoke the old version) takes about 3 ms of server time; real rotations
  are bounded by how fast consumers reload.
