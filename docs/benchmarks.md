# Benchmarks

## 1.10 revalidation (own connection loop, body-read middleware, canonical audit check)

Measured 2026-12-28 with `cargo run --release --example bench`, the 1.9.0 and 1.10.0 tags built in separate worktrees and
run back to back on the same machine (as below). Single runs: compare the columns, not with older tables.

| Measurement | 1.9.0 | 1.10.0 |
|---|---|---|
| fetch value (service, audited) | 987.88µs | 940.51µs |
| create secret (service) | 1.06ms | 995.67µs |
| rotation: rotate + adopt + complete | 3.67ms | 3.70ms |
| integrity check (all versions + audit chain) | 5.30ms | 5.54ms |
| authorization change, sealed (create token; ~1,000 token rows) | 2.27ms | 2.30ms |
| authenticate after a foreign write (full seal re-verification) | 1.82ms | 1.84ms |
| authenticate, no foreign write (seal cached) | 28.33µs | 27.95µs |
| server startup (open, verify audit head, bind) | 92.31ms | 101.98ms |
| HTTP fetch, 4 concurrent clients | 1.28ms | 1.07ms |
| HTTP fetch latency p50 / p99 / max | 5.25 / 7.58 / 12.15 ms | 4.26 / 5.54 / 7.86 ms |

- No regression from serving connections with hyper's timer and reading each body before the handler: HTTP fetches
  measured faster in this run, within what this noisy machine varies.
- The canonical-text check in audit verification (one re-serialization per event) is within noise for this log size.

## 1.3 revalidation (lifecycle state sealed, ADR-016)

Measured 2026-12-28, same machine and command, back to back: the 1.2 tree, then this change. Single runs; this
machine was noisier than for 1.1 (compare the two columns, not with the tables below).

| Measurement | Before (1.2) | After |
|---|---|---|
| fetch value (service, audited) | 1.00ms | 1.05ms |
| HTTP fetch, 4 concurrent clients | 1.07ms | 1.10ms |
| create secret (service) | 1.24ms | 1.36ms |
| rotation: rotate + adopt + complete | 3.23ms | 5.37ms |
| authorization change, sealed (create token; ~1,000 token rows) | 1.91ms | 2.36ms |
| authenticate after a foreign write (full seal re-verification) | 1.13ms | 1.44ms |
| authenticate, no foreign write (seal cached) | 17.8µs | 19.0µs |

- **Fetches are unchanged** within noise: a repeated fetch only refreshes a timestamp, which does not re-seal.
- **A rotation costs about 2 ms more**: its steps (rotate, the consumer's first fetch of the new version, complete)
  each re-seal, and the seal now also reads versions, consumers and rotations. It grows with the number of those
  rows; at rotation pace this is not a bottleneck.
- Seal re-verification after a foreign write reads more rows too (about 0.3 ms more here).

## 1.1 revalidation (sealed authorization state, Windows ACLs)

Measured 2026-12-27, same machine, method and command as below; single run. Durability settings are unchanged
(`synchronous=FULL`, every fetch audited).

| Measurement | Operations | Per operation | Throughput |
|---|---|---|---|
| seal 32-byte value | 20000 | 3.13µs | 319700/s |
| open 32-byte value | 20000 | 2.72µs | 367621/s |
| create secret (service) | 200 | 1.04ms | 961/s |
| fetch value (service, audited) | 2000 | 953.52µs | 1049/s |
| rotation: rotate + adopt + complete | 100 | 3.36ms | 298/s |
| integrity check (all versions + audit chain + seal) | 1 | 11.61ms | 86/s |
| authorization change, sealed (create token; ~1,000 token rows) | 200 | 1.52ms | 656/s |
| authenticate after a foreign write (full seal re-verification) | 50 | 851.21µs | 1175/s |
| authenticate, no foreign write (seal cached) | 2000 | 13.19µs | 75794/s |
| server startup (open, verify audit head and seal, bind) | 1 | 109.78ms | 9/s |
| HTTP fetch, 4 concurrent clients | 2000 | 996.91µs | 1003/s |

HTTP fetch latency (4 concurrent clients, loopback, plain HTTP): p50 3.85 ms, p99 6.38 ms, max 8.96 ms.

- **Requests did not get slower.** Fetch throughput and HTTP latency match 1.0 within run-to-run noise. While the
  server is the only writer, the seal costs one `PRAGMA data_version` per request.
- **An authorization change costs about 1.5 ms with ~1,000 tokens**: the MAC over every authorization row, plus one
  audit event, in the same fsync. It grows with the number of identities, grants, tokens and approvals.
- **A write by another connection** makes the next request re-verify the seal: under 1 ms here.
- **Startup on Windows went from about 40 ms to about 110 ms**, mostly the `icacls`/`whoami` subprocesses that make
  the data directory and database owner-only at every open (ADR-013): measured separately, one `icacls` run takes
  about 9 ms and `whoami` about 13 ms, and an open runs eight and one. This is per start, not per request. On Unix
  no subprocess runs.
- The integrity check now verifies the seal and the schema too (about 12 ms on this small database).

## 1.0.0

Measured 2026-12-27 with `cargo run --release --example bench -- target/release/guardchange.exe` (source:
crates/guardchange/examples/bench.rs). Machine: Windows 11, Intel Core i5-14400F, 16 GB RAM, rustc 1.99.1, release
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
  built on. Applications should fetch at startup and on rotation (`guardchange agent` polls every 60 s by default), not
  per request.
- **Writes serialize.** SQLite has one writer, so concurrent clients do not raise throughput beyond the fsync bound;
  they raise latency (p50 3.9 ms with 4 clients). See docs/limitations.md.
- **Startup** (open the database, verify the audit head with the master key, bind) takes about 40 ms.
- **A full rotation** (stage, promote, adopt, revoke the old version) takes about 3 ms of server time; real rotations
  are bounded by how fast consumers reload.
