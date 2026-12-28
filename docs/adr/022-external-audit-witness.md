# ADR-022: An external audit witness in S3-compatible object storage

- Status: accepted (2026-12-28, for 1.7.0)

**Context.** The anchor file (ADR-015) detects a database rolled back to an older copy, but only if whoever replaces
the database cannot also replace the file. On one host, root, the service account or a storage snapshot usually
reaches both. ADR-015 left "copy each anchor to write-once storage" to a sidecar. The threat model calls this the
residual of T22: a host compromise can roll back the database and the anchor together, so revoked tokens, removed
grants and retired versions come back without a trace.

A witness keeps the rollback guarantee under host compromise only if it refuses to go backwards *by itself*. It must
not depend on the honesty of the process that writes to it.

**Options.**
- *An HTTP witness service* that accepts only increasing heads. It would be a second program to build, secure, run
  and keep available, which is a new product.
- *A signed checkpoint pushed elsewhere* (a git repository, a transparency log). It needs a separate signing key the
  host does not hold, or the host can sign a rollback. The key-management problem moves rather than shrinks.
- *S3-compatible object storage*, with a credential that can create and read objects but not delete them. Operators
  already run it (AWS S3, Ceph, SeaweedFS, Garage, Backblaze, Cloudflare R2). The storage enforces the "no delete"
  rule, so the witness logic stays in GuardChange and is small. It can be tested for real in CI against a local
  S3-compatible server.

**Decision.** Object storage, as an alternative to the anchor file: `server run`, `anchor`, `check`,
`check-config` and `rotate-master-key` take `--witness-file FILE` (`GUARDCHANGE_WITNESS_FILE`) instead of `--anchor-file`.
- **Config file**, JSON, unknown fields refused: `endpoint`, `region`, `bucket`, `prefix`, `path_style`,
  `access_key_id`, `secret_access_key`. `https://` is required except on loopback. Keep the file owner-only;
  `check-config` warns otherwise. The secret is never logged.
- **One object per anchor**, never overwritten. The name is `<prefix><seq, 20 digits>-<unix ms, 20 digits>`, so names
  sort by audit sequence, then by time. The body is the ADR-015 anchor JSON. Writes use `If-None-Match: *`.
- **The newest entry counts**: the last name in sort order. Its `seq` must match its name, and the database must hold
  that event with that MAC, as for the file. The newest entry is found with two short listings, not a full scan:
  - one listing starts after the database's head: any entry there means the witness has seen a newer head, so the
    database was rolled back;
  - one listing works backwards in doubling steps from the head to the newest entry at or below it.
- **Required storage setup**, documented and tested in CI: the server's credential may `PutObject`, `GetObject` and
  `ListBucket` on the prefix, and **not** `DeleteObject`. With that, someone holding the server's credential (a
  compromised host) can:
  - add entries, which can only make the server refuse its own database: a denial of service, visible as a refusal;
  - not remove the newest entry, so cannot make an older database look current.

  Versioning with object lock (compliance mode) is optional hardening against the bucket's own administrators.
- **A deliberate restore** (`server anchor --reset --reason ...`) succeeds when no entry is newer than the restored
  head. Otherwise it refuses and names the entries a *bucket administrator* must move or delete. The server's
  credential cannot do that by design, so a reset after a rollback takes a second authority. The refusal
  comes before the reset is audited, so a refused reset leaves no `system.anchor_reset` event. A write that fails
  after that (the witness went away in between) leaves the event without a new entry; running the reset again records
  a second one.
- **Entry names are parsed strictly** (exactly 20 digits, `-`, 20 digits). Any other object under the prefix is
  ignored. A shorter name such as `5-x` sorts after every real entry. Accepting it would let whoever can add objects
  choose the entry the database is checked against (found in review of the first implementation).
- **Unavailability.**
  - *At startup:* the server fails closed. It refuses to start when it cannot read the witness, as with a missing
    anchor file.
  - *While running:* a failed write is logged with `code=witness_unavailable` and counted in
    `guardchange_witness_failures_total`, and the server keeps serving. The next successful write catches up to the
    current head. A rollback inside an outage is not detected: the window is the outage, instead of 10 seconds.
  - *Network time:* the write happens outside the service lock, with a 10 s timeout per request (a listing, then the write), so a slow witness never delays
    requests.
- **Loss of the witness.** An empty prefix behaves like a missing anchor file: refused at startup, created by
  `server anchor`. Only a bucket administrator can empty it, and `--reset` documents the event in the audit log.
- **Dependency.** `rusty-s3` (sans-I/O request signing and response parsing; no async runtime), over the existing
  `ureq` client, using its `aws-lc-rs` signing. It is BSD-2-Clause, added to the cargo-deny allow-list. It saves
  re-implementing SigV4.

**Limit: root on the host.** The configuration file names the witness. Root can point it at an empty prefix, or run
the server without it, and re-anchor a rolled-back database. Nothing on the host can prevent that. The witness still
keeps the newer entries, so the rollback is provable from outside. Operations documents an off-host check:
`audit verify --expect-seq --expect-mac` against the newest entry. The file is root-owned and only group-readable by
the service, so the service account alone cannot do this. (Found in the pre-release review; the first draft
overclaimed.)

**Alternatives rejected.**
- *Both a file and a witness.* The witness is strictly stronger. Keeping both doubles the states to explain for no
  gain.
- *Overwriting one object.* With versioning the old versions survive, but finding "the newest head" would mean
  reading every version. Under host compromise, a delete marker hides an object unless deletes are denied anyway.
- *Fail closed while running.* A witness outage would take the secrets service down with it. The outage window is
  explicit, logged and measured instead.

**Consequences.**
- A host compromise can no longer roll the database back unnoticed, provided the bucket policy denies deletes to the
  server's credential. The threat model records the residuals: rollback during a witness outage, and denial of
  service by adding entries.
- The CI job `witness` runs SeaweedFS (pinned by digest) with a bucket policy that denies the server's user deletes.
  MinIO was the first choice, but it stopped publishing images and binaries in 2026. SeaweedFS honours
  `If-None-Match: *`, and its bucket policy denies that user single and multi-object deletes and policy changes
  (checked by hand before adopting it). The job covers:
  - the first anchor;
  - restarts;
  - a rollback of the database refused even when the server's credential is used to attempt the cover-up;
  - `--reset` refused until an administrator removes newer entries;
  - startup refused while the witness is down;
  - a running server whose writes are denied: it keeps serving, logs and counts the failure, and catches up afterwards;
  - master-key rotation adding the re-chained head.
- `guardchange-rotate-credential` (ADR-021) finds `GUARDCHANGE_WITNESS_FILE` as it finds the anchor file. Its
  witness path is not exercised by the systemd job.
