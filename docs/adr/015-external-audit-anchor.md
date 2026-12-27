# ADR-015: External audit anchor file

- Status: accepted (2026-12-28, for 1.3.0)

**Context.** The audit log is an HMAC chain (ADR-007) and the authorization state is sealed to it (ADR-012). Both
detect edits. Neither detects a **rollback**: a database file replaced by an older, internally consistent copy (an
old backup restored by mistake or on purpose, a snapshot of the volume, a storage administrator). The older file
carries a valid chain and a valid seal for its own past, so every check passes, and revoked tokens, removed grants or
retired secret versions come back. Until now the only defence was an operator exporting `audit verify` heads by hand
and comparing later.

**Decision.** An optional anchor file records the newest audit head (`seq`, `mac`) outside the database:

- `guardchange server anchor --anchor-file F` (server stopped or running) verifies the whole chain and writes the head
  to F. If F already exists, the database must extend it: the event at F's `seq` still has F's `mac`. Otherwise it
  refuses. A first anchor is recorded as `system.anchor_created`. `--reset --reason` accepts the current database
  anyway (after restoring a backup on purpose, or when F was lost or damaged), records `system.anchor_reset` with
  whatever F held and the reason, and anchors the new head.
- `guardchange server run --anchor-file F` (or `GUARDCHANGE_ANCHOR_FILE`) refuses to start when F is missing or the
  database does not extend it, verifying the whole chain once. While running it re-anchors every 10 seconds when the
  head moved, checking only the events since the last anchor, and once more at shutdown. If the database stops
  extending the anchor while it runs, the server logs `anchor_mismatch` and exits, as it would refuse to start.
- `server check --anchor-file F` reports the comparison; `server rotate-master-key --anchor-file F` checks F before
  re-chaining and writes the re-chained head after, because rotation changes every MAC.
- An anchor only moves forward: every writer refuses a log that does not verify and a head older than the one in F
  (except `--reset`). `rotate-master-key` checks F and re-chains on one connection, so a file swapped in between
  cannot be re-chained and anchored.
- The file is JSON (`format: guardchange-audit-anchor/v1`, `seq`, `mac`, `at`), written owner-only, atomically
  (temporary file in the same directory, fsync, rename). It holds no secret: the MAC is already printed by
  `audit verify`.

**What it protects, and what it does not.** The anchor is only as strong as its location. It detects a rollback by
anyone who can replace the database but not the anchor file. Because the server replaces the file by rename, it needs
write access to the anchor's directory and owns the file it writes: put it in a directory of its own, on a volume or
mount that whatever replaces or snapshots the database (backup tooling, storage administration, volume snapshots)
cannot write, or have a sidecar copy each new anchor to write-once storage. Someone with the
server's own account can rewrite both; that remains out of scope (threat model T1). A rollback to a state newer
than the last anchor write is not detected; the window is the 10-second interval, or zero after a clean shutdown.

**Alternatives.**

- *Signing the anchor.* The signing key would sit beside the MAC key in the server: it adds no protection against an
  attacker who can rewrite the file, and an old genuine anchor would still verify. Location, not cryptography, is
  what makes an anchor monotonic.
- *Anchoring on every write.* One more fsync per request, for a window of seconds. Not worth it at this scale; the
  interval is a constant that can be revisited with measurements.
- *A network anchor service or a transparency log.* Needs infrastructure GuardChange cannot assume. The file can be
  shipped to one by existing tools; `server anchor` can run on a timer.
- *Refusing when the anchor file sits in the data directory.* It still catches a restored database file alone (the
  common accident), so it is allowed and documented as weaker.

**Consequences.** Additive and optional: without `--anchor-file` nothing changes. Tests roll a database back behind
an anchor (an older copy, and one regrown past the anchor), edit events under and after the anchor, rewrite the
anchored event, truncate the log, remove or damage the anchor file, reset after a deliberate restore, refuse a
rotation of a rolled-back database, and rotate the master key with an anchor. An independent review before release
found no way to make the server accept a database behind its anchor; its findings on robustness (rotation on one
connection, forward-only writes, a stale temporary file, stopping on a mismatch at run time, the deployment advice)
were fixed before merge.
