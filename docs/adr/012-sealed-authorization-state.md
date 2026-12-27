# ADR-012: Seal the authorization state with one keyed MAC bound to the audit chain

- Status: accepted (2026-12-27, for 1.1.0); amended the same day after an independent review (see *Review
  amendments*)

**Context.** Values are encrypted under keys derived from the master key, so reading the database file reveals no
secret. Writing to it was another matter. Up to 1.0.0 only token rows carried a MAC (ADR-005). Grants, identities,
approvals and the protected flag were plain rows. So anyone who could write the file, without the master key, could
do the following, and the server, which holds the key, would decrypt for them:

- add an `admin` grant for an identity whose token they hold;
- re-enable an identity or clear a secret's protection;
- plant a pending approval;
- put back an older sealed copy of a token row, which undoes a revocation.

Who can write the file without the key: another local account where file permissions are loose (all of Windows
before 1.1, see ADR-013), a backup or sync agent, a shared volume, or a stolen-then-returned disk. Threat-model
invariant 5 (keys separate from data) promised more than this.

**Threat model of this decision.** The attacker can read and write the database file, and may hold some valid token.
They have neither the master key nor control of the server process. Out of scope: an attacker with the master key, or
one who controls the process or its memory (they hold every secret anyway). Also out of scope: denial of service by
corrupting or deleting the file, which no file format prevents.

**Decision.**

1. One HMAC-SHA256 covers the whole authorization state. The key is HKDF-derived from the master key with the info
   string `secretflow/authz/v1`, separate from the KEK, audit and token keys. The input is a canonical text: a
   version line, the audit sequence number of the seal, then one JSON array per row. The rows are identities (name,
   kind, disabled), grants, tokens (id, identity, digest, expiry, revoked, issuing token), approvals (every column),
   and each secret's path, environment and protected flag, in primary-key order. The environment is sealed because
   environment-scoped grants depend on it. This is standard HMAC over an unambiguous encoding: no new primitive.
2. The seal is bound to the audit chain. Each seal appends an `authz.sealed` event whose detail carries the MAC. The
   single-row table `authz_seal` (schema 6) points at that event's sequence number. A seal is valid only if all of
   these hold:
   - the database schema (tables, columns, indexes, triggers, views) is exactly what migrating an empty database
     produces;
   - the MAC matches the current rows;
   - the event at that sequence number is `authz.sealed` with the same MAC;
   - the chain verifies from that event to the head (`audit::verify_from`);
   - no newer `authz.sealed` event exists.

   Putting back an older copy of the rows with the seal that covered them therefore needs every later seal event
   removed. Removing them from the middle breaks the chain. Truncating the whole tail is the remaining case, and an
   exported audit anchor detects it (ADR-007).
3. Every change is sealed, whichever code made it. Connection-local `TEMP` triggers mark any insert, update or delete
   on the sealed tables. The commit helper re-seals inside the same transaction when the mark is set. Another
   connection does not have these triggers, so its edits stay unsealed. Each write transaction starts by checking the
   seal, so the server never seals over state it has not verified.
4. Checks are cheap enough to make every time. `PRAGMA data_version` changes only when another connection commits.
   The server re-verifies the seal at authentication and at the start of every write, but only when that number has
   changed. In normal operation the server is the only writer, and the cost is one pragma per request. Authentication
   reads the token, the seal and the grants in one read snapshot.
5. When the seal fails, the server fails closed:
   - requests get `authz_tampered`;
   - `server run` refuses to start;
   - `server check` names the problem;
   - nothing is written, so nothing is sealed over the change.

   An operator recovers by restoring a backup (backups are consistent copies with their seal), or by reviewing the
   rows and running `guardchange server reseal --reason …`. The re-seal is audited with the reason and the problem it
   replaced. Token rows keep their own MAC (ADR-005), so a re-seal never makes a planted or edited token work. Such
   tokens are replaced with `server issue-token`.
6. Upgrade. A database is sealed once, at the open that migrates it from schema ≤ 5, in the same transaction as the
   migration. All of these must hold first:
   - the master key matches the newest audit event and the whole chain verifies;
   - event 1 is `system.init` without `authz_sealed: true` (1.1 writes that marker at `init`);
   - the chain has no `authz.sealed` event.

   A database that was sealed and lost its seal is not an upgrade: it opens, reports the problem and refuses
   requests. One rolled back to schema ≤ 5 is refused at open.
7. Planted schema objects. A file writer could add a trigger that writes on the server's behalf inside a sealed
   transaction, a view, or an index that changes query plans. The schema check in point 2 refuses these before
   any write, and the connection sets `PRAGMA trusted_schema = OFF`. `server reseal` refuses while the schema
   differs: restore a backup instead.

**Consequences.**

- A database-file writer without the key cannot grant, re-enable, unprotect, approve or un-revoke. A rollback
  survives only a truncation of the audit tail, which an exported anchor catches. Monitoring that exports anchors
  makes this complete.
- Rows sealed at upgrade are trusted as they were at that moment. A grant planted before upgrading to 1.1 is sealed
  with the rest. The `initial: true` event marks that point.
- Each authorization change costs one extra audit event and a MAC over all authorization rows. That is proportional
  to their count, and small next to the fsync of the commit. Verifying after a foreign write costs one pass over the
  rows plus the audit events since the last seal.
- Not covered: secret lifecycle state (versions' states, rotations, consumers). An edit there can, for example,
  revoke early or un-revoke a version. Values themselves stay AEAD-protected and bound to their path and version.
  This is recorded in docs/limitations.md.
- Schema 6. 1.0.x binaries refuse schema 6 (`schema_too_new`). Downgrading means restoring a pre-upgrade backup.
- A database initialized by 1.0 keeps one residual path: rewriting the whole file back to its pre-upgrade form
  (schema 5, the audit tail truncated to before the initial seal) is sealed again as an upgrade. That is a
  whole-tail truncation, and an exported anchor detects it as before. Databases initialized by 1.1 cannot take
  this path.

**Review amendments (2026-12-27).** An independent review of the first implementation found:

- (critical) a sealed database could be made to look like a 1.0 database and be sealed afresh;
- (critical) planted triggers ran inside sealed transactions;
- (high) the secret environment was unsealed, although grants depend on it;
- (low) tokens a token issued for its own identity survived its revocation;
- (low) self-issued tokens and pending approvals were unbounded.

Points 1, 2, 6 and 7 above carry the fixes. Revoking a token now revokes the tokens it issued for its own identity
(the issuing token is a sealed column). A non-admin identity can hold at most 50 live self-issued tokens, and an
identity at most 20 unexpired pending approvals. Each fix has a regression test in
`crates/guardchange-core/tests/service.rs`.

**Alternatives considered.**

- *A MAC on each row (as for tokens).* Detects edits and plants, but not an older copy of a row put back, or a
  deleted grant or approval restored. Kept for tokens as a second layer, not as the answer.
- *Signatures (Ed25519) on grants.* Sounds stronger but changes nothing here. The signing key would live where the
  MAC key lives (derived from the master key, in the server), and a signature does not stop rollback or deletion
  either.
- *Authorization data in a separate file or an external store.* Moves the problem: that file needs the same
  protection, and an external store adds infrastructure GuardChange deliberately does not require.
- *Re-verify on every request without `data_version`.* Correct, but proportional to the number of rows on every
  request, for no gain while the server is the only writer.
- *A monotonic counter outside the database (TPM, external service).* The only full answer to whole-database
  rollback. It needs infrastructure GuardChange cannot assume, so the audit anchor plays that role for now.
