# ADR-016: Seal the lifecycle state with the authorization state

- Status: accepted (2026-12-28, for 1.3.0)

**Context.** ADR-012 sealed the rows that decide *who* may act. The rows that decide *what* is served and *when* an
old version may be revoked stayed plain: version states, the consumer registry with its adoption evidence, rotations,
and a secret's state. A writer of the database file without the master key could therefore:

- fake adoption evidence (`last_fetched_version`, `last_acked_version`) so a rotation completes and revokes a
  version a consumer still uses: the product's central promise, revocation gated on adoption, defeated silently;
- remove a consumer from the registry, with the same effect;
- mark a revoked version current or previous again, so a credential retired because it leaked is served again;
- move a rotation to another state, or change a secret's state or owner.

Values stay AEAD-protected throughout, so this is about integrity and availability, not confidentiality. But these
are quiet edits that make operators take the wrong decision, not the obvious corruption that ADR-012 left out of
scope.

**Decision.** The seal of ADR-012 covers these rows too, with the same key, binding to the audit chain, checks and
fail-closed behaviour. Version line `secretflow/authz/v2`; added rows:

- secrets: state, owner and maximum age, besides environment and protection;
- versions: path, number, state and key id;
- consumers: path, identity, explicit registration, last fetched and last acknowledged version;
- rotations: every column except `updated_at`.

Not sealed: timestamps, descriptions, and the version columns stored after the encrypted value (creator, creation
time, expiry). Reading those would walk the value's overflow pages on every seal, and the value itself is bound to
its path and version by AEAD. None of these decides what is served or when a version is revoked, but they feed
posture warnings (stale or expiring versions, inactive consumers, stuck rotations): a file writer can silence those.

Re-sealing stays proportional to changes that matter. Lifecycle rows change at rotation pace. Every fetch updates
its consumer row's timestamp, so the consumer trigger fires only when a sealed column changes: a consumer's first
fetch or acknowledgement of a new version re-seals once, repeated fetches never do.

**Upgrade.** Schema 7 changes no table. On the first open, a database whose schema-6 seal verifies over the ADR-012
rows is re-sealed over all rows (`authz.sealed` with `lifecycle: true`), inside the migration transaction. The
lifecycle rows are taken as they are at that moment, as ADR-012 took the authorization rows of a 1.0 database. A
database whose schema-6 seal does not verify is not re-sealed: it stays broken for `server check` to report, and the
operator restores a backup or re-seals after review. Older binaries refuse schema 7 (`schema_too_new`); going back
is restoring the pre-upgrade backup. The open that migrates holds the write lock from the start (IMMEDIATE), so two
processes opening an old database cannot both start the upgrade.

The upgrade path must not become a way to seal edited rows. A file writer could truncate the log back to the last
schema-6 seal, set `user_version` to 6, put the ADR-012 rows back as that seal covered them, and edit lifecycle rows
at will; the next open would extend the seal over them. Two answers:

- A database created by 1.3 or later says so in its first event (`system.init` with `lifecycle_sealed`), which a
  file writer cannot change without breaking the chain from its start. Such a database is never extended.
- A database upgraded from 1.2 keeps that old seal event in its log. Reaching it needs the whole tail after it
  truncated, the case ADR-012 already leaves to the audit anchor: create one (ADR-015) right after upgrading.

**Alternatives.**

- *Leave it documented as a limitation* (the 1.1 position). Rejected: faked adoption evidence turns the product's own
  safety mechanism into the means of an outage, and the seal machinery already exists.
- *A separate seal for lifecycle rows.* Two seals bound to one chain add states (one valid, one not) without adding
  protection.
- *Seal the consumer timestamps too.* One re-seal per fetch: an extra audit event and a full recomputation on the
  hottest path, for data that drives no automated decision.

**Consequences.** Every change to a lifecycle row by GuardChange appends an `authz.sealed` event (one per operation,
as for authorization changes). Tests: each lifecycle edit by a file writer fails closed and is undone cleanly; a
repeated fetch does not re-seal; each sealed table's own change re-seals; a fresh open after a whole lifecycle finds
the seal intact; a schema-6 seal is extended only when intact and only for a database created before 1.3; a
rewritten `user_version` alone changes nothing; the published 1.0, 1.1 and 1.2 binaries upgrade in CI. Measured
cost: fetches unchanged, about 2 ms more per rotation (docs/benchmarks.md).

**Review.** An independent review before merge found no critical or high issue. Its medium finding (the upgrade path
re-triggered by a truncation, to seal edited lifecycle rows) is answered above with the birth marker and the anchor;
its low findings (wording of the re-seal guidance, posture timestamps, the deferred upgrade transaction, test
coverage of more columns, inserts, upserts and timestamps) were fixed before merge.
