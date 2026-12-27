# ADR-007: Tamper-evident audit log as an HMAC chain

- Status: accepted (2026-12-27)

**Context.** The audit log must detect modification by someone who can write the database.

**Decision.** Each event stores `mac = HMAC-SHA256(audit_key, prev_mac ‖ canonical_json(event))`. The audit key is derived
from the master key. `audit verify` recomputes the chain. Events never contain values, keys or tokens.

**Why.** A DB writer without the key cannot produce valid MACs, so edits, deletions in the middle and reordering are
detected. Writing the event in the same transaction as the operation means no operation without its event.

**Trade-offs.** Truncating the tail is undetectable without an external anchor; `audit verify --expect-seq N --expect-mac M`
and exporting the head are the mitigation (the MAC check, added in Phase 8, also catches a tail truncated and
regrown to the same length). Verification needs the master key.

**Alternatives.** Plain hash chain (a DB writer can re-chain); external append-only log/transparency service (extra
infrastructure); signatures with a separate key (planned when audit export to third parties is needed).

**Revisit when** audit events must be verifiable without the master key.
