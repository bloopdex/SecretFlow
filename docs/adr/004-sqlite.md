# ADR-004: SQLite as the single store

- Status: accepted (2026-12-27)

**Context.** One node, local-first, simple backup, transactional consistency between an operation, its audit event and
the consumer registry.

**Decision.** SQLite via `rusqlite` (bundled), WAL mode, foreign keys on, numbered migrations in `PRAGMA user_version`;
partial unique indexes enforce "one current version" and "one open rotation" per secret.

**Why.** Zero-ops, a consistent online backup API, and the database enforces the critical invariants.

**Trade-offs.** One writer at a time; no HA. Fine for the target (a team's secrets, thousands of fetches/minute).

**Alternatives.** PostgreSQL (HA and concurrency, but an extra service to run — reconsider for 3.x scale-out);
an embedded KV store (no SQL constraints, hand-rolled indexes).

**Revisit when** measured write contention or an HA requirement appears.
