# Changelog

All notable changes are recorded here. The project follows [Semantic Versioning](https://semver.org/); before 1.0.0
there is no compatibility promise.

## Unreleased

### Added

- Phase 0–2 records: research and feasibility (`docs/research/phase-0-research.md`), product and domain design
  (`docs/design.md`), architecture (`docs/architecture.md`), threat model, ADR-001 to ADR-008.
- Core: canonical model; envelope encryption (XChaCha20-Poly1305, HKDF-SHA256, per-version data keys, external master
  key); deny-by-default policy engine with explainable decisions; rotation state machine with adoption-gated
  revocation; consumer registry (fetch and acknowledgement evidence); HMAC-chained audit log; SQLite store with
  migrations and invariant-enforcing indexes.
- HTTP API v1 (`docs/api.md`) and the `secretflow` CLI (`docs/cli.md`): secrets, versions, rotation, consumers,
  identities, tokens, grants, access inspection, audit list/verify, environment injection (`run`), file delivery
  (`render`), offline policy validation, shell completions, profiles, JSON output, documented exit codes.
- Operations: `server init`, `server run`, `server backup`, `server check` (opens every version, verifies the audit chain).
- CI: fmt, clippy, tests on Linux/Windows/macOS, cargo-deny, gitleaks, CodeQL; tag-driven release workflow.
