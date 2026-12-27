# ADR-005: Opaque bearer tokens, stored as SHA-256 digests

- Status: accepted (2026-12-27)

**Context.** Users, applications and services need to authenticate to the API and CLI.

**Decision.** Tokens are `sft_` + 43 base64url characters (32 random bytes). The server stores SHA-256 of the token, the
identity, an optional expiry and a revoked flag. The CLI stores the token in a profile file readable only by the user.
The first admin token is printed once by `server init`.

*Amended (schema 5, Phase 8 review):* each token row also stores an HMAC-SHA256, under a key derived from the master
key, over its id, identity, digest, expiry and revoked flag. Without it, anyone able to write the database file could
insert the digest of a token of their choosing. Rows that fail are refused and listed by `server check`; existing
tokens are sealed once on upgrade, keyed on audit events rather than the migration so an interrupted upgrade still
seals (`system.tokens_sealed`, or `tokens_sealed` in the `system.init` of a new database), and only over an intact
audit chain, so a writer cannot delete the marker to get a planted row sealed; the key is checked before migrating, and
`server rotate-master-key` re-seals them. `server issue-token` issues a token offline with the master key, for a lost
admin token.

**Why.** High-entropy tokens need no slow hash (OWASP: slow hashes are for low-entropy passwords); lookup by digest is
constant work; revocation is immediate (no self-contained JWTs to wait out).

**Trade-offs.** The digest stays unkeyed so master-key rotation can re-seal rows; the MAC, not the digest, is what a
database writer cannot forge. A writer can still roll a single row back to an older sealed copy (for example
un-revoke by restoring the pre-revocation row); grants and identities are not MACed. No password login or OIDC in 1.x; token distribution is the operator's job. Workload identity (OIDC
JWT exchange) is planned for 3.x.

**Alternatives.** JWT (revocation needs a deny list anyway); passwords + Argon2id (another secret to manage, phishing).

**Revisit when** OIDC/workload identity lands.
