# ADR-005: Opaque bearer tokens, stored as SHA-256 digests

- Status: accepted (2026-12-27)

**Context.** Users, applications and services need to authenticate to the API and CLI.

**Decision.** Tokens are `sft_` + 43 base64url characters (32 random bytes). The server stores SHA-256 of the token, the
identity, an optional expiry and a revoked flag. The CLI stores the token in a profile file readable only by the user.
The first admin token is printed once by `server init`.

**Why.** High-entropy tokens need no slow hash (OWASP: slow hashes are for low-entropy passwords); lookup by digest is
constant work; revocation is immediate (no self-contained JWTs to wait out).

**Trade-offs.** No password login or OIDC in 1.x; token distribution is the operator's job. Workload identity (OIDC
JWT exchange) is planned for 3.x.

**Alternatives.** JWT (revocation needs a deny list anyway); passwords + Argon2id (another secret to manage, phishing).

**Revisit when** OIDC/workload identity lands.
