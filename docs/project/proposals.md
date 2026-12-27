# Proposals for the deferred capabilities

Status: **proposals, not implemented.** Each one says what it would change, what compatibility it costs and how it
would be tested. None needs a major version. The roadmap used to say "2.x/3.x", but that was a guess about timing,
not a compatibility requirement. Every proposal below is additive, so it fits a 1.x minor release. A 2.0.0 would need
an ADR naming a surface in docs/compatibility.md that must break; none of these does.

## 1. Dynamic PostgreSQL credentials with leases

**Problem.** Static secrets rotate on a schedule. A dynamic credential is created per consumer on request, expires on
its own, and leaves nothing long-lived to leak.

**Design sketch.**

- A new secret kind `dynamic`. Its stored value is the admin connection (sealed like any value) and a role template,
  for example `CREATE ROLE {{name}} LOGIN PASSWORD {{password}} VALID UNTIL {{expiry}} IN ROLE app_read`.
- `POST /v1/secrets/{path}:lease` creates a role with a generated name and password and returns them once. It records
  a lease (id, consumer, expiry) and audits it.
- A sweep, like the adoption-deadline sweep, drops expired roles. `:revoke-lease` drops one early.
- Leases are consumers, so the registry shows who holds a live credential.
- The PostgreSQL client would be an optional cargo feature (`tokio-postgres` with rustls), so the default build does
  not grow.

**Compatibility.** Additive: new endpoints, a new secret kind, a new table (schema 7). Static secrets are unchanged.
The lease table joins the authorization seal (ADR-012) because leases grant access.

**Risks.**

- GuardChange then holds a credential that can create roles. Its compromise is worse than a single static secret's.
- Expiry depends on the sweep running. `VALID UNTIL` on the role is the backstop.
- Templates must be parameterized identifiers and literals, never string concatenation.

**Testing.**

- A PostgreSQL service container in CI (Linux only: GitHub's Windows and macOS runners have no service containers).
- Tests: a lease works, an expired lease is dropped, an early revoke works, and a failed drop is retried and audited.
- Template injection attempts must fail.

**Why it was deferred.** There was no database on the development machine to test against. Without a CI service
container it would ship untested, which the project rules forbid.

## 2. OIDC workload identity

**Problem.** CI jobs and Kubernetes pods still need a bearer token, which is itself a secret to distribute and
rotate. With OIDC they can prove who they are with a short-lived token their platform signs: GitHub Actions ID
tokens, Kubernetes service-account tokens.

**Design sketch.**

- An admin registers a trust: issuer URL, audience, and a claim rule. An example rule is
  `repository == "org/app" && ref == "refs/heads/main"`, mapped to a GuardChange identity.
- `POST /v1/auth/oidc` takes the platform token and does the following:
  - verifies the signature against the issuer's JWKS (fetched over TLS and cached), plus `iss`, `aud`, `exp`, `nbf`
    and the rule;
  - returns an ordinary GuardChange token for that identity, with a short TTL (at most the platform token's lifetime);
  - audits the issue with the matched claims.
- Implementation: a maintained JOSE crate (for example `jsonwebtoken`), no hand-written JWT parsing. Algorithms are
  limited to RS256 and ES256; `none` and HMAC are refused.

**Compatibility.** Additive: new endpoints, a trust table (sealed with the authorization state), and new CLI commands
(`trust add|list|remove`, `login --oidc`). Bearer tokens keep working.

**Risks.**

- A rule that is too broad (say, any repository) gives access to anyone on the platform. The rule must name the
  repository or namespace, and the CLI should refuse an empty rule.
- JWKS fetching makes the server depend on the issuer being reachable. Use the cache with a bounded age, and fail
  closed when there is no valid key.

**Testing.**

- A local test issuer (a generated key pair serving a JWKS from the test).
- Negative tests: expired, wrong audience, wrong issuer, `alg: none`, key confusion, a claim mismatch, a replayed
  token after expiry.
- One real GitHub Actions job that logs in with its ID token.

## 3. Signed grants and identities

**Problem as originally stated.** "Grants and identities carry no MAC." ADR-012 has since solved what this item was
for, without signatures. One HMAC over the whole authorization state is bound to the audit chain, and it detects
plants, edits, deletions and rollbacks short of a whole-tail truncation.

**Recommendation: do not implement signatures for this.** ADR-012's alternatives section explains why:

- the signing key would live where the MAC key lives, in the server, derived from the master key, so it protects
  nothing more;
- a signature on a row does not stop rollback or deletion. The chain binding is what does.

Signatures would help only if a party other than the server verified authorization records offline, for example an
auditor checking an exported policy. That use case does not exist yet.

**What would help instead.** The remaining gap is whole-database rollback combined with audit-tail truncation. The
fix is an external monotonic anchor, not a signature. Options:

- `guardchange audit anchor --push <url|file>`, run on a timer, writes the head to a store the database writer cannot
  rewrite;
- the server refuses to start when the database is behind the last pushed anchor.

Compatibility is additive: a new command and an optional server flag `--anchor-file`. Test it by rolling a database
back behind a pushed anchor and checking that the server refuses.

## Order, if approved

1. The external anchor (smallest; closes the last ADR-012 gap).
2. OIDC workload identity (removes the bootstrap secret for CI, testable without infrastructure).
3. Dynamic PostgreSQL credentials (needs the CI service container first).

Each would ship as a 1.x minor release with its own ADR.
