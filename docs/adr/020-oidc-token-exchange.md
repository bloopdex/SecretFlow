# ADR-020: workload identity by OIDC token exchange

- Status: accepted (2026-12-28, for 1.5.0)

**Context.** Every workload authenticates with an `sft_` bearer token (ADR-005). A CI job or a deployment therefore
holds a long-lived GuardChange token as a CI secret, and that token is exactly the kind of credential GuardChange
exists to manage: it leaks with the CI configuration, it is shared across jobs, and rotating it is manual. Most CI
systems and orchestrators already give each job a short-lived, signed identity token: GitHub Actions
(`token.actions.githubusercontent.com`), GitLab CI (`CI_JOB_JWT_V2` / `id_tokens`), Kubernetes projected service
account tokens, and every OpenID Connect provider. Vault, OpenBao and the cloud secret managers accept them through
a JWT/OIDC auth method.

**Decision.** `POST /v1/auth/oidc` exchanges such a JWT for a short-lived `sft_` token of an existing identity. The
token is an ordinary token row (ADR-005, sealed by ADR-012), so grants, revocation, audit and every existing
authorization path apply unchanged.

- **Trust file.** The operator lists trusted issuers in a JSON file given to `server run --oidc-trust-file`
  (`GUARDCHANGE_OIDC_TRUST_FILE`), read once at startup; `server check-config` validates it. Unknown fields are an
  error, so a misspelt constraint cannot silently widen a rule. Without the file, the endpoint answers 404. Each
  issuer has:
  - `issuer`: compared exactly with the `iss` claim; `https://`, or `http://` only on a loopback host (tests).
  - `audience`: required; the `aud` claim must contain it.
  - `algorithms`: an allow-list from RS256/384/512, PS256/384/512, ES256/384 and EdDSA; default `["RS256", "ES256"]`.
    HMAC algorithms and `none` cannot be configured, so a public key can never be used as an HMAC secret.
  - keys: either `jwks` (a pinned JWK set, for air-gapped issuers and tests), `jwks_uri`, or neither, in which case
    the `jwks_uri` is discovered from `{issuer}/.well-known/openid-configuration`, whose `issuer` must match.
  - `rules`, tried in order; the first one whose `claims` all match exactly (a string, or a list of accepted strings)
    maps the token to its `identity` with its `ttl_seconds` (60 to 43,200; default 900). Every rule must constrain
    `sub`: a rule on audience alone would accept any repository's token on a shared issuer such as GitHub's.
    The request may name an `identity` to choose among rules that match.
- **Verification** uses the `jsonwebtoken` crate (MIT, maintained) on aws-lc-rs, the provider TLS already uses. In
  order: size (16 KiB), header, the issuer by its unverified `iss`, the algorithm against that issuer's list, the key
  by `kid` (a key's own `alg` and `use` must agree), then signature, `iss`, `aud`, `exp` and `nbf` with 60 s leeway.
  Then GuardChange's own rules: `sub` and `jti` are required strings, `exp` at most 24 h ahead (bounds how long a
  replay record is kept), `iat` not in the future.
- **Key cache.** Fetched keys are kept for an hour. A `kid` not in the cache triggers a refetch at most once a
  minute per issuer, so key rotation at the issuer works and a flood of unknown `kid`s cannot turn the server into a
  request amplifier. A failed refetch keeps the previous keys, for at most 24 h after they were fetched. Fetches have
  a 10 s timeout, no redirects and a 1 MiB limit, and run outside the service lock and the cache lock: while one is
  in flight, other requests answer from the cache or are refused at once. Keys are fetched once at startup, so the
  first exchanges after a restart do not depend on that race; a `kid` the issuer introduces is refused for the few
  seconds its first fetch takes.
- **Replay.** The JWT's `jti` (scoped by issuer, stored as a SHA-256 digest) is recorded in a new table
  `oidc_exchanges` (schema 8) in the same transaction that issues the token; a second exchange of the same JWT is
  refused with `oidc_replayed`. A record is kept until both the JWT (its `exp` plus the 60 s leeway the verifier allows) and the token it
  bought have expired.
- **Growth.** The same transaction deletes the token rows and records whose time has passed, after inserting the new
  token, so a deleted token id is never reused (`tokens.id` has no AUTOINCREMENT, and the newest row is never the
  one deleted). Only exchanged tokens are pruned; tokens created by `token create` keep their current semantics. At
  most 500 exchanged tokens per identity may be live at once; they do not count against the 50 self-issued tokens.
- **No admin tokens.** A rule cannot map to an identity holding a system `admin` grant: an admin token can issue
  tokens that never expire, for any identity, so the exchange would no longer be short-lived. An exchanged token
  whose identity gains `admin` later still issues tokens only for itself and never past its own expiry.
- **Audit.** A successful exchange is a `token.exchange` event by the mapped identity: token id, expiry, issuer,
  subject and rule; never the JWT. A refusal is audited with a fixed reason through the same per-minute limit as a
  failed token authentication (actor `anonymous`, or the mapped identity when the refusal comes after the mapping:
  replay, disabled or missing identity, admin identity, token cap). The client gets `401 unauthenticated` without
  the reason; only a replay is named (`oidc_replayed`). Server faults (a broken seal, storage errors) keep their own
  status. The audit detail carries the issuer, subject, rule and reason.
- **Clock.** The exchange re-checks `exp + leeway` on the service clock inside its transaction, so a JWT verified
  just before its limit cannot be exchanged after its replay record was pruned.
- **Client.** `guardchange token exchange` refuses to send a JWT over plain HTTP to a non-loopback server.

**Consequences.**
- Schema 8. A 1.4 binary refuses a database upgraded by 1.5 (as for every schema change); the upgrade is automatic
  and the upgrade CI job covers it from every published release.
- `oidc_exchanges` is not sealed: someone who can write the database file can delete a record and replay a JWT
  they have captured, until that JWT expires (minutes for GitHub). They gain only a token of the identity the JWT
  already maps to. Sealing it would change the sealed text format (ADR-016) for little gain; revisited if a sealed
  format change is needed for another reason.
- Exchanged tokens are recognised by their `oidc_exchanges` row, which is not sealed: a database writer can plant
  rows to have expired tokens described as `oidc: ...` pruned, to exempt tokens from the self-issued cap, or to fill
  an identity's exchange cap. Marking them in a sealed column would change the sealed token format; revisited with
  the next change to it.
- Trust-file changes need a restart. Anyone who can write the trust file can map any JWT to any identity, so it is
  root-owned configuration (deployment guide), like the unit file.
- Not built: claim globbing, claim-to-grant templating, SPIFFE, mTLS workload identity, token exchange for humans
  (OIDC login to the dashboard). Each needs evidence of demand first.

**Alternatives.**
- Writing JWT verification on aws-lc-rs directly: fewer dependencies, but JOSE parsing and algorithm handling is
  where JWT libraries have had their vulnerabilities; a maintained crate with an explicit allow-list is the safer
  default. `jsonwebtoken` adds `signature` and its own code; the crypto stays aws-lc-rs.
- Keeping replay records in memory: no schema change, but a restart inside a JWT's lifetime reopens replay.
- A new identity kind for workloads: unnecessary, since a rule maps to an existing identity and its grants.
