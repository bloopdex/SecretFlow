# Product and domain design (Phase 1)

One canonical model, shared by the store, the policy engine, the rotation engine, the API, the CLI and the audit log.
The code is the definition: `crates/guardchange-core/src/model.rs`.

## Entities

| Entity | Key fields | Notes |
|---|---|---|
| **Secret** | `path` (e.g. `database/production`), `environment`, `description`, `owner`, `state` (`active`/`revoked`), `max_age_days`, created/updated | Path segments: `[a-z0-9_.-]+`, 1–8 segments, ≤ 200 chars. The path is the identity; there is no rename (a rename would break every consumer). |
| **Version** | `secret`, `number` (1, 2, …), `state`, `created_by`, `created_at`, `expires_at`, sealed value | Value never leaves the store except through the `:value` operation. |
| **Identity** | `name`, `kind` (`user`/`application`/`service`), `disabled` | Users, applications and services share one model; `kind` drives presentation, not authorization. |
| **Token** | `id`, `identity`, SHA-256 digest, `expires_at`, `revoked` | The token itself is shown once, at creation. |
| **Grant** | `identity`, `actions`, `path` pattern, `environment` (optional), `expires_at` (optional) | The only way to get access. Deny by default. |
| **Consumer** | `identity` × `secret`, `registered` (explicit/observed), `last_fetched_version/at`, `last_acked_version/at` | The consumer registry. |
| **Rotation** | `id`, `secret`, `from_version`, `to_version`, `state`, `idempotency_key`, `reason`, timestamps | One open rotation per secret. |
| **AuditEvent** | `seq`, `at`, `actor`, `action`, `target`, `outcome`, `detail`, `prev`, `mac` | Never contains values, keys or tokens. |

## Version states

```
staged ──promote──▶ current ──(next promote)──▶ previous ──revoke──▶ revoked
   └──────────────cancel───────────────────────────────────────────▶ revoked
```

- Exactly one `current` per active secret. `previous` versions stay fetchable by explicit number (the overlap window).
- Fetching a `revoked` version fails (`410 version_revoked`) and is audited: this is the signal that a consumer still
  uses an old credential.

## Rotation state machine

```
         rotate                promote             all consumers adopted         revoke old
(none) ─────────▶ staged ─────────────▶ adopting ───────────────────────▶ adopted ─────────▶ completed
                    │                      │                                  │
                    └──── cancel ──────────┴────────── cancel ────────────────┘──▶ cancelled
   revoke old --force <reason> from adopting ──▶ completed (forced; audited with the pending consumers)
```

- `staged`: new version N+1 exists, not served as current (a provider could verify it here).
- `adopting`: N+1 is current, N is previous. Consumers move by fetching.
- `adopted` is **derived**: every registered consumer has evidence for N+1 (`fetched` or `acknowledged`).
- Revoking N is refused while the rotation is `adopting`, unless forced with a reason.
- `cancel` revokes N+1 and restores N as current (only before N was revoked).
- Every step is idempotent: repeating it in the state it leads to is a no-op; repeating `rotate` with the same
  idempotency key returns the same rotation. A second concurrent `rotate` is refused (`409 rotation_in_progress`).

## Adoption evidence

| Evidence | Meaning | Does not mean |
|---|---|---|
| `fetched` | the server returned version N+1 to this identity | the process reloaded it |
| `acknowledged` | the consumer said it loaded N+1 | it stopped using N |
| `none` | registered, no evidence for N+1 | — |

## Policy model

`authorize(identity, action, secret) → Decision { allowed, reason, grant }` — one function, used by every operation.

- Actions: `read` (fetch value), `list` (metadata), `write` (create, new version), `rotate`, `revoke`, `admin`
  (identities, grants, all secrets), `audit` (read and verify the audit log).
- A grant matches when: not expired, action included, path pattern matches (`database/production` exact,
  `database/*` one segment, `database/**` any depth), and environment matches if set.
- `admin` implies every action. Disabled identities and expired/revoked tokens authenticate nothing.
- Decisions are explainable: `guardchange access inspect <identity>` lists grants and the decision for a path.

## API contract (v1)

Secret operations are addressed `/v1/secrets/<path>` and custom verbs `/v1/secrets/<path>:<verb>` (`:` cannot appear in a
path, so there is no ambiguity). See `docs/api.md`.

## Error model

Every error is `{"error": {"code": "<snake_case>", "message": "<text>"}}` with a stable code and an HTTP status. Messages
never contain values, tokens or keys; unknown secrets and forbidden secrets return the same `404 not_found` to
identities without `list` on that path (no existence oracle).

CLI exit codes: `0` ok · `1` operation failed · `2` usage error · `3` authentication/authorization · `4` not found ·
`5` conflict (rotation in progress, adoption incomplete) · `6` server unreachable.

## Non-functional requirements

- No plaintext value written to disk, logs, audit, errors or metadata responses (tested).
- A single binary; a single SQLite file plus a separate master-key file.
- Startup < 100 ms, p99 secret fetch on loopback < 5 ms at 10k secrets (to be measured, Phase 9).
