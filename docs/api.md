# HTTP API v1

Base URL: `http://127.0.0.1:8200` by default; `https://` when the server runs with `--tls-cert/--tls-key`. All bodies are JSON. Every request except `/v1/health`, `/v1/ready` and `/v1/auth/oidc` needs
`Authorization: Bearer <token>`. Every response carries `Cache-Control: no-store`. Request bodies are limited to 128 KiB;
values to 64 KiB.

Errors: `{"error": {"code": "<code>", "message": "<text>"}}`.

| Status | Codes |
|---|---|
| 400 | `invalid_request` |
| 401 | `unauthenticated` |
| 403 | `forbidden` (you may see the secret but not do this) |
| 404 | `not_found` (also returned when you may not see the secret at all) |
| 409 | `secret_exists`, `rotation_in_progress`, `adoption_incomplete`, `not_promoted`, `rotation_state`, `version_current`, `version_state`, `identity_exists`, `self_lockout`, `busy`, `too_many_tokens` (50 live self-issued tokens, or 500 live exchanged tokens per identity), `too_many_approvals` (20 pending requests) |
| 410 | `secret_revoked`, `version_revoked` |
| 500 | `integrity_error`, `authz_tampered` (the authorization seal does not verify: docs/operations.md), `wrong_master_key`, `internal_error` |

Secret paths appear in URLs as-is (`database/production`). Operations on a secret are custom verbs after a colon:
`/v1/secrets/database/production:rotate`. Paths cannot contain `:`.

## Secrets

| Method and path | Action needed | Body / query | Returns |
|---|---|---|---|
| `GET /v1/secrets` | `list` (filters) | — | secrets you may list (metadata only) |
| `POST /v1/secrets` | `write` | `{path, environment, description?, max_age_days?, value? \| generate_length?}` | secret view |
| `GET /v1/secrets/<path>` | `list` | — | secret view: metadata, `versions`, `consumers` (with `evidence` for the current version), open `rotation` |
| `GET /v1/secrets/<path>:value` | `read` | `?version=N` | `{path, version, value}` — the only response that carries a value |
| `POST /v1/secrets/<path>:rotate` | `rotate` | `{value? \| generate_length?, reason?, idempotency_key?, stage_only?, adopt_within_days?}` | rotation view |
| `POST /v1/secrets/<path>:promote` | `rotate` | — | rotation view |
| `GET /v1/secrets/<path>:rotation` | `list` | — | open (or latest) rotation, adoption recomputed |
| `POST /v1/secrets/<path>:complete` | `revoke` | `{force?, reason?, break_glass?}` (reason required with force) | rotation view |
| `POST /v1/secrets/<path>:cancel` | `rotate` | `{reason}` | rotation view |
| `POST /v1/secrets/<path>:revoke` | `revoke` | `{reason, version?, break_glass?}` — without `version`, the whole secret | `{revoked: true}` |
| `POST /v1/secrets/<path>:protect` | `admin` | — | `{protected: true}` |
| `POST /v1/secrets/<path>:ack` | `read` | `{version}` | consumer view |
| `POST /v1/secrets/<path>:register` | `write` | `{identity}` | `{ok: true}` |
| `POST /v1/secrets/<path>:deregister` | `write` | `{identity, reason}` | `{ok: true}` |
| `GET /v1/rotations` | `list` (filters) | `?limit=N` | rotation views, newest first |

A fetch of `:value` by an `application` or `service` identity records it in the consumer registry (`fetched`
evidence). Users are audited but not registered as consumers.

Rotation view: `{id, path, from_version, to_version, state, reason, initiated_by, created_at, updated_at, forced,
consumers_total, consumers_adopted, pending: [identity…]}`.

## Identities, tokens, grants

Identity, grant and audit operations are system-wide: they need a grant with the action on path `**` and no
environment. Any identity may create, list and revoke its own tokens and inspect its own access.

| Method and path | Action | Body / query |
|---|---|---|
| `GET /v1/identities` | `admin` | — |
| `POST /v1/identities` | `admin` | `{name, kind: user\|application\|service}` |
| `POST /v1/identities/<name>:disable`, `:enable` | `admin` | — |
| `GET /v1/identities/<name>/tokens` | `admin` or self | — |
| `POST /v1/identities/<name>/tokens` | `admin` or self | `{ttl_seconds?, description?}` → `{id, token, expires_at}` (token shown once) |
| `POST /v1/tokens/<id>:revoke` | `admin` or owner | — |
| `GET /v1/grants` | `admin` (or self with `?identity=<self>`) | `?identity=` |
| `POST /v1/grants` | `admin` | `{identity, actions: [...], path, environment?, expires_at?}` |
| `DELETE /v1/grants/<id>` | `admin` | — |
| `GET /v1/access/<identity>` | `admin` or self | `?path=` → grants and a decision with reason for every action |
| `GET /v1/access:review` | `admin` on `**` | `?unused_days=` (1–3650, default 90) → every identity with last activity, live tokens and grants with `last_used`, `observable` and findings; `shared_grant_sets`; `409 audit_chain_broken` if the chain fails. Audited as `access.review` |
| `POST /v1/access:simulate` | `admin` on `**` | `{grants: [...]}` (the `policy validate` format) → `changes` (identity, path or `null` for system-wide, action, `allowed`, `current_grant` or `file_grant`), `remove`, `add`, `disabled`. Changes nothing |

## Workload identity (ADR-020)

`POST /v1/auth/oidc` takes `{token, identity?}`: a JWT from a CI system or orchestrator (GitHub Actions, GitLab CI,
Kubernetes service accounts, any OpenID Connect issuer). No bearer token is needed. It answers 404 unless the server
runs with `--oidc-trust-file`. When the JWT verifies against a trusted issuer and matches a rule, the answer is
`{id, identity, token, expires_at}`: a token of the rule's identity, shown once, valid for the rule's `ttl_seconds`.
`identity` chooses among rules that match.

Any verification failure is `401 unauthenticated` with no reason; the reason is in the audit log
(`token.exchange`, outcome `denied`). A JWT already exchanged is `401 oidc_replayed`. A rule that maps to a
missing, disabled or admin identity, or past 500 live exchanged tokens, is refused the same way (`401`).

## Approvals (ADR-011)

On a protected secret, revoke, forced complete, cancelling a promoted rotation, consumer deregistration and unprotect
answer `409 approval_required` unless approved or run with `break_glass: true` (needs `admin` on the path and a
reason). Deregistration has no approval request (it names an identity); use break-glass, or unprotect by approval.

An approval for a `rotation.*` operation is bound to the rotation open when it was requested, and approving
re-checks that the requester is still enabled and still holds the action: otherwise `409 approval_stale`.

| Request | Permission | Body | Response |
|---|---|---|---|
| `POST /v1/approvals` | the operation's action | `{path, operation, version?, reason}`; operation is `secret.revoke`, `version.revoke`, `rotation.force_complete`, `rotation.cancel` or `secret.unprotect` | approval |
| `GET /v1/approvals` | `list` on the path | — | recent approvals (state `pending`, `executed`, `rejected`, `expired`) |
| `POST /v1/approvals/<id>:approve` | the operation's action; not the requester | — | approval (`executed`). The request is used up before the operation runs: if the operation then fails (its error is returned), the request stays `executed` and must be made again; the audit log shows both events |
| `POST /v1/approvals/<id>:reject` | the operation's action | — | approval (`rejected`) |

## Audit and status

| Method and path | Action | Query |
|---|---|---|
| `GET /v1/audit` | `audit` | `after`, `limit` (≤ 1000), `target` (exact or path prefix) |
| `GET /v1/audit/verify` | `audit` | `expect_seq` (≥ 1), `expect_mac` (only with `expect_seq`): an exported anchor; anything else is `400` → `{ok, events, head_seq, head_mac, first_failure, problem}` |
| `GET /v1/status` | any | — → identity, version, visible secrets, open rotations, expiring versions, posture findings (`stale_secret` ≥ 90 days, `stuck_rotation` open ≥ 7 days, `overdue_rotation` past its adoption deadline, `inactive_consumer` silent ≥ 30 days or never fetched), all limited to secrets the caller can list |
| `GET /v1/health` | none | — → `{status, version}` (liveness) |
| `GET /v1/ready` | none | — → `200 {status: "ready"}` when the database answers and the seal verifies, else `503 {status: "not_ready"}` (reason in the server log) |
| `GET /v1/metrics` | any | — → Prometheus text format: `guardchange_build_info`, `guardchange_start_time_seconds`, `guardchange_http_responses_total{code}`, `guardchange_http_request_duration_seconds` (histogram), `guardchange_witness_failures_total` (ADR-022); the only labels are `code` and the build `version` (ADR-017) |

## Example

```bash
T=sft_...   # a token
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:8200/v1/secrets/database/production:value
curl -s -H "Authorization: Bearer $T" -X POST http://127.0.0.1:8200/v1/secrets/database/production:rotate \
     -d '{"generate_length": 40, "reason": "quarterly", "idempotency_key": "2027-q1"}'
```
