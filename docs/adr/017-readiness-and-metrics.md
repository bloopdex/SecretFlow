# ADR-017: Readiness endpoint and Prometheus metrics

- Status: accepted (2026-12-28, for 1.4.0)

**Context.** An operator can see whether GuardChange is alive (`/v1/health`) but not whether it can serve:
- a broken seal (ADR-012, ADR-016) makes every request fail while `/v1/health` still answers 200;
- the server exposes no request rates, error rates or latency, so an outage or a flood of failed authentications is
  seen only in the logs.

Metrics carry their own risk: per-secret or per-identity labels would publish the inventory to whoever scrapes, and
Prometheus data is usually kept long and widely readable.

**Decision.**
- `GET /v1/ready`, no authentication:
  - 200 `{"status":"ready"}` when the database answers and the seal verifies;
  - 503 `{"status":"not_ready"}` otherwise.
  - The reason goes to the server log only.
  - The check reuses the seal cache keyed on `PRAGMA data_version`, so a probe costs a full seal check only after
    another connection wrote (the server uses one connection; its own commits re-seal and do not count).
- `GET /v1/metrics`, Prometheus text format 0.0.4:
  - needs any valid token; operators create a scraper identity with no grants;
  - metrics are process counters only: build version, start time, HTTP responses by status code, and a request
    latency histogram;
  - the only labels are the status code and, on `guardchange_build_info`, the compiled-in version;
  - no secret path, identity, token, environment or route label, by construction: the values are kept in fixed
    atomics and never come from request data.
- No dependency: the exposition format is written by hand (about 60 lines, unit-tested).

**Alternatives.**
- *Unauthenticated metrics.* This is the Prometheus default, but our API can face untrusted networks (TLS mode), and
  counts of 401s and latency help an attacker tune a flood. Rejected; a grant-less token is cheap.
- *Inventory gauges* (secrets, open rotations, overdue rotations). These are useful for alerts, but they are
  inventory, and `/v1/status` already reports posture per caller with authorization. Deferred: if wanted, the
  counts would come without labels, after an ADR update.
- *Per-route labels.* Routes contain secret paths (`/v1/secrets/{path}`), so they would need templating. Deferred
  until someone needs them.
- *The `prometheus` crate.* Rejected: a dependency for a few counters.

**Consequences.**
- Load balancers and orchestrators can take a broken instance out of rotation.
- Alerts become possible on 5xx, 401 rates and latency.
- A tampered seal surfaces as `not_ready` within one probe interval after the write.
- Every scrape authenticates; a scrape with a rejected token is audited like any failed
  authentication (rate-limited summaries); a missing or malformed header gets 401 without an audit row, as on every
  endpoint.
- Tests:
  - `metrics::tests::responses_and_latency_are_counted_in_the_text_format`;
  - the end-to-end test `full_lifecycle_over_http`:
    - metrics refused without a token;
    - served to a grant-less identity, with no secret, identity, token or value in the body;
    - readiness 503 while a direct database edit breaks the seal under the running server, and 200 again when the
      edit is undone.
  - A mutation that skips the seal check in readiness is caught.
