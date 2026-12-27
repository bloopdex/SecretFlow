# ADR-010: Adoption deadlines escalate, they never revoke

- Status: accepted (2026-12-27)

**Context.** ADR-008 gates revocation of the old version on evidence that every registered consumer has adopted the
new one. Without a deadline a rotation can wait forever on a consumer that is gone or broken, and nobody notices.
Tools with lease or TTL models end access when the time runs out; for a static secret that means an outage for the
consumer that has not reloaded yet, which is the failure GuardChange exists to prevent.

**Decision.** `rotate` takes an optional `adopt_within_days` (1–365), stored as `adopt_by`. When the deadline passes with
consumers still pending:

- `status` reports an `overdue_rotation` posture finding naming the pending consumers;
- the server's once-a-minute sweep records one `rotation.deadline_passed` audit event (actor `system`, pending list,
  no values) and marks the rotation as reported;
- nothing is revoked. Ending the old version stays an operator decision, `rotation complete --force --reason`, which is
  itself audited as forced.

**Why.** The deadline turns a silent stall into an audited, visible event without trading a possible compromise
window for a certain outage. The operator who forces completion owns that trade-off on the record.

**Trade-offs.** A forgotten overdue rotation keeps the old version valid; the posture finding and audit event are
the mitigation. The sweep runs only while `server run` is up; `status` computes the finding on demand either way.
Schema 2 adds `adopt_by` and `deadline_reported_at` to `rotations` (in-place `ALTER TABLE`, no data rewrite).

**Alternatives.** Auto-revoke at the deadline (outage for stragglers; contradicts ADR-008); per-secret policy choosing
revoke or report (more surface, no requester yet: revisit if asked); notifications (webhooks are a later feature and
would consume the same audit event).

**Revisit when** webhooks/notifications land, or users ask for an opt-in auto-revoke policy on low-risk secrets.
