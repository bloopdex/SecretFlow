# ADR-011: Two-person approval for protected secrets, with audited break-glass

- Status: accepted (2026-12-27)

**Context.** One compromised or mistaken identity with `revoke` can revoke a production secret or force a rotation
past its pending consumers. Both cause outages, so the master prompt asks for approval workflows and emergency access.
A real emergency (a leaked credential) cannot wait for a second person.

**Decision.** A secret can be *protected* (`secret protect`, needs `admin` on the path). On a protected secret, these
operations are refused with `approval_required` (HTTP 409) and the refusal is audited: secret revoke, version revoke,
forced rotation completion, cancelling a promoted rotation, removing a consumer, and unprotecting. (Amended in
schema 4 after the Phase 8 review: cancelling a promoted rotation and removing the last pending consumer were ways
around the forced-completion rule.)

- `approval request` records the operation, the reason and the requester (who needs the operation's action). Requests
  expire after 24 hours.
- `approval approve` by a *different* identity that also holds the action runs the operation at once, as the
  approver. The operation's own audit event and `approval.approve` (with the requester) are both recorded. Self-approval
  is refused (`self_approval`, 403). Callers without `list` on the path get 404, as everywhere else.
- An approval for a rotation operation records the rotation it was asked for; if that rotation is no longer open,
  approving fails with `approval_stale`. Approving also re-checks that the requester is enabled and still holds the
  action, so an approval adds a second person but never revives access removed after the request.
- `approval reject` closes a request; the requester may withdraw their own.
- Break-glass: `--break-glass` on `secret revoke`, `rotation complete --force`, `rotation cancel` or `consumer remove` runs the operation without a second
  person, for identities with `admin` on the path, with a mandatory reason. `approval.bypassed` is recorded before the
  operation runs, so even a failed attempt is on the record.

**Why.** Separation of duties for the destructive operations, without making incident response depend on finding a
second person at 3 a.m. Break-glass is limited to admins and impossible to use silently.

**Trade-offs.** The approved operation and the approval's state change are two transactions: if the second one
fails, the operation has happened and the request still reads `pending`; approving again repeats an idempotent
revocation or fails cleanly. Protection is per secret, not per path pattern. Approvers are any other identity with the
action; there is no approver group or quorum above two. Schema 3 adds `secrets.approval_required` and `approvals`.

**Alternatives.** Approval rules on grant patterns (more flexible, more surface; revisit with a real need); quorum N of M
(no requester yet); webhook-based approval in an external system (later, with notifications).

**Revisit when** someone needs approvals on grant changes, quorums, or approver groups.
