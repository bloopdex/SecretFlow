# ADR-024: Access review and policy simulation over the existing grant model; no roles

- Status: accepted (2026-12-28, for 1.9.0)

**Context.** The evolution plan (M8) listed roles or namespaces, access reviews, separation of duties and policy
simulation. What exists:

- Grants: actions on a path pattern, optionally one environment and an expiry, evaluated by one pure, deny-by-default
  function (ADR-006). Path prefixes already act as namespaces (`database/*`, `team-a/**`).
- Separation of duties: protected secrets need a second identity's approval to revoke, force a completion or
  unprotect, with audited break-glass (ADR-011).
- Explanation: `access inspect IDENTITY [--path P]` shows the deciding grant for each action. Offline,
  `policy validate FILE` checks a grants file.

What an operator cannot do today:

1. **Review access.** A periodic access review (SOC 2 CC6.2/CC6.3 practice) needs a dated, complete export of who
   can do what, plus evidence of which access is unused. GuardChange can list grants, but not say which grant was
   last used, which identity has been idle, or which tokens never expire. The upgrade advice in operations.md ("review
   grants and tokens at upgrade") has no tool behind it.
2. **Preview a change.** Before replacing an identity's grants, nothing shows which decisions would change on the
   secrets that exist. A mistyped pattern is found when a workload fails, or never, if it grants too much.

AWS IAM Access Analyzer offers both: unused-access findings (roles, keys and permissions unused within a window)
and policy checks before deployment. Vault offers only capability lookups on a path, close to `access inspect`.

There is no evidence that roles are needed: a role would be a new stored, sealed entity (ADR-012) and would change
how grants are evaluated, which is a compatibility boundary, to save typing for installations with many identities
sharing one grant set. Nobody has reported that.

**Decision.**

- `guardchange access review [--unused-days N]` (`GET /v1/access:review`, admin on `**`), read-only, default 90 days.
  For every identity: kind, disabled, last audited activity, live tokens (and how many have no expiry), and each grant
  with the last time it decided an allowed operation. Findings:
  - `inactive`: no audited activity within the window, for an identity older than the window;
  - `disabled_with_grants`: a disabled identity still holds grants;
  - `token_without_expiry`: live tokens with no expiry;
  - `unused`: a grant older than the window that decided no audited operation within it;
  - `expired`: a grant past its expiry, still stored;
  - `admin_everywhere`: `admin` on `**`.
  Plus `shared_grant_sets`: identities with identical grants, the evidence a roles feature would need.
- Last use is derived from the audit log, not recorded anew. For each successful audited event, the operation's
  action and resource are evaluated again with `policy::authorize` against the actor's current grants that had been
  created by then (as of the event's time, so expired ones do not count); the grant that decides is the one used. No schema or audit-format change. Before deriving anything, the audit chain is
  verified; a broken chain refuses the review (`audit_chain_broken`), because a review built from a tampered log would
  mislead. The review itself is audited (`access.review`, with its counts), so it is evidence that the review ran.
- `guardchange access simulate FILE` (`POST /v1/access:simulate`, admin on `**`), read-only and not audited, like
  `access inspect`. FILE is the format `policy validate` reads. Each identity named in it gets exactly the file's
  grants; the answer lists every decision that changes, on every existing secret and on system-wide operations, and
  the grant removals and additions that would make the change.
- No roles, namespaces as a new concept, or approvals for grant changes. Grant semantics, the API's existing routes and
  stored data are unchanged, so this is a minor release (1.9.0).

**Limits, documented.**

- Only audited operations leave evidence: value reads, writes, rotations, revocations, administrative changes.
  Listing, describing, status and reading the audit log are not audited on success, so a grant holding only `list` or
  `audit` reports its use as not observable rather than unused.
- Approvals take the action of the operation they approve; those events are not attributed to a grant. Tokens an
  identity issues or revokes for itself need no grant and are not attributed either.
- The review reads the whole audit log (verification already does). On a log of millions of events this takes seconds.
- Environments are taken from the secret as it is now; an event on a path that no longer holds a secret is not
  attributed. Grants deleted since an event are gone and are not considered.
- `token.*` operations an identity performs on its own tokens need no grant and are not attributed.

**Consequences.** Operators can run and keep a dated access review, and check a grant change before making it. The
pure policy function stays the only place decisions are made; the review and the simulation call it.

**Revisit** roles when `shared_grant_sets` shows many identities with the same grants in real installations, or
approvals for grant changes when someone needs two-person control over administration itself.
