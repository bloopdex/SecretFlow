# Post-1.0 status

Progress and evidence for the post-1.0 phase. Plan: POST_1_0_ROADMAP.md. Starting state: POST_1_0_AUDIT.md. Updated
2026-12-27.

## Commits

| Commit | What |
|---|---|
| `af38b97` | TypeScript SDK: trailing slashes trimmed in linear time (CodeQL #5) |
| `a03afc1` | Sealed authorization state (ADR-012) |
| `0639240` | Owner-only ACLs on Windows (ADR-013) |
| `580861c` | Fixes for the independent review's findings; SIGTERM; init stdout fix |
| `a979315` | Docs, operator walkthrough, benchmarks |
| `adea8c9` | Windows ACL: remove explicit entries for other principals (found by Windows CI); Unix clippy |
| `8942422` | 1.1.0 version bump, naming recommendation, proposals |

## CI evidence

| Run | Commit | Result |
|---|---|---|
| 52145785761 | `a03afc1` | success on Linux, Windows, macOS |
| 52146442340 | `0639240` | **failed on Windows**: explicit ACEs survived `restrict` (fixed in `adea8c9`) |
| 52150731708 | `a979315` | **failed**: the same Windows issue, plus a Unix-only clippy warning (fixed in `adea8c9`) |
| 52151186722 | `adea8c9` | success: lint, test on ubuntu-24.04 / windows-2025 / macos-15, sdk-typescript, supply-chain, secrets-scan |

Every test runs, none is skipped or ignored. No scanner finding was suppressed to get green. The CodeQL dismissals
below were each assessed and given a written reason.

Locally on Windows 11: fmt, clippy `-D warnings`, 78 Rust tests (core unit 32, service 31, fuzz 6, CLI unit 4,
e2e 2, client 2, doc 1) and 2 TypeScript SDK tests pass.

## Security findings

| ID | Severity | Finding | Resolution | Regression test |
|---|---|---|---|---|
| A1 | high | A writer of the database file with any valid token could widen its grants, re-enable an identity, unprotect a secret or undo a revocation | ADR-012 authorization seal (`a03afc1`) | `a_database_writer_cannot_change_authorization` |
| A2 | medium | Windows: sensitive files kept the inherited ACL | ADR-013 owner-only ACLs (`0639240`) | store ACL tests, e2e `assert_owner_only` |
| A3 | low | CodeQL #5: polynomial ReDoS in the TypeScript SDK's URL trimming | fixed (`af38b97`); the alert is closed as fixed | SDK test with 100,000 slashes |
| A4 | — | CodeQL #1–#4, #6 | dismissed with reasons: typed serde with a 128 KiB body limit (#1, #2); test-only code (#3, #4, #6) | — |
| A5 | process | Dependabot vulnerability alerts were off | enabled, with automated security fixes | — |
| C1 | critical | A sealed database could be disguised as a 1.0 database and sealed afresh | upgrade seal only in the migrating transaction, only for a `system.init` without the 1.1 marker and no prior seal event (`580861c`) | `a_sealed_database_cannot_be_passed_off_as_a_1_0_upgrade` |
| C2 | critical | A planted trigger ran inside sealed transactions | schema must equal a fresh migration before any write; `trusted_schema=OFF`; reseal refused (`580861c`) | `a_planted_trigger_or_view_is_refused_before_it_can_run` |
| C3 | high | A secret's environment was not sealed, though grants depend on it | sealed (`580861c`) | `a_secret_environment_is_part_of_the_seal` |
| C4 | medium | Windows: new key, backup and profile files were briefly accessible before their ACL was set | `create_private`: exclusive, no sharing, ACL set before content (`580861c`) | e2e owner-only checks |
| S1 | medium | Windows: a planted file kept its owner, who can always rewrite the ACL | `restrict` sets owner; data dir restricted at every open (`580861c`) | store ACL tests |
| W1 | medium | Windows: explicit ACEs for other principals survived `restrict` (found by Windows CI) | removed by name, result read back and verified (`adea8c9`) | `explicit_entries_for_others_are_removed` |
| C5 | low | Tokens a token issued for itself survived its revocation | cascading revocation (`580861c`) | `revoking_a_token_revokes_the_tokens_it_issued_for_itself` |
| C6 | low | Unbounded self-issued tokens and pending approvals | caps of 50 and 20 (`580861c`) | the C5 test (tokens), `pending_approval_requests_are_capped_per_requester` |
| O1 | low (usability) | `server init` / `issue-token` printed an empty line before the token, breaking `TOKEN=$(...)` (1.0.0 too) | fixed (`580861c`) | e2e stdout assertion |

Mutation checks: disabling the seal check, making `restrict` a no-op, skipping the explicit-ACE removal,
disabling the approval cap and restoring the old stdout behaviour each made their tests fail.

No critical or high finding is open.

## Validation

- **Operator walkthrough:** 61/61 on Windows with the 1.1 release build. It includes a real 1.0.0 → 1.1 upgrade
  and a downgrade by backup (docs/project/operator-walkthrough.md, `scripts/operator-walkthrough.sh`).
- **Benchmarks:** request throughput unchanged at about 1,000 audited fetches/s. An authorization change costs
  about 1.5 ms with ~1,000 tokens. Windows startup is about 110 ms (was about 40 ms) because of `icacls`
  (docs/benchmarks.md).
- **Installation:** the systemd unit is documented and SIGTERM is handled (tested on Unix CI). Windows: Task
  Scheduler guidance only, with no service integration and no test of it.

## Open decisions for the owner

1. Rename (docs/project/naming.md, recommendation GuardChange), after a trademark check.
2. Publishing to crates.io and npm (blocked by 1).
3. Which proposal to build next (docs/project/proposals.md).
4. SOT entry for SecretFlow (docs/BLOOPLAB_SOT_CHANGE_PROPOSAL.md).
