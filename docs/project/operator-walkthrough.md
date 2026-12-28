# Operator walkthrough (post-1.0)

Run on 2026-12-27 with `scripts/operator-walkthrough.sh`. It used the 1.1 release build of this tree and the
published, checksum-verified 1.0.0 Windows binary, on Windows 11 in Git Bash, with disposable values only. The script
uses only documented commands. It captures tokens and values into variables and never prints them, and the log was
searched for both afterwards (no match). Result: **61 checks passed, 0 failed.** The run has not been repeated on
Linux or macOS; CI covers the same flows there through `crates/guardchange/tests/e2e.rs`.

| # | Step | Checked |
|---|---|---|
| 1 | Install | binary runs, prints its version |
| 2–3 | Initialize with a separate master-key file | admin token on stdout alone; second `init` refuses (exit 5); data dir and key owner-only (one ACL entry) |
| 4 | Start the server | no token and a wrong token refused (exit 3); admin token works |
| 5–6 | Identities and tokens | user, application and service identities; reserved name refused (exit 2) |
| 7–9 | Secrets, environments, grants | value from stdin; generated value; value as an argument refused; environment-scoped grants; `access inspect` |
| 10–12 | Consumers, fetch, acknowledge | registered consumer fetches; other environment answers not-found; acknowledgement |
| 13–14 | Rotate with an adoption deadline | completion refused until the consumer adopts; `agent --once` renders an owner-only file, reloads, acknowledges; old version revoked and unreadable |
| 15 | Provider rotation | `apply` + `verify` provider; target holds the current value; forced completion with a reason |
| 16–17 | Protected secret: approval, break-glass | revoke and forced completion need approval (exit 5); self-approval refused; second admin approves and it executes; break-glass by an admin, `approval.bypassed` on record |
| 18 | Revoke access | revoked token refused; disabled identity refused; re-enabled |
| 19 | Master-key rotation (server stopped) | old key no longer opens the data; new key does; new key file owner-only |
| 20 | Backup and restore | backup while running, owner-only; the new key does not open a pre-rotation backup; the pre-rotation key restores it (every version opens, chain and seal verify) |
| 21 | Audit verify and anchor | anchor exported; after master-key rotation the old anchor no longer matches and the rotation event is listed |
| 22 | Upgrade 1.0.0 → 1.1 | 1.1 opens a 1.0.0 database, migrates and seals once (`initial: true` on record); the value is readable; the database becomes owner-only; 1.0.0 refuses the upgraded file (`schema_too_new`); downgrade = restore the pre-upgrade backup with 1.0.0 |

Failure scenarios:

- wrong master key: `server run` refuses to start;
- planted `admin` grant written straight into the file: `server check` reports the broken seal, `server run` refuses
  to start, and removing the row restores a valid seal;
- corrupted database file: refused with an error, no panic.

## What the walkthrough found

- **`server init` and `server issue-token` printed an empty line before the token on stdout** (1.0.0 too). The
  documented `TOKEN=$(guardchange server init ...)` then captured a newline plus the token, and every request with it
  failed (`failed to parse header value`). The e2e test had trimmed stdout, which hid it. Fixed in 1.1; the test now
  requires stdout to be the token alone, and fails without the fix.
- `--json` output is pretty-printed. Scripts should parse it with a JSON tool, not a `"key":value` grep (the
  walkthrough's own first draft did that).

## 1.2.0 run (rename to GuardChange)

Repeated on 2026-12-27 with the 1.2.0 release build and the same published 1.0.0 binary: **62 checks passed, 0
failed** (the new check: the 1.x `secretflow.db` is used in place, with no second database), no token or value in the
server log. The first 1.2 run failed 4 checks: the rename had changed the HKDF salt, so the new binary could not open
the 1.0.0 database (`wrong_master_key`). That was fixed before release; a known-answer test and the CI job `upgrade`
now guard it (docs/testing.md). Since then the script exits non-zero on any failed check or leak.

## 1.3.0 run (integrity and recovery)

Repeated on 2026-12-28 with the release build and again with the published 1.3.0 Windows binary, each against the
published 1.0.0 binary: **62 checks passed, 0 failed** both times, no token or value in the server log. The published
binary also upgraded an installation made by the published 1.2.0 binary (`scripts/upgrade-from-release.sh`), and
1.2.0 then refused the schema 7 file.

## 1.4.0 run (operations)

Repeated on 2026-12-28 with the release build (before and after the pre-release review fixes) and the published 1.4.0
Windows binary, each against the published 1.0.0 binary: **62 checks passed, 0 failed** every time, no token or value
in the server log. The published binary also upgraded an installation made by the published 1.3.0 binary; 1.3.0 still
opens the result, since 1.4 changes no schema. The new deployment paths (systemd units, container image) are exercised
by the CI jobs `systemd` and `container` rather than by this Windows walkthrough.

## 1.5.0 run (workload identity)

Repeated on 2026-12-28 with the release build against the published 1.0.0 binary: **62 checks passed, 0 failed**, no
token or value in the server log. A first attempt with a relative binary path ran nothing (exit 127 everywhere) and
reported empty-token "leaks"; the script now resolves its binary paths. The release build also upgraded an
installation made by the published 1.4.0 binary (`scripts/upgrade-from-release.sh`), and 1.4.0 then refused the
schema 8 file. The OIDC exchange itself is exercised against real GitHub Actions tokens by the CI job `oidc`.
Repeated after the second OIDC review fixes (#19) on the merged release build: 62 passed, 0 failed, no leak, given a
relative binary path this time; the 1.4.0 upgrade passed again.
Repeated with the **published** 1.5.0 Windows binary (from the release archive, verified against `SHA256SUMS`): 62
passed, 0 failed, no leak; it upgraded an installation made by the published 1.4.0 binary, and 1.4.0 then refused the
upgraded file.

## 1.6.0 run (key protection and failure behaviour)

Repeated on 2026-12-28 with the release build against the published 1.0.0 binary: **62 checks passed, 0 failed**, no
token or value in the server log. The release build also opened an installation made by the published 1.5.0 binary
(`scripts/upgrade-from-release.sh`). 1.6.0 has no schema change, so 1.5.0 still opens the file afterwards, as the
changelog says. The systemd credential setup and its rotation script run on a real systemd in CI (`systemd` job); the
fault-injection tests run on every OS, and the full-disk test on Linux (`full-disk` job). Repeated after the
pre-release review fixes: 62 passed, 0 failed, no leak; the 1.5.0 upgrade passed again.
Repeated with the **published** 1.6.0 Windows binary (from the release archive, verified against `SHA256SUMS`): 62
passed, 0 failed, no leak; it opened an installation made by the published 1.5.0 binary.

## 1.7.0 run (audit witness)

Repeated on 2026-12-28 with the release build against the published 1.0.0 binary: **62 checks passed, 0 failed**, no
token or value in the server log. The release build also opened an installation made by the published 1.6.0 binary
(`scripts/upgrade-from-release.sh`). 1.7.0 has no schema change, so 1.6.0 still opens the file afterwards. The witness
(`scripts/test-witness.sh`) passed against SeaweedFS 4.59 on Windows locally and on Linux in CI (`witness` job).
Repeated after the pre-release review fixes: 62 passed, 0 failed, no leak; the 1.6.0 upgrade passed again.
Repeated with the **published** 1.7.0 Windows binary (from the release archive, verified against `SHA256SUMS`): 62
passed, 0 failed, no leak; it opened an installation made by the published 1.6.0 binary, and passed
`scripts/test-witness.sh` against SeaweedFS 4.59.

## 1.8.0 run (PostgreSQL alternating roles)

Repeated on 2026-12-28 with the release build (after the pre-release review fixes) against the published 1.0.0
binary, in an empty work directory: **62 checks passed, 0 failed**, no token or value in the server log. The release
build also opened an installation made by the published 1.7.0 binary (`scripts/upgrade-from-release.sh`). 1.8.0 has
no schema change, so 1.7.0 still opens the file afterwards. The PostgreSQL provider (`scripts/test-postgres.sh`)
passed against PostgreSQL 17 in CI (`postgres` job); there is no PostgreSQL on the Windows machine.
Repeated with the **published** 1.8.0 Windows binary (from the release archive, verified against `SHA256SUMS`): 62
passed, 0 failed, no leak; it opened an installation made by the published 1.7.0 binary.

## 1.9.0 run (access review and policy simulation)

Repeated on 2026-12-28 with the release build (after the pre-release review fixes) against the published 1.0.0
binary, in an empty work directory: **62 checks passed, 0 failed**, no token or value in the server log. The release
build also opened an installation made by the published 1.8.0 binary (`scripts/upgrade-from-release.sh`); 1.9.0 has
no schema change, so 1.8.0 still opens the file afterwards. `access review` and `access simulate` are covered by
`crates/guardchange/tests/e2e.rs` and the core service tests rather than by the walkthrough script.
Repeated with the **published** 1.9.0 Windows binary (from the release archive, verified against `SHA256SUMS`): 62
passed, 0 failed, no leak; it opened an installation made by the published 1.8.0 binary.

## 1.10.0 run (maturity release)

Repeated on 2026-12-28 with the release build (after the full security review's fixes) against the published 1.0.0
binary, in an empty work directory: **62 checks passed, 0 failed**, no token or value in the server log. The release
build also upgraded installations made by the published 1.0.0 and 1.9.0 binaries, and their audit chains verified
under the stricter check (an event's `detail` must be stored exactly as GuardChange writes it).
Repeated with the **published** 1.10.0 Windows binary (from the release archive, verified against `SHA256SUMS` and
its attestation): 62 passed, 0 failed, no leak; it upgraded installations made by the published 1.0.0 and 1.9.0
binaries.

1.10.1 (packaging release): the release-candidate Windows binary (dry run 52355168297) and the **published** one
(release run 52357582031, verified against `SHA256SUMS` and its attestation) each passed 62, failed 0, no leak, and
upgraded an installation made by the published 1.10.0 binary.
