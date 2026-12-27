# Evolution decisions

Each decision: the context, the options, the choice and the evidence. Architectural ones also get an ADR.

## D1 (2026-12-27): rename to GuardChange (ADR-014)

**Context.** "SecretFlow" is Ant Group's privacy-computing framework (GitHub organization `secretflow`, PyPI
`secretflow`). The crates.io name `secretflow` belongs to an unrelated crate, so this project cannot publish its
crates under its own name. Sharing a name with a known security project hurts discoverability and invites confusion.

**Fresh check (2026-12-27).**

| Name | crates.io | npm | PyPI | .com | .dev | GitHub |
|---|---|---|---|---|---|---|
| guardchange | free | free | free | free (RDAP 404) | free | 0 repos, no user/org |
| rotagate | free | free | free | registered | free | 1 repo |
| keyshift | taken | taken | free | registered | registered | 63 repos, user exists |
| rollgate | free | free | taken | registered | free | 5 repos, user exists |
| adoptkey | free | free | free | registered | free | 0 |
| keyrelay | free | taken | free | registered | registered | 21 |
| relayvault | free | free | taken | registered | registered | 7 |

**Trademarks.** Searches in the trademark aggregators (Justia, Trademarkia, uspto.report) found no "GuardChange" or
"Guard Change" mark. The nearby GUARD-formative marks are GUARDIT (software protection), GUARD (Autorabit, workflow
software, application) and GUARDSTREET. A compound such as GuardChange is distinct from them. This is not legal
clearance: the USPTO, EUIPO and WIPO databases were not queried directly. That limit is recorded, and it is the one
remaining risk.

**Choice.** Rename now, before any registry publication and before the new capabilities multiply the docs. The
alternatives:

- keeping the name blocks crates.io and keeps the confusion;
- Rotagate has a registered .com and the "-gate" connotation;
- the others collide.

**Compatibility.**

- Unchanged: on-disk formats, crypto domain strings (`secretflow/kek/v1` and the others), the `sft_` token prefix and
  the `secretflow-master-key-v1:` key header. These are format identifiers; changing them would break every existing
  installation for a cosmetic reason.
- Kept working: legacy environment variables, data and profile locations, and a `secretflow` binary in the
  archives.

## D2 (2026-12-27): use pull requests for large changes

Large or cross-cutting changes go through a pull request, so that hosted CI runs on all three OSes before they reach
`main`. Small documentation fixes may go straight to `main`, as before.
