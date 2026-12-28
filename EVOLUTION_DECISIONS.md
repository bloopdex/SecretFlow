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

## D3 (2026-12-28): SeaweedFS instead of MinIO for the witness tests (ADR-022)

MinIO, planned for M6's CI, stopped publishing community images and binaries in 2026 (`dl.min.io` answers 410,
`minio/minio` is gone from Docker Hub). SeaweedFS 4.59 was tested by hand before adoption: it honours
`If-None-Match: *`, and a bucket policy denies the server's user single and multi-object deletes and policy changes,
while the administrator can still delete. The CI job pins its image by digest. The witness code has no SeaweedFS
specifics; it uses only PutObject, GetObject and ListObjectsV2.

## D4 (2026-12-28): the witness's guarantee is stated against root, not past it

The pre-release review showed that root on the database host can repoint the witness configuration and re-anchor a
rolled-back database; nothing on that host can stop it. The release states the guarantee as: refused for anyone who
cannot change the configuration (the service account, snapshots, backup tooling); provable for root, because the
original witness keeps the newer entries, found by an off-host `audit verify --expect-seq --expect-mac`. Pinning the
witness identity in the database was considered and rejected: root can also run the reset that would accept a new
one.

## D5 (2026-12-28): M7 without a lease engine (ADR-023)

The master plan asked for per-workload dynamic credentials with leases. That is Vault's core feature, Phase 0
approved the project on the condition that it does not become another Vault, and a lease engine would issue
credentials outside the adoption gate, which is the product. M7 instead rotates a database credential through two
alternating login roles: the old credential keeps working until every consumer adopted the new one. Revisit only
with evidence that consumers need credentials per workload rather than per application.

## D6 (2026-12-28): M8 without roles (ADR-024)

The plan listed roles or namespaces, access reviews, separation of duties and policy simulation. Path prefixes
already act as namespaces, protected secrets already need a second identity's approval, and there is no evidence
that operators need roles: a role would be a new sealed entity and would change how grants are evaluated. M8 adds
what an operator cannot do today, see which access is unused and what a change to grants would do, without changing
grant semantics. The review reports `shared_grant_sets` (identities with identical grants), which is the evidence
to revisit roles on.

## D7 (2026-12-28): the final version is 1.10.0; no registry publishing yet (ADR-025)

The programme aimed at a mature 4.0.0 only if real breaking changes justified majors. None did: every change from
1.0.0 to 1.10.0 was additive, every schema change migrates in place (tested from every published release), and the
frozen formats never changed. A 2.0.0 or 4.0.0 would be a number chosen to mark progress, which the compatibility
promise rules out, so the mature release is 1.10.0. The names `guardchange`, `guardchange-core` and
`guardchange-client` were free on crates.io and npm on 2026-12-28, but publishing needs registry accounts owned by
the maintainer, and a published `guardchange-core` would make an internal API a semver promise. The TypeScript SDK
ships as an attested release asset instead; the Rust client is a git dependency pinned to a tag.

## D8 (2026-12-28): development lifecycle closed; maintenance only; no registry publication

The programme delivered every objective, so the development lifecycle is CLOSED and the operational state is
MAINTENANCE under MAINTENANCE.md. v1.10.0 is the completed product baseline. No further milestones: a new feature
or architectural initiative needs a new, explicit owner authorization, and the future opportunities are not
unfinished work. Registry publication was requested at the closure but not performed. The v1.10.0 manifests say
`publish = false` and `"private": true`, so a publication would not be the tagged source. The tokens offered were
pasted into a conversation, which exposes them, and none was provisioned through the environment or a credential
manager. Publishing therefore waits for the owner, as a packaging-only 1.10.1 with trusted publishing. `main` now
requires the 17 CI checks; repository admins may bypass, so record commits can still be pushed directly.

## D9 (2026-12-28): publish to crates.io and npm, as the packaging release 1.10.1

The owner decided to publish under the GuardChange name and to keep the registry tokens in GitHub. 1.10.1 changes
packaging only: `publish = false` and `private: true` removed, exact `=X.Y.Z` pins between the crates (so
`guardchange-core` stays internal with no semver promise), and a `registries` job in `release.yml`. The tokens are
secrets (not variables, which are readable) of the `registries` environment, which only `v*` tag runs can use; the
job holds no GitHub write or signing permission and uploads the attested SDK file byte for byte. This supersedes
D8's "no registry publication". The tokens were pasted into a conversation, so they are to be rotated once
publishing works (EVOLUTION_HANDOFF.md).
