# Evolution handoff

The final completion handoff, written on 2026-12-28 at the end of the evolution programme (M1–M9), updated at the
formal closure the same day. It supersedes
docs/project/HANDOFF.md (the post-1.0 handoff). Evidence for every statement: EVOLUTION_STATUS.md and
EVOLUTION_CHANGELOG.md. Decisions: EVOLUTION_DECISIONS.md (D1–D9) and docs/adr/ (001–025).

## Status

- **Version:** 1.10.1, released 2026-12-28 and marked Latest: https://github.com/bloopdex/guardchange/releases/tag/v1.10.1.
  It is an annotated tag on `424ff11`, a packaging release: the code is 1.10.0's, and the crates and SDK are
  publishable (D9). The crates.io and npm upload is still pending: both registries refused the first upload on account
  settings only the owner can change (*Decisions only the maintainer can make*, items 1–3).
  - The archives for Linux, Windows and macOS, the TypeScript SDK package and `SHA256SUMS` were each verified.
  - Each file has a build provenance attestation, verified pinned to the tag.
  - The image `ghcr.io/bloopdex/guardchange:1.10.1` (= `1.10`, `1`, `latest`) is attested too.
- **v1.10.1 is the completed product baseline** (the 1.10.0 product, packaged for the registries).
- **Lifecycle state: CLOSED** (2026-12-28). **Operational state: MAINTENANCE**, under MAINTENANCE.md: what
  maintenance covers, versioning, security response, release process and repository safeguards. No milestone is open,
  no required work is unfinished, and no feature development is under way. A new feature or architectural initiative
  needs a new, explicit authorization from the owner.
- **Registered** in the BloopLab SOT (Section 4.8, SOT version 2.0.1) and in Logseq (`SecretFlow`, alias GuardChange).
- **Repository:** https://github.com/bloopdex/guardchange (public; renamed from bloopdex/SecretFlow, which redirects).
  The local checkout is `A:\BloopLab\SecretFlow`.
- **Why 1.10.0 and not 4.0.0 (D7):** no stable surface has changed incompatibly since 1.0.0, so a major version would
  be invented.

## Release history

| Version | Tag commit | Content |
|---|---|---|
| 1.0.0 | `12bca84` | SecretFlow MVP: envelope-encrypted versioned secrets, adoption-gated rotation, HMAC-chained audit, CLI, API, dashboard |
| 1.1.0 | `8759019` | Security and stabilization: sealed authorization state (ADR-012), Windows ACLs (ADR-013) |
| 1.2.0 | `2a62e61` | Rename to GuardChange with full compatibility (ADR-014) |
| 1.3.0 | `ef38de8` | Audit anchor (ADR-015), sealed lifecycle state (ADR-016), `server verify-backup` |
| 1.4.0 | `2f35b0b` | Readiness and metrics (ADR-017), `server check-config` (ADR-018), systemd units and a container image (ADR-019) |
| 1.5.0 | `5dface8` | OIDC workload token exchange (ADR-020) |
| 1.6.0 | `49af48d` | Master key as an encrypted systemd credential (ADR-021); fault injection |
| 1.7.0 | `42916bc` | Audit witness in S3-compatible storage (ADR-022) |
| 1.8.0 | `21bdf18` | PostgreSQL rotation through two alternating roles (ADR-023) |
| 1.9.0 | `17f587f` | Access review and policy simulation (ADR-024) |
| 1.10.0 | `1678ecc` | Maturity release: provenance, an installable SDK, the compatibility contract, a full security review (ADR-025) |
| 1.10.1 | `424ff11` | Packaging release: crates and SDK made publishable, registry publishing in the release workflow (D9) |

## Maintenance

The policy is MAINTENANCE.md. The release checklist:

- **Security fixes** go to the latest 1.x minor as patch releases (SECURITY.md). Reports come in through GitHub
  private vulnerability reporting.
- **A release** follows the 17 steps of the programme:
  1. scope, changelog, versions (Cargo.toml, Cargo.lock, `sdk/typescript/package.json` and `package-lock.json`);
  2. local gates: fmt, clippy `-D warnings`, `cargo test --workspace`, the SDK tests, `cargo deny check`;
  3. `scripts/operator-walkthrough.sh NEW_BIN V100_BIN EMPTY_DIR`, which must report 62/62;
  4. `scripts/upgrade-from-release.sh` from the previous published release;
  5. add that release to the `upgrade` matrix in `.github/workflows/ci.yml`;
  6. an independent review, then the release-preparation PR with all 18 checks green;
  7. after the merge, a dry run: `gh workflow run release.yml --ref main -f version=X.Y.Z`;
  8. verify the dry-run archives;
  9. an annotated tag `vX.Y.Z`, whose push publishes the release;
  10. verify the published release: `sha256sum -c`, an independent hash, `gh attestation verify ... --source-ref refs/tags/vX.Y.Z`,
      the image digests through an anonymous GHCR token, and the walkthrough and upgrade on the published binary;
  11. update EVOLUTION_STATUS and EVOLUTION_CHANGELOG, the SOT proposal and Logseq.
- **Compatibility** (docs/compatibility.md):
  - migrations are additive;
  - the frozen formats never change: HKDF salt `b"secretflow"`, the `secretflow/*/v1` info strings, `sft_` tokens,
    the master-key file;
  - the SecretFlow names (`secretflow` binary, `SECRETFLOW_*`, `secretflow.db`) are kept through 1.x;
  - a major version needs an ADR naming the breaking surface, plus a migration guide.

## Decisions only the maintainer can make

1. **crates.io: verify the account's email address** at https://crates.io/settings/profile. The 1.10.1 release run
   (52357582031) was refused: "A verified email address is required to publish crates to crates.io."
2. **npm: a token that can publish.** npm refused the stored token: "Two-factor authentication or granular access
   token with bypass 2fa enabled is required." Create a granular access token with read and write access to all
   packages (the package does not exist yet) and "bypass two-factor authentication" enabled. Store it yourself, without
   pasting it anywhere: `gh secret set NPM_TOKEN --env registries -R bloopdex/guardchange` (it prompts for the value).
3. **Then re-run the publish job:** `gh run rerun 52357582031 --failed -R bloopdex/guardchange`. It publishes the
   three crates and the attested SDK file, skipping anything already published. Check the registry pages afterwards
   (MAINTENANCE.md, *After publishing*). Until then, install from the release (docs/sdk.md).
4. **Rotate the tokens pasted into the conversation.** On 2026-12-28 an npm token and a crates.io token were
   pasted into the conversation and, at the owner's request, stored as secrets of the `registries` environment.
   Text in a conversation is exposed: once publishing works, revoke both and store fresh ones with
   `gh secret set ... --env registries`. Trusted publishing (GitHub OIDC) would remove stored tokens altogether.
5. **Trademark and domain clearance for "GuardChange".** Only registries, GitHub and web search were checked
   (docs/project/naming.md). A trademark register search, or legal advice, needs a person with that authority.
6. **Optional: secret-scanning extras.** Non-provider patterns and validity checks need GitHub Secret Protection;
   the API ignored the request to enable them.

Done at the closure (2026-12-28): the BloopLab SOT was updated directly with the owner's authorization; `main` now
requires the 17 CI checks (ruleset "main: CI must pass", admin bypass for record commits); 1.10.1 released on GitHub
and GHCR; the registry tokens stored in the `registries` environment (only `v*` tags can use it).

## Known limitations

docs/limitations.md lists every limitation with its consequence. The ones an operator should know first:
- single node and a single SQLite writer;
- master key in a file (or a systemd credential), with no KMS client;
- rollback is detected only against an anchor file or witness;
- adoption evidence shows delivery, not use;
- the access review sees audited operations only;
- OIDC replay records are not sealed.

Not tested:
- the TPM2 path of the credential (CI has no TPM);
- PostgreSQL other than 17;
- witnesses other than SeaweedFS;
- the witness path of the rotation script.

## Future opportunities

None of these is unfinished required work; each waits for evidence of demand:
- roles, once `access review` shows many identical grant sets (ADR-024);
- per-workload database credentials (leases), decided against in D5 unless consumers need them;
- a KMS or HSM client (ADR-021);
- HA or a PostgreSQL backend, if measured load needs it (docs/benchmarks.md);
- mTLS;
- reproducible builds;
- the TypeScript SDK method for the OIDC exchange;
- sealing the OIDC replay records alongside the next sealed-format change.

## Resume

```bash
cd A:/BloopLab/SecretFlow
git status -sb && git log --oneline -5
gh run list -R bloopdex/guardchange --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npm ci && npx tsc --noEmit -p . && npm test)
```
