# Evolution handoff

The final completion handoff, written on 2026-12-28 at the end of the evolution programme (M1–M9). It supersedes
docs/project/HANDOFF.md (the post-1.0 handoff). Evidence for every statement: EVOLUTION_STATUS.md and
EVOLUTION_CHANGELOG.md. Decisions: EVOLUTION_DECISIONS.md (D1–D7) and docs/adr/ (001–025).

## Status

- **Version:** 1.10.0, released 2026-12-28 and marked Latest: https://github.com/bloopdex/guardchange/releases/tag/v1.10.0.
  It is an annotated tag on `1678ecc`.
  - The archives for Linux, Windows and macOS, the TypeScript SDK package and `SHA256SUMS` were each verified.
  - Each file has a build provenance attestation, verified pinned to the tag.
  - The image `ghcr.io/bloopdex/guardchange:1.10.0` is attested too.
- **Stage:** MAINTENANCE. No milestone is open and no required work is unfinished.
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

## Maintenance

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

1. **Registry publishing** (crates.io, npm). The names were free on 2026-12-28, but publishing needs registry
   accounts you own. Until then the TypeScript SDK is installed from the release URL (docs/sdk.md).
2. **Trademark and domain clearance for "GuardChange".** Only registries, GitHub and web search were checked
   (docs/project/naming.md). A trademark register search, or legal advice, needs a person with that authority.
3. **The BloopLab SOT update.** docs/BLOOPLAB_SOT_CHANGE_PROPOSAL.md holds the delta. The SOT file was rebuilt by
   another session and was not edited from here.
4. **Required status checks on `main`.** The rulesets block force-pushes, deletion and moving release tags, but do
   not require CI. Merges were made only on all-green CI by practice; making it a rule is a repository-admin choice.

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
