# ADR-025: Maturity release: provenance, packaging, the compatibility contract and the version number

**Status:** accepted (1.10.0).

**Context.** The evolution plan's last milestone (M9) asked for:
- a packaging decision for crates.io and npm, after a name and ownership check;
- build provenance for the archives and the image;
- the compatibility contract and a support policy;
- a full independent security review;
- the final version number, with its reasons: 4.0.0 only if real breaking changes had justified majors.

Two facts shaped the decision. First, a release archive's `SHA256SUMS` comes from the same release as the archive, so it
proves integrity but not origin. Second, the TypeScript SDK could not be used as a dependency at all. Its package
entry point was `src/index.ts`, and Node refuses to strip types under `node_modules`
(`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`, reproduced on Node 26). Only copying the file worked, and the docs
did not say so.

**Decision.**

- **Provenance.** The release workflow attests every released file with `actions/attest` (SLSA build provenance,
  signed through Sigstore, stored by GitHub). The subjects are the archives, the SDK package and `SHA256SUMS`'s
  entries. The pushed image is attested too, with the attestation stored in the registry beside it. Release
  candidates (manual runs) are attested as well, which tests the step before a tag. Verification:
  `gh attestation verify FILE --repo bloopdex/guardchange --signer-workflow bloopdex/guardchange/.github/workflows/release.yml
  --source-ref refs/tags/vVERSION`, and `oci://ghcr.io/bloopdex/guardchange:VERSION` for the image. `--source-ref`
  is required: the workflow path alone also matches a candidate built from any branch by anyone who can push one.
  The SDK is packed in its own job, so npm's third-party code never holds the permission to sign attestations.
- **Packaging.** The crates and the npm package stay unpublished on public registries:
  - `guardchange`, `guardchange-core` and `guardchange-client` were all free on crates.io and npm (HTTP 404) on
    2026-12-28;
  - publishing needs registry accounts owned by the maintainer, which the project's automation does not hold;
  - a published `guardchange-core` would also turn an internal API into a semver promise.

  Instead:
  - the TypeScript SDK is compiled to JavaScript with type declarations (`npm pack`, files `dist/` and `LICENSE`)
    and attached to each release as `guardchange-client-X.Y.Z.tgz`, installable with `npm install <release URL>`.
    CI installs the packed file into an empty project and imports it (`scripts/test-sdk-package.sh`);
  - the Rust client is a git dependency pinned to a release tag.

  `private: true` stays in `package.json`, so an accidental `npm publish` is refused.
- **Compatibility contract.** docs/compatibility.md now covers the surfaces added since 1.0:
  - the anchor file, witness objects and the OIDC trust file;
  - the provider protocol, metric names, the container image layout and tags;
  - release assets.

  SECURITY.md states the support policy: the latest minor gets fixes; any 1.x upgrades in place, and CI tests this
  from every published release.
- **Version: 1.10.0.** Since 1.0.0 no stable surface has changed incompatibly:
  - every change was additive;
  - every schema change migrates in place, and CI upgrades installations made by every published binary;
  - the frozen formats (HKDF salt and info strings, the `sft_` tokens, the master-key file) are unchanged.

  A 2.0.0 or 4.0.0 would be a number chosen to mark progress, which docs/compatibility.md rules out.

**Review.** Two independent reviews covered the whole tree: the core, and the server, clients, deployment files and
workflows. Every finding was fixed with a regression test, or documented with its reason (CHANGELOG 1.10.0,
*Security*):
- 1 high: a non-canonical audit `detail` let an upgrade re-seal planted tokens;
- 3 medium: a proxy received plain-HTTP requests, attestation verification accepted any branch, and an ACL was
  rewritten on the working directory;
- 7 low.

A third review of the fixes found two gaps, both fixed with tests: request bodies had no read timeout, and a
database made to look like schema 6 was trusted on an unverified first event.

Documented, not changed:
- the unsealed OIDC replay records (docs/limitations.md; sealing them needs a sealed-format change);
- a `--server` override keeping the profile's token (docs/cli.md).

**Limits.**
- An attestation proves which workflow, commit and run built a file. It does not prove the source is safe.
- Builds are not reproducible: a release candidate's archives and the tagged release's archives have different
  hashes, and each carries its own attestation.
- Attestations depend on GitHub and Sigstore being available when you verify; `SHA256SUMS` does not.
- (1.10.0 only) The SDK tarball was not on a registry; from 1.10.1 it is (D9).

**Amended in 1.10.1 (EVOLUTION_DECISIONS.md, D9):** the owner decided to publish. The crates are on crates.io and the
attested SDK file is on npm; `private: true` was removed. **Revisit** the registries if a name or ownership question
arises. Revisit reproducible builds if a
user needs to rebuild and compare.
