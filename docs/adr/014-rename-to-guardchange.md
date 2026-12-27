# ADR-014: Rename SecretFlow to GuardChange, compatibly

- Status: accepted (2026-12-27, for 1.2.0)

**Context.** The project was built under the working name SecretFlow. That is the name of Ant Group's well-known
privacy-preserving computation framework (GitHub organization `secretflow`, PyPI `secretflow`). An unrelated crate
holds `secretflow` on crates.io, so this project could never publish its crates under its own name. Sharing a name
with an established project in the security field confuses users and search, and the risk grows with every user.

**Decision.** The product becomes **GuardChange**. It guards the change of a credential: revocation waits until
consumers have adopted the new version. The research and evidence are in EVOLUTION_DECISIONS.md (D1):

- free on crates.io, npm and PyPI;
- `.com` and `.dev` unregistered;
- no GitHub user, organization or repository by that name;
- no mark found in the trademark aggregators.

What changes in 1.2.0:

- crates `guardchange`, `guardchange-core` and `guardchange-client`; npm package `guardchange-client`;
- the `guardchange` binary and CLI name, and the `GUARDCHANGE_*` environment variables;
- `guardchange.db` and `<config>/guardchange/config.json` for new installations;
- dashboard branding, docs and release archive names;
- the GitHub repository becomes `bloopdex/guardchange` (GitHub redirects the old URL).

What does not change, because these are format identifiers and changing them would break installations for a
cosmetic reason:

- the HKDF salt `secretflow` and the HKDF info strings (`secretflow/kek/v1`, `secretflow/audit/v1`, `secretflow/token/v1`, `secretflow/authz/v1`);
- the AEAD associated data (`secretflow/v1|…`) and the master-key header `secretflow-master-key-v1:`;
- the `sft_` token prefix, the HTTP API (`/v1`) and the database schema.

Compatibility through 1.x, tested in `e2e::a_1x_installation_keeps_working_under_the_new_name` and the compat unit
test:

- every `GUARDCHANGE_X` falls back to `SECRETFLOW_X` when only the old one is set (`compat::legacy_env` re-points
  clap's argument; `compat::var` covers the rest);
- a data directory holding only `secretflow.db` keeps using it, and `init` there refuses instead of creating a
  second database;
- the old profile location is used while no new one exists;
- providers also receive `SECRETFLOW_PATH` and `SECRETFLOW_VERSION`; children have both token variables removed;
- release archives also contain a `secretflow` binary, a copy of `guardchange`.

**Consequences.**

- The CLI name is part of the stable surface (docs/compatibility.md). The legacy name and variables stay supported
  in every 1.x release. Removing them is a breaking change and would need its own reason in a major release, not
  just the rename.
- The crates and the npm package were never published, so no library user is affected by the new package names.
- Old documentation links redirect through GitHub's repository-rename redirect.
- Residual risk: trademark registers were not queried directly. If a conflicting mark surfaces, the rename
  mechanism here (aliases and fallbacks) makes another change cheap.

**Alternatives considered.**

- *Keep SecretFlow:* blocks crates.io and keeps the confusion.
- *Rotagate:* its `.com` is registered, and "-gate" suggests a scandal.
- *Rename the on-disk and crypto identifiers too:* breaks every installation, or needs a migration of every
  ciphertext's associated data and every key file, for no security gain.
