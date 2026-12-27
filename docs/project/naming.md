# Naming: the SecretFlow conflict and a recommendation

Status: **decided and implemented in 1.2.0** (ADR-014; decision D1 in EVOLUTION_DECISIONS.md, with a fresh
registry, domain and trademark-aggregator check). The text below is the original research.

## The conflict

"SecretFlow" is the name of Ant Group's open-source privacy-preserving computation framework: the
`github.com/secretflow` organization and the PyPI package `secretflow`. It is a well-known project in an adjacent
field (data security). On crates.io, `secretflow` is also taken by an unrelated crate (v0.1.0, 2023), so this project
could not publish its crates under its own name anyway. npm `secretflow` was free when checked. Sharing the name with
an established security project would confuse users and search, and invites a takedown request if a trademark exists.

## Method

Checked 2026-12-27, for each candidate:

- crates.io, npm and PyPI package names (HTTP 404 = free);
- GitHub organizations and repositories;
- a web search for products in secrets management, credential rotation and security tooling.

**Not checked:** trademark registers (USPTO, EUIPO, WIPO) and domain WHOIS. These need a human, and they come before
any public rename.

## Candidates

| Name | Registries (crates.io / npm / PyPI) | Conflicts found | Verdict |
|---|---|---|---|
| **GuardChange** | free / free / free | none found in the field; GitHub name free | **Recommended** |
| Rotagate | free / free / free | one unrelated repository; rotagate.com parked | Runner-up: the "-gate" suffix reads as a scandal |
| Keybaton | free / free / free | an active credential-broker repository (`78236650/keybaton`) in the same field | Rejected: too close |
| Baton, Rekey, Molt, Tessera, Lockstep, Rollcall, Watchword, Overlap | taken | — | Rejected |
| Cutover | — | a company | Rejected |
| Keyswap | — | a crypto token | Rejected |
| Relaykey, Changeover | — | weaker fit or crowded | Rejected |

## Recommendation: GuardChange

It says what the product does: it guards the change of a credential, so revocation waits until consumers have
adopted the new version. It is free on all three registries and on GitHub, and no conflicting product turned up. It
is longer than ideal (11 characters), so the CLI could ship as `guardchange` with a short alias.

## What a rename would involve (only after approval)

1. Trademark and domain check by the owner.
2. A minor release (1.x) that renames crates, the CLI binary and the npm package. The old binary name stays as an
   alias for one minor series, and the data format does not change. Under docs/compatibility.md, renaming the CLI
   command is a breaking change. Keeping `secretflow` as an alias avoids it.
3. Rename the GitHub repository (GitHub redirects the old URL). Existing releases and tags stay.
4. Publish to registries under the new name. Publishing is a separate decision from the rename.

No step here has been taken.
