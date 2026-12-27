# Phase 0 — Research and feasibility

- Date: 2026-12-27
- Status: complete. Verdict: **BUILD — narrowed** (see §7).

## 1. Inputs and discrepancies

| Input | Finding |
|---|---|
| `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md` (1.0.45) | Read. SecretFlow is **not** in it: it lists 11 tool projects plus PaperFlow. The SOT is out of date and has to be amended at completion (handoff), not before there is evidence. |
| `BloopLab-Project-Lifecycle.md` | **Does not exist** in the workspace or the Logseq graph. Weftcheck recorded the same gap. The lifecycle is SOT §15 (stages, entry/exit), §16 (TODO method), §17 (ADR), §18 (evaluation). |
| Vaultline (`A:\BloopLab\Vaultline`, v3.x) | Rust workspace, cargo-deny + cargo-vet, fuzz workflow, release workflow with SHA256SUMS. Git refuses to read it on this machine (`safe.directory` ownership mismatch); its files were read directly. |
| DataWeave → **Weftcheck** (`A:\BloopLab\DataWeave`, v3.1.0) | The intake name "DataWeave" was renamed in Phase 0 over a name collision. Rust 2024 workspace, ADRs `docs/adr/NNN-*.md` with Context/Decision/Why/Trade-offs/Alternatives/Revisit, CI = fmt + clippy `-D warnings` + tests + cargo-deny, CodeQL, tag-driven release. Its server seals stored credentials with XChaCha20-Poly1305 and row-bound AAD (`weftcheck-server/src/crypto.rs`): SecretFlow reuses that pattern. |
| The prompt's phase list (0–13) vs SOT §15 | Compatible: SOT stages map onto Phases 0–10; 11–13 are SOT "EVOLUTION" rounds. |

## 2. The problem

Teams can already *store* secrets encrypted. What still breaks in practice is the **change** of a secret:

1. Nobody knows the full list of consumers of a credential, so rotation is risky and gets postponed.
2. Rotation tools flip the value and revoke the old one on a timer or immediately; a consumer that has not reloaded fails in production.
3. "Rotation done" is recorded when the new value was written, not when every consumer has moved to it.

Current guidance agrees on the procedure but leaves the bookkeeping to humans: Google Cloud's Secret Manager rotation
guidance says to remove an old version only once all applications have moved to the new one; HashiCorp's Well-Architected
guidance describes rotation as a blue/green change; AWS Secrets Manager uses staging labels (AWSPENDING/AWSCURRENT/
AWSPREVIOUS) with a `testSecret` step.

## 3. Existing tools (surveyed 2026-12-27)

| Tool | What it does well | Relevant gap for this problem |
|---|---|---|
| HashiCorp Vault (BSL) | Mature KV, dynamic DB credentials with leases, static-role rotation on a period/schedule, audit devices | Static-role rotation flips the password; Vault does not track which consumers read which version. Some rotation features are Enterprise-only. Heavy to operate (unseal, storage backend). |
| OpenBao (MPL-2.0 Vault fork; 2.7 released 2026-09, 2.8 next) | Same model as Vault, open governance; 2.7 adds PostgreSQL horizontal scalability, HSM/KMS-backed keys, control groups | Same as Vault on consumer adoption. |
| Infisical (MIT core) | Developer-friendly secret sync, dual-phase rotation for many providers (two credential sets with overlap) | Dual-phase gives overlap, but revocation of the old set is time-driven; no per-consumer adoption evidence. |
| Akeyless, Doppler (SaaS) | Hosted, integrations, change logs | Not self-hosted/local-first; same gap. |
| SOPS | Encrypted files in git, KMS/age | No distribution, no access tracking, no rotation. |
| Cloud secret managers (AWS/GCP/Azure) | Versions, staging labels, rotation lambdas | Per-cloud; "all applications moved" is left to the operator. |
| Kubernetes Secrets | Native distribution to pods | base64 at rest unless encryption is configured; no rotation, no adoption tracking. |

Search for a tool that records per-consumer adoption of a new secret version and gates revocation on it found none
(absence of evidence, stated as such). Infisical's "dual-phase" is the closest, and it is time-based.

## 4. Differentiation (and its limits)

**Hypothesis H.** A secrets manager that keeps a *consumer registry* — which identity fetched which version, and which
acknowledged it — can make rotation **adoption-gated**: the old version is revoked only when every registered consumer
has adoption evidence for the new one, or an operator overrides with a recorded reason.

What SecretFlow does **not** claim:

- Not stronger storage cryptography than Vault/OpenBao. It uses the same standard constructions.
- An acknowledgement or a fetch is **not** proof that a consumer stopped using the old credential. Only the credential's
  issuer (the database, the API provider) can prove that. SecretFlow reports *evidence levels* (`fetched`,
  `acknowledged`) and says what each one means; provider-side verification is a later capability.
- Not a replacement for Vault at scale (HA, many auth methods, PKI).

Evidence that would **disprove** H being useful: adoption tracking that needs consumers to change their code to work at
all. Mitigation: a plain fetch through the API/CLI/env-injection is already evidence; acknowledgement is optional.

## 5. Security research notes

- Authenticated encryption: XChaCha20-Poly1305 (192-bit random nonces, no nonce-counter state; draft-irtf-cfrg-xchacha),
  RustCrypto `chacha20poly1305` 0.10 — already used by Weftcheck. AES-256-GCM's 96-bit random-nonce limit (NIST SP
  800-38D: ≤ 2^32 invocations per key) is avoided by construction, and a fresh data key per version makes it moot.
- Envelope encryption: per-version data encryption key (DEK) wrapped by a key-encryption key (KEK) derived with
  HKDF-SHA256 (RFC 5869) from a master key kept outside the database.
- Tokens: 256-bit random bearer tokens; stored as SHA-256 digests. High-entropy tokens do not need a slow hash (OWASP
  Password Storage Cheat Sheet: slow hashes are for low-entropy passwords — Argon2id m=19 MiB, t=2, p=1 minimum). Human
  passwords are out of scope for the MVP.
- Audit integrity: HMAC-SHA256 hash chain keyed from the master key: an attacker with write access to the database but not
  to the key cannot forge or re-chain events; truncation of the tail is detected only against an external anchor (the
  last sequence/hash exported elsewhere) — documented limitation.
- Transport: TLS via rustls; plain HTTP is accepted only on loopback.

## 6. Feasibility

- Toolchain present: Rust 1.99, Node 26, gh (authenticated as `bloopdex`). Missing: Docker, Go, Python — irrelevant to a
  Rust single binary; CI runs on hosted runners.
- Every building block is a mature crate already in the BloopLab supply chain (rusqlite bundled, axum, tokio,
  chacha20poly1305, clap, ureq).
- Risk: scope. The prompt asks for 1.0 → 4.0 with a dashboard, dynamic credentials, agent and SDKs. Each release is only
  cut when its scope is real; nothing is version-bumped to hit a number.

## 7. Evaluation (SOT §18) and verdict

Anti-clone (SOT §5): "another Vault" is the risk. The project passes only in its narrowed form — the lifecycle and
adoption-gated rotation are the product; storage is a necessary substrate, not the pitch.

| Novelty | Usefulness | Depth | Learning | Reusability | Difficulty | Feasibility | Long-term | Open source | Ecosystem |
|---|---|---|---|---|---|---|---|---|---|
| 6 | 8 | 8 | 8 | 6 | 7 | 7 | 7 | 6 | 6 |

Average **6.9**, Usefulness 8, Feasibility 7 → **BUILD (narrowed)**. Ecosystem: Vaultline backups include credentials
(could read them from SecretFlow); EnvFP and ConfigLang Phase 4 ("Environments & Secrets") could reference secrets by path.
No edge is activated now.

## 8. Name

"SecretFlow" collides with **Ant Group's SecretFlow** (Apache-2.0 privacy-preserving computing framework; GitHub org
`secretflow`, PyPI `secretflow`). Different domain, but the same word space ("secret"), so search and package names
collide. The owner named the project explicitly; the name is kept as the working name and recorded as an **open owner
decision** before any package-registry publication (the same situation Weftcheck resolved by renaming).

## Sources (accessed 2026-12-27)

- Infisical secret rotation overview — https://infisical.com/docs/documentation/platform/secret-rotation/overview
- Vault database secrets engine — https://developer.hashicorp.com/vault/docs/secrets/databases
- Vault rotate secrets (Well-Architected) — https://developer.hashicorp.com/well-architected-framework/secure-systems/secrets/rotate-secrets
- Google Cloud Secret Manager rotation — https://docs.cloud.google.com/secret-manager/docs/rotation-recommendations
- OpenBao 2.7.0 release notes — https://openbao.org/community/release-notes/2-7-0/ ; InfoQ — https://infoq.com/news/2026/11/vault-fork-openbao-27
- OWASP Password Storage Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- RFC 5869 (HKDF), RFC 2104 (HMAC), NIST SP 800-38D (GCM nonce limits), draft-irtf-cfrg-xchacha
- Ant Group SecretFlow — https://github.com/secretflow , https://pypi.org/project/secretflow/
