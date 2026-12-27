# ADR-001: Scope is the secret lifecycle; working name kept

- Status: accepted (2026-12-27)

**Context.** A self-hosted secrets manager risks being "another Vault" (SOT §5). Phase 0 found one gap: no surveyed tool
tracks per-consumer adoption of a new secret version and gates revocation of the old one on it. The working name
"SecretFlow" was also used by Ant Group's privacy-computing framework; ADR-014 renamed the product to GuardChange.

**Decision.** The product is the lifecycle (registry, rotation, adoption-gated revocation, audit). Storage is a
substrate built from standard constructions. The working name stays, as the owner asked, and the collision is an open
owner decision before any package-registry publication.

**Why.** It is the only part with real novelty, and it is what breaks in production.

**Trade-offs.** Feature breadth (PKI, many auth methods, HA) stays well below Vault/OpenBao.

**Alternatives.** A general-purpose Vault replacement (anti-clone); a plug-in for OpenBao (ties the lifecycle model to
Vault's path/lease model and Go, and loses the self-contained learning value).

**Revisit when** Vault/OpenBao/Infisical ship per-consumer adoption tracking.
