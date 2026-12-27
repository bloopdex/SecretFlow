# ADR-002: Rust, one binary, modular monolith

- Status: accepted (2026-12-27)

**Context.** The product handles key material, must be simple to self-host, and BloopLab's Rust supply-chain gates
(cargo-deny, CodeQL, release workflows) exist from Vaultline and Weftcheck.

**Decision.** Rust 2024 workspace: `guardchange-core` (domain, crypto, policy, rotation, store, service) and
`guardchange` (one binary: `server` subcommands and the client CLI). HTTP: axum + tokio. Client: ureq (blocking).

**Why.** Memory safety for a credential-handling server; exhaustive matching over state machines; a single static
binary; `zeroize` for key buffers; audited RustCrypto AEADs already in the BloopLab supply chain.

**Trade-offs.** Smaller ecosystem of cloud SDKs for provider integrations than Go. Compile times.

**Alternatives.** Go (Vault's language; strong crypto stdlib; no sum types — the rotation machine would rely on
discipline); Kotlin/JVM (heavier runtime, weaker fit for a single binary).

**Revisit when** a needed provider integration has no maintained Rust client and cannot be done over HTTP.
