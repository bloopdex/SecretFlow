# ADR-003: Envelope encryption with XChaCha20-Poly1305 and an external master key

- Status: accepted (2026-12-27)

**Context.** Values must never be stored in plaintext; keys must be protected separately from data; master-key rotation
must not require re-encrypting every value.

**Decision.** A 32-byte random master key in a separate file. HKDF-SHA256 derives the KEK and the audit MAC key. Each
version gets a random 32-byte DEK; the value is sealed with XChaCha20-Poly1305 under the DEK and the DEK under the KEK.
AAD binds `path`, `version` and `key id`. Libraries: RustCrypto `chacha20poly1305` 0.10, `hkdf`, `sha2`, `zeroize`.

**Why.** 192-bit random nonces remove nonce-management state; per-version DEKs bound the data under any one key;
AAD prevents swapping sealed blobs between rows; key ids allow staged master-key rotation.

**Trade-offs.** No HSM/KMS in 1.x (the key file is the root of trust). Rust cannot guarantee no plaintext copies remain in
memory; buffers are zeroized on a best-effort basis.

**Alternatives.** AES-256-GCM (fine with per-version DEKs, but 96-bit nonces need more care and the crate choice gains
nothing); passphrase-derived master key via Argon2id (adds an unseal step — deferred, can wrap the key file later);
SQLCipher (encrypts pages, not values; key in the same process path; no per-value binding).

**Revisit when** KMS/HSM wrapping of the master key is needed (planned evolution).
