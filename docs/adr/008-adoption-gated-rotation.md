# ADR-008: Rotation is a persisted state machine; revocation is gated on consumer adoption

- Status: accepted (2026-12-27)

**Context.** Distributed rotation cannot be atomic. Revoking an old credential while a consumer still uses it causes an
outage; keeping it forever defeats rotation.

**Decision.** Rotation states `staged → adopting → adopted → completed` (plus `cancelled`), persisted per step. The
previous version stays fetchable while `adopting`. `adopted` is derived from the consumer registry: every registered
consumer has `fetched` or `acknowledged` evidence for the new version. Revoking the old version is refused before that,
unless forced with a reason (audited with the list of consumers without evidence). One open rotation per secret,
enforced by a unique index; `rotate` accepts an idempotency key.

**Why.** It turns "did everyone move?" from a guess into recorded evidence, and every step can be retried after a
crash.

**Trade-offs.** Evidence is about delivery, not usage: only the credential issuer can prove the old credential is no
longer used (provider-side verification is planned with provider integrations). Consumers that never register are
invisible — explicit registration is offered for that.

**Alternatives.** Time-based overlap (Infisical dual-phase; simple, blind to stragglers); immediate swap (Vault static
roles; outage risk).

**Revisit when** provider integrations can observe old-credential usage directly.
