# ADR-009: Native TLS with rustls and aws-lc-rs (post-quantum hybrid key exchange)

- Status: accepted (2026-12-27)

**Context.** Tokens and values cross the network. Requiring a reverse proxy for TLS made the secure setup the harder
one. Captured traffic of a secrets manager is worth storing for later decryption ("harvest now, decrypt later").
Weftcheck uses rustls with *ring* to avoid aws-lc's Windows build tools; rustls 0.23.48 deprecated ring's provider
because it has no post-quantum key exchange.

**Decision.** `server run --tls-cert/--tls-key` serves HTTPS through rustls with the aws-lc-rs provider (TLS 1.2 and 1.3;
default key-exchange preference X25519MLKEM768, then classical groups). Handshakes run in their own tasks with a 10 s
timeout. The CLI uses the same provider, trusts public roots by default and a given PEM with `--ca-cert`. The CLI refuses
to send a token over plain HTTP to a non-loopback host; the server refuses plain HTTP on non-loopback addresses unless
`--behind-tls-proxy`.

**Why.** Encryption in transit without extra infrastructure; post-quantum protection of recorded sessions at no
configuration cost; one crypto provider for server and client.

**Trade-offs.** aws-lc-sys is a C/assembly build (it compiled on the Windows development machine and on the three CI
images). No mutual TLS yet; no certificate hot reload (restart to rotate the certificate).

**Alternatives.** ring (no post-quantum, deprecated provider); terminating TLS only in a proxy (still supported, but no
longer required); native-tls (platform-dependent behaviour).

**Revisit when** mutual TLS is needed for workload identity, or certificate rotation without restart.
