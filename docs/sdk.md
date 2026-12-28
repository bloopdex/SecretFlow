# SDKs

Both clients wrap the HTTP API (docs/api.md), refuse to send a token over plain HTTP to a non-loopback host, and
expose the server's stable error codes. From 1.10.1 the release workflow publishes both to crates.io and npm (D9); until the first upload is done
(EVOLUTION_STATUS.md), install from a release as shown below.

## Rust: `crates/guardchange-client`

```toml
guardchange-client = "1.10"
# or from the repository: { git = "https://github.com/bloopdex/guardchange", tag = "v1.10.1" }
```

```rust
let c = guardchange_client::Client::new("https://secrets.internal:8200".into(), Some(token), None)?;
let v = c.value("database/production", None)?;   // v.value: Zeroizing<String>; Debug prints <redacted>
connect_with(&v.value)?;
c.acknowledge("database/production", v.version)?; // adoption evidence for rotation
```

`Error { status: Option<u16>, code, message }`: `status` is `None` for `unreachable` and `invalid_config`. The third
argument of `Client::new` is a PEM file of trusted roots for a private CA. `get`/`post`/`delete` reach every other
endpoint.

## TypeScript: `sdk/typescript`

No runtime dependencies; Node ≥ 22.18, Deno and Bun.

```bash
npm install guardchange-client
```

The file on npm is the release asset `guardchange-client-X.Y.Z.tgz`, byte for byte: its `SHA256SUMS` line and
attestation verify it (SECURITY.md, *Verifying a release*). Each release (from 1.10.0) also attaches it, installable
with `npm install <release URL>`.

```ts
import { GuardChangeClient, GuardChangeError } from "guardchange-client";

const c = new GuardChangeClient({ server: "https://secrets.internal:8200", token: process.env.GUARDCHANGE_TOKEN });
const { version, value } = await c.value("database/production");
await connectWith(value);
await c.acknowledge("database/production", version);
```

Errors are `GuardChangeError` with `status` and `code` (`approval_required`, `not_found`, ...). For a private CA on
Node, set `NODE_EXTRA_CA_CERTS`. JavaScript cannot wipe strings from memory: keep values short-lived and never log
them.
