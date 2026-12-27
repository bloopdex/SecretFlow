# SDKs

Both clients wrap the HTTP API (docs/api.md), refuse to send a token over plain HTTP to a non-loopback host, and
expose the server's stable error codes. Neither is on a package registry yet: the package name is an open decision.

## Rust: `crates/guardchange-client`

```toml
guardchange-client = { git = "https://github.com/bloopdex/guardchange" }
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

No runtime dependencies; runs as-is on Node ≥ 22.18, Deno and Bun.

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
