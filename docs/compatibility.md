# Compatibility promise

From 1.0.0 GuardChange follows Semantic Versioning over the surfaces below. A major version is released only when one of
them must change incompatibly for a reason stated in an ADR; never to mark progress.

## Stable (a breaking change needs a new major version)

| Surface | Stable | Not covered |
|---|---|---|
| HTTP API `/v1` (docs/api.md) | paths, verbs, request fields, response fields, status codes, error `code` strings | new optional request fields, new response fields, new endpoints, wording of error `message` |
| CLI (docs/cli.md) | command and flag names, exit codes (0–6), `--json` output fields | human-readable text output, new commands and flags |
| Storage | a newer binary opens and migrates every older database in place; backups restore into the same or a newer version | downgrades: an older binary refuses a newer schema (`schema_too_new`) |
| Master key file | the `secretflow-master-key-v1:` format and key derivation | — |
| Ciphertext and audit chain | values sealed and events chained by any 1.x release stay readable and verifiable by later 1.x releases | — |
| Configuration | CLI profile file fields, environment variables (`GUARDCHANGE_SERVER`, `GUARDCHANGE_TOKEN`, `GUARDCHANGE_CONFIG`) | — |
| Legacy name (ADR-014) | through 1.x: the `secretflow` binary in release archives, `SECRETFLOW_*` variables when the `GUARDCHANGE_*` ones are unset, an existing `secretflow.db` and the old profile location | — |
| SDKs | public types and method signatures of `guardchange-client` and `sdk/typescript` | — |

## Not stable

- The dashboard's layout and URLs (`/ui/...`): it is a view over the stable API.
- Log line formats (structured fields may be added).
- Defaults that only tune behaviour (posture thresholds, sweep interval, agent interval), announced in the changelog.

## Security exceptions

A fix for a vulnerability may change behaviour in a minor or patch release when keeping the old behaviour would leave
users exposed (for example, refusing a request that was wrongly accepted). Such changes are marked **Security** in the
changelog.
