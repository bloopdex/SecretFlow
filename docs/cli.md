# CLI reference

One binary, `secretflow`. `secretflow <command> --help` documents every flag.

## Global options

| Option | Env | Meaning |
|---|---|---|
| `--profile NAME` | `SECRETFLOW_PROFILE` | configuration profile (default: the one `login` marked default) |
| `--server URL` | `SECRETFLOW_SERVER` | server URL (default `http://127.0.0.1:8200`) |
| — | `SECRETFLOW_TOKEN` | token; overrides the profile (CI, containers) |
| `--ca-cert FILE` | `SECRETFLOW_CA_CERT` | trust only this PEM CA/certificate for the server (stored in the profile by `login`) |
| `--json` | — | print the raw JSON response; errors as JSON on stderr |
| — | `SECRETFLOW_CONFIG` | profile file (default `$XDG_CONFIG_HOME` / `%APPDATA%` / `~/.config` + `secretflow/config.json`, created `0600`) |

## Exit codes

`0` success · `1` failed · `2` usage or invalid request · `3` authentication or authorization · `4` not found or
revoked · `5` conflict (rotation in progress, adoption incomplete, file exists) · `6` server unreachable.

## Commands

```text
secretflow server init    [--data-dir D] [--master-key-file K] [--admin NAME]   # prints the admin token once
secretflow server run     [--data-dir D] [--listen ADDR] [--tls-cert C --tls-key K | --behind-tls-proxy]
secretflow server backup  [--data-dir D] --out FILE        # sealed copy, no key
secretflow server check   [--data-dir D]                   # open every version, verify the audit chain, token MACs and authorization seal
secretflow server reseal  --reason TEXT [--data-dir D]     # accept reviewed authorization rows after a broken seal, audited
secretflow server issue-token IDENTITY [--ttl-seconds N] [--data-dir D]   # offline recovery token, server stopped
secretflow server rotate-master-key [--data-dir D] [--master-key-file OLD] --new-master-key-file NEW   # server stopped

secretflow login [--url URL] [--profile NAME]              # token from SECRETFLOW_TOKEN or stdin
secretflow status

secretflow secret create PATH --env ENV [--description T] [--max-age-days N] [--value-stdin | --generate LEN]
secretflow secret list | show PATH | versions PATH
secretflow secret get PATH [--version N]                   # value to stdout
secretflow secret rotate PATH [--value-stdin | --generate LEN] [--reason T] [--idempotency-key K] [--stage-only] [--adopt-within-days N]
secretflow secret revoke PATH --reason T [--version N]     # without --version: the whole secret
secretflow secret ack PATH --version N

secretflow rotation status PATH | list [--limit N] | promote PATH
secretflow rotation complete PATH [--force --reason T]     # exit 5 while consumers have not adopted
secretflow rotation cancel PATH --reason T
secretflow secret protect PATH                              # revoke/force/cancel/consumer remove/unprotect need a second approver
secretflow approval request PATH --operation OP [--version N] --reason T | list | approve ID | reject ID
secretflow secret revoke PATH … --break-glass               # admin only, audited as approval.bypassed
secretflow rotation complete PATH --force --reason T --break-glass
secretflow rotation run PATH [--generate LEN] [--reason T] [--adopt-within-days N] -- PROVIDER [ARGS...]

secretflow consumer list PATH | add PATH IDENTITY | remove PATH IDENTITY --reason T
secretflow identity create NAME --kind user|application|service | list | disable NAME | enable NAME
secretflow token create IDENTITY [--ttl-seconds N] [--description T] | list IDENTITY | revoke ID
                                       # without admin, only for yourself and never outliving your own token
secretflow grant add IDENTITY --actions read,list --path 'database/*' [--env production] [--expires-in-seconds N]
secretflow grant list [IDENTITY] | remove ID
secretflow access inspect IDENTITY [--path PATH]
secretflow policy validate FILE                            # offline; JSON array of grants
secretflow audit list [--after SEQ] [--limit N] [--target PATH] | verify [--expect-seq N [--expect-mac M]]

secretflow run -e NAME=PATH[@VERSION] [-e …] -- COMMAND [ARGS…]
secretflow render PATH --out FILE [--version N] [--force]
secretflow agent --render PATH=FILE [--render …] [--interval SECS] [--once] [-- RELOAD [ARGS…]]
secretflow completions bash|zsh|fish|powershell|elvish
```

## Handling of values and tokens

- Values are never accepted as command-line arguments (they would land in shell history and process listings): use
  `--value-stdin` or `--generate`.
- `secret get` writes the value to stdout with no decoration (a newline only on a terminal), so it can be piped.
- `run` passes values only to the child's environment and removes `SECRETFLOW_TOKEN` from it.
- `render` writes through a temporary file and a rename, mode `0600` on Unix, and refuses to overwrite without `--force`.
- `token create` prints the token alone on stdout; the notice goes to stderr.
- The CLI refuses to send a token over plain `http://` to anything but a loopback address.
