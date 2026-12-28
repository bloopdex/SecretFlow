# CLI reference

One binary, `guardchange`. `guardchange <command> --help` documents every flag.

## Global options

| Option | Env | Meaning |
|---|---|---|
| `--profile NAME` | `GUARDCHANGE_PROFILE` | configuration profile (default: the one `login` marked default) |
| `--server URL` | `GUARDCHANGE_SERVER` | server URL (default `http://127.0.0.1:8200`); overrides the profile's URL but not its token, so the profile's token goes to that server: use another profile for another server |
| — | `GUARDCHANGE_TOKEN` | token; overrides the profile (CI, containers) |
| `--ca-cert FILE` | `GUARDCHANGE_CA_CERT` | trust only this PEM CA/certificate for the server (stored in the profile by `login`) |
| `--json` | — | print the raw JSON response; errors as JSON on stderr |
| — | `GUARDCHANGE_CONFIG` | profile file (default `$XDG_CONFIG_HOME` / `%APPDATA%` / `~/.config` + `guardchange/config.json`, created `0600`) |

## Exit codes

`0` success · `1` failed · `2` usage or invalid request · `3` authentication or authorization · `4` not found or
revoked · `5` conflict (rotation in progress, adoption incomplete, file exists) · `6` server unreachable.

## Commands

```text
guardchange server init    [--data-dir D] [--master-key-file K] [--admin NAME]   # prints the admin token once
guardchange server run     [--data-dir D] [--listen ADDR] [--tls-cert C --tls-key K | --behind-tls-proxy] [--anchor-file A | --witness-file W] [--oidc-trust-file T]
guardchange server backup  [--data-dir D] --out FILE        # sealed copy, no key
guardchange server check-config [same options as run]      # read-only preflight: exit 1 if run would refuse or a setting is unsafe (ADR-018)
guardchange server check   [--data-dir D] [--anchor-file A | --witness-file W]   # open every version, verify the audit chain, token MACs, authorization seal and anchor
guardchange server anchor  [--data-dir D] (--anchor-file A | --witness-file W) [--reset --reason TEXT]   # record the audit head (ADR-015, ADR-022)
guardchange server reseal  --reason TEXT [--data-dir D]     # accept reviewed authorization rows after a broken seal, audited
guardchange server issue-token IDENTITY [--ttl-seconds N] [--data-dir D]   # offline recovery token, server stopped
guardchange rotation run PATH [--value-from-provider] [--adopt-within-days N] -- PROVIDER...   # stage, apply, verify, promote (ADR-023: generate)
guardchange rotation complete PATH [--force --reason TEXT] [-- PROVIDER...]   # revoke the old version; with a provider, then retire it at the target
guardchange server rotate-master-key [--data-dir D] [--master-key-file OLD] --new-master-key-file NEW [--anchor-file A | --witness-file W]   # server stopped

guardchange login [--url URL] [--profile NAME]              # token from GUARDCHANGE_TOKEN or stdin
guardchange status

guardchange secret create PATH --env ENV [--description T] [--max-age-days N] [--value-stdin | --generate LEN]
guardchange secret list | show PATH | versions PATH
guardchange secret get PATH [--version N]                   # value to stdout
guardchange secret rotate PATH [--value-stdin | --generate LEN] [--reason T] [--idempotency-key K] [--stage-only] [--adopt-within-days N]
guardchange secret revoke PATH --reason T [--version N]     # without --version: the whole secret
guardchange secret ack PATH --version N

guardchange rotation status PATH | list [--limit N] | promote PATH
guardchange rotation complete PATH [--force --reason T]     # exit 5 while consumers have not adopted
guardchange rotation cancel PATH --reason T
guardchange secret protect PATH                              # revoke/force/cancel/consumer remove/unprotect need a second approver
guardchange approval request PATH --operation OP [--version N] --reason T | list | approve ID | reject ID
guardchange secret revoke PATH … --break-glass               # admin only, audited as approval.bypassed
guardchange rotation complete PATH --force --reason T --break-glass
guardchange rotation run PATH [--generate LEN] [--reason T] [--adopt-within-days N] -- PROVIDER [ARGS...]

guardchange consumer list PATH | add PATH IDENTITY | remove PATH IDENTITY --reason T
guardchange identity create NAME --kind user|application|service | list | disable NAME | enable NAME
guardchange token create IDENTITY [--ttl-seconds N] [--description T] | list IDENTITY | revoke ID
                                       # without admin, only for yourself and never outliving your own token
guardchange token exchange --jwt-file FILE|- [--identity NAME]    # workload JWT for a short-lived token (ADR-020)
guardchange grant add IDENTITY --actions read,list --path 'database/*' [--env production] [--expires-in-seconds N]
guardchange grant list [IDENTITY] | remove ID
guardchange access inspect IDENTITY [--path PATH]
guardchange access review [--unused-days N]                 # who can do what, last use, findings (ADR-024; audited)
guardchange access simulate FILE                            # decisions a grants file would change; changes nothing
guardchange policy validate FILE                            # offline; JSON array of grants
guardchange audit list [--after SEQ] [--limit N] [--target PATH] | verify [--expect-seq N [--expect-mac M]]

guardchange run -e NAME=PATH[@VERSION] [-e …] -- COMMAND [ARGS…]
guardchange render PATH --out FILE [--version N] [--force]
guardchange agent --render PATH=FILE [--render …] [--interval SECS] [--once] [-- RELOAD [ARGS…]]
guardchange completions bash|zsh|fish|powershell|elvish
```

### Workload identity (ADR-020)

`guardchange token exchange --jwt-file FILE [--identity NAME]` exchanges a workload JWT (`-` reads it from stdin)
for a short-lived token, printed alone on stdout, like `token create`. It needs no GuardChange token. In GitHub
Actions, with `permissions: id-token: write`:

```bash
curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=guardchange" | jq -r .value > "$RUNNER_TEMP/jwt"
export GUARDCHANGE_TOKEN=$(guardchange token exchange --jwt-file "$RUNNER_TEMP/jwt")
```

## Handling of values and tokens

- Values are never accepted as command-line arguments (they would land in shell history and process listings): use
  `--value-stdin` or `--generate`.
- `secret get` writes the value to stdout with no decoration (a newline only on a terminal), so it can be piped.
- `run` passes values only to the child's environment and removes `GUARDCHANGE_TOKEN` from it.
- `render` writes through a temporary file and a rename, mode `0600` on Unix, and refuses to overwrite without `--force`.
- `token create` prints the token alone on stdout; the notice goes to stderr.
- The CLI refuses to send a token over plain `http://` to anything but a loopback address.
