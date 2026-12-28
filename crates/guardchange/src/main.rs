//! `guardchange`: the server (`guardchange server …`) and the client CLI in one binary (ADR-002). CLI reference:
//! docs/cli.md.

mod anchor;
mod client;
mod compat;
mod metrics;
mod oidc;
mod server;
mod witness;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use serde_json::{Value, json};
use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use client::{CliError, Client, Config, Profile, exit, q};
use guardchange_core::crypto::{Keyring, MasterKey};
use guardchange_core::model::Action;
use guardchange_core::service::Service;

#[derive(Parser)]
#[command(
    name = "guardchange",
    version,
    about = "Self-hosted secrets lifecycle management: storage, distribution, adoption-gated rotation, audit"
)]
struct Cli {
    /// Configuration profile (default: the profile marked default by `login`).
    #[arg(long, global = true, env = "GUARDCHANGE_PROFILE")]
    profile: Option<String>,
    /// Server URL (overrides the profile).
    #[arg(long, global = true, env = "GUARDCHANGE_SERVER")]
    server: Option<String>,
    /// Trust only this PEM CA/certificate for the server (private CA or self-signed); overrides the profile.
    #[arg(long, global = true, env = "GUARDCHANGE_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run and administer a server on this machine (works on local files, no network).
    #[command(subcommand)]
    Server(ServerCmd),
    /// Store a token for a server in a profile. The token is read from GUARDCHANGE_TOKEN or stdin.
    Login {
        #[arg(long, default_value = client::DEFAULT_SERVER)]
        url: String,
    },
    /// Who am I, what is rotating, what expires soon.
    Status,
    #[command(subcommand)]
    Secret(SecretCmd),
    #[command(subcommand)]
    Rotation(RotationCmd),
    /// Two-person approval for protected secrets (ADR-011).
    #[command(subcommand)]
    Approval(ApprovalCmd),
    #[command(subcommand)]
    Consumer(ConsumerCmd),
    #[command(subcommand)]
    Identity(IdentityCmd),
    #[command(subcommand)]
    Token(TokenCmd),
    #[command(subcommand)]
    Grant(GrantCmd),
    #[command(subcommand)]
    Access(AccessCmd),
    #[command(subcommand)]
    Policy(PolicyCmd),
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Run a command with secrets in its environment: `guardchange run -e DB_PASSWORD=database/production -- ./app`.
    Run {
        /// NAME=PATH[@VERSION], repeatable.
        #[arg(short = 'e', long = "env", required = true)]
        vars: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Keep files in sync with secrets: write each new version, run the reload command, then acknowledge it.
    Agent {
        /// PATH=FILE, repeatable. Files are written owner-only (mode 0600) on Unix; see docs/limitations.md for Windows.
        #[arg(long = "render", required = true)]
        renders: Vec<String>,
        /// Seconds between checks.
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// Run one check and exit with its result (for cron, systemd timers and tests).
        #[arg(long)]
        once: bool,
        /// Reload command (after `--`), run when a file changed. Acknowledgement waits for it to exit 0.
        #[arg(last = true)]
        reload: Vec<String>,
    },
    /// Write a secret value to a file, owner-only (mode 0600) on Unix; see docs/limitations.md for Windows.
    Render {
        path: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        version: Option<i64>,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Print shell completions.
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Create a database and a master key, and print the first admin token (once).
    Init {
        #[command(flatten)]
        loc: DataLoc,
        #[arg(long, default_value = "admin")]
        admin: String,
    },
    /// Serve the HTTP API.
    Run(ServeArgs),
    /// Check a server configuration without serving or writing anything (ADR-018): the same arguments as `run`.
    /// Exit 1 when `run` would refuse to start or a setting is unsafe; warnings alone exit 0.
    CheckConfig(ServeArgs),
    /// Write a consistent copy of the database. Values stay sealed; the master key is NOT included.
    Backup {
        #[command(flatten)]
        loc: DataLoc,
        #[arg(long)]
        out: PathBuf,
    },
    /// Open every stored version and verify the audit chain (use after restoring a backup).
    Check {
        #[command(flatten)]
        loc: DataLoc,
        /// Audit anchor file (ADR-015). Keep it where whoever can replace the database cannot.
        #[arg(long, env = "GUARDCHANGE_ANCHOR_FILE")]
        anchor_file: Option<PathBuf>,
        /// Audit witness (ADR-022), instead of --anchor-file: a JSON file naming S3-compatible storage that the server's
        /// credential can add to but not delete from.
        #[arg(long, env = "GUARDCHANGE_WITNESS_FILE", conflicts_with = "anchor_file")]
        witness_file: Option<PathBuf>,
    },
    /// Verify the audit chain and record its head in an anchor file outside the database (ADR-015). An existing anchor
    /// must be extended by the database; --reset accepts a database that does not (after a deliberate restore).
    Anchor {
        #[command(flatten)]
        loc: DataLoc,
        /// Keep it where whoever can replace the database cannot.
        #[arg(long, env = "GUARDCHANGE_ANCHOR_FILE", required_unless_present = "witness_file")]
        anchor_file: Option<PathBuf>,
        /// Audit witness (ADR-022), instead of --anchor-file: a JSON file naming S3-compatible storage that the server's
        /// credential can add to but not delete from.
        #[arg(long, env = "GUARDCHANGE_WITNESS_FILE", conflicts_with = "anchor_file")]
        witness_file: Option<PathBuf>,
        /// Accept the current database although it does not extend the anchor (server stopped). Audited.
        #[arg(long, requires = "reason")]
        reset: bool,
        #[arg(long, requires = "reset")]
        reason: Option<String>,
    },
    /// Check a backup file without changing it or the live data: a private temporary copy is opened with the master
    /// key (and migrated, as a restore would be) and checked like `server check`. Run it on every new backup.
    VerifyBackup {
        #[command(flatten)]
        loc: DataLoc,
        #[arg(long)]
        backup: PathBuf,
    },
    /// Offline recovery (server stopped): issue a token for an existing identity using the master key and the
    /// database directly. Audited. For a lost admin token or after `server check` reports failed tokens.
    IssueToken {
        #[command(flatten)]
        loc: DataLoc,
        identity: String,
        #[arg(long)]
        ttl_seconds: Option<i64>,
    },
    /// Offline recovery (server stopped) after `server check` reports a broken authorization seal: accept the current
    /// identities, grants, tokens, approvals and protection as they are, and seal them. Audited with the reason.
    /// Review them first, or restore a backup instead. Token rows that fail their own MAC stay refused.
    Reseal {
        #[command(flatten)]
        loc: DataLoc,
        #[arg(long)]
        reason: String,
    },
    /// Replace the master key (server stopped): writes a new key file, re-wraps every data key and re-chains the
    /// audit log in one transaction. --master-key-file names the current key.
    RotateMasterKey {
        #[command(flatten)]
        loc: DataLoc,
        /// Where to write the new key (must not exist).
        #[arg(long)]
        new_master_key_file: PathBuf,
        /// Check this audit anchor before, and anchor the re-chained log after (ADR-015).
        #[arg(long, env = "GUARDCHANGE_ANCHOR_FILE")]
        anchor_file: Option<PathBuf>,
        /// Audit witness (ADR-022), instead of --anchor-file: a JSON file naming S3-compatible storage that the server's
        /// credential can add to but not delete from.
        #[arg(long, env = "GUARDCHANGE_WITNESS_FILE", conflicts_with = "anchor_file")]
        witness_file: Option<PathBuf>,
    },
}

#[derive(Args)]
struct ServeArgs {
    #[command(flatten)]
    loc: DataLoc,
    #[arg(long, default_value = "127.0.0.1:8200", env = "GUARDCHANGE_LISTEN")]
    listen: SocketAddr,
    /// Allow plain HTTP on a non-loopback address because a TLS-terminating proxy is in front.
    /// As a variable: true or false (also yes/no, on/off, 1/0); anything else is refused, never read as true.
    #[arg(
        long,
        env = "GUARDCHANGE_BEHIND_TLS_PROXY",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_value = "false",
        default_missing_value = "true",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    behind_tls_proxy: bool,
    /// Serve HTTPS with this PEM certificate chain (requires --tls-key).
    #[arg(long, env = "GUARDCHANGE_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for --tls-cert.
    #[arg(long, env = "GUARDCHANGE_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Audit anchor file (ADR-015): refuse to start on a database rolled back behind it, and keep it current.
    /// Keep it where whoever can replace the database cannot. Create it first with `server anchor`.
    #[arg(long, env = "GUARDCHANGE_ANCHOR_FILE")]
    anchor_file: Option<PathBuf>,
    /// Audit witness (ADR-022), instead of --anchor-file: a JSON file naming S3-compatible storage that the server's
    /// credential can add to but not delete from.
    #[arg(long, env = "GUARDCHANGE_WITNESS_FILE", conflicts_with = "anchor_file")]
    witness_file: Option<PathBuf>,
    /// OIDC trust file (ADR-020): issuers whose workload tokens `POST /v1/auth/oidc` exchanges for short-lived
    /// tokens. Read at startup; keep it writable by root only.
    #[arg(long, env = "GUARDCHANGE_OIDC_TRUST_FILE")]
    oidc_trust_file: Option<PathBuf>,
}

#[derive(Args)]
struct DataLoc {
    /// Directory holding guardchange.db, or secretflow.db from 1.x (and master.key unless --master-key-file is given).
    #[arg(long, env = "GUARDCHANGE_DATA_DIR", default_value = ".")]
    data_dir: PathBuf,
    /// Master key file. Keep it apart from the database and its backups.
    #[arg(long, env = "GUARDCHANGE_MASTER_KEY_FILE")]
    master_key_file: Option<PathBuf>,
}

impl DataLoc {
    fn db(&self) -> PathBuf {
        compat::db_in(&self.data_dir)
    }
    fn key(&self) -> PathBuf {
        self.master_key_file
            .clone()
            .unwrap_or_else(|| self.data_dir.join("master.key"))
    }
    fn open(&self) -> Result<Service, CliError> {
        // Windows installs from 1.0 never restricted the data directory: the inherited ACL now flows to the key
        // and anything else in it (ADR-013). Unix data directories were created 0700 by init. Only a directory that
        // holds a database: with the default `--data-dir .`, any other working directory would lose its ACL.
        #[cfg(windows)]
        if self.db().is_file() {
            guardchange_core::store::restrict(&self.data_dir, 0o700)?;
        }
        let key = MasterKey::read(&self.key())?;
        Ok(Service::open(&self.db(), Keyring::new(&key, &[]))?)
    }
}

#[derive(Args)]
struct ValueSource {
    /// Read the value from stdin (values are never taken as arguments: they would land in shell history).
    #[arg(long, conflicts_with = "generate")]
    value_stdin: bool,
    /// Generate a random alphanumeric value of this length (default when no value is given: 32).
    #[arg(long)]
    generate: Option<usize>,
}

impl ValueSource {
    fn to_json(&self) -> Result<Value, CliError> {
        if self.value_stdin {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| CliError::new(exit::USAGE, format!("cannot read stdin: {e}")))?;
            let v = s
                .strip_suffix('\n')
                .map(|v| v.strip_suffix('\r').unwrap_or(v))
                .unwrap_or(&s)
                .to_owned();
            Ok(json!({"value": v}))
        } else {
            Ok(json!({"generate_length": self.generate}))
        }
    }
}

#[derive(Subcommand)]
enum SecretCmd {
    /// Create a secret with its first version.
    Create {
        path: String,
        #[arg(long = "env")]
        environment: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Rotation deadline: versions expire this many days after creation (reported by `status`).
        #[arg(long)]
        max_age_days: Option<i64>,
        #[command(flatten)]
        value: ValueSource,
    },
    List,
    /// Metadata, versions, consumers and the open rotation. Never the value.
    Show {
        path: String,
    },
    Versions {
        path: String,
    },
    /// Print the value to stdout.
    Get {
        path: String,
        #[arg(long)]
        version: Option<i64>,
    },
    /// Create a new version and open the adoption window (see `rotation`).
    Rotate {
        path: String,
        #[command(flatten)]
        value: ValueSource,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Keep the new version staged; promote later with `rotation promote`.
        #[arg(long)]
        stage_only: bool,
        /// Days consumers have to adopt; afterwards the rotation is reported as overdue (never auto-revoked).
        #[arg(long)]
        adopt_within_days: Option<i64>,
    },
    /// Revoke one version, or (without --version) the whole secret.
    Revoke {
        path: String,
        #[arg(long)]
        version: Option<i64>,
        #[arg(long)]
        reason: String,
        /// Emergency access on a protected secret: needs admin on the path; audited as approval.bypassed.
        #[arg(long)]
        break_glass: bool,
    },
    /// Require a second identity's approval for revocation, forced completion, cancelling a promoted rotation,
    /// removing a consumer and unprotecting.
    Protect {
        path: String,
    },
    /// Tell the server this identity has loaded a version (adoption evidence).
    Ack {
        path: String,
        #[arg(long)]
        version: i64,
    },
}

#[derive(Subcommand)]
enum RotationCmd {
    /// Adoption status of the open (or latest) rotation of a secret.
    Status {
        path: String,
    },
    List {
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    Promote {
        path: String,
    },
    /// Revoke the old version. Refused until every registered consumer adopted, unless --force with --reason. With a
    /// provider after `--`, then runs `PROVIDER... retire` with the current value on stdin so the target system stops
    /// accepting the old credential (ADR-023); on an already completed rotation it runs retire again.
    Complete {
        path: String,
        #[arg(long)]
        force: bool,
        #[arg(long, default_value = "")]
        reason: String,
        /// Emergency access on a protected secret: needs admin on the path; audited as approval.bypassed.
        #[arg(long, requires = "force")]
        break_glass: bool,
        /// Optional provider command (after `--`); `retire` is appended as its last argument.
        #[arg(last = true)]
        provider: Vec<String>,
    },
    Cancel {
        path: String,
        #[arg(long)]
        reason: String,
        /// Emergency access on a protected secret: needs admin on the path; audited as approval.bypassed.
        #[arg(long)]
        break_glass: bool,
    },
    /// Rotate through a provider plug-in: stage a generated value, run `PROVIDER... apply` then `PROVIDER... verify`
    /// with the new value on stdin, and promote when both succeed. After a failure the version stays staged: rerun to
    /// resume with the same value, or `rotation cancel`.
    Run {
        path: String,
        #[arg(long, default_value_t = 32)]
        generate: usize,
        #[arg(long, default_value = "provider rotation")]
        reason: String,
        #[arg(long)]
        adopt_within_days: Option<i64>,
        /// Let the provider compose the new value: `PROVIDER... generate` gets the current value on stdin and prints
        /// the new one, which is staged as is (ADR-023). Instead of --generate.
        #[arg(long, conflicts_with = "generate")]
        value_from_provider: bool,
        /// The provider command (after `--`); `apply` or `verify` is appended as its last argument.
        #[arg(required = true, last = true)]
        provider: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ApprovalCmd {
    /// Ask another identity to approve an operation on a protected secret.
    Request {
        path: String,
        /// secret.revoke, version.revoke, rotation.force_complete or secret.unprotect
        #[arg(long)]
        operation: String,
        #[arg(long)]
        version: Option<i64>,
        #[arg(long)]
        reason: String,
    },
    List,
    /// Approve and run the operation now (you cannot approve your own request).
    Approve {
        id: i64,
    },
    Reject {
        id: i64,
    },
}

#[derive(Subcommand)]
enum ConsumerCmd {
    List {
        path: String,
    },
    /// Register a consumer before its first fetch, so rotation waits for it.
    Add {
        path: String,
        identity: String,
    },
    Remove {
        path: String,
        identity: String,
        #[arg(long)]
        reason: String,
        /// Emergency access on a protected secret: needs admin on the path; audited as approval.bypassed.
        #[arg(long)]
        break_glass: bool,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    Create {
        name: String,
        #[arg(long, value_parser = ["user", "application", "service"])]
        kind: String,
    },
    List,
    Disable {
        name: String,
    },
    Enable {
        name: String,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token (printed once).
    Create {
        identity: String,
        #[arg(long)]
        ttl_seconds: Option<i64>,
        #[arg(long, default_value = "")]
        description: String,
    },
    List {
        identity: String,
    },
    Revoke {
        id: i64,
    },
    /// Exchange a workload OIDC token (a JWT from CI or an orchestrator) for a short-lived token (ADR-020).
    /// Prints the token. Needs no GuardChange token.
    Exchange {
        /// File holding the JWT; `-` reads it from stdin.
        #[arg(long)]
        jwt_file: PathBuf,
        /// Choose among the trust rules the JWT matches.
        #[arg(long)]
        identity: Option<String>,
    },
}

#[derive(Subcommand)]
enum GrantCmd {
    Add {
        identity: String,
        /// Comma-separated: read,list,write,rotate,revoke,admin,audit
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        /// Pattern: exact path, `*` for one segment, trailing `**` for any depth.
        #[arg(long)]
        path: String,
        #[arg(long = "env")]
        environment: Option<String>,
        #[arg(long)]
        expires_in_seconds: Option<i64>,
    },
    List {
        identity: Option<String>,
    },
    Remove {
        id: i64,
    },
}

#[derive(Subcommand)]
enum AccessCmd {
    /// Explain what an identity may do (optionally on one secret path).
    Inspect {
        identity: String,
        #[arg(long)]
        path: Option<String>,
    },
    /// Every identity, its tokens and grants, with when the audit log last shows them used; findings for idle
    /// identities, unused or expired grants, tokens without expiry (ADR-024). Recorded in the audit log.
    Review {
        /// Access unused for this many days is reported.
        #[arg(long, default_value_t = 90)]
        unused_days: i64,
    },
    /// Show what would change if the identities in a grants file (the format `policy validate` reads) held exactly
    /// those grants: every decision gained or lost, and the grants to remove and add. Changes nothing.
    Simulate { file: PathBuf },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Validate a grants file (JSON array of {identity, actions, path, environment?}) offline.
    Validate { file: PathBuf },
}

#[derive(Subcommand)]
enum AuditCmd {
    List {
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long, default_value_t = 100)]
        limit: i64,
        /// Only events for this target (and paths below it).
        #[arg(long)]
        target: Option<String>,
    },
    /// Verify the HMAC chain. Pass a previously exported anchor (--expect-seq, --expect-mac) to detect truncation and
    /// rewriting.
    Verify {
        #[arg(long)]
        expect_seq: Option<i64>,
        #[arg(long, requires = "expect_seq")]
        expect_mac: Option<String>,
    },
}

fn main() {
    // The one TLS provider for server and client (see the workspace Cargo.toml).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::from_arg_matches(&compat::legacy_env(Cli::command()).get_matches()).unwrap_or_else(|e| e.exit());
    let json_out = cli.json;
    let code = match run(cli) {
        Ok(()) => 0,
        Err(e) => {
            if json_out {
                eprintln!("{}", json!({"error": e.message, "exit_code": e.code}));
            } else {
                eprintln!("error: {}", e.message);
            }
            e.code
        }
    };
    std::process::exit(code);
}

struct Out {
    json: bool,
}

impl Out {
    /// JSON mode prints the raw response; human mode prints `human(value)`.
    fn show(&self, v: &Value, human: impl FnOnce(&Value) -> String) {
        if self.json {
            println!("{}", serde_json::to_string_pretty(v).expect("JSON"));
        } else {
            // Nothing to say: print nothing, so a token printed after it is the whole of stdout.
            let text = human(v);
            if !text.is_empty() {
                println!("{text}");
            }
        }
    }
}

fn client(cli: &Cli) -> Result<Client, CliError> {
    let cfg = Config::load()?;
    let name = cli.profile.clone().or(cfg.default.clone());
    let profile = name.as_ref().and_then(|n| cfg.profiles.get(n)).cloned();
    if let (Some(n), None) = (&cli.profile, &profile) {
        return Err(CliError::new(
            exit::USAGE,
            format!("no profile named '{n}'; run `guardchange login --profile {n}`"),
        ));
    }
    let server = cli
        .server
        .clone()
        .or(profile.as_ref().map(|p| p.server.clone()))
        .unwrap_or_else(|| client::DEFAULT_SERVER.into());
    let token = compat::var("TOKEN")
        .filter(|t| !t.is_empty())
        .or(profile.as_ref().and_then(|p| p.token.clone()));
    let ca = cli.ca_cert.clone().or(profile.and_then(|p| p.ca_cert));
    Ok(Client::new(server, token, ca.as_deref())?)
}

fn run(cli: Cli) -> Result<(), CliError> {
    let out = Out { json: cli.json };
    match &cli.cmd {
        Cmd::Server(cmd) => return server_cmd(cmd, &out),
        Cmd::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), "guardchange", &mut std::io::stdout());
            return Ok(());
        }
        Cmd::Policy(PolicyCmd::Validate { file }) => return policy_validate(file, &out),
        Cmd::Login { url } => return login(&cli, url, &out),
        _ => {}
    }
    let c = client(&cli)?;
    match cli.cmd {
        Cmd::Status => {
            let v = c.get("/v1/status")?;
            out.show(&v, |v| {
                let mut s = format!(
                    "identity  {} ({})\nserver    {} {}\nsecrets   {} visible\n",
                    v["identity"].as_str().unwrap_or("?"),
                    v["kind"].as_str().unwrap_or("?"),
                    c.server,
                    v["server_version"].as_str().unwrap_or("?"),
                    v["visible_secrets"]
                );
                for r in v["open_rotations"].as_array().into_iter().flatten() {
                    s += &format!(
                        "rotating  {} v{}→v{} {} ({}/{} consumers adopted)\n",
                        r["path"].as_str().unwrap_or(""),
                        r["from_version"],
                        r["to_version"],
                        r["state"].as_str().unwrap_or(""),
                        r["consumers_adopted"],
                        r["consumers_total"]
                    );
                }
                for e in v["expiring"].as_array().into_iter().flatten() {
                    let what = if e["expired"].as_bool() == Some(true) {
                        "EXPIRED"
                    } else {
                        "expires"
                    };
                    s += &format!(
                        "{what:9} {} v{} at {}\n",
                        e["path"].as_str().unwrap_or(""),
                        e["version"],
                        ts(&e["expires_at"])
                    );
                }
                for f in v["posture"].as_array().into_iter().flatten() {
                    s += &format!(
                        "posture   {}: {}\n",
                        f["path"].as_str().unwrap_or(""),
                        f["detail"].as_str().unwrap_or("")
                    );
                }
                s.trim_end().to_owned()
            });
        }
        Cmd::Secret(cmd) => secret_cmd(&c, cmd, &out)?,
        Cmd::Rotation(cmd) => rotation_cmd(&c, cmd, &out)?,
        Cmd::Approval(cmd) => {
            let v = match cmd {
                ApprovalCmd::Request {
                    path,
                    operation,
                    version,
                    reason,
                } => c.post(
                    "/v1/approvals",
                    &json!({"path": path, "operation": operation, "version": version, "reason": reason}),
                )?,
                ApprovalCmd::List => c.get("/v1/approvals")?,
                ApprovalCmd::Approve { id } => c.post(&format!("/v1/approvals/{id}:approve"), &json!({}))?,
                ApprovalCmd::Reject { id } => c.post(&format!("/v1/approvals/{id}:reject"), &json!({}))?,
            };
            let rows = if v.is_array() { v.clone() } else { json!([v]) };
            out.show(&v, |_| {
                table(
                    &[
                        "ID",
                        "PATH",
                        "OPERATION",
                        "STATE",
                        "REQUESTED BY",
                        "DECIDED BY",
                        "EXPIRES",
                    ],
                    &rows,
                    |a| {
                        vec![
                            a["id"].to_string(),
                            s(&a["path"]),
                            match a["version"].as_i64() {
                                Some(n) => format!("{} v{n}", s(&a["operation"])),
                                None => s(&a["operation"]),
                            },
                            s(&a["state"]),
                            s(&a["requested_by"]),
                            a["decided_by"].as_str().unwrap_or("-").to_owned(),
                            ts(&a["expires_at"]),
                        ]
                    },
                )
            });
        }
        Cmd::Consumer(cmd) => match cmd {
            ConsumerCmd::List { path } => {
                let v = c.get(&format!("/v1/secrets/{}", q(&path)))?;
                out.show(&v["consumers"], consumers_table);
            }
            ConsumerCmd::Add { path, identity } => {
                c.post(
                    &format!("/v1/secrets/{}:register", q(&path)),
                    &json!({"identity": identity}),
                )?;
                out.show(&json!({"ok": true}), |_| {
                    format!("{identity} is a registered consumer of {path}")
                });
            }
            ConsumerCmd::Remove {
                path,
                identity,
                reason,
                break_glass,
            } => {
                c.post(
                    &format!("/v1/secrets/{}:deregister", q(&path)),
                    &json!({"identity": identity, "reason": reason, "break_glass": break_glass}),
                )?;
                out.show(&json!({"ok": true}), |_| {
                    format!("{identity} removed from the consumers of {path}")
                });
            }
        },
        Cmd::Identity(cmd) => match cmd {
            IdentityCmd::Create { name, kind } => {
                let v = c.post("/v1/identities", &json!({"name": name, "kind": kind}))?;
                out.show(&v, |v| {
                    format!(
                        "created {} identity {}",
                        v["kind"].as_str().unwrap_or(""),
                        v["name"].as_str().unwrap_or("")
                    )
                });
            }
            IdentityCmd::List => {
                let v = c.get("/v1/identities")?;
                out.show(&v, |v| {
                    table(&["NAME", "KIND", "STATE"], v, |i| {
                        vec![
                            s(&i["name"]),
                            s(&i["kind"]),
                            if i["disabled"].as_bool() == Some(true) {
                                "disabled".into()
                            } else {
                                "active".into()
                            },
                        ]
                    })
                });
            }
            IdentityCmd::Disable { name } => {
                c.post(&format!("/v1/identities/{}:disable", q(&name)), &json!({}))?;
                out.show(&json!({"disabled": true}), |_| {
                    format!("{name} disabled: its tokens no longer authenticate")
                });
            }
            IdentityCmd::Enable { name } => {
                c.post(&format!("/v1/identities/{}:enable", q(&name)), &json!({}))?;
                out.show(&json!({"disabled": false}), |_| format!("{name} enabled"));
            }
        },
        Cmd::Token(cmd) => match cmd {
            TokenCmd::Create {
                identity,
                ttl_seconds,
                description,
            } => {
                let v = c.post(
                    &format!("/v1/identities/{}/tokens", q(&identity)),
                    &json!({"ttl_seconds": ttl_seconds, "description": description}),
                )?;
                // The token goes to stdout alone so it can be piped; the notice goes to stderr.
                if out.json {
                    out.show(&v, |_| String::new())
                } else {
                    eprintln!("token {} for {} (shown once; store it now)", v["id"], identity);
                    println!("{}", s(&v["token"]));
                }
            }
            TokenCmd::List { identity } => {
                let v = c.get(&format!("/v1/identities/{}/tokens", q(&identity)))?;
                out.show(&v, |v| {
                    table(&["ID", "DESCRIPTION", "CREATED", "EXPIRES", "STATE"], v, |t| {
                        vec![
                            t["id"].to_string(),
                            s(&t["description"]),
                            ts(&t["created_at"]),
                            ts(&t["expires_at"]),
                            if t["revoked"].as_bool() == Some(true) {
                                "revoked".into()
                            } else {
                                "active".into()
                            },
                        ]
                    })
                });
            }
            TokenCmd::Exchange { jwt_file, identity } => {
                // The JWT is a credential and the answer is a token: the guard in `Client::new` only covers a token.
                if c.server.to_ascii_lowercase().starts_with("http://")
                    && !guardchange_client::is_loopback_url(&c.server)
                {
                    return Err(CliError::new(
                        exit::USAGE,
                        "refusing to send a JWT over plain HTTP to a non-loopback server; use https://",
                    ));
                }
                let mut jwt = zeroize::Zeroizing::new(String::new());
                let read = if jwt_file.as_os_str() == "-" {
                    std::io::stdin().read_to_string(&mut jwt).map(|_| ())
                } else {
                    std::fs::File::open(&jwt_file).and_then(|mut f| f.read_to_string(&mut jwt).map(|_| ()))
                };
                read.map_err(|e| CliError::new(exit::USAGE, format!("cannot read {}: {e}", jwt_file.display())))?;
                let v = c.post("/v1/auth/oidc", &json!({"token": jwt.trim(), "identity": identity}))?;
                if out.json {
                    out.show(&v, |_| String::new())
                } else {
                    eprintln!(
                        "token {} for {} expires at {} (shown once)",
                        v["id"],
                        s(&v["identity"]),
                        ts(&v["expires_at"])
                    );
                    println!("{}", s(&v["token"]));
                }
            }
            TokenCmd::Revoke { id } => {
                c.post(&format!("/v1/tokens/{id}:revoke"), &json!({}))?;
                out.show(&json!({"revoked": true}), |_| format!("token {id} revoked"));
            }
        },
        Cmd::Grant(cmd) => match cmd {
            GrantCmd::Add {
                identity,
                actions,
                path,
                environment,
                expires_in_seconds,
            } => {
                for a in &actions {
                    Action::parse(a)?;
                }
                let expires_at = expires_in_seconds.map(|s| guardchange_core::model::now() + s);
                let v = c.post(
                    "/v1/grants",
                    &json!({"identity": identity, "actions": actions, "path": path,
                    "environment": environment, "expires_at": expires_at}),
                )?;
                out.show(&v, |v| format!("grant {} added", v["id"]));
            }
            GrantCmd::List { identity } => {
                let path = match &identity {
                    Some(i) => format!("/v1/grants?identity={}", q(i)),
                    None => "/v1/grants".into(),
                };
                let v = c.get(&path)?;
                out.show(&v, grants_table);
            }
            GrantCmd::Remove { id } => {
                c.delete(&format!("/v1/grants/{id}"))?;
                out.show(&json!({"deleted": true}), |_| format!("grant {id} removed"));
            }
        },
        Cmd::Access(AccessCmd::Review { unused_days }) => {
            let v = c.get(&format!("/v1/access:review?unused_days={unused_days}"))?;
            out.show(&v, review_text);
        }
        Cmd::Access(AccessCmd::Simulate { file }) => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| CliError::new(exit::USAGE, format!("cannot read {}: {e}", file.display())))?;
            let grants: Value = serde_json::from_str(&text)
                .map_err(|e| CliError::new(exit::USAGE, format!("{}: {e}", file.display())))?;
            let v = c.post("/v1/access:simulate", &json!({ "grants": grants }))?;
            out.show(&v, simulation_text);
        }
        Cmd::Access(AccessCmd::Inspect { identity, path }) => {
            let url = match &path {
                Some(p) => format!("/v1/access/{}?path={}", q(&identity), q(p)),
                None => format!("/v1/access/{}", q(&identity)),
            };
            let v = c.get(&url)?;
            out.show(&v, |v| {
                let mut o = format!(
                    "{} ({}){}\n\ngrants:\n{}",
                    s(&v["identity"]["name"]),
                    s(&v["identity"]["kind"]),
                    if v["identity"]["disabled"].as_bool() == Some(true) {
                        " DISABLED"
                    } else {
                        ""
                    },
                    grants_table(&v["grants"])
                );
                if let Some(p) = v["path"].as_str() {
                    o += &format!(
                        "\n\ndecisions for {p} (environment: {}):\n",
                        v["environment"].as_str().unwrap_or("unknown")
                    );
                    for d in v["decisions"].as_array().into_iter().flatten() {
                        o += &format!(
                            "  {:7} {:5}  {}\n",
                            s(&d[0]),
                            if d[1]["allowed"].as_bool() == Some(true) {
                                "allow"
                            } else {
                                "deny"
                            },
                            s(&d[1]["reason"])
                        );
                    }
                }
                o.trim_end().to_owned()
            });
        }
        Cmd::Audit(cmd) => match cmd {
            AuditCmd::List { after, limit, target } => {
                let mut url = format!("/v1/audit?after={after}&limit={limit}");
                if let Some(t) = &target {
                    url += &format!("&target={}", q(t));
                }
                let v = c.get(&url)?;
                out.show(&v, |v| {
                    table(&["SEQ", "TIME", "ACTOR", "ACTION", "TARGET", "OUTCOME"], v, |e| {
                        vec![
                            e["seq"].to_string(),
                            ts(&e["at"]),
                            s(&e["actor"]),
                            s(&e["action"]),
                            s(&e["target"]),
                            s(&e["outcome"]),
                        ]
                    })
                });
            }
            AuditCmd::Verify { expect_seq, expect_mac } => {
                let mut url = match expect_seq {
                    Some(n) => format!("/v1/audit/verify?expect_seq={n}"),
                    None => "/v1/audit/verify".into(),
                };
                if let Some(m) = expect_mac {
                    url += &format!("&expect_mac={}", q(&m));
                }
                let v = c.get(&url)?;
                let okay = v["ok"].as_bool() == Some(true);
                out.show(&v, |v| {
                    if okay {
                        format!(
                            "audit chain intact: {} events\nanchor: seq {} mac {}",
                            v["events"],
                            v["head_seq"],
                            s(&v["head_mac"])
                        )
                    } else {
                        format!(
                            "AUDIT CHAIN BROKEN at event {}: {}",
                            v["first_failure"],
                            s(&v["problem"])
                        )
                    }
                });
                if !okay {
                    return Err(CliError::new(exit::FAILED, "audit verification failed"));
                }
            }
        },
        Cmd::Run { vars, command } => return run_with_env(&c, &vars, &command),
        Cmd::Agent {
            renders,
            interval,
            once,
            reload,
        } => return agent(&c, &renders, interval, once, &reload),
        Cmd::Render {
            path,
            out: file,
            version,
            force,
        } => {
            let v = fetch(&c, &path, version)?;
            write_private(&file, s(&v["value"]).as_bytes(), force)?;
            eprintln!("wrote {} v{} to {}", path, v["version"], file.display());
        }
        Cmd::Server(_) | Cmd::Completions { .. } | Cmd::Policy(_) | Cmd::Login { .. } => unreachable!("handled above"),
    }
    Ok(())
}

fn fetch(c: &Client, path: &str, version: Option<i64>) -> Result<Value, CliError> {
    let url = match version {
        Some(n) => format!("/v1/secrets/{}:value?version={n}", q(path)),
        None => format!("/v1/secrets/{}:value", q(path)),
    };
    Ok(c.get(&url)?)
}

fn secret_cmd(c: &Client, cmd: SecretCmd, out: &Out) -> Result<(), CliError> {
    match cmd {
        SecretCmd::Create {
            path,
            environment,
            description,
            max_age_days,
            value,
        } => {
            let mut body = value.to_json()?;
            body["path"] = json!(path);
            body["environment"] = json!(environment);
            body["description"] = json!(description);
            body["max_age_days"] = json!(max_age_days);
            let v = c.post("/v1/secrets", &body)?;
            out.show(&v, |v| {
                format!(
                    "created {} (environment {}) version {}",
                    s(&v["path"]),
                    s(&v["environment"]),
                    v["current_version"]
                )
            });
        }
        SecretCmd::List => {
            let v = c.get("/v1/secrets")?;
            out.show(&v, |v| {
                table(&["PATH", "ENVIRONMENT", "STATE", "CURRENT", "UPDATED"], v, |x| {
                    vec![
                        s(&x["path"]),
                        s(&x["environment"]),
                        s(&x["state"]),
                        x["current_version"].to_string(),
                        ts(&x["updated_at"]),
                    ]
                })
            });
        }
        SecretCmd::Show { path } => {
            let v = c.get(&format!("/v1/secrets/{}", q(&path)))?;
            out.show(&v, |v| {
                let mut o = format!("path         {}\nenvironment  {}\nstate        {}\nowner        {}\ncurrent      v{}\nmax age      {}\n",
                    s(&v["path"]), s(&v["environment"]), s(&v["state"]), s(&v["owner"]), v["current_version"],
                    v["max_age_days"].as_i64().map_or("none".into(), |d| format!("{d} days")));
                if !s(&v["description"]).is_empty() {
                    o += &format!("description  {}\n", s(&v["description"]));
                }
                o += &format!("\nversions:\n{}\n\nconsumers:\n{}", versions_table(&v["versions"]), consumers_table(&v["consumers"]));
                if v["rotation"].is_object() {
                    o += &format!("\n\nopen rotation:\n{}", rotation_text(&v["rotation"]));
                }
                o
            });
        }
        SecretCmd::Versions { path } => {
            let v = c.get(&format!("/v1/secrets/{}", q(&path)))?;
            out.show(&v["versions"], versions_table);
        }
        SecretCmd::Get { path, version } => {
            let v = fetch(c, &path, version)?;
            if out.json {
                out.show(&v, |_| String::new())
            } else {
                use std::io::Write;
                let mut so = std::io::stdout();
                let _ = so.write_all(s(&v["value"]).as_bytes());
                if so.is_terminal() {
                    let _ = so.write_all(b"\n");
                }
            }
        }
        SecretCmd::Rotate {
            path,
            value,
            reason,
            idempotency_key,
            stage_only,
            adopt_within_days,
        } => {
            let mut body = value.to_json()?;
            body["reason"] = json!(reason);
            body["idempotency_key"] = json!(idempotency_key);
            body["stage_only"] = json!(stage_only);
            body["adopt_within_days"] = json!(adopt_within_days);
            let v = c.post(&format!("/v1/secrets/{}:rotate", q(&path)), &body)?;
            out.show(&v, rotation_text);
        }
        SecretCmd::Protect { path } => {
            c.post(&format!("/v1/secrets/{}:protect", q(&path)), &json!({}))?;
            out.show(&json!({"protected": true}), |_| {
                format!("{path} is protected: revocation and forced completion now need a second approver")
            });
        }
        SecretCmd::Revoke {
            path,
            version,
            reason,
            break_glass,
        } => {
            c.post(
                &format!("/v1/secrets/{}:revoke", q(&path)),
                &json!({"version": version, "reason": reason, "break_glass": break_glass}),
            )?;
            out.show(&json!({"revoked": true}), |_| match version {
                Some(n) => format!("revoked {path} v{n}"),
                None => format!("revoked {path}: every version is revoked"),
            });
        }
        SecretCmd::Ack { path, version } => {
            let v = c.post(&format!("/v1/secrets/{}:ack", q(&path)), &json!({"version": version}))?;
            out.show(&v, |_| format!("acknowledged {path} v{version}"));
        }
    }
    Ok(())
}

fn rotation_cmd(c: &Client, cmd: RotationCmd, out: &Out) -> Result<(), CliError> {
    let v = match cmd {
        RotationCmd::Status { path } => c.get(&format!("/v1/secrets/{}:rotation", q(&path)))?,
        RotationCmd::List { limit } => {
            let v = c.get(&format!("/v1/rotations?limit={limit}"))?;
            out.show(&v, |v| {
                table(&["ID", "PATH", "FROM", "TO", "STATE", "ADOPTED", "UPDATED"], v, |r| {
                    vec![
                        r["id"].to_string(),
                        s(&r["path"]),
                        r["from_version"].to_string(),
                        r["to_version"].to_string(),
                        s(&r["state"]),
                        format!("{}/{}", r["consumers_adopted"], r["consumers_total"]),
                        ts(&r["updated_at"]),
                    ]
                })
            });
            return Ok(());
        }
        RotationCmd::Promote { path } => c.post(&format!("/v1/secrets/{}:promote", q(&path)), &json!({}))?,
        RotationCmd::Complete {
            path,
            force,
            reason,
            break_glass,
            provider,
        } => {
            let done = c.post(
                &format!("/v1/secrets/{}:complete", q(&path)),
                &json!({"force": force, "reason": reason, "break_glass": break_glass}),
            );
            if provider.is_empty() {
                done?
            } else {
                retire(c, &path, done, &provider)?
            }
        }
        RotationCmd::Cancel {
            path,
            reason,
            break_glass,
        } => c.post(
            &format!("/v1/secrets/{}:cancel", q(&path)),
            &json!({"reason": reason, "break_glass": break_glass}),
        )?,
        RotationCmd::Run {
            path,
            generate,
            reason,
            adopt_within_days,
            value_from_provider,
            provider,
        } => {
            let new = NewRotation {
                generate,
                from_provider: value_from_provider,
                reason: &reason,
                adopt_within_days,
            };
            provider_rotation(c, &path, &new, &provider)?
        }
    };
    out.show(&v, rotation_text);
    Ok(())
}

/// Stage (or resume a staged rotation), apply and verify through the provider, then promote. Never cancels on its
/// own: after a failed apply the target system may already hold the new value, so the staged version must survive.
struct NewRotation<'a> {
    generate: usize,
    from_provider: bool,
    reason: &'a str,
    adopt_within_days: Option<i64>,
}

fn provider_rotation(c: &Client, path: &str, new: &NewRotation, provider: &[String]) -> Result<Value, CliError> {
    let p = q(path);
    let latest = match c.get(&format!("/v1/secrets/{p}:rotation")) {
        Ok(v) => Some(v),
        Err(e) if e.status == Some(404) => None, // never rotated, or not visible: the rotate call decides
        Err(e) => return Err(e.into()),
    };
    let r = match latest {
        Some(r) if r["state"] == "staged" => {
            eprintln!("resuming staged rotation {} (v{})", r["id"], r["to_version"]);
            r
        }
        Some(r) if r["state"] == "adopting" || r["state"] == "adopted" => {
            return Err(CliError::new(
                exit::CONFLICT,
                format!(
                    "rotation {} is already promoted; finish it with `rotation complete`",
                    r["id"]
                ),
            ));
        }
        _ => {
            let mut body =
                json!({"reason": new.reason, "stage_only": true, "adopt_within_days": new.adopt_within_days});
            if new.from_provider {
                let current = fetch(c, path, None)?;
                let version = current["version"].as_i64().unwrap_or_default();
                let current = zeroize::Zeroizing::new(s(&current["value"]));
                let (code, value) = run_provider(provider, "generate", path, version, &current, true)?;
                if code != 0 || value.trim().is_empty() {
                    return Err(CliError::new(
                        exit::FAILED,
                        format!("provider generate exited with {code} and printed no value; nothing was staged"),
                    ));
                }
                body["value"] = Value::String(value.trim_end_matches(['\r', '\n']).to_owned());
            } else {
                body["generate_length"] = json!(new.generate);
            }
            c.post(&format!("/v1/secrets/{p}:rotate"), &body)?
        }
    };
    let version = r["to_version"].as_i64().unwrap_or_default();
    let value = zeroize::Zeroizing::new(s(&fetch(c, path, Some(version))?["value"]));
    for phase in ["apply", "verify"] {
        let (code, _) = run_provider(provider, phase, path, version, &value, false)?;
        if code != 0 {
            return Err(CliError::new(
                exit::FAILED,
                format!(
                    "provider {phase} exited with {code}; v{version} stays staged. Fix and rerun to resume, or \
                     `guardchange rotation cancel {path} --reason ...` (the target may already hold the new value)"
                ),
            ));
        }
    }
    Ok(c.post(&format!("/v1/secrets/{p}:promote"), &json!({}))?)
}

/// After `rotation complete`: `PROVIDER retire` with the current value, also when the rotation was already completed
/// (a rerun after a failed retire). Completion in GuardChange comes first: the gate is enforced there, atomically.
fn retire(
    c: &Client,
    path: &str,
    done: Result<Value, guardchange_client::Error>,
    provider: &[String],
) -> Result<Value, CliError> {
    let v = match done {
        Ok(v) => v,
        Err(e) if e.status == Some(404) => {
            let latest = c.get(&format!("/v1/secrets/{}:rotation", q(path)))?;
            if latest["state"] != "completed" {
                return Err(e.into());
            }
            eprintln!("rotation {} is already completed; running retire again", latest["id"]);
            latest
        }
        Err(e) => return Err(e.into()),
    };
    // From here on the rotation is completed: every failure must say so, or it reads as a refused completion.
    let pending = |why: String| {
        CliError::new(
            exit::FAILED,
            format!(
                "the rotation is completed in GuardChange, but {why}: the target may still accept the old credential. \
                 Fix it and rerun `guardchange rotation complete {path} -- PROVIDER...`"
            ),
        )
    };
    let current =
        fetch(c, path, None).map_err(|e| pending(format!("reading the current value failed ({})", e.message)))?;
    let version = current["version"].as_i64().unwrap_or_default();
    let value = zeroize::Zeroizing::new(s(&current["value"]));
    let (code, _) = run_provider(provider, "retire", path, version, &value, false).map_err(|e| pending(e.message))?;
    if code != 0 {
        return Err(pending(format!("provider retire exited with {code}")));
    }
    Ok(v)
}

/// Runs one provider phase with `value` on stdin. `capture`: return what it prints (the `generate` phase, at most
/// 64 KiB); otherwise its output goes to the terminal.
fn run_provider(
    provider: &[String],
    phase: &str,
    path: &str,
    version: i64,
    value: &str,
    capture: bool,
) -> Result<(i32, zeroize::Zeroizing<String>), CliError> {
    use std::io::{Read, Write};
    let mut child = std::process::Command::new(&provider[0])
        .args(&provider[1..])
        .arg(phase)
        .env("GUARDCHANGE_PATH", path)
        .env("GUARDCHANGE_VERSION", version.to_string())
        // Providers written for 1.x read the old names.
        .env("SECRETFLOW_PATH", path)
        .env("SECRETFLOW_VERSION", version.to_string())
        .env_remove("GUARDCHANGE_TOKEN")
        .env_remove("SECRETFLOW_TOKEN")
        .stdin(std::process::Stdio::piped())
        .stdout(if capture {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        })
        .spawn()
        .map_err(|e| CliError::new(exit::FAILED, format!("cannot start '{}': {e}", provider[0])))?;
    // The value goes on stdin only: argv is visible to other local users, and environments leak to grandchildren.
    let mut stdin = child.stdin.take().expect("stdin is piped");
    // A provider may exit without reading stdin; its exit status is what counts.
    let _ = stdin.write_all(value.as_bytes());
    drop(stdin);
    let mut out = zeroize::Zeroizing::new(Vec::new());
    if let Some(o) = child.stdout.take() {
        o.take(64 * 1024 + 1)
            .read_to_end(&mut out)
            .map_err(|e| CliError::new(exit::FAILED, format!("provider {phase}: {e}")))?;
    }
    let status = child
        .wait()
        .map_err(|e| CliError::new(exit::FAILED, format!("provider {phase}: {e}")))?;
    if out.len() > 64 * 1024 {
        return Err(CliError::new(
            exit::FAILED,
            format!("provider {phase} printed more than 64 KiB"),
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *out)).map_err(|_| {
        CliError::new(
            exit::FAILED,
            format!("provider {phase} printed something other than UTF-8"),
        )
    })?;
    Ok((status.code().unwrap_or(exit::FAILED), zeroize::Zeroizing::new(text)))
}

fn rotation_text(r: &Value) -> String {
    let mut o = format!(
        "rotation {} of {}: v{} → v{}  state {}{}\nadoption {}/{} consumers",
        r["id"],
        s(&r["path"]),
        r["from_version"],
        r["to_version"],
        s(&r["state"]),
        if r["forced"].as_bool() == Some(true) {
            " (FORCED)"
        } else {
            ""
        },
        r["consumers_adopted"],
        r["consumers_total"]
    );
    if !r["adopt_by"].is_null() {
        o += &format!("\nadopt by {}", ts(&r["adopt_by"]));
    }
    if let Some(p) = r["pending"].as_array().filter(|p| !p.is_empty()) {
        o += &format!("\nwaiting for: {}", p.iter().map(s).collect::<Vec<_>>().join(", "));
    }
    if r["consumers_total"] == 0 {
        o += "\nnote: no registered consumers; register them with `guardchange consumer add` so revocation waits for them";
    }
    o
}

fn versions_table(v: &Value) -> String {
    table(&["VERSION", "STATE", "CREATED", "BY", "EXPIRES"], v, |x| {
        vec![
            x["number"].to_string(),
            s(&x["state"]),
            ts(&x["created_at"]),
            s(&x["created_by"]),
            ts(&x["expires_at"]),
        ]
    })
}

fn consumers_table(v: &Value) -> String {
    table(
        &["IDENTITY", "REGISTERED", "FETCHED", "ACKED", "EVIDENCE (CURRENT)"],
        v,
        |x| {
            vec![
                s(&x["identity"]),
                if x["explicit"].as_bool() == Some(true) {
                    "explicit".into()
                } else {
                    "observed".into()
                },
                opt_v(&x["last_fetched_version"]),
                opt_v(&x["last_acked_version"]),
                s(&x["evidence"]),
            ]
        },
    )
}

fn review_text(v: &Value) -> String {
    let list = |f: &Value| {
        f.as_array()
            .map(|a| a.iter().map(s).collect::<Vec<_>>().join(","))
            .unwrap_or_default()
    };
    let ids = &v["identities"];
    let mut o = format!(
        "access review {} (unused: {} days, audit head {}): {} findings\n\nidentities:\n{}",
        ts(&v["at"]),
        v["unused_days"],
        v["audit_head_seq"],
        v["findings"],
        table(&["IDENTITY", "KIND", "LAST ACTIVITY", "TOKENS", "FINDINGS"], ids, |i| {
            vec![
                s(&i["identity"]["name"])
                    + if i["identity"]["disabled"] == true {
                        " (disabled)"
                    } else {
                        ""
                    },
                s(&i["identity"]["kind"]),
                ts(&i["last_activity"]),
                i["live_tokens"].to_string(),
                list(&i["findings"]),
            ]
        })
    );
    let grants: Vec<Value> = ids
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["grants"].as_array().cloned().unwrap_or_default())
        .collect();
    o += "\n\ngrants:\n";
    o += &table(
        &["ID", "IDENTITY", "ACTIONS", "PATH", "ENV", "LAST USED", "FINDINGS"],
        &Value::from(grants),
        |g| {
            vec![
                g["id"].to_string(),
                s(&g["identity"]),
                list(&g["actions"]),
                s(&g["path"]),
                g["environment"].as_str().unwrap_or("any").into(),
                // Some uses of this grant leave no audit event: what is shown is a lower bound.
                if g["observable"] == false {
                    format!("{} (partial)", ts(&g["last_used"]))
                } else {
                    ts(&g["last_used"])
                },
                list(&g["findings"]),
            ]
        },
    );
    for set in v["shared_grant_sets"].as_array().into_iter().flatten() {
        o += &format!("\nsame grants: {}", list(set).replace(',', ", "));
    }
    o
}

fn simulation_text(v: &Value) -> String {
    let mut o = table(
        &["IDENTITY", "PATH", "ENV", "ACTION", "CHANGE", "BY"],
        &v["changes"],
        |c| {
            vec![
                s(&c["identity"]),
                c["path"].as_str().unwrap_or("(system)").into(),
                c["environment"].as_str().unwrap_or("-").into(),
                s(&c["action"]),
                if c["allowed"] == true { "gained" } else { "lost" }.into(),
                match (c["file_grant"].as_u64(), c["current_grant"].as_i64()) {
                    (Some(i), _) => format!("file grant {i}"),
                    (None, Some(id)) => format!("grant {id} removed"),
                    _ => "-".into(),
                },
            ]
        },
    );
    if o == "(none)" {
        o = "no decision changes".into();
    }
    for g in v["remove"].as_array().into_iter().flatten() {
        o += &format!(
            "\nremove: guardchange grant remove {}   # {} {} on {}",
            g["id"],
            s(&g["identity"]),
            g["actions"]
                .as_array()
                .map(|a| a.iter().map(s).collect::<Vec<_>>().join(","))
                .unwrap_or_default(),
            s(&g["path"])
        );
    }
    for g in v["add"].as_array().into_iter().flatten() {
        o += &format!(
            "\nadd: guardchange grant add {} --actions {} --path '{}'{}{}",
            s(&g["identity"]),
            g["actions"]
                .as_array()
                .map(|a| a.iter().map(s).collect::<Vec<_>>().join(","))
                .unwrap_or_default(),
            s(&g["path"]),
            g["environment"]
                .as_str()
                .map(|e| format!(" --env {e}"))
                .unwrap_or_default(),
            // The file's expiry is absolute; the command takes seconds from now.
            match g["expires_at"].as_i64() {
                Some(t) if t > guardchange_core::model::now() =>
                    format!(" --expires-in-seconds {}", t - guardchange_core::model::now()),
                Some(_) => "   # already expired: nothing to add".into(),
                None => String::new(),
            }
        );
    }
    for d in v["disabled"].as_array().into_iter().flatten() {
        o += &format!("\n{} is disabled: every decision stays denied", s(d));
    }
    o
}

fn grants_table(v: &Value) -> String {
    table(&["ID", "IDENTITY", "ACTIONS", "PATH", "ENV", "EXPIRES"], v, |g| {
        vec![
            g["id"].to_string(),
            s(&g["identity"]),
            g["actions"]
                .as_array()
                .map(|a| a.iter().map(s).collect::<Vec<_>>().join(","))
                .unwrap_or_default(),
            s(&g["path"]),
            g["environment"].as_str().unwrap_or("any").into(),
            ts(&g["expires_at"]),
        ]
    })
}

fn opt_v(v: &Value) -> String {
    v.as_i64().map_or("-".into(), |n| format!("v{n}"))
}

fn s(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| if v.is_null() { "-".into() } else { v.to_string() })
}

fn ts(v: &Value) -> String {
    v.as_i64().map_or("-".into(), guardchange_core::model::rfc3339)
}

fn table(headers: &[&str], rows: &Value, f: impl Fn(&Value) -> Vec<String>) -> String {
    let rows: Vec<Vec<String>> = rows.as_array().into_iter().flatten().map(f).collect();
    if rows.is_empty() {
        return "(none)".into();
    }
    let mut w: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<String>| {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = w[i]))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_owned()
    };
    std::iter::once(line(headers.iter().map(|h| h.to_string()).collect()))
        .chain(rows.into_iter().map(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn agent(c: &Client, renders: &[String], interval: u64, once: bool, reload: &[String]) -> Result<(), CliError> {
    let targets = renders
        .iter()
        .map(|r| match r.split_once('=') {
            Some((p, f)) if !p.is_empty() && !f.is_empty() => Ok((p.to_owned(), PathBuf::from(f))),
            _ => Err(CliError::new(exit::USAGE, format!("expected PATH=FILE, got '{r}'"))),
        })
        .collect::<Result<Vec<_>, _>>()?;
    // Versions written, reloaded and acknowledged. Anything short of that is redone on the next pass.
    let mut done = std::collections::HashMap::new();
    loop {
        match agent_pass(c, &targets, reload, &mut done) {
            Ok(()) if once => return Ok(()),
            Err(e) if once => return Err(e),
            Ok(()) => {}
            Err(e) => eprintln!("agent: {} (retrying in {interval}s)", e.message),
        }
        std::thread::sleep(std::time::Duration::from_secs(interval.max(1)));
    }
}

fn agent_pass(
    c: &Client,
    targets: &[(String, PathBuf)],
    reload: &[String],
    done: &mut std::collections::HashMap<String, i64>,
) -> Result<(), CliError> {
    let mut changed = Vec::new();
    for (path, file) in targets {
        let v = c.value(path, None)?;
        let version = v.version;
        if done.get(path) == Some(&version) && file.exists() {
            continue;
        }
        write_private(file, v.value.as_bytes(), true)?;
        eprintln!("agent: wrote {path} v{version} to {}", file.display());
        changed.push((path, version));
    }
    if changed.is_empty() {
        return Ok(());
    }
    if !reload.is_empty() {
        let status = std::process::Command::new(&reload[0])
            .args(&reload[1..])
            .env_remove("GUARDCHANGE_TOKEN")
            .env_remove("SECRETFLOW_TOKEN")
            .status()
            .map_err(|e| CliError::new(exit::FAILED, format!("cannot start '{}': {e}", reload[0])))?;
        if !status.success() {
            return Err(CliError::new(
                exit::FAILED,
                format!("reload command failed ({status}); not acknowledging"),
            ));
        }
    }
    for (path, version) in changed {
        c.acknowledge(path, version)?;
        eprintln!("agent: acknowledged {path} v{version}");
        done.insert(path.clone(), version);
    }
    Ok(())
}

fn run_with_env(c: &Client, vars: &[String], command: &[String]) -> Result<(), CliError> {
    let mut env = Vec::new();
    for spec in vars {
        let (name, target) = spec
            .split_once('=')
            .ok_or_else(|| CliError::new(exit::USAGE, format!("expected NAME=PATH, got '{spec}'")))?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(CliError::new(
                exit::USAGE,
                format!("invalid environment variable name '{name}'"),
            ));
        }
        let (path, version) = match target.split_once('@') {
            Some((p, v)) => (
                p,
                Some(
                    v.parse()
                        .map_err(|_| CliError::new(exit::USAGE, format!("invalid version in '{spec}'")))?,
                ),
            ),
            None => (target, None),
        };
        let v = fetch(c, path, version)?;
        env.push((name.to_owned(), zeroize::Zeroizing::new(s(&v["value"]))));
    }
    let status = std::process::Command::new(&command[0])
        .args(&command[1..])
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        // The child gets the secrets it asked for, not the means to fetch more (under either name).
        .env_remove("GUARDCHANGE_TOKEN")
        .env_remove("SECRETFLOW_TOKEN")
        .status()
        .map_err(|e| CliError::new(exit::FAILED, format!("cannot start '{}': {e}", command[0])))?;
    std::process::exit(status.code().unwrap_or(exit::FAILED));
}

/// Writes a file only the current user can read: a temporary file in the same directory, then a rename.
pub fn write_private(path: &Path, bytes: &[u8], overwrite: bool) -> Result<(), CliError> {
    use std::io::Write;
    if !overwrite && path.exists() {
        return Err(CliError::new(
            exit::CONFLICT,
            format!("{} exists; pass --force to replace it", path.display()),
        ));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("guardchange"),
        std::process::id()
    ));
    let io = |e: std::io::Error| CliError::new(exit::FAILED, format!("cannot write {}: {e}", path.display()));
    // Left by a process with this pid that was killed mid-write (a container restarts as the same pid).
    let _ = std::fs::remove_file(&tmp);
    // Owner-only before anything is written (ADR-013); the rename keeps the mode or ACL.
    let mut f = guardchange_core::store::create_private(&tmp).map_err(io)?;
    let r = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = r.and_then(|_| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(e));
    }
    Ok(())
}

fn login(cli: &Cli, url: &str, out: &Out) -> Result<(), CliError> {
    let token = match compat::var("TOKEN").filter(|t| !t.is_empty()) {
        Some(t) => t,
        None => {
            if std::io::stdin().is_terminal() {
                eprint!("token: ");
            }
            let mut t = String::new();
            std::io::stdin()
                .read_line(&mut t)
                .map_err(|e| CliError::new(exit::USAGE, format!("cannot read token: {e}")))?;
            t.trim().to_owned()
        }
    };
    let server = cli.server.clone().unwrap_or_else(|| url.to_owned());
    let v = Client::new(server.clone(), Some(token.clone()), cli.ca_cert.as_deref())?.get("/v1/status")?;
    let name = cli.profile.clone().unwrap_or_else(|| "default".into());
    let mut cfg = Config::load()?;
    cfg.profiles.insert(
        name.clone(),
        Profile {
            server,
            token: Some(token),
            ca_cert: cli.ca_cert.clone(),
        },
    );
    if cfg.default.is_none() || cli.profile.is_none() {
        cfg.default = Some(name.clone());
    }
    cfg.save()?;
    out.show(&json!({"profile": name, "identity": v["identity"]}), |_| {
        format!(
            "logged in as {} (profile {name}, saved to {})",
            s(&v["identity"]),
            client::config_path().display()
        )
    });
    Ok(())
}

fn policy_validate(file: &Path, out: &Out) -> Result<(), CliError> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| CliError::new(exit::USAGE, format!("cannot read {}: {e}", file.display())))?;
    let grants: Vec<guardchange_core::service::NewGrant> =
        serde_json::from_str(&text).map_err(|e| CliError::new(exit::USAGE, format!("{}: {e}", file.display())))?;
    let mut problems = Vec::new();
    for (i, g) in grants.iter().enumerate() {
        let mut check = |r: guardchange_core::Result<()>| {
            if let Err(e) = r {
                problems.push(format!("grant {i} ({}): {}", g.identity, e.message));
            }
        };
        check(guardchange_core::model::validate_name("identity", &g.identity));
        check(guardchange_core::policy::validate_pattern(&g.path));
        if let Some(env) = &g.environment {
            check(guardchange_core::model::validate_name("environment", env));
        }
        if g.actions.is_empty() {
            check(Err(guardchange_core::Error::invalid("no actions")));
        }
        if g.actions.contains(&Action::Admin) && g.path != "**" {
            problems.push(format!("grant {i} ({}): warning: admin on '{}' does not cover identity, grant or audit management (needs '**')", g.identity, g.path));
        }
    }
    let errors = problems.iter().filter(|p| !p.contains("warning:")).count();
    out.show(&json!({"grants": grants.len(), "problems": problems}), |_| {
        if problems.is_empty() {
            format!("{}: {} grants valid", file.display(), grants.len())
        } else {
            problems.join("\n")
        }
    });
    if errors > 0 {
        return Err(CliError::new(exit::USAGE, format!("{errors} invalid grants")));
    }
    Ok(())
}

fn server_cmd(cmd: &ServerCmd, out: &Out) -> Result<(), CliError> {
    match cmd {
        ServerCmd::Init { loc, admin } => {
            std::fs::create_dir_all(&loc.data_dir)
                .map_err(|e| CliError::new(exit::FAILED, format!("cannot create {}: {e}", loc.data_dir.display())))?;
            guardchange_core::store::restrict(&loc.data_dir, 0o700)?;
            if loc.db().exists() {
                return Err(CliError::new(
                    exit::CONFLICT,
                    format!("{} already exists", loc.db().display()),
                ));
            }
            let key = MasterKey::generate();
            key.write_new(&loc.key())?;
            let (_, token) = Service::init(&loc.db(), Keyring::new(&key, &[]), admin)?;
            out.show(
                &json!({"database": loc.db(), "master_key_file": loc.key(), "admin": admin, "token": token.token}),
                |_| String::new(),
            );
            if !out.json {
                eprintln!(
                    "initialized {}\nmaster key: {}  — back it up OFFLINE and keep it apart from database backups;",
                    loc.db().display(),
                    loc.key().display()
                );
                eprintln!("without it every secret is lost.\nadmin '{admin}' token (shown once):");
                println!("{}", token.token.as_str());
            }
            Ok(())
        }
        ServerCmd::CheckConfig(args) => check_config(out, args),
        ServerCmd::Run(ServeArgs {
            loc,
            listen,
            behind_tls_proxy,
            tls_cert,
            tls_key,
            anchor_file,
            witness_file,
            oidc_trust_file,
        }) => {
            init_logging();
            let place = anchor::Place::from_args(anchor_file.as_ref(), witness_file.as_ref())?;
            let oidc = match oidc_trust_file {
                Some(p) => {
                    Some(std::sync::Arc::new(oidc::Trust::load(p).map_err(|e| {
                        CliError::new(exit::USAGE, format!("OIDC trust file: {e}"))
                    })?))
                }
                None => None,
            };
            server::check_listen(listen, tls_cert.is_some(), *behind_tls_proxy)?;
            let tls = match (tls_cert, tls_key) {
                (Some(c), Some(k)) => Some(server::tls_config(c, k)?),
                _ => None,
            };
            let mut svc = loc.open()?;
            if let Some(p) = svc.authz_problem()? {
                return Err(CliError::new(
                    exit::FAILED,
                    format!(
                        "refusing to start: {p}. Restore a backup, or review identities, grants and tokens and run \
                         `guardchange server reseal --reason ...` (docs/operations.md)"
                    ),
                ));
            }
            let anchor = match place {
                Some(p) => {
                    let a = anchor::require(&svc, &p)?;
                    Some((p, a))
                }
                None => None,
            };
            svc.record_system_event(
                "system.start",
                json!({"listen": listen.to_string(), "tls": tls.is_some(), "version": env!("CARGO_PKG_VERSION")}),
            )?;
            // Anchored now, not only by the periodic task: an anchor the server cannot update (a read-only mount, a
            // unit without ReadWritePaths) stops it here instead of leaving rollback detection silently stale.
            let anchor = match anchor {
                Some((p, a)) => {
                    let v = svc.check_anchor(&a, false)?;
                    let a = p.write(&v, false)?;
                    Some((p, a))
                }
                None => None,
            };
            let rt = tokio::runtime::Runtime::new()
                .map_err(|e| CliError::new(exit::FAILED, format!("cannot start runtime: {e}")))?;
            rt.block_on(server::serve(svc, *listen, tls, anchor, oidc))
                .map_err(|e| CliError::new(exit::FAILED, format!("server error: {e}")))
        }
        ServerCmd::Backup { loc, out: dest } => {
            let svc = loc.open()?;
            svc.backup(dest)?;
            out.show(&json!({"backup": dest}), |_| {
                format!("backup written to {} (master key not included)", dest.display())
            });
            Ok(())
        }
        ServerCmd::Check {
            loc,
            anchor_file,
            witness_file,
        } => {
            let place = anchor::Place::from_args(anchor_file.as_ref(), witness_file.as_ref())?;
            let svc = loc.open()?;
            let r = svc.check_integrity()?;
            let anchored = match place {
                Some(p) => Some(match p.read(svc.audit_head()?)? {
                    Some(a) => svc.check_anchor(&a, true)?.problem,
                    None if p.is_witness() => Some(format!("{} holds no entry", p.describe())),
                    None => Some(format!("{} does not exist", p.describe())),
                }),
                None => None,
            };
            report_integrity(out, &r, anchored)
        }
        ServerCmd::VerifyBackup { loc, backup } => {
            let key = MasterKey::read(&loc.key())?;
            // A private copy is opened (and migrated, as a restore would be): the backup itself is never written.
            let dir = std::env::temp_dir().join(format!(
                "guardchange-verify-{}",
                guardchange_core::crypto::hex(&guardchange_core::crypto::random_bytes::<8>())
            ));
            let io =
                |e: std::io::Error| CliError::new(exit::FAILED, format!("cannot verify {}: {e}", backup.display()));
            std::fs::create_dir(&dir).map_err(io)?;
            let checked = (|| -> Result<_, CliError> {
                guardchange_core::store::restrict(&dir, 0o700)?;
                let copy = dir.join("backup.db");
                let mut src = std::fs::File::open(backup).map_err(io)?;
                let mut dst = guardchange_core::store::create_private(&copy).map_err(io)?;
                std::io::copy(&mut src, &mut dst).map_err(io)?;
                drop(dst);
                let svc = Service::open(&copy, Keyring::new(&key, &[]))?;
                Ok(svc.check_integrity()?)
            })();
            // The copy holds sealed values only, but it is removed whatever happened.
            let _ = std::fs::remove_dir_all(&dir);
            report_integrity(out, &checked?, None)
        }
        ServerCmd::IssueToken {
            loc,
            identity,
            ttl_seconds,
        } => {
            let t = loc.open()?.recovery_token(identity, *ttl_seconds)?;
            out.show(&serde_json::to_value(&t).expect("JSON"), |_| String::new());
            if !out.json {
                eprintln!("recovery token for '{identity}' (shown once):");
                println!("{}", t.token.as_str());
            }
            Ok(())
        }
        ServerCmd::Reseal { loc, reason } => {
            let mut svc = loc.open()?;
            let before = svc.authz_problem()?;
            svc.reseal_authz(reason)?;
            out.show(&json!({"resealed": true, "problem_before": before}), |_| {
                format!(
                    "authorization state sealed (before: {}). Run `guardchange server check`: token rows that fail \
                     their own MAC are still refused; use `server issue-token` for those identities.",
                    before.unwrap_or("intact")
                )
            });
            Ok(())
        }
        ServerCmd::Anchor {
            loc,
            anchor_file,
            witness_file,
            reset,
            reason,
        } => {
            let place = anchor::Place::from_args(anchor_file.as_ref(), witness_file.as_ref())?
                .expect("clap requires one of them");
            let mut svc = loc.open()?;
            let chain = svc.verify_audit_chain()?;
            if !chain.ok {
                return Err(CliError::new(
                    exit::FAILED,
                    format!(
                        "audit chain broken at event {}: {}. Not anchoring; restore a backup (docs/operations.md)",
                        chain.first_failure.unwrap_or_default(),
                        chain.problem.as_deref().unwrap_or_default()
                    ),
                ));
            }
            if reason.as_deref().is_some_and(|r| r.trim().is_empty()) {
                return Err(CliError::new(exit::USAGE, "--reason must say why the anchor is reset"));
            }
            let previous = if *reset {
                // Before the reset is recorded: a witness that cannot go back refuses without leaving that event.
                place.forward_from(chain.head_seq)?;
                // Whatever the file holds, even nothing or garbage, is recorded with the reason, so that an accepted
                // rollback or a lost anchor stays visible in the log.
                let (old, problem) = match place.read(chain.head_seq) {
                    Ok(Some(old)) => {
                        let problem = svc
                            .check_anchor(&old, false)
                            .map_or_else(|e| Some(e.to_string()), |v| v.problem);
                        (Some(old), problem)
                    }
                    Ok(None) => (
                        None,
                        Some(
                            if place.is_witness() {
                                "no witness entry"
                            } else {
                                "no anchor file"
                            }
                            .to_owned(),
                        ),
                    ),
                    Err(e) => (None, Some(e.message)),
                };
                svc.record_system_event(
                    "system.anchor_reset",
                    json!({"reason": reason, "previous_seq": old.as_ref().map(|a| a.seq),
                           "previous_mac": old.as_ref().map(|a| &a.mac), "problem": problem}),
                )?;
                old
            } else {
                let old = place.read(chain.head_seq)?;
                match &old {
                    Some(a) => {
                        let v = svc.check_anchor(a, false)?;
                        if !v.ok {
                            return Err(anchor::refused(&place, &v));
                        }
                    }
                    // A first anchor is on record too: one deleted and recreated without --reset shows up.
                    None => svc.record_system_event("system.anchor_created", json!({}))?,
                }
                old
            };
            let a = place.write(&svc.verify_audit_chain()?, *reset)?;
            out.show(
                &json!({"anchor": place.describe(), "anchor_file": anchor_file, "seq": a.seq,
                        "previous_seq": previous.map(|p| p.seq)}),
                |_| format!("audit head {} anchored in {}", a.seq, place.describe()),
            );
            Ok(())
        }
        ServerCmd::RotateMasterKey {
            loc,
            new_master_key_file,
            anchor_file,
            witness_file,
        } => {
            let place = anchor::Place::from_args(anchor_file.as_ref(), witness_file.as_ref())?;
            let old = MasterKey::read(&loc.key())?;
            let new = MasterKey::generate();
            // One connection checks the anchor and rotates: a database swapped in between would otherwise be
            // re-chained and anchored, its rollback laundered.
            let mut svc = Service::open(&loc.db(), Keyring::new(&new, &[old]))?;
            if let Some(p) = &place {
                anchor::require(&svc, p)?;
            }
            new.write_new(new_master_key_file)?;
            let r = match svc.rotate_master_key() {
                Ok(r) => r,
                Err(e) => {
                    // The transaction rolled back: the new key protects nothing yet, so removing it loses nothing.
                    let _ = std::fs::remove_file(new_master_key_file);
                    return Err(e.into());
                }
            };
            if let Some(p) = &place {
                // Rotation appends an event, so the re-chained head is past the old anchor; write refuses otherwise.
                svc.verify_audit_chain()
                    .map_err(CliError::from)
                    .and_then(|v| p.write(&v, false))
                    .map_err(|e| {
                    CliError::new(
                        e.code,
                        format!(
                            "master key rotated, but the audit anchor was not updated ({}); run `guardchange server \
                             anchor --reset --reason 'master key rotation'` with the new key",
                            e.message
                        ),
                    )
                })?;
            }
            out.show(&serde_json::to_value(&r).expect("JSON"), |_| {
                format!(
                    "master key rotated (key id {}): {} versions re-wrapped, {} audit events re-chained.\n\
                     Start the server with --master-key-file {}. Keep the old key offline only for backups taken \
                     before now; otherwise destroy it.",
                    r.new_key_id,
                    r.versions_rewrapped,
                    r.events_rechained,
                    new_master_key_file.display()
                )
            });
            Ok(())
        }
    }
}

/// `server check-config` (ADR-018): every refusal of `run`, and unsafe settings, without serving or writing.
fn check_config(out: &Out, a: &ServeArgs) -> Result<(), CliError> {
    let mut checks: Vec<Value> = Vec::new();
    let mut add = |check: &str, status: &str, detail: String| {
        checks.push(json!({"check": check, "status": status, "detail": detail}));
    };
    // Inspects permissions; `bad` is the status when they are too open.
    let owner_only = |path: &Path, bad: &'static str| match guardchange_core::store::private_problem(path) {
        Ok(None) => None,
        Ok(Some(p)) => Some((bad, format!("{}: {p}", path.display()))),
        Err(e) => Some(("warn", e.message)),
    };
    // Anywhere under the data directory, so a file-level copy of it carries the file; a file not created yet is
    // placed by its parent.
    let inside = |p: &Path| {
        let resolved = std::fs::canonicalize(p).or_else(|_| {
            let parent = p
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            std::fs::canonicalize(parent).map(|d| d.join(p.file_name().unwrap_or_default()))
        });
        match (std::fs::canonicalize(&a.loc.data_dir), resolved) {
            (Ok(dir), Ok(p)) => p.starts_with(dir),
            _ => false,
        }
    };

    let tls = a.tls_cert.is_some();
    match server::check_listen(&a.listen, tls, a.behind_tls_proxy) {
        Err(e) => add("listen", "fail", e.message),
        Ok(()) => match std::net::TcpListener::bind(a.listen) {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                add("listen", "warn", format!("{} is in use (a running server?)", a.listen))
            }
            Err(e) => add("listen", "fail", format!("cannot bind {}: {}", a.listen, e.kind())),
            Ok(_) if !tls && !a.listen.ip().is_loopback() => add(
                "listen",
                "warn",
                format!(
                    "plain HTTP on {}: safe only behind the TLS-terminating proxy declared",
                    a.listen
                ),
            ),
            Ok(_) => add(
                "listen",
                "ok",
                format!(
                    "{} ({})",
                    a.listen,
                    if tls { "HTTPS" } else { "plain HTTP on loopback" }
                ),
            ),
        },
    }
    if let (Some(cert), Some(key)) = (&a.tls_cert, &a.tls_key) {
        match server::tls_config(cert, key) {
            Err(e) => add("tls", "fail", e.message),
            Ok(_) => match owner_only(key, "warn") {
                Some((s, d)) => add("tls", s, d),
                None => add("tls", "ok", "certificate chain and key load".into()),
            },
        }
    }

    let dir = &a.loc.data_dir;
    if !dir.is_dir() {
        add(
            "data_dir",
            "fail",
            format!(
                "{} is not a directory; run `guardchange server init --data-dir ...`",
                dir.display()
            ),
        );
    } else if let Some((s, d)) = owner_only(dir, "warn") {
        add("data_dir", s, d);
    } else {
        add("data_dir", "ok", dir.display().to_string());
    }

    let key_path = a.loc.key();
    let key = match MasterKey::read(&key_path) {
        Err(e) => {
            add("master_key", "fail", format!("{}: {}", key_path.display(), e.message));
            None
        }
        Ok(k) => {
            // A warning, not a failure: `run` accepts it, and container secret mounts are often 0444.
            match owner_only(&key_path, "warn") {
                Some((s, d)) => add("master_key", s, d),
                None => add("master_key", "ok", key_path.display().to_string()),
            }
            if inside(&key_path) {
                add(
                    "master_key",
                    "warn",
                    "inside the data directory: a file-level copy of the directory carries the key with the data; \
                     keep it apart (--master-key-file)"
                        .into(),
                );
            }
            Some(k)
        }
    };

    let anchor = match (&a.anchor_file, &a.witness_file) {
        (None, Some(w)) => {
            // It holds the witness credential, and whoever can rewrite it can point the server at another witness:
            // root:guardchange 0640 (operations.md, Audit witness).
            #[cfg(unix)]
            let loose = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(w)
                    .ok()
                    .map(|m| m.permissions().mode() & 0o777)
                    .filter(|m| m & 0o027 != 0)
                    .map(|m| {
                        let d = format!(
                            "{}: mode {m:o}: others can read it or its group can write it",
                            w.display()
                        );
                        ("warn", d)
                    })
            };
            #[cfg(not(unix))]
            let loose = owner_only(w, "warn");
            if let Some((s, d)) = loose {
                add("anchor", s, d);
            }
            let found = anchor::Place::from_args(None, Some(w)).and_then(|place| {
                let place = place.expect("a witness file was given");
                let head = Service::audit_head_of(&a.loc.db())?;
                Ok((place.read(head)?, place))
            });
            match found {
                Err(e) => {
                    add("anchor", "fail", e.message);
                    None
                }
                Ok((None, place)) => {
                    add(
                        "anchor",
                        "fail",
                        format!(
                            "{} holds no entry; create one with `guardchange server anchor`",
                            place.describe()
                        ),
                    );
                    None
                }
                Ok((Some(x), _)) => Some(x),
            }
        }
        (None, None) => {
            add(
                "anchor",
                "warn",
                "none configured: a database rolled back to an older copy is not detected (ADR-015, \
                 docs/operations.md, Audit anchors)"
                    .into(),
            );
            None
        }
        (Some(p), _) => {
            if inside(p) {
                add(
                    "anchor",
                    "warn",
                    format!(
                        "{} is inside the data directory; keep it where the database writer cannot",
                        p.display()
                    ),
                );
            }
            match anchor::read(p) {
                Err(e) => {
                    add("anchor", "fail", e.message);
                    None
                }
                Ok(None) => {
                    add(
                        "anchor",
                        "fail",
                        format!(
                            "{} does not exist; create it with `guardchange server anchor`",
                            p.display()
                        ),
                    );
                    None
                }
                Ok(Some(x)) => Some(x),
            }
        }
    };

    if let Some(p) = &a.oidc_trust_file {
        match oidc::Trust::load(p) {
            Ok(_) => add(
                "oidc",
                "ok",
                format!("{} (issuer keys are fetched on first use)", p.display()),
            ),
            Err(e) => add("oidc", "fail", e),
        }
    }

    let db = a.loc.db();
    match key.map(|k| Service::preflight(&db, &Keyring::new(&k, &[]), anchor.as_ref())) {
        None => add("database", "warn", "not checked without a readable master key".into()),
        Some(Err(e)) => add("database", "fail", format!("{}: {}", db.display(), e.message)),
        Some(Ok(p)) => {
            if p.schema < p.supported_schema {
                add(
                    "database",
                    "warn",
                    format!(
                        "{}: schema {} is upgraded to {} by `server run`; take a `server backup` first",
                        db.display(),
                        p.schema,
                        p.supported_schema
                    ),
                );
            } else {
                add("database", "ok", format!("{} (schema {})", db.display(), p.schema));
            }
            if let Some((s, d)) = owner_only(&db, "warn") {
                add("database", s, d);
            }
            match (p.seal_checked, p.seal_problem) {
                (false, _) => add(
                    "seal",
                    "warn",
                    "not checked before the schema upgrade, which verifies it".into(),
                ),
                (true, None) => add("seal", "ok", "the authorization and lifecycle seal verifies".into()),
                (true, Some(why)) => add(
                    "seal",
                    "fail",
                    format!("{why}: `server run` refuses to start (docs/operations.md, Authorization seal)"),
                ),
            }
            if let Some(v) = p.anchor {
                if v.ok {
                    add(
                        "anchor",
                        "ok",
                        format!("the database extends the anchor (audit head {})", v.head_seq),
                    );
                } else {
                    let why = v.problem.unwrap_or_default();
                    add(
                        "anchor",
                        "fail",
                        format!("{why}: `server run` refuses to start (docs/recovery.md)"),
                    );
                }
            }
        }
    }

    let legacy: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| {
            k.starts_with("SECRETFLOW_") && std::env::var_os(k.replacen("SECRETFLOW_", "GUARDCHANGE_", 1)).is_none()
        })
        .collect();
    if !legacy.is_empty() {
        add(
            "environment",
            "warn",
            format!(
                "legacy names in effect: {}; rename them GUARDCHANGE_* (ADR-014)",
                legacy.join(", ")
            ),
        );
    }

    let count = |s: &str| checks.iter().filter(|c| c["status"] == s).count();
    let (failed, warned) = (count("fail"), count("warn"));
    out.show(&json!({"ok": failed == 0, "checks": checks}), |_| {
        let mut text: Vec<String> = checks
            .iter()
            .map(|c| {
                format!(
                    "{:<5} {:<12} {}",
                    c["status"].as_str().unwrap_or_default(),
                    c["check"].as_str().unwrap_or_default(),
                    c["detail"].as_str().unwrap_or_default()
                )
            })
            .collect();
        text.push(format!(
            "{}: {failed} failed, {warned} warning{}",
            if failed == 0 { "OK" } else { "FAILED" },
            if warned == 1 { "" } else { "s" }
        ));
        text.join("\n")
    });
    if failed == 0 {
        Ok(())
    } else {
        Err(CliError::new(exit::FAILED, "configuration check failed"))
    }
}

/// Prints a `server check` style report; fails when anything, including the anchor comparison, failed.
fn report_integrity(
    out: &Out,
    r: &guardchange_core::service::IntegrityReport,
    anchored: Option<Option<String>>,
) -> Result<(), CliError> {
    let ok = r.ok && anchored.as_ref().is_none_or(Option::is_none);
    let mut v = serde_json::to_value(r).expect("JSON");
    v["ok"] = json!(ok);
    if let Some(a) = &anchored {
        v["anchor"] = json!({"ok": a.is_none(), "problem": a});
    }
    out.show(&v, |_| {
        format!(
            "{}: {} versions opened, {} failed; audit chain {} ({} events); {} token rows failed their \
             integrity check; authorization seal {}{}",
            if ok { "OK" } else { "FAILED" },
            r.versions_checked,
            r.versions_failed.len(),
            if r.audit.ok { "intact" } else { "BROKEN" },
            r.audit.events,
            r.tokens_failed.len(),
            r.authz.map_or("intact".to_owned(), |p| format!("BROKEN ({p})")),
            match &anchored {
                None => String::new(),
                Some(None) => "; audit anchor extended".to_owned(),
                Some(Some(p)) => format!("; audit anchor NOT extended ({p})"),
            }
        )
    });
    if ok {
        Ok(())
    } else {
        Err(CliError::new(exit::FAILED, "integrity check failed"))
    }
}

fn init_logging() {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            compat::var("LOG")
                .and_then(|v| tracing_subscriber::EnvFilter::try_new(v).ok())
                .unwrap_or_else(|| "info".into()),
        )
        .init();
}
