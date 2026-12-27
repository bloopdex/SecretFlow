//! 1.x compatibility with the SecretFlow name (ADR-014). Installations from 1.0 and 1.1 keep working unchanged: the
//! legacy `SECRETFLOW_*` environment variables, the old profile location and an existing `secretflow.db`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

const PREFIX: &str = "GUARDCHANGE_";
const LEGACY: &str = "SECRETFLOW_";
pub const DB_FILE: &str = "guardchange.db";
pub const LEGACY_DB_FILE: &str = "secretflow.db";

/// `GUARDCHANGE_<name>`, else the legacy `SECRETFLOW_<name>`.
pub fn var_os(name: &str) -> Option<OsString> {
    std::env::var_os(format!("{PREFIX}{name}")).or_else(|| std::env::var_os(format!("{LEGACY}{name}")))
}

pub fn var(name: &str) -> Option<String> {
    var_os(name).and_then(|v| v.into_string().ok())
}

/// Points every `env = "GUARDCHANGE_X"` argument at `SECRETFLOW_X` when only the legacy variable is set. Clap reads
/// one variable per argument, and the process environment cannot be changed without `unsafe` in Rust 2024.
pub fn legacy_env(cmd: clap::Command) -> clap::Command {
    let remap: Vec<(String, &'static str)> = cmd
        .get_arguments()
        .filter_map(|a| {
            let env = a.get_env()?.to_str()?;
            let legacy = format!("{LEGACY}{}", env.strip_prefix(PREFIX)?);
            (std::env::var_os(env).is_none() && std::env::var_os(&legacy).is_some())
                // A handful of short names, once per process.
                .then(|| (a.get_id().to_string(), &*Box::leak(legacy.into_boxed_str())))
        })
        .collect();
    let mut cmd = remap
        .into_iter()
        .fold(cmd, |c, (id, legacy)| c.mut_arg(id, |a| a.env(legacy)));
    let subs: Vec<String> = cmd.get_subcommands().map(|s| s.get_name().to_owned()).collect();
    for s in subs {
        cmd = cmd.mut_subcommand(s, legacy_env);
    }
    cmd
}

/// The database in a data directory: `guardchange.db`, or `secretflow.db` when only that one exists.
pub fn db_in(data_dir: &Path) -> PathBuf {
    let new = data_dir.join(DB_FILE);
    let legacy = data_dir.join(LEGACY_DB_FILE);
    if !new.exists() && legacy.exists() { legacy } else { new }
}

/// `<base>/guardchange/config.json`, or the 1.x `<base>/secretflow/config.json` when only that one exists.
pub fn profile_in(base: &Path) -> PathBuf {
    let new = base.join("guardchange").join("config.json");
    let legacy = base.join("secretflow").join("config.json");
    if !new.exists() && legacy.exists() { legacy } else { new }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_existing_legacy_database_or_profile_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(db_in(dir.path()), dir.path().join(DB_FILE));
        std::fs::write(dir.path().join(LEGACY_DB_FILE), b"").unwrap();
        assert_eq!(db_in(dir.path()), dir.path().join(LEGACY_DB_FILE));
        // Both present: the new name wins (a 1.2 install that also holds an old copy).
        std::fs::write(dir.path().join(DB_FILE), b"").unwrap();
        assert_eq!(db_in(dir.path()), dir.path().join(DB_FILE));

        assert_eq!(
            profile_in(dir.path()),
            dir.path().join("guardchange").join("config.json")
        );
        std::fs::create_dir(dir.path().join("secretflow")).unwrap();
        std::fs::write(dir.path().join("secretflow").join("config.json"), b"{}").unwrap();
        assert_eq!(
            profile_in(dir.path()),
            dir.path().join("secretflow").join("config.json")
        );
    }
}
