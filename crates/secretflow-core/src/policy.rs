//! The single authorization decision point (ADR-006). Pure: no I/O, no clock — `now` is a parameter.

use serde::Serialize;

use crate::error::Error;
use crate::model::{Action, Grant, Timestamp, validate_name};

/// A grant path pattern: segments that are literal, `*` (exactly one segment) or a final `**` (one or more segments).
pub fn validate_pattern(pattern: &str) -> Result<(), Error> {
    let segs: Vec<&str> = pattern.split('/').collect();
    if pattern.is_empty() || pattern.len() > 200 || segs.len() > 8 {
        return Err(Error::invalid(
            "grant path must be 1-200 characters and at most 8 segments",
        ));
    }
    for (i, seg) in segs.iter().enumerate() {
        match *seg {
            "*" => {}
            "**" if i == segs.len() - 1 => {}
            "**" => return Err(Error::invalid("'**' is only allowed as the last segment")),
            s => validate_name("grant path segment", s)?,
        }
    }
    Ok(())
}

/// Matches whole segments: `database/*` matches `database/production` but not `database` or `database/a/b`;
/// `database/**` matches `database/a` and `database/a/b` but not `database` itself.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let mut p = pattern.split('/');
    let mut s = path.split('/');
    loop {
        match (p.next(), s.next()) {
            (Some("**"), Some(_)) => return true,
            (Some("*"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// The resource an action is checked against. `None` path = a system-wide operation (identities, grants, the audit
/// log): only a grant on `**` without an environment covers it.
#[derive(Debug, Clone, Copy)]
pub struct Resource<'a> {
    pub path: Option<&'a str>,
    pub environment: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
    pub grant: Option<i64>,
}

/// `grants` must be the grants of the (already authenticated, not disabled) identity.
pub fn authorize(grants: &[Grant], action: Action, resource: Resource<'_>, now: Timestamp) -> Decision {
    let mut expired = false;
    for g in grants {
        if g.expires_at.is_some_and(|t| t <= now) {
            expired |= covers(g, action, resource);
            continue;
        }
        if covers(g, action, resource) {
            return Decision {
                allowed: true,
                reason: format!("grant {} allows {} on {}", g.id, action, g.path),
                grant: Some(g.id),
            };
        }
    }
    Decision {
        allowed: false,
        reason: if expired {
            format!("the only grant allowing {action} here has expired")
        } else {
            format!("no grant allows {action} here")
        },
        grant: None,
    }
}

fn covers(g: &Grant, action: Action, r: Resource<'_>) -> bool {
    let action_ok = g.actions.contains(&action) || g.actions.contains(&Action::Admin);
    let path_ok = match r.path {
        Some(p) => pattern_matches(&g.path, p),
        None => g.path == "**" && g.environment.is_none(),
    };
    let env_ok = match (&g.environment, r.environment) {
        (None, _) => true,
        (Some(ge), Some(re)) => ge == re,
        (Some(_), None) => false,
    };
    action_ok && path_ok && env_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn grant(id: i64, actions: &[Action], path: &str, env: Option<&str>, exp: Option<i64>) -> Grant {
        Grant {
            id,
            identity: "x".into(),
            actions: actions.to_vec(),
            path: path.into(),
            environment: env.map(Into::into),
            expires_at: exp,
        }
    }
    fn res<'a>(p: &'a str, e: &'a str) -> Resource<'a> {
        Resource {
            path: Some(p),
            environment: Some(e),
        }
    }

    #[test]
    fn patterns_match_whole_segments() {
        assert!(pattern_matches("database/production", "database/production"));
        assert!(!pattern_matches("database/production", "database/production2"));
        assert!(!pattern_matches("database/prod", "database/production"));
        assert!(pattern_matches("database/*", "database/production"));
        assert!(!pattern_matches("database/*", "database"));
        assert!(!pattern_matches("database/*", "database/a/b"));
        assert!(pattern_matches("database/**", "database/a/b"));
        assert!(!pattern_matches("database/**", "database"));
        assert!(!pattern_matches("database/**", "databases/a"));
        assert!(pattern_matches("**", "anything/at/all"));
        assert!(pattern_matches("*/production", "api/production"));
    }

    #[test]
    fn pattern_validation() {
        for ok in ["a", "a/*", "a/**", "**", "*/b"] {
            assert!(validate_pattern(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a/**/b", "a//b", "a/../b", "A", "a/b*"] {
            assert!(validate_pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn deny_by_default_and_explain() {
        let d = authorize(&[], Action::Read, res("a", "prod"), 0);
        assert!(!d.allowed);
        assert_eq!(d.reason, "no grant allows read here");
    }

    #[test]
    fn environment_and_expiry_restrict() {
        let g = [grant(1, &[Action::Read], "db/*", Some("prod"), Some(100))];
        assert!(authorize(&g, Action::Read, res("db/main", "prod"), 99).allowed);
        assert!(!authorize(&g, Action::Read, res("db/main", "staging"), 99).allowed);
        let d = authorize(&g, Action::Read, res("db/main", "prod"), 100);
        assert!(!d.allowed && d.reason.contains("expired"));
        assert!(!authorize(&g, Action::Write, res("db/main", "prod"), 0).allowed);
    }

    #[test]
    fn system_wide_operations_need_unrestricted_grants() {
        let wide = Resource {
            path: None,
            environment: None,
        };
        assert!(authorize(&[grant(1, &[Action::Admin], "**", None, None)], Action::Admin, wide, 0).allowed);
        assert!(
            !authorize(
                &[grant(1, &[Action::Admin], "db/**", None, None)],
                Action::Admin,
                wide,
                0
            )
            .allowed
        );
        assert!(
            !authorize(
                &[grant(1, &[Action::Admin], "**", Some("prod"), None)],
                Action::Admin,
                wide,
                0
            )
            .allowed
        );
        assert!(authorize(&[grant(1, &[Action::Audit], "**", None, None)], Action::Audit, wide, 0).allowed);
        assert!(!authorize(&[grant(1, &[Action::Audit], "**", None, None)], Action::Admin, wide, 0).allowed);
    }

    proptest! {
        // Without a wildcard, a pattern grants exactly the identical path: no prefix, suffix or case tricks.
        #[test]
        fn literal_patterns_match_only_themselves(a in "[a-z]{1,3}(/[a-z]{1,3}){0,3}", b in "[a-z]{1,3}(/[a-z]{1,3}){0,3}") {
            prop_assert_eq!(pattern_matches(&a, &b), a == b);
        }

        // Adding a grant never removes access, and a non-admin grant never grants another action.
        #[test]
        fn grants_are_monotonic(path in "[a-z]{1,2}(/[a-z]{1,2}){0,2}", pat in "[a-z]{1,2}(/([a-z]{1,2}|\\*)){0,2}(/\\*\\*)?") {
            let base = [grant(1, &[Action::Read], &pat, None, None)];
            let more = [grant(1, &[Action::Read], &pat, None, None), grant(2, &[Action::List], "**", None, None)];
            let r = res(&path, "prod");
            if authorize(&base, Action::Read, r, 0).allowed {
                prop_assert!(authorize(&more, Action::Read, r, 0).allowed);
            }
            prop_assert!(!authorize(&base, Action::Write, r, 0).allowed);
        }
    }
}
