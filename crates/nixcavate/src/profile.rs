//! Path profiles: where an application keeps the logs nixcavate already knows how to read.
//!
//! Every artifact has built-in path patterns for the places a distribution puts its files. An
//! application that bundles its own HAProxy or web server logs somewhere else, and those logs
//! are then never parsed. A profile adds patterns to artifacts:
//!
//! ```yaml
//! artifact_paths:
//!   haproxy-log:
//!     - /opt/vendor/app/log/haproxy/haproxy.log*
//! ```
//!
//! `--profile` takes a file like that, or the name of a built-in profile. Patterns are the
//! same as an artifact's own (`*`, `?`, `**`), relative to the host root; a leading `/` is
//! allowed.

use nixcavate_artifacts::Artifact;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;

/// One added pattern. The text lives for the whole run, like the built-in patterns.
pub type ExtraPath = (&'static Artifact, &'static str);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    artifact_paths: BTreeMap<String, Vec<String>>,
}

/// Profiles that ship with nixcavate: the default install paths of products seen in cases.
const BUILTIN: [(&str, &str, &str); 2] = [
    (
        "teamforge",
        "CollabNet/Digital.ai TeamForge: its own HAProxy and Apache logs",
        "artifact_paths:
  haproxy-log:
    - opt/collabnet/teamforge/log/haproxy/haproxy.log*
    - opt/collabnet/teamforge/log/haproxy/*.log*
  web-access-log:
    - opt/collabnet/teamforge/log/httpd/*access*
    - opt/collabnet/teamforge/log/apps/**/*access_log*
    - opt/collabnet/teamforge/log/**/localhost_access_log*
",
    ),
    (
        "jboss",
        "JBoss EAP and WildFly: access logs below the server's log directory",
        "artifact_paths:
  web-access-log:
    - opt/jboss*/standalone/log/*access*log*
    - opt/wildfly*/standalone/log/*access*log*
    - opt/**/standalone/log/*access*log*
    - opt/**/domain/servers/*/log/*access*log*
    - opt/**/jboss*/server/*/log/*access*log*
    - var/log/jboss*/**/*access*log*
    - var/log/wildfly*/**/*access*log*
",
    ),
];

/// The names and descriptions of the built-in profiles.
pub fn builtin() -> impl Iterator<Item = (&'static str, &'static str)> {
    BUILTIN.iter().map(|(name, description, _)| (*name, *description))
}

fn parse(text: &str, origin: &str) -> Result<Vec<ExtraPath>, String> {
    let file: File = serde_saphyr::from_str(text).map_err(|e| format!("profile {origin}: {e}"))?;
    let mut out = Vec::new();
    for (id, patterns) in file.artifact_paths {
        let artifact = nixcavate_artifacts::find(&id)
            .ok_or_else(|| format!("profile {origin}: unknown artifact `{id}`; see `nixcavate list`"))?;
        for pattern in patterns {
            let pattern = pattern.trim().trim_start_matches('/').to_string();
            if pattern.is_empty()
                || pattern.starts_with("..")
                || pattern.split('/').all(|part| part == "**" || part == "*")
            {
                return Err(format!(
                    "profile {origin}: `{id}` has a pattern that is empty, leaves the host root or matches everything"
                ));
            }
            out.push((artifact, &*Box::leak(pattern.into_boxed_str())));
        }
    }
    Ok(out)
}

/// The patterns of every named profile: a built-in name, or the path of a YAML file.
pub fn load(names: &[String]) -> Result<Vec<ExtraPath>, String> {
    let mut out: Vec<ExtraPath> = Vec::new();
    for name in names {
        let found = match BUILTIN.iter().find(|(builtin, _, _)| builtin == name) {
            Some((_, _, text)) => parse(text, name)?,
            None => {
                let text = fs::read_to_string(name).map_err(|e| {
                    let known: Vec<&str> = builtin().map(|(name, _)| name).collect();
                    format!("profile {name}: {e} (not a file, and not a built-in profile: {})", known.join(", "))
                })?;
                parse(&text, name)?
            }
        };
        for extra in found {
            if !out.iter().any(|(artifact, pattern)| artifact.id == extra.0.id && *pattern == extra.1) {
                out.push(extra);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles_load_and_name_real_artifacts() {
        for (name, description) in builtin() {
            let paths = load(&[name.to_string()]).unwrap();
            assert!(!paths.is_empty() && !description.is_empty(), "{name}");
            assert!(paths.iter().all(|(_, pattern)| !pattern.starts_with('/')));
        }
        let both = load(&["teamforge".into(), "jboss".into(), "teamforge".into()]).unwrap();
        assert_eq!(both.len(), load(&["teamforge".into()]).unwrap().len() + load(&["jboss".into()]).unwrap().len());
    }

    #[test]
    fn a_profile_file_is_checked() {
        let ok = parse("artifact_paths:\n  haproxy-log:\n    - /srv/app/log/haproxy.log*\n", "t").unwrap();
        assert_eq!((ok[0].0.id, ok[0].1), ("haproxy-log", "srv/app/log/haproxy.log*"));
        assert!(parse("artifact_paths:\n  no-such:\n    - a\n", "t").err().unwrap().contains("no-such"));
        assert!(parse("artifact_paths:\n  syslog:\n    - '**'\n", "t").is_err());
        assert!(parse("artifact_paths:\n  syslog:\n    - ../x\n", "t").is_err());
        assert!(parse("paths: {}\n", "t").is_err(), "unknown keys are refused");
        assert!(load(&["no-such-profile".into()]).err().unwrap().contains("teamforge"));
    }
}
