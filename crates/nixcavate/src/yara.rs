//! Optional YARA scanning of the triaged files, with YARA-X.
//!
//! Built only with the `yara` cargo feature: YARA-X is a large dependency that most runs do
//! not need. Rules are compiled once. Each triaged file whose content was read is scanned
//! with a time limit. A match is reported by rule name, tags and metadata; the bytes that
//! matched are not copied into the finding.

use crate::findings::Finding;
use nixcavate_source::Host;
use serde_json::Value;
use std::path::PathBuf;

/// Refuses `--yara-rules` in a build that cannot honour it, before any evidence is read.
fn check(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() || cfg!(feature = "yara") {
        return Ok(());
    }
    Err("--yara-rules: this build has no YARA support; build with `cargo build --release --features yara`".into())
}

/// The rules, compiled before any evidence is read, so that a rule file that does not compile
/// stops a strict run at once and not after the parsing.
#[cfg(not(feature = "yara"))]
pub struct Prepared;

#[cfg(not(feature = "yara"))]
pub fn prepare(paths: &[PathBuf], _strict: bool) -> Result<Prepared, String> {
    check(paths)?;
    Ok(Prepared)
}

#[cfg(not(feature = "yara"))]
pub fn scan(_prepared: &Prepared, _hosts: &[Host], _records: &[Value], _findings: &mut Vec<Finding>) -> Value {
    serde_json::json!({"status": "not_searched", "reason": "no YARA rules were given"})
}

#[cfg(feature = "yara")]
pub use enabled::{prepare, scan, Prepared};

#[cfg(feature = "yara")]
mod enabled {
    use super::*;
    use crate::threat::{Confidence, Level};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::time::Duration;

    /// The longest one file is scanned for.
    const TIMEOUT: Duration = Duration::from_secs(20);

    fn rule_files(path: &std::path::Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<(), String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_file() {
            out.push(path.to_path_buf());
        } else if meta.is_dir() && depth < 8 {
            for item in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?.flatten() {
                let child = item.path();
                let rule = child.extension().is_some_and(|ext| ext == "yar" || ext == "yara");
                let Ok(kind) = item.file_type() else { continue };
                if kind.is_dir() || kind.is_file() && rule {
                    rule_files(&child, out, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    /// How many rules a source declares, by its `rule name` lines: enough to tell a file of
    /// which nothing compiled from one that lost a few rules.
    fn declared_rules(source: &str) -> usize {
        source
            .lines()
            .filter(|line| {
                let mut words = line.split_whitespace().skip_while(|w| matches!(*w, "private" | "global"));
                words.next() == Some("rule") && words.next().is_some()
            })
            .count()
    }

    pub struct Prepared {
        /// `None` when no rules were given.
        rules: Option<yara_x::Rules>,
        packs: Vec<Value>,
        rejected: Vec<Value>,
    }

    pub fn prepare(paths: &[PathBuf], strict: bool) -> Result<Prepared, String> {
        check(paths)?;
        if paths.is_empty() {
            return Ok(Prepared { rules: None, packs: Vec::new(), rejected: Vec::new() });
        }
        let mut files = Vec::new();
        for path in paths {
            rule_files(path, &mut files, 0)?;
        }
        files.sort();
        let mut compiler = yara_x::Compiler::new();
        let (mut packs, mut rejected) = (Vec::new(), Vec::new());
        for file in &files {
            let source = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let hash: String = Sha256::digest(&source).iter().map(|b| format!("{b:02x}")).collect();
            let name = file.display().to_string();
            let text = String::from_utf8_lossy(&source);
            // YARA-X keeps the rules of a file that compile and drops the ones that do not: a
            // file with errors is loaded in part unless it declares no rule that compiled.
            let before = compiler.errors().len();
            let first = compiler
                .add_source(yara_x::SourceCode::from(text.as_ref()).with_origin(name.as_str()))
                .err()
                .map(|error| error.to_string());
            let errors = compiler.errors().len() - before;
            match first {
                None => packs.push(json!({"file": name, "sha256": hash})),
                Some(reason) if declared_rules(&text) > errors => packs.push(json!({
                    "file": name, "sha256": hash, "partial": true,
                    "rules_declared": declared_rules(&text), "errors": errors, "first_error": reason,
                })),
                Some(reason) => rejected.push(json!({"file": name, "sha256": hash, "reason": reason})),
            }
        }
        let mut faulty = rejected.clone();
        faulty.extend(packs.iter().filter(|pack| pack["partial"] == true).cloned());
        if strict && !faulty.is_empty() {
            return Err(format!(
                "--strict-rules: {} YARA rule files did not compile, or not all of their rules: {}",
                faulty.len(),
                Value::Array(faulty)
            ));
        }
        Ok(Prepared { rules: Some(compiler.build()), packs, rejected })
    }

    pub fn scan(prepared: &Prepared, hosts: &[Host], records: &[Value], findings: &mut Vec<Finding>) -> Value {
        let Some(rules) = &prepared.rules else {
            return json!({"status": "not_searched", "reason": "no YARA rules were given"});
        };
        let rule_count = rules.iter().count();
        if rule_count == 0 {
            // Nothing was looked for: saying "no match" would claim a search that did not happen.
            return json!({
                "status": "not_searched",
                "reason": if prepared.rejected.is_empty() { "the rule files hold no rule" } else { "no rule file compiled" },
                "engine": "yara-x",
                "rule_files": prepared.packs,
                "rule_files_rejected": prepared.rejected,
                "rules": 0,
            });
        }
        let mut scanner = yara_x::Scanner::new(rules);
        scanner.set_timeout(TIMEOUT);
        let (mut scanned, mut timed_out, mut matches) = (0u64, 0u64, 0u64);
        for record in records.iter().filter(|r| r["content_read"] == true) {
            let host_name = record["host"].as_str().unwrap_or("");
            let Some(host) = hosts.iter().find(|h| h.name == host_name) else { continue };
            let Some(data) = host.read(record["source_path"].as_str().unwrap_or("")) else { continue };
            scanned += 1;
            let results = match scanner.scan(&data) {
                Ok(results) => results,
                Err(_) => {
                    timed_out += 1;
                    continue;
                }
            };
            for rule in results.matching_rules() {
                matches += 1;
                let mut level = Level::Medium;
                let mut description = String::new();
                for (key, value) in rule.metadata() {
                    let text = match value {
                        yara_x::MetaValue::String(text) => text.to_string(),
                        yara_x::MetaValue::Integer(n) => n.to_string(),
                        _ => continue,
                    };
                    match key {
                        "severity" | "threat_level" | "level" => level = Level::parse(&text).unwrap_or(level),
                        "description" => description = text,
                        _ => {}
                    }
                }
                let tags: Vec<String> = rule.tags().map(|tag| tag.identifier().to_string()).collect();
                let mut finding = Finding::of_record(record, "yara");
                finding.id = format!("yara-{}", rule.identifier());
                finding.severity = level;
                finding.confidence = Confidence::Medium;
                finding.category = "file-content".into();
                finding.title = format!("File matches YARA rule {}", rule.identifier());
                finding.reasoning = format!(
                    "{} matches rule `{}` (namespace {}{}){}",
                    record["path"].as_str().unwrap_or(""),
                    rule.identifier(),
                    rule.namespace(),
                    if tags.is_empty() { String::new() } else { format!(", tags {}", tags.join(" ")) },
                    if description.is_empty() { String::new() } else { format!(": {description}") }
                );
                finding.validation = "Read the rule to see what it looks for, and examine the file itself; a match is as good as its rule".into();
                finding.time = record["modified"].as_str().map(str::to_string);
                finding.time_note = "the file's modification time, which its owner can set".into();
                findings.push(finding);
            }
        }
        json!({
            "status": if matches > 0 { "matched" } else { "searched_no_match" },
            "partial": !prepared.rejected.is_empty() || prepared.packs.iter().any(|pack| pack["partial"] == true),
            "engine": "yara-x",
            "rule_files": prepared.packs,
            "rule_files_rejected": prepared.rejected,
            "rules": rule_count,
            "files_scanned": scanned,
            "files_timed_out": timed_out,
            "findings": matches,
        })
    }
}
