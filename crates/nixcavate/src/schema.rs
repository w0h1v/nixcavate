//! The detection view: one set of field names over records of every artifact.
//!
//! Each parser names its fields for its own format (`client_ip`, `remote_address`,
//! `remote_host`). A rule should not have to know that. This maps the fields a detection needs
//! onto stable names, modelled on the Elastic Common Schema, without changing the records:
//!
//! ```text
//! bash-history.command   -> process.command_line
//! haproxy-log.client_ip  -> source.ip
//! haproxy-log.status     -> http.response.status_code
//! bodyfile.path          -> file.path
//! audit-log EXECVE       -> process.command_line
//! ```
//!
//! The view is read field by field ([`field`]): nothing is built for a record until a rule
//! asks. A field the view does not know is looked up in the record under its own name, so a
//! rule can still use `termination_state` or any other raw field.

use serde_json::Value;
use std::borrow::Cow;

/// What kind of event the records of an artifact are.
struct Kind {
    artifact: &'static str,
    category: &'static str,
    action: &'static str,
}

const fn kind(artifact: &'static str, category: &'static str, action: &'static str) -> Kind {
    Kind { artifact, category, action }
}

/// `event.category` and `event.action` by artifact. Artifacts not listed have the category
/// `host` and no action.
const KINDS: &[Kind] = &[
    kind("bash-history", "process", "shell_history"),
    kind("zsh-history", "process", "shell_history"),
    kind("fish-history", "process", "shell_history"),
    kind("tool-history", "process", "tool_history"),
    kind("python-history", "process", "tool_history"),
    kind("mysql-history", "process", "tool_history"),
    kind("sudo-log", "process", "sudo"),
    kind("sudo-io", "process", "sudo"),
    kind("audit-log", "process", "audit"),
    kind("pacct", "process", "process_accounting"),
    kind("live-processes", "process", "process_listing"),
    kind("cloud-remote-exec", "process", "remote_execution"),
    kind("cron", "persistence", "scheduled_execution"),
    kind("anacron", "persistence", "scheduled_execution"),
    kind("at-jobs", "persistence", "scheduled_execution"),
    kind("systemd-units", "persistence", "service_execution"),
    kind("rc-local", "persistence", "boot_execution"),
    kind("shell-profiles", "persistence", "login_execution"),
    kind("auth-log", "authentication", ""),
    kind("wtmp", "authentication", "login"),
    kind("btmp", "authentication", "login_failed"),
    kind("web-access-log", "web", "http_request"),
    kind("haproxy-log", "web", "http_request"),
    kind("squid-access-log", "web", "http_request"),
    kind("modsec-audit-log", "web", "http_request"),
    kind("bodyfile", "file", "file_listing"),
    kind("suspicious-files", "file", "file_triage"),
    kind("live-network", "network", "socket_listing"),
    kind("syslog", "host", "log"),
    kind("journald", "host", "log"),
];

/// A canonical field and the record field that holds it, for the artifacts named (`*`: any).
struct Mapping {
    canon: &'static str,
    artifacts: &'static [&'static str],
    raw: &'static str,
}

const fn map(canon: &'static str, artifacts: &'static [&'static str], raw: &'static str) -> Mapping {
    Mapping { canon, artifacts, raw }
}

const ANY: &[&str] = &["*"];
const COMMAND_SOURCES: &[&str] = &[
    "bash-history",
    "zsh-history",
    "fish-history",
    "tool-history",
    "python-history",
    "mysql-history",
    "sudo-log",
    "sudo-io",
    "audit-log",
    "auth-log",
    "journald",
    "live-processes",
    "cloud-remote-exec",
    "cron",
    "anacron",
    "at-jobs",
];

/// The first mapping whose raw field holds a value wins, so order matters within a field.
const MAPPINGS: &[Mapping] = &[
    map("@timestamp", ANY, "time"),
    map("@timestamp", &["pacct"], "started"),
    map("@timestamp", &["bodyfile", "suspicious-files"], "modified"),
    // A script the cloud agent was handed has no time in it: when its file was written.
    map("@timestamp", &["cloud-remote-exec"], "modified"),
    map("host.name", ANY, "host"),
    map("nixcavate.artifact", ANY, "artifact"),
    map("nixcavate.source_path", ANY, "source_path"),
    map("process.command_line", COMMAND_SOURCES, "command"),
    map("process.command_line", &["systemd-units"], "exec_start"),
    map("process.command_line", &["rc-local", "shell-profiles"], "text"),
    map("process.name", &["pacct", "live-open-files"], "command"),
    map("process.name", &["audit-log"], "comm"),
    map("process.name", &["syslog", "journald", "auth-log"], "program"),
    map("process.executable", &["audit-log"], "exe"),
    map("process.pid", ANY, "pid"),
    map("process.parent.pid", ANY, "ppid"),
    map("process.working_directory", &["sudo-log", "sudo-io", "auth-log", "audit-log"], "cwd"),
    map("user.name", ANY, "user"),
    map("user.name", &["sudoers"], "who"),
    map("user.id", ANY, "uid"),
    map("user.effective.name", &["sudo-log", "sudo-io"], "run_user"),
    map("user.effective.name", &["auth-log", "sudoers"], "run_as"),
    map("user.effective.name", &["systemd-units"], "run_user"),
    map("source.ip", &["haproxy-log", "modsec-audit-log", "squid-access-log"], "client_ip"),
    map("source.ip", ANY, "remote_address"),
    map("source.ip", &["wtmp", "btmp", "utmp"], "address"),
    map("source.port", &["haproxy-log", "modsec-audit-log"], "client_port"),
    map("source.port", ANY, "remote_port"),
    map("destination.ip", &["modsec-audit-log"], "server_ip"),
    map("destination.ip", &["live-network"], "remote_address"),
    map("destination.port", &["live-network"], "remote_port"),
    map("http.request.method", &["haproxy-log", "web-access-log", "modsec-audit-log", "squid-access-log"], "method"),
    map(
        "http.response.status_code",
        &["haproxy-log", "web-access-log", "modsec-audit-log", "squid-access-log"],
        "status",
    ),
    map("http.response.bytes", &["haproxy-log", "web-access-log"], "bytes"),
    map("user_agent.original", &["web-access-log", "modsec-audit-log"], "user_agent"),
    map("url.original", &["modsec-audit-log"], "uri"),
    map("service.name", &["journald", "systemd-units"], "unit"),
    map("service.name", &["haproxy-log"], "backend"),
    map("file.path", &["bodyfile", "live-open-files", "suspicious-files"], "path"),
    map("file.mode", &["bodyfile", "cron-scripts", "init-d", "suspicious-files"], "mode"),
    map("file.uid", &["bodyfile", "cron-scripts", "init-d", "suspicious-files"], "uid"),
    map("file.gid", &["bodyfile", "cron-scripts", "init-d", "suspicious-files"], "gid"),
    map("file.size", &["bodyfile", "cron-scripts", "init-d", "suspicious-files"], "size"),
    map("file.world_writable", &["bodyfile", "suspicious-files"], "world_writable"),
    map("file.setuid", &["bodyfile", "suspicious-files"], "suid"),
    map("file.setgid", &["bodyfile", "suspicious-files"], "sgid"),
    map("file.hash.sha256", &["suspicious-files"], "sha256"),
    map("message", &["syslog", "journald", "auth-log", "tomcat-log", "sudo-log"], "message"),
    map("event.outcome", &["audit-log"], "success"),
    map("event.action", &["auth-log", "journald"], "event"),
    map("event.type", &["audit-log"], "record_type"),
    map("event.type", &["wtmp", "btmp", "utmp"], "type"),
];

/// Fields computed from a record, not copied from it.
const DERIVED: [&str; 5] = ["event.category", "event.action", "url.path", "url.original", "process.command_word"];

fn applies(mapping: &Mapping, artifact: &str) -> bool {
    mapping.artifacts.iter().any(|a| *a == "*" || *a == artifact)
}

fn present(value: &Value) -> bool {
    !matches!(value, Value::Null) && value.as_str() != Some("")
}

/// The request path of a web record: `GET /a?b HTTP/1.1` and `/a?b` both give `/a`.
fn url_path(record: &Value) -> Option<String> {
    let request = record.get("request").or_else(|| record.get("uri"))?.as_str()?;
    let target = match request.split_whitespace().collect::<Vec<_>>().as_slice() {
        [_method, target, ..] if target.starts_with('/') || target.contains("://") => *target,
        [target] => *target,
        _ => return None,
    };
    let path = target.split_once("://").map_or(target, |(_, rest)| rest.find('/').map_or("/", |at| &rest[at..]));
    Some(path.split(['?', '#']).next().unwrap_or(path).to_string())
}

/// The value of a detection field for a record: the canonical field when the view knows it,
/// else the record's own field of that name. `None` when the record has no such value.
pub fn field<'a>(record: &'a Value, name: &str) -> Option<Cow<'a, Value>> {
    let artifact = record.get("artifact").and_then(Value::as_str).unwrap_or("");
    for mapping in MAPPINGS.iter().filter(|m| m.canon == name && applies(m, artifact)) {
        if let Some(value) = record.get(mapping.raw).filter(|v| present(v)) {
            return Some(Cow::Borrowed(value));
        }
    }
    let kind = || KINDS.iter().find(|k| k.artifact == artifact);
    match name {
        "event.category" => Some(Cow::Owned(Value::from(kind().map_or("host", |k| k.category)))),
        "event.action" => kind().filter(|k| !k.action.is_empty()).map(|k| Cow::Owned(Value::from(k.action))),
        "url.path" => url_path(record).map(|path| Cow::Owned(Value::from(path))),
        "url.original" => record.get("request").filter(|v| present(v)).map(Cow::Borrowed),
        // The program a command line runs, without its directory: what stands in for the
        // image path on a record that has only the command (a history line).
        "process.command_word" => {
            let words: Vec<Value> = crate::hunt_checks::segments(command_line(record)?)
                .iter()
                .map(|segment| Value::from(segment.name()))
                .filter(|name| name.as_str() != Some(""))
                .collect();
            (!words.is_empty()).then_some(Cow::Owned(Value::Array(words)))
        }
        _ => record.get(name).filter(|v| present(v)).map(Cow::Borrowed),
    }
}

/// True when records of the artifact can hold the field: through the view, or (for a name the
/// view does not define) because any record might. Decides whether a rule is eligible to run.
pub fn provides(artifact: &str, name: &str) -> bool {
    let canonical = MAPPINGS.iter().any(|m| m.canon == name) || DERIVED.contains(&name);
    if !canonical {
        return true;
    }
    match name {
        "event.category" => true,
        "event.action" => {
            KINDS.iter().any(|k| k.artifact == artifact && !k.action.is_empty()) || artifact == "auth-log"
        }
        "process.command_word" => provides(artifact, "process.command_line"),
        "url.path" | "url.original" => {
            ["haproxy-log", "web-access-log", "modsec-audit-log", "squid-access-log"].contains(&artifact)
        }
        _ => MAPPINGS.iter().any(|m| m.canon == name && applies(m, artifact)),
    }
}

/// The command line a record holds, if it is a record of something that ran or would run.
pub fn command_line(record: &Value) -> Option<&str> {
    let artifact = record.get("artifact").and_then(Value::as_str).unwrap_or("");
    MAPPINGS
        .iter()
        .filter(|m| m.canon == "process.command_line" && applies(m, artifact))
        .find_map(|m| record.get(m.raw).and_then(Value::as_str).filter(|s| !s.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(record: &Value, name: &str) -> Option<String> {
        field(record, name).map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
    }

    #[test]
    fn parser_fields_map_onto_one_name() {
        let history = json!({"host":"web01","artifact":"bash-history","source_path":"root/.bash_history","user":"root","time":null,"command":"id"});
        assert_eq!(text(&history, "process.command_line").as_deref(), Some("id"));
        assert_eq!(text(&history, "user.name").as_deref(), Some("root"));
        assert_eq!(text(&history, "event.category").as_deref(), Some("process"));
        assert_eq!(text(&history, "event.action").as_deref(), Some("shell_history"));
        assert_eq!(text(&history, "@timestamp"), None, "a null time is no time");
        assert_eq!(text(&history, "host.name").as_deref(), Some("web01"));

        let proxy = json!({"artifact":"haproxy-log","client_ip":"203.0.113.9","status":503,"method":"GET",
            "request":"GET /app/login?next=%2F HTTP/1.1","backend":"app","termination_state":"SC--"});
        assert_eq!(text(&proxy, "source.ip").as_deref(), Some("203.0.113.9"));
        assert_eq!(text(&proxy, "http.response.status_code").as_deref(), Some("503"));
        assert_eq!(text(&proxy, "url.path").as_deref(), Some("/app/login"));
        assert_eq!(text(&proxy, "termination_state").as_deref(), Some("SC--"), "raw fields stay reachable");

        let access =
            json!({"artifact":"web-access-log","remote_address":"2001:db8::1","request":"/v6?x=1","status":200});
        assert_eq!(text(&access, "source.ip").as_deref(), Some("2001:db8::1"));
        assert_eq!(text(&access, "url.path").as_deref(), Some("/v6"));

        let file = json!({"artifact":"bodyfile","path":"/usr/local/scripts/job","mode":"-rwxrwxrwx","uid":0,"world_writable":true});
        assert_eq!(text(&file, "file.path").as_deref(), Some("/usr/local/scripts/job"));
        assert_eq!(text(&file, "file.world_writable").as_deref(), Some("true"));

        let execve = json!({"artifact":"audit-log","record_type":"EXECVE","command":"sh -c id","exe":null});
        assert_eq!(text(&execve, "process.command_line").as_deref(), Some("sh -c id"));
        assert_eq!(text(&execve, "process.executable"), None);
        assert_eq!(command_line(&execve), Some("sh -c id"));
        assert_eq!(command_line(&file), None);
    }

    #[test]
    fn eligibility_follows_the_mappings() {
        assert!(provides("bash-history", "process.command_line"));
        assert!(!provides("bodyfile", "process.command_line"));
        assert!(provides("haproxy-log", "url.path") && !provides("syslog", "url.path"));
        assert!(provides("syslog", "some_raw_field"), "a raw field cannot be ruled out");
    }
}
