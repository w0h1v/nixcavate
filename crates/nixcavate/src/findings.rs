//! The findings `analyze` writes, and the rule that no finding carries a secret.
//!
//! A finding says what was seen, where (artifact, path, line or offset), how severe and how
//! certain it is, which ATT&CK technique it is, why it matched, and what to check to confirm
//! it. The evidence is the record itself with secret values replaced: a finding is passed
//! around far more freely than the evidence it came from.

use crate::threat::{Confidence, Level};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::OnceLock;

/// One finding. Field order is the key order of `findings.jsonl`.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub host: String,
    pub severity: Level,
    pub confidence: Confidence,
    /// The check or rule that matched.
    pub id: String,
    /// Which part of `analyze` produced it: `command`, `persistence`, `execution-join`,
    /// `rule`, `sigma`, `ioc`, `file-triage`, `secret`, `yara` or `aggregate`.
    pub detector: &'static str,
    pub category: String,
    /// ATT&CK technique id, empty when none applies.
    pub technique: String,
    pub tactic: String,
    pub title: String,
    /// When it happened (RFC 3339), if the evidence says.
    pub time: Option<String>,
    /// What bounds the time when the evidence gives none, or how far the time can be trusted.
    pub time_note: String,
    /// Whether `time` falls in the period under investigation; absent without a period or a time.
    pub in_period: Option<bool>,
    pub artifact: String,
    pub source_path: String,
    pub source_line: Option<u64>,
    pub source_offset: Option<u64>,
    /// Why it matched.
    pub reasoning: String,
    /// What to look at to confirm or dismiss it.
    pub validation: String,
    /// The record, as JSON, with secret values replaced by `[redacted]`.
    pub evidence: String,
}

impl Finding {
    /// A finding about one parsed record. The time is the record's own, when it has one.
    pub fn of_record(record: &Value, detector: &'static str) -> Finding {
        let text = |name: &str| record.get(name).and_then(Value::as_str).unwrap_or("").to_string();
        let time = crate::schema::field(record, "@timestamp").and_then(|v| v.as_str().map(str::to_string));
        Finding {
            host: text("host"),
            severity: Level::Info,
            confidence: Confidence::Medium,
            id: String::new(),
            detector,
            category: String::new(),
            technique: String::new(),
            tactic: String::new(),
            title: String::new(),
            time,
            time_note: String::new(),
            in_period: None,
            artifact: text("artifact"),
            source_path: text("source_path"),
            source_line: record.get("source_line").and_then(Value::as_u64),
            source_offset: record.get("source_offset").and_then(Value::as_u64),
            reasoning: String::new(),
            validation: String::new(),
            evidence: redact_value(record).to_string(),
        }
    }

    /// What makes two findings the same finding, for removing repeats.
    pub fn key(&self) -> (&str, &str, &str, Option<u64>, Option<u64>, &str) {
        (&self.host, &self.id, &self.source_path, self.source_line, self.source_offset, &self.reasoning)
    }
}

struct Rule {
    pattern: Regex,
    replacement: &'static str,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let rule = |pattern: &str, replacement: &'static str| Rule {
            pattern: Regex::new(pattern).expect("a redaction pattern is a valid expression"),
            replacement,
        };
        vec![
            // A private key, whole or cut short.
            rule(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
                "-----BEGIN PRIVATE KEY----- [redacted]",
            ),
            // Kerberos tickets and hashes in the formats cracking tools read.
            rule(r"\$krb5(tgs|asrep|pa)\$[^\s'\x22]+", "$$krb5$1$$[redacted]"),
            // NTLM hash pairs and other long hex secrets after a colon.
            rule(r"\b[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}\b", "[redacted-hash]"),
            // `password=...`, `DB_PASSWORD: ...`, `cpassword="..."`, `client_secret=...`.
            rule(
                r#"(?i)\b([a-z0-9_.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|credential|private[_-]?key)[a-z0-9_.-]*)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&|]+)"#,
                "$1$2[redacted]",
            ),
            // `--password X`, `--password=X`, `--token X`.
            rule(r"(?i)(--?(?:password|passwd|pass|secret|token|api-key|auth-token|hashes)(?:=|\s+))(\S+)", "$1[redacted]"),
            // `-p secret` and `-psecret` of the clients that take a password there.
            rule(
                r"(?i)\b((?:sshpass|mysql|mysqldump|mysqladmin|smbclient|smbmap|rpcclient|xfreerdp|rdesktop|evil-winrm|nxc|netexec|crackmapexec|cme|ldapsearch|ldapdomaindump|kerbrute)\b[^|;&\n]*?\s-[pPw]\s*)([^\s-]\S*)",
                "$1[redacted]",
            ),
            // `curl -u user:password`.
            rule(r"(?i)(\b(?:curl|wget)\b[^|;&\n]*?\s(?:-u|--user)\s+[^\s:]+:)(\S+)", "$1[redacted]"),
            // `scheme://user:password@host`.
            rule(r"(://[^/\s:@]+:)([^@\s/]+)@", "$1[redacted]@"),
            // `DOMAIN/user:password@host`, the form impacket tools take.
            rule(r"(\b[\w.-]+/[\w.$-]+:)([^@\s]+)@", "$1[redacted]@"),
        ]
    })
}

/// `text` with the secret values it holds replaced by `[redacted]`. What a value was for stays
/// readable (`--password [redacted]`); the value does not.
pub fn redact(text: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(text);
    for rule in rules() {
        if let Cow::Owned(changed) = rule.pattern.replace_all(&out, rule.replacement) {
            out = Cow::Owned(changed);
        }
    }
    out
}

/// A record with every string in it redacted, and the value of every field named like a
/// secret replaced whole.
pub fn redact_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact(text).into_owned()),
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    let secret_key = ["password", "passwd", "secret", "token", "cpassword", "private_key", "hash"]
                        .iter()
                        .any(|needle| lower == *needle || lower.ends_with(&format!("_{needle}")));
                    let kept = matches!(value, Value::Null | Value::Bool(_)) || value.as_str() == Some("");
                    let value =
                        if secret_key && !kept { Value::String("[redacted]".into()) } else { redact_value(value) };
                    (key.clone(), value)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Findings as JSON Lines, in the order given.
pub fn to_jsonl(findings: &[Finding]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for finding in findings {
        serde_json::to_writer(&mut out, finding).map_err(|e| e.to_string())?;
        out.push(b'\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secrets_are_replaced_and_their_purpose_stays_readable() {
        let cases = [
            ("mysql -u root -pS3cretPw db", "mysql -u root -p[redacted] db"),
            ("sshpass -p 'hunter2' ssh a@b", "sshpass -p [redacted] ssh a@b"),
            ("curl -u admin:hunter2 https://x/", "curl -u admin:[redacted] https://x/"),
            ("export DB_PASSWORD=hunter2", "export DB_PASSWORD=[redacted]"),
            ("tool --password hunter2 --host x", "tool --password [redacted] --host x"),
            ("tool --token=abc123", "tool --token=[redacted]"),
            ("git clone https://bob:hunter2@git.example/x.git", "git clone https://bob:[redacted]@git.example/x.git"),
            ("GetUserSPNs.py corp.example/svc:hunter2@10.0.0.1", "GetUserSPNs.py corp.example/svc:[redacted]@10.0.0.1"),
            ("$krb5tgs$18$svc$CORP$abcdef0123456789", "$krb5tgs$[redacted]"),
            ("cpassword=\"j1Uyj3Vx8TY9LtLZil2uAuZk\" changed", "cpassword=[redacted] changed"),
            (
                "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
                "Administrator:500:[redacted-hash]:::",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(redact(input), expected, "{input}");
        }
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----\n";
        assert!(!redact(key).contains("b3Blbn"));
        assert!(!redact("-----BEGIN RSA PRIVATE KEY-----\nMIIEow").contains("MIIEow"), "a key cut short");
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for text in [
            "ls -la /var/log",
            "sudo find /var -type f -delete",
            "ping -p ff 10.0.0.1",
            "cat /etc/passwd",
            "ssh -p 2222 host",
            "http://example.com/path",
            "tar -czf /tmp/x.tgz /etc",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn a_record_is_redacted_field_by_field() {
        let record = json!({"host":"web01","artifact":"bash-history","command":"mysql -pS3cret db","user":"root",
            "password":"plain","nested":{"api_token":"abc","note":"fine"},"count":3,"hash_kind":"sha512"});
        let out = redact_value(&record).to_string();
        assert!(!out.contains("S3cret") && !out.contains("plain") && !out.contains("\"abc\""), "{out}");
        assert!(out.contains("\"note\":\"fine\"") && out.contains("\"count\":3") && out.contains("sha512"), "{out}");
        let finding = Finding::of_record(&record, "command");
        assert_eq!((finding.host.as_str(), finding.artifact.as_str()), ("web01", "bash-history"));
        assert!(!finding.evidence.contains("S3cret"));
    }
}
