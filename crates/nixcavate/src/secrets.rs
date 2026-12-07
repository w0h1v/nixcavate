//! Credential material in files, described without repeating it.
//!
//! `analyze` reads the files it triages for what an intruder collects or leaves behind:
//! Kerberos tickets in the formats cracking tools read, directory dumps, Group Policy
//! passwords, private keys, credential stores, and passwords in configuration. Each is
//! reported by type, place, account, encryption type and counts. The value itself (a hash, a
//! key, a password) is never copied into a record: a report is passed around far more freely
//! than the evidence. Long random material (a key, a ticket) gets a short fingerprint so two
//! copies can be told to be the same; a password gets only its length, because a fingerprint
//! of a short secret can be guessed back.

use regex::bytes::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The most of a file that is read for credential material.
const SCAN_BYTES: usize = 16 << 20;
/// The most configuration secrets reported for one file.
const MAX_CONFIG_SECRETS: usize = 40;

/// The first 16 hex digits of the SHA-256 of `bytes`.
pub fn fingerprint(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn etype_name(etype: &str) -> &'static str {
    match etype {
        "17" => "aes128-cts-hmac-sha1-96",
        "18" => "aes256-cts-hmac-sha1-96",
        "23" => "rc4-hmac",
        "1" | "3" => "des-cbc",
        _ => "unknown",
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control()).take(200).collect()
}

/// One line of a ticket-request log that separates its fields with `|` and starts with a tag
/// (`TGS_AES|requester|service|account|etype=18|...`, `TGSERR|requester|service|account|7(S_PRINCIPAL_UNKNOWN)`):
/// the form custom roasting tools write, where hashcat's `$krb5tgs$` never appears.
enum Piped<'a> {
    Ticket { asrep: bool, service: &'a str, account: &'a str, etype: &'a str, material: &'a str },
    Error(String),
    Other,
}

fn piped(line: &[u8]) -> Option<Piped<'_>> {
    let text = std::str::from_utf8(line).ok()?.trim();
    let fields: Vec<&str> = text.split('|').map(str::trim).collect();
    let tag = *fields.first()?;
    let tagged = !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let asrep = tag.starts_with("AS");
    if fields.len() < 3 || !tagged || !(tag.starts_with("TGS") || tag.starts_with("TGT") || asrep) {
        return None;
    }
    if tag.contains("ERR") {
        let last = fields.last().copied().unwrap_or("");
        let name = last.split_once('(').and_then(|(_, rest)| rest.split_once(')')).map(|(name, _)| name).unwrap_or("");
        let named = !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        return Some(Piped::Error(match name {
            _ if !named => "other".into(),
            _ if name.starts_with("KDC_ERR_") || name.starts_with("KRB_") => name.to_string(),
            _ => format!("KDC_ERR_{name}"),
        }));
    }
    let etype = fields.iter().find_map(|f| f.strip_prefix("etype="));
    let material = fields
        .iter()
        .copied()
        .filter(|f| f.len() >= 32 && f.bytes().all(|b| b.is_ascii_hexdigit()))
        .max_by_key(|f| f.len());
    match (etype, material) {
        (Some(etype), Some(material)) if etype.bytes().all(|b| b.is_ascii_digit()) => Some(Piped::Ticket {
            asrep,
            service: if asrep { "" } else { fields.get(2).copied().unwrap_or("") },
            account: fields.get(if asrep { 1 } else { 3 }).copied().unwrap_or(""),
            etype,
            material,
        }),
        _ => Some(Piped::Other),
    }
}

/// Kerberos service tickets and AS-REP replies in hashcat and John formats, with the error
/// lines of the tool that wrote them: what a roasting attempt got, and how often it failed.
fn kerberos(data: &[u8], out: &mut Vec<Value>) {
    let has_hash = memchr::memmem::find(data, b"$krb5").is_some();
    let has_error =
        memchr::memmem::find(data, b"KDC_ERR_").is_some() || memchr::memmem::find(data, b"KRB_AP_ERR_").is_some();
    let has_piped = memchr::memmem::find(data, b"|etype=").is_some() || memchr::memmem::find(data, b"ERR|").is_some();
    if !has_hash && !has_error && !has_piped {
        return;
    }
    let (mut tgs, mut asrep) = (BTreeMap::<String, u64>::new(), BTreeMap::<String, u64>::new());
    let mut errors = BTreeMap::<String, u64>::new();
    let (mut error_lines, mut listed) = (0u64, 0usize);
    for (index, line) in data.split(|&b| b == b'\n').enumerate() {
        let hash = memchr::memmem::find(line, b"$krb5tgs$")
            .map(|at| (true, at))
            .or_else(|| memchr::memmem::find(line, b"$krb5asrep$").map(|at| (false, at)));
        if let Some((is_tgs, at)) = hash {
            let text = String::from_utf8_lossy(&line[at..]);
            let mut fields = text.split('$').skip(2);
            let first = fields.next().unwrap_or("");
            let (etype, principal) = if first.chars().all(|c| c.is_ascii_digit()) && !first.is_empty() {
                (first.to_string(), fields.next().unwrap_or(""))
            } else {
                ("23".to_string(), first)
            };
            let clean = |field: &str| lossy(field.trim_matches('*').as_bytes());
            let (account, realm, service) = if is_tgs {
                (clean(principal), clean(fields.next().unwrap_or("")), clean(fields.next().unwrap_or("")))
            } else {
                let principal = principal.split(':').next().unwrap_or("");
                let (account, realm) = principal.split_once('@').unwrap_or((principal, ""));
                (clean(account), clean(realm), String::new())
            };
            *if is_tgs { &mut tgs } else { &mut asrep }.entry(etype.clone()).or_default() += 1;
            if listed < 50 {
                listed += 1;
                out.push(json!({
                    "type": if is_tgs { "kerberos-service-ticket-hash" } else { "kerberos-asrep-hash" },
                    "line": index as u64 + 1,
                    "account": account,
                    "realm": realm,
                    "service": service,
                    "encryption_type": etype_name(&etype),
                    "etype": etype,
                    "fingerprint": fingerprint(line[at..].trim_ascii_end()),
                }));
            }
            continue;
        }
        match if has_piped { piped(line) } else { None } {
            Some(Piped::Ticket { asrep: is_asrep, service, account, etype, material }) => {
                *if is_asrep { &mut asrep } else { &mut tgs }.entry(etype.to_string()).or_default() += 1;
                if listed < 50 {
                    listed += 1;
                    out.push(json!({
                        "type": if is_asrep { "kerberos-asrep-hash" } else { "kerberos-service-ticket-hash" },
                        "line": index as u64 + 1,
                        "account": lossy(account.as_bytes()),
                        "realm": "",
                        "service": lossy(service.as_bytes()),
                        "encryption_type": etype_name(etype),
                        "etype": etype,
                        "fingerprint": fingerprint(material.as_bytes()),
                    }));
                }
                continue;
            }
            Some(Piped::Error(code)) => {
                error_lines += 1;
                *errors.entry(code).or_default() += 1;
                continue;
            }
            Some(Piped::Other) => continue,
            None => {}
        }
        let lower = line.to_ascii_lowercase();
        let failed = [&b"kdc_err_"[..], b"krb_ap_err_", b"[-]", b"error", b"exception", b"traceback", b"failed"]
            .iter()
            .any(|needle| memchr::memmem::find(&lower, needle).is_some());
        if failed {
            error_lines += 1;
            let code = ["KDC_ERR_", "KRB_AP_ERR_"].iter().find_map(|prefix| {
                let at = memchr::memmem::find(line, prefix.as_bytes())?;
                let end =
                    line[at..].iter().position(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_'))?;
                Some(String::from_utf8_lossy(&line[at..at + end]).into_owned())
            });
            *errors.entry(code.unwrap_or_else(|| "other".into())).or_default() += 1;
        }
    }
    let total = |map: &BTreeMap<String, u64>| map.values().sum::<u64>();
    if total(&tgs) + total(&asrep) == 0 && !errors.keys().any(|code| code != "other") {
        return;
    }
    let by_etype = |map: &BTreeMap<String, u64>| -> Value {
        Value::Object(map.iter().map(|(etype, n)| (etype_name(etype).to_string(), json!(n))).collect())
    };
    out.push(json!({
        "type": "kerberos-roasting-results",
        "service_ticket_hashes": total(&tgs),
        "service_ticket_hashes_by_encryption": by_etype(&tgs),
        "asrep_hashes": total(&asrep),
        "asrep_hashes_by_encryption": by_etype(&asrep),
        "error_lines": error_lines,
        "errors": errors,
    }));
}

/// A directory dump: LDIF, or the JSON `ldapdomaindump` and similar tools write.
fn ldap(data: &[u8], out: &mut Vec<Value>) {
    let ldif = data.starts_with(b"dn: ") || memchr::memmem::find(data, b"\ndn: ").is_some();
    let json_dump = memchr::memmem::find(data, b"\"sAMAccountName\"").is_some();
    if !(ldif && memchr::memmem::find(&data[..data.len().min(1 << 20)], b"bjectClass").is_some()) && !json_dump {
        return;
    }
    let mut counts = BTreeMap::<&str, u64>::new();
    if !ldif {
        // JSON has no line per attribute: count the keys.
        let lower = data.to_ascii_lowercase();
        for (key, name) in [
            ("\"samaccountname\"", "accounts"),
            ("\"serviceprincipalname\"", "accounts_with_service_principal_names"),
            ("\"ms-mcs-admpwd\"", "laps_password_attributes"),
            ("\"mslaps-password\"", "laps_password_attributes"),
            ("\"userpassword\"", "password_attributes"),
            ("\"unicodepwd\"", "password_attributes"),
        ] {
            let found = memchr::memmem::find_iter(&lower, key.as_bytes()).count() as u64;
            if found > 0 {
                *counts.entry(name).or_default() += found;
            }
        }
    }
    let mut add = |name: &'static str| *counts.entry(name).or_default() += 1;
    for line in data.split(|&b| b == b'\n').filter(|_| ldif) {
        let lower = line.trim_ascii().to_ascii_lowercase();
        let lower = lower.strip_prefix(b"\"").unwrap_or(&lower);
        let attr = |name: &str| {
            lower.strip_prefix(name.as_bytes()).is_some_and(|rest| rest.starts_with(b":") || rest.starts_with(b"\""))
        };
        let value = || {
            lower
                .rsplit(|&b| b == b':')
                .next()
                .map(|v| String::from_utf8_lossy(v).trim().to_string())
                .unwrap_or_default()
        };
        if attr("dn") {
            add("entries");
        } else if attr("samaccountname") {
            add("accounts");
            if value().trim_matches(['"', ',', ' ', '[', ']']).ends_with('$') {
                add("computer_accounts");
            }
        } else if attr("objectclass") && value().contains("computer") {
            add("computer_objects");
        } else if attr("serviceprincipalname") {
            add("service_principal_names");
        } else if attr("useraccountcontrol") {
            if let Ok(flags) = value().trim_matches(['"', ',', ' ']).parse::<u64>() {
                if flags & 0x40_0000 != 0 {
                    add("accounts_without_kerberos_preauthentication");
                }
                if flags & 0x8_0000 != 0 {
                    add("accounts_trusted_for_delegation");
                }
            }
        } else if attr("ms-mcs-admpwd") || attr("mslaps-password") || attr("mslaps-encryptedpassword") {
            add("laps_password_attributes");
        } else if attr("userpassword") || attr("unicodepwd") || attr("unixuserpassword") {
            add("password_attributes");
        } else if attr("admincount") && value().trim_matches(['"', ',', ' ']) == "1" {
            add("privileged_accounts");
        }
    }
    if counts.get("accounts").copied().unwrap_or(0) + counts.get("entries").copied().unwrap_or(0) == 0 {
        return;
    }
    let mut record = Map::new();
    record.insert("type".into(), "directory-dump".into());
    record.insert("format".into(), if ldif { "ldif" } else { "json" }.into());
    for (name, count) in counts {
        record.insert(name.into(), count.into());
    }
    out.push(Value::Object(record));
}

/// The value of `name="..."` in an XML element, as text.
fn attribute(element: &[u8], name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let lower = element.to_ascii_lowercase();
    let at = memchr::memmem::find(&lower, needle.to_ascii_lowercase().as_bytes())?;
    // The name must start the attribute: `userName` is not `name`.
    if at > 0 && !lower[at - 1].is_ascii_whitespace() {
        return attribute(&element[at + 1..], name);
    }
    let rest = &element[at + needle.len()..];
    let end = memchr::memchr(b'"', rest)?;
    Some(lossy(&rest[..end]))
}

/// Passwords in Group Policy Preferences (`cpassword`, encrypted with a published key) and
/// the auto-logon `DefaultPassword` registry preference.
fn group_policy(data: &[u8], out: &mut Vec<Value>) {
    let lower = data.to_ascii_lowercase();
    let line_of = |at: usize| memchr::memchr_iter(b'\n', &data[..at]).count() as u64 + 1;
    let element = |at: usize| {
        let start = memchr::memrchr(b'<', &data[..at]).unwrap_or(0);
        let end = memchr::memchr(b'>', &data[at..]).map_or(data.len(), |i| at + i);
        &data[start..end]
    };
    for at in memchr::memmem::find_iter(&lower, b"cpassword=\"") {
        let value_start = at + b"cpassword=\"".len();
        let length = memchr::memchr(b'"', &data[value_start..]).unwrap_or(0);
        if length == 0 {
            continue;
        }
        let here = element(at);
        // The account is on the element itself, or on the enclosing one (`<User name=...>`).
        let before = &data[at.saturating_sub(600)..at];
        let account = ["userName", "runAs", "accountName", "username", "newName"]
            .iter()
            .find_map(|name| attribute(here, name).filter(|v| !v.is_empty()))
            .or_else(|| memchr::memmem::rfind(before, b"name=\"").and_then(|i| attribute(&before[i..], "name")))
            .unwrap_or_default();
        out.push(json!({
            "type": "group-policy-password",
            "line": line_of(at),
            "account": account,
            "changed": attribute(here, "changed").unwrap_or_default(),
            "protection": "encrypted with the published Group Policy Preferences key (recoverable by anyone)",
            "value_length": length as u64,
        }));
    }
    for at in memchr::memmem::find_iter(&lower, b"name=\"defaultpassword\"") {
        let here = element(at);
        let Some(value) = attribute(here, "value").filter(|v| !v.is_empty()) else { continue };
        let account = memchr::memmem::find_iter(&lower, b"name=\"defaultusername\"")
            .find_map(|i| attribute(element(i), "value"))
            .unwrap_or_default();
        out.push(json!({
            "type": "auto-logon-password",
            "line": line_of(at),
            "account": account,
            "protection": "none",
            "value_length": value.chars().count() as u64,
        }));
    }
}

/// Standard base64, for the first bytes of an OpenSSH key. Stops at the first other byte.
fn base64_prefix(text: &[u8], limit: usize) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u8);
    for &byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'\r' | b'\n' => continue,
            _ => break,
        };
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// PEM private keys: the kind, whether the key is encrypted, and a fingerprint of the block.
fn private_keys(data: &[u8], out: &mut Vec<Value>) {
    let mut from = 0;
    while let Some(found) = memchr::memmem::find(&data[from..], b"-----BEGIN ") {
        let start = from + found;
        from = start + 11;
        let header_end = match memchr::memmem::find(&data[from..data.len().min(from + 64)], b"-----") {
            Some(i) => from + i,
            None => continue,
        };
        let kind = &data[from..header_end];
        if !kind.ends_with(b"PRIVATE KEY") {
            continue;
        }
        let body_start = header_end + 5;
        let end = memchr::memmem::find(&data[body_start..], b"-----END ").map_or(data.len(), |i| body_start + i);
        let body = &data[body_start..end];
        let kind_text = lossy(kind);
        let encrypted = if kind_text.contains("ENCRYPTED")
            || memchr::memmem::find(&body[..body.len().min(200)], b"ENCRYPTED").is_some()
        {
            Some(true)
        } else if kind_text == "OPENSSH PRIVATE KEY" {
            // `openssh-key-v1\0`, then the cipher name as a length-prefixed string.
            let head = base64_prefix(body.trim_ascii_start(), 48);
            head.get(19..23).map(|cipher| cipher != b"none")
        } else {
            Some(false)
        };
        out.push(json!({
            "type": "private-key",
            "line": memchr::memchr_iter(b'\n', &data[..start]).count() as u64 + 1,
            "key_type": kind_text.trim_end_matches("PRIVATE KEY").trim().to_string(),
            "encrypted": encrypted,
            "fingerprint": fingerprint(&data[start..end]),
        }));
        from = end;
        if out.len() > 200 {
            break;
        }
    }
}

/// Key and credential stores, known by their first bytes or their name.
fn stores(path: &str, data: &[u8], out: &mut Vec<Value>) {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    let kind = if data.starts_with(&[0xCE, 0xCE, 0xCE, 0xCE]) {
        "java-keystore-jceks"
    } else if data.starts_with(&[0xFE, 0xED, 0xFE, 0xED]) {
        "java-keystore-jks"
    } else if data.starts_with(&[0x30, 0x82])
        && ["p12", "pfx", "keystore", "jks", "cs", "bcfks", "store"].contains(&ext)
    {
        "pkcs12-keystore"
    } else if name == "vault.dat" {
        "jboss-vault-data"
    } else if ext == "kirbi" && data.first() == Some(&0x76) {
        "kerberos-ticket-kirbi"
    } else if data.starts_with(&[0x05, 0x04]) && (name.contains("krb5cc") || ext == "ccache") {
        "kerberos-credential-cache"
    } else if data.starts_with(&[0x05, 0x02]) && name.contains("keytab") {
        "kerberos-keytab"
    } else if ext == "kdbx" && data.starts_with(&[0x03, 0xD9, 0xA2, 0x9A]) {
        "keepass-database"
    } else {
        return;
    };
    out.push(json!({"type": "credential-store", "store_type": kind, "size": data.len() as u64, "fingerprint": fingerprint(data)}));
}

struct ConfigPatterns {
    pair: Regex,
    attribute: Regex,
    element: Regex,
    option: Regex,
    store: Regex,
}

fn config_patterns() -> &'static ConfigPatterns {
    static PATTERNS: OnceLock<ConfigPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let build = |pattern: &str| Regex::new(pattern).expect("a configuration pattern is a valid expression");
        const KEY: &str =
            r"(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|clear-text)";
        ConfigPatterns {
            pair: build(&format!(
                r#"(?i)^\s*(?:export\s+|set\s+)?["']?([a-z0-9_.\-]*{KEY}[a-z0-9_.\-]*)["']?\s*[=:]\s*(\S.*?)\s*$"#
            )),
            attribute: build(&format!(r#"(?i)[\s<]([a-z0-9_.:\-]*{KEY}[a-z0-9_.\-]*)\s*=\s*"([^"]+)""#)),
            element: build(&format!(r"(?i)<([a-z0-9_.:\-]*{KEY}[a-z0-9_.\-]*)>\s*([^<\s][^<]*?)\s*</")),
            option: build(&format!(r#"(?i)name\s*=\s*"([^"]*{KEY}[^"]*|[^"]*salt[^"]*)"\s+value\s*=\s*"([^"]+)""#)),
            store: build(r#"(?i)<credential-store\s[^>]*?name\s*=\s*"([^"]+)"[^>]*?(?:location|path)\s*=\s*"([^"]+)""#),
        }
    })
}

/// How a configured secret is held: in the clear, masked or encrypted by the product, hashed,
/// or as a reference to somewhere else. `None` for a value that is not a secret at all.
fn value_kind(value: &str) -> Option<&'static str> {
    let trimmed = value.trim_matches(['"', '\'', ',', ';']);
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty() || ["null", "none", "false", "true", "~", "*", "x", "!", "!!"].contains(&lower.as_str()) {
        return None;
    }
    if lower.starts_with("${")
        || lower.starts_with("$(")
        || lower.starts_with("{{")
        || lower.starts_with("%(")
        || lower.starts_with('$')
            && !lower.starts_with("$1$")
            && !lower.starts_with("$2")
            && !lower.starts_with("$5$")
            && !lower.starts_with("$6$")
            && !lower.starts_with("$y$")
    {
        return Some("reference");
    }
    if ["mask-", "enc(", "{aes}", "{xor}", "obf:", "enc:", "{cipher}", "vault:", "encrypted:"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return Some("masked");
    }
    if ["$1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$", "$y$", "{ssha", "{sha", "{crypt}", "{md5}", "{pbkdf2"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return Some("hashed");
    }
    Some("plaintext")
}

/// Passwords, tokens and keys in configuration: the key, the line and how the value is held.
fn configuration(path: &str, data: &[u8], out: &mut Vec<Value>) {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    let config =
        ["properties", "conf", "cfg", "cnf", "ini", "xml", "yml", "yaml", "env", "json", "cli", "config", "toml"]
            .contains(&ext)
            || name.starts_with(".env")
            || name == ".netrc"
            || name == ".pgpass"
            || name == ".my.cnf";
    if !config || data.iter().take(4096).any(|&b| b == 0) {
        return;
    }
    let patterns = config_patterns();
    let mut found = 0;
    for (index, line) in data.split(|&b| b == b'\n').enumerate() {
        if line.len() > 4096 {
            continue;
        }
        let trimmed = line.trim_ascii_start();
        if trimmed.starts_with(b"#")
            || trimmed.starts_with(b"//")
            || trimmed.starts_with(b"<!--")
            || trimmed.starts_with(b";")
        {
            continue;
        }
        if let Some(store) = patterns.store.captures(line) {
            out.push(json!({
                "type": "credential-store-definition",
                "line": index as u64 + 1,
                "name": lossy(&store[1]),
                "location": lossy(&store[2]),
            }));
        }
        let xml = trimmed.starts_with(b"<");
        let captures = if xml {
            patterns
                .option
                .captures(line)
                .or_else(|| patterns.attribute.captures(line))
                .or_else(|| patterns.element.captures(line))
        } else {
            patterns.pair.captures(line)
        };
        let Some(captures) = captures else { continue };
        let (key, value) = (lossy(&captures[1]), String::from_utf8_lossy(&captures[2]));
        let Some(kind) = value_kind(&value) else { continue };
        // `password_file = /etc/x` and `token_url: https://...` name where a secret is, not the secret.
        let key_lower = key.to_ascii_lowercase();
        let pointer = [
            "file",
            "path",
            "url",
            "uri",
            "dir",
            "endpoint",
            "length",
            "policy",
            "expir",
            "age",
            "attempt",
            "timeout",
            "enabled",
            "encoder",
            "field",
            "param",
            "header",
            "name",
            "type",
            "algorithm",
        ]
        .iter()
        .any(|suffix| key_lower.rsplit(['_', '.', '-']).next().is_some_and(|last| last.starts_with(suffix)));
        if pointer {
            continue;
        }
        found += 1;
        if found > MAX_CONFIG_SECRETS {
            out.push(json!({"type": "configuration-secret", "truncated": true}));
            break;
        }
        out.push(json!({
            "type": "configuration-secret",
            "line": index as u64 + 1,
            "key": key,
            "held_as": kind,
            "value_length": value.trim_matches(['"', '\'']).chars().count() as u64,
        }));
    }
}

/// Everything credential-like in one file. `path` is the file's path on the host.
pub fn scan(path: &str, data: &[u8]) -> Vec<Value> {
    let data = &data[..data.len().min(SCAN_BYTES)];
    let mut out = Vec::new();
    stores(path, data, &mut out);
    if out.is_empty() {
        kerberos(data, &mut out);
        ldap(data, &mut out);
        group_policy(data, &mut out);
        let policy = out.iter().any(|v| v["type"] == "group-policy-password" || v["type"] == "auto-logon-password");
        private_keys(data, &mut out);
        // A Group Policy file's passwords are already reported, with their account.
        if !policy {
            configuration(path, data, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(found: &[Value]) -> Vec<&str> {
        found.iter().map(|v| v["type"].as_str().unwrap_or("")).collect()
    }

    /// Nothing a scan returns may repeat the secret it describes.
    fn assert_absent(found: &[Value], secrets: &[&str]) {
        let text = serde_json::to_string(found).unwrap();
        for secret in secrets {
            assert!(!text.contains(secret), "`{secret}` leaked into {text}");
        }
    }

    #[test]
    fn roasting_results_are_counted_not_copied() {
        let mut text = String::from("Impacket - Getting service tickets\n");
        for n in 0..95 {
            text.push_str(&format!(
                "[-] Principal: svc{n} - Kerberos SessionError: KDC_ERR_S_PRINCIPAL_UNKNOWN(Server not found)\n"
            ));
        }
        text.push_str(
            "$krb5tgs$18$svc_backup$CORP.EXAMPLE$*corp.example/svc_backup*$0a1b2c3d4e5f$deadbeefcafef00d1234\n",
        );
        text.push_str("$krb5asrep$23$guest@CORP.EXAMPLE:00112233445566778899aabbccddeeff$0123456789abcdef\n");
        let found = scan("/tmp/out/roast.txt", text.as_bytes());
        assert_eq!(kinds(&found), ["kerberos-service-ticket-hash", "kerberos-asrep-hash", "kerberos-roasting-results"]);
        assert_eq!(found[0]["account"], "svc_backup");
        assert_eq!(found[0]["realm"], "CORP.EXAMPLE");
        assert_eq!(found[0]["service"], "corp.example/svc_backup");
        assert_eq!(found[0]["encryption_type"], "aes256-cts-hmac-sha1-96");
        assert_eq!(found[0]["line"], 97);
        assert_eq!((found[1]["account"].as_str(), found[1]["realm"].as_str()), (Some("guest"), Some("CORP.EXAMPLE")));
        let summary = &found[2];
        assert_eq!(summary["service_ticket_hashes"], 1);
        assert_eq!(summary["service_ticket_hashes_by_encryption"]["aes256-cts-hmac-sha1-96"], 1);
        assert_eq!(summary["asrep_hashes"], 1);
        assert_eq!(summary["error_lines"], 95);
        assert_eq!(summary["errors"]["KDC_ERR_S_PRINCIPAL_UNKNOWN"], 95);
        assert_absent(&found, &["deadbeefcafef00d", "0a1b2c3d4e5f", "00112233445566778899aabbccddeeff"]);

        // The hashcat form of an RC4 ticket puts the star before the account.
        let rc4 = scan("/tmp/h", b"$krb5tgs$23$*sqlsvc$CORP.EXAMPLE$MSSQLSvc/db01.corp.example:1433*$aabb$ccdd\n");
        assert_eq!(
            (rc4[0]["account"].as_str(), rc4[0]["encryption_type"].as_str()),
            (Some("sqlsvc"), Some("rc4-hmac"))
        );
        assert_eq!(rc4[0]["service"], "MSSQLSvc/db01.corp.example:1433");
        assert!(scan("/var/log/app.log", b"error: disk full\nfailed to start\n").is_empty());
    }

    #[test]
    fn a_piped_ticket_request_log_is_counted_not_copied() {
        let material = "5e".repeat(600);
        let mut text = String::from("TGT_OK|svc-query|sessionkeytype=18\n");
        text.push_str(&format!("TGS_AES|svc-query|kadmin/changepw|krbtgt|etype=18|{}|{material}\n", "ab".repeat(12)));
        for n in 0..60 {
            text.push_str(&format!("TGSERR|svc-query|HTTP/app{n}.corp.example|svc-web{n}|14(ETYPE_NOSUPP) \n"));
        }
        for n in 0..35 {
            text.push_str(&format!(
                "TGSERR|svc-query|MSSQLSvc/db{n}.corp.example:1433|svc-sql|7(S_PRINCIPAL_UNKNOWN)\n"
            ));
        }
        let found = scan("/tmp/tgs1.txt", text.as_bytes());
        assert_eq!(kinds(&found), ["kerberos-service-ticket-hash", "kerberos-roasting-results"]);
        assert_absent(&found, &[&material]);
        let ticket = &found[0];
        assert_eq!((ticket["account"].as_str(), ticket["service"].as_str()), (Some("krbtgt"), Some("kadmin/changepw")));
        assert_eq!(ticket["encryption_type"], "aes256-cts-hmac-sha1-96");
        let summary = &found[1];
        assert_eq!(summary["service_ticket_hashes_by_encryption"]["aes256-cts-hmac-sha1-96"], 1);
        assert_eq!(summary["error_lines"], 95);
        assert_eq!(summary["errors"]["KDC_ERR_ETYPE_NOSUPP"], 60);
        assert_eq!(summary["errors"]["KDC_ERR_S_PRINCIPAL_UNKNOWN"], 35);
        // An ordinary pipe-separated file is not one.
        assert!(scan("/tmp/table.txt", b"NAME|VALUE|NOTE\nTGIF|etype=1|x\n").is_empty());
    }

    #[test]
    fn a_directory_dump_is_summarized() {
        let ldif = "dn: CN=alice,OU=Staff,DC=corp,DC=example\nobjectClass: user\nsAMAccountName: alice\nuserAccountControl: 4260352\nadminCount: 1\n\n\
                    dn: CN=WEB01,OU=Servers,DC=corp,DC=example\nobjectClass: computer\nsAMAccountName: WEB01$\nservicePrincipalName: HOST/web01\nservicePrincipalName: HTTP/web01\nms-Mcs-AdmPwd: Xk9!plaintextLaps\nuserAccountControl: 4096\n";
        let found = scan("/home/user/dump.ldif", ldif.as_bytes());
        assert_eq!(kinds(&found), ["directory-dump"]);
        let dump = &found[0];
        assert_eq!((dump["entries"].as_u64(), dump["accounts"].as_u64()), (Some(2), Some(2)));
        assert_eq!(dump["computer_accounts"], 1);
        assert_eq!(dump["service_principal_names"], 2);
        assert_eq!(dump["accounts_without_kerberos_preauthentication"], 1);
        assert_eq!(dump["laps_password_attributes"], 1);
        assert_eq!(dump["privileged_accounts"], 1);
        assert_absent(&found, &["Xk9!plaintextLaps"]);

        let json = br#"[{"attributes": {"sAMAccountName": ["bob"], "servicePrincipalName": ["HTTP/x"]}}]"#;
        assert_eq!(scan("/tmp/domain_users.json", json)[0]["format"], "json");
    }

    #[test]
    fn group_policy_passwords_are_found_without_their_value() {
        let groups = br#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937}"><User clsid="{DF5F1855}" name="localadmin" changed="2026-01-05 10:11:12" uid="{1}">
<Properties action="U" newName="" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" changeLogon="0" userName="localadmin"/></User>
<User name="empty"><Properties cpassword="" userName="nobody"/></User></Groups>"#;
        let found = scan("/tmp/sysvol/Policies/{31B2}/MACHINE/Preferences/Groups/Groups.xml", groups);
        assert_eq!(kinds(&found), ["group-policy-password"]);
        assert_eq!((found[0]["account"].as_str(), found[0]["line"].as_u64()), (Some("localadmin"), Some(3)));
        assert_eq!(found[0]["value_length"], 43);
        assert_absent(&found, &["j1Uyj3Vx8TY9LtLZil2uAuZk"]);

        let registry = br#"<RegistrySettings><Registry name="DefaultUserName"><Properties name="DefaultUserName" type="REG_SZ" value="kiosk"/></Registry>
<Registry name="DefaultPassword"><Properties action="U" hive="HKEY_LOCAL_MACHINE" name="DefaultPassword" type="REG_SZ" value="Winter2026!"/></Registry></RegistrySettings>"#;
        let found = scan("/tmp/Registry.xml", registry);
        assert_eq!(kinds(&found), ["auto-logon-password"]);
        assert_eq!((found[0]["account"].as_str(), found[0]["value_length"].as_u64()), (Some("kiosk"), Some(11)));
        assert_absent(&found, &["Winter2026!"]);
    }

    #[test]
    fn private_keys_and_stores() {
        let pem = b"junk\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsynthetic\n-----END RSA PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n\
-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n\
-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n-----END OPENSSH PRIVATE KEY-----\n\
-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0\n-----END OPENSSH PRIVATE KEY-----\n";
        let found = scan("/tmp/keys.txt", pem);
        assert_eq!(kinds(&found), ["private-key"; 4]);
        let encrypted: Vec<_> = found.iter().map(|k| k["encrypted"].as_bool()).collect();
        assert_eq!(encrypted, [Some(false), Some(true), Some(false), Some(true)]);
        assert_eq!((found[0]["key_type"].as_str(), found[0]["line"].as_u64()), (Some("RSA"), Some(2)));
        assert_ne!(found[0]["fingerprint"], found[1]["fingerprint"]);
        assert_absent(&found, &["MIIEowIBAAKCAQEAsynthetic", "b3BlbnNzaC1rZXk"]);

        let jceks = [0xCE, 0xCE, 0xCE, 0xCE, 0, 0, 0, 2, 1, 2, 3];
        let found = scan("/tmp/credential-store.jceks", &jceks);
        assert_eq!(
            (found[0]["type"].as_str(), found[0]["store_type"].as_str()),
            (Some("credential-store"), Some("java-keystore-jceks"))
        );
        assert_eq!(scan("/tmp/krb5cc_1000", &[5, 4, 0, 12])[0]["store_type"], "kerberos-credential-cache");
        assert!(scan("/tmp/notes.txt", &[5, 4, 0, 12]).is_empty());
    }

    #[test]
    fn configuration_secrets_name_the_key_only() {
        let properties = b"# db.password=commented\ndb.user=app\ndb.password = Sup3rS3cret!\napi_token: 'tok_live_abcdef'\n\
password_file=/etc/app/pw\nvault.password=MASK-3xGkQ\nldap.bind.password=${VAULT::ds::pw::1}\nsmtp.password=\nadmin.password.hash=$6$salt$hashhashhash\n";
        let found = scan("/opt/app/conf/app.properties", properties);
        let rows: Vec<(&str, &str, u64)> = found
            .iter()
            .map(|v| (v["key"].as_str().unwrap(), v["held_as"].as_str().unwrap(), v["line"].as_u64().unwrap()))
            .collect();
        assert_eq!(
            rows,
            [
                ("db.password", "plaintext", 3),
                ("api_token", "plaintext", 4),
                ("vault.password", "masked", 6),
                ("ldap.bind.password", "reference", 7),
                ("admin.password.hash", "hashed", 9)
            ]
        );
        assert_eq!(found[0]["value_length"], 12);
        assert_absent(&found, &["Sup3rS3cret", "tok_live_abcdef", "3xGkQ", "hashhashhash", "commented"]);

        let xml = br#"<server>
  <vault><vault-option name="KEYSTORE_PASSWORD" value="MASK-AbCdEf"/></vault>
  <credential-stores><credential-store name="appStore" location="/opt/app/standalone/configuration/app.jceks">
    <credential-reference clear-text="StorePass#1"/></credential-store></credential-stores>
  <security><user-name>sa</user-name><password>DbPass#2</password></security>
</server>"#;
        let found = scan("/opt/app/standalone/configuration/standalone.xml", xml);
        assert_eq!(
            kinds(&found),
            ["configuration-secret", "credential-store-definition", "configuration-secret", "configuration-secret"]
        );
        assert_eq!(
            (found[0]["key"].as_str(), found[0]["held_as"].as_str()),
            (Some("KEYSTORE_PASSWORD"), Some("masked"))
        );
        assert_eq!(
            (found[1]["name"].as_str(), found[1]["location"].as_str()),
            (Some("appStore"), Some("/opt/app/standalone/configuration/app.jceks"))
        );
        assert_eq!((found[2]["key"].as_str(), found[2]["held_as"].as_str()), (Some("clear-text"), Some("plaintext")));
        assert_eq!(found[3]["key"], "password");
        assert_absent(&found, &["StorePass#1", "DbPass#2", "AbCdEf"]);
        assert!(scan("/tmp/readme.txt", b"password = hunter2\n").is_empty(), "not a configuration file");
    }

    #[test]
    fn hostile_input_never_panics() {
        for data in [
            &b""[..],
            b"$krb5tgs$",
            b"$krb5asrep$$$",
            b"-----BEGIN ",
            b"-----BEGIN X PRIVATE KEY-----",
            b"cpassword=\"",
            b"dn: ",
            b"\"sAMAccountName\"",
            &[0xff; 64],
            b"name=\"DefaultPassword\"",
        ] {
            for path in ["/tmp/a.xml", "/tmp/a.properties", "x", ""] {
                let _ = scan(path, data);
            }
        }
    }
}
