//! End-to-end test of `analyze` on a collection built here. Every byte of it is synthetic:
//! the addresses are documentation ranges, the domain is `corp.example`, and the "secrets"
//! are made-up strings the test then proves are in no output file.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("nixcavate-analyze-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn nixcavate(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nixcavate")).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

struct Member {
    path: String,
    content: Vec<u8>,
    mode: u32,
    uid: u64,
}

/// 2026-12-05 02:00:00 UTC: when the collection was taken.
const COLLECTED: u64 = 1_796_436_000;

const PASSWORD: &str = "Zx9!vault-Passw0rd";
const CPASSWORD: &str = "j1Uyj3Vx8TY9LtLZil2uAuZkFQA4latT76ZwgdHdhw";
const TICKET: &str = "c0ffee11deadbeef22cafef00d33";

fn collection() -> Vec<Member> {
    let root = "uac-web01-linux-20261205020000/[root]";
    let file = |path: &str, content: &[u8]| Member {
        path: format!("{root}/{path}"),
        content: content.to_vec(),
        mode: 0o644,
        uid: 0,
    };
    let mut files = vec![
        file("etc/hostname", b"web01\n"),
        file("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"),
        file("etc/os-release", b"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\n"),
        // The zone is named, with no zone data in the collection.
        file("etc/timezone", b"America/Chicago\n"),
        file(
            "root/.bash_history",
            format!(
                "ls -la\nsudo find /var -type f -delete\ncd /tmp && javac ReadStore.java && java ReadStore\n\
                 python3 GetUserSPNs.py corp.example/svc_web:{PASSWORD}@10.20.0.5 -request -outputfile /root/roast.txt\n\
                 mount -t cifs //dc01.corp.example/SYSVOL /tmp/sysvol -o user=svc_web\n"
            )
            .as_bytes(),
        ),
        file("etc/cron.d/space", b"*/5 * * * * root /usr/local/scripts/trim-cache >/dev/null 2>&1\n"),
        Member { mode: 0o777, ..file("usr/local/scripts/trim-cache", b"#!/bin/sh\ndf -h\n") },
        Member { uid: 1000, ..file("tmp/ReadStore.java", b"public class ReadStore { /* reads the credential store */ }\n") },
        Member {
            uid: 1000,
            ..file(
                "tmp/ReadStore.class",
                &[&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52][..], b"\x01\x00\x09ReadStore\x01\x00org/wildfly/security/credential/store/CredentialStore\x01\x00javax/crypto/Cipher"].concat(),
            )
        },
        file(
            "tmp/sysvol/corp.example/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/MACHINE/Preferences/Groups/Groups.xml",
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Groups><User name=\"localadmin\" changed=\"2026-01-05 10:11:12\">\n\
                 <Properties action=\"U\" cpassword=\"{CPASSWORD}\" userName=\"localadmin\"/></User></Groups>\n"
            )
            .as_bytes(),
        ),
    ];
    // What a roasting tool wrote: 95 principals that failed, one AES ticket.
    let mut roast = String::from("Impacket - requesting service tickets\n");
    for n in 0..95 {
        roast.push_str(&format!("[-] Principal: svc{n:02} - Kerberos SessionError: KDC_ERR_S_PRINCIPAL_UNKNOWN(Server not found in Kerberos database)\n"));
    }
    roast.push_str(
        &format!("$krb5tgs$18$svc_backup$CORP.EXAMPLE$*corp.example/svc_backup*$0a1b2c3d4e5f$${TICKET}\n")
            .replace("$$", "$"),
    );
    files.push(file("root/roast.txt", roast.as_bytes()));
    // One address, every request answered 503 by the proxy itself. Logged in the host's zone.
    let mut proxy = String::new();
    for n in 0..300 {
        let (minute, second) = (n / 60, n % 60);
        proxy.push_str(&format!(
            "Dec  4 14:{minute:02}:{second:02} web01 haproxy[812]: 203.0.113.9:{} [04/Dec/2026:14:{minute:02}:{second:02}.120] web app/<NOSRV> 0/-1/-1/-1/0 503 217 - - SC-- 1/1/0/0/0 0/0 \"GET /zq7probe/check HTTP/1.1\"\n",
            40000 + n
        ));
    }
    files.push(file("var/log/haproxy.log", proxy.as_bytes()));
    files.push(file(
        "var/log/auth.log",
        b"Dec  4 14:00:00 web01 sshd[901]: Accepted password for alice from 198.51.100.20 port 50022 ssh2\n",
    ));
    files
}

fn write_tar_gz(path: &Path, files: &[Member]) {
    let gz = flate2::write::GzEncoder::new(fs::File::create(path).unwrap(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    for member in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(member.content.len() as u64);
        header.set_mode(member.mode);
        header.set_uid(member.uid);
        header.set_gid(member.uid);
        header.set_mtime(COLLECTED);
        header.set_cksum();
        tar.append_data(&mut header, &member.path, &member.content[..]).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
}

fn lines(path: &Path) -> Vec<serde_json::Value> {
    text(&fs::read(path).unwrap()).lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

/// The analysis products: every file written directly into the output directory. (The
/// per-host folders hold the parsed records, which reproduce the evidence as it is.)
fn all_output(dir: &Path, out: &mut String) {
    for item in fs::read_dir(dir).unwrap().flatten() {
        let path = item.path();
        if path.is_file() {
            out.push_str(&text(&fs::read(&path).unwrap()));
        }
    }
}

#[test]
fn analyze_finds_what_the_collection_holds_and_says_what_it_could_not_see() {
    let scratch = Scratch::new("regression");
    let evidence = scratch.path("uac-web01-linux-20261205020000.tar.gz");
    write_tar_gz(&evidence, &collection());
    fs::write(scratch.path("iocs.yml"), "iocs:\n  ips: [203.0.113.9, 192.0.2.77]\n  strings: [zq7probe]\n").unwrap();
    fs::write(
        scratch.path("rules.yml"),
        "rules:\n  - id: local-javac-in-history\n    title: Java compiled on the host\n    artifact: bash-history\n    severity: medium\n    attack: T1027.004\n    match: {command_contains: javac}\n\
         ---\ntitle: Windows Only Rule\nlogsource: {product: windows, category: process_creation}\ndetection:\n  sel: {CommandLine|contains: mimikatz}\n  condition: sel\n\
         ---\ntitle: Counting Rule\nlogsource: {product: linux, service: auditd}\ndetection:\n  sel: {type: EXECVE}\n  condition: sel | count() > 5\n",
    )
    .unwrap();
    let out = scratch.path("out");
    let run = nixcavate(&[
        "analyze",
        "-f",
        evidence.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--start",
        "2026-12-01",
        "--end",
        "2026-12-06",
        "--ioc",
        scratch.path("iocs.yml").to_str().unwrap(),
        "--rules",
        scratch.path("rules.yml").to_str().unwrap(),
    ]);
    assert!(run.status.success(), "{}\n{}", text(&run.stdout), text(&run.stderr));

    let findings = lines(&out.join("findings.jsonl"));
    let find = |id: &str| {
        findings.iter().find(|f| f["id"] == id).unwrap_or_else(|| {
            panic!(
                "no finding `{id}` among {:?}",
                findings.iter().map(|f| f["id"].as_str().unwrap_or("")).collect::<Vec<_>>()
            )
        })
    };

    // Destructive deletion under /var, from a history with no timestamps: critical, and bounded
    // by the file's time, not given an invented one.
    let destruction = find("command-system-destruction");
    assert_eq!(
        (destruction["severity"].as_str(), destruction["artifact"].as_str(), destruction["source_line"].as_u64()),
        (Some("critical"), Some("bash-history"), Some(2))
    );
    assert!(destruction["time"].is_null());
    assert!(destruction["time_note"].as_str().unwrap().contains("last written 2026-12-05T02:00:00Z"), "{destruction}");
    assert_eq!(findings[0]["severity"], "critical", "the most severe finding comes first");

    // Root's cron job runs a script anyone can change.
    let cron = find("exec-root-runs-world-writable-file");
    assert_eq!((cron["severity"].as_str(), cron["source_path"].as_str()), (Some("critical"), Some("etc/cron.d/space")));
    assert!(cron["reasoning"].as_str().unwrap().contains("/usr/local/scripts/trim-cache (mode 0777"), "{cron}");

    // Java code in /tmp: kept from the compressed tar although no parser reads it.
    let java = find("file-java-code-in-temporary-directory");
    assert!(java["reasoning"].as_str().unwrap().contains("/tmp/ReadStore"), "{java}");
    let files = lines(&out.join("suspicious-files.jsonl"));
    let class = files.iter().find(|f| f["path"] == "/tmp/ReadStore.class").expect("the class file is triaged");
    assert_eq!(
        (class["kind"].as_str(), class["uid"].as_u64(), class["content_read"].as_bool()),
        (Some("java-class"), Some(1000), Some(true))
    );
    assert!(class["capabilities"].as_array().unwrap().iter().any(|c| c == "credential-store-access"));
    assert_eq!(class["sha256"].as_str().map(str::len), Some(64));
    assert!(text(&fs::read(out.join("artifact-hashes.csv")).unwrap()).contains("/tmp/ReadStore.class"));

    // One AES service ticket and 95 errors, counted and not copied.
    let roast = find("secret-kerberos-ticket-hashes");
    let reasoning = roast["reasoning"].as_str().unwrap();
    assert!(
        reasoning.contains("1 service-ticket hashes (aes256-cts-hmac-sha1-96: 1)")
            && reasoning.contains("95 error lines"),
        "{reasoning}"
    );
    assert!(reasoning.contains("svc_backup"), "{reasoning}");
    // The Group Policy password is found, with its account.
    let policy = find("secret-group-policy-password");
    assert!(policy["reasoning"].as_str().unwrap().contains("localadmin"), "{policy}");
    // The roasting command line itself, and the SYSVOL mount.
    assert_eq!(find("command-kerberoasting")["technique"], "T1558.003");
    find("command-sysvol-password-search");

    // One address, 300 requests, all 503 with no server.
    let web = find("web-client-requests-all-failed");
    let reasoning = web["reasoning"].as_str().unwrap();
    assert!(reasoning.starts_with("203.0.113.9 sent 300 requests from 2026-12-04T20:00:00.120Z"), "{reasoning}");
    assert!(
        reasoning.contains("statuses 503: 300")
            && reasoning.contains("300 had no server")
            && reasoning.contains("SC--: 300"),
        "{reasoning}"
    );
    assert_eq!(web["in_period"], true);

    // America/Chicago: 14:00 local on 4 December is 20:00 UTC.
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let host = &manifest["hosts"][0];
    assert_eq!(
        (host["name"].as_str(), host["timezone_name"].as_str(), host["timezone_source"].as_str()),
        (Some("web01"), Some("America/Chicago"), Some("evidence_zone_name"))
    );
    let timeline = text(&fs::read(out.join("timeline.jsonl")).unwrap());
    assert!(
        timeline.lines().any(|l| l.contains("2026-12-04T20:00:00Z") && l.contains("alice logged in via ssh")),
        "{}",
        &timeline[..timeline.len().min(2000)]
    );

    // The user's rule, the Sigma rule that cannot run here, the one that is refused, and the indicators.
    assert_eq!(find("local-javac-in-history")["detector"], "rule");
    let coverage: serde_json::Value = serde_json::from_slice(&fs::read(out.join("coverage.json")).unwrap()).unwrap();
    let rules = &coverage["detection"]["rules"];
    let status = |id: &str| {
        rules["status"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .map(|r| r["status"].as_str().unwrap().to_string())
    };
    assert_eq!(status("local-javac-in-history").as_deref(), Some("matched"));
    assert_eq!(status("Windows Only Rule").as_deref(), Some("ineligible"));
    assert_eq!(rules["rejected"], 1);
    assert!(rules["rejected_rules"][0]["reason"].as_str().unwrap().contains("aggregates"));
    let indicators = coverage["detection"]["indicators"].as_array().unwrap();
    let indicator =
        |value: &str| indicators.iter().find(|i| i["value"] == value).unwrap()["status"].as_str().unwrap().to_string();
    assert_eq!(
        (indicator("203.0.113.9"), indicator("zq7probe"), indicator("192.0.2.77")),
        ("matched".to_string(), "matched".to_string(), "searched_no_match".to_string())
    );

    // Logs that begin after the period starts are a stated gap, as is what was not collected.
    let gaps = coverage["hosts"][0]["gaps"].as_array().unwrap();
    assert!(gaps.iter().any(|g| g["kind"] == "begins_after_period_start"), "{gaps:?}");
    assert!(gaps.iter().any(|g| g["kind"] == "history_without_times"), "{gaps:?}");
    assert_eq!(coverage["detection"]["detectors"]["command"]["status"], "matched");
    assert!(coverage["detection"]["detectors"]["execution-join"]["file_listing"]
        .as_str()
        .unwrap()
        .contains("no file listing"));

    let summary = text(&fs::read(out.join("summary.md")).unwrap());
    for expected in [
        "America/Chicago",
        "| critical | web01 |",
        "Root runs a file anyone can change",
        "searched no match",
        "not searchable: `Windows Only Rule`",
        "## Gaps",
    ] {
        assert!(summary.contains(expected), "`{expected}` is not in the summary:\n{summary}");
    }

    // No analysis product repeats a secret from the evidence: not the command-line password,
    // not the Group Policy password, not the ticket.
    let mut everything = String::new();
    all_output(&out, &mut everything);
    everything.push_str(&text(&run.stdout));
    for secret in [PASSWORD, CPASSWORD, TICKET, "0a1b2c3d4e5f"] {
        assert!(!everything.contains(secret), "`{secret}` is in the output");
    }
}

#[test]
fn analyze_refuses_what_it_cannot_honour() {
    let scratch = Scratch::new("refusals");
    let evidence = scratch.path("uac-web01-linux-20261205020000.tar.gz");
    write_tar_gz(&evidence, &collection()[..4]);
    let out = scratch.path("out");
    let base = ["analyze", "-f", evidence.to_str().unwrap(), "-o", out.to_str().unwrap()];
    let with = |extra: &[&str]| nixcavate(&[&base[..], extra].concat());

    fs::write(scratch.path("bad.yml"), "id: broken\nmatch: {command|base64offset: x}\n").unwrap();
    let strict = with(&["--rules", scratch.path("bad.yml").to_str().unwrap(), "--strict-rules"]);
    assert_eq!(strict.status.code(), Some(2), "{}", text(&strict.stderr));
    assert!(text(&strict.stderr).contains("base64offset"), "{}", text(&strict.stderr));

    let zone = with(&["--timezone", "Mars/Olympus"]);
    assert_eq!(zone.status.code(), Some(2));
    let profile = with(&["--profile", "no-such-profile"]);
    assert!(text(&profile.stderr).contains("teamforge"), "{}", text(&profile.stderr));
    let period = with(&["--start", "2026-12-06", "--end", "2026-12-01"]);
    assert_eq!(period.status.code(), Some(2));
    if !cfg!(feature = "yara") {
        let yara = with(&["--yara-rules", scratch.path("bad.yml").to_str().unwrap()]);
        assert!(text(&yara.stderr).contains("--features yara"), "{}", text(&yara.stderr));
    }
    assert!(!out.join("manifest.json").exists(), "nothing is written by a run that was refused");

    // Without the rules that cannot load being fatal, the run goes on and reports them.
    let lenient = with(&["--rules", scratch.path("bad.yml").to_str().unwrap(), "--profile", "teamforge", "-q"]);
    assert!(lenient.status.success(), "{}", text(&lenient.stderr));
    let coverage: serde_json::Value = serde_json::from_slice(&fs::read(out.join("coverage.json")).unwrap()).unwrap();
    assert_eq!(coverage["detection"]["rules"]["rejected"], 1);
    let again = with(&["-q"]);
    assert_eq!(again.status.code(), Some(2), "an earlier run is not overwritten without -C");
}

/// With the `yara` feature: a rule that matches the class file in `/tmp`, one rule file that
/// does not compile, and no matched bytes in the finding.
#[cfg(feature = "yara")]
#[test]
fn yara_rules_scan_the_triaged_files() {
    let scratch = Scratch::new("yara");
    let evidence = scratch.path("uac-web01-linux-20261205020000.tar.gz");
    write_tar_gz(&evidence, &collection());
    fs::create_dir_all(scratch.path("yara")).unwrap();
    fs::write(
        scratch.path("yara/store.yar"),
        "rule credential_store_reader : java credentials {\n  meta:\n    description = \"Java class that names the Elytron credential store\"\n    severity = \"high\"\n  strings:\n    $a = \"org/wildfly/security/credential/store/CredentialStore\"\n  condition:\n    uint32be(0) == 0xCAFEBABE and $a\n}\n",
    )
    .unwrap();
    fs::write(scratch.path("yara/broken.yar"), "rule broken { condition: no_such_identifier }\n").unwrap();
    // A file of which one rule compiles and one does not: the first is used.
    fs::write(
        scratch.path("yara/mixed.yar"),
        "rule never { condition: false }\nrule needs_a_module_that_is_not_there { condition: no_such_module.x == 1 }\n",
    )
    .unwrap();
    let out = scratch.path("out");
    let run = nixcavate(&[
        "analyze",
        "-f",
        evidence.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-q",
        "--yara-rules",
        scratch.path("yara").to_str().unwrap(),
    ]);
    assert!(run.status.success(), "{}", text(&run.stderr));
    let findings = lines(&out.join("findings.jsonl"));
    let hit = findings.iter().find(|f| f["detector"] == "yara").expect("a YARA finding");
    assert_eq!((hit["id"].as_str(), hit["severity"].as_str()), (Some("yara-credential_store_reader"), Some("high")));
    let reasoning = hit["reasoning"].as_str().unwrap();
    assert!(
        reasoning.contains("/tmp/ReadStore.class")
            && reasoning.contains("tags java credentials")
            && reasoning.contains("Elytron"),
        "{reasoning}"
    );
    assert_eq!(findings.iter().filter(|f| f["detector"] == "yara").count(), 1);
    let coverage: serde_json::Value = serde_json::from_slice(&fs::read(out.join("coverage.json")).unwrap()).unwrap();
    let yara = &coverage["detection"]["detectors"]["yara"];
    assert_eq!(
        (yara["status"].as_str(), yara["rules"].as_u64(), yara["findings"].as_u64()),
        (Some("matched"), Some(2), Some(1))
    );
    let loaded = yara["rule_files"].as_array().unwrap();
    assert_eq!(loaded.len(), 2);
    let mixed = loaded.iter().find(|f| f["file"].as_str().unwrap().ends_with("mixed.yar")).expect("the mixed file");
    assert_eq!(
        (mixed["partial"].as_bool(), mixed["rules_declared"].as_u64(), mixed["errors"].as_u64()),
        (Some(true), Some(2), Some(1))
    );
    assert!(mixed["first_error"].as_str().unwrap().contains("no_such_module"), "{mixed}");
    assert_eq!(yara["partial"], true);
    assert_eq!(yara["rule_files_rejected"].as_array().unwrap().len(), 1);
    assert!(yara["files_scanned"].as_u64().unwrap() >= 4);

    let strict = nixcavate(&[
        "analyze",
        "-f",
        evidence.to_str().unwrap(),
        "-o",
        scratch.path("out2").to_str().unwrap(),
        "-q",
        "--strict-rules",
        "--yara-rules",
        scratch.path("yara").to_str().unwrap(),
    ]);
    assert_eq!(strict.status.code(), Some(2), "{}", text(&strict.stderr));
    assert!(text(&strict.stderr).contains("broken.yar"), "{}", text(&strict.stderr));
}

/// An indicator is one finding per host however many records hold it; every match is written
/// only on request; `--compact` leaves the analysis and removes what it was made from.
#[test]
fn indicators_are_one_finding_and_compact_keeps_only_the_analysis() {
    let scratch = Scratch::new("compact");
    let evidence = scratch.path("uac-web01-linux-20261205020000.tar.gz");
    write_tar_gz(&evidence, &collection());
    fs::write(
        scratch.path("iocs.txt"),
        "203.0.113.9
",
    )
    .unwrap();
    let out = scratch.path("out");
    let run = nixcavate(&[
        "analyze",
        "-f",
        evidence.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-q",
        "--ioc",
        scratch.path("iocs.txt").to_str().unwrap(),
        "--ioc-details",
        "--compact",
    ]);
    assert!(run.status.success(), "{}", text(&run.stderr));
    let findings = lines(&out.join("findings.jsonl"));
    let indicator: Vec<&serde_json::Value> = findings.iter().filter(|f| f["detector"] == "ioc").collect();
    assert_eq!(indicator.len(), 1, "{indicator:?}");
    let evidence: serde_json::Value = serde_json::from_str(indicator[0]["evidence"].as_str().unwrap()).unwrap();
    let records = evidence["records"].as_u64().unwrap();
    assert!(records >= 300, "{evidence}");
    assert!(evidence["examples"].as_array().unwrap().len() <= 5);
    assert_eq!(lines(&out.join("ioc-matches.jsonl")).len() as u64, records);

    let coverage: serde_json::Value = serde_json::from_slice(&fs::read(out.join("coverage.json")).unwrap()).unwrap();
    assert_eq!(coverage["parsed_records_kept"], false);
    let mut left: Vec<String> =
        fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    assert_eq!(
        left,
        [
            "artifact-hashes.csv",
            "coverage.json",
            "findings.jsonl",
            "ioc-matches.jsonl",
            "manifest.json",
            "summary.md",
            "suspicious-files.jsonl",
            "timeline.jsonl"
        ]
    );

    let version = nixcavate(&["--version"]);
    let shown = text(&version.stdout);
    assert!(shown.contains("commit: ") && shown.contains("target: ") && shown.contains("features: "), "{shown}");
}
