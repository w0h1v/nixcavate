//! `analyze`: one command from evidence to a triage package.
//!
//! It parses the evidence as `auto-parse` does, then runs every detector over the records and
//! over a bounded selection of files no parser reads, merges the timeline, and writes into the
//! output directory:
//!
//! * `findings.jsonl`: one finding per line, the most severe first;
//! * `suspicious-files.jsonl` and `artifact-hashes.csv`: the files triage looked at;
//! * `timeline.jsonl`: the merged timeline, cut to the period when one is given;
//! * `coverage.json`: what was collected, parsed and searched, and what was not;
//! * `summary.md`: all of it for a reader.
//!
//! "Nothing found" is only worth something next to "this is what was looked at", so every
//! rule and indicator is reported as matched, searched without a match, or not searchable.

use crate::auto_parse::{parse_with, Options, Parsed};
use crate::coverage::{self, Period};
use crate::detect::{Detector, Meta};
use crate::findings::Finding;
use crate::report::printable;
use crate::rules::{Iocs, Origin, RuleSet, BUILTIN_RULES};
use crate::threat::Level;
use crate::timeline::parse_time;
use crate::{triage, Common, OutputType, EXIT_OK, EXIT_PARTIAL};
use clap::Args;
use nixcavate_core::manifest::{Manifest, Status};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

pub const FINDINGS_NAME: &str = "findings.jsonl";
pub const FILES_NAME: &str = "suspicious-files.jsonl";
pub const HASHES_NAME: &str = "artifact-hashes.csv";
pub const SUMMARY_NAME: &str = "summary.md";
pub const IOC_DETAILS_NAME: &str = "ioc-matches.jsonl";

#[derive(Args)]
pub struct AnalyzeArgs {
    /// Evidence directory: a collection, a mounted volume, or a folder of collections and archives
    #[arg(short, long, value_name = "DIR", required_unless_present = "file", conflicts_with = "file")]
    directory: Option<PathBuf>,
    /// Evidence archive (.tar, .tar.gz, .tar.zst, .tar.xz, .zip) or disk image
    #[arg(short, long, value_name = "FILE")]
    file: Option<PathBuf>,
    /// Output directory
    #[arg(short, long, value_name = "DIR")]
    output: PathBuf,
    /// Start of the period under investigation: `2026-12-04` or `2026-12-04T20:00:00Z` (UTC
    /// unless an offset is given). The timeline is cut to the period; findings outside it are
    /// kept and marked
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    start: Option<i64>,
    /// End of the period (same forms as --start)
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    end: Option<i64>,
    /// Indicators to search every record and triaged file for: YAML (`iocs:` with ips,
    /// domains, hashes, paths, strings) or one value per line
    #[arg(long, value_name = "FILE")]
    ioc: Option<PathBuf>,
    /// Add an application's paths to the artifacts: a built-in profile (teamforge, jboss) or a
    /// YAML file with `artifact_paths` (repeatable)
    #[arg(long, value_name = "NAME|FILE")]
    profile: Vec<String>,
    /// Detection rules to add: a YAML file or a directory of them, in nixcavate's format or
    /// Sigma (repeatable)
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Do not load the rules built into nixcavate
    #[arg(long)]
    no_builtin_rules: bool,
    /// Stop if any rule cannot be loaded, instead of reporting it and going on
    #[arg(long)]
    strict_rules: bool,
    /// YARA rules to scan the triaged files with: a file or a directory (needs a build with
    /// the `yara` feature)
    #[arg(long, value_name = "PATH")]
    yara_rules: Vec<PathBuf>,
    /// Do not triage files outside the artifacts (temporary and home directories)
    #[arg(long)]
    no_file_triage: bool,
    /// The largest file triage reads, in MiB
    #[arg(long, value_name = "MIB", default_value_t = triage::DEFAULT_MAX_FILE >> 20)]
    max_file_size: u64,
    /// The most triage reads in all, in MiB
    #[arg(long, value_name = "MIB", default_value_t = triage::DEFAULT_MAX_TOTAL >> 20)]
    max_triage_size: u64,
    /// Leave out findings below this severity
    #[arg(long, value_enum, default_value = "info")]
    min_severity: Level,
    /// Go on when several hosts are combined and the zone of one of them was assumed to be UTC
    #[arg(long)]
    accept_assumed_zone: bool,
    /// Also write every record that holds an indicator to `ioc-matches.jsonl`. Without this an
    /// indicator gets one finding per host, with counts and a few example records
    #[arg(long, requires = "ioc")]
    ioc_details: bool,
    /// Keep only the analysis: delete the parsed records of each host and the timeline's
    /// intermediate files once the findings, the timeline and the coverage are written
    #[arg(long)]
    compact: bool,
    #[command(flatten)]
    common: Common,
}

/// What the detection pass did, for the coverage report and the summary.
#[derive(Default)]
struct Detection {
    findings: Vec<Finding>,
    web: Value,
    rule_matches: BTreeMap<String, u64>,
    ioc_matches: BTreeMap<String, u64>,
    suppressed: BTreeMap<String, u64>,
    triage: Value,
    yara: Value,
}

/// The JSON Lines files of the tasks `wanted` selects, read line by line.
fn each_record(
    manifest: &Manifest,
    output: &Path,
    wanted: &dyn Fn(&str) -> bool,
    each: &mut dyn FnMut(&str, &[u8]),
) -> Result<(), String> {
    for task in manifest.tasks.iter().filter(|t| wanted(&t.artifact)) {
        for name in task.outputs.iter().filter(|name| name.ends_with(".jsonl")) {
            let path = output.join(name);
            let file = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mut reader = BufReader::with_capacity(1 << 20, file);
            let mut line = Vec::new();
            loop {
                line.clear();
                let read = reader.read_until(b'\n', &mut line).map_err(|e| format!("{}: {e}", path.display()))?;
                if read == 0 {
                    break;
                }
                let trimmed = line.trim_ascii_end();
                if !trimmed.is_empty() {
                    each(&task.artifact, trimmed);
                }
            }
        }
    }
    Ok(())
}

fn write_lines(path: &Path, values: &[Value]) -> Result<(), String> {
    let file = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut writer = BufWriter::new(file);
    for value in values {
        serde_json::to_writer(&mut writer, value).map_err(|e| e.to_string())?;
        writer.write_all(b"\n").map_err(|e| format!("{}: {e}", path.display()))?;
    }
    writer.flush().map_err(|e| format!("{}: {e}", path.display()))
}

/// Everything that needs the evidence still open: file triage and the detection pass.
fn detect(
    parsed: &Parsed,
    args: &AnalyzeArgs,
    rules: &RuleSet,
    iocs: &Iocs,
    yara: &crate::yara::Prepared,
    period: Period,
) -> Result<Detection, String> {
    let output = &args.output;
    let mut detection = Detection::default();

    // Files no parser reads.
    let mut file_records = Vec::new();
    if !args.no_file_triage {
        let budget = triage::Budget::new(args.max_file_size << 20, args.max_triage_size << 20);
        let summary = triage::run(parsed.hosts, &|index| parsed.dirs[index].is_some(), &budget, iocs);
        let trees = triage::library_trees(&summary.records);
        for record in &summary.records {
            detection.findings.extend(triage::findings(record, &trees));
            for rule in rules
                .rules
                .iter()
                .filter(|r| r.applies_to(triage::ARTIFACT) && r.artifacts.iter().any(|a| a == triage::ARTIFACT))
            {
                if rule.matches(record) {
                    *detection.rule_matches.entry(rule.id.clone()).or_default() += 1;
                    detection.findings.push(rule.finding(record));
                }
            }
        }
        detection.yara = crate::yara::scan(yara, parsed.hosts, &summary.records, &mut detection.findings);
        detection.triage = json!({
            "files_listed": summary.records.len(),
            "files_read": summary.examined,
            "files_read_not_listed": summary.read_not_listed,
            "files_read_not_listed_note": "configuration files read for credential material and holding none: they are not listed, hashed or scanned with YARA",
            "bytes_read": summary.bytes_read,
            "files_not_read": summary.not_read,
            "bytes_not_read": summary.not_read_bytes,
            "not_kept_from_compressed_archives": {"files": parsed.not_retained.0, "bytes": parsed.not_retained.1},
            "max_file_bytes": args.max_file_size << 20,
            "max_total_bytes": args.max_triage_size << 20,
        });
        file_records = summary.records;
    } else {
        detection.triage = json!({"skipped": "--no-file-triage"});
    }
    write_lines(&output.join(FILES_NAME), &file_records)?;
    fs::write(output.join(HASHES_NAME), triage::hashes_csv(&file_records))
        .map_err(|e| format!("{}: {e}", output.join(HASHES_NAME).display()))?;

    // Owner and mode of a path, from the collection's own copy of the file.
    let lookup = |host: &str, path: &str| -> Option<Meta> {
        let host = parsed.hosts.iter().find(|h| h.name == host)?;
        let entry = host.lookup(path.trim_start_matches('/'))?;
        // A collection made by an unprivileged account holds copies owned by that account.
        (entry.link.is_none() && entry.mode & 0o7777 != 0).then_some(Meta {
            mode: entry.mode & 0o7777,
            uid: entry.uid,
            gid: entry.gid,
            origin: "the collected copy",
        })
    };
    let modified: HashMap<(String, String, String), String> = parsed
        .manifest
        .tasks
        .iter()
        .filter_map(|t| Some(((t.host.clone(), t.artifact.clone(), t.input.clone()), t.input_modified.clone()?)))
        .collect();
    let mut detector = Detector::new(rules, iocs, period, &lookup, modified);
    if args.ioc_details {
        let path = output.join(IOC_DETAILS_NAME);
        let file = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        detector.write_ioc_details(Box::new(BufWriter::new(file)));
    }
    for task in parsed.manifest.tasks.iter().filter(|t| t.artifact == "bodyfile" && t.records > 0) {
        detector.has_listing(&task.host);
    }
    let parse = |line: &[u8]| serde_json::from_slice::<Value>(line).ok();

    each_record(parsed.manifest, output, &|artifact| Detector::FIRST_PASS.contains(&artifact), &mut |_, line| {
        if let Some(record) = parse(line) {
            detector.collect(&record);
        }
    })?;
    each_record(parsed.manifest, output, &|artifact| artifact == "bodyfile", &mut |_, line| {
        if detector.wants_listing_line(line) {
            if let Some(record) = parse(line) {
                detector.listing(&record);
            }
        }
    })?;
    let mut found = Vec::new();
    each_record(parsed.manifest, output, &|_| true, &mut |artifact, line| {
        // Most of a file listing interests no detector: do not even parse those lines.
        if artifact == "bodyfile" && !detector.wants_listing_line(line) && iocs.find(line).is_empty() {
            return;
        }
        if let Some(record) = parse(line) {
            found.extend(detector.evaluate(&record, line));
        }
    })?;
    let (aggregates, web) = detector.finish();
    detection.findings.extend(found);
    detection.findings.extend(aggregates);
    detection.web = web;
    for (id, count) in std::mem::take(&mut detector.rule_matches) {
        *detection.rule_matches.entry(id).or_default() += count;
    }
    detection.ioc_matches = std::mem::take(&mut detector.ioc_matches);
    detection.suppressed = std::mem::take(&mut detector.suppressed);
    Ok(detection)
}

fn cell(text: &str) -> String {
    printable(text).replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// The detection part of `coverage.json`: what was searched, with what, and what could not be.
fn detection_coverage(manifest: &Manifest, rules: &RuleSet, iocs: &Iocs, detection: &Detection) -> Value {
    let mut parsed: Vec<&str> = manifest.tasks.iter().filter(|t| t.records > 0).map(|t| t.artifact.as_str()).collect();
    parsed.sort_unstable();
    parsed.dedup();
    let statuses = rules.statuses(&parsed, &detection.rule_matches);
    let count = |status: &str| statuses.iter().filter(|s| s.status == status).count();
    let command_sources: Vec<&str> = parsed
        .iter()
        .copied()
        .filter(|a| crate::schema::provides(a, "process.command_line") && *a != "pacct")
        .collect();
    let by_detector = |name: &str| detection.findings.iter().filter(|f| f.detector == name).count();
    let searched = |sources: &[&str], findings: usize| {
        json!({
            "status": if sources.is_empty() { "not_searched" } else if findings == 0 { "searched_no_match" } else { "matched" },
            "artifacts_searched": sources,
            "findings": findings,
        })
    };
    let listing: Vec<&str> = parsed.iter().copied().filter(|a| *a == "bodyfile").collect();
    let scheduled: Vec<&str> = parsed
        .iter()
        .copied()
        .filter(|a| {
            ["cron", "anacron", "systemd-units", "rc-local", "shell-profiles", "sudoers", "init-d", "cron-scripts"]
                .contains(a)
        })
        .collect();
    let web: Vec<&str> = parsed.iter().copied().filter(|a| ["haproxy-log", "web-access-log"].contains(a)).collect();
    let persistence: Vec<&str> =
        parsed.iter().copied().filter(|a| crate::hunt_checks::CHECKS.iter().any(|c| c.artifact == *a)).collect();
    json!({
        "detectors": {
            "command": searched(&command_sources, by_detector("command")),
            "persistence": searched(&persistence, by_detector("persistence")),
            "execution-join": {
                "status": if scheduled.is_empty() { "not_searched" } else if by_detector("execution-join") == 0 { "searched_no_match" } else { "matched" },
                "artifacts_searched": scheduled,
                "file_listing": if listing.is_empty() { "no file listing (bodyfile) was parsed: owner and mode come from the collected copies only, and a missing target cannot be told" } else { "bodyfile" },
                "findings": by_detector("execution-join"),
            },
            "aggregate": searched(&web, by_detector("aggregate")),
            "file-triage": json!({"status": if detection.triage.get("skipped").is_some() { "not_searched" } else if by_detector("file-triage") + by_detector("secret") == 0 { "searched_no_match" } else { "matched" }, "findings": by_detector("file-triage") + by_detector("secret"), "files": detection.triage}),
            "yara": detection.yara,
        },
        "rules": {
            "loaded": rules.rules.len(),
            "matched": count("matched"),
            "searched_no_match": count("no_match"),
            "ineligible": count("ineligible"),
            "rejected": rules.rejected.len(),
            "status": statuses,
            "rejected_rules": rules.rejected,
        },
        "indicators": iocs.items.iter().map(|ioc| {
            let records = detection.ioc_matches.get(&ioc.value).copied().unwrap_or(0);
            let files = detection.findings.iter().filter(|f| f.id == "ioc-match-in-file" && f.reasoning.contains(&ioc.value)).count();
            json!({"value": ioc.value, "kind": ioc.kind, "note": ioc.note, "records_matched": records, "files_matched": files,
                   "status": if records + files as u64 == 0 { "searched_no_match" } else { "matched" }})
        }).collect::<Vec<_>>(),
        "findings_not_written": detection.suppressed,
        "artifacts_with_records": parsed,
    })
}

fn summary_markdown(
    manifest: &Manifest,
    coverage: &coverage::Coverage,
    detection_cover: &Value,
    detection: &Detection,
    findings: &[Finding],
    args: &AnalyzeArgs,
    evidence: &Path,
) -> String {
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line("# nixcavate analysis".into());
    line(String::new());
    line(format!("- Evidence: `{}`", cell(&evidence.display().to_string())));
    line(format!("- Tool version: {}", manifest.tool_version));
    line(format!("- Run started: {}", manifest.started));
    let period = match (&coverage.period_start, &coverage.period_end) {
        (None, None) => "not given (every finding is listed; none is marked in or out of a period)".to_string(),
        (start, end) => {
            format!("{} to {}", start.as_deref().unwrap_or("the beginning"), end.as_deref().unwrap_or("the end"))
        }
    };
    line(format!("- Period under investigation: {period}"));
    line(String::new());
    line("## Hosts".into());
    line(String::new());
    line("| Host | System | Zone | Zone source | Confidence |".into());
    line("|---|---|---|---|---|".into());
    for host in &manifest.hosts {
        line(format!(
            "| {} | {} {} | {} | {} | {} |",
            cell(&host.name),
            host.os,
            cell(&host.os_version),
            cell(&host.timezone_name),
            host.timezone_source,
            host.timezone_confidence
        ));
    }
    for host in manifest.hosts.iter().filter(|h| h.zone_assumed()) {
        line(String::new());
        line(format!("**Warning:** the zone of {} was assumed to be UTC. Times read from logs that carry no zone (syslog, shell history) may be off by the host's real offset. Run again with `--timezone <ZONE>`.", cell(&host.name)));
    }
    line(String::new());
    line("## Findings".into());
    line(String::new());
    let count = |level: Level| findings.iter().filter(|f| f.severity == level).count();
    line(format!(
        "{} findings: {} critical, {} high, {} medium, {} low, {} info.",
        findings.len(),
        count(Level::Critical),
        count(Level::High),
        count(Level::Medium),
        count(Level::Low),
        count(Level::Info)
    ));
    if !detection.suppressed.is_empty() {
        let total: u64 = detection.suppressed.values().sum();
        line(format!("{total} further findings of checks that had already written their share for a host were counted and not written (see `coverage.json`)."));
    }
    line(String::new());
    // One row per check and host: a check that fired 400 times is one line here.
    let mut groups: BTreeMap<(Reverse<Level>, &str, &str), Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        groups
            .entry((Reverse(finding.severity), finding.host.as_str(), finding.id.as_str()))
            .or_default()
            .push(finding);
    }
    if groups.is_empty() {
        line("No finding. See the coverage below for what was searched.".into());
    } else {
        line("| Severity | Host | Finding | Count | ATT&CK | First seen | Example |".into());
        line("|---|---|---|---|---|---|---|".into());
        for ((Reverse(level), host, _), group) in groups.iter().take(80) {
            let first = group.iter().filter_map(|f| f.time.as_deref()).min().unwrap_or("no time");
            let example = group[0];
            let mut reasoning: String = example.reasoning.chars().take(240).collect();
            if example.reasoning.chars().count() > 240 {
                reasoning.push_str("...");
            }
            let place = match (example.source_line, example.source_path.is_empty()) {
                (_, true) => String::new(),
                (Some(n), _) => format!(" (`{}` line {n})", cell(&example.source_path)),
                (None, _) => format!(" (`{}`)", cell(&example.source_path)),
            };
            line(format!(
                "| {} | {} | {} | {} | {} | {} | {}{} |",
                level.as_str(),
                cell(host),
                cell(&example.title),
                group.len(),
                example.technique,
                first,
                cell(&reasoning),
                place
            ));
        }
        if groups.len() > 80 {
            line(String::new());
            line(format!("{} more groups are in `{FINDINGS_NAME}`.", groups.len() - 80));
        }
    }
    line(String::new());
    line("A finding is a lead with its evidence, not a conclusion: each one in `findings.jsonl` says why it matched and what to check to confirm it. A time marked \"no time\" comes from a source that records none (a shell history without timestamps); the finding's `time_note` says what bounds it.".into());
    line(String::new());
    line("## What was searched".into());
    line(String::new());
    line("| Detector | Status | Searched | Findings |".into());
    line("|---|---|---|---|".into());
    if let Some(detectors) = detection_cover["detectors"].as_object() {
        for (name, detector) in detectors {
            let Some(status) = detector["status"].as_str() else { continue };
            let searched = detector["artifacts_searched"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            line(format!(
                "| {name} | {} | {} | {} |",
                status.replace('_', " "),
                cell(&searched),
                detector["findings"].as_u64().unwrap_or(0)
            ));
        }
    }
    line(String::new());
    let rules = &detection_cover["rules"];
    line(format!(
        "Rules: {} loaded; {} matched, {} searched without a match, {} could not be searched in this evidence, {} rejected when loading.",
        rules["loaded"], rules["matched"], rules["searched_no_match"], rules["ineligible"], rules["rejected"]
    ));
    for rule in rules["status"].as_array().into_iter().flatten().filter(|r| r["status"] == "ineligible").take(15) {
        line(format!(
            "- not searchable: `{}`: {}",
            cell(rule["id"].as_str().unwrap_or("")),
            cell(rule["reason"].as_str().unwrap_or(""))
        ));
    }
    for rule in rules["rejected_rules"].as_array().into_iter().flatten().take(15) {
        line(format!(
            "- rejected: `{}` in `{}`: {}",
            cell(rule["rule"].as_str().unwrap_or("")),
            cell(rule["pack"].as_str().unwrap_or("")),
            cell(rule["reason"].as_str().unwrap_or(""))
        ));
    }
    if let Some(indicators) = detection_cover["indicators"].as_array().filter(|i| !i.is_empty()) {
        line(String::new());
        line("| Indicator | Kind | Records | Files | Status |".into());
        line("|---|---|---|---|---|".into());
        for indicator in indicators {
            line(format!(
                "| `{}` | {} | {} | {} | {} |",
                cell(indicator["value"].as_str().unwrap_or("")),
                indicator["kind"].as_str().unwrap_or(""),
                indicator["records_matched"],
                indicator["files_matched"],
                indicator["status"].as_str().unwrap_or("").replace('_', " ")
            ));
        }
    }
    line(String::new());
    line("## Gaps".into());
    line(String::new());
    let gaps = coverage::gap_lines(coverage, 25);
    if gaps.is_empty() {
        line("No gap was found in what the evidence holds.".into());
    }
    for gap in gaps {
        line(format!("- {}", gap.replace('|', "\\|")));
    }
    if let Some(triage) = detection.triage.as_object().filter(|t| t.get("skipped").is_none()) {
        line(String::new());
        line("## File triage".into());
        line(String::new());
        line(format!(
            "{} files listed, {} read ({} bytes). {} wanted files were not read ({} bytes): they are listed in `{FILES_NAME}` with `content_read: false`. {} files in compressed archives went by without being kept.",
            triage["files_listed"], triage["files_read"], triage["bytes_read"], triage["files_not_read"], triage["bytes_not_read"], triage["not_kept_from_compressed_archives"]["files"]
        ));
    }
    if let Some(logs) = detection.web.as_array().filter(|logs| !logs.is_empty()) {
        line(String::new());
        line("## Web and proxy logs".into());
        for log in logs {
            line(String::new());
            let statuses = log["statuses"]
                .as_object()
                .map(|m| m.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            line(format!(
                "**{} {}**: {} requests from {} clients, {} to {}; statuses {}; {} with no server; {} connection errors.",
                cell(log["host"].as_str().unwrap_or("")), log["artifact"].as_str().unwrap_or(""), log["requests"], log["clients"],
                log["first"].as_str().unwrap_or("?"), log["last"].as_str().unwrap_or("?"), if statuses.is_empty() { "none".into() } else { statuses }, log["no_server"], log["connection_errors"]
            ));
            line(String::new());
            line("| Client | Requests | Server errors | No server | First | Last |".into());
            line("|---|---|---|---|---|---|".into());
            for client in log["top_clients"].as_array().into_iter().flatten().take(5) {
                line(format!(
                    "| {} | {} | {} | {} | {} | {} |",
                    cell(client["client"].as_str().unwrap_or("")),
                    client["requests"],
                    client["server_errors"],
                    client["no_server"],
                    client["first"].as_str().unwrap_or(""),
                    client["last"].as_str().unwrap_or("")
                ));
            }
        }
    }
    line(String::new());
    line("## Files".into());
    line(String::new());
    for (name, what) in [
        (FINDINGS_NAME, "every finding, with its evidence (secrets redacted), reasoning and what to check"),
        ("timeline.jsonl", "the merged timeline of every host"),
        (FILES_NAME, "the files triage listed: owner, mode, hash, kind, endpoints, credential material (described, never copied)"),
        (HASHES_NAME, "SHA-256 of every file triage read"),
        (coverage::COVERAGE_NAME, "what was collected, parsed and searched, per host and artifact"),
        ("manifest.json", "every input file and what became of it"),
    ] {
        line(format!("- `{name}`: {what}"));
    }
    if args.min_severity > Level::Info {
        line(String::new());
        line(format!("Findings below `{}` were left out (`--min-severity`).", args.min_severity.as_str()));
    }
    out
}

pub fn run(args: AnalyzeArgs) -> Result<u8, String> {
    let evidence = args.directory.clone().or(args.file.clone()).expect("clap requires one of -d and -f");
    let period = Period { start: args.start, end: args.end };
    if let (Some(start), Some(end)) = (args.start, args.end) {
        if start >= end {
            return Err("--start must be before --end".into());
        }
    }
    let mut rules = RuleSet::default();
    if !args.no_builtin_rules {
        rules.add_text(BUILTIN_RULES, "builtin", Origin::Builtin);
    }
    for path in &args.rules {
        rules.add_path(path)?;
    }
    if args.strict_rules && !rules.rejected.is_empty() {
        let list: Vec<String> =
            rules.rejected.iter().map(|r| format!("{} `{}`: {}", r.pack, r.rule, r.reason)).collect();
        return Err(format!("--strict-rules: {} rules could not be loaded:\n  {}", list.len(), list.join("\n  ")));
    }
    let iocs = args.ioc.as_deref().map(Iocs::from_file).transpose()?.unwrap_or_else(Iocs::empty);
    if args.ioc.is_some() && iocs.is_empty() {
        return Err(format!("{}: no indicator in the file", args.ioc.as_deref().unwrap_or(Path::new("")).display()));
    }
    if !args.yara_rules.is_empty() && args.no_file_triage {
        return Err("--yara-rules scans the triaged files and cannot be combined with --no-file-triage".into());
    }
    // Compiled before any evidence is read: a rule file that does not compile stops a strict run now.
    let yara = crate::yara::prepare(&args.yara_rules, args.strict_rules)?;
    let extra_paths = crate::profile::load(&args.profile)?;
    let quiet = args.common.quiet;
    let common = Common {
        output_type: OutputType::Jsonl,
        threads: args.common.threads,
        clobber: args.common.clobber,
        quiet: true,
        no_color: args.common.no_color,
        max_expansion: args.common.max_expansion,
        zoneinfo: args.common.zoneinfo.clone(),
        timezone: args.common.timezone.clone(),
    };
    let retain = (!args.no_file_triage).then_some((args.max_file_size << 20, args.max_triage_size << 20));
    let options = Options {
        evidence: evidence.clone(),
        output: args.output.clone(),
        only: vec![],
        skip: vec![],
        extra_paths,
        retain,
        common,
    };

    let mut detection = None;
    let manifest = parse_with(&options, &mut |parsed| {
        // Decided before any detection: a wrong zone moves every zone-less time.
        let tasks = &parsed.manifest.tasks;
        let moved = |host: &str| tasks.iter().any(|t| t.host == host && t.zone_events > 0);
        let assumed: Vec<&str> = parsed
            .manifest
            .hosts
            .iter()
            .filter(|h| h.zone_assumed() && moved(&h.name))
            .map(|h| h.name.as_str())
            .collect();
        if !assumed.is_empty() && parsed.manifest.hosts.len() > 1 && !args.accept_assumed_zone {
            return Err(format!(
                "the zone of {} was assumed to be UTC, and this run combines {} hosts: their events would be ordered wrongly \
                 against each other. Run again with --timezone <ZONE>, or pass --accept-assumed-zone",
                printable(&assumed.join(", ")),
                parsed.manifest.hosts.len()
            ));
        }
        detection = Some(detect(parsed, &args, &rules, &iocs, &yara, period)?);
        Ok(())
    })?;
    let mut detection = detection.ok_or("the detection pass did not run")?;

    let mut findings = std::mem::take(&mut detection.findings);
    findings.retain(|f| f.severity >= args.min_severity);
    findings.sort_by(|a, b| {
        (Reverse(a.severity), a.time.is_none(), &a.time, &a.host, &a.id, &a.source_path, a.source_line, a.source_offset)
            .cmp(&(
                Reverse(b.severity),
                b.time.is_none(),
                &b.time,
                &b.host,
                &b.id,
                &b.source_path,
                b.source_line,
                b.source_offset,
            ))
    });
    findings.dedup_by(|a, b| a.key() == b.key());
    let findings_path = args.output.join(FINDINGS_NAME);
    fs::write(&findings_path, crate::findings::to_jsonl(&findings)?)
        .map_err(|e| format!("{}: {e}", findings_path.display()))?;
    detection.findings = findings.clone();

    crate::timeline::merge_for_analyze(&args.output, period, args.common.threads)?;

    let cover = coverage::build(&manifest, period);
    let detection_cover = detection_coverage(&manifest, &rules, &iocs, &detection);
    let mut cover_json = serde_json::to_value(&cover).map_err(|e| e.to_string())?;
    if let Some(map) = cover_json.as_object_mut() {
        map.insert("parsed_records_kept".into(), (!args.compact).into());
        map.insert("detection".into(), detection_cover.clone());
        map.insert("web_logs".into(), detection.web.clone());
    }
    let cover_path = args.output.join(coverage::COVERAGE_NAME);
    fs::write(&cover_path, serde_json::to_vec_pretty(&cover_json).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{}: {e}", cover_path.display()))?;
    let summary = summary_markdown(&manifest, &cover, &detection_cover, &detection, &findings, &args, &evidence);
    let summary_path = args.output.join(SUMMARY_NAME);
    fs::write(&summary_path, summary).map_err(|e| format!("{}: {e}", summary_path.display()))?;

    if args.compact {
        // The analysis is written: what it was made from can go. The manifest still names the
        // record files, and `parsed_records_kept` in the coverage says they are gone.
        let mut gone: Vec<PathBuf> = manifest.hosts.iter().map(|h| args.output.join(&h.output_dir)).collect();
        gone.push(args.output.join(crate::auto_parse::RUNS_DIR));
        for directory in gone.iter().filter(|d| d.starts_with(&args.output) && **d != args.output && d.is_dir()) {
            fs::remove_dir_all(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
        }
    }

    let failed = manifest.tasks.iter().filter(|t| t.status == Status::Failed).count();
    if !quiet {
        let count = |level: Level| findings.iter().filter(|f| f.severity == level).count();
        println!(
            "{} hosts, {} inputs parsed ({} failed); {} findings: {} critical, {} high, {} medium, {} low, {} info",
            manifest.hosts.len(),
            manifest.tasks.len(),
            failed,
            findings.len(),
            count(Level::Critical),
            count(Level::High),
            count(Level::Medium),
            count(Level::Low),
            count(Level::Info)
        );
        for host in manifest.hosts.iter().filter(|h| h.zone_assumed()) {
            println!(
                "WARNING: the zone of {} was assumed to be UTC; run again with --timezone <ZONE>",
                printable(&host.name)
            );
        }
        for finding in findings.iter().filter(|f| f.severity >= Level::High).take(12) {
            println!(
                "  [{}] {} {}: {}",
                finding.severity.as_str(),
                printable(&finding.host),
                printable(&finding.title),
                printable(&finding.reasoning.chars().take(160).collect::<String>())
            );
        }
        for gap in coverage::gap_lines(&cover, 5) {
            println!("  gap: {gap}");
        }
        println!("summary -> {}", summary_path.display());
    }
    Ok(if failed == 0 { EXIT_OK } else { EXIT_PARTIAL })
}
