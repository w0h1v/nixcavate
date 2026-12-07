//! `coverage`: what a parsed run can and cannot speak for.
//!
//! The manifest lists every task. This turns it into one statement per host and artifact
//! (was it collected, was it empty, could it be read, when does it begin and end) and a list
//! of gaps an analyst must know before writing "nothing was found": a zone that was assumed,
//! a log that begins after the incident, a file that was collected but could not be read.
//!
//! Nothing is parsed again: the report is computed from `manifest.json` and the artifact
//! registry, so it can be made for any earlier run.

use crate::report::printable;
use crate::EXIT_OK;
use clap::Args;
use nixcavate_core::manifest::{HostEntry, Manifest, Status, TaskEntry, MANIFEST_NAME};
use nixcavate_core::time::parse_iso8601;
use nixcavate_core::{Basis, Timestamp};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

pub const COVERAGE_NAME: &str = "coverage.json";

#[derive(Args)]
pub struct CoverageArgs {
    /// Output directory of an `auto-parse` run
    #[arg(short, long, value_name = "DIR")]
    directory: PathBuf,
    /// Report file [default: <DIR>/coverage.json]
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Start of the period under investigation: `2024-03-10` or `2024-03-10T08:00:00Z`
    #[arg(long, value_name = "TIME", value_parser = crate::timeline::parse_time)]
    start: Option<i64>,
    /// End of the period under investigation (same forms as --start)
    #[arg(long, value_name = "TIME", value_parser = crate::timeline::parse_time)]
    end: Option<i64>,
    /// Replace an existing report
    #[arg(short = 'C', long)]
    clobber: bool,
    /// Print nothing but errors
    #[arg(short, long)]
    quiet: bool,
}

/// The period under investigation, in nanoseconds since the epoch.
#[derive(Clone, Copy, Default)]
pub struct Period {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

/// What became of one artifact on one host. The five states a reader must tell apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// No file of this artifact was in the evidence.
    NotCollected,
    /// Files were there and held nothing.
    CollectedEmpty,
    /// Files were there and held data nixcavate could not read.
    CollectedUnsupported,
    /// Every file failed to parse.
    Failed,
    /// Parsed, but something was left out: a warning, or one file skipped or failed.
    ParsedWithWarnings,
    Parsed,
}

#[derive(Serialize)]
pub struct ArtifactCoverage {
    pub artifact: String,
    pub category: String,
    pub state: State,
    pub inputs: usize,
    pub input_bytes: u64,
    pub records: u64,
    pub events: u64,
    /// The earliest and latest timeline event of this artifact (RFC 3339).
    pub first_event: Option<String>,
    pub last_event: Option<String>,
    /// The latest modification time among the input files: roughly when the artifact was last written.
    pub last_written: Option<String>,
    pub inputs_skipped: usize,
    pub inputs_failed: usize,
    pub warnings: usize,
    /// How the events lie against the period under investigation: `covers`,
    /// `begins_after_period_start`, `ends_before_period_end`, `begins_after_and_ends_before`,
    /// `outside_period` or `no_events`. Absent when no period was given.
    pub period: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Weight {
    Info,
    Medium,
    High,
}

/// One thing the run cannot speak for.
#[derive(Serialize)]
pub struct Gap {
    pub weight: Weight,
    /// `evidence_incomplete`, `zone_assumed`, `zone_medium_confidence`, `family_not_collected`, `begins_after_period_start`,
    /// `ends_before_period_end`, `outside_period`, `unsupported_input`, `failed_input`, `empty_input`,
    /// `history_without_times`.
    pub kind: &'static str,
    pub artifact: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct HostCoverage {
    pub host: String,
    pub os: String,
    pub timezone: String,
    pub timezone_name: String,
    pub timezone_source: String,
    pub timezone_confidence: String,
    pub gaps: Vec<Gap>,
    pub artifacts: Vec<ArtifactCoverage>,
}

#[derive(Serialize)]
pub struct Coverage {
    pub tool_version: String,
    pub period_start: Option<String>,
    pub period_end: Option<String>,
    /// What each `state` means, so the file explains itself.
    pub states: BTreeMap<&'static str, &'static str>,
    pub hosts: Vec<HostCoverage>,
}

/// Evidence an investigation of a Unix host normally rests on: a gap when none of a family's
/// artifacts was collected. (macOS and ESXi keep these in other artifacts and are not judged.)
const FAMILIES: [(&str, &[&str], Weight); 5] = [
    ("authentication log", &["auth-log", "journald"], Weight::High),
    ("system log", &["syslog", "journald"], Weight::Medium),
    ("login records", &["wtmp", "wtmpdb", "utmp"], Weight::Medium),
    ("shell history", &["bash-history", "zsh-history", "fish-history"], Weight::Medium),
    ("audit log", &["audit-log"], Weight::Info),
];
const FAMILY_OS: [&str; 6] = ["linux", "freebsd", "openbsd", "netbsd", "solaris", "aix"];
/// Families only Linux has.
const LINUX_ONLY: [&str; 2] = ["login records", "audit log"];

/// Artifacts whose records are commands without a time of their own.
const HISTORIES: [&str; 8] = [
    "bash-history",
    "zsh-history",
    "fish-history",
    "python-history",
    "mysql-history",
    "less-history",
    "tool-history",
    "viminfo",
];

fn nanos(text: &str) -> Option<i64> {
    let (time, _) = parse_iso8601(text.as_bytes())?;
    time.secs.checked_mul(1_000_000_000)?.checked_add(time.nanos as i64)
}

fn rfc3339(nanos: i64) -> String {
    Timestamp::new(nanos, nixcavate_core::Precision::Seconds, Basis::Recorded).to_rfc3339()
}

/// How the span `first..=last` lies against the period.
fn against(first: Option<i64>, last: Option<i64>, period: Period) -> Option<&'static str> {
    if period.start.is_none() && period.end.is_none() {
        return None;
    }
    let (Some(first), Some(last)) = (first, last) else { return Some("no_events") };
    if period.end.is_some_and(|end| first >= end) || period.start.is_some_and(|start| last < start) {
        return Some("outside_period");
    }
    let late = period.start.is_some_and(|start| first > start);
    let early = period.end.is_some_and(|end| last < end);
    Some(match (late, early) {
        (true, true) => "begins_after_and_ends_before",
        (true, false) => "begins_after_period_start",
        (false, true) => "ends_before_period_end",
        (false, false) => "covers",
    })
}

fn artifact_coverage(id: &str, tasks: &[&TaskEntry], period: Period) -> ArtifactCoverage {
    let category = nixcavate_artifacts::find(id).map_or("", |a| a.category.as_str()).to_string();
    let count = |status| tasks.iter().filter(|t| t.status == status).count();
    let (succeeded, skipped, failed) = (count(Status::Succeeded), count(Status::Skipped), count(Status::Failed));
    let warnings: usize = tasks.iter().map(|t| t.warnings.len()).sum();
    let unread = tasks.iter().any(|t| t.status == Status::Skipped && t.input_bytes > 0);
    let state = if tasks.is_empty() {
        State::NotCollected
    } else if succeeded > 0 {
        if warnings > 0 || failed > 0 || unread {
            State::ParsedWithWarnings
        } else {
            State::Parsed
        }
    } else if failed > 0 {
        State::Failed
    } else if unread {
        State::CollectedUnsupported
    } else {
        State::CollectedEmpty
    };
    let times = |pick: fn(&TaskEntry) -> Option<&String>| tasks.iter().filter_map(move |t| nanos(pick(t)?));
    let first = times(|t| t.first_event.as_ref()).min();
    let last = times(|t| t.last_event.as_ref()).max();
    let written = times(|t| t.input_modified.as_ref()).max();
    ArtifactCoverage {
        artifact: id.to_string(),
        category,
        state,
        inputs: tasks.len(),
        input_bytes: tasks.iter().map(|t| t.input_bytes).sum(),
        records: tasks.iter().map(|t| t.records).sum(),
        events: tasks.iter().map(|t| t.events).sum(),
        first_event: first.map(rfc3339),
        last_event: last.map(rfc3339),
        last_written: written.map(rfc3339),
        inputs_skipped: skipped,
        inputs_failed: failed,
        warnings,
        period: if tasks.is_empty() { None } else { against(first, last, period) },
    }
}

/// The gaps of one host, the heaviest first.
fn gaps(host: &HostEntry, artifacts: &[ArtifactCoverage], tasks: &[&TaskEntry]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut gap = |weight, kind, artifact: &str, detail: String| {
        gaps.push(Gap { weight, kind, artifact: artifact.to_string(), detail })
    };
    // Evidence that is not whole: nothing after the damage was seen by any parser or detector.
    // Other warnings of the source (a partition that is not a filesystem, a volume read from
    // another image) are in the manifest: they are not evidence that went missing.
    for warning in &host.source_warnings {
        if warning.contains("ends early") {
            let detail = format!("{warning}. No finding and no \"not collected\" below can speak for the missing part");
            gap(Weight::High, "evidence_incomplete", "", detail);
        } else if warning.contains("were not kept") {
            gap(Weight::Medium, "evidence_incomplete", "", warning.clone());
        }
    }
    if host.zone_assumed() {
        gap(
            Weight::High,
            "zone_assumed",
            "",
            format!(
                "{}. Every time the source wrote without a zone (syslog, shell history, most text logs) may be \
                 off by the host's real offset; whether a log covers the period cannot be decided until the \
                 zone is set with --timezone",
                host.timezone
            ),
        );
    } else if host.timezone_confidence == "medium" {
        gap(Weight::Medium, "zone_medium_confidence", "", format!("{}: confirm it", host.timezone));
    }
    let collected = |id: &str| artifacts.iter().any(|a| a.artifact == id && a.state != State::NotCollected);
    if FAMILY_OS.contains(&host.os.as_str()) {
        for (family, ids, weight) in FAMILIES {
            if LINUX_ONLY.contains(&family) && host.os != "linux" {
                continue;
            }
            if !ids.iter().any(|id| collected(id)) {
                let detail = format!("no {family} was collected (none of: {})", ids.join(", "));
                gap(weight, "family_not_collected", ids[0], detail);
            }
        }
    }
    for artifact in artifacts.iter().filter(|a| a.state != State::NotCollected) {
        let id = artifact.artifact.as_str();
        let span = || {
            format!(
                "{} to {}",
                artifact.first_event.as_deref().unwrap_or("?"),
                artifact.last_event.as_deref().unwrap_or("?")
            )
        };
        let timed = matches!(artifact.category.as_str(), "Logs" | "Execution" | "Accounts" | "Security");
        match artifact.period {
            Some("begins_after_period_start" | "begins_after_and_ends_before") if timed => gap(
                Weight::High,
                "begins_after_period_start",
                id,
                format!(
                    "its events run {}: it begins after the period starts, so it says nothing about the start \
                     of the period (rotated away, cleared, or not yet written)",
                    span()
                ),
            ),
            Some("ends_before_period_end") if timed => gap(
                Weight::Medium,
                "ends_before_period_end",
                id,
                format!("its events run {}: it ends before the period does", span()),
            ),
            Some("outside_period") if timed => {
                gap(Weight::High, "outside_period", id, format!("its events run {}: none falls in the period", span()))
            }
            _ => {}
        }
        if HISTORIES.contains(&id) && artifact.records > 0 && artifact.events == 0 {
            let written = artifact.last_written.as_deref().unwrap_or("unknown");
            gap(
                Weight::Medium,
                "history_without_times",
                id,
                format!(
                    "{} commands have no time of their own; all that bounds them is that the file was last \
                     written {written}",
                    artifact.records
                ),
            );
        }
    }
    // Thirty daily files of one unsupported version are one gap, not thirty.
    let mut unread: BTreeMap<(&str, &str), Vec<&TaskEntry>> = BTreeMap::new();
    for task in tasks.iter().filter(|t| t.status == Status::Skipped && t.input_bytes > 0) {
        let why = task.error.as_deref().unwrap_or("no reason given");
        unread.entry((task.artifact.as_str(), why)).or_default().push(task);
    }
    for ((artifact, why), files) in unread {
        let written = |task: &TaskEntry| task.input_modified.clone().unwrap_or_else(|| "unknown".into());
        let detail = match files.as_slice() {
            [one] => format!("{}: {why} ({} bytes, last written {})", one.input, one.input_bytes, written(one)),
            many => {
                let bytes: u64 = many.iter().map(|t| t.input_bytes).sum();
                let (first, last) = (many.iter().map(|t| written(t)).min(), many.iter().map(|t| written(t)).max());
                let names: Vec<&str> = many.iter().take(3).map(|t| t.input.as_str()).collect();
                format!(
                    "{} files not read: {why} ({bytes} bytes in all, last written {} to {}; {}{})",
                    many.len(),
                    first.unwrap_or_default(),
                    last.unwrap_or_default(),
                    names.join(", "),
                    if many.len() > names.len() { ", ..." } else { "" }
                )
            }
        };
        gap(Weight::Medium, "unsupported_input", artifact, detail);
    }
    for task in tasks {
        let written = task.input_modified.as_deref().unwrap_or("unknown");
        let why = task.error.as_deref().unwrap_or("no reason given");
        match task.status {
            Status::Failed => gap(
                Weight::High,
                "failed_input",
                &task.artifact,
                format!("{}: {why} ({} bytes, last written {written})", task.input, task.input_bytes),
            ),
            Status::Skipped if task.input_bytes > 0 => {}
            Status::Skipped => {
                // An empty log or history may be one that was truncated or cleared.
                let category = nixcavate_artifacts::find(&task.artifact).map(|a| a.category.as_str());
                if matches!(category, Some("Logs" | "Execution" | "Accounts")) {
                    gap(
                        Weight::Info,
                        "empty_input",
                        &task.artifact,
                        format!("{} is empty (last written {written}): never used, rotated, or cleared", task.input),
                    );
                }
            }
            Status::Succeeded => {}
        }
    }
    gaps.sort_by_key(|gap| std::cmp::Reverse(gap.weight));
    gaps
}

/// The coverage of every host of a run.
pub fn build(manifest: &Manifest, period: Period) -> Coverage {
    let hosts = manifest
        .hosts
        .iter()
        .map(|host| {
            let tasks: Vec<&TaskEntry> = manifest.tasks.iter().filter(|t| t.host == host.name).collect();
            let mut by_artifact: BTreeMap<&str, Vec<&TaskEntry>> = BTreeMap::new();
            for task in &tasks {
                by_artifact.entry(task.artifact.as_str()).or_default().push(task);
            }
            // Every artifact that applies to the host's system is listed, so "not collected"
            // is said, not implied.
            let mut artifacts: Vec<ArtifactCoverage> = nixcavate_artifacts::artifacts()
                .filter(|a| host.os == "unknown" || a.os.iter().any(|os| os.as_str() == host.os))
                .filter(|a| host.os != "unknown" || by_artifact.contains_key(a.id))
                .map(|a| artifact_coverage(a.id, by_artifact.get(a.id).map_or(&[][..], |t| t), period))
                .collect();
            artifacts.sort_by(|a, b| (&a.category, &a.artifact).cmp(&(&b.category, &b.artifact)));
            HostCoverage {
                host: host.name.clone(),
                os: host.os.clone(),
                timezone: host.timezone.clone(),
                timezone_name: host.timezone_name.clone(),
                timezone_source: host.timezone_source.clone(),
                timezone_confidence: host.timezone_confidence.clone(),
                gaps: gaps(host, &artifacts, &tasks),
                artifacts,
            }
        })
        .collect();
    Coverage {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        period_start: period.start.map(rfc3339),
        period_end: period.end.map(rfc3339),
        states: BTreeMap::from([
            ("not_collected", "no file of this artifact was in the evidence"),
            ("collected_empty", "its files were collected and hold nothing"),
            ("collected_unsupported", "its files hold data that could not be read"),
            ("failed", "every file of it failed to parse"),
            ("parsed_with_warnings", "parsed, with something left out (see the manifest's warnings)"),
            ("parsed", "parsed in full"),
        ]),
        hosts,
    }
}

/// The gaps as lines for a terminal or a Markdown list, the heaviest first, at most `limit` per host.
pub fn gap_lines(coverage: &Coverage, limit: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for host in &coverage.hosts {
        for gap in host.gaps.iter().take(limit) {
            let weight = match gap.weight {
                Weight::High => "high",
                Weight::Medium => "medium",
                Weight::Info => "info",
            };
            let artifact = if gap.artifact.is_empty() { String::new() } else { format!(" {}", gap.artifact) };
            lines.push(format!("[{weight}] {}{artifact}: {}", printable(&host.host), printable(&gap.detail)));
        }
        if host.gaps.len() > limit {
            lines.push(format!("... and {} more for {}", host.gaps.len() - limit, printable(&host.host)));
        }
    }
    lines
}

pub fn load_manifest(directory: &std::path::Path) -> Result<Manifest, String> {
    let path = directory.join(MANIFEST_NAME);
    fs::read(&path)
        .map_err(|e| format!("{}: {e} (is this an auto-parse output directory?)", path.display()))
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display())))
}

pub fn run(args: &CoverageArgs) -> Result<u8, String> {
    let manifest = load_manifest(&args.directory)?;
    let output = args.output.clone().unwrap_or_else(|| args.directory.join(COVERAGE_NAME));
    if output.exists() && !args.clobber {
        return Err(format!("{} exists; pass -C to replace it", output.display()));
    }
    let coverage = build(&manifest, Period { start: args.start, end: args.end });
    let json = serde_json::to_vec_pretty(&coverage).map_err(|e| e.to_string())?;
    fs::write(&output, json).map_err(|e| format!("{}: {e}", output.display()))?;
    if !args.quiet {
        for host in &coverage.hosts {
            let count = |state| host.artifacts.iter().filter(|a| a.state == state).count();
            println!(
                "{}: {} parsed, {} with warnings, {} unsupported, {} failed, {} empty, {} not collected",
                printable(&host.host),
                count(State::Parsed),
                count(State::ParsedWithWarnings),
                count(State::CollectedUnsupported),
                count(State::Failed),
                count(State::CollectedEmpty),
                count(State::NotCollected)
            );
        }
        for line in gap_lines(&coverage, 20) {
            println!("  {line}");
        }
        println!("coverage -> {}", output.display());
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(artifact: &str, status: Status, bytes: u64, span: Option<(&str, &str)>) -> TaskEntry {
        TaskEntry {
            host: "web01".into(),
            artifact: artifact.into(),
            input: format!("var/log/{artifact}"),
            input_offset: 0,
            input_bytes: bytes,
            status,
            error: (status != Status::Succeeded).then(|| "unsupported sysstat file version".to_string()),
            duration_ms: 1,
            records: if status == Status::Succeeded { 10 } else { 0 },
            records_per_sec: 0,
            events: if span.is_some() { 10 } else { 0 },
            zone_events: 0,
            first_event: span.map(|s| s.0.to_string()),
            last_event: span.map(|s| s.1.to_string()),
            input_modified: Some("2026-12-06T00:00:00Z".into()),
            warnings: vec![],
            outputs: vec![],
            timeline_runs: vec![],
        }
    }

    fn manifest(zone_source: &str, tasks: Vec<TaskEntry>) -> Manifest {
        Manifest {
            schema_version: 1,
            tool_version: "test".into(),
            started: "2026-12-06T00:00:00Z".into(),
            duration_ms: 0,
            threads: 1,
            format: "csv".into(),
            hosts: vec![HostEntry {
                name: "web01".into(),
                os: "linux".into(),
                os_version: String::new(),
                source: "c.tar.gz".into(),
                root: "[root]".into(),
                timezone: "UTC (assumed; the evidence names no zone)".into(),
                timezone_name: "UTC".into(),
                timezone_source: zone_source.into(),
                timezone_confidence: if zone_source == "assumed" { "low" } else { "high" }.into(),
                source_warnings: Vec::new(),
                output_dir: "web01".into(),
            }],
            tasks,
        }
    }

    #[test]
    fn files_unread_for_one_reason_are_one_gap() {
        let tasks = (0..30).map(|_| task("sysstat", Status::Skipped, 4096, None)).collect();
        let coverage = build(&manifest("evidence_zone_data", tasks), period());
        let unread: Vec<&Gap> = coverage.hosts[0].gaps.iter().filter(|g| g.kind == "unsupported_input").collect();
        assert_eq!(unread.len(), 1);
        assert!(
            unread[0].detail.starts_with("30 files not read: unsupported sysstat file version (122880 bytes in all"),
            "{}",
            unread[0].detail
        );
    }

    fn period() -> Period {
        Period { start: nanos("2026-12-04T14:00:00Z"), end: nanos("2026-12-05T06:00:00Z") }
    }

    #[test]
    fn the_five_states_are_told_apart() {
        let tasks = vec![
            task("auth-log", Status::Succeeded, 100, Some(("2026-12-01T00:00:00Z", "2026-12-06T00:00:00Z"))),
            task("sysstat", Status::Skipped, 4096, None),
            task("btmp", Status::Skipped, 0, None),
            task("audit-log", Status::Failed, 50, None),
        ];
        let coverage = build(&manifest("evidence_zone_data", tasks), period());
        let state = |id: &str| coverage.hosts[0].artifacts.iter().find(|a| a.artifact == id).unwrap().state;
        assert_eq!(state("auth-log"), State::Parsed);
        assert_eq!(state("sysstat"), State::CollectedUnsupported);
        assert_eq!(state("btmp"), State::CollectedEmpty);
        assert_eq!(state("audit-log"), State::Failed);
        assert_eq!(state("wtmp"), State::NotCollected);
        let kinds: Vec<&str> = coverage.hosts[0].gaps.iter().map(|g| g.kind).collect();
        assert!(kinds.contains(&"unsupported_input") && kinds.contains(&"failed_input"), "{kinds:?}");
        assert!(kinds.contains(&"empty_input"), "{kinds:?}");
        assert!(!kinds.contains(&"zone_assumed"));
        // No login records and no shell history were collected; an auth log was.
        let missing: Vec<&str> = coverage.hosts[0]
            .gaps
            .iter()
            .filter(|g| g.kind == "family_not_collected")
            .map(|g| g.artifact.as_str())
            .collect();
        assert_eq!(missing, ["syslog", "wtmp", "bash-history"]);
    }

    #[test]
    fn a_log_that_begins_after_the_period_starts_is_a_gap() {
        let tasks = vec![
            task("auth-log", Status::Succeeded, 100, Some(("2026-12-05T02:00:00Z", "2026-12-06T00:00:00Z"))),
            task("syslog", Status::Succeeded, 100, Some(("2026-12-01T00:00:00Z", "2026-12-06T00:00:00Z"))),
            task("audit-log", Status::Succeeded, 100, Some(("2026-12-05T08:00:00Z", "2026-12-06T00:00:00Z"))),
            task("bash-history", Status::Succeeded, 100, None),
        ];
        let coverage = build(&manifest("assumed", tasks), period());
        let host = &coverage.hosts[0];
        let of = |id: &str| host.artifacts.iter().find(|a| a.artifact == id).unwrap().period;
        assert_eq!(of("auth-log"), Some("begins_after_period_start"));
        assert_eq!(of("syslog"), Some("covers"));
        assert_eq!(of("audit-log"), Some("outside_period"));
        assert_eq!(of("bash-history"), Some("no_events"));
        let kinds: Vec<(&str, &str)> = host.gaps.iter().map(|g| (g.kind, g.artifact.as_str())).collect();
        assert_eq!(kinds[0], ("zone_assumed", ""), "the assumed zone comes first: {kinds:?}");
        assert!(kinds.contains(&("begins_after_period_start", "auth-log")), "{kinds:?}");
        assert!(kinds.contains(&("outside_period", "audit-log")), "{kinds:?}");
        assert!(kinds.contains(&("history_without_times", "bash-history")), "{kinds:?}");
        assert!(!kinds.iter().any(|(_, artifact)| *artifact == "syslog"), "{kinds:?}");
    }

    #[test]
    fn no_period_means_no_period_verdict() {
        let tasks =
            vec![task("auth-log", Status::Succeeded, 100, Some(("2026-12-05T02:00:00Z", "2026-12-06T00:00:00Z")))];
        let coverage = build(&manifest("evidence_zone_data", tasks), Period::default());
        assert!(coverage.hosts[0].artifacts.iter().all(|a| a.period.is_none()));
        assert!(coverage.period_start.is_none());
    }
}
