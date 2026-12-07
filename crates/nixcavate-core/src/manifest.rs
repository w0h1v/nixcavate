//! `manifest.json`: what a run did, task by task. Field names are part of the output contract.

use serde::{Deserialize, Serialize};

/// Bumped when a field is removed or changes meaning.
pub const SCHEMA_VERSION: u32 = 1;
pub const MANIFEST_NAME: &str = "manifest.json";

#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub tool_version: String,
    /// RFC 3339, UTC.
    pub started: String,
    pub duration_ms: u64,
    pub threads: usize,
    pub format: String,
    pub hosts: Vec<HostEntry>,
    pub tasks: Vec<TaskEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HostEntry {
    pub name: String,
    pub os: String,
    pub os_version: String,
    /// The evidence path this host was read from.
    pub source: String,
    /// The host root inside the source (`[root]` for UAC).
    pub root: String,
    /// How local times were converted, e.g. `Europe/Berlin (etc/localtime)` or `UTC (assumed)`.
    pub timezone: String,
    /// The zone's name (`America/Chicago`); `UTC` when assumed; empty when the evidence holds
    /// zone data without naming it.
    #[serde(default)]
    pub timezone_name: String,
    /// `analyst`, `evidence_zone_data`, `evidence_zone_name`, `evidence_posix_tz` or `assumed`.
    #[serde(default)]
    pub timezone_source: String,
    /// `high`, `medium` or `low`. `low` means UTC was assumed: every time that the source wrote
    /// without a zone may be off by the host's real offset.
    #[serde(default)]
    pub timezone_confidence: String,
    /// What was wrong with the evidence this host was read from as a whole: an archive that
    /// ends early, entries not kept. Empty when nothing was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_warnings: Vec<String>,
    /// Output directory, relative to the manifest.
    pub output_dir: String,
}

impl HostEntry {
    /// True when the host zone was not found and UTC was assumed. A manifest written before
    /// the zone fields existed says so only in its description.
    pub fn zone_assumed(&self) -> bool {
        self.timezone_source == "assumed"
            || (self.timezone_source.is_empty() && self.timezone.starts_with("UTC (assumed"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Succeeded,
    Skipped,
    Failed,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TaskEntry {
    pub host: String,
    pub artifact: String,
    /// Source path relative to the host root.
    pub input: String,
    /// Start of this task's chunk when a large file was split; otherwise 0.
    pub input_offset: u64,
    pub input_bytes: u64,
    pub status: Status,
    /// Why the task was skipped or failed.
    pub error: Option<String>,
    pub duration_ms: u64,
    pub records: u64,
    pub records_per_sec: u64,
    pub events: u64,
    /// How many of the events have a time read with the host's zone, because the source
    /// records none (syslog, shell history): the events a wrong zone would move.
    #[serde(default)]
    pub zone_events: u64,
    /// The earliest and latest timeline event this task produced (RFC 3339). For a task that
    /// failed part-way, this is the span that was parsed.
    #[serde(default)]
    pub first_event: Option<String>,
    #[serde(default)]
    pub last_event: Option<String>,
    /// The input file's modification time as collected: roughly when a log was last written.
    /// With `last_event` it bounds what a failed or skipped log may hold that was not parsed.
    #[serde(default)]
    pub input_modified: Option<String>,
    pub warnings: Vec<String>,
    /// Paths relative to the manifest.
    pub outputs: Vec<String>,
    pub timeline_runs: Vec<String>,
}
