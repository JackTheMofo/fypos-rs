//! Append-only JSON Lines (`events.jsonl`) event log storage and SHA-256 helpers.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::EVENTS_LOG_PATH;

/// Action taken by the daemon when a decoy access event occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Logged,
    AllowedWhitelisted,
    Frozen,
    Quarantined,
}

/// A single detection or audit record stored in `events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// UTC ISO-8601 timestamp (e.g. `2026-12-24T12:00:00Z`).
    pub timestamp: String,
    /// Path of the offending executable or touched file.
    pub file_path: String,
    /// Optional hex-encoded SHA-256 hash of `file_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Parent process name or image path, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process: Option<String>,
    /// Command line of the offending process, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// Decoy ID or path that was accessed.
    pub decoy_touched: String,
    /// Action taken by FYPOS in response to the event.
    pub action: EventAction,
    /// Process ID of the accessing process (0 if unknown).
    #[serde(default)]
    pub pid: u32,
    /// Base executable name of the accessing process.
    #[serde(default)]
    pub process_name: String,
}

/// Append-only JSONL-backed event store.
#[derive(Debug, Clone)]
pub struct LogStore {
    path: PathBuf,
}

impl LogStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Open a store pointing at the default `C:\ProgramData\FYPOS\events.jsonl`.
    pub fn default_store() -> Self {
        Self::new(EVENTS_LOG_PATH)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a single event record as one JSON line.
    pub fn append(&self, record: &EventRecord) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create log dir {}", parent.display()))?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("failed to open event log {}", self.path.display()))?;
        let line = serde_json::to_string(record).context("failed to serialize event record")?;
        writeln!(file, "{line}")
            .with_context(|| format!("failed to write event log {}", self.path.display()))
    }

    /// Load all recorded events from disk (returns empty if the file does not exist yet).
    pub fn read_all(&self) -> Result<Vec<EventRecord>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.path)
            .with_context(|| format!("failed to open event log {}", self.path.display()))?;
        let reader = BufReader::new(file);
        let mut events = Vec::new();
        for (idx, line) in reader.lines().enumerate() {
            let line =
                line.with_context(|| format!("failed to read line {} of event log", idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let record: EventRecord = serde_json::from_str(&line)
                .with_context(|| format!("invalid JSON on line {} of event log", idx + 1))?;
            events.push(record);
        }
        Ok(events)
    }
}

/// Compute a lowercase hex SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute a lowercase hex SHA-256 digest of a file on disk.
pub fn sha256_file(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read file for SHA-256: {}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// Return the current UTC time formatted as RFC-3339 / ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_utc(secs)
}

/// Return the current local wall-clock time formatted as `YYYY-MM-DD HH:MM:SS`.
#[cfg(windows)]
pub fn now_local_display() -> String {
    let st = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(not(windows))]
pub fn now_local_display() -> String {
    now_utc_iso8601().replace('T', " ").replace('Z', " UTC")
}

fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}
