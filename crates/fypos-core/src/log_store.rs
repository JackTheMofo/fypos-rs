//! Append-only JSON Lines (`events.jsonl`) event log storage.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    /// Unix timestamp in seconds (UTC).
    pub timestamp_unix: u64,
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub decoy_id: String,
    pub target_path: String,
    pub action: EventAction,
}

/// Simple JSONL-backed event store.
#[derive(Debug, Clone)]
pub struct LogStore {
    path: PathBuf,
}

impl LogStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a single event record as one JSON line.
    pub fn append(&self, record: &EventRecord) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create log dir {}", parent.display()))?;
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
            let line = line.with_context(|| format!("failed to read line {} of event log", idx + 1))?;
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
