//! Append-only JSON Lines (`events.jsonl`) event log storage, SHA-256, time, and incident helpers.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::EVENTS_LOG_PATH;

/// Action taken by the daemon or user for a decoy event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Logged,
    AllowedWhitelisted,
    Frozen,
    Quarantined,
    Resumed,
    Trusted,
}

/// A single detection or resolution record stored in `events.jsonl`.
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
    /// Windows process creation FILETIME (100ns ticks since 1601-01-01) for PID-reuse safety.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    /// Base executable name of the accessing process.
    #[serde(default)]
    pub process_name: String,
}

/// Stable deduplication / incident identity key for an event record.
///
/// Uses `(pid, process_start_time, lowercase file_path)` when creation time is known,
/// falling back to `(pid, lowercase file_path)` for legacy log lines.
pub fn event_incident_key(ev: &EventRecord) -> String {
    let norm_path = ev.file_path.replace('/', "\\").to_ascii_lowercase();
    match ev.process_start_time {
        Some(start) => format!("{}:{start}:{norm_path}", ev.pid),
        None => format!("{}:{norm_path}", ev.pid),
    }
}

/// Collapse `events.jsonl` into per-process status, returning the latest event for each
/// process incident whose current state is still `EventAction::Frozen`.
///
/// Any subsequent `Resumed`, `Quarantined`, or `Trusted` event clears the incident.
pub fn unresolved_frozen_incidents(events: &[EventRecord]) -> Vec<EventRecord> {
    let mut latest_by_key: BTreeMap<String, EventRecord> = BTreeMap::new();
    let mut legacy_key_map: BTreeMap<(u32, String), String> = BTreeMap::new();

    for ev in events {
        if ev.pid == 0 || ev.decoy_touched == "whitelist-load-error" {
            continue;
        }
        let norm_path = ev.file_path.replace('/', "\\").to_ascii_lowercase();
        let key = if ev.process_start_time.is_some() {
            let k = event_incident_key(ev);
            legacy_key_map.insert((ev.pid, norm_path), k.clone());
            k
        } else if let Some(existing) = legacy_key_map.get(&(ev.pid, norm_path)) {
            existing.clone()
        } else {
            event_incident_key(ev)
        };
        latest_by_key.insert(key, ev.clone());
    }

    latest_by_key
        .into_values()
        .filter(|ev| ev.action == EventAction::Frozen)
        .collect()
}

/// Check whether `pid` is still alive and belongs to the same executable (and start time if known).
#[cfg(windows)]
pub fn is_process_alive_matching(
    pid: u32,
    expected_path: &str,
    expected_start_time: Option<u64>,
) -> bool {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 || pid == 4 {
        return false;
    }
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };

    let alive = (|| -> bool {
        let mut exit_code = 0u32;
        if unsafe { GetExitCodeProcess(handle, &mut exit_code) }.is_err()
            || exit_code != STILL_ACTIVE.0 as u32
        {
            return false;
        }

        let mut path_buf = vec![0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(path_buf.as_mut_ptr()),
                &mut path_len,
            )
        }
        .is_err()
            || path_len == 0
        {
            return false;
        }
        let actual_path = String::from_utf16_lossy(&path_buf[..path_len as usize])
            .replace('/', "\\")
            .to_ascii_lowercase();
        let expected_norm = expected_path.trim().replace('/', "\\").to_ascii_lowercase();
        if actual_path != expected_norm {
            return false;
        }

        if let Some(expected_start) = expected_start_time {
            if let Some(actual_start) = process_creation_filetime(handle) {
                if actual_start != expected_start {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    })();

    unsafe {
        let _ = CloseHandle(handle);
    }
    alive
}

#[cfg(not(windows))]
pub fn is_process_alive_matching(
    _pid: u32,
    _expected_path: &str,
    _expected_start_time: Option<u64>,
) -> bool {
    false
}

/// Read the Windows process creation FILETIME (100ns intervals since 1601-01-01) for `pid`.
#[cfg(windows)]
pub fn get_process_start_time(pid: u32) -> Option<u64> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    if pid == 0 || pid == 4 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let result = process_creation_filetime(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

#[cfg(not(windows))]
pub fn get_process_start_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(windows)]
fn process_creation_filetime(handle: windows::Win32::Foundation::HANDLE) -> Option<u64> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::GetProcessTimes;

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();

    unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
}

/// Count frozen incidents that are BOTH unresolved in `events.jsonl` AND still alive right now.
pub fn count_live_held_processes(events: &[EventRecord]) -> usize {
    unresolved_frozen_incidents(events)
        .into_iter()
        .filter(|ev| is_process_alive_matching(ev.pid, &ev.file_path, ev.process_start_time))
        .count()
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

/// Convert a UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into local `YYYY-MM-DD HH:MM:SS`.
pub fn format_utc_iso_as_local(utc_iso: &str) -> String {
    let Some(secs) = parse_utc_iso8601(utc_iso) else {
        return utc_iso.to_string();
    };
    format_unix_local(secs, local_utc_offset_secs())
}

/// Format a Unix timestamp shifted by `offset_secs` as `YYYY-MM-DD HH:MM:SS`.
pub fn format_unix_local(unix_secs: u64, offset_secs: i64) -> String {
    let shifted = (unix_secs as i64 + offset_secs).max(0) as u64;
    let days = (shifted / 86_400) as i64;
    let rem = shifted % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// Compute the current local timezone offset from UTC in seconds (rounded to nearest minute).
#[cfg(windows)]
pub fn local_utc_offset_secs() -> i64 {
    use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};

    let local = unsafe { GetLocalTime() };
    let utc = unsafe { GetSystemTime() };
    let local_secs = systemtime_to_unix_approx(&local);
    let utc_secs = systemtime_to_unix_approx(&utc);
    let diff = local_secs - utc_secs;
    // Round to nearest minute to avoid second-boundary skew between the two calls.
    ((diff + if diff >= 0 { 30 } else { -30 }) / 60) * 60
}

#[cfg(not(windows))]
pub fn local_utc_offset_secs() -> i64 {
    0
}

#[cfg(windows)]
fn systemtime_to_unix_approx(st: &windows::Win32::Foundation::SYSTEMTIME) -> i64 {
    let days = days_from_civil(st.wYear as i64, st.wMonth as u32, st.wDay as u32);
    days * 86_400 + (st.wHour as i64) * 3_600 + (st.wMinute as i64) * 60 + (st.wSecond as i64)
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` into Unix seconds.
pub fn parse_utc_iso8601(s: &str) -> Option<u64> {
    let s = s.trim().strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let minute: i64 = tp.next()?.parse().ok()?;
    let second: i64 = tp.next()?.split('.').next()?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    let total = days * 86_400 + hour * 3_600 + minute * 60 + second;
    (total >= 0).then_some(total as u64)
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

/// Howard Hinnant's days-from-civil algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}
