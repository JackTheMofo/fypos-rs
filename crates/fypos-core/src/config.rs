//! Runtime configuration and standard FYPOS filesystem paths.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DATA_DIR: &str = r"C:\ProgramData\FYPOS";
pub const CONFIG_PATH: &str = r"C:\ProgramData\FYPOS\config.toml";
pub const EVENTS_LOG_PATH: &str = r"C:\ProgramData\FYPOS\events.jsonl";
pub const QUARANTINE_DIR: &str = r"C:\ProgramData\FYPOS\quarantine";
pub const DECOY_MANIFEST_PATH: &str = r"C:\ProgramData\FYPOS\decoys_manifest.json";
pub const DAEMON_STATUS_PATH: &str = r"C:\ProgramData\FYPOS\daemon_status.json";

/// Maximum age (seconds) before a daemon heartbeat is considered stale / not running.
pub const DAEMON_HEARTBEAT_STALE_SECS: u64 = 12;

/// Live runtime status written periodically by `fypos-daemon` to `daemon_status.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub updated_at_unix: u64,
    pub updated_at: String,
    pub monitoring_enabled: bool,
    pub etw_running: bool,
    pub armed_decoys: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonStatus {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read daemon status from {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse daemon status at {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create status dir {}", parent.display()))?;
            }
        }
        let raw =
            serde_json::to_string_pretty(self).context("failed to serialize daemon status")?;
        // Atomic temp-file write prevents the UI from reading half-written JSON.
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp status file {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write status file {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }
}

/// Real protection state displayed in the UI header and Settings tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionState {
    Protected,
    NotRunning,
    Off,
    NoDecoysArmed,
    Error(String),
}

impl ProtectionState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Protected => "Protected",
            Self::NotRunning => "Not running",
            Self::Off => "Off",
            Self::NoDecoysArmed => "No decoys armed",
            Self::Error(_) => "Error",
        }
    }
}

/// Classify the true protection state from config, heartbeat status, and armed count.
pub fn classify_protection_state(
    config_monitoring: bool,
    status: Option<&DaemonStatus>,
    now_unix: u64,
    armed_manifest_count: usize,
) -> ProtectionState {
    if !config_monitoring {
        return ProtectionState::Off;
    }

    let Some(st) = status else {
        return ProtectionState::NotRunning;
    };

    if now_unix.saturating_sub(st.updated_at_unix) > DAEMON_HEARTBEAT_STALE_SECS {
        return ProtectionState::NotRunning;
    }

    if let Some(err) = st.error.as_deref().filter(|s| !s.trim().is_empty()) {
        return ProtectionState::Error(err.to_string());
    }

    if !st.monitoring_enabled {
        return ProtectionState::Off;
    }

    if !st.etw_running {
        return ProtectionState::Error("ETW monitor is not running".to_string());
    }

    if st.armed_decoys == 0 && armed_manifest_count == 0 {
        return ProtectionState::NoDecoysArmed;
    }

    ProtectionState::Protected
}

pub const DEFAULT_DECOYS_SPEC_PATH: &str = "specs/decoys.toml";
pub const DEFAULT_WHITELIST_SPEC_PATH: &str = "specs/whitelist.toml";

/// Resolve a declarative spec file (`decoys.toml` or `whitelist.toml`).
///
/// Search order:
/// 1. `<exe_dir>\specs\<filename>` (works under SCM / Task Scheduler regardless of CWD).
/// 2. `specs\<filename>` relative to the current working directory (dev runs).
pub fn resolve_spec_path(filename: &str) -> Result<PathBuf> {
    let mut searched = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside_exe = dir.join("specs").join(filename);
            if beside_exe.exists() {
                return Ok(beside_exe);
            }
            searched.push(beside_exe.display().to_string());
        }
    }

    let cwd_rel = PathBuf::from("specs").join(filename);
    if cwd_rel.exists() {
        return Ok(cwd_rel);
    }
    searched.push(cwd_rel.display().to_string());

    anyhow::bail!(
        "spec file '{filename}' not found (searched: {})",
        searched.join(", ")
    )
}

/// Top-level FYPOS configuration persisted to `C:\ProgramData\FYPOS\config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Whether active ETW monitoring is enabled.
    pub monitoring_enabled: bool,
    /// Whether suspicious non-whitelisted processes should be frozen via `NtSuspendProcess`.
    pub freeze_on_hit: bool,
    /// Whether desktop notifications are shown on detection events.
    pub notifications_enabled: bool,
    /// Whether automatic updates are checked.
    pub auto_update_enabled: bool,
    /// Enabled decoy IDs from `specs/decoys.toml`. Empty means use spec defaults.
    pub enabled_decoys: Vec<String>,
    /// Executable paths explicitly trusted by the user from the History tab.
    #[serde(default)]
    pub trusted_paths: Vec<String>,
    /// Optional manual path overrides configured in the UI (`decoy_id -> root_or_file_path`).
    /// Must remain after scalar/array fields for TOML serialization compatibility.
    #[serde(default)]
    pub custom_decoy_paths: BTreeMap<String, String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            monitoring_enabled: true,
            freeze_on_hit: true,
            notifications_enabled: true,
            auto_update_enabled: false,
            enabled_decoys: Vec::new(),
            custom_decoy_paths: BTreeMap::new(),
            trusted_paths: Vec::new(),
        }
    }
}

impl Config {
    /// Ensure `C:\ProgramData\FYPOS\` and its `quarantine\` subdirectory exist.
    pub fn ensure_data_dirs() -> Result<()> {
        fs::create_dir_all(DATA_DIR)
            .with_context(|| format!("failed to create data dir {DATA_DIR}"))?;
        fs::create_dir_all(QUARANTINE_DIR)
            .with_context(|| format!("failed to create quarantine dir {QUARANTINE_DIR}"))
    }

    /// Load configuration from the default `C:\ProgramData\FYPOS\config.toml` path.
    pub fn load_default() -> Result<Self> {
        Self::load(CONFIG_PATH)
    }

    /// Save configuration to the default `C:\ProgramData\FYPOS\config.toml` path.
    pub fn save_default(&self) -> Result<()> {
        self.save(CONFIG_PATH)
    }

    /// Load configuration from disk, returning defaults if the file does not exist yet.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse config at {}", path.display()))
    }

    /// Persist configuration to disk, creating parent directories if needed.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create config dir {}", parent.display()))?;
            }
        }
        let raw = toml::to_string_pretty(self).context("failed to serialize config to TOML")?;
        fs::write(path, raw)
            .with_context(|| format!("failed to write config to {}", path.display()))
    }
}
