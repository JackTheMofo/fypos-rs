//! Runtime configuration and standard FYPOS filesystem paths.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DATA_DIR: &str = r"C:\ProgramData\FYPOS";
pub const CONFIG_PATH: &str = r"C:\ProgramData\FYPOS\config.toml";
pub const EVENTS_LOG_PATH: &str = r"C:\ProgramData\FYPOS\events.jsonl";
pub const QUARANTINE_DIR: &str = r"C:\ProgramData\FYPOS\quarantine";
pub const DECOY_MANIFEST_PATH: &str = r"C:\ProgramData\FYPOS\decoys_manifest.json";

pub const DEFAULT_DECOYS_SPEC_PATH: &str = "specs/decoys.toml";
pub const DEFAULT_WHITELIST_SPEC_PATH: &str = "specs/whitelist.toml";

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
    /// Optional manual path overrides configured in the UI (`decoy_id -> root_or_file_path`).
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
