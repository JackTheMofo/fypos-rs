//! Declarative spec loaders for `specs/decoys.toml` and `specs/whitelist.toml`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Parsed contents of `specs/decoys.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecoySpec {
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    #[serde(default)]
    pub decoys: Vec<DecoyEntry>,
}

/// A single `[[decoys]]` entry in `specs/decoys.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyEntry {
    pub id: String,
    pub category: String,
    pub kind: String,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub hideable: bool,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub files: Vec<DecoyFile>,
}

/// A single file definition inside a decoy entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyFile {
    pub role: String,
    #[serde(default)]
    pub audit: bool,
    #[serde(default)]
    pub text: bool,
    pub path: String,
}

impl DecoySpec {
    /// Load and parse a decoy specification file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read decoy spec {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse decoy spec {}", path.display()))
    }
}

/// Parsed contents of `specs/whitelist.toml`.
///
/// Safety rule: NEVER call `NtSuspendProcess` on any process matched by this spec.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhitelistSpec {
    #[serde(default)]
    pub kernel_processes: NameList,
    #[serde(default)]
    pub protected_processes: ProtectedProcesses,
    #[serde(default)]
    pub builtin_ignore: BuiltinIgnore,
    #[serde(default)]
    pub known_readers: Vec<KnownReader>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NameList {
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectedProcesses {
    #[serde(default)]
    pub system32: Vec<String>,
    #[serde(default)]
    pub windows_dir: Vec<String>,
    #[serde(default)]
    pub defender_dirs: Vec<String>,
    #[serde(default)]
    pub defender_roots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BuiltinIgnore {
    #[serde(default)]
    pub signer_substring: String,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownReader {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub exes: Vec<String>,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub user_dirs: Vec<String>,
}

impl WhitelistSpec {
    /// Load and parse a whitelist specification file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read whitelist spec {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse whitelist spec {}", path.display()))
    }

    /// Conservative name check used before any freeze/suspend action.
    ///
    /// Full verification must also validate expected directory and code signature.
    pub fn is_protected_name(&self, process_name: &str) -> bool {
        let lower = process_name.to_ascii_lowercase();
        let matches = |list: &[String]| list.iter().any(|n| n.eq_ignore_ascii_case(&lower));

        matches(&self.kernel_processes.names)
            || matches(&self.protected_processes.system32)
            || matches(&self.protected_processes.windows_dir)
            || matches(&self.protected_processes.defender_dirs)
    }
}
