//! Daemon startup mode and persistence/autostart baseline scanner.
//!
//! Captures snapshots of:
//! - Registry `Run` / `RunOnce` keys (`HKCU` and `HKLM`)
//! - User and `ProgramData` Startup folders
//! - Scheduled Tasks under `C:\Windows\System32\Tasks`
//!
//! Diffs current state against a saved baseline and flags suspicious new/modified entries.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::decoys::PathContext;
use crate::log_store::{now_utc_iso8601, sha256_file};
use crate::signature::verify_authenticode;

pub const STARTUP_BASELINE_PATH: &str = r"C:\ProgramData\FYPOS\startup_baseline.json";
pub const STARTUP_DIFF_PATH: &str = r"C:\ProgramData\FYPOS\startup_diff.json";
pub const STARTUP_BACKUP_DIR: &str = r"C:\ProgramData\FYPOS\startup_backups";

/// Restorable backup saved before disabling or removing a startup entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupBackup {
    pub id: String,
    pub backed_up_at: String,
    pub entry: StartupEntry,
    /// Copied file path inside `startup_backups\` for Startup Folder entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_file: Option<String>,
}

/// Save a restorable backup for `entry` under `backup_dir`.
///
/// For Startup Folder items, the file itself is copied into `backup_dir` before removal.
pub fn save_startup_backup(entry: &StartupEntry, backup_dir: &Path) -> Result<StartupBackup> {
    fs::create_dir_all(backup_dir)
        .with_context(|| format!("failed to create backup dir {}", backup_dir.display()))?;

    let safe_name: String = entry
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ts_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let id = format!("{ts_unix}_{safe_name}");

    let backup_file = match entry.source {
        StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
            let src = Path::new(&entry.command);
            if src.exists() && src.is_file() {
                let dst = backup_dir.join(format!("{id}.bak"));
                fs::copy(src, &dst).with_context(|| {
                    format!(
                        "failed to back up startup file {} to {}",
                        src.display(),
                        dst.display()
                    )
                })?;
                Some(dst.to_string_lossy().to_string())
            } else {
                None
            }
        }
        _ => None,
    };

    let backup = StartupBackup {
        id: id.clone(),
        backed_up_at: now_utc_iso8601(),
        entry: entry.clone(),
        backup_file,
    };
    let meta_path = backup_dir.join(format!("{id}.json"));
    write_json_pretty(&meta_path, &backup, "startup backup")?;
    Ok(backup)
}

/// Load all saved startup backups from `backup_dir` (newest first).
pub fn list_startup_backups(backup_dir: &Path) -> Vec<StartupBackup> {
    let Ok(read_dir) = fs::read_dir(backup_dir) else {
        return Vec::new();
    };
    let mut backups = Vec::new();
    for item in read_dir.flatten() {
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(b) = serde_json::from_str::<StartupBackup>(&raw) {
                backups.push(b);
            }
        }
    }
    backups.sort_by(|a, b| b.backed_up_at.cmp(&a.backed_up_at));
    backups
}

/// Restore a backed-up startup entry (Registry Run/RunOnce, Startup folder file, or Task).
pub fn restore_startup_backup(backup: &StartupBackup, backup_dir: &Path) -> Result<()> {
    let entry = &backup.entry;
    match entry.source {
        StartupSource::RegistryHkcuRun => restore_reg_value(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::RegistryHkcuRunOnce => restore_reg_value(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::RegistryHklmRun => restore_reg_value(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::RegistryHklmRunOnce => restore_reg_value(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
            let Some(bak_path_str) = &backup.backup_file else {
                anyhow::bail!("no backup file recorded for '{}'", entry.name);
            };
            let bak_path = Path::new(bak_path_str);
            let dst = Path::new(&entry.command);
            if dst.exists() {
                anyhow::bail!("destination already exists: {}", dst.display());
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(bak_path, dst).with_context(|| {
                format!(
                    "failed to restore {} to {}",
                    bak_path.display(),
                    dst.display()
                )
            })?;
            let _ = fs::remove_file(bak_path);
        }
        StartupSource::ScheduledTask => {
            let status = std::process::Command::new("schtasks")
                .args(["/Change", "/TN", &entry.name, "/ENABLE"])
                .status()
                .context("failed to run schtasks /ENABLE")?;
            if !status.success() {
                anyhow::bail!("schtasks /ENABLE exited with {status} (elevation may be required)");
            }
        }
    }

    let meta_path = backup_dir.join(format!("{}.json", backup.id));
    let _ = fs::remove_file(meta_path);
    Ok(())
}

fn restore_reg_value(key: &str, name: &str, command: &str) -> Result<()> {
    let status = std::process::Command::new("reg")
        .args(["add", key, "/v", name, "/t", "REG_SZ", "/d", command, "/f"])
        .status()
        .context("failed to run reg.exe add")?;
    if !status.success() {
        anyhow::bail!("reg.exe add exited with {status} (elevation may be required)");
    }
    Ok(())
}

/// How `fypos-daemon` is configured to launch automatically on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupMode {
    Disabled,
    #[default]
    WindowsService,
    ScheduledTask,
}

impl StartupMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::WindowsService => "Windows Service",
            Self::ScheduledTask => "Scheduled Task",
        }
    }
}

/// Source location where a startup persistence entry was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    RegistryHkcuRun,
    RegistryHkcuRunOnce,
    RegistryHklmRun,
    RegistryHklmRunOnce,
    StartupFolderUser,
    StartupFolderProgramData,
    ScheduledTask,
}

impl StartupSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::RegistryHkcuRun => "HKCU\\...\\Run",
            Self::RegistryHkcuRunOnce => "HKCU\\...\\RunOnce",
            Self::RegistryHklmRun => "HKLM\\...\\Run",
            Self::RegistryHklmRunOnce => "HKLM\\...\\RunOnce",
            Self::StartupFolderUser => "User Startup Folder",
            Self::StartupFolderProgramData => "ProgramData Startup Folder",
            Self::ScheduledTask => "Scheduled Task",
        }
    }
}

/// A single captured autostart entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub source: StartupSource,
    pub name: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

impl StartupEntry {
    /// Stable identity key used when diffing baselines.
    pub fn key(&self) -> (StartupSource, String) {
        (self.source, self.name.to_ascii_lowercase())
    }
}

/// Baseline snapshot persisted to `C:\ProgramData\FYPOS\startup_baseline.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupBaseline {
    pub captured_at: String,
    pub entries: Vec<StartupEntry>,
}

impl StartupBaseline {
    pub fn load_default() -> Result<Self> {
        Self::load(STARTUP_BASELINE_PATH)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save(STARTUP_BASELINE_PATH)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read startup baseline {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse startup baseline {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        write_json_pretty(path.as_ref(), self, "startup baseline")
    }
}

/// A newly added or modified startup entry flagged as suspicious with reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspiciousEntry {
    pub entry: StartupEntry,
    pub reasons: Vec<String>,
}

/// Diff between a saved baseline and a fresh scan, persisted to `startup_diff.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupDiff {
    pub scanned_at: String,
    pub baseline_captured_at: String,
    pub added: Vec<StartupEntry>,
    pub removed: Vec<StartupEntry>,
    pub modified: Vec<(StartupEntry, StartupEntry)>,
    pub suspicious: Vec<SuspiciousEntry>,
}

impl StartupDiff {
    pub fn load_default() -> Result<Self> {
        Self::load(STARTUP_DIFF_PATH)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save(STARTUP_DIFF_PATH)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read startup diff {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse startup diff {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        write_json_pretty(path.as_ref(), self, "startup diff")
    }
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create dir for {label}: {}", parent.display())
            })?;
        }
    }
    let raw = serde_json::to_string_pretty(value)
        .with_context(|| format!("failed to serialize {label}"))?;
    fs::write(path, raw).with_context(|| format!("failed to write {label}: {}", path.display()))
}

// ---------------------------------------------------------------------------
// Diffing and suspicious-entry heuristics (pure & unit-testable)
// ---------------------------------------------------------------------------

/// Compare `current` against `baseline` and flag suspicious added/modified entries.
pub fn diff_baselines(
    baseline: &StartupBaseline,
    current: &StartupBaseline,
    ctx: &PathContext,
) -> StartupDiff {
    let base_map: BTreeMap<(StartupSource, String), &StartupEntry> =
        baseline.entries.iter().map(|e| (e.key(), e)).collect();
    let curr_map: BTreeMap<(StartupSource, String), &StartupEntry> =
        current.entries.iter().map(|e| (e.key(), e)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut suspicious = Vec::new();

    for (key, entry) in &curr_map {
        match base_map.get(key) {
            None => {
                let reasons = assess_suspicious_entry(entry, ctx);
                if !reasons.is_empty() {
                    suspicious.push(SuspiciousEntry {
                        entry: (*entry).clone(),
                        reasons,
                    });
                }
                added.push((*entry).clone());
            }
            Some(old) => {
                if old.command != entry.command || old.sha256 != entry.sha256 {
                    let reasons = assess_suspicious_entry(entry, ctx);
                    if !reasons.is_empty() {
                        suspicious.push(SuspiciousEntry {
                            entry: (*entry).clone(),
                            reasons,
                        });
                    }
                    modified.push(((*old).clone(), (*entry).clone()));
                }
            }
        }
    }

    for (key, entry) in &base_map {
        if !curr_map.contains_key(key) {
            removed.push((*entry).clone());
        }
    }

    StartupDiff {
        scanned_at: current.captured_at.clone(),
        baseline_captured_at: baseline.captured_at.clone(),
        added,
        removed,
        modified,
        suspicious,
    }
}

/// Evaluate heuristics on a startup entry and return all matching suspicion reasons.
pub fn assess_suspicious_entry(entry: &StartupEntry, ctx: &PathContext) -> Vec<String> {
    let mut reasons = Vec::new();
    let expanded_cmd = ctx.expand_env(&entry.command);
    let cmd_args_lower = expanded_cmd.to_ascii_lowercase();
    let cmd_lower = cmd_args_lower.replace('/', "\\");
    let exe_expanded = entry
        .executable_path
        .as_deref()
        .map(|p| ctx.expand_env(p))
        .or_else(|| extract_executable_path(&expanded_cmd));
    let exe_lower = exe_expanded
        .as_deref()
        .map(|p| p.replace('/', "\\").to_ascii_lowercase())
        .unwrap_or_default();

    // 1. Suspicious target paths (%TEMP%, %TMP%, %APPDATA%, %LOCALAPPDATA%\Temp, \Downloads\).
    let mut bad_roots: Vec<(&str, String)> = Vec::new();
    for (label, var) in [
        ("%TEMP%", "TEMP"),
        ("%TMP%", "TMP"),
        ("%APPDATA%", "APPDATA"),
    ] {
        if let Some(val) = ctx.get_var(var) {
            bad_roots.push((
                label,
                ensure_trailing_slash(&val.replace('/', "\\").to_ascii_lowercase()),
            ));
        }
    }
    if let Some(local) = ctx.get_var("LOCALAPPDATA") {
        let local_temp = format!(
            "{}temp\\",
            ensure_trailing_slash(&local.replace('/', "\\").to_ascii_lowercase())
        );
        bad_roots.push(("%LOCALAPPDATA%\\Temp", local_temp));
    }

    for (label, root) in &bad_roots {
        if exe_lower.starts_with(root) || cmd_lower.contains(root) {
            reasons.push(format!("runs from suspicious location ({label})"));
        }
    }
    if exe_lower.contains("\\downloads\\") || cmd_lower.contains("\\downloads\\") {
        reasons.push("runs from Downloads folder".to_string());
    }

    // 2. Script interpreters / encoded execution / LOLBins.
    let exe_base = exe_lower.rsplit('\\').next().unwrap_or(&exe_lower);
    let is_powershell_encoded = (exe_base == "powershell.exe"
        || exe_base == "pwsh.exe"
        || cmd_args_lower.contains("powershell.exe")
        || cmd_args_lower.contains("powershell ")
        || cmd_args_lower.contains("pwsh.exe"))
        && (cmd_args_lower.contains(" -enc")
            || cmd_args_lower.contains(" -encodedcommand")
            || cmd_args_lower.contains(" -e "));
    if is_powershell_encoded {
        reasons.push("invokes encoded PowerShell command".to_string());
    }

    if (exe_base == "cmd.exe" || cmd_args_lower.contains("cmd.exe"))
        && (cmd_args_lower.contains(" /c ") || cmd_args_lower.ends_with(" /c"))
    {
        reasons.push("invokes cmd.exe /c".to_string());
    }

    for interp in ["wscript.exe", "cscript.exe", "mshta.exe"] {
        if exe_base == interp || cmd_lower.contains(interp) {
            reasons.push(format!("invokes script interpreter ({interp})"));
        }
    }

    // 3. Missing or invalid Authenticode signature.
    match entry.signature_valid {
        Some(false) => {
            reasons.push("lacks a valid Authenticode signature".to_string());
        }
        None if exe_expanded.is_some() => {
            reasons.push("Authenticode signature could not be verified".to_string());
        }
        _ => {}
    }

    reasons
}

fn ensure_trailing_slash(s: &str) -> String {
    if s.ends_with('\\') {
        s.to_string()
    } else {
        format!("{s}\\")
    }
}

/// Extract the leading executable or script path from a Windows command line.
pub fn extract_executable_path(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            let candidate = after_quote[..end].trim();
            if !candidate.is_empty() {
                return Some(candidate.to_string());
            }
        }
    }

    // Match common executable/script extensions even when unquoted paths contain spaces.
    let lower = trimmed.to_ascii_lowercase();
    for ext in [
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr",
    ] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            let boundary_ok = end == trimmed.len()
                || trimmed[end..].starts_with(char::is_whitespace)
                || trimmed[end..].starts_with('"');
            if boundary_ok {
                return Some(trimmed[..end].trim().to_string());
            }
        }
    }

    trimmed
        .split_whitespace()
        .next()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// Live Windows startup scanning
// ---------------------------------------------------------------------------

/// Scan Registry Run/RunOnce, Startup folders, and Scheduled Tasks into a `StartupBaseline`.
pub fn scan_system_startup(ctx: &PathContext) -> StartupBaseline {
    let mut entries = Vec::new();

    #[cfg(windows)]
    scan_registry_run_keys(ctx, &mut entries);

    // User & ProgramData Startup folders.
    if let Some(appdata) = ctx.get_var("APPDATA") {
        let user_dir =
            PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        scan_startup_folder(
            &user_dir,
            StartupSource::StartupFolderUser,
            ctx,
            &mut entries,
        );
    }
    if let Some(program_data) = ctx.get_var("ProgramData") {
        let common_dir =
            PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        scan_startup_folder(
            &common_dir,
            StartupSource::StartupFolderProgramData,
            ctx,
            &mut entries,
        );
    }

    // Scheduled Tasks XML definitions under C:\Windows\System32\Tasks.
    let sysroot = ctx.get_var("SystemRoot").unwrap_or(r"C:\Windows");
    let tasks_dir = PathBuf::from(sysroot).join(r"System32\Tasks");
    scan_scheduled_tasks_dir(&tasks_dir, &tasks_dir, ctx, &mut entries);

    StartupBaseline {
        captured_at: now_utc_iso8601(),
        entries,
    }
}

fn build_entry(
    source: StartupSource,
    name: String,
    command: String,
    ctx: &PathContext,
) -> StartupEntry {
    let expanded_cmd = ctx.expand_env(&command);
    let executable_path = extract_executable_path(&expanded_cmd);
    let (sha256, signature_valid, signer) = if let Some(ref exe) = executable_path {
        let p = Path::new(exe);
        if p.exists() && p.is_file() {
            let hash = sha256_file(p).ok();
            let sig = verify_authenticode(p);
            (hash, Some(sig.is_valid), sig.signer)
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    StartupEntry {
        source,
        name,
        command,
        executable_path,
        sha256,
        signature_valid,
        signer,
    }
}

fn scan_startup_folder(
    dir: &Path,
    source: StartupSource,
    ctx: &PathContext,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let command = path.to_string_lossy().to_string();
        out.push(build_entry(source, name, command, ctx));
    }
}

fn scan_scheduled_tasks_dir(
    root: &Path,
    dir: &Path,
    ctx: &PathContext,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_scheduled_tasks_dir(root, &path, ctx, out);
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let Ok(xml) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(cmd) = extract_xml_tag(&xml, "Command") else {
            continue;
        };
        let args = extract_xml_tag(&xml, "Arguments").unwrap_or_default();
        let full_cmd = if args.trim().is_empty() {
            cmd
        } else {
            format!("{cmd} {args}")
        };
        let rel_name = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        out.push(build_entry(
            StartupSource::ScheduledTask,
            rel_name,
            full_cmd,
            ctx,
        ));
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.replace("&amp;", "&").replace("&quot;", "\""))
    }
}

#[cfg(windows)]
fn scan_registry_run_keys(ctx: &PathContext, out: &mut Vec<StartupEntry>) {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let targets = [
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            StartupSource::RegistryHkcuRun,
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            StartupSource::RegistryHkcuRunOnce,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            StartupSource::RegistryHklmRun,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            StartupSource::RegistryHklmRunOnce,
        ),
    ];

    for (root, subkey, source) in targets {
        let wide_key: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR::from_raw(wide_key.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        } != ERROR_SUCCESS
        {
            continue;
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut data_buf = vec![0u8; 4096];
            let mut data_len = data_buf.len() as u32;
            let mut value_type = 0u32;

            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut value_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            index += 1;

            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                continue;
            }
            if value_type != REG_SZ.0 && value_type != REG_EXPAND_SZ.0 {
                continue;
            }

            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16_data: Vec<u16> = data_buf[..data_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let end = u16_data
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_data.len());
            let command = String::from_utf16_lossy(&u16_data[..end]);

            out.push(build_entry(source, name, command, ctx));
        }

        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
}
