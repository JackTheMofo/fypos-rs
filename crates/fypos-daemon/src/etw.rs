//! ETW file monitoring powered by `ferrisetw` (`Microsoft-Windows-Kernel-File`).
//!
//! Monitors file create/open/read events matching active decoy paths loaded via `fypos-core`
//! and forwards hits to [`crate::responder::Responder`].

use anyhow::{anyhow, Result};
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use fypos_core::DecoyManifest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use crate::responder::{resolve_process_info, Responder};

/// `Microsoft-Windows-Kernel-File` provider GUID.
const KERNEL_FILE_PROVIDER_GUID: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
/// Keywords: KERNEL_FILE_KEYWORD_FILENAME (0x10) | CREATE (0x80) | READ (0x100) | CREATE_NEW_FILE (0x1000).
const KERNEL_FILE_KEYWORDS: u64 = 0x10 | 0x80 | 0x100 | 0x1000;

/// Event IDs emitted by `Microsoft-Windows-Kernel-File`.
const EVENT_ID_NAME_CREATE: u16 = 10;
const EVENT_ID_CREATE: u16 = 12;
const EVENT_ID_CLOSE: u16 = 14;
const EVENT_ID_READ: u16 = 15;
const EVENT_ID_CREATE_NEW_FILE: u16 = 30;

const MAX_TRACKED_FILE_OBJECTS: usize = 4096;
const TRACE_SESSION_NAME: &str = "FYPOS-FileMonitor";

/// Lookup table mapping lowercase normalized decoy paths to their decoy ID.
#[derive(Debug, Clone, Default)]
pub struct DecoyPathIndex {
    entries: HashMap<String, String>,
}

impl DecoyPathIndex {
    /// Build an index from all files recorded in `DecoyManifest`.
    pub fn from_manifest(manifest: &DecoyManifest) -> Self {
        let mut entries = HashMap::with_capacity(manifest.files.len());
        for planted in manifest.files.values() {
            entries.insert(normalize_path_key(&planted.path), planted.decoy_id.clone());
        }
        Self { entries }
    }

    /// Add an explicit decoy path (used by `--test-fire` and unit tests).
    pub fn insert(&mut self, path: impl AsRef<str>, decoy_id: impl Into<String>) {
        self.entries
            .insert(normalize_path_key(path.as_ref()), decoy_id.into());
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return the decoy ID if `path` matches a tracked decoy file.
    pub fn match_path(&self, path: &str) -> Option<&str> {
        let key = normalize_path_key(path);
        self.entries.get(&key).map(String::as_str)
    }
}

fn normalize_path_key(path: &str) -> String {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    trimmed.replace('/', "\\").to_ascii_lowercase()
}

/// Maps NT device paths (e.g. `\Device\HarddiskVolume3\...`) to Win32 drive paths (`C:\...`).
#[derive(Debug, Clone, Default)]
pub struct DevicePathMap {
    prefixes: Vec<(String, String)>,
}

impl DevicePathMap {
    #[cfg(windows)]
    pub fn from_system() -> Self {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

        let mut prefixes = Vec::new();
        let drives = unsafe { GetLogicalDrives() };
        let mut buf = vec![0u16; 512];

        for bit in 0..26u32 {
            if (drives & (1 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let dos_name: Vec<u16> = format!("{letter}:\0").encode_utf16().collect();
            let len =
                unsafe { QueryDosDeviceW(PCWSTR::from_raw(dos_name.as_ptr()), Some(&mut buf)) };
            if len == 0 {
                continue;
            }
            let raw = String::from_utf16_lossy(&buf[..len as usize]);
            if let Some(device) = raw.split('\0').next().filter(|s| !s.is_empty()) {
                prefixes.push((device.to_ascii_lowercase(), format!("{letter}:")));
            }
        }
        // Match longest device prefix first.
        prefixes.sort_by_key(|(d, _)| std::cmp::Reverse(d.len()));
        Self { prefixes }
    }

    #[cfg(not(windows))]
    pub fn from_system() -> Self {
        Self::default()
    }

    /// Convert an NT device path to a Win32 drive path if a matching volume prefix exists.
    pub fn to_dos_path(&self, raw: &str) -> String {
        let lower = raw.to_ascii_lowercase();
        for (device, drive) in &self.prefixes {
            if lower.starts_with(device) {
                let tail = &raw[device.len()..];
                if tail.is_empty() || tail.starts_with('\\') {
                    return format!("{drive}{tail}");
                }
            }
        }
        raw.to_string()
    }
}

/// Active `ferrisetw` file-access monitor. Dropping stops the trace session.
pub struct EtwMonitor {
    trace: UserTrace,
}

impl EtwMonitor {
    /// Start a live `Microsoft-Windows-Kernel-File` ETW session (requires elevation).
    ///
    /// Reads `index` through an `Arc<RwLock<DecoyPathIndex>>` so manifest updates take
    /// effect immediately while the monitor is running.
    pub fn start(index: Arc<RwLock<DecoyPathIndex>>, responder: Arc<Responder>) -> Result<Self> {
        let device_map = Arc::new(DevicePathMap::from_system());
        let file_objects: Arc<Mutex<HashMap<u64, String>>> = Arc::new(Mutex::new(HashMap::new()));

        let provider = Provider::by_guid(KERNEL_FILE_PROVIDER_GUID)
            .any(KERNEL_FILE_KEYWORDS)
            .level(4)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                handle_etw_event(
                    record,
                    locator,
                    &index,
                    &device_map,
                    &file_objects,
                    &responder,
                );
            })
            .build();

        let trace = UserTrace::new()
            .named(TRACE_SESSION_NAME.to_string())
            .enable(provider)
            .start_and_process()
            .map_err(|e| anyhow!("failed to start ETW session '{TRACE_SESSION_NAME}': {e:?}"))?;

        tracing::info!(
            session = TRACE_SESSION_NAME,
            "ETW Microsoft-Windows-Kernel-File monitor started"
        );
        Ok(Self { trace })
    }

    /// Explicitly stop the running ETW trace session.
    pub fn stop(self) -> Result<()> {
        self.trace
            .stop()
            .map_err(|e| anyhow!("failed to stop ETW session '{TRACE_SESSION_NAME}': {e:?}"))
    }
}

fn handle_etw_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    index: &RwLock<DecoyPathIndex>,
    device_map: &DevicePathMap,
    file_objects: &Mutex<HashMap<u64, String>>,
    responder: &Responder,
) {
    let event_id = record.event_id();
    let is_name_event = matches!(
        event_id,
        EVENT_ID_NAME_CREATE | EVENT_ID_CREATE | EVENT_ID_CREATE_NEW_FILE
    );
    let is_read = event_id == EVENT_ID_READ;
    let is_close = event_id == EVENT_ID_CLOSE;
    if !is_name_event && !is_read && !is_close {
        return;
    }

    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);

    if is_close {
        if let Ok(file_obj) = parser.try_parse::<u64>("FileObject") {
            if let Ok(mut map) = file_objects.lock() {
                map.remove(&file_obj);
            }
        }
        return;
    }

    let dos_path = if is_name_event {
        let Ok(raw_name) = parser.try_parse::<String>("FileName") else {
            return;
        };
        let converted = device_map.to_dos_path(&raw_name);
        // Only cache decoy-matching FileObjects to keep memory overhead near zero.
        let is_decoy = index
            .read()
            .map(|idx| idx.match_path(&converted).is_some())
            .unwrap_or(false);
        if is_decoy {
            if let Ok(file_obj) = parser.try_parse::<u64>("FileObject") {
                if let Ok(mut map) = file_objects.lock() {
                    if map.len() >= MAX_TRACKED_FILE_OBJECTS {
                        map.clear();
                    }
                    map.insert(file_obj, converted.clone());
                }
            }
        }
        converted
    } else {
        let Ok(file_obj) = parser.try_parse::<u64>("FileObject") else {
            return;
        };
        let Ok(map) = file_objects.lock() else {
            return;
        };
        let Some(cached) = map.get(&file_obj) else {
            return;
        };
        cached.clone()
    };

    let decoy_id = {
        let Ok(idx) = index.read() else {
            return;
        };
        let Some(id) = idx.match_path(&dos_path) else {
            return;
        };
        id.to_string()
    };

    let pid = record.process_id();
    let info = resolve_process_info(pid);
    if let Err(err) = responder.handle_decoy_hit(&info, &decoy_id) {
        tracing::error!(pid, decoy = %decoy_id, %err, "failed to handle decoy hit");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_path_index_matches_case_insensitive_and_extended_paths() {
        let mut idx = DecoyPathIndex::default();
        idx.insert(
            r"C:\Users\Alice\Documents\passwords.txt",
            "documents-passwords",
        );
        assert_eq!(
            idx.match_path(r"\\?\c:/users/alice/documents/PASSWORDS.TXT"),
            Some("documents-passwords")
        );
        assert_eq!(idx.match_path(r"C:\Users\Alice\Documents\notes.txt"), None);
    }

    #[test]
    fn device_path_map_converts_nt_volume_prefix() {
        let map = DevicePathMap {
            prefixes: vec![
                (r"\device\harddiskvolume10".to_string(), "D:".to_string()),
                (r"\device\harddiskvolume1".to_string(), "C:".to_string()),
            ],
        };
        assert_eq!(
            map.to_dos_path(r"\Device\HarddiskVolume10\Games\file.dat"),
            r"D:\Games\file.dat"
        );
        assert_eq!(
            map.to_dos_path(r"\Device\HarddiskVolume1\Users\Alice\passwords.txt"),
            r"C:\Users\Alice\passwords.txt"
        );
    }
}
