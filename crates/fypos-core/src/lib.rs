//! Shared core library for FYPOS (config, decoy specs, event logging, signatures, startup).

pub mod config;
pub mod decoys;
pub mod log_store;
pub mod signature;
pub mod startup;

pub use config::{
    check_allowed_program, classify_protection_state, normalize_exe_path, resolve_spec_path,
    AllowCheck, AllowedProgram, Config, DaemonStatus, ProtectionState, CONFIG_PATH,
    DAEMON_HEARTBEAT_STALE_SECS, DAEMON_STATUS_PATH, DATA_DIR, DECOY_MANIFEST_PATH,
    DEFAULT_DECOYS_SPEC_PATH, DEFAULT_WHITELIST_SPEC_PATH, EVENTS_LOG_PATH, QUARANTINE_DIR,
};
pub use decoys::{
    lookup_steam_path, DecoyEntry, DecoyFile, DecoyManager, DecoyManifest, DecoyRegistryEntry,
    DecoySpec, DetectedDecoy, PathContext, PlantFileOutcome, PlantReport, PlantedFile,
    RemoveOutcome, RemoveReport, VerifyOutcome, VerifyReport, WhitelistSpec,
};
pub use log_store::{
    count_live_held_processes, event_incident_key, format_unix_local, format_utc_iso_as_local,
    get_process_start_time, is_process_alive_matching, local_utc_offset_secs, now_local_display,
    now_utc_iso8601, parse_utc_iso8601, sha256_file, sha256_hex, unresolved_frozen_incidents,
    EventAction, EventRecord, LogStore,
};
pub use signature::{verify_authenticode, SignatureInfo};
pub use startup::{
    assess_suspicious_entry, diff_baselines, extract_executable_path, list_startup_backups,
    restore_startup_backup, save_startup_backup, scan_system_startup, StartupBackup,
    StartupBaseline, StartupDiff, StartupEntry, StartupMode, StartupSource, SuspiciousEntry,
    STARTUP_BACKUP_DIR, STARTUP_BASELINE_PATH, STARTUP_DIFF_PATH,
};
