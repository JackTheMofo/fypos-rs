//! Shared core library for FYPOS (config, decoy specs, event logging, signatures, startup).

pub mod config;
pub mod decoys;
pub mod log_store;
pub mod signature;
pub mod startup;

pub use config::{
    Config, CONFIG_PATH, DATA_DIR, DECOY_MANIFEST_PATH, DEFAULT_DECOYS_SPEC_PATH,
    DEFAULT_WHITELIST_SPEC_PATH, EVENTS_LOG_PATH, QUARANTINE_DIR,
};
pub use decoys::{
    lookup_steam_path, DecoyEntry, DecoyFile, DecoyManager, DecoyManifest, DecoyRegistryEntry,
    DecoySpec, DetectedDecoy, PathContext, PlantFileOutcome, PlantReport, PlantedFile,
    RemoveOutcome, RemoveReport, VerifyOutcome, VerifyReport, WhitelistSpec,
};
pub use log_store::{now_utc_iso8601, sha256_file, sha256_hex, EventAction, EventRecord, LogStore};
pub use signature::{verify_authenticode, SignatureInfo};
pub use startup::{
    assess_suspicious_entry, diff_baselines, extract_executable_path, scan_system_startup,
    StartupBaseline, StartupDiff, StartupEntry, StartupMode, StartupSource, SuspiciousEntry,
    STARTUP_BASELINE_PATH, STARTUP_DIFF_PATH,
};
