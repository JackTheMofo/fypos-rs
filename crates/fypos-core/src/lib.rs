//! Shared core library for FYPOS (config, decoy specs, event logging, startup).

pub mod config;
pub mod decoys;
pub mod log_store;
pub mod startup;

pub use config::{Config, DATA_DIR, CONFIG_PATH, EVENTS_LOG_PATH, QUARANTINE_DIR};
pub use decoys::{DecoyEntry, DecoySpec, WhitelistSpec};
pub use log_store::{EventAction, EventRecord, LogStore};
pub use startup::StartupMode;
