//! Process response and freeze guard scaffold.
//!
//! Safety rule: NEVER call `NtSuspendProcess` on any process listed in `specs/whitelist.toml`.

use fypos_core::{LogStore, WhitelistSpec};

/// Evaluates suspicious decoy hits and guards process freeze/quarantine actions.
#[allow(dead_code)]
pub struct Responder {
    whitelist: WhitelistSpec,
    log_store: LogStore,
    freeze_on_hit: bool,
}

#[allow(dead_code)]
impl Responder {
    pub fn new(whitelist: WhitelistSpec, log_store: LogStore, freeze_on_hit: bool) -> Self {
        Self {
            whitelist,
            log_store,
            freeze_on_hit,
        }
    }

    /// Return true if the process name is protected and must never be suspended.
    pub fn is_protected(&self, process_name: &str) -> bool {
        self.whitelist.is_protected_name(process_name)
    }
}
