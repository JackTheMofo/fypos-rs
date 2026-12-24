//! ETW file monitoring scaffold (powered by `ferrisetw`).

use anyhow::Result;

/// Placeholder handle for the ETW file-access monitor.
pub struct EtwMonitor;

impl EtwMonitor {
    /// Start placeholder monitor without registering a live kernel trace session.
    pub fn start_placeholder() -> Result<Self> {
        tracing::info!("ETW monitor scaffold initialized (full ferrisetw logic not implemented yet)");
        Ok(Self)
    }
}
