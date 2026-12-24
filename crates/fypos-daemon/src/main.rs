//! FYPOS background daemon / Windows Service entrypoint.

mod etw;
mod notify;
mod responder;
mod updater;

use anyhow::Result;
use fypos_core::config::{CONFIG_PATH, DEFAULT_WHITELIST_SPEC_PATH, EVENTS_LOG_PATH};
use fypos_core::{Config, LogStore, WhitelistSpec};

fn main() -> Result<()> {
    let config = Config::load(CONFIG_PATH).unwrap_or_default();
    let whitelist = WhitelistSpec::load(DEFAULT_WHITELIST_SPEC_PATH).unwrap_or_default();
    let log_store = LogStore::new(EVENTS_LOG_PATH);

    tracing::info!(
        monitoring = config.monitoring_enabled,
        freeze_on_hit = config.freeze_on_hit,
        "starting fypos-daemon scaffold"
    );

    let _responder = responder::Responder::new(whitelist, log_store, config.freeze_on_hit);
    let _notifier = notify::Notifier::new(config.notifications_enabled);
    let _updater = updater::Updater::new(config.auto_update_enabled);

    // TODO: Wire Windows Service dispatcher (`windows-service`) and run loop.
    etw::EtwMonitor::start_placeholder()?;

    Ok(())
}
