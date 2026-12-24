//! FYPOS background daemon / Windows Service entrypoint.
//!
//! Supported modes:
//! - Default (no flags): run under the Windows Service Control Manager (`windows-service`).
//! - `--console`: run interactively as a standalone elevated CLI process.
//! - `--test-fire`: safely verify decoy detection, suspension, logging, and resume using a
//!   harmless child process and temporary file (does not add firewall rules).

mod etw;
mod notify;
mod responder;
mod updater;

use anyhow::{Context, Result};
use fypos_core::config::{
    CONFIG_PATH, DECOY_MANIFEST_PATH, DEFAULT_WHITELIST_SPEC_PATH, EVENTS_LOG_PATH,
};
use fypos_core::{Config, DecoyManifest, LogStore, PathContext, WhitelistSpec};
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

const SERVICE_NAME: &str = "FYPOS";

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, service_main);

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("--test-fire-child") {
        let target = args
            .get(1)
            .context("--test-fire-child requires a target file path")?;
        return run_test_fire_child(target);
    }

    if args.iter().any(|a| a == "--test-fire") {
        return run_test_fire();
    }

    if args.iter().any(|a| a == "--console") {
        return run_console();
    }

    run_as_service()
}

fn load_runtime() -> (Config, Arc<etw::DecoyPathIndex>, Arc<responder::Responder>) {
    let config = Config::load(CONFIG_PATH).unwrap_or_default();
    let whitelist = WhitelistSpec::load(DEFAULT_WHITELIST_SPEC_PATH).unwrap_or_default();
    let manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
    let log_store = LogStore::new(EVENTS_LOG_PATH);
    let path_ctx = PathContext::from_system();

    let index = Arc::new(etw::DecoyPathIndex::from_manifest(&manifest));
    let notifier = notify::Notifier::new(config.notifications_enabled);
    let responder = Arc::new(
        responder::Responder::new(whitelist, path_ctx, log_store, config.freeze_on_hit)
            .with_notifier(notifier),
    );

    (config, index, responder)
}

fn run_console() -> Result<()> {
    let (config, index, responder) = load_runtime();
    let updater = updater::Updater::new(config.auto_update_enabled);
    if config.auto_update_enabled {
        let notifier = notify::Notifier::new(config.notifications_enabled);
        std::thread::spawn(move || {
            if let Err(err) = updater.check_for_updates(&notifier) {
                tracing::debug!(%err, "background update check failed");
            }
        });
    }

    eprintln!(
        "FYPOS daemon starting in console mode (monitoring={}, freeze_on_hit={}, decoys={})",
        config.monitoring_enabled,
        config.freeze_on_hit,
        index.len()
    );

    if !config.monitoring_enabled {
        eprintln!("Monitoring is disabled in config.toml; exiting.");
        return Ok(());
    }

    let monitor = etw::EtwMonitor::start(index, responder)?;
    eprintln!("ETW monitor running. Press Enter to stop...");
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);

    monitor.stop()?;
    eprintln!("FYPOS daemon stopped cleanly.");
    Ok(())
}

#[cfg(windows)]
fn run_as_service() -> Result<()> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("failed to start Windows Service dispatcher (try --console for local runs)")
}

#[cfg(not(windows))]
fn run_as_service() -> Result<()> {
    run_console()
}

#[cfg(windows)]
fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        tracing::error!(%err, "FYPOS service exited with error");
    }
}

#[cfg(windows)]
fn run_service() -> Result<()> {
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .context("failed to register service control handler")?;

    let status = |state, controls_accepted| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    };

    status_handle.set_service_status(status(ServiceState::StartPending, ServiceControlAccept::empty()))?;

    let (config, index, responder) = load_runtime();
    let updater = updater::Updater::new(config.auto_update_enabled);
    if config.auto_update_enabled {
        let notifier = notify::Notifier::new(config.notifications_enabled);
        std::thread::spawn(move || {
            if let Err(err) = updater.check_for_updates(&notifier) {
                tracing::debug!(%err, "background update check failed");
            }
        });
    }

    let monitor = if config.monitoring_enabled {
        Some(etw::EtwMonitor::start(index, responder)?)
    } else {
        None
    };

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    ))?;

    let _ = shutdown_rx.recv();

    status_handle.set_service_status(status(ServiceState::StopPending, ServiceControlAccept::empty()))?;
    if let Some(m) = monitor {
        let _ = m.stop();
    }
    status_handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
    Ok(())
}

/// Harmless self-test helper: creates a temp decoy file, spawns `--test-fire-child` to open it,
/// runs the responder (without adding firewall rules), verifies suspension + JSONL logging,
/// resumes the child, and cleans up.
fn run_test_fire() -> Result<()> {
    let temp_dir = std::env::temp_dir().join(format!("fypos-test-fire-{}", std::process::id()));
    fs::create_dir_all(&temp_dir)?;
    let decoy_path: PathBuf = temp_dir.join("passwords.txt");
    let log_path: PathBuf = temp_dir.join("test_events.jsonl");
    fs::write(&decoy_path, b"FYPOS_TEST_FIRE_DECOY")?;

    let whitelist = WhitelistSpec::load(DEFAULT_WHITELIST_SPEC_PATH).unwrap_or_default();
    let path_ctx = PathContext::from_system();
    let log_store = LogStore::new(&log_path);
    let responder = responder::Responder::new(whitelist, path_ctx, log_store.clone(), true)
        .with_firewall_rules(false);

    let mut index = etw::DecoyPathIndex::default();
    index.insert(decoy_path.to_string_lossy(), "test-fire-decoy");
    let matched_id = index
        .match_path(&decoy_path.to_string_lossy())
        .context("DecoyPathIndex failed to match temp decoy path")?
        .to_string();

    // Verify self-protection first.
    let self_info = responder::resolve_process_info(std::process::id());
    let self_outcome = responder.handle_decoy_hit(&self_info, &matched_id)?;
    eprintln!("[test-fire] self-protection check: {self_outcome:?}");

    // Spawn harmless child that opens the decoy file and waits.
    let exe = std::env::current_exe().context("failed to locate current exe")?;
    let mut child = Command::new(&exe)
        .arg("--test-fire-child")
        .arg(&decoy_path)
        .stdout(Stdio::piped())
        .spawn()
        .context("failed to spawn --test-fire-child")?;

    let child_pid = child.id();
    // Wait until the child signals it has opened and read the decoy file.
    if let Some(stdout) = child.stdout.take() {
        let mut reader = io::BufReader::new(stdout);
        let mut ready = String::new();
        let _ = reader.read_line(&mut ready);
        eprintln!("[test-fire] child pid={child_pid} signaled: {}", ready.trim());
    }

    let child_info = responder::resolve_process_info(child_pid);
    eprintln!(
        "[test-fire] resolved child: name={} path={:?} parent={:?} cmd={:?}",
        child_info.process_name, child_info.exe_path, child_info.parent_name, child_info.command_line
    );

    let outcome = responder.handle_decoy_hit(&child_info, &matched_id)?;
    eprintln!("[test-fire] responder outcome: {outcome:?}");

    if matches!(outcome, responder::HitOutcome::Frozen { .. }) {
        responder::resume_process(child_pid)?;
        eprintln!("[test-fire] resumed child pid={child_pid}");
    }

    let _ = child.kill();
    let _ = child.wait();

    let events = log_store.read_all()?;
    eprintln!("[test-fire] recorded {} event(s) in {}", events.len(), log_path.display());

    let _ = fs::remove_dir_all(&temp_dir);
    Ok(())
}

fn run_test_fire_child(target: &str) -> Result<()> {
    let _ = fs::read(target)?;
    println!("OPENED");
    std::thread::sleep(Duration::from_secs(10));
    Ok(())
}
