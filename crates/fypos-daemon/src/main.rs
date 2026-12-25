//! FYPOS background daemon / Windows Service entrypoint.
//!
//! Supported modes:
//! - Default (no flags): run under the Windows Service Control Manager (`windows-service`).
//! - `--daemon`: headless background mode for elevated Scheduled Tasks (no console input).
//! - `--console`: run interactively as a standalone elevated CLI process (press Enter to stop).
//! - `--test-fire`: safely verify decoy detection, suspension, logging, and resume using a
//!   harmless child process and temporary file (bypasses live ETW and does not add firewall rules).

mod etw;
mod notify;
mod responder;
mod updater;

use anyhow::{Context, Result};
use fypos_core::config::{
    resolve_spec_path, CONFIG_PATH, DAEMON_STATUS_PATH, DECOY_MANIFEST_PATH, EVENTS_LOG_PATH,
    QUARANTINE_DIR,
};
use fypos_core::{
    now_utc_iso8601, Config, DaemonStatus, DecoyManifest, EventAction, EventRecord, LogStore,
    PathContext, WhitelistSpec,
};
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SERVICE_NAME: &str = "FYPOS";
const RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(2);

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

    if matches!(
        args.first().map(String::as_str),
        Some("--resume-pid") | Some("--allow-once")
    ) {
        let pid: u32 = args
            .get(1)
            .context("--allow-once requires <pid> <exe_path> [start_time] [decoy]")?
            .parse()
            .context("invalid PID")?;
        let exe_path = args
            .get(2)
            .context("--allow-once requires <pid> <exe_path> [start_time] [decoy]")?;
        let start_time: Option<u64> = args.get(3).and_then(|s| {
            if s == "0" || s.is_empty() {
                None
            } else {
                s.parse().ok()
            }
        });
        let decoy = args.get(4).map(String::as_str).unwrap_or("unknown");
        let log_store = LogStore::new(EVENTS_LOG_PATH);
        let fw_removed =
            responder::resume_process_verified(pid, exe_path, start_time, decoy, &log_store)?;
        eprintln!(
            "Allowed once: resumed PID {pid} ({exe_path}) and verified running. Firewall rule removed: {fw_removed}."
        );
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--quarantine-pid") {
        let pid: u32 = args
            .get(1)
            .context("--quarantine-pid requires <pid> <exe_path> <decoy> [start_time]")?
            .parse()
            .context("invalid PID")?;
        let exe_path = args
            .get(2)
            .context("--quarantine-pid requires <pid> <exe_path> <decoy> [start_time]")?;
        let decoy = args.get(3).map(String::as_str).unwrap_or("unknown");
        let start_time: Option<u64> = args.get(4).and_then(|s| {
            if s == "0" || s.is_empty() {
                None
            } else {
                s.parse().ok()
            }
        });
        let log_store = LogStore::new(EVENTS_LOG_PATH);
        let dest = responder::terminate_and_quarantine_verified(
            pid,
            std::path::Path::new(exe_path),
            start_time,
            std::path::Path::new(QUARANTINE_DIR),
            decoy,
            &log_store,
        )?;
        eprintln!("Quarantined PID {pid} to {}", dest.display());
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--unblock-exe") {
        let exe_path = args.get(1).context("--unblock-exe requires <exe_path>")?;
        responder::unblock_executable_outbound(exe_path)?;
        eprintln!("Removed outbound firewall block rule for {exe_path}");
        return Ok(());
    }

    if args.iter().any(|a| a == "--daemon") {
        return run_daemon();
    }

    if args.iter().any(|a| a == "--console") {
        return run_console();
    }

    run_as_service()
}

fn load_whitelist_resolved() -> Result<(PathBuf, WhitelistSpec)> {
    let path = resolve_spec_path("whitelist.toml")?;
    let spec = WhitelistSpec::load(&path)?;
    Ok((path, spec))
}

fn report_whitelist_error(err: &str, log_store: &LogStore, notifications_enabled: bool) {
    tracing::error!(error = %err, "whitelist load failed; disabling process suspension");
    eprintln!("[FYPOS ERROR] Whitelist failed to load — freezing is disabled for safety: {err}");
    let record = EventRecord {
        timestamp: now_utc_iso8601(),
        file_path: "specs/whitelist.toml".to_string(),
        sha256: None,
        parent_process: None,
        command_line: None,
        decoy_touched: "whitelist-load-error".to_string(),
        action: EventAction::Logged,
        pid: std::process::id(),
        process_start_time: fypos_core::get_process_start_time(std::process::id()),
        process_name: format!("whitelist error: {err}"),
    };
    let _ = log_store.append(&record);
    notify::Notifier::new(notifications_enabled).notify_action_taken(
        "FYPOS Safety Gate",
        "Whitelist Error",
        &format!("Freezing disabled until fixed: {err}"),
    );
}

struct LiveRuntime {
    config_path: PathBuf,
    manifest_path: PathBuf,
    state: Arc<RwLock<responder::RuntimeState>>,
    index: Arc<RwLock<etw::DecoyPathIndex>>,
    responder: Arc<responder::Responder>,
    log_store: LogStore,
    config_stamp: responder::FileStamp,
    manifest_stamp: responder::FileStamp,
    whitelist_stamp: responder::FileStamp,
    events_stamp: responder::FileStamp,
    seen_event_count: usize,
    auto_update_enabled: bool,
    notifications_enabled: bool,
}

impl LiveRuntime {
    fn load(config_path: PathBuf, manifest_path: PathBuf, log_path: PathBuf) -> Self {
        let log_store = LogStore::new(&log_path);
        let config = Config::load(&config_path).unwrap_or_else(|err| {
            eprintln!(
                "[FYPOS WARN] Failed to load config {}: {err}",
                config_path.display()
            );
            Config::default()
        });
        let manifest = DecoyManifest::load(&manifest_path).unwrap_or_else(|err| {
            eprintln!(
                "[FYPOS WARN] Failed to load manifest {}: {err}",
                manifest_path.display()
            );
            DecoyManifest::default()
        });
        let wl_res = load_whitelist_resolved();
        let wl_path_opt = wl_res.as_ref().ok().map(|(p, _)| p.clone());
        let wl_err_opt = wl_res.as_ref().err().map(|e| e.to_string());
        if let Some(err) = &wl_err_opt {
            report_whitelist_error(err, &log_store, config.notifications_enabled);
        }

        let mut initial_state = responder::RuntimeState::from_loaded(
            config.monitoring_enabled,
            config.freeze_on_hit,
            config.notifications_enabled,
            wl_res,
        );
        initial_state.allowed_programs = config.allowed_programs.clone();
        let state = Arc::new(RwLock::new(initial_state));
        let index = Arc::new(RwLock::new(etw::DecoyPathIndex::from_manifest(&manifest)));
        let responder = Arc::new(responder::Responder::new_shared(
            Arc::clone(&state),
            PathContext::from_system(),
            log_store.clone(),
        ));

        let wl_stamp = wl_path_opt
            .as_deref()
            .map(responder::FileStamp::of)
            .unwrap_or(responder::FileStamp {
                exists: false,
                len: 0,
                modified: None,
            });
        let initial_events_len = log_store.read_all().map(|e| e.len()).unwrap_or(0);

        Self {
            config_stamp: responder::FileStamp::of(&config_path),
            manifest_stamp: responder::FileStamp::of(&manifest_path),
            whitelist_stamp: wl_stamp,
            events_stamp: responder::FileStamp::of(&log_path),
            seen_event_count: initial_events_len,
            config_path,
            manifest_path,
            state,
            index,
            responder,
            log_store,
            auto_update_enabled: config.auto_update_enabled,
            notifications_enabled: config.notifications_enabled,
        }
    }

    fn monitoring_enabled(&self) -> bool {
        self.state
            .read()
            .map(|g| g.monitoring_enabled)
            .unwrap_or(false)
    }

    fn reload_if_changed(&mut self) {
        let new_cfg_stamp = responder::FileStamp::of(&self.config_path);
        if new_cfg_stamp != self.config_stamp {
            match Config::load(&self.config_path) {
                Ok(cfg) => {
                    if let Ok(mut g) = self.state.write() {
                        g.monitoring_enabled = cfg.monitoring_enabled;
                        g.freeze_on_hit = cfg.freeze_on_hit;
                        g.notifications_enabled = cfg.notifications_enabled;
                        g.allowed_programs = cfg.allowed_programs.clone();
                    }
                    self.auto_update_enabled = cfg.auto_update_enabled;
                    self.notifications_enabled = cfg.notifications_enabled;
                    tracing::info!(
                        monitoring = cfg.monitoring_enabled,
                        freeze = cfg.freeze_on_hit,
                        "reloaded config.toml"
                    );
                }
                Err(err) => {
                    eprintln!("[FYPOS WARN] Failed to reload config: {err}");
                }
            }
            self.config_stamp = new_cfg_stamp;
        }

        let new_manifest_stamp = responder::FileStamp::of(&self.manifest_path);
        if new_manifest_stamp != self.manifest_stamp {
            match DecoyManifest::load(&self.manifest_path) {
                Ok(manifest) => {
                    let new_idx = etw::DecoyPathIndex::from_manifest(&manifest);
                    let count = new_idx.len();
                    if let Ok(mut idx) = self.index.write() {
                        *idx = new_idx;
                    }
                    tracing::info!(decoys = count, "reloaded decoys_manifest.json");
                }
                Err(err) => {
                    eprintln!("[FYPOS WARN] Failed to reload decoy manifest: {err}");
                }
            }
            self.manifest_stamp = new_manifest_stamp;
        }

        let wl_candidate = resolve_spec_path("whitelist.toml").ok();
        let new_wl_stamp = wl_candidate
            .as_deref()
            .map(responder::FileStamp::of)
            .unwrap_or(responder::FileStamp {
                exists: false,
                len: 0,
                modified: None,
            });
        if new_wl_stamp != self.whitelist_stamp {
            let wl_res = load_whitelist_resolved();
            match wl_res {
                Ok((path, wl)) => {
                    if let Ok(mut g) = self.state.write() {
                        g.whitelist = Some(wl);
                        g.whitelist_error = None;
                        g.whitelist_path = Some(path);
                    }
                    tracing::info!("reloaded whitelist.toml");
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Ok(mut g) = self.state.write() {
                        g.whitelist = None;
                        g.whitelist_error = Some(msg.clone());
                        g.whitelist_path = None;
                    }
                    report_whitelist_error(&msg, &self.log_store, self.notifications_enabled);
                }
            }
            self.whitelist_stamp = new_wl_stamp;
        }

        // Watch events.jsonl for newly appended "Allow once" (Resumed) records so the running
        // daemon clears `handled_processes` and applies the brief cooldown window.
        let new_events_stamp = responder::FileStamp::of(self.log_store.path());
        if new_events_stamp != self.events_stamp {
            if let Ok(events) = self.log_store.read_all() {
                if events.len() > self.seen_event_count {
                    let now = Instant::now();
                    for ev in &events[self.seen_event_count..] {
                        if ev.action == EventAction::Resumed {
                            self.responder
                                .record_allow_once(ev.pid, ev.process_start_time, now);
                        }
                    }
                }
                self.seen_event_count = events.len();
            }
            self.events_stamp = new_events_stamp;
        }
    }
}

fn spawn_update_check(enabled: bool, notifications_enabled: bool) {
    if !enabled {
        return;
    }
    let updater = updater::Updater::new(true);
    let notifier = notify::Notifier::new(notifications_enabled);
    std::thread::spawn(move || {
        if let Err(err) = updater.check_for_updates(&notifier) {
            tracing::debug!(%err, "background update check failed");
        }
    });
}

fn write_daemon_status(runtime: &LiveRuntime, etw_running: bool, etw_error: Option<&str>) {
    let wl_error = runtime
        .state
        .read()
        .ok()
        .and_then(|g| g.whitelist_error.clone());
    let armed_decoys = runtime.index.read().map(|i| i.len()).unwrap_or(0);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let error = wl_error.or_else(|| etw_error.map(str::to_string));

    let status = DaemonStatus {
        pid: std::process::id(),
        updated_at_unix: now_unix,
        updated_at: now_utc_iso8601(),
        monitoring_enabled: runtime.monitoring_enabled(),
        etw_running,
        armed_decoys,
        error,
    };
    if let Err(err) = status.save(DAEMON_STATUS_PATH) {
        tracing::debug!(%err, "failed to write daemon_status.json heartbeat");
    }
}

fn run_event_loop(mut runtime: LiveRuntime, shutdown_rx: mpsc::Receiver<()>) -> Result<()> {
    spawn_update_check(runtime.auto_update_enabled, runtime.notifications_enabled);

    let mut monitor: Option<etw::EtwMonitor> = None;
    let mut last_etw_error: Option<String> = None;
    let sync_monitor = |runtime: &LiveRuntime,
                        monitor: &mut Option<etw::EtwMonitor>,
                        last_etw_error: &mut Option<String>| {
        if runtime.monitoring_enabled() {
            if monitor.is_none() {
                match etw::EtwMonitor::start(
                    Arc::clone(&runtime.index),
                    Arc::clone(&runtime.responder),
                ) {
                    Ok(m) => {
                        *monitor = Some(m);
                        *last_etw_error = None;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        eprintln!("[FYPOS ERROR] Failed to start ETW monitor: {msg}");
                        tracing::error!(error = %msg, "failed to start ETW monitor");
                        *last_etw_error = Some(msg);
                    }
                }
            }
        } else {
            if let Some(m) = monitor.take() {
                let _ = m.stop();
            }
            *last_etw_error = None;
        }
    };

    sync_monitor(&runtime, &mut monitor, &mut last_etw_error);
    write_daemon_status(&runtime, monitor.is_some(), last_etw_error.as_deref());

    loop {
        match shutdown_rx.recv_timeout(RELOAD_POLL_INTERVAL) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                runtime.reload_if_changed();
                sync_monitor(&runtime, &mut monitor, &mut last_etw_error);
                write_daemon_status(&runtime, monitor.is_some(), last_etw_error.as_deref());
            }
        }
    }

    if let Some(m) = monitor {
        let _ = m.stop();
    }
    let _ = fs::remove_file(DAEMON_STATUS_PATH);
    Ok(())
}

/// Headless background mode for elevated Scheduled Tasks (no stdin/console dependency).
fn run_daemon() -> Result<()> {
    let runtime = LiveRuntime::load(
        PathBuf::from(CONFIG_PATH),
        PathBuf::from(DECOY_MANIFEST_PATH),
        PathBuf::from(EVENTS_LOG_PATH),
    );
    let (_shutdown_tx, shutdown_rx) = mpsc::channel::<()>();
    run_event_loop(runtime, shutdown_rx)
}

fn run_console() -> Result<()> {
    let runtime = LiveRuntime::load(
        PathBuf::from(CONFIG_PATH),
        PathBuf::from(DECOY_MANIFEST_PATH),
        PathBuf::from(EVENTS_LOG_PATH),
    );
    let decoy_count = runtime.index.read().map(|i| i.len()).unwrap_or(0);
    let wl_status = runtime
        .state
        .read()
        .ok()
        .and_then(|g| g.whitelist_error.clone())
        .map(|e| format!("ERROR ({e})"))
        .unwrap_or_else(|| "OK".to_string());

    eprintln!(
        "FYPOS daemon starting in console mode (monitoring={}, whitelist={}, decoys={})",
        runtime.monitoring_enabled(),
        wl_status,
        decoy_count
    );
    eprintln!("Press Enter to stop...");

    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
        let _ = shutdown_tx.send(());
    });

    run_event_loop(runtime, shutdown_rx)?;
    eprintln!("FYPOS daemon stopped cleanly.");
    Ok(())
}

#[cfg(windows)]
fn run_as_service() -> Result<()> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main).context(
        "failed to start Windows Service dispatcher (use --daemon for Scheduled Tasks or --console for interactive runs)",
    )
}

#[cfg(not(windows))]
fn run_as_service() -> Result<()> {
    run_daemon()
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

    status_handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
    ))?;

    let runtime = LiveRuntime::load(
        PathBuf::from(CONFIG_PATH),
        PathBuf::from(DECOY_MANIFEST_PATH),
        PathBuf::from(EVENTS_LOG_PATH),
    );

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    ))?;

    let res = run_event_loop(runtime, shutdown_rx);

    status_handle.set_service_status(status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
    ))?;
    status_handle
        .set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
    res
}

/// Harmless self-test helper: creates a temp decoy file, spawns `--test-fire-child` to open it,
/// runs the responder (bypassing live ETW and without adding firewall rules), verifies
/// suspension + JSONL logging, resumes the child, and cleans up.
fn run_test_fire() -> Result<()> {
    eprintln!(
        "[INFO] Test Fire bypasses live ETW monitoring and tests the responder pipeline directly."
    );
    let temp_dir = std::env::temp_dir().join(format!("fypos-test-fire-{}", std::process::id()));
    fs::create_dir_all(&temp_dir)?;
    let decoy_path: PathBuf = temp_dir.join("passwords.txt");
    let log_path: PathBuf = temp_dir.join("test_events.jsonl");
    fs::write(&decoy_path, b"FYPOS_TEST_FIRE_DECOY")?;

    let wl_res = load_whitelist_resolved();
    let wl_ok = wl_res.is_ok();
    let log_store = LogStore::new(&log_path);
    if let Err(err) = &wl_res {
        report_whitelist_error(&err.to_string(), &log_store, false);
        eprintln!("[FAIL] Loaded specs/whitelist.toml: {err}");
    } else {
        eprintln!("[PASS] Loaded specs/whitelist.toml");
    }

    let state = Arc::new(RwLock::new(responder::RuntimeState::from_loaded(
        true, true, false, wl_res,
    )));
    let responder =
        responder::Responder::new_shared(state, PathContext::from_system(), log_store.clone())
            .with_firewall_rules(false);

    let mut index = etw::DecoyPathIndex::default();
    index.insert(decoy_path.to_string_lossy(), "test-fire-decoy");
    let matched_id = index
        .match_path(&decoy_path.to_string_lossy())
        .context("DecoyPathIndex failed to match temp decoy path")?
        .to_string();
    eprintln!("[PASS] Matched temp decoy path in DecoyPathIndex");

    // Verify self-protection first.
    let self_info = responder::resolve_process_info(std::process::id());
    let self_outcome = responder.handle_decoy_hit(&self_info, &matched_id)?;
    if matches!(
        self_outcome,
        responder::HitOutcome::AllowedWhitelisted { .. }
            | responder::HitOutcome::SkippedFailSafe { .. }
    ) {
        eprintln!("[PASS] Self-protection gate refused to suspend fypos-daemon");
    } else {
        eprintln!("[FAIL] Self-protection gate returned unexpected outcome: {self_outcome:?}");
    }

    // Spawn harmless child that opens the decoy file and waits.
    let exe = std::env::current_exe().context("failed to locate current exe")?;
    let mut child = Command::new(&exe)
        .arg("--test-fire-child")
        .arg(&decoy_path)
        .stdout(Stdio::piped())
        .spawn()
        .context("failed to spawn --test-fire-child")?;

    let child_pid = child.id();
    let mut opened = false;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = io::BufReader::new(stdout);
        let mut ready = String::new();
        let _ = reader.read_line(&mut ready);
        opened = ready.trim() == "OPENED";
    }
    if opened {
        eprintln!("[PASS] Harmless child process (PID {child_pid}) opened temp decoy");
    } else {
        eprintln!("[FAIL] Harmless child process (PID {child_pid}) did not signal OPENED");
    }

    let child_info = responder::resolve_process_info(child_pid);
    let outcome = responder.handle_decoy_hit(&child_info, &matched_id)?;

    if wl_ok && matches!(outcome, responder::HitOutcome::Frozen { .. }) {
        eprintln!("[PASS] Suspended child process via NtSuspendProcess");
        match responder::resume_process(child_pid) {
            Ok(()) => eprintln!("[PASS] Resumed child process via NtResumeProcess"),
            Err(err) => eprintln!("[FAIL] Resuming child process failed: {err}"),
        }
    } else if !wl_ok && matches!(outcome, responder::HitOutcome::SkippedFailSafe { .. }) {
        eprintln!("[PASS] Fail-safe skipped suspension because whitelist failed to load");
    } else {
        eprintln!("[FAIL] Unexpected responder outcome: {outcome:?}");
    }

    let _ = child.kill();
    let _ = child.wait();

    let events = log_store.read_all()?;
    if !events.is_empty() {
        eprintln!("[PASS] Logged {} event(s) to temporary JSONL", events.len());
    } else {
        eprintln!("[FAIL] No event was written to temporary JSONL");
    }

    let _ = fs::remove_dir_all(&temp_dir);
    Ok(())
}

fn run_test_fire_child(target: &str) -> Result<()> {
    let _ = fs::read(target)?;
    println!("OPENED");
    std::thread::sleep(Duration::from_secs(10));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fypos_core::PlantedFile;

    #[test]
    fn live_runtime_reloads_config_and_manifest_changes() {
        let dir = std::env::temp_dir().join(format!("fypos-reload-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("config.toml");
        let manifest_path = dir.join("decoys_manifest.json");
        let log_path = dir.join("events.jsonl");

        let initial_cfg = Config {
            monitoring_enabled: true,
            freeze_on_hit: true,
            ..Default::default()
        };
        initial_cfg.save(&cfg_path).unwrap();
        DecoyManifest::default().save(&manifest_path).unwrap();

        let mut rt = LiveRuntime::load(cfg_path.clone(), manifest_path.clone(), log_path);
        assert!(rt.monitoring_enabled());
        assert_eq!(rt.index.read().unwrap().len(), 0);

        // Update config.toml and decoys_manifest.json (changing file length guarantees stamp diff).
        let updated_cfg = Config {
            monitoring_enabled: false,
            freeze_on_hit: false,
            ..Default::default()
        };
        updated_cfg.save(&cfg_path).unwrap();

        let mut manifest = DecoyManifest::default();
        manifest.insert(PlantedFile {
            decoy_id: "home-passwords".to_string(),
            role: "password-list".to_string(),
            path: r"C:\Users\Alice\passwords.txt".to_string(),
            sha256: "abc".to_string(),
            planted_at: "2026-12-24T12:00:00Z".to_string(),
        });
        manifest.save(&manifest_path).unwrap();

        rt.reload_if_changed();
        assert!(!rt.monitoring_enabled());
        assert!(!rt.state.read().unwrap().freeze_on_hit);
        assert_eq!(rt.index.read().unwrap().len(), 1);
        assert_eq!(
            rt.index
                .read()
                .unwrap()
                .match_path(r"C:\Users\Alice\passwords.txt"),
            Some("home-passwords")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_whitelist_error_does_not_panic_on_missing_log_dir() {
        let temp_log =
            std::env::temp_dir().join(format!("fypos-wl-err-{}.jsonl", std::process::id()));
        let store = LogStore::new(&temp_log);
        report_whitelist_error("missing whitelist.toml", &store, false);
        let events = store.read_all().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decoy_touched, "whitelist-load-error");
        let _ = fs::remove_file(&temp_log);
    }
}
