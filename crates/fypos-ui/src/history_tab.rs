//! Tab 2: History & Quarantine — plain-English event cards with collapsed details,
//! PID-verified Resume (removes firewall block) / Quarantine, confirmed Trust, recovery checklist.

use eframe::egui::{self, RichText, ScrollArea};
use fypos_core::{
    event_incident_key, format_utc_iso_as_local, is_process_alive_matching, now_utc_iso8601,
    unresolved_frozen_incidents, verify_authenticode, Config, EventAction, EventRecord, LogStore,
    EVENTS_LOG_PATH, QUARANTINE_DIR,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::icons::IconCache;
use crate::theme::{
    badge, card_frame, detect_daemon_exe_path, display_name_for_decoy, BAD_BG, BAD_FG, NEUTRAL_BG,
    NEUTRAL_FG, OK_BG, OK_FG, TEXT_MUTED, WARN_BG, WARN_FG,
};

#[derive(Debug, Clone)]
struct QuarantinedFile {
    quarantined_path: PathBuf,
    display_name: String,
    original_path: Option<String>,
    size_bytes: u64,
}

pub struct HistoryTab {
    events: Vec<EventRecord>,
    unresolved_live_keys: HashSet<String>,
    signature_cache: HashMap<String, bool>,
    quarantine_files: Vec<QuarantinedFile>,
    confirm_delete: Option<PathBuf>,
    confirm_restore: Option<PathBuf>,
    confirm_trust: Option<EventRecord>,
    show_checklist: bool,
    status_message: Option<String>,
}

impl HistoryTab {
    pub fn new() -> Self {
        let mut this = Self {
            events: Vec::new(),
            unresolved_live_keys: HashSet::new(),
            signature_cache: HashMap::new(),
            quarantine_files: Vec::new(),
            confirm_delete: None,
            confirm_restore: None,
            confirm_trust: None,
            show_checklist: false,
            status_message: None,
        };
        this.refresh();
        this
    }

    pub fn refresh(&mut self) {
        let store = LogStore::new(EVENTS_LOG_PATH);
        let chron_events = store.read_all().unwrap_or_default();
        let unresolved_live_keys: HashSet<String> = unresolved_frozen_incidents(&chron_events)
            .into_iter()
            .filter(|ev| is_process_alive_matching(ev.pid, &ev.file_path, ev.process_start_time))
            .map(|ev| event_incident_key(&ev))
            .collect();
        let mut events = chron_events;
        events.reverse(); // Newest first.

        for ev in &events {
            if !self.signature_cache.contains_key(&ev.file_path) {
                let p = Path::new(&ev.file_path);
                if p.exists() && p.is_file() {
                    let sig = verify_authenticode(p);
                    self.signature_cache
                        .insert(ev.file_path.clone(), sig.is_valid);
                }
            }
        }

        let mut original_map: HashMap<String, String> = HashMap::new();
        for ev in &events {
            if let Some(base) = Path::new(&ev.file_path).file_name() {
                original_map
                    .entry(base.to_string_lossy().to_ascii_lowercase())
                    .or_insert_with(|| ev.file_path.clone());
            }
        }

        let mut qfiles = Vec::new();
        if let Ok(read_dir) = fs::read_dir(QUARANTINE_DIR) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("quarantined") {
                    continue;
                }
                let raw_name = entry.file_name().to_string_lossy().to_string();
                let stripped = raw_name.strip_suffix(".quarantined").unwrap_or(&raw_name);
                let display_name = stripped
                    .split_once('_')
                    .map(|(_, rest)| rest.to_string())
                    .unwrap_or_else(|| stripped.to_string());
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let original_path = original_map
                    .get(&display_name.to_ascii_lowercase())
                    .cloned();

                qfiles.push(QuarantinedFile {
                    quarantined_path: path,
                    display_name,
                    original_path,
                    size_bytes,
                });
            }
        }

        self.events = events;
        self.unresolved_live_keys = unresolved_live_keys;
        self.quarantine_files = qfiles;
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        icons: &mut IconCache,
        save_config: &mut bool,
    ) {
        ui.horizontal_wrapped(|ui| {
            ui.heading("History & Quarantine");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    self.refresh();
                }
                let checklist_label = if self.show_checklist {
                    "Hide recovery checklist"
                } else {
                    "I think I got hacked"
                };
                if ui
                    .button(RichText::new(checklist_label).color(WARN_FG))
                    .clicked()
                {
                    self.show_checklist = !self.show_checklist;
                }
            });
        });

        ui.add_space(6.0_f32);

        if self.show_checklist {
            card_frame().show(ui, |ui| {
                ui.label(RichText::new("Recovery Checklist").color(WARN_FG).strong());
                ui.add_space(4.0_f32);
                for step in [
                    "1. Disconnect from the internet or keep suspicious processes frozen.",
                    "2. Change passwords (email, banking, password manager, wallets) from a clean device.",
                    "3. Sign out of all active sessions everywhere and revoke saved tokens.",
                    "4. Check 2FA settings (prefer authenticator app or hardware key over SMS).",
                    "5. Open the Startup tab and disable any unfamiliar or newly added entries.",
                    "6. Run a full offline antivirus / Microsoft Defender scan.",
                ] {
                    ui.label(step);
                }
            });
            ui.add_space(8.0_f32);
        }

        if let Some(target) = self.confirm_trust.clone() {
            let hash_preview = target
                .sha256
                .clone()
                .or_else(|| fypos_core::sha256_file(&target.file_path).ok());
            card_frame().show(ui, |ui| {
                ui.label(
                    RichText::new("Confirm Always allow")
                        .color(WARN_FG)
                        .strong(),
                );
                ui.label(format!(
                    "FYPOS will resume '{}' (if frozen), remove its firewall block, and stop freezing this exact file version (path + SHA-256).",
                    target.file_path
                ));
                if let Some(hash) = &hash_preview {
                    ui.label(
                        RichText::new(format!("SHA-256: {hash}"))
                            .color(TEXT_MUTED)
                            .monospace(),
                    );
                } else {
                    ui.label(
                        RichText::new(
                            "SHA-256 could not be computed (file may have moved or been deleted).",
                        )
                        .color(BAD_FG),
                    );
                }
                ui.label(
                    RichText::new(
                        "If this program updates or its file changes, you will need to allow it again.",
                    )
                    .color(TEXT_MUTED),
                );
                ui.add_space(4.0_f32);
                ui.horizontal(|ui| {
                    if hash_preview.is_some()
                        && ui
                            .button(RichText::new("Confirm Always allow").color(OK_FG))
                            .clicked()
                    {
                        self.always_allow_event(
                            &target,
                            hash_preview.as_deref(),
                            config,
                            save_config,
                        );
                        self.confirm_trust = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_trust = None;
                    }
                });
            });
            ui.add_space(8.0_f32);
        }

        if let Some(msg) = &self.status_message {
            ui.add(egui::Label::new(RichText::new(msg).color(TEXT_MUTED)).wrap());
            ui.add_space(4.0_f32);
        }

        let available_h = ui.available_height().max(240.0_f32);
        let events_h = (available_h * 0.62_f32).max(140.0_f32);
        let quarantine_h = (available_h - events_h - 16.0_f32).max(100.0_f32);

        let mut resume_req: Option<EventRecord> = None;
        let mut quarantine_req: Option<EventRecord> = None;

        // Events panel.
        card_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Detection History").strong());
                ui.label(RichText::new(EVENTS_LOG_PATH).color(TEXT_MUTED).monospace());
            });
            ui.add_space(6.0_f32);
            ui.separator();
            ui.add_space(4.0_f32);

            ScrollArea::vertical()
                .id_salt("history_events_scroll")
                .max_height((events_h - 52.0_f32).max(80.0_f32))
                .show(ui, |ui| {
                    if self.events.is_empty() {
                        ui.label(RichText::new("No decoy hits recorded yet.").color(TEXT_MUTED));
                        return;
                    }

                    for (idx, ev) in self.events.iter().enumerate() {
                        let proc_label = if ev.process_name.is_empty() {
                            Path::new(&ev.file_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| ev.file_path.clone())
                        } else {
                            ev.process_name.clone()
                        };
                        let decoy_label = display_name_for_decoy(&ev.decoy_touched);
                        let plain_line = format!("{proc_label} opened {decoy_label}");
                        let path_lower = ev.file_path.to_ascii_lowercase();
                        let unsigned = self.signature_cache.get(&ev.file_path) == Some(&false);
                        let already_allowed = config
                            .allowed_programs
                            .iter()
                            .any(|p| p.path.eq_ignore_ascii_case(&ev.file_path));
                        let hash_changed_note = ev
                            .parent_process
                            .as_deref()
                            .is_some_and(|p| p.contains("changed since it was allowed"));
                        let is_live_held =
                            self.unresolved_live_keys.contains(&event_incident_key(ev));
                        let local_time = format_utc_iso_as_local(&ev.timestamp);

                        ui.horizontal_wrapped(|ui| {
                            icons.show(ui, &ev.decoy_touched, None, TEXT_MUTED);
                            ui.label(RichText::new(&plain_line).strong());
                            match ev.action {
                                EventAction::Frozen if is_live_held => {
                                    badge(ui, "frozen", BAD_FG, BAD_BG)
                                }
                                EventAction::Frozen => {
                                    badge(ui, "ended / resolved", NEUTRAL_FG, NEUTRAL_BG)
                                }
                                EventAction::Quarantined => {
                                    badge(ui, "quarantined", BAD_FG, BAD_BG)
                                }
                                EventAction::Resumed => badge(ui, "allowed once", OK_FG, OK_BG),
                                EventAction::Trusted => badge(ui, "always allowed", OK_FG, OK_BG),
                                EventAction::AllowedWhitelisted => {
                                    badge(ui, "whitelisted", OK_FG, OK_BG)
                                }
                                EventAction::Logged => badge(ui, "logged", NEUTRAL_FG, NEUTRAL_BG),
                            }
                            if already_allowed && ev.action != EventAction::Trusted {
                                badge(ui, "always allowed", OK_FG, OK_BG);
                            }
                            if hash_changed_note {
                                badge(ui, "file changed", WARN_FG, WARN_BG);
                            }
                            if unsigned {
                                badge(ui, "unsigned", WARN_FG, WARN_BG);
                            }
                            if path_lower.contains("\\downloads\\") {
                                badge(ui, "Downloads", WARN_FG, WARN_BG);
                            }
                            if path_lower.contains("\\temp\\") {
                                badge(ui, "Temp", WARN_FG, WARN_BG);
                            }
                        });
                        if hash_changed_note {
                            ui.label(
                                RichText::new(
                                    "This file changed since it was allowed (e.g. updated). Allow it again if you trust the new version.",
                                )
                                .color(WARN_FG),
                            );
                        }

                        // Action buttons for actionable events.
                        if matches!(ev.action, EventAction::Frozen | EventAction::Logged)
                            && ev.decoy_touched != "whitelist-load-error"
                        {
                            ui.horizontal_wrapped(|ui| {
                                if is_live_held && ev.pid > 0 {
                                    if ui
                                        .button("Allow once")
                                        .on_hover_text(
                                            "Resume now, and freeze again if it touches a decoy later.",
                                        )
                                        .clicked()
                                    {
                                        resume_req = Some(ev.clone());
                                    }
                                    if ui
                                        .button(RichText::new("Quarantine").color(BAD_FG))
                                        .clicked()
                                    {
                                        quarantine_req = Some(ev.clone());
                                    }
                                }
                                if (!already_allowed || hash_changed_note)
                                    && ui
                                        .button("Always allow")
                                        .on_hover_text(
                                            "Allow this exact file (path + SHA-256). Must be re-allowed if updated.",
                                        )
                                        .clicked()
                                {
                                    self.confirm_trust = Some(ev.clone());
                                }
                            });
                        }

                        // Technical details collapsed by default.
                        egui::CollapsingHeader::new(
                            RichText::new(format!("Details ({local_time})")).color(TEXT_MUTED),
                        )
                        .id_salt(("event_details", idx))
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("Path: {}", ev.file_path))
                                    .color(TEXT_MUTED)
                                    .monospace(),
                            );
                            if ev.pid > 0 {
                                ui.label(
                                    RichText::new(format!("PID: {}", ev.pid))
                                        .color(TEXT_MUTED)
                                        .monospace(),
                                );
                            }
                            if let Some(hash) = &ev.sha256 {
                                ui.label(
                                    RichText::new(format!("SHA-256: {hash}"))
                                        .color(TEXT_MUTED)
                                        .monospace(),
                                );
                            }
                            if let Some(parent) = &ev.parent_process {
                                ui.label(
                                    RichText::new(format!("Parent: {parent}")).color(TEXT_MUTED),
                                );
                            }
                            if let Some(cmd) = &ev.command_line {
                                ui.label(
                                    RichText::new(format!("Command line: {cmd}"))
                                        .color(TEXT_MUTED)
                                        .monospace(),
                                );
                            }
                        });
                        ui.separator();
                    }
                });
        });

        ui.add_space(8.0_f32);

        // Quarantine panel.
        let mut restore_req: Option<QuarantinedFile> = None;
        let mut delete_exec: Option<PathBuf> = None;

        card_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Quarantine").strong());
                ui.label(RichText::new(QUARANTINE_DIR).color(TEXT_MUTED).monospace());
            });
            ui.add_space(6.0_f32);
            ui.separator();
            ui.add_space(4.0_f32);

            ScrollArea::vertical()
                .id_salt("quarantine_files_scroll")
                .max_height((quarantine_h - 52.0_f32).max(60.0_f32))
                .show(ui, |ui| {
                    if self.quarantine_files.is_empty() {
                        ui.label(RichText::new("Quarantine folder is empty.").color(TEXT_MUTED));
                        return;
                    }

                    for qf in &self.quarantine_files {
                        let confirming_delete =
                            self.confirm_delete.as_deref() == Some(qf.quarantined_path.as_path());
                        let confirming_restore =
                            self.confirm_restore.as_deref() == Some(qf.quarantined_path.as_path());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&qf.display_name).strong());
                            ui.label(
                                RichText::new(format!("({} bytes)", qf.size_bytes))
                                    .color(TEXT_MUTED),
                            );
                            badge(ui, "quarantined", BAD_FG, BAD_BG);

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if confirming_delete {
                                        if ui
                                            .button(RichText::new("Confirm Delete").color(BAD_FG))
                                            .clicked()
                                        {
                                            delete_exec = Some(qf.quarantined_path.clone());
                                        }
                                        if ui.button("Cancel").clicked() {
                                            self.confirm_delete = None;
                                        }
                                        ui.label(RichText::new("Permanent!").color(BAD_FG));
                                    } else if confirming_restore {
                                        if ui
                                            .button(RichText::new("Confirm Restore").color(WARN_FG))
                                            .clicked()
                                        {
                                            restore_req = Some(qf.clone());
                                            self.confirm_restore = None;
                                        }
                                        if ui.button("Cancel").clicked() {
                                            self.confirm_restore = None;
                                        }
                                    } else {
                                        if ui
                                            .button(RichText::new("Delete for good").color(BAD_FG))
                                            .clicked()
                                        {
                                            self.confirm_restore = None;
                                            self.confirm_delete = Some(qf.quarantined_path.clone());
                                        }
                                        if ui.button("Restore").clicked() {
                                            self.confirm_delete = None;
                                            self.confirm_restore =
                                                Some(qf.quarantined_path.clone());
                                        }
                                    }
                                },
                            );
                        });
                        if confirming_restore {
                            let target_label = qf
                                .original_path
                                .as_deref()
                                .unwrap_or("choose destination folder on confirm");
                            ui.label(
                                RichText::new(format!(
                                    "Restore '{}' to: {target_label}",
                                    qf.display_name
                                ))
                                .color(WARN_FG),
                            );
                        }
                        ui.separator();
                    }
                });
        });

        if let Some(ev) = resume_req {
            let start_arg = ev.process_start_time.unwrap_or(0).to_string();
            self.run_daemon_action(
                &[
                    "--allow-once",
                    &ev.pid.to_string(),
                    &ev.file_path,
                    &start_arg,
                    &ev.decoy_touched,
                ],
                "Allow once",
            );
        }
        if let Some(ev) = quarantine_req {
            let start_arg = ev.process_start_time.unwrap_or(0).to_string();
            self.run_daemon_action(
                &[
                    "--quarantine-pid",
                    &ev.pid.to_string(),
                    &ev.file_path,
                    &ev.decoy_touched,
                    &start_arg,
                ],
                "Quarantine",
            );
        }
        if let Some(qf) = restore_req {
            self.restore_file(&qf);
        }
        if let Some(path) = delete_exec {
            match fs::remove_file(&path) {
                Ok(()) => {
                    self.status_message = Some(format!("Permanently deleted {}", path.display()));
                }
                Err(err) => {
                    self.status_message = Some(format!("Delete failed: {err}"));
                }
            }
            self.confirm_delete = None;
            self.refresh();
        }
    }

    fn always_allow_event(
        &mut self,
        ev: &EventRecord,
        sha256: Option<&str>,
        config: &mut Config,
        save_config: &mut bool,
    ) {
        let Some(hash) = sha256 else {
            self.status_message =
                Some("Always allow aborted: could not compute SHA-256 for executable.".to_string());
            return;
        };
        config.allow_program(ev.file_path.clone(), hash);
        *save_config = true;

        let is_live_held = self.unresolved_live_keys.contains(&event_incident_key(ev));
        if is_live_held && ev.pid > 0 {
            let start_arg = ev.process_start_time.unwrap_or(0).to_string();
            self.run_daemon_action(
                &[
                    "--allow-once",
                    &ev.pid.to_string(),
                    &ev.file_path,
                    &start_arg,
                    &ev.decoy_touched,
                ],
                "Always allow (resume)",
            );
        } else {
            self.run_daemon_action(&["--unblock-exe", &ev.file_path], "Remove firewall block");
        }

        let store = LogStore::new(EVENTS_LOG_PATH);
        let trust_record = EventRecord {
            timestamp: now_utc_iso8601(),
            file_path: ev.file_path.clone(),
            sha256: Some(hash.to_string()),
            parent_process: None,
            command_line: None,
            decoy_touched: ev.decoy_touched.clone(),
            action: EventAction::Trusted,
            pid: ev.pid,
            process_start_time: ev.process_start_time,
            process_name: ev.process_name.clone(),
        };
        let _ = store.append(&trust_record);
        self.status_message = Some(format!(
            "Always allowed '{}' (path + SHA-256). If it updates, allow it again.",
            ev.file_path
        ));
        self.refresh();
    }

    fn run_daemon_action(&mut self, args: &[&str], label: &str) {
        let Some(exe) = detect_daemon_exe_path() else {
            self.status_message = Some(format!(
                "{label} failed: could not locate fypos-daemon.exe next to UI or in target\\debug."
            ));
            return;
        };
        match Command::new(&exe).args(args).output() {
            Ok(out) if out.status.success() => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                self.status_message = Some(if msg.is_empty() {
                    format!("{label} succeeded.")
                } else {
                    msg
                });
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                self.status_message = Some(format!("{label} failed ({}): {err}", out.status));
            }
            Err(err) => {
                self.status_message = Some(format!("{label} failed to invoke daemon: {err}"));
            }
        }
        self.refresh();
    }

    fn restore_file(&mut self, qf: &QuarantinedFile) {
        let dest = if let Some(orig) = &qf.original_path {
            PathBuf::from(orig)
        } else if let Some(chosen) = rfd::FileDialog::new()
            .set_file_name(&qf.display_name)
            .save_file()
        {
            chosen
        } else {
            return;
        };

        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let moved = fs::rename(&qf.quarantined_path, &dest).or_else(|_| {
            fs::copy(&qf.quarantined_path, &dest)?;
            fs::remove_file(&qf.quarantined_path)
        });
        match moved {
            Ok(()) => {
                self.status_message = Some(format!("Restored to {}", dest.display()));
            }
            Err(err) => {
                self.status_message = Some(format!("Restore failed: {err}"));
            }
        }
        self.refresh();
    }
}
