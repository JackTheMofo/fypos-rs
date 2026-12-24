//! Tab 2: History & Quarantine — plain-English event log, quarantine actions, recovery checklist.

use eframe::egui::{self, RichText, ScrollArea};
use fypos_core::{
    verify_authenticode, EventAction, EventRecord, LogStore, EVENTS_LOG_PATH, QUARANTINE_DIR,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::theme::{
    badge, card_frame, BAD_BG, BAD_FG, NEUTRAL_BG, NEUTRAL_FG, OK_BG, OK_FG, TEXT_MUTED, WARN_BG,
    WARN_FG,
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
    signature_cache: HashMap<String, bool>,
    quarantine_files: Vec<QuarantinedFile>,
    confirm_delete: Option<PathBuf>,
    show_checklist: bool,
    status_message: Option<String>,
}

impl HistoryTab {
    pub fn new() -> Self {
        let mut this = Self {
            events: Vec::new(),
            signature_cache: HashMap::new(),
            quarantine_files: Vec::new(),
            confirm_delete: None,
            show_checklist: false,
            status_message: None,
        };
        this.refresh();
        this
    }

    pub fn refresh(&mut self) {
        let store = LogStore::new(EVENTS_LOG_PATH);
        let mut events = store.read_all().unwrap_or_default();
        events.reverse(); // Newest first.

        // Cache Authenticode check once per unique executable path on disk.
        for ev in &events {
            if !self.signature_cache.contains_key(&ev.file_path) {
                let p = Path::new(&ev.file_path);
                if p.exists() && p.is_file() {
                    let sig = verify_authenticode(p);
                    self.signature_cache.insert(ev.file_path.clone(), sig.is_valid);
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
                let stripped = raw_name
                    .strip_suffix(".quarantined")
                    .unwrap_or(&raw_name);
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
        self.quarantine_files = qfiles;
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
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
                if ui.button(RichText::new(checklist_label).color(WARN_FG)).clicked() {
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

        if let Some(msg) = &self.status_message {
            ui.label(RichText::new(msg).color(TEXT_MUTED).small());
            ui.add_space(4.0_f32);
        }

        let available_h = ui.available_height().max(220.0_f32);
        let events_h = (available_h * 0.62_f32).max(120.0_f32);
        let quarantine_h = (available_h - events_h - 16.0_f32).max(100.0_f32);

        // Events panel.
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Detection History").strong());
                ui.label(RichText::new(EVENTS_LOG_PATH).color(TEXT_MUTED).small().monospace());
            });
            ui.add_space(6.0_f32);
            ui.separator();
            ui.add_space(4.0_f32);

            ScrollArea::vertical()
                .id_salt("history_events_scroll")
                .max_height((events_h - 48.0_f32).max(80.0_f32))
                .show(ui, |ui| {
                    if self.events.is_empty() {
                        ui.label(RichText::new("No decoy hits recorded yet.").color(TEXT_MUTED));
                        return;
                    }

                    for ev in &self.events {
                        let proc_label = if ev.process_name.is_empty() {
                            Path::new(&ev.file_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| ev.file_path.clone())
                        } else {
                            ev.process_name.clone()
                        };
                        let plain_line = format!("{proc_label} → opened {} decoy", ev.decoy_touched);
                        let path_lower = ev.file_path.to_ascii_lowercase();
                        let unsigned = self.signature_cache.get(&ev.file_path) == Some(&false);

                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&plain_line).strong());
                            match ev.action {
                                EventAction::Frozen => badge(ui, "frozen", BAD_FG, BAD_BG),
                                EventAction::Quarantined => badge(ui, "quarantined", BAD_FG, BAD_BG),
                                EventAction::AllowedWhitelisted => badge(ui, "whitelisted", OK_FG, OK_BG),
                                EventAction::Logged => badge(ui, "logged", NEUTRAL_FG, NEUTRAL_BG),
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

                        let hash_short = ev
                            .sha256
                            .as_deref()
                            .map(|h| format!("sha256:{}", &h[..12.min(h.len())]))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!(
                                "{}  |  {}  {}",
                                ev.timestamp, ev.file_path, hash_short
                            ))
                            .color(TEXT_MUTED)
                            .monospace()
                            .small(),
                        );
                        if let Some(parent) = &ev.parent_process {
                            ui.label(
                                RichText::new(format!("parent: {parent}"))
                                    .color(TEXT_MUTED)
                                    .small(),
                            );
                        }
                        if let Some(cmd) = &ev.command_line {
                            ui.label(
                                RichText::new(format!("cmd: {cmd}"))
                                    .color(TEXT_MUTED)
                                    .monospace()
                                    .small(),
                            );
                        }
                        ui.separator();
                    }
                });
        });

        ui.add_space(8.0_f32);

        // Quarantine panel.
        let mut restore_req: Option<QuarantinedFile> = None;
        let mut delete_exec: Option<PathBuf> = None;

        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Quarantine").strong());
                ui.label(RichText::new(QUARANTINE_DIR).color(TEXT_MUTED).small().monospace());
            });
            ui.add_space(6.0_f32);
            ui.separator();
            ui.add_space(4.0_f32);

            ScrollArea::vertical()
                .id_salt("quarantine_files_scroll")
                .max_height((quarantine_h - 48.0_f32).max(60.0_f32))
                .show(ui, |ui| {
                    if self.quarantine_files.is_empty() {
                        ui.label(RichText::new("Quarantine folder is empty.").color(TEXT_MUTED));
                        return;
                    }

                    for qf in &self.quarantine_files {
                        let confirming =
                            self.confirm_delete.as_deref() == Some(qf.quarantined_path.as_path());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&qf.display_name).strong());
                            ui.label(
                                RichText::new(format!("({} bytes)", qf.size_bytes))
                                    .color(TEXT_MUTED)
                                    .small(),
                            );
                            badge(ui, "quarantined", BAD_FG, BAD_BG);

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if confirming {
                                    if ui
                                        .button(RichText::new("Confirm Delete").color(BAD_FG))
                                        .clicked()
                                    {
                                        delete_exec = Some(qf.quarantined_path.clone());
                                    }
                                    if ui.button("Cancel").clicked() {
                                        self.confirm_delete = None;
                                    }
                                    ui.label(
                                        RichText::new("Permanent!").color(BAD_FG).small(),
                                    );
                                } else {
                                    if ui
                                        .button(RichText::new("Delete for good").color(BAD_FG))
                                        .clicked()
                                    {
                                        self.confirm_delete = Some(qf.quarantined_path.clone());
                                    }
                                    if ui.button("Restore").clicked() {
                                        restore_req = Some(qf.clone());
                                    }
                                }
                            });
                        });
                        ui.separator();
                    }
                });
        });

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
