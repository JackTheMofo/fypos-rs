//! Tab 3: Startup — baseline/diff viewer, suspicious entry badges, Disable/Remove & Trust actions.

use eframe::egui::{self, RichText, ScrollArea};
use fypos_core::{
    diff_baselines, list_startup_backups, restore_startup_backup, save_startup_backup,
    scan_system_startup, PathContext, StartupBackup, StartupBaseline, StartupDiff, StartupEntry,
    StartupSource, STARTUP_BACKUP_DIR, STARTUP_BASELINE_PATH, STARTUP_DIFF_PATH,
};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::theme::{
    badge, card_frame, BAD_BG, BAD_FG, NEUTRAL_BG, NEUTRAL_FG, OK_BG, OK_FG, TEXT_MUTED, WARN_BG,
    WARN_FG,
};

pub struct StartupTab {
    baseline: Option<StartupBaseline>,
    diff: Option<StartupDiff>,
    backups: Vec<StartupBackup>,
    confirm_disable: Option<StartupEntry>,
    confirm_restore_backup: Option<String>,
    path_ctx: PathContext,
    status_message: Option<String>,
}

impl StartupTab {
    pub fn new() -> Self {
        let mut this = Self {
            baseline: None,
            diff: None,
            backups: Vec::new(),
            confirm_disable: None,
            confirm_restore_backup: None,
            path_ctx: PathContext::from_system(),
            status_message: None,
        };
        this.reload();
        this
    }

    pub fn reload(&mut self) {
        self.baseline = StartupBaseline::load(STARTUP_BASELINE_PATH).ok();
        self.diff = StartupDiff::load(STARTUP_DIFF_PATH).ok();
        self.backups = list_startup_backups(Path::new(STARTUP_BACKUP_DIR));
    }

    fn scan_now(&mut self) {
        let current = scan_system_startup(&self.path_ctx);
        match &self.baseline {
            None => {
                if let Err(err) = current.save(STARTUP_BASELINE_PATH) {
                    self.status_message = Some(format!("Failed to save baseline: {err}"));
                    return;
                }
                let diff = diff_baselines(&current, &current, &self.path_ctx);
                let _ = diff.save(STARTUP_DIFF_PATH);
                self.status_message = Some(format!(
                    "Captured initial baseline ({} entries).",
                    current.entries.len()
                ));
                self.baseline = Some(current);
                self.diff = Some(diff);
            }
            Some(base) => {
                let diff = diff_baselines(base, &current, &self.path_ctx);
                if let Err(err) = diff.save(STARTUP_DIFF_PATH) {
                    self.status_message = Some(format!("Failed to save diff: {err}"));
                } else {
                    self.status_message = Some(format!(
                        "Scan complete: {} added, {} modified, {} suspicious.",
                        diff.added.len(),
                        diff.modified.len(),
                        diff.suspicious.len()
                    ));
                }
                self.diff = Some(diff);
            }
        }
    }

    fn trust_entry(&mut self, entry: &StartupEntry) {
        let mut base = self.baseline.clone().unwrap_or_default();
        let target_key = entry.key();
        if let Some(existing) = base.entries.iter_mut().find(|e| e.key() == target_key) {
            *existing = entry.clone();
        } else {
            base.entries.push(entry.clone());
        }
        if let Err(err) = base.save(STARTUP_BASELINE_PATH) {
            self.status_message = Some(format!("Failed to update baseline: {err}"));
            return;
        }
        self.baseline = Some(base);
        self.status_message = Some(format!("Trusted '{}' in startup baseline.", entry.name));
        self.scan_now();
    }

    fn disable_or_remove_entry(&mut self, entry: &StartupEntry) {
        // Always save a restorable backup BEFORE modifying Registry/Startup/Task state.
        let backup = match save_startup_backup(entry, Path::new(STARTUP_BACKUP_DIR)) {
            Ok(b) => b,
            Err(err) => {
                self.status_message = Some(format!(
                    "Aborted '{}': failed to save backup ({err}).",
                    entry.name
                ));
                return;
            }
        };

        let result = match entry.source {
            StartupSource::RegistryHkcuRun => delete_reg_value(
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                &entry.name,
            ),
            StartupSource::RegistryHkcuRunOnce => delete_reg_value(
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                &entry.name,
            ),
            StartupSource::RegistryHklmRun => delete_reg_value(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                &entry.name,
            ),
            StartupSource::RegistryHklmRunOnce => delete_reg_value(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                &entry.name,
            ),
            StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
                let p = Path::new(&entry.command);
                fs::remove_file(p).map_err(|e| format!("failed to remove {}: {e}", p.display()))
            }
            StartupSource::ScheduledTask => match Command::new("schtasks")
                .args(["/Change", "/TN", &entry.name, "/DISABLE"])
                .status()
            {
                Ok(status) if status.success() => Ok(()),
                Ok(status) => Err(format!(
                    "schtasks exited with {status} (elevation may be required)"
                )),
                Err(e) => Err(format!("failed to run schtasks: {e}")),
            },
        };

        match result {
            Ok(()) => {
                self.status_message = Some(format!(
                    "Disabled/removed '{}' (backup saved as {}).",
                    entry.name, backup.id
                ));
                self.confirm_disable = None;
                self.reload();
                self.scan_now();
            }
            Err(err) => {
                self.status_message = Some(format!(
                    "Action failed for '{}' (backup retained as {}): {err}",
                    entry.name, backup.id
                ));
                self.confirm_disable = None;
                self.reload();
            }
        }
    }

    fn restore_backup(&mut self, backup: &StartupBackup) {
        match restore_startup_backup(backup, Path::new(STARTUP_BACKUP_DIR)) {
            Ok(()) => {
                self.status_message = Some(format!("Restored '{}'.", backup.entry.name));
                self.confirm_restore_backup = None;
                self.reload();
                self.scan_now();
            }
            Err(err) => {
                self.status_message =
                    Some(format!("Restore failed for '{}': {err}", backup.entry.name));
                self.confirm_restore_backup = None;
            }
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Startup");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Scan now").clicked() {
                    self.scan_now();
                }
                if ui.button("Reload").clicked() {
                    self.reload();
                }
            });
        });

        ui.add_space(4.0_f32);
        let base_ts = self
            .baseline
            .as_ref()
            .map(|b| b.captured_at.as_str())
            .unwrap_or("Not captured yet");
        let scan_ts = self
            .diff
            .as_ref()
            .map(|d| d.scanned_at.as_str())
            .unwrap_or("Never");
        ui.label(
            RichText::new(format!("Baseline: {base_ts}   |   Last scan: {scan_ts}"))
                .color(TEXT_MUTED),
        );
        if let Some(msg) = &self.status_message {
            ui.label(RichText::new(msg).color(TEXT_MUTED));
        }
        ui.add_space(8.0_f32);

        let mut trust_req: Option<StartupEntry> = None;
        let mut disable_exec: Option<StartupEntry> = None;
        let mut restore_exec: Option<StartupBackup> = None;

        // Confirmation bar for Disable / Remove showing the exact target.
        if let Some(target) = self.confirm_disable.clone() {
            card_frame().show(ui, |ui| {
                ui.label(
                    RichText::new("Confirm Disable / Remove (backup will be saved first)")
                        .color(BAD_FG)
                        .strong(),
                );
                ui.label(format!(
                    "Target: {} - {}",
                    target.source.label(),
                    target.name
                ));
                ui.label(RichText::new(&target.command).monospace().color(TEXT_MUTED));
                ui.add_space(4.0_f32);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("Confirm Disable / Remove").color(BAD_FG))
                        .clicked()
                    {
                        disable_exec = Some(target);
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_disable = None;
                    }
                });
            });
            ui.add_space(8.0_f32);
        }

        ScrollArea::vertical()
            .id_salt("startup_tab_scroll")
            .show(ui, |ui| {
                // Suspicious & newly added entries card.
                card_frame().show(ui, |ui| {
                    let has_scan = self.diff.is_some() && self.baseline.is_some();
                    let susp_count = self.diff.as_ref().map(|d| d.suspicious.len()).unwrap_or(0);
                    let added_count = self.diff.as_ref().map(|d| d.added.len()).unwrap_or(0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("New & Suspicious Entries").strong());
                        if !has_scan {
                            badge(ui, "Not scanned", NEUTRAL_FG, NEUTRAL_BG);
                        } else if susp_count > 0 {
                            badge(ui, &format!("{susp_count} suspicious"), BAD_FG, BAD_BG);
                        } else if added_count > 0 {
                            badge(ui, &format!("{added_count} new"), WARN_FG, WARN_BG);
                        } else {
                            badge(ui, "clean", OK_FG, OK_BG);
                        }
                    });
                    ui.add_space(6.0_f32);
                    ui.separator();
                    ui.add_space(4.0_f32);

                    let Some(diff) = &self.diff else {
                        ui.label(
                            RichText::new(
                                "Not scanned yet. Click 'Scan now' to capture a startup baseline.",
                            )
                            .color(TEXT_MUTED),
                        );
                        return;
                    };

                    if diff.suspicious.is_empty()
                        && diff.added.is_empty()
                        && diff.modified.is_empty()
                    {
                        ui.label(
                            RichText::new("No new or suspicious persistence entries detected.")
                                .color(OK_FG),
                        );
                        return;
                    }

                    for susp in &diff.suspicious {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&susp.entry.name).strong());
                            badge(ui, "SUSPICIOUS", BAD_FG, BAD_BG);
                            render_heuristic_badges(ui, &susp.entry, &susp.reasons);
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Trust (update baseline)").clicked() {
                                        trust_req = Some(susp.entry.clone());
                                    }
                                    if ui
                                        .small_button(
                                            RichText::new("Disable / Remove").color(BAD_FG),
                                        )
                                        .clicked()
                                    {
                                        self.confirm_disable = Some(susp.entry.clone());
                                    }
                                },
                            );
                        });
                        ui.label(
                            RichText::new(format!(
                                "{}  |  {}",
                                susp.entry.source.label(),
                                susp.entry.command
                            ))
                            .color(TEXT_MUTED)
                            .monospace(),
                        );
                        ui.label(
                            RichText::new(format!("Reasons: {}", susp.reasons.join("; ")))
                                .color(WARN_FG),
                        );
                        ui.separator();
                    }

                    for added in &diff.added {
                        if diff.suspicious.iter().any(|s| s.entry.key() == added.key()) {
                            continue;
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&added.name).strong());
                            badge(ui, "NEW", WARN_FG, WARN_BG);
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Trust (update baseline)").clicked() {
                                        trust_req = Some(added.clone());
                                    }
                                    if ui.small_button("Disable / Remove").clicked() {
                                        self.confirm_disable = Some(added.clone());
                                    }
                                },
                            );
                        });
                        ui.label(
                            RichText::new(format!(
                                "{}  |  {}",
                                added.source.label(),
                                added.command
                            ))
                            .color(TEXT_MUTED)
                            .monospace(),
                        );
                        ui.separator();
                    }
                });

                ui.add_space(8.0_f32);

                // Saved backups card.
                if !self.backups.is_empty() {
                    card_frame().show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "Removed / Disabled Backups ({})",
                                self.backups.len()
                            ))
                            .strong(),
                        );
                        ui.add_space(6.0_f32);
                        ui.separator();
                        ui.add_space(4.0_f32);

                        for b in &self.backups {
                            let confirming =
                                self.confirm_restore_backup.as_deref() == Some(b.id.as_str());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(&b.entry.name).strong());
                                badge(ui, b.entry.source.label(), NEUTRAL_FG, NEUTRAL_BG);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if confirming {
                                            if ui.small_button("Confirm Restore").clicked() {
                                                restore_exec = Some(b.clone());
                                            }
                                            if ui.small_button("Cancel").clicked() {
                                                self.confirm_restore_backup = None;
                                            }
                                        } else if ui.small_button("Restore").clicked() {
                                            self.confirm_restore_backup = Some(b.id.clone());
                                        }
                                    },
                                );
                            });
                            ui.label(
                                RichText::new(format!(
                                    "Backed up {}  |  {}",
                                    b.backed_up_at, b.entry.command
                                ))
                                .color(TEXT_MUTED)
                                .monospace()
                                .small(),
                            );
                            ui.separator();
                        }
                    });
                    ui.add_space(8.0_f32);
                }

                ui.add_space(8.0_f32);

                // Saved baseline entries.
                card_frame().show(ui, |ui| {
                    let count = self.baseline.as_ref().map(|b| b.entries.len()).unwrap_or(0);
                    ui.label(RichText::new(format!("Baseline Entries ({count})")).strong());
                    ui.add_space(6.0_f32);
                    ui.separator();
                    ui.add_space(4.0_f32);

                    if let Some(base) = &self.baseline {
                        for entry in &base.entries {
                            ui.horizontal(|ui| {
                                ui.label(&entry.name);
                                badge(ui, entry.source.label(), NEUTRAL_FG, NEUTRAL_BG);
                                if entry.signature_valid == Some(true) {
                                    badge(ui, "signed", OK_FG, OK_BG);
                                } else if entry.signature_valid == Some(false) {
                                    badge(ui, "unsigned", WARN_FG, WARN_BG);
                                }
                            });
                            ui.label(
                                RichText::new(&entry.command)
                                    .color(TEXT_MUTED)
                                    .monospace()
                                    .small(),
                            );
                            ui.add_space(2.0_f32);
                        }
                    } else {
                        ui.label(RichText::new("No baseline saved yet.").color(TEXT_MUTED));
                    }
                });
            });

        if let Some(entry) = trust_req {
            self.trust_entry(&entry);
        }
        if let Some(entry) = disable_exec {
            self.disable_or_remove_entry(&entry);
        }
        if let Some(backup) = restore_exec {
            self.restore_backup(&backup);
        }
    }
}

fn render_heuristic_badges(ui: &mut egui::Ui, entry: &StartupEntry, reasons: &[String]) {
    let joined = reasons.join(" ").to_ascii_lowercase();
    if joined.contains("temp") {
        badge(ui, "Temp", WARN_FG, WARN_BG);
    }
    if joined.contains("downloads") {
        badge(ui, "Downloads", WARN_FG, WARN_BG);
    }
    if joined.contains("authenticode") || entry.signature_valid == Some(false) {
        badge(ui, "unsigned", WARN_FG, WARN_BG);
    }
    if joined.contains("powershell")
        || joined.contains("cmd.exe")
        || joined.contains("wscript")
        || joined.contains("cscript")
        || joined.contains("mshta")
    {
        badge(ui, "script", BAD_FG, BAD_BG);
    }
}

fn delete_reg_value(key: &str, value_name: &str) -> Result<(), String> {
    let status = Command::new("reg")
        .args(["delete", key, "/v", value_name, "/f"])
        .status()
        .map_err(|e| format!("failed to run reg.exe: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "reg.exe exited with {status} (elevation may be required)"
        ))
    }
}
