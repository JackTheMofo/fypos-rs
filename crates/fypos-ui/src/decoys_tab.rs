//! Tab 1: Decoys — clean table, right-hand inspector, manual Browse override, and health bar.

use eframe::egui::{self, RichText, ScrollArea, Stroke};
use fypos_core::{
    now_utc_iso8601, Config, DecoyManager, DecoyManifest, DecoySpec, DetectedDecoy, PathContext,
    VerifyOutcome, DECOY_MANIFEST_PATH,
};
use std::collections::BTreeMap;

use crate::theme::{
    badge, card_frame, toggle_switch, ACCENT, BAD_BG, BAD_FG, BORDER, NEUTRAL_BG, NEUTRAL_FG,
    OK_BG, OK_FG, SURFACE, TEXT_MUTED, WARN_BG, WARN_FG,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyState {
    Armed,
    Partial,
    NotSet,
    Tampered,
}

impl DecoyState {
    fn label(self) -> &'static str {
        match self {
            Self::Armed => "Armed",
            Self::Partial => "Partial",
            Self::NotSet => "Not Set",
            Self::Tampered => "Tampered",
        }
    }

    fn colors(self) -> (egui::Color32, egui::Color32) {
        match self {
            Self::Armed => (OK_FG, OK_BG),
            Self::Partial => (WARN_FG, WARN_BG),
            Self::NotSet => (NEUTRAL_FG, NEUTRAL_BG),
            Self::Tampered => (BAD_FG, BAD_BG),
        }
    }
}

#[derive(Debug, Clone)]
struct DecoyRow {
    detected: DetectedDecoy,
    state: DecoyState,
    enabled: bool,
    detail_note: Option<String>,
}

pub struct DecoysTab {
    base_spec: DecoySpec,
    spec_load_error: Option<String>,
    manifest: DecoyManifest,
    path_ctx: PathContext,
    rows: Vec<DecoyRow>,
    selected_id: Option<String>,
    last_verified: String,
    status_message: Option<String>,
}

impl DecoysTab {
    pub fn new(config: &Config, spec: Result<DecoySpec, String>) -> Self {
        let (base_spec, spec_load_error) = match spec {
            Ok(s) => (s, None),
            Err(e) => (DecoySpec::default(), Some(e)),
        };
        let manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
        let path_ctx = PathContext::from_system();

        let mut this = Self {
            base_spec,
            spec_load_error,
            manifest,
            path_ctx,
            rows: Vec::new(),
            selected_id: None,
            last_verified: "Never".to_string(),
            status_message: None,
        };
        this.refresh(config);
        this
    }

    pub fn refresh(&mut self, config: &Config) {
        self.manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        let detected = manager.detect_all(&self.path_ctx);

        let mut rows = Vec::with_capacity(detected.len());
        for det in detected {
            let tracked = self.manifest.files_for_decoy(&det.id);
            let (state, detail_note) = if tracked.is_empty() {
                (DecoyState::NotSet, None)
            } else {
                let report = manager.verify_decoy(&det.id, &self.manifest);
                let mut modified = 0usize;
                let mut missing = 0usize;
                let mut verified = 0usize;
                for o in &report.outcomes {
                    match o {
                        VerifyOutcome::Verified { .. } => verified += 1,
                        VerifyOutcome::Modified { .. } => modified += 1,
                        VerifyOutcome::Missing { .. } => missing += 1,
                    }
                }
                if modified > 0 || missing > 0 {
                    (
                        DecoyState::Tampered,
                        Some(format!("{verified} ok, {modified} modified, {missing} missing")),
                    )
                } else if verified < det.resolved_files.len() {
                    (
                        DecoyState::Partial,
                        Some(format!("{verified}/{} files planted", det.resolved_files.len())),
                    )
                } else {
                    (DecoyState::Armed, None)
                }
            };

            let enabled = !tracked.is_empty();
            rows.push(DecoyRow {
                detected: det,
                state,
                enabled,
                detail_note,
            });
        }

        if self.selected_id.is_none() {
            self.selected_id = rows.first().map(|r| r.detected.id.clone());
        }
        self.rows = rows;
        self.last_verified = now_utc_iso8601();
    }

    pub fn remove_all_decoys(&mut self, config: &Config) -> String {
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        let ids: Vec<String> = self.rows.iter().map(|r| r.detected.id.clone()).collect();
        let mut removed_count = 0usize;
        let mut skipped_count = 0usize;

        for id in ids {
            if let Ok(report) = manager.remove_decoy(&id, &mut self.manifest, false) {
                for o in report.outcomes {
                    match o {
                        fypos_core::RemoveOutcome::Removed { .. } => removed_count += 1,
                        fypos_core::RemoveOutcome::SkippedModified { .. } => skipped_count += 1,
                        fypos_core::RemoveOutcome::AlreadyMissing { .. } => {}
                    }
                }
            }
        }
        let _ = self.manifest.save(DECOY_MANIFEST_PATH);
        self.refresh(config);
        format!("Removed {removed_count} decoy file(s); skipped {skipped_count} modified file(s).")
    }

    fn plant(&mut self, decoy_id: &str, config: &Config) {
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        match manager.plant_decoy(decoy_id, &self.path_ctx, &mut self.manifest) {
            Ok(report) => {
                if let Err(err) = self.manifest.save(DECOY_MANIFEST_PATH) {
                    self.status_message = Some(format!("Failed to save manifest: {err}"));
                } else {
                    self.status_message = Some(format!(
                        "Planted '{decoy_id}' ({} file outcome(s)).",
                        report.outcomes.len()
                    ));
                }
            }
            Err(err) => {
                self.status_message = Some(format!("Plant failed for '{decoy_id}': {err}"));
            }
        }
        self.refresh(config);
    }

    fn remove(&mut self, decoy_id: &str, config: &Config, force: bool) {
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        match manager.remove_decoy(decoy_id, &mut self.manifest, force) {
            Ok(report) => {
                if let Err(err) = self.manifest.save(DECOY_MANIFEST_PATH) {
                    self.status_message = Some(format!("Failed to save manifest: {err}"));
                } else {
                    self.status_message = Some(format!(
                        "Removed '{decoy_id}' ({} file outcome(s)).",
                        report.outcomes.len()
                    ));
                }
            }
            Err(err) => {
                self.status_message = Some(format!("Remove failed for '{decoy_id}': {err}"));
            }
        }
        self.refresh(config);
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, config: &mut Config, save_config: &mut bool) {
        if let Some(err) = &self.spec_load_error {
            card_frame().show(ui, |ui| {
                ui.label(RichText::new(format!("Could not load specs/decoys.toml: {err}")).color(BAD_FG));
            });
            ui.add_space(8.0_f32);
        }

        let armed_count = self
            .rows
            .iter()
            .filter(|r| matches!(r.state, DecoyState::Armed | DecoyState::Partial))
            .count();
        let tampered_count = self
            .rows
            .iter()
            .filter(|r| r.state == DecoyState::Tampered)
            .count();
        let total_count = self.rows.len();

        // Bottom health-check bar reserved first so main split fills remaining height cleanly.
        let mut pending_toggle: Option<(String, bool)> = None;
        let mut pending_replant: Option<String> = None;
        let mut pending_remove: Option<(String, bool)> = None;
        let mut pending_override: Option<(String, Option<String>)> = None;
        let mut do_refresh = false;

        let available_h = (ui.available_height() - 48.0_f32).max(200.0_f32);

        ui.columns(2, |cols| {
            // Left: clean scrollable decoy list.
            cols[0].set_min_height(available_h);
            card_frame().show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Decoys & Detected Apps").strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(format!("{total_count} entries")).color(TEXT_MUTED).small());
                    });
                });
                ui.add_space(6.0_f32);
                ui.separator();
                ui.add_space(4.0_f32);

                ScrollArea::vertical()
                    .id_salt("decoys_list_scroll")
                    .max_height((available_h - 56.0_f32).max(120.0_f32))
                    .show(ui, |ui| {
                        for row in &mut self.rows {
                            let is_selected = self.selected_id.as_deref() == Some(&row.detected.id);
                            let row_stroke = if is_selected {
                                Stroke::new(1.0_f32, ACCENT)
                            } else {
                                Stroke::new(1.0_f32, BORDER)
                            };
                            let row_fill = if is_selected {
                                egui::Color32::from_rgb(16, 22, 32)
                            } else {
                                SURFACE
                            };

                            egui::Frame::none()
                                .fill(row_fill)
                                .stroke(row_stroke)
                                .rounding(egui::Rounding::same(4.0_f32))
                                .inner_margin(egui::Margin::symmetric(8.0_f32, 6.0_f32))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        if toggle_switch(ui, &mut row.enabled) {
                                            pending_toggle =
                                                Some((row.detected.id.clone(), row.enabled));
                                        }
                                        ui.add_space(4.0_f32);
                                        let label = if row.detected.is_app_installed {
                                            RichText::new(&row.detected.id).strong()
                                        } else {
                                            RichText::new(&row.detected.id)
                                        };
                                        if ui
                                            .selectable_label(is_selected, label)
                                            .clicked()
                                        {
                                            self.selected_id = Some(row.detected.id.clone());
                                        }
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let (fg, bg) = row.state.colors();
                                                badge(ui, row.state.label(), fg, bg);
                                                ui.label(
                                                    RichText::new(&row.detected.category)
                                                        .color(TEXT_MUTED)
                                                        .small(),
                                                );
                                            },
                                        );
                                    });
                                });
                            ui.add_space(4.0_f32);
                        }
                    });
            });

            // Right: inspector panel.
            cols[1].set_min_height(available_h);
            card_frame().show(&mut cols[1], |ui| {
                ui.label(RichText::new("Inspector").strong());
                ui.add_space(6.0_f32);
                ui.separator();
                ui.add_space(8.0_f32);

                let selected = self
                    .selected_id
                    .as_deref()
                    .and_then(|id| self.rows.iter().find(|r| r.detected.id == id));

                let Some(row) = selected else {
                    ui.label(RichText::new("Select a decoy from the list.").color(TEXT_MUTED));
                    return;
                };

                ui.horizontal(|ui| {
                    ui.heading(&row.detected.id);
                    let (fg, bg) = row.state.colors();
                    badge(ui, row.state.label(), fg, bg);
                    if row.detected.is_app_installed {
                        badge(ui, "detected", OK_FG, OK_BG);
                    }
                });

                if let Some(note) = &row.detail_note {
                    ui.add_space(2.0_f32);
                    ui.label(RichText::new(note).color(WARN_FG).small());
                }

                ui.add_space(10.0_f32);
                egui::Grid::new("decoy_inspector_grid")
                    .num_columns(2)
                    .spacing([12.0_f32, 6.0_f32])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Category").color(TEXT_MUTED));
                        ui.label(&row.detected.category);
                        ui.end_row();

                        ui.label(RichText::new("Kind").color(TEXT_MUTED));
                        ui.label(&row.detected.kind);
                        ui.end_row();

                        ui.label(RichText::new("Last Verified").color(TEXT_MUTED));
                        ui.label(RichText::new(&self.last_verified).monospace());
                        ui.end_row();

                        ui.label(RichText::new("Custom Override").color(TEXT_MUTED));
                        ui.horizontal(|ui| {
                            if let Some(custom) = config.custom_decoy_paths.get(&row.detected.id) {
                                ui.label(RichText::new(custom).monospace().small());
                                if ui.small_button("Reset").clicked() {
                                    pending_override = Some((row.detected.id.clone(), None));
                                }
                            } else {
                                ui.label(RichText::new("Auto-detected").color(TEXT_MUTED).small());
                            }
                            if ui.small_button("Browse…").clicked() {
                                if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                                    pending_override = Some((
                                        row.detected.id.clone(),
                                        Some(folder.to_string_lossy().to_string()),
                                    ));
                                }
                            }
                        });
                        ui.end_row();
                    });

                ui.add_space(10.0_f32);
                ui.label(RichText::new("Exact Path(s) on Disk").color(TEXT_MUTED).small());
                ui.add_space(4.0_f32);
                ScrollArea::vertical()
                    .id_salt("decoy_paths_scroll")
                    .max_height((available_h - 240.0_f32).max(80.0_f32))
                    .show(ui, |ui| {
                        for file in &row.detected.resolved_files {
                            let path_str = file.path.to_string_lossy();
                            ui.label(RichText::new(path_str.as_ref()).monospace().small());
                        }
                    });

                ui.add_space(12.0_f32);
                ui.horizontal(|ui| {
                    if ui.button("Replant").clicked() {
                        pending_replant = Some(row.detected.id.clone());
                    }
                    if ui.button("Remove").clicked() {
                        pending_remove = Some((row.detected.id.clone(), false));
                    }
                    if row.state == DecoyState::Tampered && ui.button("Force Remove").clicked() {
                        pending_remove = Some((row.detected.id.clone(), true));
                    }
                });

                if let Some(msg) = &self.status_message {
                    ui.add_space(8.0_f32);
                    ui.label(RichText::new(msg).color(TEXT_MUTED).small());
                }
            });
        });

        ui.add_space(8.0_f32);

        // Bottom health-check bar.
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                let (fg, bg) = if tampered_count > 0 {
                    (BAD_FG, BAD_BG)
                } else if armed_count > 0 {
                    (OK_FG, OK_BG)
                } else {
                    (NEUTRAL_FG, NEUTRAL_BG)
                };
                badge(
                    ui,
                    &format!("{armed_count} / {total_count} armed"),
                    fg,
                    bg,
                );
                if tampered_count > 0 {
                    badge(
                        ui,
                        &format!("{tampered_count} tampered"),
                        BAD_FG,
                        BAD_BG,
                    );
                }
                ui.label(
                    RichText::new(format!("Verified {}", self.last_verified))
                        .color(TEXT_MUTED)
                        .small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        do_refresh = true;
                    }
                });
            });
        });

        if let Some((id, enable)) = pending_toggle {
            if enable {
                self.plant(&id, config);
            } else {
                self.remove(&id, config, false);
            }
        }
        if let Some(id) = pending_replant {
            self.plant(&id, config);
        }
        if let Some((id, force)) = pending_remove {
            self.remove(&id, config, force);
        }
        if let Some((id, maybe_path)) = pending_override {
            match maybe_path {
                Some(p) => {
                    config.custom_decoy_paths.insert(id, p);
                }
                None => {
                    config.custom_decoy_paths.remove(&id);
                }
            }
            *save_config = true;
            self.refresh(config);
        }
        if do_refresh {
            self.refresh(config);
        }
    }
}

fn spec_with_overrides(base: &DecoySpec, overrides: &BTreeMap<String, String>) -> DecoySpec {
    if overrides.is_empty() {
        return base.clone();
    }
    let mut spec = base.clone();
    for entry in &mut spec.decoys {
        if let Some(custom) = overrides.get(&entry.id) {
            if entry.root.is_some() {
                entry.root = Some(custom.clone());
            }
            if entry.user_data.is_some() {
                entry.user_data = Some(custom.clone());
            }
            if entry.inside.is_some() {
                entry.inside = Some(custom.clone());
            }
            if entry.within.is_some() {
                entry.within = Some(custom.clone());
            }
            if entry.root.is_none()
                && entry.user_data.is_none()
                && entry.inside.is_none()
                && entry.within.is_none()
                && !entry.files.is_empty()
            {
                let file_name = std::path::Path::new(&entry.files[0].path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "passwords.txt".to_string());
                entry.files[0].path = format!("{custom}\\{file_name}");
            }
        }
    }
    spec
}
