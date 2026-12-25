//! Tab 1: Decoys — searchable collapsible categories, Arm recommended preview,
//! readable names (same IDs), state-valid actions, real local-time Last Verified, no clipping.

use eframe::egui::{self, RichText, ScrollArea, Stroke};
use fypos_core::{
    now_local_display, Config, DecoyManager, DecoyManifest, DecoySpec, DetectedDecoy, PathContext,
    RemoveOutcome, VerifyOutcome, DECOY_MANIFEST_PATH,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use crate::icons::IconCache;
use crate::theme::{
    badge, card_frame, display_name_for_decoy, toggle_switch, ACCENT, BAD_BG, BAD_FG, BORDER,
    NEUTRAL_BG, NEUTRAL_FG, OK_BG, OK_FG, SURFACE, TEXT_MUTED, WARN_BG, WARN_FG,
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
    display_name: String,
    state: DecoyState,
    enabled: bool,
    detail_note: Option<String>,
    last_verified_local: Option<String>,
}

#[derive(Debug, Clone)]
struct RecommendedPreviewItem {
    decoy_id: String,
    display_name: String,
    to_create: Vec<PathBuf>,
    to_skip_existing: Vec<PathBuf>,
}

pub struct DecoysTab {
    base_spec: DecoySpec,
    spec_load_error: Option<String>,
    manifest: DecoyManifest,
    path_ctx: PathContext,
    rows: Vec<DecoyRow>,
    selected_id: Option<String>,
    search: String,
    show_uninstalled: bool,
    include_uninstalled_recommended: bool,
    last_verified_by_id: HashMap<String, String>,
    last_refresh_local: String,
    recommended_preview: Option<Vec<RecommendedPreviewItem>>,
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
            search: String::new(),
            show_uninstalled: false,
            include_uninstalled_recommended: false,
            last_verified_by_id: HashMap::new(),
            last_refresh_local: "Never".to_string(),
            recommended_preview: None,
            status_message: None,
        };
        this.refresh(config);
        this
    }

    pub fn set_show_uninstalled(&mut self, show: bool) {
        self.show_uninstalled = show;
    }

    pub fn set_search(&mut self, query: String) {
        self.search = query;
    }

    pub fn refresh(&mut self, config: &Config) {
        self.manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        let detected = manager.detect_all(&self.path_ctx);
        let verified_now = now_local_display();

        let mut rows = Vec::with_capacity(detected.len());
        for det in detected {
            let tracked = self.manifest.files_for_decoy(&det.id);
            let (state, detail_note, last_verified_local) = if tracked.is_empty() {
                (
                    DecoyState::NotSet,
                    None,
                    self.last_verified_by_id.get(&det.id).cloned(),
                )
            } else {
                let report = manager.verify_decoy(&det.id, &self.manifest);
                self.last_verified_by_id
                    .insert(det.id.clone(), verified_now.clone());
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
                        Some(format!(
                            "{verified} ok, {modified} modified, {missing} missing"
                        )),
                        Some(verified_now.clone()),
                    )
                } else if verified < det.resolved_files.len() {
                    (
                        DecoyState::Partial,
                        Some(format!(
                            "{verified}/{} files armed",
                            det.resolved_files.len()
                        )),
                        Some(verified_now.clone()),
                    )
                } else {
                    (DecoyState::Armed, None, Some(verified_now.clone()))
                }
            };

            let display_name = display_name_for_decoy(&det.id);
            let enabled = !tracked.is_empty();
            rows.push(DecoyRow {
                detected: det,
                display_name,
                state,
                enabled,
                detail_note,
                last_verified_local,
            });
        }

        if self.selected_id.is_none() {
            self.selected_id = rows.first().map(|r| r.detected.id.clone());
        }
        self.rows = rows;
        self.last_refresh_local = verified_now;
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
                        RemoveOutcome::Removed { .. } => removed_count += 1,
                        RemoveOutcome::SkippedModified { .. } => skipped_count += 1,
                        RemoveOutcome::AlreadyMissing { .. } => {}
                    }
                }
            }
        }
        let _ = self.manifest.save(DECOY_MANIFEST_PATH);
        self.refresh(config);
        format!("Removed {removed_count} decoy file(s); skipped {skipped_count} modified file(s).")
    }

    fn build_recommended_preview(&self) -> Vec<RecommendedPreviewItem> {
        let mut items = Vec::new();
        for row in &self.rows {
            if row.state == DecoyState::Armed {
                continue;
            }
            if !is_recommended_eligible(
                row.detected.default,
                &row.detected.category,
                row.detected.is_embedded,
                row.detected.is_app_installed,
                self.include_uninstalled_recommended,
            ) {
                continue;
            }

            let mut to_create = Vec::new();
            let mut to_skip_existing = Vec::new();
            for file in &row.detected.resolved_files {
                if file.path.exists() {
                    if self.manifest.get_by_path(&file.path).is_none() {
                        to_skip_existing.push(file.path.clone());
                    }
                } else {
                    to_create.push(file.path.clone());
                }
            }
            if !to_create.is_empty() || !to_skip_existing.is_empty() {
                items.push(RecommendedPreviewItem {
                    decoy_id: row.detected.id.clone(),
                    display_name: row.display_name.clone(),
                    to_create,
                    to_skip_existing,
                });
            }
        }
        items
    }

    fn arm_recommended(&mut self, config: &Config) {
        let Some(preview) = self.recommended_preview.take() else {
            return;
        };
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        let mut planted_files = 0usize;
        let mut skipped_files = 0usize;
        for item in &preview {
            if let Ok(report) =
                manager.plant_decoy(&item.decoy_id, &self.path_ctx, &mut self.manifest)
            {
                for o in report.outcomes {
                    match o {
                        fypos_core::PlantFileOutcome::Planted { .. } => planted_files += 1,
                        fypos_core::PlantFileOutcome::SkippedExisting { .. } => skipped_files += 1,
                        fypos_core::PlantFileOutcome::AlreadyPlanted { .. } => {}
                    }
                }
            }
        }
        let _ = self.manifest.save(DECOY_MANIFEST_PATH);
        self.status_message = Some(format!(
            "Armed recommended decoys: created {planted_files} file(s), skipped {skipped_files} existing real file(s)."
        ));
        self.refresh(config);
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
                        "Updated '{}' ({} file outcome(s)).",
                        display_name_for_decoy(decoy_id),
                        report.outcomes.len()
                    ));
                }
            }
            Err(err) => {
                self.status_message = Some(format!("Arm failed for '{decoy_id}': {err}"));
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
                        "Removed '{}' ({} file outcome(s)).",
                        display_name_for_decoy(decoy_id),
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

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        icons: &mut IconCache,
        save_config: &mut bool,
    ) {
        if let Some(err) = &self.spec_load_error {
            card_frame().show(ui, |ui| {
                ui.label(
                    RichText::new(format!("Could not load specs/decoys.toml: {err}")).color(BAD_FG),
                );
            });
            ui.add_space(8.0_f32);
        }

        // Top toolbar: Arm recommended, search, show uninstalled toggle.
        let mut open_preview = false;
        let mut confirm_preview = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Arm recommended").clicked() {
                open_preview = true;
            }
            ui.separator();
            ui.label(RichText::new("Search:").color(TEXT_MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(190.0_f32)
                    .hint_text("Filter decoys..."),
            );
            ui.checkbox(&mut self.show_uninstalled, "Show uninstalled apps");
        });
        if open_preview {
            self.recommended_preview = Some(self.build_recommended_preview());
        }
        ui.add_space(8.0_f32);

        // Non-overwriting preview card for Arm recommended.
        let mut cancel_preview = false;
        let mut rebuild_preview = false;
        if let Some(preview) = &self.recommended_preview {
            let total_create: usize = preview.iter().map(|i| i.to_create.len()).sum();
            let total_skip: usize = preview.iter().map(|i| i.to_skip_existing.len()).sum();
            card_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Preview: Arm Recommended").strong());
                    badge(ui, &format!("{total_create} new file(s)"), OK_FG, OK_BG);
                    if total_skip > 0 {
                        badge(
                            ui,
                            &format!("{total_skip} skipped (real files protected)"),
                            WARN_FG,
                            WARN_BG,
                        );
                    }
                });
                ui.label(
                    RichText::new("Existing files not planted by FYPOS are NEVER overwritten.")
                        .color(TEXT_MUTED),
                );
                if ui
                    .checkbox(
                        &mut self.include_uninstalled_recommended,
                        "Also create honeypot folders for uninstalled apps",
                    )
                    .changed()
                {
                    rebuild_preview = true;
                }
                ui.add_space(4.0_f32);
                ScrollArea::vertical()
                    .id_salt("recommended_preview_scroll")
                    .max_height(150.0_f32)
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            if preview.is_empty() {
                                ui.label(
                                    RichText::new(
                                        "All recommended decoys for this scope are already armed.",
                                    )
                                    .color(OK_FG),
                                );
                            }
                            for item in preview {
                                ui.label(RichText::new(&item.display_name).strong());
                                for p in &item.to_create {
                                    ui.label(
                                        RichText::new(format!("  + {}", p.display()))
                                            .color(OK_FG)
                                            .monospace(),
                                    );
                                }
                                for p in &item.to_skip_existing {
                                    ui.label(
                                        RichText::new(format!(
                                            "  ~ SKIP (exists): {}",
                                            p.display()
                                        ))
                                        .color(WARN_FG)
                                        .monospace(),
                                    );
                                }
                            }
                        });
                    });
                ui.add_space(6.0_f32);
                ui.horizontal(|ui| {
                    if total_create > 0 && ui.button("Confirm & Arm").clicked() {
                        confirm_preview = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel_preview = true;
                    }
                });
            });
            ui.add_space(8.0_f32);
        }
        if rebuild_preview {
            self.recommended_preview = Some(self.build_recommended_preview());
        }
        if cancel_preview {
            self.recommended_preview = None;
        }
        if confirm_preview {
            self.arm_recommended(config);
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

        let mut pending_toggle: Option<(String, bool)> = None;
        let mut pending_plant: Option<String> = None;
        let mut pending_remove: Option<(String, bool)> = None;
        let mut pending_override: Option<(String, Option<String>)> = None;
        let mut do_refresh = false;

        let search_lower = self.search.trim().to_ascii_lowercase();
        let available_h = (ui.available_height() - 56.0_f32).max(200.0_f32);
        let col_gap = 12.0_f32;
        let left_w = ((ui.available_width() - col_gap) * 0.50_f32).max(300.0_f32);
        let right_w = (ui.available_width() - left_w - col_gap).max(260.0_f32);

        ui.horizontal_top(|ui| {
            // Left: collapsible categorized list stacked vertically at full column width.
            ui.allocate_ui_with_layout(
                egui::vec2(left_w, available_h),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width((left_w - 28.0_f32).max(220.0_f32));
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Decoys & Detected Apps").strong());
                            ui.label(
                                RichText::new(format!("({total_count} total)")).color(TEXT_MUTED),
                            );
                        });
                        ui.add_space(6.0_f32);
                        ui.separator();
                        ui.add_space(4.0_f32);

                        let mut by_category: BTreeMap<String, Vec<usize>> = BTreeMap::new();
                        for (idx, row) in self.rows.iter().enumerate() {
                            let is_standalone = row.detected.category == "Files"
                                || row.detected.category == "Credentials";
                            let visible_by_install = self.show_uninstalled
                                || is_standalone
                                || row.detected.is_app_installed
                                || row.state != DecoyState::NotSet
                                || !search_lower.is_empty();
                            if !visible_by_install {
                                continue;
                            }
                            if !search_lower.is_empty() {
                                let hit = row
                                    .display_name
                                    .to_ascii_lowercase()
                                    .contains(&search_lower)
                                    || row.detected.id.to_ascii_lowercase().contains(&search_lower)
                                    || row
                                        .detected
                                        .category
                                        .to_ascii_lowercase()
                                        .contains(&search_lower)
                                    || row.detected.resolved_files.iter().any(|f| {
                                        f.path
                                            .to_string_lossy()
                                            .to_ascii_lowercase()
                                            .contains(&search_lower)
                                    });
                                if !hit {
                                    continue;
                                }
                            }
                            by_category
                                .entry(row.detected.category.clone())
                                .or_default()
                                .push(idx);
                        }

                        ScrollArea::vertical()
                            .id_salt("decoys_list_scroll")
                            .auto_shrink([false, false])
                            .max_height((available_h - 60.0_f32).max(120.0_f32))
                            .show(ui, |ui| {
                                ui.vertical(|ui| {
                                    if by_category.is_empty() {
                                        ui.label(
                                            RichText::new("No decoys match the current filter.")
                                                .color(TEXT_MUTED),
                                        );
                                        return;
                                    }

                                    let row_inner_w =
                                        (ui.available_width() - 12.0_f32).max(180.0_f32);
                                    for (category, indices) in by_category {
                                        egui::CollapsingHeader::new(
                                            RichText::new(format!(
                                                "{category} ({})",
                                                indices.len()
                                            ))
                                            .strong(),
                                        )
                                        .default_open(true)
                                        .show(ui, |ui| {
                                            for idx in indices {
                                                let row = &mut self.rows[idx];
                                                let is_selected = self.selected_id.as_deref()
                                                    == Some(&row.detected.id);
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
                                                    .inner_margin(egui::Margin::symmetric(
                                                        8.0_f32, 6.0_f32,
                                                    ))
                                                    .show(ui, |ui| {
                                                        ui.set_min_width(row_inner_w);
                                                        ui.horizontal(|ui| {
                                                            if toggle_switch(ui, &mut row.enabled) {
                                                                pending_toggle = Some((
                                                                    row.detected.id.clone(),
                                                                    row.enabled,
                                                                ));
                                                            }
                                                            icons.show(
                                                                ui,
                                                                &row.detected.id,
                                                                Some(&row.detected.category),
                                                                TEXT_MUTED,
                                                            );
                                                            let label =
                                                                if row.detected.is_app_installed {
                                                                    RichText::new(&row.display_name)
                                                                        .strong()
                                                                } else {
                                                                    RichText::new(&row.display_name)
                                                                };
                                                            if ui
                                                                .selectable_label(
                                                                    is_selected,
                                                                    label,
                                                                )
                                                                .clicked()
                                                            {
                                                                self.selected_id =
                                                                    Some(row.detected.id.clone());
                                                            }
                                                            ui.with_layout(
                                                                egui::Layout::right_to_left(
                                                                    egui::Align::Center,
                                                                ),
                                                                |ui| {
                                                                    let (fg, bg) =
                                                                        row.state.colors();
                                                                    badge(
                                                                        ui,
                                                                        row.state.label(),
                                                                        fg,
                                                                        bg,
                                                                    );
                                                                },
                                                            );
                                                        });
                                                    });
                                                ui.add_space(4.0_f32);
                                            }
                                        });
                                        ui.add_space(4.0_f32);
                                    }
                                });
                            });
                    });
                },
            );

            ui.add_space(col_gap);

            // Right: inspector panel with wrapped paths and state-valid actions.
            ui.allocate_ui_with_layout(
                egui::vec2(right_w, available_h),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width((right_w - 28.0_f32).max(200.0_f32));
                        ui.label(RichText::new("Inspector").strong());
                        ui.add_space(6.0_f32);
                        ui.separator();
                        ui.add_space(8.0_f32);

                        let selected = self
                            .selected_id
                            .as_deref()
                            .and_then(|id| self.rows.iter().find(|r| r.detected.id == id));

                        let Some(row) = selected else {
                            ui.label(
                                RichText::new("Select a decoy from the list.").color(TEXT_MUTED),
                            );
                            return;
                        };

                        ui.horizontal_wrapped(|ui| {
                            icons.show(
                                ui,
                                &row.detected.id,
                                Some(&row.detected.category),
                                TEXT_MUTED,
                            );
                            ui.heading(&row.display_name);
                            let (fg, bg) = row.state.colors();
                            badge(ui, row.state.label(), fg, bg);
                            if row.detected.is_app_installed {
                                badge(ui, "detected", OK_FG, OK_BG);
                            }
                        });
                        ui.label(
                            RichText::new(format!("ID: {}", row.detected.id))
                                .color(TEXT_MUTED)
                                .monospace(),
                        );

                        if let Some(note) = &row.detail_note {
                            ui.add_space(2.0_f32);
                            ui.label(RichText::new(note).color(WARN_FG));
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
                                let verified_label = row
                                    .last_verified_local
                                    .as_deref()
                                    .unwrap_or("Not yet verified");
                                ui.label(RichText::new(verified_label).monospace());
                                ui.end_row();

                                ui.label(RichText::new("Location").color(TEXT_MUTED));
                                ui.horizontal_wrapped(|ui| {
                                    if let Some(custom) =
                                        config.custom_decoy_paths.get(&row.detected.id)
                                    {
                                        ui.label(RichText::new(custom).monospace());
                                        if ui.button("Reset").clicked() {
                                            pending_override =
                                                Some((row.detected.id.clone(), None));
                                        }
                                    } else {
                                        ui.label(RichText::new("Auto-detected").color(TEXT_MUTED));
                                    }
                                    if ui.button("Browse...").clicked() {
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
                        ui.label(RichText::new("Exact Path(s) on Disk").color(TEXT_MUTED));
                        ui.add_space(4.0_f32);
                        ScrollArea::vertical()
                            .id_salt("decoy_paths_scroll")
                            .max_height((available_h - 270.0_f32).max(80.0_f32))
                            .show(ui, |ui| {
                                for file in &row.detected.resolved_files {
                                    let path_str = file.path.to_string_lossy();
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(path_str.as_ref()).monospace(),
                                        )
                                        .wrap(),
                                    );
                                }
                            });

                        ui.add_space(12.0_f32);
                        // Only show valid actions for the decoy's current state.
                        ui.horizontal_wrapped(|ui| match row.state {
                            DecoyState::NotSet => {
                                if ui.button("Arm").clicked() {
                                    pending_plant = Some(row.detected.id.clone());
                                }
                            }
                            DecoyState::Armed => {
                                if ui.button("Remove").clicked() {
                                    pending_remove = Some((row.detected.id.clone(), false));
                                }
                            }
                            DecoyState::Partial => {
                                if ui.button("Arm missing").clicked() {
                                    pending_plant = Some(row.detected.id.clone());
                                }
                                if ui.button("Remove").clicked() {
                                    pending_remove = Some((row.detected.id.clone(), false));
                                }
                            }
                            DecoyState::Tampered => {
                                if ui.button("Replant").clicked() {
                                    pending_plant = Some(row.detected.id.clone());
                                }
                                if ui.button("Remove").clicked() {
                                    pending_remove = Some((row.detected.id.clone(), false));
                                }
                                if ui
                                    .button(RichText::new("Force Remove").color(BAD_FG))
                                    .clicked()
                                {
                                    pending_remove = Some((row.detected.id.clone(), true));
                                }
                            }
                        });

                        if let Some(msg) = &self.status_message {
                            ui.add_space(8.0_f32);
                            ui.add(egui::Label::new(RichText::new(msg).color(TEXT_MUTED)).wrap());
                        }
                    });
                },
            );
        });

        ui.add_space(8.0_f32);

        // Bottom health-check bar.
        card_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let (fg, bg) = if tampered_count > 0 {
                    (BAD_FG, BAD_BG)
                } else if armed_count > 0 {
                    (OK_FG, OK_BG)
                } else {
                    (NEUTRAL_FG, NEUTRAL_BG)
                };
                badge(ui, &format!("{armed_count} / {total_count} armed"), fg, bg);
                if tampered_count > 0 {
                    badge(ui, &format!("{tampered_count} tampered"), BAD_FG, BAD_BG);
                }
                ui.label(
                    RichText::new(format!("Refreshed {}", self.last_refresh_local))
                        .color(TEXT_MUTED),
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
        if let Some(id) = pending_plant {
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

/// Decide whether a decoy belongs in the "Arm recommended" preview.
///
/// By default (`include_uninstalled = false`), only generic credential/file lures
/// (`Files` / `Credentials`) and detected/installed apps are queued.
/// Uninstalled app honeypots are included only when explicitly opted in.
fn is_recommended_eligible(
    is_default: bool,
    category: &str,
    is_embedded: bool,
    is_app_installed: bool,
    include_uninstalled: bool,
) -> bool {
    let is_generic_lure = category == "Files" || category == "Credentials";
    if is_generic_lure {
        return true;
    }
    if !is_default {
        return false;
    }
    if is_embedded {
        return is_app_installed;
    }
    is_app_installed || include_uninstalled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommended_scope_excludes_uninstalled_apps_by_default() {
        // Generic credential/file lures always included (including SSH, AWS, Git, Desktop/Docs).
        assert!(is_recommended_eligible(true, "Files", false, false, false));
        assert!(is_recommended_eligible(
            true,
            "Credentials",
            false,
            false,
            false
        ));
        assert!(is_recommended_eligible(
            false,
            "Credentials",
            false,
            false,
            false
        ));

        // Uninstalled apps (e.g. Exodus, Electrum, Atomic, Telegram) excluded by default.
        assert!(!is_recommended_eligible(
            true, "Wallets", false, false, false
        ));
        assert!(!is_recommended_eligible(true, "Apps", false, false, false));
        assert!(!is_recommended_eligible(
            true, "Browsers", false, false, false
        ));

        // Installed apps included by default.
        assert!(is_recommended_eligible(true, "Apps", false, true, false));
        assert!(is_recommended_eligible(true, "Browsers", true, true, false));

        // Opt-in checkbox includes non-embedded uninstalled honeypots, never uninstalled embedded.
        assert!(is_recommended_eligible(true, "Wallets", false, false, true));
        assert!(is_recommended_eligible(true, "Apps", false, false, true));
        assert!(!is_recommended_eligible(
            true, "Browsers", true, false, true
        ));
    }
}
