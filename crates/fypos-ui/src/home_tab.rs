//! Home screen — real-time protection hero (wolf hexagon), three counts, and setup checklist.
//!
//! All state is derived strictly from real runtime data (daemon heartbeat, decoy manifest,
//! events log, startup baseline). Never shows "Protected" with zero armed decoys.

use eframe::egui::{self, RichText, ScrollArea, Stroke, TextureHandle, Vec2};
use fypos_core::ProtectionState;

use crate::theme::{
    card_frame, card_frame_bordered, draw_hexagon, heading_semi_text, heading_text,
    primary_teal_button, section_eyebrow, AMBER, BORDER, RED, TEAL_BRIGHT, TEAL_LINE, TEXT_PRIMARY,
    TEXT_SECONDARY,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeAction {
    None,
    TurnOnProtection,
    PauseProtection,
    OpenDecoys,
    OpenActivity,
    OpenStartupScan,
    OpenTestFire,
}

pub struct HomeStats {
    pub armed_decoys: usize,
    pub held_processes: usize,
    pub startup_scanned: bool,
    pub startup_entry_count: usize,
    pub self_check_passed: bool,
}

pub fn render_home(
    ui: &mut egui::Ui,
    protection_state: &ProtectionState,
    stats: &HomeStats,
    wolf_tex: Option<&TextureHandle>,
) -> HomeAction {
    let mut action = HomeAction::None;

    ScrollArea::vertical()
        .id_salt("home_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let (eyebrow, title, subtitle, border_col, accent_col) =
                status_copy(protection_state, stats.armed_decoys, stats.held_processes);

            // Hero status card with geometric hexagon + wolf mark.
            card_frame_bordered(border_col).show(ui, |ui| {
                let compact = ui.available_width() < 640.0_f32;
                if compact {
                    ui.vertical(|ui| {
                        render_wolf_hex(ui, wolf_tex, border_col, 96.0_f32);
                        ui.add_space(10.0_f32);
                        ui.label(section_eyebrow(eyebrow, accent_col));
                        ui.add_space(4.0_f32);
                        ui.label(heading_text(title, 24.0_f32));
                        ui.add_space(4.0_f32);
                        ui.label(RichText::new(subtitle).color(TEXT_SECONDARY));
                        ui.add_space(12.0_f32);
                        if let Some(act) = render_hero_button(ui, protection_state) {
                            action = act;
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        render_wolf_hex(ui, wolf_tex, border_col, 140.0_f32);
                        ui.add_space(20.0_f32);
                        ui.vertical(|ui| {
                            ui.add_space(16.0_f32);
                            ui.label(section_eyebrow(eyebrow, accent_col));
                            ui.add_space(6.0_f32);
                            ui.label(heading_text(title, 30.0_f32));
                            ui.add_space(6.0_f32);
                            ui.label(RichText::new(subtitle).color(TEXT_SECONDARY));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(act) = render_hero_button(ui, protection_state) {
                                action = act;
                            }
                        });
                    });
                }
            });

            ui.add_space(14.0_f32);

            // Three count cards.
            let card_gap = 12.0_f32;
            let count_stack = ui.available_width() < 600.0_f32;
            if count_stack {
                if render_count_card(
                    ui,
                    "Decoys armed",
                    &stats.armed_decoys.to_string(),
                    "Manage decoys",
                    TEXT_PRIMARY,
                ) {
                    action = HomeAction::OpenDecoys;
                }
                ui.add_space(10.0_f32);
                let held_col = if stats.held_processes > 0 {
                    RED
                } else {
                    TEXT_PRIMARY
                };
                if render_count_card(
                    ui,
                    "Processes held for review",
                    &stats.held_processes.to_string(),
                    "Open activity",
                    held_col,
                ) {
                    action = HomeAction::OpenActivity;
                }
                ui.add_space(10.0_f32);
                let startup_val = if stats.startup_scanned {
                    stats.startup_entry_count.to_string()
                } else {
                    "Not scanned".to_string()
                };
                if render_count_card(
                    ui,
                    "Startup entries",
                    &startup_val,
                    "Scan now",
                    TEXT_PRIMARY,
                ) {
                    action = HomeAction::OpenStartupScan;
                }
            } else {
                let col_w = (ui.available_width() - card_gap * 2.0_f32) / 3.0_f32;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(col_w, 118.0_f32),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_width(col_w);
                            if render_count_card(
                                ui,
                                "Decoys armed",
                                &stats.armed_decoys.to_string(),
                                "Manage decoys",
                                TEXT_PRIMARY,
                            ) {
                                action = HomeAction::OpenDecoys;
                            }
                        },
                    );
                    ui.add_space(card_gap);
                    ui.allocate_ui_with_layout(
                        Vec2::new(col_w, 118.0_f32),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_width(col_w);
                            let held_col = if stats.held_processes > 0 {
                                RED
                            } else {
                                TEXT_PRIMARY
                            };
                            if render_count_card(
                                ui,
                                "Processes held for review",
                                &stats.held_processes.to_string(),
                                "Open activity",
                                held_col,
                            ) {
                                action = HomeAction::OpenActivity;
                            }
                        },
                    );
                    ui.add_space(card_gap);
                    ui.allocate_ui_with_layout(
                        Vec2::new(col_w, 118.0_f32),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_width(col_w);
                            let startup_val = if stats.startup_scanned {
                                stats.startup_entry_count.to_string()
                            } else {
                                "Not scanned".to_string()
                            };
                            if render_count_card(
                                ui,
                                "Startup entries",
                                &startup_val,
                                "Scan now",
                                TEXT_PRIMARY,
                            ) {
                                action = HomeAction::OpenStartupScan;
                            }
                        },
                    );
                });
            }

            // Setup checklist — hides automatically once all steps are complete.
            let step1_done = stats.armed_decoys > 0;
            let step2_done = matches!(protection_state, ProtectionState::Protected);
            let step3_done = stats.self_check_passed;
            let step4_done = stats.startup_scanned;

            if !(step1_done && step2_done && step3_done && step4_done) {
                ui.add_space(14.0_f32);
                card_frame().show(ui, |ui| {
                    ui.label(heading_semi_text("Finish setting up", 18.0_f32));
                    ui.add_space(10.0_f32);

                    let steps = [
                        (
                            "1. Arm recommended decoys",
                            "Review files",
                            step1_done,
                            HomeAction::OpenDecoys,
                        ),
                        (
                            "2. Turn on protection (needs administrator)",
                            "Turn on",
                            step2_done,
                            HomeAction::TurnOnProtection,
                        ),
                        (
                            "3. Run a self-check",
                            "Test Fire",
                            step3_done,
                            HomeAction::OpenTestFire,
                        ),
                        (
                            "4. Capture a startup baseline",
                            "Scan now",
                            step4_done,
                            HomeAction::OpenStartupScan,
                        ),
                    ];

                    for (idx, (label, link, done, step_action)) in steps.into_iter().enumerate() {
                        if idx > 0 {
                            ui.add_space(2.0_f32);
                            let (rect, _) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), 1.0_f32),
                                egui::Sense::hover(),
                            );
                            ui.painter().rect_filled(rect, 0.0_f32, BORDER);
                            ui.add_space(2.0_f32);
                        }
                        ui.horizontal(|ui| {
                            let text_col = if done { TEAL_BRIGHT } else { TEXT_PRIMARY };
                            ui.label(RichText::new(label).color(text_col));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if done {
                                        ui.label(RichText::new("Done").color(TEAL_BRIGHT));
                                    } else if ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(link).color(TEAL_BRIGHT),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .clicked()
                                    {
                                        action = step_action;
                                    }
                                },
                            );
                        });
                        ui.add_space(6.0_f32);
                    }
                });
            }
        });

    action
}

fn render_wolf_hex(
    ui: &mut egui::Ui,
    wolf_tex: Option<&TextureHandle>,
    stroke_color: egui::Color32,
    size: f32,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let radius = size * 0.46_f32;
    draw_hexagon(
        ui.painter(),
        rect.center(),
        radius,
        crate::theme::BG,
        Stroke::new(2.0_f32, stroke_color),
    );
    if let Some(tex) = wolf_tex {
        let icon_size = size * 0.56_f32;
        let icon_rect = egui::Rect::from_center_size(rect.center(), Vec2::splat(icon_size));
        ui.painter().image(
            tex.id(),
            icon_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
    }
}

fn render_hero_button(ui: &mut egui::Ui, state: &ProtectionState) -> Option<HomeAction> {
    match state {
        ProtectionState::Protected => {
            if crate::theme::outline_teal_button(ui, "Pause protection").clicked() {
                Some(HomeAction::PauseProtection)
            } else {
                None
            }
        }
        ProtectionState::NoDecoysArmed => {
            if primary_teal_button(ui, "Arm recommended").clicked() {
                Some(HomeAction::OpenDecoys)
            } else {
                None
            }
        }
        ProtectionState::NotRunning | ProtectionState::Off | ProtectionState::Error(_) => {
            if primary_teal_button(ui, "Turn on protection").clicked() {
                Some(HomeAction::TurnOnProtection)
            } else {
                None
            }
        }
    }
}

fn render_count_card(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    link_label: &str,
    value_color: egui::Color32,
) -> bool {
    let mut clicked = false;
    card_frame().show(ui, |ui| {
        ui.set_min_width((ui.available_width()).max(140.0_f32));
        ui.label(RichText::new(label).color(TEXT_SECONDARY));
        ui.add_space(6.0_f32);
        ui.label(heading_text(value, 28.0_f32).color(value_color));
        ui.add_space(6.0_f32);
        if ui
            .add(
                egui::Label::new(RichText::new(link_label).color(TEAL_BRIGHT))
                    .sense(egui::Sense::click()),
            )
            .clicked()
        {
            clicked = true;
        }
    });
    clicked
}

fn status_copy(
    state: &ProtectionState,
    armed_decoys: usize,
    held_processes: usize,
) -> (
    &'static str,
    &'static str,
    &'static str,
    egui::Color32,
    egui::Color32,
) {
    if held_processes > 0 {
        return (
            "ACTION NEEDED",
            "A frozen process is waiting for you",
            "Open Activity to quarantine, resume, or trust it.",
            RED,
            RED,
        );
    }
    match state {
        ProtectionState::Protected => (
            "PROTECTED",
            "Your decoys are being watched",
            "Suspicious programs that touch a decoy will be frozen immediately.",
            TEAL_LINE,
            TEAL_BRIGHT,
        ),
        ProtectionState::NoDecoysArmed => (
            "NOT PROTECTED",
            "No decoys are armed yet",
            "The daemon is running, but nothing is planted to watch.",
            AMBER,
            AMBER,
        ),
        ProtectionState::Error(_) => (
            "ACTION NEEDED",
            "Protection hit an error",
            "Check the daemon status banner or Settings for details.",
            RED,
            RED,
        ),
        ProtectionState::Off | ProtectionState::NotRunning => {
            let sub = if armed_decoys == 0 {
                "The daemon is not running and no decoys are armed."
            } else {
                "The daemon is not running. Your decoys are not being watched."
            };
            (
                "NOT PROTECTED",
                "Nothing is being watched",
                sub,
                AMBER,
                AMBER,
            )
        }
    }
}
