//! Pitch-black (`#000000` / `#0a0a0a`) high-contrast theme and minimal UI helpers.

use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, Vec2, Visuals};

pub const BG_BLACK: Color32 = Color32::from_rgb(0, 0, 0);
pub const SURFACE: Color32 = Color32::from_rgb(10, 10, 10);
pub const SURFACE_ALT: Color32 = Color32::from_rgb(18, 18, 20);
pub const BORDER: Color32 = Color32::from_rgb(34, 34, 40);
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(244, 244, 246);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(156, 163, 175);
pub const ACCENT: Color32 = Color32::from_rgb(96, 165, 250);

pub const OK_FG: Color32 = Color32::from_rgb(52, 211, 153);
pub const OK_BG: Color32 = Color32::from_rgb(7, 31, 23);

pub const WARN_FG: Color32 = Color32::from_rgb(251, 191, 36);
pub const WARN_BG: Color32 = Color32::from_rgb(36, 24, 7);

pub const BAD_FG: Color32 = Color32::from_rgb(248, 113, 113);
pub const BAD_BG: Color32 = Color32::from_rgb(36, 12, 12);

pub const NEUTRAL_FG: Color32 = Color32::from_rgb(161, 161, 170);
pub const NEUTRAL_BG: Color32 = Color32::from_rgb(20, 20, 24);

pub fn apply_pitch_black_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();

    visuals.window_fill = BG_BLACK;
    visuals.panel_fill = BG_BLACK;
    visuals.extreme_bg_color = BG_BLACK;
    visuals.faint_bg_color = SURFACE;
    visuals.override_text_color = Some(TEXT_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.inactive.bg_fill = SURFACE_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(26, 26, 30);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.active.bg_fill = Color32::from_rgb(30, 34, 44);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.selection.bg_fill = Color32::from_rgb(24, 46, 80);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);

    ctx.set_visuals(visuals);
}

/// High-contrast surface container (`#0a0a0a` with subtle 1px border).
pub fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(6.0_f32))
        .inner_margin(Margin::same(12.0_f32))
}

/// Compact inline pill badge.
pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.35)))
        .rounding(Rounding::same(4.0_f32))
        .inner_margin(Margin::symmetric(6.0_f32, 2.0_f32))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).size(11.0_f32).strong());
        });
}

/// Minimal pill toggle switch returning `true` when toggled.
pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> bool {
    let desired = Vec2::new(36.0_f32, 18.0_f32);
    let (rect, mut response) = ui.allocate_exact_size(desired, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    let bg = if *on { OK_BG } else { SURFACE_ALT };
    let border = if *on { OK_FG } else { BORDER };
    let knob = if *on { OK_FG } else { TEXT_MUTED };

    let painter = ui.painter();
    painter.rect(rect, 9.0_f32, bg, Stroke::new(1.0_f32, border));

    let radius = 6.0_f32;
    let x = if *on {
        rect.right() - radius - 3.0_f32
    } else {
        rect.left() + radius + 3.0_f32
    };
    painter.circle_filled(egui::pos2(x, rect.center().y), radius, knob);

    response.changed()
}
