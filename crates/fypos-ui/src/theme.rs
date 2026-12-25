//! FYPOS redesign theme — flat deep-navy surfaces, 1px borders, teal/amber/red accents,
//! embedded OFL fonts (Chakra Petch, Inter, JetBrains Mono), and geometric hexagon motifs.
//!
//! No gradients, glow, or blur anywhere.

use eframe::egui::{
    self, Color32, ColorImage, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2,
    RichText, Rounding, Shadow, Stroke, TextureHandle, TextureOptions, Vec2, Visuals,
};
use std::f32::consts::PI;

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------

pub const BG: Color32 = Color32::from_rgb(0x06, 0x09, 0x13); // #060913
pub const SIDEBAR_BG: Color32 = Color32::from_rgb(0x0A, 0x0E, 0x27); // #0A0E27
pub const CARD_BG: Color32 = Color32::from_rgb(0x0B, 0x10, 0x24); // #0B1024
pub const SELECTED_BG: Color32 = Color32::from_rgb(0x0D, 0x2B, 0x45); // #0D2B45

pub const BORDER: Color32 = Color32::from_rgb(0x1C, 0x25, 0x47); // #1C2547
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x2B, 0x37, 0x66); // #2B3766

pub const TEAL_LINE: Color32 = Color32::from_rgb(0x00, 0x97, 0xB1); // #0097B1
pub const TEAL_BRIGHT: Color32 = Color32::from_rgb(0x3F, 0xD0, 0xE8); // #3FD0E8

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xEC, 0xF2, 0xF8); // #ECF2F8
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0xAA, 0xB6, 0xD3); // #AAB6D3

pub const AMBER: Color32 = Color32::from_rgb(0xFF, 0xB8, 0x4D); // #FFB84D
pub const RED: Color32 = Color32::from_rgb(0xFF, 0x7A, 0x85); // #FF7A85

// Backwards-compatible aliases used by existing tab modules until each screen is migrated.
pub const TEXT_MUTED: Color32 = TEXT_SECONDARY;
pub const ACCENT: Color32 = TEAL_BRIGHT;
pub const SURFACE: Color32 = CARD_BG;
pub const OK_FG: Color32 = TEAL_BRIGHT;
pub const OK_BG: Color32 = SELECTED_BG;
pub const WARN_FG: Color32 = AMBER;
pub const WARN_BG: Color32 = Color32::from_rgb(0x1F, 0x18, 0x0C);
pub const BAD_FG: Color32 = RED;
pub const BAD_BG: Color32 = Color32::from_rgb(0x24, 0x10, 0x16);
pub const NEUTRAL_FG: Color32 = TEXT_SECONDARY;
pub const NEUTRAL_BG: Color32 = Color32::from_rgb(0x13, 0x1A, 0x33);

// ---------------------------------------------------------------------------
// Embedded assets (fonts + brand icons)
// ---------------------------------------------------------------------------

const FONT_HEADING_BOLD: &[u8] = include_bytes!("../assets/fonts/ChakraPetch-Bold.ttf");
const FONT_HEADING_SEMI: &[u8] = include_bytes!("../assets/fonts/ChakraPetch-SemiBold.ttf");
const FONT_INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const FONT_INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.ttf");
const FONT_INTER_SEMI: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
const FONT_JETBRAINS_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

pub const WORDMARK_PNG: &[u8] = include_bytes!("../assets/wordmark-light.png");
pub const WOLF_MARK_PNG: &[u8] = include_bytes!("../assets/icon-teal-512.png");
pub const WINDOW_ICON_PNG: &[u8] = include_bytes!("../assets/icon-small-bold-256.png");

pub fn heading_family() -> FontFamily {
    FontFamily::Name("heading".into())
}

pub fn heading_semi_family() -> FontFamily {
    FontFamily::Name("heading-semi".into())
}

pub fn inter_medium_family() -> FontFamily {
    FontFamily::Name("inter-medium".into())
}

pub fn inter_semi_family() -> FontFamily {
    FontFamily::Name("inter-semi".into())
}

pub fn heading_text(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, heading_family()))
        .color(TEXT_PRIMARY)
}

pub fn heading_semi_text(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, heading_semi_family()))
        .color(TEXT_PRIMARY)
}

pub fn section_eyebrow(text: &str, color: Color32) -> RichText {
    RichText::new(text.to_ascii_uppercase())
        .font(FontId::new(12.0_f32, inter_semi_family()))
        .color(color)
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "chakra-bold".to_owned(),
        FontData::from_static(FONT_HEADING_BOLD).into(),
    );
    fonts.font_data.insert(
        "chakra-semi".to_owned(),
        FontData::from_static(FONT_HEADING_SEMI).into(),
    );
    fonts.font_data.insert(
        "inter-regular".to_owned(),
        FontData::from_static(FONT_INTER_REGULAR).into(),
    );
    fonts.font_data.insert(
        "inter-medium".to_owned(),
        FontData::from_static(FONT_INTER_MEDIUM).into(),
    );
    fonts.font_data.insert(
        "inter-semi".to_owned(),
        FontData::from_static(FONT_INTER_SEMI).into(),
    );
    fonts.font_data.insert(
        "jetbrains-mono".to_owned(),
        FontData::from_static(FONT_JETBRAINS_MONO).into(),
    );

    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "inter-regular".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "jetbrains-mono".to_owned());
    fonts.families.insert(
        heading_family(),
        vec!["chakra-bold".to_owned(), "inter-regular".to_owned()],
    );
    fonts.families.insert(
        heading_semi_family(),
        vec!["chakra-semi".to_owned(), "inter-regular".to_owned()],
    );
    fonts.families.insert(
        inter_medium_family(),
        vec!["inter-medium".to_owned(), "inter-regular".to_owned()],
    );
    fonts.families.insert(
        inter_semi_family(),
        vec!["inter-semi".to_owned(), "inter-regular".to_owned()],
    );

    ctx.set_fonts(fonts);
}

pub fn apply_fypos_theme(ctx: &egui::Context) {
    install_fonts(ctx);

    let mut visuals = Visuals::dark();

    visuals.dark_mode = true;
    visuals.window_fill = BG;
    visuals.panel_fill = BG;
    visuals.extreme_bg_color = BG;
    visuals.faint_bg_color = CARD_BG;
    visuals.code_bg_color = BG;

    // Flat UI only: disable all drop shadows, glow, and blur.
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;

    // Ensure secondary text stays readable at #AAB6D3 (9.3:1 on #0B1024).
    visuals.override_text_color = None;
    visuals.hyperlink_color = TEAL_BRIGHT;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = RED;

    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.window_rounding = Rounding::same(8.0_f32);

    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.weak_bg_fill = CARD_BG;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.inactive.bg_fill = CARD_BG;
    visuals.widgets.inactive.weak_bg_fill = CARD_BG;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.rounding = Rounding::same(6.0_f32);

    visuals.widgets.hovered.bg_fill = SELECTED_BG;
    visuals.widgets.hovered.weak_bg_fill = SELECTED_BG;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, TEAL_LINE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.rounding = Rounding::same(6.0_f32);

    visuals.widgets.active.bg_fill = SELECTED_BG;
    visuals.widgets.active.weak_bg_fill = SELECTED_BG;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, TEAL_BRIGHT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.rounding = Rounding::same(6.0_f32);

    visuals.selection.bg_fill = SELECTED_BG;
    visuals.selection.stroke = Stroke::new(1.0_f32, TEAL_LINE);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (
            egui::TextStyle::Heading,
            FontId::new(22.0_f32, heading_family()),
        ),
        (
            egui::TextStyle::Body,
            FontId::new(14.0_f32, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            FontId::new(14.0_f32, inter_semi_family()),
        ),
        (
            egui::TextStyle::Small,
            FontId::new(12.5_f32, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Monospace,
            FontId::new(13.0_f32, FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = Vec2::new(8.0_f32, 8.0_f32);
    style.spacing.button_padding = Vec2::new(14.0_f32, 8.0_f32);
    ctx.set_style(style);
}

pub fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(WINDOW_ICON_PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

pub fn load_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<TextureHandle> {
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture(name, color_image, TextureOptions::LINEAR))
}

// ---------------------------------------------------------------------------
// Surfaces, buttons, badges, and hexagon motifs
// ---------------------------------------------------------------------------

/// Flat card container (`#0B1024`, 1px `#1C2547` border, 8px radius).
pub fn card_frame() -> egui::Frame {
    card_frame_bordered(BORDER)
}

/// Flat card container with an explicit 1px border color (e.g. `AMBER`, `RED`, `TEAL_LINE`).
pub fn card_frame_bordered(border_color: Color32) -> egui::Frame {
    egui::Frame::none()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, border_color))
        .rounding(Rounding::same(8.0_f32))
        .inner_margin(Margin::same(18.0_f32))
}

/// Primary solid `#3FD0E8` button with dark `#060913` text.
pub fn primary_teal_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(14.0_f32, inter_semi_family()))
            .color(BG),
    )
    .fill(TEAL_BRIGHT)
    .stroke(Stroke::new(1.0_f32, TEAL_BRIGHT))
    .rounding(Rounding::same(6.0_f32))
    .min_size(Vec2::new(0.0_f32, 36.0_f32));
    ui.add(btn)
}

/// Outlined button with 1px `#0097B1` border (used in Decoys inspector / Self-check).
#[allow(dead_code)]
pub fn outline_teal_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(14.0_f32, inter_semi_family()))
            .color(TEXT_PRIMARY),
    )
    .fill(CARD_BG)
    .stroke(Stroke::new(1.0_f32, TEAL_LINE))
    .rounding(Rounding::same(6.0_f32))
    .min_size(Vec2::new(0.0_f32, 36.0_f32));
    ui.add(btn)
}

/// Solid red incident button (`#FF7A85` fill, `#060913` text — used for Quarantine only).
#[allow(dead_code)]
pub fn incident_danger_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(14.0_f32, inter_semi_family()))
            .color(BG),
    )
    .fill(RED)
    .stroke(Stroke::new(1.0_f32, RED))
    .rounding(Rounding::same(6.0_f32))
    .min_size(Vec2::new(0.0_f32, 36.0_f32));
    ui.add(btn)
}

/// Compact inline pill badge (flat fill, 1px hairline border).
pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .rounding(Rounding::same(4.0_f32))
        .inner_margin(Margin::symmetric(7.0_f32, 3.0_f32))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::new(12.0_f32, inter_semi_family()))
                    .color(fg),
            );
        });
}

/// Draw a flat-top regular hexagon centered at `center` (matches the FYPOS wordmark motif).
pub fn draw_hexagon(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    fill: Color32,
    stroke: Stroke,
) {
    let mut points = Vec::with_capacity(6);
    for i in 0..6 {
        let angle = (i as f32) * (PI / 3.0_f32);
        points.push(Pos2::new(
            center.x + radius * angle.cos(),
            center.y + radius * angle.sin(),
        ));
    }
    painter.add(egui::Shape::convex_polygon(points, fill, stroke));
}

/// Small hexagon list bullet.
#[allow(dead_code)]
pub fn hex_bullet(ui: &mut egui::Ui, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    draw_hexagon(
        ui.painter(),
        rect.center(),
        size * 0.45_f32,
        color,
        Stroke::NONE,
    );
}

/// Minimal pill toggle switch returning `true` when toggled.
pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> bool {
    let desired = Vec2::new(36.0_f32, 18.0_f32);
    let (rect, mut response) = ui.allocate_exact_size(desired, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    let bg = if *on { SELECTED_BG } else { CARD_BG };
    let border = if *on { TEAL_BRIGHT } else { BORDER_STRONG };
    let knob = if *on { TEAL_BRIGHT } else { TEXT_SECONDARY };

    let painter = ui.painter();
    painter.rect(rect, 9.0_f32, bg, Stroke::new(1.0_f32, border));

    let radius = 6.0_f32;
    let x = if *on {
        rect.right() - radius - 3.0_f32
    } else {
        rect.left() + radius + 3.0_f32
    };
    painter.circle_filled(Pos2::new(x, rect.center().y), radius, knob);

    response.changed()
}

/// Convert an internal decoy ID into a readable display label without changing the ID itself.
pub fn display_name_for_decoy(id: &str) -> String {
    match id {
        "aws" => "AWS Credentials".to_string(),
        "keepass" => "KeePass Database".to_string(),
        "rdp-file" => "Remote Desktop (RDP)".to_string(),
        "ssh-backup" => "SSH Backup Key".to_string(),
        "git-credentials" => "Git Credentials".to_string(),
        "opera-gx" => "Opera GX".to_string(),
        "discord-ptb" => "Discord PTB".to_string(),
        "discord-canary" => "Discord Canary".to_string(),
        "inner-discord" => "Discord (Embedded Bait)".to_string(),
        "inner-discord-ptb" => "Discord PTB (Embedded Bait)".to_string(),
        "inner-discord-canary" => "Discord Canary (Embedded Bait)".to_string(),
        "mremoteng" => "mRemoteNG".to_string(),
        "winscp" => "WinSCP".to_string(),
        "openvpn" => "OpenVPN".to_string(),
        "filezilla" => "FileZilla".to_string(),
        "obs" => "OBS Studio".to_string(),
        "metamask" => "MetaMask".to_string(),
        "chrome-first" => "Chrome (Primary Bait Profile)".to_string(),
        "edge-first" => "Edge (Primary Bait Profile)".to_string(),
        "brave-first" => "Brave (Primary Bait Profile)".to_string(),
        "test-fire-decoy" => "Test Fire Decoy".to_string(),
        other => other
            .split('-')
            .filter(|p| !p.is_empty())
            .map(|word| {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Locate `fypos-daemon.exe` next to `fypos-ui.exe` or under `target\debug\`.
pub fn detect_daemon_exe_path() -> Option<std::path::PathBuf> {
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            let sibling = dir.join("fypos-daemon.exe");
            if sibling.exists() {
                return Some(sibling);
            }
        }
    }
    let debug = std::path::PathBuf::from(r"target\debug\fypos-daemon.exe");
    if debug.exists() {
        return Some(debug);
    }
    None
}

/// Compute WCAG 2.1 contrast ratio between two sRGB `Color32` colors.
#[cfg(test)]
pub fn contrast_ratio(a: Color32, b: Color32) -> f32 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05_f32) / (lo + 0.05_f32)
}

#[cfg(test)]
fn relative_luminance(c: Color32) -> f32 {
    fn chan(v: u8) -> f32 {
        let s = v as f32 / 255.0_f32;
        if s <= 0.04045_f32 {
            s / 12.92_f32
        } else {
            ((s + 0.055_f32) / 1.055_f32).powf(2.4_f32)
        }
    }
    0.2126_f32 * chan(c.r()) + 0.7152_f32 * chan(c.g()) + 0.0722_f32 * chan(c.b())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_text_meets_wcag_aa_on_every_surface() {
        for (name, bg) in [
            ("BG", BG),
            ("SIDEBAR_BG", SIDEBAR_BG),
            ("CARD_BG", CARD_BG),
            ("SELECTED_BG", SELECTED_BG),
        ] {
            let ratio_sec = contrast_ratio(TEXT_SECONDARY, bg);
            assert!(
                ratio_sec >= 4.5_f32,
                "TEXT_SECONDARY on {name} has ratio {ratio_sec:.2} (< 4.5)"
            );
            let ratio_pri = contrast_ratio(TEXT_PRIMARY, bg);
            assert!(
                ratio_pri >= 7.0_f32,
                "TEXT_PRIMARY on {name} has ratio {ratio_pri:.2} (< 7.0)"
            );
        }
    }

    #[test]
    fn accents_meet_wcag_aa_on_card_and_bg() {
        for fg_name in ["TEAL_BRIGHT", "AMBER", "RED"] {
            let fg = match fg_name {
                "TEAL_BRIGHT" => TEAL_BRIGHT,
                "AMBER" => AMBER,
                _ => RED,
            };
            assert!(
                contrast_ratio(fg, CARD_BG) >= 4.5_f32,
                "{fg_name} on CARD_BG"
            );
            assert!(contrast_ratio(fg, BG) >= 4.5_f32, "{fg_name} on BG");
        }
    }
}
