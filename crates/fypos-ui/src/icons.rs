//! Embedded Tabler outline icons (`@tabler/icons@3.62.0`) and Brave (`simple-icons@16.41.0`).
//!
//! Renders icons cleanly at 20x20 logical px (2x supersampled via `tiny-skia`) in a single
//! theme colour with consistent stroke width. All SVGs are embedded from `assets/icons/` so the
//! build never depends on `fypos-redesign-pack/`.

use eframe::egui::{self, Color32, ColorImage, TextureHandle, TextureOptions, Vec2};
use std::collections::HashMap;
use std::f32::consts::PI;
use tiny_skia::{
    Color, FillRule, LineCap, LineJoin, Paint, PathBuilder, Pixmap, Stroke, Transform,
};

pub const ICON_DISPLAY_PX: f32 = 20.0_f32;
const RASTER_PX: u32 = 40; // 2x supersampled for crisp anti-aliasing

struct SvgAsset {
    svg: &'static str,
    filled: bool,
}

fn asset_for_name(name: &str) -> SvgAsset {
    let (svg, filled) = match name {
        "brand-chrome" => (include_str!("../assets/icons/brand-chrome.svg"), false),
        "brand-edge" => (include_str!("../assets/icons/brand-edge.svg"), false),
        "brand-firefox" => (include_str!("../assets/icons/brand-firefox.svg"), false),
        "brand-opera" => (include_str!("../assets/icons/brand-opera.svg"), false),
        "brand-vivaldi" => (include_str!("../assets/icons/brand-vivaldi.svg"), false),
        "brand-yandex" => (include_str!("../assets/icons/brand-yandex.svg"), false),
        "brand-discord" => (include_str!("../assets/icons/brand-discord.svg"), false),
        "brand-steam" => (include_str!("../assets/icons/brand-steam.svg"), false),
        "brand-telegram" => (include_str!("../assets/icons/brand-telegram.svg"), false),
        "brand-minecraft" => (include_str!("../assets/icons/brand-minecraft.svg"), false),
        "brand-filezilla" => (include_str!("../assets/icons/brand-filezilla.svg"), false),
        "brand-openvpn" => (include_str!("../assets/icons/brand-openvpn.svg"), false),
        "brand-aws" => (include_str!("../assets/icons/brand-aws.svg"), false),
        "brand-git" => (include_str!("../assets/icons/brand-git.svg"), false),
        "brave" => (include_str!("../assets/icons/brave.svg"), true),
        "world" => (include_str!("../assets/icons/world.svg"), false),
        "wallet" => (include_str!("../assets/icons/wallet.svg"), false),
        "lock" => (include_str!("../assets/icons/lock.svg"), false),
        "key" => (include_str!("../assets/icons/key.svg"), false),
        "device-desktop" => (include_str!("../assets/icons/device-desktop.svg"), false),
        "server" => (include_str!("../assets/icons/server.svg"), false),
        "mail" => (include_str!("../assets/icons/mail.svg"), false),
        "video" => (include_str!("../assets/icons/video.svg"), false),
        "device-gamepad-2" => (include_str!("../assets/icons/device-gamepad-2.svg"), false),
        "file-text" => (include_str!("../assets/icons/file-text.svg"), false),
        _ => (include_str!("../assets/icons/file.svg"), false),
    };
    SvgAsset { svg, filled }
}

/// Map a decoy ID (and optional category) to its icon asset name.
pub fn icon_name_for_decoy(id: &str, category: Option<&str>) -> &'static str {
    let lower = id.to_ascii_lowercase();
    if lower.starts_with("chrome") {
        return "brand-chrome";
    }
    if lower.starts_with("edge") {
        return "brand-edge";
    }
    if lower.starts_with("firefox") {
        return "brand-firefox";
    }
    if lower == "brave" || lower == "brave-first" || lower == "brave-profile" {
        return "brave";
    }
    if lower == "opera" || lower == "opera-gx" {
        return "brand-opera";
    }
    if lower == "vivaldi" {
        return "brand-vivaldi";
    }
    if lower == "yandex" {
        return "brand-yandex";
    }
    if lower.starts_with("discord") || lower.starts_with("inner-discord") {
        return "brand-discord";
    }
    match lower.as_str() {
        "steam" => "brand-steam",
        "telegram" => "brand-telegram",
        "minecraft" => "brand-minecraft",
        "filezilla" => "brand-filezilla",
        "openvpn" => "brand-openvpn",
        "aws" => "brand-aws",
        "git-credentials" => "brand-git",
        "bitwarden" | "keepass" => "lock",
        "ssh-backup" => "key",
        "rdp-file" | "mremoteng" => "device-desktop",
        "winscp" => "server",
        "thunderbird" => "mail",
        "obs" => "video",
        "home-passwords"
        | "documents-passwords"
        | "desktop-passwords"
        | "seed-phrase"
        | "backup-codes" => "file-text",
        _ => match category {
            Some("Browsers") => "world",
            Some("Wallets") => "wallet",
            Some("Apps") => "device-gamepad-2",
            _ if lower.contains("password")
                || lower.contains("seed")
                || lower.contains("codes") =>
            {
                "file-text"
            }
            _ => "file",
        },
    }
}

/// Cache of rasterized white icon textures tinted dynamically with any single theme colour.
#[derive(Default)]
pub struct IconCache {
    textures: HashMap<&'static str, TextureHandle>,
}

impl IconCache {
    /// Draw a 20x20 decoy icon tinted in `tint`.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        decoy_id: &str,
        category: Option<&str>,
        tint: Color32,
    ) {
        let name = icon_name_for_decoy(decoy_id, category);
        let tex = self.get_or_load(ui.ctx(), name);
        ui.add(egui::Image::new((tex.id(), Vec2::splat(ICON_DISPLAY_PX))).tint(tint));
    }

    fn get_or_load(&mut self, ctx: &egui::Context, name: &'static str) -> &TextureHandle {
        self.textures.entry(name).or_insert_with(|| {
            let asset = asset_for_name(name);
            let pixmap = rasterize_svg(asset.svg, asset.filled, RASTER_PX);
            let color_image = ColorImage::from_rgba_premultiplied(
                [RASTER_PX as usize, RASTER_PX as usize],
                pixmap.data(),
            );
            ctx.load_texture(format!("icon-{name}"), color_image, TextureOptions::LINEAR)
        })
    }
}

fn rasterize_svg(svg: &str, filled: bool, size: u32) -> Pixmap {
    let mut pixmap = Pixmap::new(size, size).expect("valid icon size");
    let scale = size as f32 / 24.0_f32;
    let transform = Transform::from_scale(scale, scale);

    let mut paint = Paint::default();
    paint.set_color(Color::WHITE);
    paint.anti_alias = true;

    let stroke = Stroke {
        width: 2.0_f32,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..Default::default()
    };

    for (stroke_none, d) in extract_path_ds(svg) {
        if stroke_none && !filled {
            continue;
        }
        let mut pb = PathBuilder::new();
        parse_svg_path_d(&d, &mut pb);
        if let Some(path) = pb.finish() {
            if filled {
                pixmap.fill_path(&path, &paint, FillRule::Winding, transform, None);
            } else {
                pixmap.stroke_path(&path, &paint, &stroke, transform, None);
            }
        }
    }

    pixmap
}

/// Extract `(has_stroke_none, d_attr)` pairs from `<path ...>` tags.
fn extract_path_ds(svg: &str) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let mut rest = svg;
    while let Some(idx) = rest.find("<path") {
        let after = &rest[idx..];
        let Some(end) = after.find('>') else {
            break;
        };
        let tag = &after[..end];
        let stroke_none = tag.contains("stroke=\"none\"");
        if let Some(d_start) = tag.find("d=\"") {
            let d_after = &tag[d_start + 3..];
            if let Some(d_end) = d_after.find('"') {
                out.push((stroke_none, d_after[..d_end].to_string()));
            }
        }
        rest = &after[end + 1..];
    }
    out
}

/// Minimal SVG path parser covering `M m L l H h V v C c S s A a Z z`,
/// including compact arc flags (`01`, `10`, etc.).
fn parse_svg_path_d(d: &str, pb: &mut PathBuilder) {
    let mut cur = PathCursor::new(d);
    let mut cmd = b'\0';
    let mut cx = 0.0_f32;
    let mut cy = 0.0_f32;
    let mut sx = 0.0_f32;
    let mut sy = 0.0_f32;
    let mut prev_ctrl: Option<(f32, f32)> = None;
    let mut prev_cmd = b'\0';

    while !cur.is_eof() {
        cur.skip_sep();
        if let Some(c) = cur.next_cmd() {
            cmd = c;
        }
        if cur.is_eof() && !matches!(cmd, b'Z' | b'z') {
            break;
        }

        match cmd {
            b'M' | b'm' => {
                let (Some(x), Some(y)) = (cur.next_num(), cur.next_num()) else {
                    break;
                };
                let (nx, ny) = if cmd == b'm' {
                    (cx + x, cy + y)
                } else {
                    (x, y)
                };
                pb.move_to(nx, ny);
                cx = nx;
                cy = ny;
                sx = nx;
                sy = ny;
                prev_ctrl = None;
                prev_cmd = cmd;
                // Subsequent coordinate pairs after M/m are treated as implicit L/l.
                cmd = if cmd == b'm' { b'l' } else { b'L' };
            }
            b'L' | b'l' => {
                let (Some(x), Some(y)) = (cur.next_num(), cur.next_num()) else {
                    break;
                };
                let (nx, ny) = if cmd == b'l' {
                    (cx + x, cy + y)
                } else {
                    (x, y)
                };
                pb.line_to(nx, ny);
                cx = nx;
                cy = ny;
                prev_ctrl = None;
                prev_cmd = cmd;
            }
            b'H' | b'h' => {
                let Some(x) = cur.next_num() else { break };
                let nx = if cmd == b'h' { cx + x } else { x };
                pb.line_to(nx, cy);
                cx = nx;
                prev_ctrl = None;
                prev_cmd = cmd;
            }
            b'V' | b'v' => {
                let Some(y) = cur.next_num() else { break };
                let ny = if cmd == b'v' { cy + y } else { y };
                pb.line_to(cx, ny);
                cy = ny;
                prev_ctrl = None;
                prev_cmd = cmd;
            }
            b'C' | b'c' => {
                let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x), Some(y)) = (
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                ) else {
                    break;
                };
                let (ox, oy) = if cmd == b'c' { (cx, cy) } else { (0.0, 0.0) };
                let (ax1, ay1) = (ox + x1, oy + y1);
                let (ax2, ay2) = (ox + x2, oy + y2);
                let (nx, ny) = (ox + x, oy + y);
                pb.cubic_to(ax1, ay1, ax2, ay2, nx, ny);
                prev_ctrl = Some((ax2, ay2));
                cx = nx;
                cy = ny;
                prev_cmd = cmd;
            }
            b'S' | b's' => {
                let (Some(x2), Some(y2), Some(x), Some(y)) = (
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                ) else {
                    break;
                };
                let (ox, oy) = if cmd == b's' { (cx, cy) } else { (0.0, 0.0) };
                let (ax1, ay1) = if matches!(prev_cmd, b'C' | b'c' | b'S' | b's') {
                    if let Some((px, py)) = prev_ctrl {
                        (2.0 * cx - px, 2.0 * cy - py)
                    } else {
                        (cx, cy)
                    }
                } else {
                    (cx, cy)
                };
                let (ax2, ay2) = (ox + x2, oy + y2);
                let (nx, ny) = (ox + x, oy + y);
                pb.cubic_to(ax1, ay1, ax2, ay2, nx, ny);
                prev_ctrl = Some((ax2, ay2));
                cx = nx;
                cy = ny;
                prev_cmd = cmd;
            }
            b'A' | b'a' => {
                let (Some(rx), Some(ry), Some(rot), Some(large), Some(sweep), Some(x), Some(y)) = (
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_num(),
                    cur.next_flag(),
                    cur.next_flag(),
                    cur.next_num(),
                    cur.next_num(),
                ) else {
                    break;
                };
                let (nx, ny) = if cmd == b'a' {
                    (cx + x, cy + y)
                } else {
                    (x, y)
                };
                arc_to_cubics(pb, cx, cy, rx, ry, rot, large, sweep, nx, ny);
                cx = nx;
                cy = ny;
                prev_ctrl = None;
                prev_cmd = cmd;
            }
            b'Z' | b'z' => {
                pb.close();
                cx = sx;
                cy = sy;
                prev_ctrl = None;
                prev_cmd = cmd;
                // Avoid looping on repeated implicit Z when no command follows.
                if cur.peek_is_cmd().is_none() && cur.is_eof() {
                    break;
                }
            }
            _ => {
                cur.advance_one();
            }
        }
    }
}

/// Convert SVG endpoint-parameterized elliptical arc into cubic Bezier segments.
#[allow(clippy::too_many_arguments)]
fn arc_to_cubics(
    pb: &mut PathBuilder,
    x1: f32,
    y1: f32,
    mut rx: f32,
    mut ry: f32,
    x_axis_rotation_deg: f32,
    large_arc: bool,
    sweep: bool,
    x2: f32,
    y2: f32,
) {
    if (x1 - x2).abs() < 1e-5 && (y1 - y2).abs() < 1e-5 {
        return;
    }
    rx = rx.abs();
    ry = ry.abs();
    if rx < 1e-5 || ry < 1e-5 {
        pb.line_to(x2, y2);
        return;
    }

    let phi = x_axis_rotation_deg * (PI / 180.0);
    let (sin_p, cos_p) = phi.sin_cos();

    let dx = (x1 - x2) * 0.5;
    let dy = (y1 - y2) * 0.5;
    let x1p = cos_p * dx + sin_p * dy;
    let y1p = -sin_p * dx + cos_p * dy;

    let rx_sq = rx * rx;
    let ry_sq = ry * ry;
    let x1p_sq = x1p * x1p;
    let y1p_sq = y1p * y1p;

    let lambda = x1p_sq / rx_sq + y1p_sq / ry_sq;
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
    }
    let rx_sq = rx * rx;
    let ry_sq = ry * ry;

    let num = (rx_sq * ry_sq - rx_sq * y1p_sq - ry_sq * x1p_sq).max(0.0);
    let den = rx_sq * y1p_sq + ry_sq * x1p_sq;
    let sign = if large_arc == sweep { -1.0 } else { 1.0 };
    let coef = if den > 1e-10 {
        sign * (num / den).sqrt()
    } else {
        0.0
    };

    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * -(ry * x1p / rx);

    let cx = cos_p * cxp - sin_p * cyp + (x1 + x2) * 0.5;
    let cy = sin_p * cxp + cos_p * cyp + (y1 + y2) * 0.5;

    let angle = |ux: f32, uy: f32, vx: f32, vy: f32| -> f32 {
        let dot = ux * vx + uy * vy;
        let det = ux * vy - uy * vx;
        det.atan2(dot)
    };

    let theta1 = angle(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry);
    let mut dtheta = angle(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    );
    if !sweep && dtheta > 0.0 {
        dtheta -= 2.0 * PI;
    } else if sweep && dtheta < 0.0 {
        dtheta += 2.0 * PI;
    }

    let segs = ((dtheta.abs() / (PI * 0.5)).ceil() as usize).max(1);
    let step = dtheta / segs as f32;
    let alpha = (4.0 / 3.0) * (step * 0.25).tan();

    let mut t = theta1;
    for _ in 0..segs {
        let t_next = t + step;
        let (st, ct) = t.sin_cos();
        let (sn, cn) = t_next.sin_cos();

        let p1x = rx * (ct - alpha * st);
        let p1y = ry * (st + alpha * ct);
        let p2x = rx * (cn + alpha * sn);
        let p2y = ry * (sn - alpha * cn);
        let ex = rx * cn;
        let ey = ry * sn;

        pb.cubic_to(
            cos_p * p1x - sin_p * p1y + cx,
            sin_p * p1x + cos_p * p1y + cy,
            cos_p * p2x - sin_p * p2y + cx,
            sin_p * p2x + cos_p * p2y + cy,
            cos_p * ex - sin_p * ey + cx,
            sin_p * ex + cos_p * ey + cy,
        );
        t = t_next;
    }
}

struct PathCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    i: usize,
}

impl<'a> PathCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            i: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.i >= self.bytes.len()
    }

    fn skip_sep(&mut self) {
        while self.i < self.bytes.len() {
            let b = self.bytes[self.i];
            if b.is_ascii_whitespace() || b == b',' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn peek_is_cmd(&mut self) -> Option<u8> {
        self.skip_sep();
        let b = *self.bytes.get(self.i)?;
        if b.is_ascii_alphabetic() {
            Some(b)
        } else {
            None
        }
    }

    fn next_cmd(&mut self) -> Option<u8> {
        let c = self.peek_is_cmd()?;
        self.i += 1;
        Some(c)
    }

    fn advance_one(&mut self) {
        if self.i < self.bytes.len() {
            self.i += 1;
        }
    }

    /// Parse a single SVG arc boolean flag (`0` or `1`), with no separator required after it.
    fn next_flag(&mut self) -> Option<bool> {
        self.skip_sep();
        match *self.bytes.get(self.i)? {
            b'0' => {
                self.i += 1;
                Some(false)
            }
            b'1' => {
                self.i += 1;
                Some(true)
            }
            _ => None,
        }
    }

    fn next_num(&mut self) -> Option<f32> {
        self.skip_sep();
        let start = self.i;
        if let Some(&b) = self.bytes.get(self.i) {
            if b == b'-' || b == b'+' {
                self.i += 1;
            }
        }
        let mut seen_dot = false;
        while self.i < self.bytes.len() {
            let c = self.bytes[self.i];
            if c.is_ascii_digit() {
                self.i += 1;
            } else if c == b'.' && !seen_dot {
                seen_dot = true;
                self.i += 1;
            } else if (c == b'e' || c == b'E') && self.i > start {
                self.i += 1;
                if self.i < self.bytes.len()
                    && (self.bytes[self.i] == b'+' || self.bytes[self.i] == b'-')
                {
                    self.i += 1;
                }
            } else {
                break;
            }
        }
        if self.i > start {
            self.src[start..self.i].parse::<f32>().ok()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_decoy_ids_to_expected_icons() {
        assert_eq!(
            icon_name_for_decoy("chrome-profile", Some("Browsers")),
            "brand-chrome"
        );
        assert_eq!(
            icon_name_for_decoy("edge-first", Some("Browsers")),
            "brand-edge"
        );
        assert_eq!(
            icon_name_for_decoy("firefox-profile", Some("Browsers")),
            "brand-firefox"
        );
        assert_eq!(icon_name_for_decoy("brave", Some("Browsers")), "brave");
        assert_eq!(
            icon_name_for_decoy("brave-first", Some("Browsers")),
            "brave"
        );
        assert_eq!(
            icon_name_for_decoy("brave-profile", Some("Browsers")),
            "brave"
        );
        assert_eq!(
            icon_name_for_decoy("opera-gx", Some("Browsers")),
            "brand-opera"
        );
        assert_eq!(
            icon_name_for_decoy("vivaldi", Some("Browsers")),
            "brand-vivaldi"
        );
        assert_eq!(
            icon_name_for_decoy("yandex", Some("Browsers")),
            "brand-yandex"
        );
        assert_eq!(
            icon_name_for_decoy("inner-discord-ptb", Some("Apps")),
            "brand-discord"
        );
        assert_eq!(icon_name_for_decoy("steam", Some("Apps")), "brand-steam");
        assert_eq!(
            icon_name_for_decoy("telegram", Some("Apps")),
            "brand-telegram"
        );
        assert_eq!(
            icon_name_for_decoy("minecraft", Some("Apps")),
            "brand-minecraft"
        );
        assert_eq!(
            icon_name_for_decoy("filezilla", Some("Apps")),
            "brand-filezilla"
        );
        assert_eq!(
            icon_name_for_decoy("openvpn", Some("Apps")),
            "brand-openvpn"
        );
        assert_eq!(icon_name_for_decoy("aws", Some("Credentials")), "brand-aws");
        assert_eq!(
            icon_name_for_decoy("git-credentials", Some("Credentials")),
            "brand-git"
        );
        assert_eq!(icon_name_for_decoy("amigo", Some("Browsers")), "world");
        assert_eq!(icon_name_for_decoy("metamask", Some("Wallets")), "wallet");
        assert_eq!(icon_name_for_decoy("bitwarden", Some("Apps")), "lock");
        assert_eq!(icon_name_for_decoy("keepass", Some("Files")), "lock");
        assert_eq!(
            icon_name_for_decoy("ssh-backup", Some("Credentials")),
            "key"
        );
        assert_eq!(
            icon_name_for_decoy("rdp-file", Some("Files")),
            "device-desktop"
        );
        assert_eq!(
            icon_name_for_decoy("mremoteng", Some("Apps")),
            "device-desktop"
        );
        assert_eq!(icon_name_for_decoy("winscp", Some("Apps")), "server");
        assert_eq!(icon_name_for_decoy("thunderbird", Some("Apps")), "mail");
        assert_eq!(icon_name_for_decoy("obs", Some("Apps")), "video");
        assert_eq!(
            icon_name_for_decoy("roblox", Some("Apps")),
            "device-gamepad-2"
        );
        assert_eq!(
            icon_name_for_decoy("home-passwords", Some("Files")),
            "file-text"
        );
        assert_eq!(
            icon_name_for_decoy("seed-phrase", Some("Files")),
            "file-text"
        );
        assert_eq!(
            icon_name_for_decoy("backup-codes", Some("Files")),
            "file-text"
        );
        assert_eq!(icon_name_for_decoy("something-else", None), "file");
    }

    #[test]
    fn rasterizes_all_26_embedded_icons_non_empty() {
        for name in [
            "brand-chrome",
            "brand-edge",
            "brand-firefox",
            "brand-opera",
            "brand-vivaldi",
            "brand-yandex",
            "brand-discord",
            "brand-steam",
            "brand-telegram",
            "brand-minecraft",
            "brand-filezilla",
            "brand-openvpn",
            "brand-aws",
            "brand-git",
            "brave",
            "world",
            "wallet",
            "lock",
            "key",
            "device-desktop",
            "server",
            "mail",
            "video",
            "device-gamepad-2",
            "file-text",
            "file",
        ] {
            let asset = asset_for_name(name);
            let pix = rasterize_svg(asset.svg, asset.filled, RASTER_PX);
            let non_zero = pix.data().iter().any(|&b| b > 0);
            assert!(non_zero, "icon '{name}' rasterized to empty bitmap");
            if name == "brave" {
                let mut min_x = RASTER_PX;
                let mut max_x = 0u32;
                for y in 0..RASTER_PX {
                    for x in 0..RASTER_PX {
                        let a = pix.data()[((y * RASTER_PX + x) * 4 + 3) as usize];
                        if a > 0 {
                            min_x = min_x.min(x);
                            max_x = max_x.max(x);
                        }
                    }
                }
                assert!(
                    min_x < 10 && max_x > 30,
                    "brave icon unexpectedly clipped: min_x={min_x}, max_x={max_x}"
                );
            }
        }
    }
}
