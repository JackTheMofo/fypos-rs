//! Portable FYPOS configuration GUI built with `egui` / `eframe` (no webview).
//!
//! Communicates exclusively through `C:\ProgramData\FYPOS\` state and external CLI actions,
//! keeping `fypos-ui` decoupled from `fypos-daemon` internals.

mod decoys_tab;
mod history_tab;
mod home_tab;
mod icons;
mod settings_tab;
mod startup_tab;
mod theme;

use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, TextureHandle, Vec2};
use fypos_core::{
    classify_protection_state, count_live_held_processes, resolve_spec_path, Config, DaemonStatus,
    DecoyManifest, DecoySpec, LogStore, ProtectionState, StartupBaseline, CONFIG_PATH,
    DAEMON_STATUS_PATH, DECOY_MANIFEST_PATH, EVENTS_LOG_PATH, STARTUP_BASELINE_PATH,
};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use decoys_tab::DecoysTab;
use history_tab::HistoryTab;
use home_tab::{render_home, HomeAction, HomeStats};
use settings_tab::SettingsTab;
use startup_tab::StartupTab;
use theme::{
    apply_fypos_theme, badge, detect_daemon_exe_path, load_png_texture, load_window_icon, AMBER,
    BAD_BG, BAD_FG, BG, BORDER, RED, SELECTED_BG, SIDEBAR_BG, TEAL_BRIGHT, TEXT_PRIMARY,
    TEXT_SECONDARY, WOLF_MARK_PNG, WORDMARK_PNG,
};

const SIDEBAR_EXPANDED_W: f32 = 208.0_f32;
const SIDEBAR_COLLAPSED_W: f32 = 60.0_f32;
const SIDEBAR_COLLAPSE_BREAKPOINT: f32 = 960.0_f32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Home,
    Decoys,
    Activity,
    Startup,
    Settings,
}

impl Screen {
    fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Decoys => "Decoys",
            Self::Activity => "Activity",
            Self::Startup => "Startup",
            Self::Settings => "Settings",
        }
    }

    fn all() -> [Self; 5] {
        [
            Self::Home,
            Self::Decoys,
            Self::Activity,
            Self::Startup,
            Self::Settings,
        ]
    }
}

struct ScreenshotRequest {
    output_path: PathBuf,
    frames_waited: u8,
    requested: bool,
}

struct FyposApp {
    active_screen: Screen,
    config: Config,
    protection_state: ProtectionState,
    armed_decoys_count: usize,
    held_processes_count: usize,
    startup_scanned: bool,
    startup_entry_count: usize,
    last_status_poll: Option<Instant>,
    wordmark_tex: Option<TextureHandle>,
    wolf_tex: Option<TextureHandle>,
    icon_cache: icons::IconCache,
    decoys_tab: DecoysTab,
    history_tab: HistoryTab,
    startup_tab: StartupTab,
    settings_tab: SettingsTab,
    screenshot: Option<ScreenshotRequest>,
}

impl FyposApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        initial_screen: Screen,
        screenshot_path: Option<PathBuf>,
        show_uninstalled: bool,
        search_filter: Option<String>,
    ) -> Self {
        apply_fypos_theme(&cc.egui_ctx);
        let wordmark_tex = load_png_texture(&cc.egui_ctx, "fypos-wordmark", WORDMARK_PNG);
        let wolf_tex = load_png_texture(&cc.egui_ctx, "fypos-wolf", WOLF_MARK_PNG);
        let config = Config::load(CONFIG_PATH).unwrap_or_default();
        let spec = load_decoys_spec();
        let mut decoys_tab = DecoysTab::new(&config, spec);
        if show_uninstalled {
            decoys_tab.set_show_uninstalled(true);
        }
        if let Some(q) = search_filter {
            decoys_tab.set_search(q);
        }

        let mut app = Self {
            active_screen: initial_screen,
            protection_state: ProtectionState::NotRunning,
            armed_decoys_count: 0,
            held_processes_count: 0,
            startup_scanned: false,
            startup_entry_count: 0,
            last_status_poll: None,
            wordmark_tex,
            wolf_tex,
            icon_cache: icons::IconCache::default(),
            decoys_tab,
            history_tab: HistoryTab::new(),
            startup_tab: StartupTab::new(),
            settings_tab: SettingsTab::new(),
            config,
            screenshot: screenshot_path.map(|output_path| ScreenshotRequest {
                output_path,
                frames_waited: 0,
                requested: false,
            }),
        };
        app.poll_daemon_status();
        app
    }

    fn poll_daemon_status(&mut self) {
        let status = DaemonStatus::load(DAEMON_STATUS_PATH).ok();
        let armed_count = DecoyManifest::load(DECOY_MANIFEST_PATH)
            .map(|m| m.files.len())
            .unwrap_or(0);
        let held_count = LogStore::new(EVENTS_LOG_PATH)
            .read_all()
            .map(|events| count_live_held_processes(&events))
            .unwrap_or(0);
        let baseline = StartupBaseline::load(STARTUP_BASELINE_PATH).ok();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        self.armed_decoys_count = armed_count;
        self.held_processes_count = held_count;
        self.startup_scanned = baseline.is_some();
        self.startup_entry_count = baseline.map(|b| b.entries.len()).unwrap_or(0);
        self.protection_state = classify_protection_state(
            self.config.monitoring_enabled,
            status.as_ref(),
            now_unix,
            armed_count,
        );
        self.last_status_poll = Some(Instant::now());
    }

    fn try_start_daemon(&mut self) {
        if let Ok(s) = Command::new("sc").args(["start", "FYPOS"]).status() {
            if s.success() {
                self.settings_tab
                    .set_status("Started Windows Service 'FYPOS'.".to_string());
                self.poll_daemon_status();
                return;
            }
        }
        if let Ok(s) = Command::new("schtasks")
            .args(["/Run", "/TN", "FYPOS"])
            .status()
        {
            if s.success() {
                self.settings_tab
                    .set_status("Triggered Scheduled Task 'FYPOS'.".to_string());
                self.poll_daemon_status();
                return;
            }
        }
        if let Some(exe) = detect_daemon_exe_path() {
            match Command::new(&exe).arg("--daemon").spawn() {
                Ok(_) => {
                    self.settings_tab
                        .set_status(format!("Started {} --daemon.", exe.display()));
                }
                Err(err) => {
                    self.settings_tab
                        .set_status(format!("Failed to start daemon: {err}"));
                }
            }
        } else {
            self.settings_tab.set_status(
                "Could not find fypos-daemon.exe. Open Settings to set its path or install it."
                    .to_string(),
            );
        }
        self.poll_daemon_status();
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(req) = self.screenshot.as_mut() else {
            return;
        };

        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| match ev {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });

        if let Some(img) = captured {
            let [w, h] = img.size;
            let mut rgba = Vec::with_capacity(w * h * 4);
            for px in &img.pixels {
                rgba.extend_from_slice(&px.to_srgba_unmultiplied());
            }
            if let Some(parent) = req.output_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = image::save_buffer(
                &req.output_path,
                &rgba,
                w as u32,
                h as u32,
                image::ColorType::Rgba8,
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            self.screenshot = None;
            return;
        }

        req.frames_waited = req.frames_waited.saturating_add(1);
        if !req.requested && req.frames_waited >= 3 {
            req.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        ctx.request_repaint();
    }
}

fn load_decoys_spec() -> Result<DecoySpec, String> {
    let path = resolve_spec_path("decoys.toml").map_err(|e| e.to_string())?;
    DecoySpec::load(&path).map_err(|e| e.to_string())
}

impl eframe::App for FyposApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self
            .last_status_poll
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            self.poll_daemon_status();
        }
        ctx.request_repaint_after(Duration::from_secs(2));

        let mut save_config = false;
        let mut remove_all_decoys = false;
        let mut start_daemon = false;

        let win_w = ctx.screen_rect().width();
        let collapsed = win_w < SIDEBAR_COLLAPSE_BREAKPOINT;
        let sidebar_w = if collapsed {
            SIDEBAR_COLLAPSED_W
        } else {
            SIDEBAR_EXPANDED_W
        };

        // Left sidebar (replaces top tabs). Collapses to icon rail on narrow/840x540 windows.
        egui::SidePanel::left("fypos_sidebar")
            .exact_width(sidebar_w)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(SIDEBAR_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(
                        if collapsed { 8.0_f32 } else { 14.0_f32 },
                        18.0_f32,
                    )),
            )
            .show(ctx, |ui| {
                // Brand header.
                if collapsed {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(40.0_f32, 36.0_f32), egui::Sense::hover());
                    if let Some(tex) = &self.wolf_tex {
                        ui.painter().image(
                            tex.id(),
                            egui::Rect::from_center_size(rect.center(), Vec2::splat(28.0_f32)),
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    resp.on_hover_text("FYPOS");
                } else if let Some(tex) = &self.wordmark_tex {
                    let size = tex.size_vec2();
                    let target_w = 132.0_f32;
                    let target_h = (size.y / size.x.max(1.0_f32)) * target_w;
                    ui.add(egui::Image::new((tex.id(), Vec2::new(target_w, target_h))));
                } else {
                    ui.label(theme::heading_text("FYPOS", 20.0_f32));
                }

                ui.add_space(24.0_f32);

                // Navigation items.
                for screen in Screen::all() {
                    let active = self.active_screen == screen;
                    let fill = if active {
                        SELECTED_BG
                    } else {
                        Color32::TRANSPARENT
                    };
                    let text_col = if active { TEXT_PRIMARY } else { TEXT_SECONDARY };
                    let row_h = 40.0_f32;
                    let row_w = ui.available_width();
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(row_w, row_h), egui::Sense::click());
                    let bg = if active {
                        fill
                    } else if resp.hovered() {
                        Color32::from_rgb(12, 22, 48)
                    } else {
                        Color32::TRANSPARENT
                    };
                    ui.painter().rect_filled(rect, Rounding::same(6.0_f32), bg);

                    if collapsed {
                        draw_nav_icon(ui.painter(), rect.center(), screen, text_col);
                        if resp.on_hover_text(screen.label()).clicked() {
                            self.active_screen = screen;
                        }
                    } else {
                        draw_nav_icon(
                            ui.painter(),
                            egui::pos2(rect.left() + 18.0_f32, rect.center().y),
                            screen,
                            text_col,
                        );
                        let font = if active {
                            egui::FontId::new(14.0_f32, theme::inter_semi_family())
                        } else {
                            egui::FontId::new(14.0_f32, egui::FontFamily::Proportional)
                        };
                        ui.painter().text(
                            egui::pos2(rect.left() + 36.0_f32, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            screen.label(),
                            font,
                            text_col,
                        );
                        if resp.clicked() {
                            self.active_screen = screen;
                        }
                    }
                    ui.add_space(4.0_f32);
                }

                // Footer protection state pinned to bottom of sidebar.
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let version = concat!("v", env!("CARGO_PKG_VERSION"));
                    if !collapsed {
                        ui.label(RichText::new(version).color(TEXT_SECONDARY));
                        ui.add_space(4.0_f32);
                    }

                    let (state_text, state_col) =
                        sidebar_state_label(&self.protection_state, self.held_processes_count);
                    if collapsed {
                        let (dot_rect, dot_resp) =
                            ui.allocate_exact_size(Vec2::splat(20.0_f32), egui::Sense::hover());
                        theme::draw_hexagon(
                            ui.painter(),
                            dot_rect.center(),
                            6.0_f32,
                            state_col,
                            Stroke::NONE,
                        );
                        dot_resp.on_hover_text(state_text);
                    } else {
                        ui.label(RichText::new(state_text).color(state_col));
                    }
                });
            });

        // Error banner across main content area when daemon reports an error.
        if let ProtectionState::Error(err) = &self.protection_state {
            egui::TopBottomPanel::top("fypos_error_banner")
                .frame(
                    egui::Frame::none()
                        .fill(BAD_BG)
                        .stroke(Stroke::new(1.0_f32, RED))
                        .inner_margin(Margin::symmetric(16.0_f32, 8.0_f32)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        badge(ui, "Daemon Error", BAD_FG, BAD_BG);
                        ui.label(RichText::new(err).color(BAD_FG));
                    });
                });
        }

        // Main content area on flat #060913 canvas.
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(24.0_f32, 20.0_f32)),
            )
            .show(ctx, |ui| match self.active_screen {
                Screen::Home => {
                    let stats = HomeStats {
                        armed_decoys: self.armed_decoys_count,
                        held_processes: self.held_processes_count,
                        startup_scanned: self.startup_scanned,
                        startup_entry_count: self.startup_entry_count,
                        self_check_passed: false,
                    };
                    match render_home(ui, &self.protection_state, &stats, self.wolf_tex.as_ref()) {
                        HomeAction::None => {}
                        HomeAction::TurnOnProtection => {
                            self.config.monitoring_enabled = true;
                            save_config = true;
                            start_daemon = true;
                        }
                        HomeAction::PauseProtection => {
                            self.config.monitoring_enabled = false;
                            save_config = true;
                        }
                        HomeAction::OpenDecoys => self.active_screen = Screen::Decoys,
                        HomeAction::OpenActivity => self.active_screen = Screen::Activity,
                        HomeAction::OpenStartupScan => self.active_screen = Screen::Startup,
                        HomeAction::OpenTestFire => self.active_screen = Screen::Settings,
                    }
                }
                Screen::Decoys => {
                    self.decoys_tab
                        .ui(ui, &mut self.config, &mut self.icon_cache, &mut save_config)
                }
                Screen::Activity => self.history_tab.ui(
                    ui,
                    &mut self.config,
                    &mut self.icon_cache,
                    &mut save_config,
                ),
                Screen::Startup => self.startup_tab.ui(ui),
                Screen::Settings => self.settings_tab.ui(
                    ui,
                    &mut self.config,
                    &self.protection_state,
                    &mut save_config,
                    &mut remove_all_decoys,
                    &mut start_daemon,
                ),
            });

        if start_daemon {
            self.try_start_daemon();
        }
        if save_config {
            if let Err(err) = self.config.save(CONFIG_PATH) {
                self.settings_tab
                    .set_status(format!("Failed to save config.toml: {err}"));
            }
            self.poll_daemon_status();
        }
        if remove_all_decoys {
            let msg = self.decoys_tab.remove_all_decoys(&self.config);
            self.settings_tab.set_status(msg);
            self.poll_daemon_status();
        }

        self.handle_screenshot(ctx);
    }
}

fn sidebar_state_label(state: &ProtectionState, held_count: usize) -> (&'static str, Color32) {
    if held_count > 0 {
        return (
            if held_count == 1 {
                "1 process held"
            } else {
                "Processes held"
            },
            RED,
        );
    }
    match state {
        ProtectionState::Protected => ("Protected", TEAL_BRIGHT),
        ProtectionState::NotRunning | ProtectionState::Off | ProtectionState::NoDecoysArmed => {
            ("Not protected", AMBER)
        }
        ProtectionState::Error(_) => ("Error", RED),
    }
}

/// Minimal geometric vector icons matching the hexagon/flat-line visual language.
fn draw_nav_icon(painter: &egui::Painter, center: egui::Pos2, screen: Screen, color: Color32) {
    let s = Stroke::new(1.5_f32, color);
    match screen {
        Screen::Home => {
            theme::draw_hexagon(painter, center, 6.5_f32, Color32::TRANSPARENT, s);
        }
        Screen::Decoys => {
            painter.rect_stroke(
                egui::Rect::from_center_size(center, Vec2::new(11.0_f32, 11.0_f32)),
                2.0_f32,
                s,
            );
            painter.circle_filled(center, 2.0_f32, color);
        }
        Screen::Activity => {
            let pts = [
                egui::pos2(center.x - 6.0, center.y),
                egui::pos2(center.x - 2.5, center.y - 4.5),
                egui::pos2(center.x + 2.0, center.y + 4.5),
                egui::pos2(center.x + 6.0, center.y),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], s);
            }
        }
        Screen::Startup => {
            painter.line_segment(
                [
                    egui::pos2(center.x, center.y + 5.5),
                    egui::pos2(center.x, center.y - 5.5),
                ],
                s,
            );
            painter.line_segment(
                [
                    egui::pos2(center.x - 4.5, center.y - 1.0),
                    egui::pos2(center.x, center.y - 5.5),
                ],
                s,
            );
            painter.line_segment(
                [
                    egui::pos2(center.x + 4.5, center.y - 1.0),
                    egui::pos2(center.x, center.y - 5.5),
                ],
                s,
            );
        }
        Screen::Settings => {
            painter.circle_stroke(center, 5.5_f32, s);
            painter.circle_filled(center, 2.0_f32, color);
        }
    }
}

struct CliArgs {
    screen: Screen,
    size: Vec2,
    screenshot: Option<PathBuf>,
    show_uninstalled: bool,
    search: Option<String>,
}

fn parse_cli_args() -> CliArgs {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut screen = Screen::Home;
    let mut size = Vec2::new(1280.0_f32, 800.0_f32);
    let mut screenshot = None;
    let mut show_uninstalled = false;
    let mut search = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--screen" if i + 1 < args.len() => {
                screen = match args[i + 1].to_ascii_lowercase().as_str() {
                    "home" => Screen::Home,
                    "decoys" => Screen::Decoys,
                    "activity" | "history" => Screen::Activity,
                    "startup" => Screen::Startup,
                    "settings" => Screen::Settings,
                    _ => Screen::Home,
                };
                i += 2;
            }
            "--width" if i + 1 < args.len() => {
                if let Ok(w) = args[i + 1].parse::<f32>() {
                    size.x = w.max(840.0_f32);
                }
                i += 2;
            }
            "--height" if i + 1 < args.len() => {
                if let Ok(h) = args[i + 1].parse::<f32>() {
                    size.y = h.max(540.0_f32);
                }
                i += 2;
            }
            "--screenshot" if i + 1 < args.len() => {
                screenshot = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--show-uninstalled" => {
                show_uninstalled = true;
                i += 1;
            }
            "--search" if i + 1 < args.len() => {
                search = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    CliArgs {
        screen,
        size,
        screenshot,
        show_uninstalled,
        search,
    }
}

fn main() -> eframe::Result<()> {
    let cli = parse_cli_args();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([cli.size.x, cli.size.y])
        .with_min_inner_size([840.0_f32, 540.0_f32]);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "FYPOS",
        options,
        Box::new(move |cc| {
            Ok(Box::new(FyposApp::new(
                cc,
                cli.screen,
                cli.screenshot.clone(),
                cli.show_uninstalled,
                cli.search.clone(),
            )))
        }),
    )
}
