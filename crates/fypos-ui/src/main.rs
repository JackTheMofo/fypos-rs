//! Portable FYPOS configuration GUI built with `egui` / `eframe` (no webview).

use eframe::egui::{self, Color32, Stroke, Visuals};
use fypos_core::{Config, StartupMode, CONFIG_PATH, DATA_DIR, EVENTS_LOG_PATH, QUARANTINE_DIR};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Decoys,
    HistoryAndQuarantine,
    Startup,
    Settings,
}

struct FyposApp {
    active_tab: Tab,
    config: Config,
    startup_mode: StartupMode,
}

impl FyposApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_pitch_black_theme(&cc.egui_ctx);
        let config = Config::load(CONFIG_PATH).unwrap_or_default();
        Self {
            active_tab: Tab::Decoys,
            config,
            startup_mode: StartupMode::default(),
        }
    }
}

fn apply_pitch_black_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    let black = Color32::BLACK;
    let surface = Color32::from_rgb(10, 10, 12);
    let border = Color32::from_rgb(38, 38, 44);
    let accent = Color32::from_rgb(96, 165, 250);

    visuals.window_fill = black;
    visuals.panel_fill = black;
    visuals.extreme_bg_color = black;
    visuals.faint_bg_color = surface;

    visuals.widgets.noninteractive.bg_fill = surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(16, 16, 20);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(24, 24, 30);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent);
    visuals.widgets.active.bg_fill = Color32::from_rgb(30, 34, 46);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent);
    visuals.selection.bg_fill = Color32::from_rgb(30, 58, 100);
    visuals.selection.stroke = Stroke::new(1.0_f32, accent);

    ctx.set_visuals(visuals);
}

impl eframe::App for FyposApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("fypos_header").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("FYPOS");
                ui.separator();
                ui.selectable_value(&mut self.active_tab, Tab::Decoys, "Decoys");
                ui.selectable_value(
                    &mut self.active_tab,
                    Tab::HistoryAndQuarantine,
                    "History & Quarantine",
                );
                ui.selectable_value(&mut self.active_tab, Tab::Startup, "Startup");
                ui.selectable_value(&mut self.active_tab, Tab::Settings, "Settings");
            });
            ui.add_space(6.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            match self.active_tab {
                Tab::Decoys => {
                    ui.heading("Decoys");
                    ui.add_space(4.0);
                    ui.label("Manage bait files and decoy profiles defined in specs/decoys.toml.");
                    ui.add_space(8.0);
                    ui.label(format!("Enabled decoy overrides: {}", self.config.enabled_decoys.len()));
                }
                Tab::HistoryAndQuarantine => {
                    ui.heading("History & Quarantine");
                    ui.add_space(4.0);
                    ui.label(format!("Event log: {EVENTS_LOG_PATH}"));
                    ui.label(format!("Quarantine directory: {QUARANTINE_DIR}"));
                }
                Tab::Startup => {
                    ui.heading("Startup");
                    ui.add_space(4.0);
                    ui.label(format!("Daemon startup mode: {}", self.startup_mode.label()));
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.startup_mode, StartupMode::Disabled, "Disabled");
                        ui.selectable_value(
                            &mut self.startup_mode,
                            StartupMode::WindowsService,
                            "Windows Service",
                        );
                        ui.selectable_value(
                            &mut self.startup_mode,
                            StartupMode::ScheduledTask,
                            "Scheduled Task",
                        );
                    });
                }
                Tab::Settings => {
                    ui.heading("Settings");
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.config.monitoring_enabled, "Enable monitoring");
                    ui.checkbox(
                        &mut self.config.freeze_on_hit,
                        "Freeze suspicious processes (never whitelisted)",
                    );
                    ui.checkbox(&mut self.config.notifications_enabled, "Desktop notifications");
                    ui.checkbox(&mut self.config.auto_update_enabled, "Automatic updates");
                    ui.add_space(8.0);
                    ui.label(format!("Data directory: {DATA_DIR}"));
                    ui.label(format!("Config file: {CONFIG_PATH}"));
                }
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 620.0])
            .with_min_inner_size([720.0, 480.0]),
        ..Default::default()
    };

    eframe::run_native(
        "FYPOS",
        options,
        Box::new(|cc| Ok(Box::new(FyposApp::new(cc)))),
    )
}
