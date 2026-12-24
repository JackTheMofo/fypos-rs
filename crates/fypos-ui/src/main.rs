//! Portable FYPOS configuration GUI built with `egui` / `eframe` (no webview).
//!
//! Communicates exclusively through `C:\ProgramData\FYPOS\` state and external CLI actions,
//! keeping `fypos-ui` decoupled from `fypos-daemon` internals.

mod decoys_tab;
mod history_tab;
mod settings_tab;
mod startup_tab;
mod theme;

use eframe::egui::{self, RichText};
use fypos_core::{Config, DecoySpec, CONFIG_PATH, DEFAULT_DECOYS_SPEC_PATH};
use std::path::PathBuf;

use decoys_tab::DecoysTab;
use history_tab::HistoryTab;
use settings_tab::SettingsTab;
use startup_tab::StartupTab;
use theme::{apply_pitch_black_theme, TEXT_MUTED};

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
    decoys_tab: DecoysTab,
    history_tab: HistoryTab,
    startup_tab: StartupTab,
    settings_tab: SettingsTab,
}

impl FyposApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_pitch_black_theme(&cc.egui_ctx);
        let config = Config::load(CONFIG_PATH).unwrap_or_default();
        let spec = load_decoys_spec();

        Self {
            active_tab: Tab::Decoys,
            decoys_tab: DecoysTab::new(&config, spec),
            history_tab: HistoryTab::new(),
            startup_tab: StartupTab::new(),
            settings_tab: SettingsTab::new(),
            config,
        }
    }
}

fn load_decoys_spec() -> Result<DecoySpec, String> {
    let cwd_path = PathBuf::from(DEFAULT_DECOYS_SPEC_PATH);
    if cwd_path.exists() {
        return DecoySpec::load(&cwd_path).map_err(|e| e.to_string());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside_exe = dir.join("specs").join("decoys.toml");
            if beside_exe.exists() {
                return DecoySpec::load(&beside_exe).map_err(|e| e.to_string());
            }
        }
    }
    Err(format!("file not found: {DEFAULT_DECOYS_SPEC_PATH}"))
}

impl eframe::App for FyposApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut save_config = false;
        let mut remove_all_decoys = false;

        egui::TopBottomPanel::top("fypos_header").show(ctx, |ui| {
            ui.add_space(6.0_f32);
            ui.horizontal(|ui| {
                ui.label(RichText::new("FYPOS").size(16.0_f32).strong());
                ui.separator();
                ui.selectable_value(&mut self.active_tab, Tab::Decoys, "Decoys");
                ui.selectable_value(
                    &mut self.active_tab,
                    Tab::HistoryAndQuarantine,
                    "History & Quarantine",
                );
                ui.selectable_value(&mut self.active_tab, Tab::Startup, "Startup");
                ui.selectable_value(&mut self.active_tab, Tab::Settings, "Settings");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let state = if self.config.monitoring_enabled {
                        "Monitoring ON"
                    } else {
                        "Monitoring OFF"
                    };
                    ui.label(RichText::new(state).color(TEXT_MUTED).small());
                });
            });
            ui.add_space(6.0_f32);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(6.0_f32);
            match self.active_tab {
                Tab::Decoys => self.decoys_tab.ui(ui, &mut self.config, &mut save_config),
                Tab::HistoryAndQuarantine => self.history_tab.ui(ui),
                Tab::Startup => self.startup_tab.ui(ui),
                Tab::Settings => self.settings_tab.ui(
                    ui,
                    &mut self.config,
                    &mut save_config,
                    &mut remove_all_decoys,
                ),
            }
        });

        if save_config {
            if let Err(err) = self.config.save(CONFIG_PATH) {
                self.settings_tab
                    .set_status(format!("Failed to save config.toml: {err}"));
            }
        }
        if remove_all_decoys {
            let msg = self.decoys_tab.remove_all_decoys(&self.config);
            self.settings_tab.set_status(msg);
        }
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1080.0_f32, 680.0_f32])
            .with_min_inner_size([840.0_f32, 540.0_f32]),
        ..Default::default()
    };

    eframe::run_native(
        "FYPOS",
        options,
        Box::new(|cc| Ok(Box::new(FyposApp::new(cc)))),
    )
}
