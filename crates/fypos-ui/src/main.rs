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
use fypos_core::{
    classify_protection_state, resolve_spec_path, Config, DaemonStatus, DecoyManifest, DecoySpec,
    ProtectionState, CONFIG_PATH, DAEMON_STATUS_PATH, DECOY_MANIFEST_PATH,
};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use decoys_tab::DecoysTab;
use history_tab::HistoryTab;
use settings_tab::SettingsTab;
use startup_tab::StartupTab;
use theme::{
    apply_pitch_black_theme, badge, detect_daemon_exe_path, BAD_BG, BAD_FG, NEUTRAL_BG, NEUTRAL_FG,
    OK_BG, OK_FG, WARN_BG, WARN_FG,
};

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
    protection_state: ProtectionState,
    last_status_poll: Option<Instant>,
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

        let mut app = Self {
            active_tab: Tab::Decoys,
            protection_state: ProtectionState::NotRunning,
            last_status_poll: None,
            decoys_tab: DecoysTab::new(&config, spec),
            history_tab: HistoryTab::new(),
            startup_tab: StartupTab::new(),
            settings_tab: SettingsTab::new(),
            config,
        };
        app.poll_daemon_status();
        app
    }

    fn poll_daemon_status(&mut self) {
        let status = DaemonStatus::load(DAEMON_STATUS_PATH).ok();
        let armed_count = DecoyManifest::load(DECOY_MANIFEST_PATH)
            .map(|m| m.files.len())
            .unwrap_or(0);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.protection_state = classify_protection_state(
            self.config.monitoring_enabled,
            status.as_ref(),
            now_unix,
            armed_count,
        );
        self.last_status_poll = Some(Instant::now());
    }

    fn try_start_daemon(&mut self) {
        // Prefer registered Windows Service or Scheduled Task; fall back to direct `--daemon`.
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

        egui::TopBottomPanel::top("fypos_header").show(ctx, |ui| {
            ui.add_space(6.0_f32);
            ui.horizontal_wrapped(|ui| {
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
                ui.add_space(12.0_f32);
                match &self.protection_state {
                    ProtectionState::Protected => {
                        badge(ui, "Protected", OK_FG, OK_BG);
                    }
                    ProtectionState::NotRunning => {
                        badge(ui, "Not running", BAD_FG, BAD_BG);
                        if ui.button("Start").clicked() {
                            start_daemon = true;
                        }
                    }
                    ProtectionState::Off => {
                        badge(ui, "Off", NEUTRAL_FG, NEUTRAL_BG);
                    }
                    ProtectionState::NoDecoysArmed => {
                        badge(ui, "No decoys armed", WARN_FG, WARN_BG);
                    }
                    ProtectionState::Error(err) => {
                        let resp = ui.horizontal(|ui| {
                            badge(ui, "Error", BAD_FG, BAD_BG);
                        });
                        resp.response.on_hover_text(err);
                    }
                }
            });
            ui.add_space(6.0_f32);
        });

        if let ProtectionState::Error(err) = &self.protection_state {
            egui::TopBottomPanel::top("fypos_error_banner").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    badge(ui, "Daemon Error", BAD_FG, BAD_BG);
                    ui.label(RichText::new(err).color(BAD_FG));
                });
            });
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(6.0_f32);
            match self.active_tab {
                Tab::Decoys => self.decoys_tab.ui(ui, &mut self.config, &mut save_config),
                Tab::HistoryAndQuarantine => {
                    self.history_tab.ui(ui, &mut self.config, &mut save_config)
                }
                Tab::Startup => self.startup_tab.ui(ui),
                Tab::Settings => self.settings_tab.ui(
                    ui,
                    &mut self.config,
                    &self.protection_state,
                    &mut save_config,
                    &mut remove_all_decoys,
                    &mut start_daemon,
                ),
            }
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
