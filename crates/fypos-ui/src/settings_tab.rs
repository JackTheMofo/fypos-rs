//! Tab 4: Settings — daemon install/uninstall (Service or elevated Task), Test Fire, updates.

use eframe::egui::{self, RichText, ScrollArea};
use fypos_core::{Config, StartupMode, CONFIG_PATH, DATA_DIR};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use crate::theme::{badge, card_frame, BAD_FG, NEUTRAL_BG, NEUTRAL_FG, OK_BG, OK_FG, TEXT_MUTED};

const SERVICE_NAME: &str = "FYPOS";
const TASK_NAME: &str = "FYPOS";

pub struct SettingsTab {
    startup_mode: StartupMode,
    daemon_exe_path: String,
    test_fire_rx: Option<Receiver<String>>,
    test_fire_output: Option<String>,
    confirm_uninstall_all: bool,
    status_message: Option<String>,
}

impl SettingsTab {
    pub fn new() -> Self {
        Self {
            startup_mode: StartupMode::default(),
            daemon_exe_path: detect_daemon_exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            test_fire_rx: None,
            test_fire_output: None,
            confirm_uninstall_all: false,
            status_message: None,
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        save_config: &mut bool,
        remove_all_decoys: &mut bool,
    ) {
        // Poll background `--test-fire` result if running.
        if let Some(rx) = &self.test_fire_rx {
            if let Ok(output) = rx.try_recv() {
                self.test_fire_output = Some(output);
                self.test_fire_rx = None;
            }
        }

        ui.heading("Settings");
        ui.add_space(6.0_f32);

        ScrollArea::vertical()
            .id_salt("settings_scroll")
            .show(ui, |ui| {
                // Preferences card.
                card_frame().show(ui, |ui| {
                    ui.label(RichText::new("Monitoring & Alerts").strong());
                    ui.add_space(6.0_f32);
                    if ui
                        .checkbox(&mut config.monitoring_enabled, "Enable ETW monitoring")
                        .changed()
                    {
                        *save_config = true;
                    }
                    if ui
                        .checkbox(
                            &mut config.freeze_on_hit,
                            "Freeze non-whitelisted processes on decoy hit (never whitelisted)",
                        )
                        .changed()
                    {
                        *save_config = true;
                    }
                    if ui
                        .checkbox(
                            &mut config.notifications_enabled,
                            "Show Windows Toast notifications",
                        )
                        .changed()
                    {
                        *save_config = true;
                    }
                    if ui
                        .checkbox(
                            &mut config.auto_update_enabled,
                            "Check for updates via GitHub Releases API",
                        )
                        .changed()
                    {
                        *save_config = true;
                    }
                    ui.add_space(6.0_f32);
                    ui.label(
                        RichText::new(format!("Data dir: {DATA_DIR}   |   Config: {CONFIG_PATH}"))
                            .color(TEXT_MUTED)
                            .monospace()
                            .small(),
                    );
                });

                ui.add_space(8.0_f32);

                // Daemon install/uninstall card.
                card_frame().show(ui, |ui| {
                    ui.label(RichText::new("Daemon Installation").strong());
                    ui.add_space(6.0_f32);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("fypos-daemon.exe:").color(TEXT_MUTED));
                        ui.text_edit_singleline(&mut self.daemon_exe_path);
                        if ui.button("Browse…").clicked() {
                            if let Some(p) = rfd::FileDialog::new()
                                .add_filter("Executable", &["exe"])
                                .pick_file()
                            {
                                self.daemon_exe_path = p.to_string_lossy().to_string();
                            }
                        }
                    });
                    ui.add_space(6.0_f32);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Mode:").color(TEXT_MUTED));
                        ui.selectable_value(
                            &mut self.startup_mode,
                            StartupMode::WindowsService,
                            "Windows Service",
                        );
                        ui.selectable_value(
                            &mut self.startup_mode,
                            StartupMode::ScheduledTask,
                            "Elevated Scheduled Task",
                        );
                    });
                    ui.add_space(6.0_f32);
                    ui.horizontal(|ui| {
                        match self.startup_mode {
                            StartupMode::WindowsService => {
                                if ui.button("Install Windows Service").clicked() {
                                    self.status_message = Some(install_service(&self.daemon_exe_path));
                                }
                                if ui.button("Uninstall Service").clicked() {
                                    self.status_message = Some(uninstall_service());
                                }
                            }
                            StartupMode::ScheduledTask | StartupMode::Disabled => {
                                if ui.button("Install Elevated Task (at logon)").clicked() {
                                    self.status_message = Some(install_task(&self.daemon_exe_path));
                                }
                                if ui.button("Uninstall Task").clicked() {
                                    self.status_message = Some(uninstall_task());
                                }
                            }
                        }
                    });
                    ui.label(
                        RichText::new("Installing/uninstalling services or elevated tasks requires Administrator rights.")
                            .color(TEXT_MUTED)
                            .small(),
                    );
                });

                ui.add_space(8.0_f32);

                // Verification / Test Fire card.
                card_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("End-to-End Verification").strong());
                        if self.test_fire_rx.is_some() {
                            badge(ui, "running…", NEUTRAL_FG, NEUTRAL_BG);
                        } else if self.test_fire_output.is_some() {
                            badge(ui, "done", OK_FG, OK_BG);
                        }
                    });
                    ui.add_space(6.0_f32);
                    let running = self.test_fire_rx.is_some();
                    if ui
                        .add_enabled(!running, egui::Button::new("Test Fire"))
                        .clicked()
                    {
                        self.start_test_fire();
                    }
                    if let Some(output) = &self.test_fire_output {
                        ui.add_space(6.0_f32);
                        ui.label(RichText::new(output).monospace().small().color(TEXT_MUTED));
                    }
                });

                ui.add_space(8.0_f32);

                // Uninstall all card.
                card_frame().show(ui, |ui| {
                    ui.label(RichText::new("Uninstall").color(BAD_FG).strong());
                    ui.add_space(6.0_f32);
                    if self.confirm_uninstall_all {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Stop daemon, remove service/task, and delete tracked decoys?")
                                    .color(BAD_FG),
                            );
                            if ui
                                .button(RichText::new("Confirm Uninstall").color(BAD_FG))
                                .clicked()
                            {
                                let s_msg = uninstall_service();
                                let t_msg = uninstall_task();
                                *remove_all_decoys = true;
                                self.status_message = Some(format!("{s_msg} | {t_msg}"));
                                self.confirm_uninstall_all = false;
                            }
                            if ui.button("Cancel").clicked() {
                                self.confirm_uninstall_all = false;
                            }
                        });
                    } else if ui
                        .button(
                            RichText::new("Uninstall daemon & remove all decoys").color(BAD_FG),
                        )
                        .clicked()
                    {
                        self.confirm_uninstall_all = true;
                    }
                });

                if let Some(msg) = &self.status_message {
                    ui.add_space(8.0_f32);
                    ui.label(RichText::new(msg).color(TEXT_MUTED).small());
                }
            });
    }

    pub fn set_status(&mut self, msg: String) {
        self.status_message = Some(msg);
    }

    fn start_test_fire(&mut self) {
        let exe = self.daemon_exe_path.trim().to_string();
        if exe.is_empty() || !Path::new(&exe).exists() {
            self.test_fire_output = Some(
                "fypos-daemon.exe not found. Set its path above or build fypos-daemon first."
                    .to_string(),
            );
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.test_fire_rx = Some(rx);
        self.test_fire_output = None;

        thread::spawn(move || {
            let result = Command::new(&exe).arg("--test-fire").output();
            let text = match result {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    format!("exit {}\n{}{}", out.status, stdout, stderr)
                }
                Err(err) => format!("failed to launch --test-fire: {err}"),
            };
            let _ = tx.send(text);
        });
    }
}

fn detect_daemon_exe() -> Option<PathBuf> {
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            let sibling = dir.join("fypos-daemon.exe");
            if sibling.exists() {
                return Some(sibling);
            }
        }
    }
    let debug = PathBuf::from("target\\debug\\fypos-daemon.exe");
    if debug.exists() {
        return Some(debug);
    }
    None
}

fn install_service(exe_path: &str) -> String {
    if exe_path.trim().is_empty() || !Path::new(exe_path).exists() {
        return "Service install aborted: fypos-daemon.exe path does not exist.".to_string();
    }
    let bin_arg = format!("binPath= \"{exe_path}\"");
    match Command::new("sc")
        .args(["create", SERVICE_NAME, &bin_arg, "start=", "auto"])
        .status()
    {
        Ok(s) if s.success() => format!("Installed Windows Service '{SERVICE_NAME}'."),
        Ok(s) => format!("sc.exe create exited with {s}."),
        Err(e) => format!("failed to run sc.exe: {e}"),
    }
}

fn uninstall_service() -> String {
    let _ = Command::new("sc").args(["stop", SERVICE_NAME]).status();
    match Command::new("sc").args(["delete", SERVICE_NAME]).status() {
        Ok(s) if s.success() => format!("Removed Windows Service '{SERVICE_NAME}'."),
        Ok(s) => format!("sc.exe delete exited with {s}."),
        Err(e) => format!("failed to run sc.exe: {e}"),
    }
}

fn install_task(exe_path: &str) -> String {
    if exe_path.trim().is_empty() || !Path::new(exe_path).exists() {
        return "Task install aborted: fypos-daemon.exe path does not exist.".to_string();
    }
    let tr = format!("\"{exe_path}\"");
    match Command::new("schtasks")
        .args([
            "/Create",
            "/TN",
            TASK_NAME,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/TR",
            &tr,
            "/F",
        ])
        .status()
    {
        Ok(s) if s.success() => format!("Installed elevated logon task '{TASK_NAME}'."),
        Ok(s) => format!("schtasks /Create exited with {s}."),
        Err(e) => format!("failed to run schtasks: {e}"),
    }
}

fn uninstall_task() -> String {
    match Command::new("schtasks")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .status()
    {
        Ok(s) if s.success() => format!("Removed scheduled task '{TASK_NAME}'."),
        Ok(s) => format!("schtasks /Delete exited with {s}."),
        Err(e) => format!("failed to run schtasks: {e}"),
    }
}
