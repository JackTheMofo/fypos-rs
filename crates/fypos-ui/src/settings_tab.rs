//! Tab 4: Settings — unified protection status + "Turn on protection", manual options under
//! "Advanced", admin-rights note, and structured per-step Test Fire output.

use eframe::egui::{self, RichText, ScrollArea};
use fypos_core::{Config, ProtectionState, StartupMode, CONFIG_PATH, DATA_DIR};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use crate::theme::{
    badge, card_frame, detect_daemon_exe_path, BAD_BG, BAD_FG, NEUTRAL_BG, NEUTRAL_FG, OK_BG,
    OK_FG, TEXT_MUTED, WARN_BG, WARN_FG,
};

const SERVICE_NAME: &str = "FYPOS";
const TASK_NAME: &str = "FYPOS";

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestFireStep {
    passed: bool,
    text: String,
}

pub struct SettingsTab {
    startup_mode: StartupMode,
    daemon_exe_path: String,
    test_fire_rx: Option<Receiver<String>>,
    test_fire_raw: Option<String>,
    test_fire_steps: Vec<TestFireStep>,
    confirm_uninstall_all: bool,
    status_message: Option<String>,
}

impl SettingsTab {
    pub fn new() -> Self {
        Self {
            startup_mode: StartupMode::default(),
            daemon_exe_path: detect_daemon_exe_path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            test_fire_rx: None,
            test_fire_raw: None,
            test_fire_steps: Vec::new(),
            confirm_uninstall_all: false,
            status_message: None,
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        protection_state: &ProtectionState,
        save_config: &mut bool,
        remove_all_decoys: &mut bool,
        start_daemon: &mut bool,
    ) {
        if let Some(rx) = &self.test_fire_rx {
            if let Ok(output) = rx.try_recv() {
                self.test_fire_steps = parse_test_fire_steps(&output);
                self.test_fire_raw = Some(output);
                self.test_fire_rx = None;
            }
        }

        ui.heading("Settings");
        ui.add_space(6.0_f32);

        ScrollArea::vertical()
            .id_salt("settings_scroll")
            .show(ui, |ui| {
                // One unified protection status card.
                card_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Protection Status").strong());
                        match protection_state {
                            ProtectionState::Protected => badge(ui, "Protected", OK_FG, OK_BG),
                            ProtectionState::NotRunning => badge(ui, "Not running", BAD_FG, BAD_BG),
                            ProtectionState::Off => badge(ui, "Off", NEUTRAL_FG, NEUTRAL_BG),
                            ProtectionState::NoDecoysArmed => {
                                badge(ui, "No decoys armed", WARN_FG, WARN_BG)
                            }
                            ProtectionState::Error(_) => badge(ui, "Error", BAD_FG, BAD_BG),
                        }
                    });
                    ui.add_space(6.0_f32);

                    match protection_state {
                        ProtectionState::Protected => {
                            ui.label(
                                RichText::new(
                                    "FYPOS is running and actively watching your armed decoys.",
                                )
                                .color(OK_FG),
                            );
                        }
                        ProtectionState::NoDecoysArmed => {
                            ui.label(
                                RichText::new(
                                    "The daemon is running, but no decoys are armed yet. Open the Decoys tab and click 'Arm recommended'.",
                                )
                                .color(WARN_FG),
                            );
                        }
                        ProtectionState::Error(err) => {
                            ui.label(RichText::new(err).color(BAD_FG));
                        }
                        ProtectionState::Off | ProtectionState::NotRunning => {
                            ui.label(
                                RichText::new(
                                    "Turn on protection to enable monitoring and start the background daemon.",
                                )
                                .color(TEXT_MUTED),
                            );
                        }
                    }

                    ui.add_space(8.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        if !matches!(protection_state, ProtectionState::Protected) {
                            if ui
                                .button(RichText::new("Turn on protection").color(OK_FG).strong())
                                .clicked()
                            {
                                config.monitoring_enabled = true;
                                *save_config = true;
                                *start_daemon = true;
                            }
                        } else if ui.button("Pause protection").clicked() {
                            config.monitoring_enabled = false;
                            *save_config = true;
                        }
                    });
                });

                ui.add_space(8.0_f32);

                // Test Fire card with explicit ETW bypass disclosure and pass/fail steps.
                card_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Test Fire (Self-Check)").strong());
                        if self.test_fire_rx.is_some() {
                            badge(ui, "running...", NEUTRAL_FG, NEUTRAL_BG);
                        } else if !self.test_fire_steps.is_empty() {
                            let all_ok = self.test_fire_steps.iter().all(|s| s.passed);
                            if all_ok {
                                badge(ui, "all passed", OK_FG, OK_BG);
                            } else {
                                badge(ui, "check failed steps", BAD_FG, BAD_BG);
                            }
                        }
                    });
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new(
                            "Note: Test Fire exercises the whitelist gate, suspension, logging, and resume pipeline directly - it bypasses live ETW file monitoring.",
                        )
                        .color(WARN_FG),
                    );
                    ui.add_space(6.0_f32);
                    let running = self.test_fire_rx.is_some();
                    if ui
                        .add_enabled(!running, egui::Button::new("Test Fire"))
                        .clicked()
                    {
                        self.start_test_fire();
                    }

                    if !self.test_fire_steps.is_empty() {
                        ui.add_space(8.0_f32);
                        for step in &self.test_fire_steps {
                            ui.horizontal_wrapped(|ui| {
                                if step.passed {
                                    badge(ui, "PASS", OK_FG, OK_BG);
                                } else {
                                    badge(ui, "FAIL", BAD_FG, BAD_BG);
                                }
                                ui.label(&step.text);
                            });
                        }
                    }

                    if let Some(raw) = &self.test_fire_raw {
                        ui.add_space(4.0_f32);
                        egui::CollapsingHeader::new(
                            RichText::new("Raw output").color(TEXT_MUTED),
                        )
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.label(RichText::new(raw).monospace().color(TEXT_MUTED));
                        });
                    }
                });

                ui.add_space(8.0_f32);

                // Allowed programs card ("Always allow" list keyed by path + SHA-256).
                card_frame().show(ui, |ui| {
                    ui.label(RichText::new("Allowed programs").strong());
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new(
                            "Matched by path and SHA-256. If a program updates or its file changes, you will need to allow it again.",
                        )
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(6.0_f32);
                    if config.allowed_programs.is_empty() {
                        ui.label(RichText::new("No allowed programs yet.").color(TEXT_MUTED));
                    } else {
                        let mut remove_path: Option<String> = None;
                        for prog in &config.allowed_programs {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(&prog.path).monospace());
                                let short_hash = &prog.sha256[..12.min(prog.sha256.len())];
                                ui.label(
                                    RichText::new(format!("sha256:{short_hash}"))
                                        .color(TEXT_MUTED)
                                        .monospace(),
                                );
                                if ui.button("Remove").clicked() {
                                    remove_path = Some(prog.path.clone());
                                }
                            });
                            ui.separator();
                        }
                        if let Some(p) = remove_path {
                            config.remove_allowed_program(&p);
                            *save_config = true;
                            self.status_message = Some(format!("Removed '{p}' from Allowed programs."));
                        }
                    }
                });

                ui.add_space(8.0_f32);

                // Manual options collapsed under Advanced.
                card_frame().show(ui, |ui| {
                    egui::CollapsingHeader::new(RichText::new("Advanced").strong())
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.add_space(4.0_f32);
                            ui.label(
                                RichText::new(
                                    "Administrator rights are required for: installing/uninstalling services or elevated tasks, live ETW file monitoring, adding/removing firewall rules, and disabling system tasks/HKLM keys.",
                                )
                                .color(TEXT_MUTED),
                            );
                            ui.add_space(8.0_f32);
                            ui.separator();
                            ui.add_space(8.0_f32);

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

                            ui.add_space(8.0_f32);
                            ui.separator();
                            ui.add_space(8.0_f32);

                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("fypos-daemon.exe:").color(TEXT_MUTED));
                                ui.text_edit_singleline(&mut self.daemon_exe_path);
                                if ui.button("Browse...").clicked() {
                                    if let Some(p) = rfd::FileDialog::new()
                                        .add_filter("Executable", &["exe"])
                                        .pick_file()
                                    {
                                        self.daemon_exe_path = p.to_string_lossy().to_string();
                                    }
                                }
                            });
                            ui.add_space(6.0_f32);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Startup mode:").color(TEXT_MUTED));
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
                            ui.horizontal_wrapped(|ui| match self.startup_mode {
                                StartupMode::WindowsService => {
                                    if ui.button("Install Windows Service").clicked() {
                                        self.status_message =
                                            Some(install_service(&self.daemon_exe_path));
                                    }
                                    if ui.button("Uninstall Service").clicked() {
                                        self.status_message = Some(uninstall_service());
                                    }
                                }
                                StartupMode::ScheduledTask | StartupMode::Disabled => {
                                    if ui.button("Install Elevated Task (at logon)").clicked() {
                                        self.status_message =
                                            Some(install_task(&self.daemon_exe_path));
                                    }
                                    if ui.button("Uninstall Task").clicked() {
                                        self.status_message = Some(uninstall_task());
                                    }
                                }
                            });

                            ui.add_space(8.0_f32);
                            ui.label(
                                RichText::new(format!(
                                    "Data dir: {DATA_DIR}   |   Config: {CONFIG_PATH}"
                                ))
                                .color(TEXT_MUTED)
                                .monospace(),
                            );

                            ui.add_space(10.0_f32);
                            ui.separator();
                            ui.add_space(8.0_f32);

                            if self.confirm_uninstall_all {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(
                                            "Stop daemon, remove service/task, and delete tracked decoys?",
                                        )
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
                                    RichText::new("Uninstall daemon & remove all decoys")
                                        .color(BAD_FG),
                                )
                                .clicked()
                            {
                                self.confirm_uninstall_all = true;
                            }
                        });
                });

                if let Some(msg) = &self.status_message {
                    ui.add_space(8.0_f32);
                    ui.add(egui::Label::new(RichText::new(msg).color(TEXT_MUTED)).wrap());
                }
            });
    }

    pub fn set_status(&mut self, msg: String) {
        self.status_message = Some(msg);
    }

    fn start_test_fire(&mut self) {
        let exe = self.daemon_exe_path.trim().to_string();
        if exe.is_empty() || !Path::new(&exe).exists() {
            self.test_fire_steps = vec![TestFireStep {
                passed: false,
                text: "fypos-daemon.exe not found. Set its path under Advanced.".to_string(),
            }];
            self.test_fire_raw = None;
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.test_fire_rx = Some(rx);
        self.test_fire_raw = None;
        self.test_fire_steps.clear();

        thread::spawn(move || {
            let result = Command::new(&exe).arg("--test-fire").output();
            let text = match result {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    format!("exit {}\n{}{}", out.status, stdout, stderr)
                }
                Err(err) => format!("[FAIL] Failed to launch --test-fire: {err}"),
            };
            let _ = tx.send(text);
        });
    }
}

fn parse_test_fire_steps(output: &str) -> Vec<TestFireStep> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("[PASS]") {
                Some(TestFireStep {
                    passed: true,
                    text: rest.trim().to_string(),
                })
            } else {
                trimmed.strip_prefix("[FAIL]").map(|rest| TestFireStep {
                    passed: false,
                    text: rest.trim().to_string(),
                })
            }
        })
        .collect()
}

fn build_sc_create_args(exe_path: &str) -> Vec<String> {
    vec![
        "create".to_string(),
        SERVICE_NAME.to_string(),
        "binPath=".to_string(),
        format!("\"{exe_path}\""),
        "start=".to_string(),
        "auto".to_string(),
    ]
}

fn build_schtasks_create_args(exe_path: &str) -> Vec<String> {
    vec![
        "/Create".to_string(),
        "/TN".to_string(),
        TASK_NAME.to_string(),
        "/SC".to_string(),
        "ONLOGON".to_string(),
        "/RL".to_string(),
        "HIGHEST".to_string(),
        "/TR".to_string(),
        format!("\"{exe_path}\" --daemon"),
        "/F".to_string(),
    ]
}

fn install_service(exe_path: &str) -> String {
    if exe_path.trim().is_empty() || !Path::new(exe_path).exists() {
        return "Service install aborted: fypos-daemon.exe path does not exist.".to_string();
    }
    let args = build_sc_create_args(exe_path);
    match Command::new("sc").args(&args).status() {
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
    let args = build_schtasks_create_args(exe_path);
    match Command::new("schtasks").args(&args).status() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc_create_splits_binpath_and_quotes_spaces() {
        let args = build_sc_create_args(r"C:\Program Files\FYPOS\fypos-daemon.exe");
        assert_eq!(args[0], "create");
        assert_eq!(args[1], "FYPOS");
        assert_eq!(args[2], "binPath=");
        assert_eq!(args[3], r#""C:\Program Files\FYPOS\fypos-daemon.exe""#);
        assert_eq!(args[4], "start=");
        assert_eq!(args[5], "auto");
    }

    #[test]
    fn schtasks_create_launches_daemon_mode_with_quotes() {
        let args = build_schtasks_create_args(r"C:\Program Files\FYPOS\fypos-daemon.exe");
        assert_eq!(args[7], "/TR");
        assert_eq!(
            args[8],
            r#""C:\Program Files\FYPOS\fypos-daemon.exe" --daemon"#
        );
    }

    #[test]
    fn parses_test_fire_pass_fail_lines() {
        let raw = "[INFO] bypasses ETW\n[PASS] Loaded whitelist\n[FAIL] Suspend failed\n";
        let steps = parse_test_fire_steps(raw);
        assert_eq!(steps.len(), 2);
        assert!(steps[0].passed);
        assert_eq!(steps[0].text, "Loaded whitelist");
        assert!(!steps[1].passed);
        assert_eq!(steps[1].text, "Suspend failed");
    }
}
