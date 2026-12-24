//! Daemon startup registration modes (Windows Service or Scheduled Task).

use serde::{Deserialize, Serialize};

/// How `fypos-daemon` is configured to launch automatically on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupMode {
    Disabled,
    #[default]
    WindowsService,
    ScheduledTask,
}

impl StartupMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::WindowsService => "Windows Service",
            Self::ScheduledTask => "Scheduled Task",
        }
    }
}
