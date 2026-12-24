//! Background updater scaffold.

#[allow(dead_code)]
pub struct Updater {
    enabled: bool,
}

impl Updater {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }
}
