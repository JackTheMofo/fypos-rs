//! Lightweight GitHub Releases update checker with SHA-256 checksum verification.
//!
//! Uses Windows' built-in `curl.exe` instead of bundling an async TLS stack so
//! `fypos-daemon` remains lightweight with minimal runtime overhead.

use anyhow::{bail, Context, Result};
use fypos_core::sha256_file;
use serde::Deserialize;
use std::path::Path;
use std::process::Command;

use crate::notify::Notifier;

/// Default GitHub repository slug (`<owner>/fypos-rs`). Override via `FYPOS_GITHUB_REPO`.
pub const DEFAULT_GITHUB_REPO: &str = "JackTheMofo/fypos-rs";

/// Metadata for a release asset returned by the GitHub Releases API.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
}

/// Subset of the GitHub Releases `/releases/latest` JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// Checks GitHub Releases for newer FYPOS builds and verifies SHA-256 checksums.
#[allow(dead_code)]
pub struct Updater {
    enabled: bool,
    repo: String,
}

#[allow(dead_code)]
impl Updater {
    pub fn new(enabled: bool) -> Self {
        let repo = std::env::var("FYPOS_GITHUB_REPO")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string());
        Self { enabled, repo }
    }

    pub fn with_repo(mut self, repo: impl Into<String>) -> Self {
        self.repo = repo.into();
        self
    }

    pub fn api_url(&self) -> String {
        format!(
            "https://api.github.com/repos/{}/releases/latest",
            self.repo.trim_matches('/')
        )
    }

    /// Check GitHub Releases API and notify via Windows Toast if a newer version exists.
    ///
    /// Returns `Ok(Some(release))` when an update is available, or `Ok(None)` when disabled
    /// or already up-to-date.
    pub fn check_for_updates(&self, notifier: &Notifier) -> Result<Option<ReleaseInfo>> {
        if !self.enabled {
            return Ok(None);
        }

        let current = env!("CARGO_PKG_VERSION");
        let url = self.api_url();
        let output = Command::new("curl.exe")
            .args([
                "-sSL",
                "--fail",
                "--max-time",
                "10",
                "-H",
                &format!("User-Agent: fypos-daemon/{current}"),
                "-H",
                "Accept: application/vnd.github+json",
                &url,
            ])
            .output()
            .with_context(|| format!("failed to invoke curl.exe for {url}"))?;

        if !output.status.success() {
            bail!("GitHub update check failed ({}): {}", url, output.status);
        }

        let body = String::from_utf8_lossy(&output.stdout);
        let release = parse_release_json(&body)?;
        if is_newer_version(current, &release.tag_name) {
            tracing::info!(current, latest = %release.tag_name, "FYPOS update available");
            notifier.notify_update_available(current, &release.tag_name);
            Ok(Some(release))
        } else {
            Ok(None)
        }
    }
}

/// Parse a GitHub Releases `/releases/latest` JSON document.
pub fn parse_release_json(raw: &str) -> Result<ReleaseInfo> {
    serde_json::from_str(raw).context("failed to parse GitHub Releases API response")
}

/// Parse a semantic version string such as `"v1.0.0"`, `"1.2.3"`, or `"v1.2.3-rc.1"`.
pub fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let stripped = version
        .trim()
        .strip_prefix('v')
        .or_else(|| version.trim().strip_prefix('V'))
        .unwrap_or(version.trim());
    let core = stripped.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// Return true if `latest_tag` represents a strictly higher semver than `current`.
pub fn is_newer_version(current: &str, latest_tag: &str) -> bool {
    match (parse_semver(current), parse_semver(latest_tag)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Look up the expected SHA-256 hex digest for `filename` inside a `SHA256SUMS.txt` file.
#[allow(dead_code)]
pub fn lookup_sha256sum(sums_txt: &str, filename: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name.eq_ignore_ascii_case(filename) && hash.len() == 64 {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Verify that a downloaded file matches its expected SHA-256 hex digest.
#[allow(dead_code)]
pub fn verify_sha256_checksum(file_path: &Path, expected_hex: &str) -> Result<()> {
    let actual = sha256_file(file_path)?;
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        bail!(
            "SHA-256 checksum mismatch for {}: expected {expected}, got {actual}",
            file_path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn compares_semver_tags_accurately() {
        assert_eq!(parse_semver("v1.0.0"), Some((1, 0, 0)));
        assert_eq!(parse_semver("0.1.0-beta.1"), Some((0, 1, 0)));
        assert!(is_newer_version("0.1.0", "v1.0.0"));
        assert!(is_newer_version("1.0.0", "v1.0.1"));
        assert!(!is_newer_version("1.0.0", "v1.0.0"));
        assert!(!is_newer_version("1.2.0", "v1.1.9"));
        assert!(!is_newer_version("1.0.0", "not-a-version"));
    }

    #[test]
    fn parses_release_json_and_checksums() {
        let json = r#"{
            "tag_name": "v1.0.0",
            "html_url": "https://github.com/JackTheMofo/fypos-rs/releases/tag/v1.0.0",
            "assets": [
                {"name": "fypos-daemon.exe", "browser_download_url": "https://example.invalid/fypos-daemon.exe"},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://example.invalid/SHA256SUMS.txt"}
            ]
        }"#;
        let info = parse_release_json(json).unwrap();
        assert_eq!(info.tag_name, "v1.0.0");
        assert_eq!(info.assets.len(), 2);

        let sums =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  fypos-daemon.exe\n";
        assert_eq!(
            lookup_sha256sum(sums, "fypos-daemon.exe").as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn verify_sha256_checksum_detects_mismatch() {
        let path = std::env::temp_dir().join(format!("fypos-sum-test-{}.bin", std::process::id()));
        fs::write(&path, b"").unwrap();
        let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(verify_sha256_checksum(&path, empty_sha).is_ok());
        assert!(verify_sha256_checksum(
            &path,
            "0000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_err());
        let _ = fs::remove_file(&path);
    }
}
