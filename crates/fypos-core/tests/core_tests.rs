use fypos_core::{
    now_utc_iso8601, sha256_hex, Config, DecoyManager, DecoyManifest, DecoySpec, EventAction,
    EventRecord, LogStore, PathContext, PlantFileOutcome, RemoveOutcome, VerifyOutcome,
    WhitelistSpec,
};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn repo_spec_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("specs")
        .join(name)
}

fn test_path_context(root: &TempDir) -> PathContext {
    let base = root.path();
    let mut ctx = PathContext::with_env([
        ("USERPROFILE", base.join("User").to_string_lossy().to_string()),
        (
            "APPDATA",
            base.join("User\\AppData\\Roaming")
                .to_string_lossy()
                .to_string(),
        ),
        (
            "LOCALAPPDATA",
            base.join("User\\AppData\\Local")
                .to_string_lossy()
                .to_string(),
        ),
        (
            "ProgramFiles",
            base.join("Program Files").to_string_lossy().to_string(),
        ),
        (
            "ProgramFiles(x86)",
            base.join("Program Files (x86)")
                .to_string_lossy()
                .to_string(),
        ),
        (
            "ProgramData",
            base.join("ProgramData").to_string_lossy().to_string(),
        ),
        (
            "SystemRoot",
            base.join("Windows").to_string_lossy().to_string(),
        ),
    ]);
    ctx.steam_path = Some(
        base.join("User\\AppData\\Local\\Programs\\Steam")
            .to_string_lossy()
            .to_string(),
    );
    ctx
}

#[test]
fn parses_real_decoys_and_whitelist_specs() {
    let decoys = DecoySpec::load(repo_spec_path("decoys.toml")).expect("parse decoys.toml");
    assert!(!decoys.variables.is_empty());
    assert!(!decoys.pools.is_empty());
    assert!(!decoys.browser_secrets.chromium.is_empty());
    assert!(!decoys.chromium_wallet_addons.is_empty());
    assert!(!decoys.firefox_wallet_addons.is_empty());
    assert!(decoys.get("brave").is_some());
    assert!(decoys.get("steam").is_some());
    assert!(decoys.get("metamask").is_some());
    assert!(!decoys.wallet_apps.is_empty());

    let steam = decoys.get("steam").unwrap();
    assert_eq!(steam.registry.len(), 1);
    assert_eq!(steam.registry[0].value, "SteamPath");

    let whitelist =
        WhitelistSpec::load(repo_spec_path("whitelist.toml")).expect("parse whitelist.toml");
    assert!(whitelist.is_protected_name("System"));
    assert!(whitelist.is_protected_name("LSASS.EXE"));
    assert!(whitelist.is_protected_name("explorer.exe"));
    assert!(whitelist.is_protected_name("MsMpEng.exe"));
    assert!(!whitelist.is_protected_name("totally_not_whitelisted.exe"));
    assert!(!whitelist.known_readers.is_empty());
    assert!(whitelist.is_trusted_vendor_signer("ESET, spol. s r.o."));
    assert!(whitelist.is_trusted_vendor_signer("Veeam Software Group GmbH"));
    assert!(!whitelist.is_trusted_vendor_signer("Unknown Publisher"));
}

#[test]
fn expands_windows_env_vars_and_spec_placeholders() {
    let decoys = DecoySpec::load(repo_spec_path("decoys.toml")).expect("parse decoys.toml");
    let ctx = PathContext::with_env([
        ("USERPROFILE", r"C:\Users\Alice"),
        ("APPDATA", r"C:\Users\Alice\AppData\Roaming"),
        ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]);

    // Case-insensitive env expansion, preserving unknown vars.
    assert_eq!(
        ctx.expand_env(r"%localappdata%\Test\%unknown%\data"),
        r"C:\Users\Alice\AppData\Local\Test\%unknown%\data"
    );

    // Entry-scoped {user-data} + {leveldb:...} expansion.
    let brave = decoys.get("brave").unwrap();
    let login_data = ctx.expand_spec_path(&brave.files[1].path, &decoys, Some(brave));
    assert_eq!(
        login_data,
        r"C:\Users\Alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data"
    );
    let leveldb = ctx.expand_spec_path(&brave.files[5].path, &decoys, Some(brave));
    assert!(leveldb.ends_with(r"Local Storage\leveldb\000003.log"));

    // `{pick:key:pool}` expansion is deterministic and draws from the spec pool.
    let home_pw = decoys.get("home-passwords").unwrap();
    let pw1 = ctx.expand_spec_path(&home_pw.files[0].path, &decoys, Some(home_pw));
    let pw2 = ctx.expand_spec_path(&home_pw.files[0].path, &decoys, Some(home_pw));
    assert_eq!(pw1, pw2);
    assert!(pw1.starts_with(r"C:\Users\Alice\"));
    let filename = pw1.rsplit('\\').next().unwrap();
    assert!(decoys.pools["passwords"].iter().any(|p| p == filename));

    // `{decoy-browser}` and `{firefox-default}` and `{inner-first:...}` expansions.
    let metamask = decoys.get("metamask").unwrap();
    let mm_path = ctx.expand_spec_path(&metamask.files[0].path, &decoys, Some(metamask));
    assert!(mm_path.starts_with(r"C:\Users\Alice\AppData\Local\Vivaldi\User Data\Default\"));

    let firefox = decoys.get("firefox").unwrap();
    let ff_logins = ctx.expand_spec_path(&firefox.files[1].path, &decoys, Some(firefox));
    assert!(ff_logins.contains("w7d2kq9p.default-release-1"));

    let inner = decoys.get("inner-discord").unwrap();
    let inner_path = ctx.expand_spec_path(&inner.files[0].path, &decoys, Some(inner));
    assert!(inner_path.ends_with(r"Local Storage\leveldb\000000-1.ldb"));

    // Registry `slash-lower` formatting for Steam.
    let steam = decoys.get("steam").unwrap();
    let steam_val = ctx.format_registry_value(&steam.registry[0], &decoys, steam);
    assert_eq!(steam_val, "c:/users/alice/appdata/local/programs/steam");
}

#[test]
fn decoy_manager_detects_plants_verifies_and_safely_removes() {
    let temp = TempDir::new().unwrap();
    let ctx = test_path_context(&temp);
    let decoys = DecoySpec::load(repo_spec_path("decoys.toml")).unwrap();
    let manager = DecoyManager::new(decoys);
    let mut manifest = DecoyManifest::default();

    // Auto-detect wildcard marker (Roblox).
    let fake_roblox_exe = temp
        .path()
        .join(r"User\AppData\Local\Roblox\Versions\version-abc123\RobloxPlayerBeta.exe");
    fs::create_dir_all(fake_roblox_exe.parent().unwrap()).unwrap();
    fs::write(&fake_roblox_exe, b"stub").unwrap();
    let roblox = manager.detect_entry(manager.spec().get("roblox").unwrap(), &ctx);
    assert!(roblox.is_app_installed);
    assert_eq!(roblox.installed_markers.len(), 1);

    // Pre-create a real user file where `brave` Local State would go; plant must NOT overwrite it.
    let brave_local_state = temp
        .path()
        .join(r"User\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State");
    fs::create_dir_all(brave_local_state.parent().unwrap()).unwrap();
    fs::write(&brave_local_state, b"REAL_USER_DATA").unwrap();

    // Plant Brave decoys.
    let report = manager.plant_decoy("brave", &ctx, &mut manifest).unwrap();
    assert!(matches!(
        &report.outcomes[0],
        PlantFileOutcome::SkippedExisting { path } if path == &brave_local_state
    ));
    assert_eq!(fs::read(&brave_local_state).unwrap(), b"REAL_USER_DATA");

    // Verify planted Login Data has a genuine SQLite 3 header & schema.
    let login_data = temp
        .path()
        .join(r"User\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data");
    let db_bytes = fs::read(&login_data).unwrap();
    assert!(db_bytes.starts_with(b"SQLite format 3\0"));
    assert!(db_bytes.windows(6).any(|w| w == b"logins"));
    assert!(db_bytes.len() >= 4096 * 3);

    // Re-planting is idempotent.
    let report2 = manager.plant_decoy("brave", &ctx, &mut manifest).unwrap();
    assert!(report2.outcomes.iter().any(|o| matches!(
        o,
        PlantFileOutcome::AlreadyPlanted { path } if path == &login_data
    )));

    // Verify passes initially.
    let verified = manager.verify_decoy("brave", &manifest);
    assert!(verified.all_verified());

    // Tamper with Login Data -> verify detects Modified, non-force remove skips it.
    fs::write(&login_data, b"TAMPERED").unwrap();
    let after_tamper = manager.verify_decoy("brave", &manifest);
    assert!(after_tamper.outcomes.iter().any(|o| matches!(
        o,
        VerifyOutcome::Modified { path, .. } if path == &login_data
    )));

    let rm_safe = manager.remove_decoy("brave", &mut manifest, false).unwrap();
    assert!(rm_safe.outcomes.iter().any(|o| matches!(
        o,
        RemoveOutcome::SkippedModified { path } if path == &login_data
    )));
    assert!(login_data.exists());
    // Untracked real user file must still exist untouched.
    assert!(brave_local_state.exists());
    assert_eq!(fs::read(&brave_local_state).unwrap(), b"REAL_USER_DATA");

    // Force remove cleans up the tampered tracked file, still never touching real user data.
    let rm_force = manager.remove_decoy("brave", &mut manifest, true).unwrap();
    assert!(rm_force.outcomes.iter().any(|o| matches!(
        o,
        RemoveOutcome::Removed { path } if path == &login_data
    )));
    assert!(!login_data.exists());
    assert!(brave_local_state.exists());

    // Manifest save/load round-trip.
    let manifest_path = temp.path().join("decoys_manifest.json");
    manifest.save(&manifest_path).unwrap();
    let reloaded = DecoyManifest::load(&manifest_path).unwrap();
    assert!(reloaded.files_for_decoy("brave").is_empty());
}

#[test]
fn config_and_events_jsonl_round_trip() {
    let temp = TempDir::new().unwrap();

    // Config save/load round-trip.
    let cfg_path = temp.path().join("config.toml");
    let cfg = Config {
        monitoring_enabled: false,
        freeze_on_hit: true,
        notifications_enabled: false,
        auto_update_enabled: true,
        enabled_decoys: vec!["brave".to_string(), "steam".to_string()],
    };
    cfg.save(&cfg_path).unwrap();
    let loaded_cfg = Config::load(&cfg_path).unwrap();
    assert_eq!(loaded_cfg, cfg);

    // Events JSONL append-only round-trip.
    let log_path = temp.path().join("events.jsonl");
    let store = LogStore::new(&log_path);
    let ts = now_utc_iso8601();
    assert!(ts.ends_with('Z') && ts.len() == 20);

    let e1 = EventRecord {
        timestamp: ts.clone(),
        file_path: r"C:\Temp\stealer.exe".to_string(),
        sha256: Some(sha256_hex(b"sample-binary")),
        parent_process: Some(r"C:\Windows\explorer.exe".to_string()),
        command_line: Some(r#""C:\Temp\stealer.exe" --dump"#.to_string()),
        decoy_touched: "brave".to_string(),
        action: EventAction::Frozen,
        pid: 4242,
        process_name: "stealer.exe".to_string(),
    };
    let e2 = EventRecord {
        timestamp: ts,
        file_path: r"C:\Windows\System32\SearchProtocolHost.exe".to_string(),
        sha256: None,
        parent_process: Some("SearchIndexer.exe".to_string()),
        command_line: None,
        decoy_touched: "home-passwords".to_string(),
        action: EventAction::AllowedWhitelisted,
        pid: 1337,
        process_name: "SearchProtocolHost.exe".to_string(),
    };

    store.append(&e1).unwrap();
    store.append(&e2).unwrap();

    let raw = fs::read_to_string(&log_path).unwrap();
    assert_eq!(raw.lines().count(), 2);

    let read_back = store.read_all().unwrap();
    assert_eq!(read_back, vec![e1, e2]);
}
