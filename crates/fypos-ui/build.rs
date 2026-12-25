//! Embed `assets/fypos.ico` into `fypos-ui.exe` on Windows when `windres` is available.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/fypos.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("assets").join("fypos.ico");
    if !ico_path.exists() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("fypos_icon.rc");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "/");
    let rc_contents = format!("1 ICON \"{ico_escaped}\"\n");
    if fs::write(&rc_path, rc_contents).is_err() {
        return;
    }

    let res_obj = out_dir.join("fypos_icon.o");
    let windres_ok = Command::new("windres")
        .args([
            rc_path.to_string_lossy().as_ref(),
            "-O",
            "coff",
            "-o",
            res_obj.to_string_lossy().as_ref(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if windres_ok && res_obj.exists() {
        println!("cargo:rustc-link-arg={}", res_obj.display());
    }
}
