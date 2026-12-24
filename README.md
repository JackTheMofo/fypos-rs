# FYPOS

FYPOS is a lightweight Windows infostealer decoy and process freezer built in Rust. It plants realistic bait files in common credential and application locations, watches them in real time through Windows ETW monitoring, and immediately suspends suspicious processes before data can be exfiltrated.

## Features

* **Automated Decoy Management:** Plants and verifies bait files driven by declarative TOML specs (`specs/decoys.toml`).
* **Real Time ETW Monitoring:** Watches decoy paths in real time via `ferrisetw` with minimal overhead.
* **Whitelist Gating & Authenticode Verification:** Protects system binaries and trusted security vendors via `specs/whitelist.toml` and Win32 publisher signature checks.
* **Instant Response Pipeline:** Freezes offending processes via `NtSuspendProcess`, blocks outbound traffic with Windows Firewall, and logs full context to `C:\ProgramData\FYPOS\events.jsonl`.
* **Quarantine & Recovery:** Stores quarantined executables with restore and permanent delete controls, plus native Windows toast notifications.
* **Startup Persistence Scanner:** Diffs Registry Run keys, startup folders, and scheduled tasks against a saved baseline to flag suspicious additions.
* **Minimal Pitch Black UI:** Four tab configuration interface built with `egui`/`eframe` (**Decoys**, **History & Quarantine**, **Startup**, and **Settings**).
* **Safe Testing & Releases:** Includes a built in `--test-fire` smoke test mode, GitHub Releases update checking, portable binaries, and Inno Setup packaging.
