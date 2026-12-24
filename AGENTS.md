# FYPOS Architecture Rules

FYPOS is a Windows-only infostealer decoy and process freezer built in pure Rust.

## Workspace Layout

This is a pure Rust workspace with three crates:

- **`crates/fypos-core`**: Shared library containing configuration, decoy/whitelist spec parsing, event log & quarantine storage helpers, and startup management.
- **`crates/fypos-daemon`**: Lightweight background Windows service/task responsible for ETW file monitoring, process evaluation/freezing, user notifications, and updates.
  - Uses `windows` (`windows-rs`), `ferrisetw` (ETW file monitoring), and `windows-service`.
- **`crates/fypos-ui`**: Separate portable configuration GUI application.
  - Uses `egui` / `eframe` with **no webview**.
  - Clean **pitch-black dark theme**.
  - Exactly **4 tabs**: `Decoys`, `History & Quarantine`, `Startup`, `Settings`.

## Runtime Data Directory

All persistent runtime state lives under:

```text
C:\ProgramData\FYPOS\
```

- `config.toml` — user configuration
- `events.jsonl` — append-only JSON Lines event log
- `quarantine\` — quarantined files

## Reference Specifications

- **`specs/decoys.toml`**: Declarative decoy and bait file paths, folder layouts, browser wallet add-ons, and filenames.
- **`specs/whitelist.toml`**: Declarative kernel processes, protected Windows processes, trusted paths, system roles, known signed readers, and vendor signer names.

## Safety Rules

> **CRITICAL:** **NEVER** call `NtSuspendProcess` on any process listed in `specs/whitelist.toml` (including `[kernel_processes]`, `[protected_processes]` in their expected directories, `[builtin_ignore]`, or otherwise whitelisted safe processes).

- Always fail safe: if process path, identity, or whitelist status cannot be verified safely, do **not** suspend or terminate the process.
- Keep `fypos-daemon` lightweight with minimal runtime overhead and no GUI dependencies.
- Keep `fypos-ui` portable and decoupled from daemon internals—communicate via `C:\ProgramData\FYPOS\` state (config, `events.jsonl`, `quarantine\`).
