# Design: Fix File Vault Newbie Journey & Opaque-UID Picker (`fix-vault-newbie-journey-and-picker`)

## Context

Glasstap's File Vault enforces a strict dual-plane privilege boundary (`openspec/specs/file-vault/spec.md`): Plane 1 (`:8090`, `$USER`) is unprivileged and MCP-safe, while Plane 2 (`:8091`, `root`) owns `0700` backing stores, `admin.sock`, and VFS mounts. When Glasstap is installed into user space (`~/.local/bin/{glasstap,gtap}` via `install.sh`), `sudo` strips `~/.local/bin` via `secure_path` and `REQ-07` forbids elevating user-owned binaries. Currently, `gtap doctor`, `gtap vault start -d`, `resolve_vault_privileged_binary`, `ensure_root_system_binary`, and the `:8090` offline banner assume `sudo gtap ...` works out of the box, creating a confusing loop. Meanwhile, a CSS selector bug in `assets/static/app.css` stacks File Vault `.toolbar-actions` buttons vertically, and `.vault-picker-list` lacks resize/expand and practical tree navigation.

## Goals / Non-Goals

**Goals:**
- Make the newbie File Vault journey linear and self-explanatory: `gtap doctor` -> clear warning + copy-pasteable `sudo <exe> vault service install` -> `/usr/local/bin/{glasstap,gtap}` + active systemd/launchd service -> working `sudo gtap ...` and `:8090` status.
- Preserve `REQ-07` (never auto-elevate user-writable `$HOME` binaries) and `REQ-11` (opaque `node_<uuid>` picker handles only).
- Fix `.card-head > .toolbar-actions` vertical stacking in `assets/static/app.css` and make the File Vault Opaque-UID Picker resizable, expandable, breadcrumb-navigable, filterable, and cleanly formatted.

**Non-Goals:**
- Weakening `verify_root_owned_binary` to allow elevating `$HOME/.local/bin/glasstap`.
- Changing `:8091` Approval Console or `VaultNodePickerCache` backend security invariants.

## Architecture & Decisions

1. **System Alias Symlink in `src/vault/service.rs`**:
   - Extract `system_alias_path(cli_alias: &str) -> PathBuf` (`/usr/local/bin/<cli_alias>` on Unix).
   - In `ensure_root_system_binary_with_alias(slug, cli_alias)` (called by `install_vault_service`, with `ensure_root_system_binary(slug)` kept as a thin wrapper calling `(slug, slug)` or updating callers):
     - Atomically install `/usr/local/bin/<slug>` (`0755 root:root`, `O_NOFOLLOW | O_CLOEXEC`, `fchown 0:0`).
     - When `cli_alias != slug` on Unix, atomically create/update `/usr/local/bin/<cli_alias>` -> `/usr/local/bin/<slug>` via a unique temp symlink + `fs::rename`, only if `/usr/local/bin/<cli_alias>` is absent or already a symlink (never clobbering an independent non-symlink binary).
2. **Guided `gtap doctor` Check (`src/host/doctor.rs`)**:
   - Extract a pure helper `evaluate_vault_readiness_check(...) -> DoctorCheck` (unit-testable across Unix and Windows inputs!) and call it in `run_doctor`:
     - **Non-container Linux/macOS:** Checks `root_bin_ok`, `alias_ok`, `version_matches`, `daemon_running` (`observe_sock`), `service_installed`, `service_active`, and `resolved_exe`. Missing/non-root `/usr/local/bin/<slug>`, missing alias, or version drift -> `CheckStatus::Warn` with `sudo <resolved_exe> vault service install`. Service installed & inactive -> `CheckStatus::Warn` with `sudo systemctl start <slug>-vault.service` / `sudo launchctl kickstart -k system/io.<slug>.vault`. Daemon running -> `CheckStatus::Pass`.
     - **Windows:** Checks `cldapi.dll` existence, whether `%ProgramFiles%\Glasstap\<slug>.exe` exists (for non-admin `:8090` UAC Protect), and whether `\\.\pipe\<slug>-vault-observe` is reachable (`daemon_running`). Daemon stopped or `ProgramFiles` binary absent -> `CheckStatus::Warn` with exact Administrator PowerShell `gtap vault start -d` (and `New-Item -ItemType Directory -Force "$env:ProgramFiles\Glasstap"; Copy-Item ...` when running from `%LOCALAPPDATA%`); daemon running + `cldapi.dll` present -> `CheckStatus::Pass` (or `Warn` if only `ProgramFiles` UAC copy is absent).
3. **Truthful Hints & `gtap vault start -d` Delegation (`src/host/privilege.rs`, `src/vault/daemon.rs`, `src/main.rs`, `src/web/mod.rs`, `assets/static/app.js`)**:
   - `resolve_vault_privileged_binary` error message uses `sudo {} vault service install` with `cur.display()` instead of `sudo {slug} vault service install`.
   - `VaultCmd::Start`: when `!is_elevated` on Unix:
     - If `resolve_vault_privileged_binary(&cfg.brand.slug)` succeeds (meaning root-owned `/usr/local/bin/<slug>` is already installed), guide or re-exec cleanly (when default start flags or direct `sudo <sys_bin> vault start -d` is needed; specifically, pass through `execute_privileged`? Wait: `execute_privileged` only supports typed `PrivilegedOp` variants, whereas `vault start -d` can accept custom `--ui-port`, `--state-dir`, etc. So if `/usr/local/bin/<slug>` exists and is root-owned, `gtap vault start -d` can run `pkexec` / `sudo` on `/usr/local/bin/<slug>` when no custom flags conflict OR invoke `vault_start_preflight` with a truthful error pointing to `sudo /usr/local/bin/gtap vault start -d` when root binary exists and `sudo <current_exe> vault service install` when it does not!). Let's keep `vault_start_preflight` simple and deterministic: `vault_start_preflight_with_hint(is_elevated, exe, check_root_owned, system_bin_ok, slug, alias)` so when root binary is missing it tells the user `sudo <exe> vault service install` (never `re-run with sudo` on an unprivileged `$HOME` binary), and when root binary exists (`system_bin_ok`) it tells them `sudo /usr/local/bin/<alias> vault start -d` (or `sudo <alias> vault start -d`).
   - `/api/vault/status` (`src/web/mod.rs`): computes `root_binary_installed`, `cli_hint`, and `ephemeral_hint` dynamically using `resolve_vault_privileged_binary(&cfg.brand.slug).is_ok()`, `probe_vault_service_status`, and `current_exe()`. `assets/static/app.js` renders the exact `cli_hint` (and optional `ephemeral_hint` only when present), removing the broken non-sudo `gtap vault start -d` string on Unix.
4. **UI Layout & Opaque-UID Picker (`assets/static/app.css`, `assets/static/index.html`, `assets/static/app.js`)**:
   - `app.css`: change `.card-head > div:not(.row-actions):not(.btn-row):not(.title-with-tip)` to also include `:not(.toolbar-actions)`.
   - `index.html`: add `Up` (`btn-vault-picker-up`), `Expand` (`btn-vault-picker-expand`), and an inline filter input (`vault-picker-filter`) in the picker card; ensure breadcrumbs (`vault-picker-crumbs`) renders interactive buttons/links in `app.js`.
   - `app.css` + `app.js`: give `.vault-picker-list` `min-height: 180px; height: 320px; resize: vertical;` plus `.vault-picker-list.expanded { height: 58vh; max-height: 68vh; }`, double-click folder rows to navigate, format byte sizes cleanly, and display `node_<uuid>` as a subtle compact badge (`uid.slice(0, 11)…` with full UID in `title`).

## Risks & Mitigations

- **Existing tests asserting `cli_hint` / `app.js` / `vault_start_preflight`**: Check `test_vault_start_preflight`, `test_vault_elevation_hint`, and `test_cli_non_start_tracing_writes_to_stderr_and_web_hint_uses_service` and keep all invariants intact while strengthening assertions.
- **Clobbering an independent `/usr/local/bin/gtap` binary**: Symlink creation checks `fs::symlink_metadata` and skips replacement if an existing non-symlink regular file is present.

## Implementation map

| Action | Path | Symbol or section | Change | Tasks |
|---|---|---|---|---|
| Edit | src/vault/service.rs | ensure_root_system_binary, install_vault_service | Also create `/usr/local/bin/<cli_alias>` symlink atomically; extract `system_alias_path` | 2.1, 6.1 |
| Edit | src/host/doctor.rs | run_doctor, evaluate_vault_readiness_check | Add cross-platform File Vault Warn/Pass readiness check (Linux/macOS + Windows) with exact remediation | 2.2, 6.1 |
| Edit | src/host/privilege.rs | resolve_vault_privileged_binary | Replace broken `sudo {slug}` hint with `sudo <cur> vault service install` (Unix) and `%ProgramFiles%\Glasstap\` PowerShell hint (Windows) | 2.3, 3.1 |
| Edit | src/vault/daemon.rs | vault_start_preflight, vault_start_preflight_with_hint | Return actionable `sudo <exe> vault service install` vs `sudo <sys_alias> vault start -d` error | 2.3, 3.1 |
| Edit | src/main.rs | VaultCmd::Start | Pass `cfg.brand.slug`, `cfg.brand.cli_alias`, and `resolve_vault_privileged_binary` readiness to preflight | 3.1 |
| Edit | src/web/mod.rs | api_vault_observe_status | Compute `root_binary_installed`, `cli_hint`, and `ephemeral_hint` dynamically | 3.2 |
| Edit | assets/static/app.css | .card-head, .vault-picker-* | Exclude `.toolbar-actions` from column layout; style resizable/expandable picker, crumbs, filter, and compact UID pills | 4.1, 4.2, 8.1 |
| Edit | assets/static/index.html | #tab-vault | Add `Up`, `Expand`, and inline filter controls in `#tab-vault` picker card | 4.2, 8.1 |
| Edit | assets/static/app.js | renderVaultView, renderVaultPickerItems, wireEvents | Use dynamic `cli_hint`/`ephemeral_hint`; implement clickable crumbs, `Up`, expand toggle, inline filter, double-click open, file size formatting | 4.2, 4.3, 8.1 |
| Edit | src/tests.rs | vault readiness & hint tests | Add unit tests for `evaluate_vault_readiness_check`, `create_alias_symlink_safe`, `vault_start_preflight_with_hint`, and `/api/vault/status` hints | 6.1, 7.1, 10.1 |
| Edit | CHANGELOG.md | Unreleased | Document File Vault doctor readiness check, `sudo gtap` alias symlink, truthful hints, and picker UX fixes | 9.1 |

## Plan examples

| Area | Evidence |
|---|---|
| Data | Vault status payload and doctor check |
| Workflow | Newbie File Vault setup journey |
| Interface | CLI and Doctor transcripts |
| Catalog | n/a: no `qa/personas/` or `qa/journeys/` catalog exists in this repo |

## Vault status payload and doctor check

**Before** When `gtap` is installed only at `~/.local/bin/glasstap`, `/api/vault/status` returns `{"available":false,"cli_hint":"sudo gtap vault service install"}` and `run_doctor` emits zero File Vault readiness checks.
**After** `/api/vault/status` returns `{"available":false,"root_binary_installed":false,"cli_hint":"sudo $HOME/.local/bin/glasstap vault service install","ephemeral_hint":null}` and `run_doctor` emits `DoctorCheck { category: "vault", name: "File Vault (Root Privilege Plane)", status: Warn, remediation: Some("Install root-owned File Vault service + `sudo gtap` link: `sudo $HOME/.local/bin/glasstap vault service install`") }`.
**Invalid** Supplying a raw filesystem path to `/api/vault/protect` or elevating a user-owned binary in `resolve_vault_privileged_binary` still fails closed (`400 Bad Request` / `Refusing to elevate user-writable binary`).

## Newbie File Vault setup journey

**Actor** A developer who installed Glasstap into `~/.local/bin` via `install.sh` and opens File Vault.
**Trigger** Runs `gtap doctor`, then opens `:8090` -> `File Vault`.
**Steps** `gtap doctor` warns `[WARN] File Vault (Root Privilege Plane)` with `-> sudo ~/.local/bin/glasstap vault service install`. User runs that command; `install_vault_service` installs `0755 root:root` `/usr/local/bin/glasstap`, creates `/usr/local/bin/gtap -> /usr/local/bin/glasstap`, and starts `glasstap-vault.service`. User refreshes `:8090` File Vault tab, expands/resizes the picker, navigates via clickable breadcrumbs/double-click, and protects a folder.
**Result** `gtap doctor` reports `[PASS] File Vault (Root Privilege Plane)`, `sudo gtap vault ...` works in any terminal, and the `:8090` File Vault UI displays aligned buttons and a practical resizable picker.
**Recovery** If the user skips `gtap doctor` and runs `gtap vault start -d` directly, it prints the exact working `sudo ~/.local/bin/glasstap vault service install` command instead of `re-run with sudo` -> `command not found`.

## CLI and Doctor transcripts

```text
$ gtap doctor
  [WARN] File Vault (Root Privilege Plane)    No root-owned binary at /usr/local/bin/glasstap (required for Plane 2 / sudo gtap)
         -> Run `sudo $HOME/.local/bin/glasstap vault service install`
$ gtap vault start -d
Error: File Vault requires a root-owned binary at /usr/local/bin/glasstap (user-space binary $HOME/.local/bin/glasstap cannot be elevated as root). Run `sudo $HOME/.local/bin/glasstap vault service install`
[exit 1]
$ sudo $HOME/.local/bin/glasstap vault service install
Installed root binary /usr/local/bin/glasstap (alias /usr/local/bin/gtap) and systemd service /etc/systemd/system/glasstap-vault.service
```
