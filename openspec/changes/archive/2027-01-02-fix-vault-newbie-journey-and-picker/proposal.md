# Proposal: Fix File Vault newbie privilege journey and Opaque-UID Picker UX (`fix-vault-newbie-journey-and-picker`)

## Why
A user installing Glasstap in user space (`~/.local/bin/{glasstap,gtap}`) currently hits a confusing maze when trying File Vault for the first time:
1. `gtap doctor` passes with zero File Vault warnings, giving no hint that Plane 2 requires a root-owned binary in `/usr/local/bin/` or an installed vault service.
2. The `:8090` File Vault offline banner tells Unix users to run `sudo gtap vault service install` or `gtap vault start -d`. `gtap vault start -d` refuses (`re-run with sudo`), and `sudo gtap ...` immediately fails with `sudo: 'gtap': command not found` because `gtap` lives in `~/.local/bin` (outside `sudo`'s `secure_path`) and `ensure_root_system_binary` never creates `/usr/local/bin/gtap`. Even `sudo "$(which gtap)" vault start -d` fails because `verify_root_owned_binary` rejects user-owned `~/.local/bin/glasstap`.
3. In the `:8090` File Vault tab, `.card-head > div:not(.row-actions):not(.btn-row):not(.title-with-tip)` in `assets/static/app.css` overrides `.toolbar-actions` to `flex-direction: column`, stacking `Roots` / `Refresh Vault` and the Audit Trail filters vertically. Meanwhile `.vault-picker-list` is locked at `240px` height with no resize/expand control, non-clickable breadcrumbs, no `Up` button, no double-click open, no inline filter, and noisy full-width `node_...` IDs.

## What Changes
- **System alias symlink (`src/vault/service.rs`)**: Update `ensure_root_system_binary` (and `install_vault_service`) to also maintain `/usr/local/bin/<cli_alias>` -> `/usr/local/bin/<slug>` (`gtap` -> `glasstap`) atomically on Unix when installing the root-owned binary so `sudo gtap ...` resolves under `sudo`'s `secure_path`.
- **Guided `gtap doctor` File Vault check (`src/host/doctor.rs`)**: Check File Vault readiness across **Linux, macOS, and Windows**:
  - On non-container Linux/macOS hosts: verify root-owned `/usr/local/bin/<slug>` + `/usr/local/bin/<cli_alias>` symlink, version match with `APP_VERSION`, and whether the File Vault daemon/service is running/installed; emit `CheckStatus::Warn` with exact copy-pasteable `sudo <current_exe> vault service install` (or service start) remediation.
  - On Windows: verify `cldapi.dll` availability, whether `%ProgramFiles%\Glasstap\<slug>.exe` exists for non-admin `:8090` UAC elevation, and whether the File Vault daemon (`\\.\pipe\glasstap-vault-observe`) is running; emit `CheckStatus::Warn` with exact Administrator PowerShell `gtap vault start -d` / `Copy-Item ... "$env:ProgramFiles\Glasstap\"` remediation when unready.
- **Truthful CLI & `:8090` elevation hints (`src/host/privilege.rs`, `src/vault/daemon.rs`, `src/main.rs`, `src/web/mod.rs`, `assets/static/app.js`)**:
  - Keep `REQ-07` fail-closed (`verify_root_owned_binary` continues rejecting user-writable binaries).
  - Never emit broken `sudo gtap ...` or non-sudo Unix `gtap vault start -d` hints when `/usr/local/bin/<slug>` is absent; resolve the actual executable path (`sudo <current_exe> vault service install`).
  - When `gtap vault start -d` is run unprivileged on Unix and `/usr/local/bin/<slug>` IS already installed as `0755 root:root`, delegate through `execute_privileged` (`pkexec` / `/dev/tty sudo` / `osascript`); otherwise fail with the exact `sudo <current_exe> vault service install` step.
  - Have `/api/vault/status` compute `cli_hint`, `ephemeral_hint`, and `root_binary_installed` dynamically so the `:8090` offline banner guides the user in one clear step.
- **File Vault UI & Opaque-UID Picker ergonomics (`assets/static/app.css`, `assets/static/index.html`, `assets/static/app.js`)**:
  - Exclude `.toolbar-actions` from `.card-head > div:not(...)` in `app.css` so card header toolbars stay horizontal across File Vault and all tabs.
  - Add vertical resize (`resize: vertical`) and an **Expand / Compact** toggle on `.vault-picker-list`, clickable breadcrumbs + **Up** button, double-click to open folders, inline filename filter, readable file sizes, and compact `node_<uuid>` pills without breaking opaque-UID security (`REQ-11`).

No BREAKING changes.

## Capabilities
- `file-vault` (MODIFIED `REQ-07`, `REQ-11`; ADDED `REQ-12` Guided File Vault Setup, Doctor Readiness & Alias Resolution)

## Impact
`src/vault/service.rs`, `src/host/doctor.rs`, `src/host/privilege.rs`, `src/vault/daemon.rs`, `src/main.rs`, `src/web/mod.rs`, `assets/static/app.css`, `assets/static/index.html`, `assets/static/app.js`, `src/tests.rs`, `CHANGELOG.md`.

## Surface inventory
| # | Status | Surface | What changes | Proof |
|---|---|---|---|---|
| S1 | To do | `src/vault/service.rs` (`ensure_root_system_binary`, `install_vault_service`) | Also create/update `/usr/local/bin/<cli_alias>` symlink when installing root binary | `cargo test --locked test_vault_service_alias_symlink_and_unit` |
| S2 | To do | `src/host/doctor.rs` (`run_doctor`) | Add cross-platform `File Vault` readiness check (Linux/macOS root binary + daemon; Windows `cldapi.dll` + `%ProgramFiles%\Glasstap` + daemon) | `cargo test --locked test_doctor_warns_when_vault_root_binary_missing` |
| S3 | To do | `src/host/privilege.rs` (`resolve_vault_privileged_binary`, `root_owned_install_hint`) | Point refusal message at exact `sudo <exe> vault service install` (Unix) or `%ProgramFiles%\Glasstap\` + Admin PowerShell (Windows) | `cargo test --locked test_vault_elevation_hint` |
| S4 | To do | `src/vault/daemon.rs` + `src/main.rs` (`vault_start_preflight`, `VaultCmd::Start`) | Guided `sudo <exe> vault service install` error when root binary missing; privilege-delegate when installed | `cargo test --locked test_vault_start_preflight` |
| S5 | To do | `src/web/mod.rs` (`api_vault_observe_status`) + `assets/static/app.js` | Dynamic `cli_hint` / `ephemeral_hint` / `root_binary_installed` so `:8090` banner never suggests broken commands | `cargo test --locked test_cli_non_start_tracing_writes_to_stderr_and_web_hint_uses_service` |
| S6 | To do | `assets/static/app.css` (`.card-head > div:not(...)`, `.vault-picker-*`) | Exclude `.toolbar-actions` from column override; add picker resize, expand, filter, breadcrumbs styling | `python3 scripts/check-repo-hygiene.py` + `cv-qa change` |
| S7 | To do | `assets/static/index.html` + `assets/static/app.js` (`#tab-vault`) | Add `Up` + `Expand` buttons, inline picker filter, clickable breadcrumbs, double-click folder open, file sizes | `node --check assets/static/app.js` + `cv-qa change` |
| S8 | Done | `src/vault/picker.rs` (`VaultNodePickerCache`) | Already returns `kind`, `size`, `uid`, `can_protect`, `will_encrypt_on_volume` (`node_<uuid>` opaque contract unchanged) | `rg -n "pub struct PickerItem" src/vault/picker.rs` |
| S9 | Done | `assets/static/vault.html` / `assets/static/vault.js` | Plane 2 `:8091` Approval Console does not use `.card-head > .toolbar-actions` or the `:8090` picker | `rg -n "toolbar-actions\|vault-picker" assets/static/vault.*` |

## Decisions
- **D1 (`gtap doctor` warns when File Vault is not ready)**: Owner explicitly requested (`"why the doctor feature doing not list this as warning and show how to fix it? I need a journey not a maze for the user to get lost"` and asked about Windows support). `gtap doctor` emits `CheckStatus::Warn` across Linux, macOS (non-container), and Windows whenever the privileged File Vault binary/location is unready or drifted, or the File Vault daemon/service is stopped/uninstalled, with a copy-pasteable remediation command.
- **D2 (Preserve `REQ-07` root-ownership wall + add `/usr/local/bin/gtap` symlink)**: Never bypass `verify_root_owned_binary` on user-space `~/.local/bin/glasstap`. Instead, `ensure_root_system_binary` installs `/usr/local/bin/<slug>` (`0755 root:root`) AND atomically links `/usr/local/bin/<cli_alias>` -> `/usr/local/bin/<slug>` (when safe), and every pre-install hint prints the resolved path `sudo <current_exe> vault service install`.
- **D3 (Dynamic `:8090` offline banner hints)**: `/api/vault/status` computes `cli_hint`, `ephemeral_hint`, and `root_binary_installed` server-side so Unix users never see non-sudo `gtap vault start -d` or unresolvable `sudo gtap` when installed only in user space.
- **D4 (CSS + Picker UX without changing opaque-UID contract)**: Fix `.card-head` selector in `app.css` for `.toolbar-actions`, and enhance `#tab-vault` picker purely in the UI layer (`resize: vertical`, Expand/Compact button, clickable breadcrumbs, `Up`, double-click open, inline filter, size formatting) over the existing `/api/vault/picker/*` `node_<uuid>` API.

## Work-package assessment
Manifest status: absent
Owner decision: pending — no register needed for a single standalone change

| Change | Relation | Gate | Rationale |
|---|---|---|---|
| fix-vault-newbie-journey-and-picker | independent | none | Targets File Vault privilege ergonomics and `:8090` `#tab-vault` picker UI; shares no contract with `fix-v059-audit-findings` (Windows denylist / `install.ps1` / AI decision provider) |

## Threats
`Threat gate: trips (root privilege elevation, sudo binary resolution, and :8090 opaque-UID picker)`

```text
entry    user CLI / :8090 Web UI (#tab-vault picker & offline banner)   reach: local $USER, browser
resolve  resolve_vault_privileged_binary() / VaultNodePickerCache       validates root:root 0755, node_<uuid>
elevate  sudo / pkexec -> _privileged or _vault-daemon                  reach: root (euid=0)
store    /usr/local/bin/{glasstap,gtap} + /var/lib/glasstap-vault/      0755 root:root / 0700 root:root
display  gtap doctor / :8090 offline banner & picker                    CLI remediation + opaque UIDs
```

| # | Threat | Mitigation | Proof |
|---|---|---|---|
| T1 | **E**levation of user-writable `$HOME` binary (`REQ-07`) | `verify_root_owned_binary` and `vault_start_preflight` remain fail-closed; user-space binary is never auto-elevated for `Vault*` ops; hints give exact `sudo <exe> vault service install` | `src/tests.rs::test_vault_start_preflight` + `src/tests.rs::test_vault_binary_ownership_guard_and_mcp_forbidden` |
| T2 | **T**ampering via `/usr/local/bin/gtap` alias symlink | Create `/usr/local/bin/<cli_alias>` symlink inside root-owned `/usr/local/bin` pointing to `/usr/local/bin/<slug>` using atomic temp-symlink + rename; `verify_root_owned_binary` canonicalizes and checks file + ancestor dirs (`0755 root:root`) | `src/tests.rs::test_vault_service_alias_symlink_and_unit` |
| T3 | **S**poofing / raw filesystem path injection via enhanced `:8090` picker (`REQ-11`) | All UI navigation (breadcrumbs, `Up`, double-click, filter) passes only RAM-only `node_<uuid>` handles; `POST /api/vault/protect` and `GET /api/vault/picker/list` continue rejecting raw paths | `src/tests.rs::test_vault_picker_opaque_uid_and_nopasswd_guard` |
| T4 | **I**nformation disclosure in doctor / `:8090` hints & picker | Hints expose only binary path / subcommand; picker UI renders names via `textContent` (`el()`) with zero HTML injection | `src/tests.rs::test_cli_non_start_tracing_writes_to_stderr_and_web_hint_uses_service` |
