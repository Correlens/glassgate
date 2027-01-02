# Tasks: fix-vault-newbie-journey-and-picker

Done pillars: domain, contract, ui, tests, guards, qa, docs, security (schema, localization: n/a)

## 1. Schema
n/a: no database migrations or seeds; config/status shapes are runtime YAML/JSON.

## 2. Domain
- [x] 2.1 In `src/vault/service.rs`, update `ensure_root_system_binary` / `install_vault_service` to atomically create `/usr/local/bin/<cli_alias>` -> `/usr/local/bin/<slug>` symlink on Unix without clobbering non-symlink files. Verify: `cargo test --locked test_vault_service_alias_symlink_and_unit`
- [x] 2.2 In `src/host/doctor.rs`, implement `evaluate_vault_readiness_check` and wire it into `run_doctor` across Linux/macOS (non-container) and Windows (`cldapi.dll`, `%ProgramFiles%\Glasstap\`, `observe` pipe/socket) to emit `Warn` when unready or drifted, with exact copy-pasteable remediation. Verify: `cargo test --locked test_doctor_warns_when_vault_root_binary_missing`
- [x] 2.3 In `src/host/privilege.rs` and `src/vault/daemon.rs`, update `resolve_vault_privileged_binary` and `vault_start_preflight` error messages to emit the exact copy-pasteable `sudo <exe> vault service install` command (Unix) or `%ProgramFiles%\Glasstap\` / Administrator PowerShell hint (Windows). Verify: `cargo test --locked test_vault_start_preflight test_vault_elevation_hint`

## 3. Contract
- [x] 3.1 In `src/main.rs` (`VaultCmd::Start`), pass system binary readiness and resolved executable path into `vault_start_preflight_with_hint` so unprivileged/user-space `vault start -d` fails closed with the working command (REQ-07). Verify: `cargo test --locked test_vault_start_preflight`
- [x] 3.2 In `src/web/mod.rs` (`api_vault_observe_status`), compute `root_binary_installed`, `cli_hint`, and `ephemeral_hint` dynamically from `resolve_vault_privileged_binary`, `probe_vault_service_status`, and `current_exe()` (REQ-11). Verify: `cargo test --locked test_vault_observe_status_hints`

## 4. UI
- [x] 4.1 In `assets/static/app.css`, exclude `.toolbar-actions` from `.card-head > div:not(...)` so `Roots`/`Refresh Vault` and Audit Trail filters sit horizontally, and style `.vault-picker-*` resize/expand, breadcrumbs, filter bar, and compact UID pills. Verify: `rg -n "not\(\.toolbar-actions\)" assets/static/app.css`
- [x] 4.2 In `assets/static/index.html` and `assets/static/app.js`, add `Up` and `Expand` controls plus inline filter to the File Vault Opaque-UID Picker, make breadcrumbs clickable, open folders on double-click, display human-readable file sizes, and keep `node_<uuid>` compact without raw paths (REQ-11). Verify: `node --check assets/static/app.js`
- [x] 4.3 In `assets/static/app.js` (`renderVaultView`), render `payload.cli_hint` and optional `payload.ephemeral_hint` from `/api/vault/status` without suggesting non-sudo `gtap vault start -d` on Unix. Verify: `node --check assets/static/app.js` and `cargo test --locked test_cli_non_start_tracing_writes_to_stderr_and_web_hint_uses_service`

## 5. Localization
n/a: English-only UI and CLI (`no locale catalogues`).

## 6. Tests
- [x] 6.1 In `src/tests.rs`, add unit/integration tests for `create_alias_symlink_safe`, `evaluate_vault_readiness_check` (missing, drifted, stopped, healthy), `vault_start_preflight_with_hint`, and `/api/vault/status` offline hints, and run the full test suite + clippy. Verify: `cargo clippy --all-targets --locked -- -D warnings && cargo test --bin glasstap --locked`

## 7. Guards
- [x] 7.1 In `src/tests.rs` and `scripts/check-repo-hygiene.py`, add a guard ensuring `assets/static/app.js` never falls back to unprivileged `gtap vault start -d` on Unix and static HTML/JS offline hygiene passes. Verify: `python3 scripts/check-repo-hygiene.py && cargo test --bin glasstap --locked guard_`

## 8. QA
- [x] 8.1 Run `/cv-qa change` against live `gtap` panel (`:8090` `#tab-vault`) to verify button alignment, picker resize/expand, clickable breadcrumbs, double-click navigation, and offline banner text, plus `/cv-ui-critique change`. Verify: live browser QA screenshot + console-clean check

## 9. Docs
- [x] 9.1 Update `CHANGELOG.md` under `## [Unreleased]` summarizing the File Vault doctor readiness check, `/usr/local/bin/gtap` alias symlink, truthful offline hints, and picker UX improvements. Verify: `rg -n "File Vault" CHANGELOG.md`

## 10. Security
- [x] 10.1 Verify all `## Threats` proofs (`T1`..`T4`): `REQ-07` root-ownership wall intact, symlink safety (`O_NOFOLLOW`, non-clobber), and `node_<uuid>` opaque picker contract preserved. Verify: `cargo test --bin glasstap --locked test_vault_start_preflight test_vault_binary_ownership_guard_and_mcp_forbidden test_vault_picker_opaque_uid_and_nopasswd_guard test_vault_service_alias_symlink_and_unit`
