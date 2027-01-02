# Tasks: fix-v059-audit-findings

## 1. Schema
n/a: no database; config is YAML.

## 2. Domain
- [x] 2.1 P0-1 pure `windows_path_is_forbidden` + `\\?\` strip + env roots in `src/vault/volume.rs`. Verify: `cargo test --locked test_vault_windows_denylist`
- [x] 2.2 P1-4 Windows detach flags + `OpenProcess` liveness in `src/host/instance.rs`. Verify: `cargo build --release --locked --target x86_64-pc-windows-gnu`
- [x] 2.3 P2-2 sudo chown-back of created config files. Verify: `cargo test --locked test_config_sudo_chown`
- [x] 2.4 P2-3 macOS elevation hint builder in `src/host/privilege.rs`. Verify: `cargo test --locked test_vault_elevation_hint`

## 3. Contract
- [x] 3.1 P0-2 daemon-coordinated sync-root detach on `vault unprotect` with timeout (fails closed with error). Verify: `cargo build --release --locked --target x86_64-pc-windows-gnu` + Windows live run
- [x] 3.2 P1-1 `vault start -d` preflight + ≤3 s readiness; failure exits 1. Verify: `cargo test --locked test_vault_start_preflight` + Linux live non-root run
- [x] 3.3 P1-2 rewrites/templates reload running daemon; reload failure exits non-zero. Verify: `cargo test --locked test_rewrites_hot_reload` + live 403 without restart
- [x] 3.4 P1-3 native `install.ps1` (sha256 verify, `-Wsl` opt-in) + README. Verify: `pwsh -NoProfile -Command "[scriptblock]::Create((Get-Content install.ps1 -Raw))"`

## 4. UI
- [x] 4.1 P2-1 `OpenAI Compatible` decision provider (backend + dropdown). Verify: `cargo test --locked test_decision_openai_compat` and `node --check assets/static/app.js`
- [x] 4.2 P3-1 tooltip dismissal on tab click/route change. Verify: browser check, no pinned tooltip
- [x] 4.3 Integrate improved site into `docs/site/` and logo kit into `assets/brand/` + UI favicon. Verify: `node --check docs/site/site.js docs/site/tui.js`

## 5. Localization
n/a: English-only.

## 6. Tests
- [x] 6.1 Regression tests for every pure fix above in `src/tests.rs`/module tests. Verify: `cargo test --locked`

## 7. Guards
- [x] 7.1 Guard test: no `\\?\`-unaware string compare of Windows paths in `volume.rs` (denylist only via `windows_path_is_forbidden`). Verify: `cargo test --locked guard_`

## 8. QA
- [x] 8.1 Live Linux run (proxy + vault start -d + rewrite hot reload), Windows/macOS via Limrun where available; store logs in `docs/qa/v0.5.9-fixes/`. Verify: `/cv-qa change`
- [x] 8.2 Add audit evidence to `docs/qa/v0.5.9/` and CHANGELOG entry. Verify: `ls docs/qa/v0.5.9`

## 9. Docs
- [x] 9.1 README Windows install, CHANGELOG, docs/qa/CHANGELOG updated. Verify: `grep -n 'windows-x86_64.exe' README.md install.ps1`

## 10. Security
- [x] 10.1 STRIDE mitigations in proposal `## Threats` each have their named proof passing. Files: src/vault/volume.rs, src/config.rs. Verify: `cargo test --locked test_vault_windows_denylist test_config_sudo_chown`
