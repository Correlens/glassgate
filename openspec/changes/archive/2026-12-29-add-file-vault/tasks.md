# Tasks: Glassgate File Vault (`add-file-vault`)

## 1. Schema
n/a: Glassgate uses YAML/JSON files and in-memory state rather than SQL database migrations or seed files.

## 2. Domain
- [x] 2.1 Add Linux `fuse3` (`0.10.0`, `tokio-runtime`), macOS + dev `nfs3_server` (`=0.12.1`, `__test_reexports`), and Windows `windows-sys` (`0.59`) to `Cargo.toml`, extend `AppConfig` (`vault_ui_bind`, `vault_ui_port`, `vault_request_timeout_secs`), add `AlterationKind::Vault*` to `src/host/manifest.rs`, and add `cfg.vault_ui_port` to `src/dns/mod.rs` port avoidance. Verify: `cargo check --all-targets`
- [x] 2.2 Implement `src/vault/mod.rs` (`VaultPaths`, `VaultMeta`, hardlink-breaking `protect_target` / `protect_directory`, integrity-checked `unprotect_directory`) and `src/vault/proc_tree.rs` (Linux `/proc/<pid>` ancestor chain + cached SHA-256, macOS `libproc` best-effort attribution). Verify: `cargo test --locked test_vault_`
- [x] 2.3 Implement `src/vault/store.rs` (async `oneshot` pending request broker with timeout, 5-minute process-scoped ephemeral leases, SHA-256 + interpreter-guarded `rules.yaml`, bounded `audit.jsonl`, `hide_names` masking, and `VaultTaintEvent` broadcast). Verify: `cargo test --locked test_vault_`
- [x] 2.4 Implement `src/vault/auth.rs` (`VaultAuthManager` one-time 60s bootstrap -> closure session token exchange, 10s WS tickets, PBKDF2 `--confirm-pin`, root-only `SO_PEERCRED`/`LOCAL_PEERCRED` `admin.sock`, and strictly read-only `observe.sock`). Verify: `cargo test --locked test_vault_`
- [x] 2.5 Implement `src/vault/fs_core.rs` (`VaultFsCore` component path normalization, `O_NOFOLLOW` + pre/post `fstat` TOCTOU open, `EPERM` symlink/link, `EROFS` read-only vault mode, and zero-leak DLP preview badges). Verify: `cargo test --locked test_vault_`
- [x] 2.6 Implement `src/vault/linux_fuse.rs` (pure-Rust `fuse3` `PathFilesystem` over `VaultFsCore`, direct `/dev/fuse` `mount(2)` + `MS_NOSUID|MS_NODEV`, virtual UID/GID, `--hide-names` `readdir` masking, and `umount2(MNT_DETACH)` stale-mount cleanup). Verify: `cargo clippy --all-targets --locked -- -D warnings`
- [x] 2.7 Implement `src/vault/macos_nfs.rs` (pure-Rust `nfs3_server` `VaultNfsAdapter` + single-listener `LoopbackResvportNfsServer` enforcing `peer.ip().is_loopback() && peer.port() < 1024` + `mount_nfs` / `umount -f`). Verify: `cargo test --locked test_vault_nfs`
- [x] 2.8 Implement `src/vault/crypto.rs` (64 KiB chunked `ChaCha20-Poly1305` AEAD on-volume backing), `src/vault/volume.rs` (whole-disk/mountpoint/USB pre-flight inspection), and single-file + folder vaulting in `src/vault/mod.rs` & `src/vault/fs_core.rs`. Verify: `cargo test --locked test_vault_encrypted_backing`
- [x] 2.9 Implement native Windows portability (`#[cfg(unix)]`/`#[cfg(windows)]`), `src/vault/win_ipc.rs` (`SYSTEM`/`Administrators` Named Pipes + DACL), and `src/vault/windows_cfapi.rs` (`cldapi.dll` 0-byte dehydrated placeholders + `CF_PROCESS_INFO`). Verify: `cargo build --release --locked --target x86_64-pc-windows-gnu`

## 3. Contract
- [x] 3.1 Implement `src/vault/web.rs` (`:8091` Approval Console HTTP + `/ws/vault` router with loopback `Host`/`Origin` + CSP `frame-ancestors 'none'`) and `src/vault/daemon.rs` (`_vault-daemon` lifecycle with fail-closed `SIGINT`/`SIGTERM` unmount). Verify: `cargo test --locked test_vault_web`
- [x] 3.2 Implement `src/vault/observe_client.rs`, add strictly read-only `GET /api/vault/{status,audit,rules}` to `src/web/mod.rs`, and wire `VaultTaintEvent` -> `FlowCollector` `vault-tainted` flow tagging in `src/collector.rs`. Verify: `cargo test --locked test_vault_taint`
- [x] 3.3 Extend `src/host/privilege.rs` (`PrivilegedOp::Vault*`, `resolve_vault_privileged_binary`, `/dev/tty` `sudo`, macOS `osascript`, and Windows UAC fallback), `src/main.rs` (`glassgate vault` CLI & `_vault-daemon`), and `src/web/mcp.rs` (`MCP_BOUNDARY_FORBIDDEN_TOOLS`). Verify: `cargo test --locked test_vault_binary_ownership`
- [x] 3.4 Implement `src/vault/service.rs` (`systemd` unit & macOS `launchd` LaunchDaemon), `src/host/doctor.rs` vault backing/stale-mount/container checks + `--fix`, and `src/host/installer.rs` `--unprotect-vaults` uninstall guard. Verify: `cargo test --locked test_vault_fail_closed_and_uninstall_guard`
- [x] 3.5 Implement `src/vault/picker.rs` (RAM-only `node_<uuid>` opaque picker + `:8090` `POST /api/vault/protect` elevation seam with `NOPASSWD` guard) and `src/vault/watch_tui.rs` (headless `ggate vault watch` terminal approval loop). Verify: `cargo test --locked test_vault_picker_opaque_uid_and_nopasswd_guard`

## 4. UI
- [x] 4.1 Create offline `assets/static/vault.html` and `assets/static/vault.js` (`#vault_token` hash strip, closure-only session token, single-use WS ticket `/ws/vault`, non-destructive countdowns, process tree, SHA-256 badge, DLP tags, PIN input, interpreter guard toggle, CDP browser warning). Verify: `node --check assets/static/vault.js`
- [x] 4.2 Add `File Vault` sidebar tab/view (status, opaque-UID picker, audit trail, read-only leases/rules) and Live Traffic `Vault Tainted` filter chip/badge to `assets/static/index.html`, `assets/static/app.js`, and `assets/static/app.css`. Verify: `node --check assets/static/app.js`

## 5. Localization
n/a: Glassgate ships English-only CLI and static UI without locale catalogues.

## 6. Tests
- [x] 6.1 Add unit and integration tests in `src/tests.rs` covering `VaultFsCore`, `VaultStore`, `VaultAuthManager`, `:8091` Approval API, `observe.sock` + `:8090` read-only proxy, `FlowCollector` taint correlation, `VaultNfsAdapter` RPC + `resvport` rejection, `ChaCha20-Poly1305` on-volume encryption + volume guards, and opaque-UID picker + `NOPASSWD` guard. Verify: `cargo test --locked`

## 7. Guards
- [x] 7.1 Extend `scripts/check-repo-hygiene.py` to enforce offline asset integrity on `assets/static/vault.html` and run full static hygiene + clippy gates. Verify: `python3 scripts/check-repo-hygiene.py && cargo clippy --all-targets --locked -- -D warnings`

## 8. QA
- [x] 8.1 Run real headless Playwright browser verification of `:8091/#vault_token=<boot>` (hash stripping, empty `localStorage`, live WebSocket push, Allow/Lease/Deny/Rule flows, DLP badges) and `:8090` File Vault tab + opaque-UID picker + `Vault Tainted` filter. Verify: Playwright QA script exits 0
- [x] 8.2 Run `scripts/package-local.sh linux` to verify stripped `x86_64` and `arm64` Linux builds with zero `libfuse3` / C dependencies, plus live Limrun Apple Silicon macOS (`mount_nfs -o resvport` + `ExFAT` AEAD) and live Limrun Windows 11 24H2 (`cldapi.dll` / `cldflt.sys` + `CF_PROCESS_INFO`) qualification. Verify: `scripts/package-local.sh linux` + Limrun 3-OS qualification exit 0

## 9. Docs
- [x] 9.1 Update `README.md`, `SECURITY.md`, `CHANGELOG.md` (`## [Unreleased]`), and `NOTICE` (`fuse3` MIT, `nfs3_server` BSD-3-Clause, `windows-sys` MIT/Apache-2.0), and update the saved implementation plan artifact with code-verified refinements. Verify: `python3 scripts/check-repo-hygiene.py`

## 10. Security
- [x] 10.1 Implement and verify automated proofs `T1`..`T12` in `src/tests.rs` matching `proposal.md` `## Threats` and run live multi-UID Linux `/dev/fuse` container security proof (direct `0700` backing `EACCES`, `ui.token` `:8091` `401`, `admin.sock` `SO_PEERCRED` reject, Read/Write/Delete approve/lease/deny/timeout, SHA-256 binary tamper, symlink/hardlink `EPERM`, single-file `.env.prod`, 140 KiB AEAD read, headless `vault watch`, `SIGKILL` fail-closed + `doctor --fix` + `unprotect` restore). Verify: `convient ship threat-trace add-file-vault && cargo test --locked`

## 11. Supply-Chain
- [x] 11.1 Audit `Cargo.lock` additions (`fuse3 0.10.0` MIT, `nfs3_server 0.12.1` BSD-3-Clause, `windows-sys 0.59` MIT/Apache-2.0) for zero C/kext native libraries and update `NOTICE`. Verify: `python3 scripts/check-repo-hygiene.py`
