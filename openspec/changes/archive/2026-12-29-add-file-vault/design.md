# Design: Glassgate File Vault (`add-file-vault`)

## Context

Glassgate ships as a single Rust binary (`glassgate` / `ggate`) providing L7 egress inspection, DLP scanning, policy enforcement, and an embedded offline Web UI on `127.0.0.1:8090`. Its existing UI token (`~/.config/glassgate/creds/ui.token`, `0600` `$USER`) is intentionally readable by local tools and MCP clients. A File Vault that guards sensitive files against local coding agents running as `$USER` requires a strict privilege and token separation that cannot be defeated by a same-UID process.

## Goals / Non-Goals

**Goals:**
- Fail-closed Read + Write + Delete + Rename local filesystem vault integrated into the single `glassgate` binary.
- Zero external C library (`libfuse3`), `fusermount3`, `/etc/fuse.conf`, or macOS kext (`macFUSE`) dependencies.
- Dual-plane privilege isolation: `$USER` `:8090` remains MCP-friendly and strictly read-only for vault audit/status/taint; root `_vault-daemon` owns `:8091`, `admin.sock`, `observe.sock`, and `0700` backing stores.
- Memory-only human approval sessions minted solely via elevated CLI (`pkexec`, `/dev/tty` `sudo`, or macOS `osascript`).
- Real-time WebSocket approval UX, DLP pre-release sensitivity badges (IDs only), 5-minute process-scoped leases, SHA-256 + interpreter-guarded persistent rules, and outbound network `vault-tainted` flow correlation.

**Non-Goals:**
- Defending against a compromised `root` attacker (root is the TCB boundary).
- Defending against an agent attached via CDP/Playwright to the exact same browser profile where the human opened `:8091` (explicitly documented; mitigated with browser profile isolation guidance and optional `--confirm-pin`).
- Silent migration of sibling repositories outside `glassgate`.

## Architecture

### Dual-Plane Privilege & Socket Topology

- **Plane 1 (`:8090`, `$USER`):** Existing `glassgate` network daemon. Connects as a read-only client to `/run/glassgate-vault/observe.sock` (`0660 root:<user_gid>`) to power `GET /api/vault/{status,audit,rules}` and stream `VaultTaintEvent` records into `FlowCollector`. Exposes zero mutating vault endpoints and blocks all `vault_*` names in `MCP_BOUNDARY_FORBIDDEN_TOOLS`.
- **Plane 2 (`:8091`, root `_vault-daemon`):**
  - **Backing store:** `/var/lib/glassgate-vault/backing/<id>/data` (Linux) or `/Library/Application Support/glassgate-vault/backing/<id>/data` (macOS), parent and vault directories locked `0700 root:root`.
  - **`admin.sock` (`0600 root:root`):** Verifies `UnixStream::peer_cred().uid() == 0` on every connection before accepting typed NDJSON admin commands (`MintSession`, `Protect`, `Unprotect`, `ListPending`, `Decide`, `ListRules`, `RemoveRule`, `Status`, `Shutdown`).
  - **`observe.sock` (`0660 root:<observe_gid>`):** Read-only NDJSON/HTTP listener exposing `status`, `audit`, `rules`, `taints`, and streaming `events`. No approval, rule mutation, token minting, or file content endpoints exist on this listener.
  - **`:8091` Approval Console:** Dedicated Axum server bound to `127.0.0.1:<vault_ui_port>` with loopback `Host` + `Origin` guard, `CSP: frame-ancestors 'none'`, `Cache-Control: no-store`.

### Ephemeral Token & WebSocket Handshake

1. Human runs `ggate vault panel [--open]`.
2. `src/host/privilege.rs` verifies `resolve_vault_privileged_binary` (canonical executable + ancestor dirs owned by `root` and non-writable by non-root `mode & 0o022 == 0`), elevates via `pkexec` -> `/dev/tty` `sudo` -> macOS `osascript`, and calls `_privileged vault-mint-session`.
3. `_privileged vault-mint-session` connects to `admin.sock` as `uid == 0` and receives a 256-bit single-use `bootstrap_token` (60s TTL) plus the live bound `:8091` port.
4. Browser opens `http://127.0.0.1:<port>/#vault_token=<bootstrap_token>`.
5. `vault.js` immediately extracts the fragment, calls `history.replaceState(null, "", window.location.pathname)`, POSTs `/api/vault/session/exchange`, and stores `session_token` strictly inside a JS IIFE closure variable (zero `localStorage`, `sessionStorage`, or cookie writes).
6. For live updates, `vault.js` POSTs `/api/vault/ws-ticket` with `Authorization: Bearer <session_token>` to obtain a 10-second single-use ticket and connects `ws://127.0.0.1:<port>/ws/vault?ticket=<ws_ticket>`.

### `VaultFsCore` Invariants & OS Adapters

- **Path validation:** `normalize_vault_rel_path` inspects `Path::components()`, rejecting `ParentDir`, `RootDir`, `Prefix`, and NUL bytes while allowing regular double-dot filenames like `report..v2.txt`.
- **Hardlink & symlink safety:** `protect_directory` copies any file with `st_nlink > 1` (or cross-device move) into a fresh root-owned inode (`O_CREAT | O_EXCL`) before unlinking the original. Inside mounted vaults, `symlink`/`link` return `EPERM`, and every regular-file open uses `O_NOFOLLOW | O_CLOEXEC` + pre/post-approval `fstat` (`S_ISREG`, `(st_dev, st_ino)`) verification.
- **Linux (`src/vault/linux_fuse.rs`):** Implements `fuse3::path::PathFilesystem` over `Arc<VaultFsCore>` with lock-free positioned I/O (`read_at`/`write_at`) on open descriptors, virtual `owner_uid`/`owner_gid` attributes, and direct `/dev/fuse` `mount(2)` (`allow_other,default_permissions,nosuid,nodev`).
- **macOS (`src/vault/macos_nfs.rs`):** Implements `nfs3_server::vfs::{NfsReadFileSystem, NfsFileSystem}` over `Arc<VaultFsCore>` behind `LoopbackResvportNfsServer`, which accepts TCP sockets on `127.0.0.1:0`, drops any peer where `!peer.ip().is_loopback() || peer.port() >= 1024`, and hands verified streams directly to `nfs3_server::test_reexports::process_socket`. Compiled under `#[cfg(any(target_os = "macos", test))]` so Linux CI tests every NFSv3 procedure and the `resvport` guard.

## Decisions

- Pin `nfs3_server = "=0.12.1"` with `features = ["__test_reexports"]` rather than wrapping an unguarded inner `NFSTcpListener` port that local processes could scan.
- Reuse Glassgate's existing `crate::collector::scan_dlp` for DLP badge detection (detector IDs only) and `ring::pbkdf2` for optional `--confirm-pin`.
- Add `cfg.vault_ui_port` (`8091`) to `src/dns/mod.rs` port avoidance so optional DNS provider containers automatically shift away from `:8091`.

## Risks & Mitigations

- **Stale mountpoint after `SIGKILL`:** Mitigated by `detach_stale_mount` (`umount2(MNT_DETACH)` / `umount -f`) on daemon startup, clean signal shutdown, and `ggate doctor --fix`, while keeping `0700` backing directories locked.
- **Accidental data loss on `uninstall`:** Mitigated by refusing `uninstall` whenever `AlterationKind::VaultBacking` entries exist unless `--unprotect-vaults` is passed.
- **Agent attached to human's browser via CDP:** Mitigated by prominent UI/docs warning to keep `:8091` out of automation browser profiles and optional `--confirm-pin`.

## Implementation map

| Action | Path | Symbol or section | Change | Tasks |
|---|---|---|---|---|
| Edit | Cargo.toml | target dependencies | Add Linux `fuse3` 0.10.0 (`tokio-runtime`), macOS + dev `nfs3_server` `=0.12.1` | 2.1 |
| Edit | src/config.rs | AppConfig | Add `vault_ui_bind`, `vault_ui_port` (8091), `vault_request_timeout_secs` (60) | 2.1 |
| Edit | src/dns/mod.rs | pick_free_dns_ui_port callers | Include `cfg.vault_ui_port` in `avoid` ports | 2.1 |
| Edit | src/host/manifest.rs | AlterationKind | Add `VaultBacking`, `VaultSystemdUnit`, `VaultLaunchdPlist` | 2.1 |
| Create | src/vault/crypto.rs | VaultChunkCrypto | 64 KiB chunked `ChaCha20-Poly1305` AEAD on-volume backing with `vault_id+rel_path+chunk` AAD and root/SYSTEM-only `keys/<id>.key` | 2.8 |
| Create | src/vault/volume.rs | inspect_target_volume | Pre-flight filesystem/mountpoint/free-space guard refusing whole disks & auto-selecting encrypted on-volume backing for `FAT32`/`exFAT`/USB | 2.8 |
| Create | src/vault/picker.rs | VaultNodePickerCache | RAM-only TTL opaque `node_<uuid>` file/folder picker for `:8090` (never raw paths in apply, never persisted to disk) | 3.5 |
| Create | src/vault/watch_tui.rs | run_vault_watch | Headless interactive terminal live approval stream (`ggate vault watch`) over `admin.sock` / Named Pipe | 3.5 |
| Create | src/vault/windows_cfapi.rs | WindowsCfapiVault | Native Windows 10/11 built-in `cldapi.dll` (`cldflt.sys`) 0-byte dehydrated placeholder backend with kernel `CF_PROCESS_INFO` | 2.9 |
| Create | src/vault/win_ipc.rs | AdminNamedPipeServer, ObserveNamedPipeServer | Windows `SYSTEM`/`Administrators` SDDL Named Pipes and `ProgramData` NTFS DACL locking | 2.9 |
| Edit | src/vault/mod.rs | VaultMeta, protect_target, unprotect_target | Support both `VaultTargetKind::Directory` and `VaultTargetKind::SingleFile`, `OnVolumeEncrypted`, and cross-OS Unix/Windows builds | 2.2, 2.8 |
| Edit | src/vault/proc_tree.rs | CallerIdentity, inspect_caller | Linux `/proc/<pid>` ancestor chain + cached SHA-256; macOS `libproc` inferred attribution | 2.2 |
| Edit | src/vault/store.rs | VaultStore | Async oneshot pending broker, 5m leases, SHA-256 + interpreter-guarded `rules.yaml`, bounded `audit.jsonl`, `VaultTaintEvent` | 2.3 |
| Edit | src/vault/auth.rs | VaultAuthManager, AdminSocketServer, ObserveSocketServer | Bootstrap/session/WS-ticket lifecycle, `--confirm-pin` PBKDF2, `SO_PEERCRED` `admin.sock`, read-only `observe.sock` | 2.4 |
| Edit | src/vault/fs_core.rs | VaultFsCore | Component path normalizer, `O_NOFOLLOW`+`fstat` TOCTOU open, `EPERM` symlink/link, `EROFS` ro mode, DLP preview | 2.5 |
| Edit | src/vault/linux_fuse.rs | LinuxVaultFuse | Pure-Rust `fuse3` `PathFilesystem` over `VaultFsCore`, virtual UID/GID, `hide_names`, `MNT_DETACH` cleanup | 2.6 |
| Edit | src/vault/macos_nfs.rs | VaultNfsAdapter, LoopbackResvportNfsServer | Pure-Rust `nfs3_server` adapter + `resvport` (`peer_port < 1024`) single-listener TCP gate + `mount_nfs` | 2.7 |
| Edit | src/vault/web.rs | build_vault_router | Isolated `:8091` Approval Console HTTP + `/ws/vault` server with loopback CSRF/DNS-rebinding guard | 3.1 |
| Edit | src/vault/daemon.rs | run_vault_daemon | `_vault-daemon` orchestrator, stale-mount recovery, fail-closed `SIGINT`/`SIGTERM` teardown | 3.1 |
| Edit | src/vault/observe_client.rs | ObserveClient, spawn_taint_subscriber | Read-only `observe.sock` client for `:8090` routes and `FlowCollector` taint subscription | 3.2 |
| Edit | src/vault/service.rs | install_vault_service, uninstall_vault_service | Linux systemd unit & macOS LaunchDaemon plist + root-owned `/usr/local/bin/glassgate` bootstrap | 3.4 |
| Edit | src/host/privilege.rs | PrivilegedOp, execute_privileged, resolve_vault_privileged_binary | Add `Vault*` ops, root-owned binary & ancestor dir guard, `/dev/tty` `sudo` & macOS `osascript` fallback | 3.3 |
| Edit | src/main.rs | Commands::Vault, Commands::InternalVaultDaemon, Uninstall | Wire `vault` CLI subcommands, `_vault-daemon`, `_privileged` vault ops, and `uninstall --unprotect-vaults` | 3.3 |
| Edit | src/web/mcp.rs | MCP_BOUNDARY_FORBIDDEN_TOOLS | Forbid all `vault_*` operations over MCP | 3.3 |
| Edit | src/collector.rs | FlowRecord, FlowCollector | Add `vault_taint` field, 15m PID/ancestor taint map, flagged marking, and WS summary output | 3.2 |
| Edit | src/web/mod.rs | read-only `/api/vault/*` | Add read-only `GET /api/vault/{status,audit,rules}` proxying `observe.sock` | 3.2 |
| Edit | src/host/doctor.rs | run_doctor | Add vault backing `0700` and stale mount checks + `--fix` detach | 3.4 |
| Edit | src/host/installer.rs | uninstall_from_manifest | Refuse uninstall when `VaultBacking` exists unless `unprotect_vaults` is true | 3.4 |
| Create | assets/static/vault.html | Approval Console markup | Offline `:8091` console with CSP-safe layout, PIN input, CDP warning, pending/leases/rules/audit panels | 4.1, 8.1 |
| Create | assets/static/vault.js | Approval Console client | Hash-strip bootstrap exchange, closure-only token, single-use WS ticket, non-destructive countdowns, `textContent` rendering | 4.1, 8.1 |
| Edit | assets/static/index.html | File Vault monitor view & Live filter | Add read-only File Vault sidebar tab/view and `Vault Tainted` Live Traffic filter | 4.2, 8.1 |
| Edit | assets/static/app.js | File Vault view controller & taint badge | Poll/render read-only vault status/audit/rules, pending banner, `VAULT TAINTED` row/drawer badge | 4.2, 8.1 |
| Edit | assets/static/app.css | Vault badges & cards | Shared offline styles for vault cards, badges, countdowns, and `vault-tainted` chips | 4.2 |
| Edit | src/tests.rs | vault unit & security tests | Add automated tests proving `T1`..`T10`, `VaultFsCore`, `VaultStore`, `VaultAuthManager`, `:8091`/`:8090`, taint, and NFSv3 `resvport` | 6.1, 10.1 |
| Edit | scripts/check-repo-hygiene.py | static HTML offline checks | Check `assets/static/vault.html` alongside `index.html` | 7.1 |
| Reuse | scripts/package-local.sh | linux dual-arch packaging | Build stripped `x86_64` and `arm64` Linux tarballs with zero C/libfuse dependencies | 8.2 |
| Edit | README.md | File Vault section | Document dual-plane architecture, CLI, browser boundary caveat, Linux/macOS support | 9.1 |
| Edit | SECURITY.md | File Vault threat model | Document Plane 1 vs Plane 2 invariants and CDP caveat | 9.1 |
| Edit | CHANGELOG.md | Unreleased | Add File Vault entries under `## [Unreleased]` | 9.1 |
| Edit | NOTICE | Third-Party Attributions | Credit `fuse3` (MIT) and `nfs3_server` (BSD-3-Clause) | 9.1 |

## Plan examples

| Area | Evidence |
|---|---|
| Data | Vault records |
| Workflow | Protected read and taint workflow |
| Interface | CLI and HTTP transcripts |
| Catalog | n/a: no `qa/personas/` or `qa/journeys/` catalog directory exists in this repository |

## Vault records

**New** `VaultMeta` is `{"id":"vlt_a1b2c3d4","name":"secrets","mount_path":"/tmp/secrets","backing_data_dir":"/var/lib/glassgate-vault/backing/vlt_a1b2c3d4/data","owner_uid":1000,"owner_gid":1000,"mode":"read_write","hide_names":false,"created_at":"2026-12-29T00:00:00Z"}` and `VaultRule` is `{"id":"rule_9f8e7d6c","vault_id":"vlt_a1b2c3d4","rel_path":".env","op":"read","decision":"allow","exe_path":"/usr/bin/my-app","exe_sha256":"<64-hex>","created_at":"2026-12-29T00:00:00Z"}`.
**Invalid** Protecting `/` or `/etc`, opening `../etc/passwd`, or creating a persistent `allow` rule for `/usr/bin/bash` without `force_interpreter: true` fails closed with `InvalidInput` / `EACCES` / `400 Bad Request` (`interpreter_guard`) before touching protected files.

## Protected read and taint workflow

**Actor** A human operator running a local coding agent under `$USER`.
**Trigger** The operator protects `./secrets` with `ggate vault protect ./secrets`, opens `:8091` via `ggate vault panel`, and an agent runs `cat ./secrets/.env` followed by an outbound HTTPS request.
**Steps** `protect` moves files into `0700` backing and mounts FUSE; `cat` blocks on `open()` and pushes a pending card with process tree (`agent -> bash -> cat`) and `DLP: aws_access_key` to `:8091`; the operator clicks Allow Once; `cat` receives file bytes and `observe.sock` emits `VaultTaintEvent`; the agent's outbound HTTPS flow is tagged `vault-tainted` in `:8090`; the operator later runs `ggate vault unprotect ./secrets`.
**Result** Backing files remain inaccessible (`EACCES`) to `$USER` throughout, `:8090` displays the read-only audit row and `VAULT TAINTED` badge, and `unprotect` restores original files with original permissions.
**Recovery** If `_vault-daemon` receives `SIGKILL`, the mount fails closed (`ENOTCONN`), `0700` backing stays locked, and `ggate doctor --fix` or daemon restart detaches the stale mount cleanly.

## CLI and HTTP transcripts

```text
$ ggate vault protect ./secrets --mode rw
Protected ./secrets -> vault vlt_a1b2c3d4 (mode=rw, backing=0700)

$ ggate vault panel
Vault Approval Console (one-time bootstrap URL, valid 60s):
http://127.0.0.1:8091/#vault_token=<64-hex>

$ ggate uninstall
Refusing uninstall: 1 protected vault backing(s) present.
Run `ggate vault unprotect <dir>` first, or pass `--unprotect-vaults`.
[exit 1]
```
