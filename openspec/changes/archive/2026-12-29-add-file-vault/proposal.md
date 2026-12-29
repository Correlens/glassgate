# Proposal: Add Glassgate File Vault (`add-file-vault`)

## Why

Glassgate protects outbound L7 network traffic, but coding agents and local CLI processes running under `$USER` can still read, modify, or exfiltrate sensitive local files (`.env`, SSH/cloud keys, private credentials) directly from disk. Glassgate's existing `:8090` Control Panel token (`~/.config/glassgate/creds/ui.token`, `0600` owned by `$USER`) is intentionally readable by local CLI and MCP workflows, which makes it unsuitable for human-only file access approval: an unsandboxed same-UID agent could read `ui.token`, read browser `localStorage`, or kill/spoof a `$USER`-owned approval server.

Integrating a fail-closed, cross-platform Read + Write File Vault directly into the single `glassgate` binary evolves Glassgate into a unified Network + File Gate with zero C or kernel-extension dependencies on Linux and macOS.

## What Changes

- **Dual-Plane Privilege & Token Split:**
  - Plane 1 (`http://127.0.0.1:8090`, existing `$USER` Network Gate) stays MCP/CLI-friendly for L7 flows, policies, and rewrites, and gains a user-friendly **File Vault** tab showing protected files/folders, protection modes, active leases/rules, live audit trail (who/when/what/outcome/DLP tags), `vault-tainted` outbound flow correlation sourced from `observe.sock` / observe Named Pipe, plus an in-memory **opaque-UID file/folder picker** (`node_<uuid>`, never raw paths over HTTP, never persisted to `$USER` disk, forbidden on MCP) that invokes the OS root/admin elevation seam (`pkexec` / macOS `osascript` / Windows UAC) to add protection (refusing silent `NOPASSWD` elevation in devcontainers unless `--confirm-pin` is configured).
  - Plane 2 (`_vault-daemon`, same `glassgate` binary running elevated as root / `NT AUTHORITY\SYSTEM`) owns `http://127.0.0.1:8091` (configurable `vault_ui_port`), root/SYSTEM-only `admin.sock` (`0600` verifying `SO_PEERCRED` / `LOCAL_PEERCRED` `uid == 0`) or Windows `\\.\pipe\glassgate-vault-admin` (`SYSTEM`/`Administrators` SDDL DACL), read-only `observe.sock` / observe pipe, and `0700` / `SYSTEM`-ACL backing stores (`/var/lib/glassgate-vault/backing/<id>` on Linux; `/Library/Application Support/glassgate-vault/backing/<id>` on macOS; `C:\ProgramData\Glassgate\vault\backing\<id>` on Windows).
- **Single-File + Folder Vaulting, USB/Volume Guards & On-Volume AEAD Encryption:**
  - Protects both recursive folders (`VaultTargetKind::Directory`) and individual files (`VaultTargetKind::SingleFile` via managed link into a per-vault mount dir).
  - Pre-flight `inspect_target_volume` rejects OS/system roots, raw devices, pseudo/network filesystems, and whole-disk active mountpoint roots (`/media/user/USB`, `/Volumes/USB`, `D:\`), and automatically selects **same-volume 64 KiB chunked `ChaCha20-Poly1305` encrypted backing** (`VaultStorageBackend::OnVolumeEncrypted`, master 256-bit key stored only in root/SYSTEM-only `keys/<id>.key`) whenever the target lives on a permissionless filesystem (`FAT32`/`exFAT`), an external USB/separate volume, or exceeds `state_dir` free-space budgets.
- **Cross-Platform Out-of-the-Box VFS + Headless & Container Support:**
  - **Linux:** Pure-Rust `fuse3` (`tokio-runtime`) directly over `/dev/fuse` (`mount(2)`).
  - **macOS:** Pure-Rust loopback NFSv3 (`nfs3_server` `=0.12.1`) with single-listener `resvport` (`peer_port < 1024`) enforcement.
  - **Windows 10/11 (native `glassgate.exe`):** Built-in `cldapi.dll` / `cldflt.sys` Cloud Filter minifilter (0-byte dehydrated placeholders + kernel `CF_PROCESS_INFO` caller attribution + `SYSTEM`/`Administrators` Named Pipe & DACL — zero WinFsp/Dokan drivers, zero WSL2 required).
  - **Headless & Sandbox (`glasscage`):** Interactive terminal approval TUI (`ggate vault watch`) with zero browser/desktop required, plus `ggate doctor` detection of container `/dev/fuse` capabilities and `NOPASSWD` sudo with Host/Sidecar Vault guidance.
- **Human-Only Ephemeral Approval Sessions:**
  - Approval tokens are minted solely in `_vault-daemon` memory via elevated CLI (`pkexec`, interactive `/dev/tty` `sudo`, or macOS `osascript` Administrator Privileges) over `admin.sock`.
  - Delivered via `http://127.0.0.1:8091/#vault_token=<one-time-boot>`, immediately stripped from `location.hash` via `history.replaceState`, exchanged once (60s TTL) for an in-memory session token held strictly in JS closure memory (never disk, `localStorage`, `sessionStorage`, or cookies). WebSocket upgrades (`/ws/vault`) authenticate via 10-second single-use tickets (`POST /api/vault/ws-ticket`) so the session token never appears in URLs.
- **Cross-Platform Zero-Dep Fail-Closed VFS (`VaultFsCore`):**
  - Full Read + Write + Delete + Rename gating, component-based path normalization (permitting double-dot filenames like `report..v2.txt` while blocking `..` traversal), `O_NOFOLLOW` + `fstat` (`S_ISREG` / `(dev, ino)`) TOCTOU verification, `EPERM` on `symlink`/`link`, external hardlink breaking (`st_nlink > 1` fresh root-owned inode copy) during `protect`, `--mode ro` (`EROFS`), `--hide-names` directory and telemetry masking, 5-minute process-scoped ephemeral leases, SHA-256 + interpreter-guarded persistent `rules.yaml`, and DLP sensitivity badges (detector IDs only, never secret values).
  - **Linux:** Pure-Rust `fuse3` (`tokio-runtime`, without `unprivileged`) talking directly to `/dev/fuse` via `mount(2)` (`allow_other,default_permissions,nosuid,nodev`) with kernel-verified `/proc/<pid>` ancestor chain and binary SHA-256.
  - **macOS:** Pure-Rust loopback NFSv3 (`nfs3_server` `=0.12.1` via direct `process_socket`) behind a single loopback `TcpListener` enforcing `peer.ip().is_loopback() && peer.port() < 1024` (`resvport`) with zero secondary inner port, mounted via native `mount_nfs`, plus `libproc` best-effort (`inferred`) attribution.
- **Fail-Closed Lifecycle & Safe Uninstall:**
  - Crash/stop detaches stale mounts (`umount2(MNT_DETACH)` on Linux, `umount -f` on macOS) while keeping `0700` backing stores locked.
  - `glassgate uninstall` refuses to delete data if `AlterationKind::VaultBacking` entries exist unless `--unprotect-vaults` is passed.
  - `MCP_BOUNDARY_FORBIDDEN_TOOLS` blocks all `vault_*` operations from MCP agents.

## Capabilities

- `file-vault`: Fail-closed, human-approved Read/Write/Delete/Rename local filesystem vault with dual-plane privilege isolation, real-time approval console, read-only audit telemetry, DLP badges, and network taint correlation.

## Impact

- `Cargo.toml`, `Cargo.lock`: Add Linux-only `fuse3` (`0.10.0`, `tokio-runtime`) and macOS + test `nfs3_server` (`=0.12.1`, `__test_reexports`).
- `src/vault/`: New module tree (`mod.rs`, `proc_tree.rs`, `store.rs`, `auth.rs`, `fs_core.rs`, `linux_fuse.rs`, `macos_nfs.rs`, `web.rs`, `daemon.rs`, `observe_client.rs`, `service.rs`).
- `src/main.rs`, `src/config.rs`, `src/dns/mod.rs`, `src/collector.rs`: CLI `vault` & hidden `_vault-daemon` subcommands, config defaults, DNS port avoidance for `8091`, and `vault-tainted` flow correlation.
- `src/host/{manifest,privilege,installer,doctor}.rs`: `AlterationKind::Vault*`, root-owned binary verification + `/dev/tty` `sudo` & macOS `osascript` elevation, `doctor` stale-mount checks, and `--unprotect-vaults` uninstall guard.
- `src/web/{mod,mcp}.rs`, `assets/static/{vault.html,vault.js,index.html,app.js,app.css}`: Isolated `:8091` approval console, read-only `:8090` File Vault tab and taint filter, and MCP boundary blocklist.
- `README.md`, `SECURITY.md`, `CHANGELOG.md`, `NOTICE`, `scripts/check-repo-hygiene.py`: Documentation, attributions, and offline static asset hygiene checks.

## Threats

Threat gate: trips (privilege elevation boundary, local file, auth, and credential/secret authorization, ephemeral approval token minting, VFS mount and 0700 backing store isolation, browser CSRF and DNS rebinding boundary)

```text
entry    agent syscall (FUSE/NFS) + elevated CLI (admin.sock) + browser (:8091, :8090)   reach: $USER agent, root CLI, human browser
validate SO_PEERCRED uid==0 | resvport <1024 | O_NOFOLLOW+fstat | SHA-256 + Host/Origin   trust boundary: root _vault-daemon
store    0700 backing/<id>/data + 0600 rules.yaml/audit.jsonl + RAM-only session tokens   isolation: root-only filesystem & memory
egress   read-only observe.sock (audit/status/taint only) -> :8090 FlowCollector          redaction: DLP IDs only, hide-names hash
display  :8091 closure-memory Approval Console; :8090 read-only File Vault + taint chip   protection: CSP frame-ancestors 'none'
```

| # | Threat | Mitigation | Proof |
|---|---|---|---|
| T1 | S: Same-UID agent reads `ui.token` or connects to `admin.sock` to approve its own file access | Separate in-memory `VaultAuthManager`; `admin.sock` (`0600`) checks `SO_PEERCRED`/`LOCAL_PEERCRED` `uid == 0`; `:8091` rejects `ui.token` and uses single-use 60s bootstrap + 10s WS tickets | `src/tests.rs::test_vault_rejects_ui_token_and_non_root_admin_sock` |
| T2 | S: Unprivileged macOS process connects directly to loopback NFSv3 TCP port forging `AUTH_UNIX` | Single loopback `TcpListener` enforces `peer.ip().is_loopback() && peer.port() < 1024` before passing `TcpStream` to `nfs3_server::test_reexports::process_socket` (no secondary inner port) | `src/tests.rs::test_vault_nfs_rejects_unprivileged_peer_port` |
| T3 | T: Attacker overwrites a whitelisted binary or tricks user into persistent allow for `bash`/`python`/`cat` | Persistent rules bind `(vault_id, path, op, exe_path, exe_sha256)` verified against `/proc/<pid>/exe`; interpreter guard blocks persistent allows for shells/interpreters unless explicitly forced | `src/tests.rs::test_vault_rule_sha256_mismatch_and_interpreter_guard` |
| T4 | T: Symlink/hardlink path escape, TOCTOU file swap during approval, or pre-existing external hardlink leak | `symlink`/`link` return `EPERM`; `O_NOFOLLOW` + `O_CLOEXEC` + pre/post `fstat` `(dev, ino)` & `S_ISREG` check; `protect` copies `st_nlink > 1` files to fresh root-owned inodes; component path normalizer rejects `..` while allowing `report..v2.txt` | `src/tests.rs::test_vault_path_normalization_hardlink_and_symlink_defenses` |
| T5 | R: Unaudited file reads, writes, deletes, denials, or rule mutations | Append-only `0600` `audit.jsonl` + bounded 1,000-entry `VecDeque` ring recording timestamp, vault, op, path, caller chain, SHA-256, decision, actor, and DLP tags | `src/tests.rs::test_vault_audit_trail_and_eviction` |
| T6 | I: Secret values leaked via DLP previews, `observe.sock`, or `--hide-names` vaults | `scan_dlp` returns detector IDs only (never secret substrings); `observe.sock` registers zero mutating or file-byte routes and hashes target filenames when `hide_names` is enabled | `src/tests.rs::test_vault_observe_sock_readonly_and_dlp_no_secret_leak` |
| T7 | I: Approved vault reader exfiltrates secrets over HTTP/HTTPS unnoticed | Read grants emit `VaultTaintEvent` over `observe.sock` into `FlowCollector`, tagging matching PID/ancestor outbound flows `vault-tainted` and marking them flagged | `src/tests.rs::test_vault_taint_correlates_outbound_flow` |
| T8 | D: Daemon crash failing open or `glassgate uninstall` accidentally deleting vaulted user files | Fail-closed `0700` backing stays locked on crash/stop; stale mounts detached via `umount2(MNT_DETACH)` / `umount -f`; `uninstall` refuses when `VaultBacking` entries exist without `--unprotect-vaults` | `src/tests.rs::test_vault_fail_closed_and_uninstall_guard` |
| T9 | E: Elevating a `$USER`-writable binary as root or invoking vault mutations via MCP | `resolve_vault_privileged_binary` verifies canonical executable + every ancestor directory is root-owned and non-writable by non-root (`mode & 0o022 == 0`); `MCP_BOUNDARY_FORBIDDEN_TOOLS` blocks all `vault_*` names | `src/tests.rs::test_vault_binary_ownership_guard_and_mcp_forbidden` |
| T10 | E: Cross-origin browser CSRF or DNS rebinding against `:8091` Approval Console | Loopback `Host` + `Origin` middleware (`127.0.0.1`, `localhost`, `[::1]`) + CSP `frame-ancestors 'none'` + `X-Frame-Options: DENY` + `Cache-Control: no-store` | `src/tests.rs::test_vault_web_csrf_and_dns_rebinding_rejected` |
| T11 | I/T: Permissionless `FAT32`/`exFAT` USB backing read or ciphertext chunk tampering, or whole-disk protection DoS | Pre-flight `inspect_target_volume` refuses whole-volume mountpoint roots & auto-selects 64 KiB chunked `ChaCha20-Poly1305` on-volume backing (`vault_id` + `rel_path` + `chunk_idx` AAD, key in root/SYSTEM-only `0600` `keys/<id>.key`) | `src/tests.rs::test_vault_encrypted_backing_and_volume_guards` |
| T12 | E: Agent with `ui.token` passes arbitrary paths to `:8090` or abuses `NOPASSWD` sudo in containers to silently elevate | `:8090` picker accepts only ephemeral RAM-only `node_<uuid>` handles (never raw paths, never on disk, forbidden on MCP), blocks silent elevation when `NOPASSWD` sudo is detected without `--confirm-pin`, and keeps live approvals/unprotect on `:8091`/CLI | `src/tests.rs::test_vault_picker_opaque_uid_and_nopasswd_guard` |

## Surface inventory

| # | Status | Surface | What changes | Proof |
|---|---|---|---|---|
| S1 | To do | Core vault engine (`src/vault/{mod,proc_tree,store,auth,fs_core}.rs`) | New `VaultFsCore`, `VaultStore`, `VaultAuthManager`, `admin.sock`, `observe.sock`, DLP preview, hardlink-breaking `protect`/`unprotect` | `cargo test --locked vault` |
| S2 | To do | Linux FUSE backend (`src/vault/linux_fuse.rs`) | Pure-Rust `fuse3` direct `/dev/fuse` Read/Write/Delete/Rename adapter + virtual UID/GID + `MNT_DETACH` cleanup | `cargo test --locked vault` + live container `/dev/fuse` E2E |
| S3 | To do | macOS NFSv3 backend (`src/vault/macos_nfs.rs`) | Pure-Rust `nfs3_server` `VaultNfsAdapter` + single-listener `resvport` (`peer_port < 1024`) guard + `mount_nfs` | `cargo test --locked test_vault_nfs` |
| S4 | To do | Privileged elevation & CLI (`src/host/privilege.rs`, `src/main.rs`) | `PrivilegedOp::Vault*`, root-owned binary guard, `/dev/tty` `sudo` & macOS `osascript` fallback, `glassgate vault` + `_vault-daemon` | `cargo test --locked test_vault_binary_ownership` |
| S5 | To do | Isolated `:8091` Approval Console (`src/vault/web.rs`, `assets/static/{vault.html,vault.js}`) | Closure-only token exchange, single-use WS ticket `/ws/vault`, DLP badges, process tree, PIN prompt, leases/rules/audit | `node --check assets/static/vault.js` + Playwright QA |
| S6 | To do | Main `:8090` UI read-only File Vault tab & Flow Taint (`src/web/mod.rs`, `src/collector.rs`, `assets/static/{index.html,app.js,app.css}`) | Read-only `/api/vault/{status,audit,rules}` via `observe.sock`, File Vault monitor view, `vault-tainted` flow tagging & filter | `cargo test --locked test_vault_taint` + `node --check assets/static/app.js` + Playwright QA |
| S7 | To do | MCP boundary (`src/web/mcp.rs`) | Add `vault_*` operations to `MCP_BOUNDARY_FORBIDDEN_TOOLS` | `cargo test --locked test_vault_binary_ownership_guard_and_mcp_forbidden` |
| S8 | To do | Lifecycle (`src/host/{manifest,installer,doctor}.rs`, `src/vault/service.rs`, `src/dns/mod.rs`) | `AlterationKind::Vault*`, systemd/launchd service install, `doctor --fix` stale-mount detach, `uninstall` `--unprotect-vaults` guard, DNS port `8091` avoidance | `cargo test --locked test_vault_fail_closed_and_uninstall_guard` |
| S9 | To do | Docs & repo hygiene (`README.md`, `SECURITY.md`, `CHANGELOG.md`, `NOTICE`, `scripts/check-repo-hygiene.py`) | Document File Vault architecture & caveats, credit `fuse3` & `nfs3_server`, enforce offline checks on `vault.html` | `python3 scripts/check-repo-hygiene.py` |
| S10 | Done | Existing L7 proxy & rewrite engine (`src/proxy/`, `src/rewrite.rs`, `src/policy.rs`) | Unchanged: vault taint hooks cleanly into `FlowCollector::record` without altering proxy forwarding | `rg -n "vault" src/proxy/ src/rewrite.rs src/policy.rs` |
| S11 | To do | Volume pre-flight, AEAD crypto, single-file vaults & opaque picker (`src/vault/{volume,crypto,picker,watch_tui}.rs`) | Single-file + folder protection, USB/mountpoint guard, `ChaCha20-Poly1305` on-volume backing, RAM-only `node_<uuid>` picker, headless `ggate vault watch` | `cargo test --locked test_vault_encrypted_backing` |
| S12 | To do | Native Windows `glassgate.exe` & `cldapi.dll` Cloud Filters (`src/vault/{windows_cfapi,win_ipc}.rs`) | `#[cfg(unix)]`/`#[cfg(windows)]` portability, `cldapi.dll` dehydrated placeholders, `SYSTEM`/`Administrators` Named Pipe & DACL, UAC elevation | `cargo check --target x86_64-pc-windows-gnu` + Limrun Windows 11 live QA |

## Work-package assessment

Not applicable: single cohesive feature change (`add-file-vault`) in `glassgate` with no dependent open OpenSpec changes or external work-package register (`openspec/work-packages.json` is absent).

## Decisions

1. **Dual-plane split (`:8090` vs `:8091`)**: Owner-approved constraint — `:8090` retains `$USER` `ui.token` for MCP/CLI network workflows and exposes only read-only vault telemetry from `observe.sock`; `_vault-daemon` owns `:8091`, `admin.sock`, and `0700` backing stores.
2. **Closure-only approval tokens + single-use WS ticket**: Owner-approved constraint — approval tokens are minted only by elevated CLI, stripped from `#vault_token=`, and held solely in JS closure memory; WebSocket upgrades use a 10-second single-use `/api/vault/ws-ticket` so the session token never appears in URLs.
3. **Pure-Rust VFS backends (zero C/kext deps)**: Owner-approved constraint — Linux uses `fuse3` directly over `/dev/fuse`; macOS uses loopback NFSv3 with `resvport` enforcement.
4. **Fail-closed crash/stop & safe uninstall**: Owner-approved constraint — daemon death detaches mounts while leaving `0700` backing locked; `uninstall` refuses without `--unprotect-vaults`.

### SOTA Research Evidence (Installed Crates & Codebase Audit)

| Source | Date | Evidence or inference | Finding |
|---|---|---|---|
| `fuse3` 0.10.0 `Cargo.toml` & `src/raw/session.rs` (crates.io) | 2026-12 | evidence | With `default-features = false, features = ["tokio-runtime"]`, `fuse3` has zero C/`libfuse3` deps and zero `fusermount3` dependency; `Session::mount` opens `/dev/fuse` and calls `mount(2)` directly as root without `/etc/fuse.conf` edits. |
| `nfsserve` 0.11.0 `src/tcp.rs` (crates.io) | 2026-12 | evidence | `NFSTcpListener::handle_forever` binds its own `TcpListener` without checking `peer_addr.port() < 1024` and keeps `process_socket` private, leaving a direct port-scan bypass if wrapped behind a proxy. |
| `nfs3_server` 0.12.1 `src/lib.rs` & `src/context.rs` (crates.io) | 2026-12 | evidence | `nfs3_server` (BSD-3-Clause, Rust 2024, clippy pedantic/unwrap-free) exposes `test_reexports::{RPCContext, process_socket}` taking any `AsyncRead + AsyncWrite`, enabling a single loopback `TcpListener` with `peer.port() < 1024` verification and zero unguarded inner port (pinned exact `=0.12.1`). |
| `glassgate` `src/config.rs:172` & `src/dns/mod.rs:311` | 2026-12 | evidence | `dns_ui_port` defaults to `8091` for optional DNS containers via `pick_free_dns_ui_port(preferred, avoid)`; passing `cfg.vault_ui_port` in `avoid` keeps `:8091` conflict-free for `_vault-daemon`. |
| `glassgate` `Cargo.toml:29` (`ring = "0.17"`) | 2026-12 | evidence | `ring::pbkdf2` and `ring::digest::SHA256` are already compiled in, providing audited PBKDF2-HMAC-SHA256 for `--confirm-pin` and executable SHA-256 hashing with zero added crypto dependencies. |

What would make this wrong:
- `fuse3` 0.10.0: a future Linux kernel or container seccomp policy blocking direct `/dev/fuse` `mount(2)` (mitigated by verifying real `/dev/fuse` mounting and `aarch64-unknown-linux-gnu` cross-builds).
- `nfs3_server` `=0.12.1`: upstream removing `__test_reexports` in a newer release (mitigated by exact version pin `=0.12.1` in `Cargo.toml` and `Cargo.lock`).
