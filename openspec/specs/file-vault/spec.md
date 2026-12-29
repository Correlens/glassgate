# file-vault Specification

## Purpose

Defines Glassgate File Vault's dual-plane, fail-closed, cross-platform virtual filesystem access broker (`_vault-daemon` on `:8091` with root/SYSTEM `0700`/DACL or chunked `ChaCha20-Poly1305` backing stores across Linux FUSE, macOS loopback NFSv3 `resvport`, and Windows Cloud Filters) alongside its read-only `:8090` audit, opaque-UID picker, headless terminal watch, and outbound `vault-tainted` flow correlation contracts.

## Requirements

### Requirement: REQ-01 Dual-Plane Privilege & Token Isolation
The system MUST separate the unprivileged `$USER` Network Gate (`:8090`, authenticated by `ui.token`) from the elevated File Vault daemon (`_vault-daemon` on `:8091`, `admin.sock`, `observe.sock`, and `0700` backing stores).

#### Scenario: Same-UID agent presents `ui.token` to `:8091`
- **WHEN** a local process submits Glassgate's `ui.token` as a Bearer token to `:8091` (`/api/vault/state` or `/api/vault/requests/{id}/decide`)
- **THEN** `_vault-daemon` MUST reject the request with `401 Unauthorized` and perform no state change.

#### Scenario: Non-root process connects to `admin.sock`
- **WHEN** a process whose effective peer UID (`SO_PEERCRED` / `LOCAL_PEERCRED`) does not equal `0` connects to `/run/glassgate-vault/admin.sock`
- **THEN** `_vault-daemon` MUST immediately terminate the connection without minting tokens or executing any admin command.

#### Scenario: One-time bootstrap token exchange into closure memory
- **WHEN** an elevated CLI mints a bootstrap token via `admin.sock` and the browser exchanges it at `POST /api/vault/session/exchange`
- **THEN** the bootstrap token MUST be invalidated after its first use (or 60s expiry), the returned session token MUST be held only in browser JS closure memory (never `localStorage`, `sessionStorage`, or cookies), and a second exchange attempt MUST return `401 Unauthorized`.

### Requirement: REQ-02 Fail-Closed Read, Write, Delete, and Rename Gating
`VaultFsCore` MUST gate regular-file reads, writes, truncations, creations, deletes, and renames through `VaultStore` and deny access whenever approval is denied, timed out, or unavailable.

#### Scenario: Access denied or timed out fails closed
- **WHEN** a caller opens a vaulted file for read or write and the human clicks Deny or the request exceeds `vault_request_timeout_secs`
- **THEN** the VFS operation MUST return `EACCES` (Linux FUSE) / `NFS3ERR_ACCES` (macOS NFSv3), never expose file bytes, and append a `DENIED` or `TIMEOUT` entry to `audit.jsonl`.

#### Scenario: Read-only vault rejects mutations immediately
- **WHEN** a vault is configured with `--mode ro` and a caller attempts write, create, truncate, unlink, rmdir, or rename
- **THEN** `VaultFsCore` MUST immediately return `EROFS` / `NFS3ERR_ROFS` without creating a pending approval prompt.

### Requirement: REQ-03 Path Normalization, Hardlink, Symlink, and TOCTOU Defenses
`VaultFsCore` and `protect_directory` MUST prevent path traversal, symlink escapes, hardlink leaks, and pre/post-approval inode swaps while supporting legitimate filenames containing `..`.

#### Scenario: Double-dot filename permitted while traversal rejected
- **WHEN** a caller accesses `report..v2.txt` inside a vault
- **THEN** `normalize_vault_rel_path` MUST accept it as a valid relative path;
- **WHEN** a caller supplies `../etc/passwd` or a path containing NUL bytes
- **THEN** `normalize_vault_rel_path` MUST reject it with `EACCES`/`EINVAL`.

#### Scenario: Symlink creation and external hardlinks blocked
- **WHEN** a caller invokes `symlink` or `link` inside a mounted vault
- **THEN** the VFS adapter MUST return `EPERM` / `NFS3ERR_PERM`;
- **WHEN** `protect_directory` ingests a regular file with `st_nlink > 1`
- **THEN** it MUST copy the bytes into a fresh root-owned inode (`O_CREAT | O_EXCL`) before unlinking the source so pre-existing external hardlinks cannot observe or modify vaulted data.

### Requirement: REQ-04 Ephemeral Leases, SHA-256 Persistent Rules, and Interpreter Guard
`VaultStore` MUST support 5-minute process-scoped ephemeral leases and persistent `rules.yaml` bound to executable SHA-256 hashes while guarding against general-purpose interpreter whitelisting.

#### Scenario: Binary modification invalidates persistent rule
- **WHEN** a persistent `allow` rule exists for `(vault_id, rel_path, op, exe_path, exe_sha256)` and the executable's SHA-256 changes on disk
- **THEN** `VaultStore` MUST NOT match the rule and MUST fall back to prompting for human approval.

#### Scenario: General-purpose interpreter persistent allow rejected by default
- **WHEN** an API client requests a persistent `allow` rule for an interpreter (`bash`, `sh`, `zsh`, `python3`, `node`, `cat`, `curl`, etc.) without `force_interpreter: true`
- **THEN** `VaultStore` MUST reject rule creation with `400 Bad Request` (`interpreter_guard`).

### Requirement: REQ-05 Zero-Leak DLP Pre-Release Badges & Read-Only Observe Plane
`_vault-daemon` MUST scan target file previews with Glassgate's DLP catalog without exposing secret values and MUST serve strictly read-only telemetry over `observe.sock` to Plane 1 (`:8090`).

#### Scenario: DLP badge excludes raw secret text
- **WHEN** a vaulted file contains an AWS access key or PEM private key
- **THEN** the pending request and audit record MUST attach detector IDs (e.g. `aws_access_key`, `private_key`) and MUST NOT contain the raw secret substring in JSON, WebSocket frames, or `audit.jsonl`.

#### Scenario: `observe.sock` and `:8090` expose zero mutating vault routes
- **WHEN** a client sends `POST`/`DELETE` approval or rule-mutation requests to `observe.sock` or `:8090` `/api/vault/*`
- **THEN** the endpoint MUST reject with `404`/`405` and perform zero mutations; when `--hide-names` is set on a vault, `observe.sock` MUST mask target basenames.

### Requirement: REQ-06 Outbound Network `vault-tainted` Flow Correlation
`FlowCollector` MUST correlate outbound HTTP/HTTPS flows from processes (or their ancestors) that recently received a Vault `Read` grant.

#### Scenario: Tainted process opens outbound network flow
- **WHEN** `_vault-daemon` emits a `VaultTaintEvent` for PID `P` (with ancestor PIDs) over `observe.sock` and `FlowCollector::record` subsequently records a flow from PID `P` within the taint TTL
- **THEN** the recorded `FlowRecord` MUST set `vault_taint = Some(...)`, mark `is_flagged = true`, and emit `"vault_tainted": true` in WebSocket flow summaries.

### Requirement: REQ-07 Cross-Platform Elevation & Root-Owned Binary Verification
`src/host/privilege.rs` MUST verify that elevated vault helpers execute only root-owned, non-user-writable binaries and MUST support Linux `pkexec`, interactive `/dev/tty` `sudo`, and macOS `osascript`.

#### Scenario: User-writable binary refused for vault elevation
- **WHEN** `resolve_vault_privileged_binary` inspects an executable owned by a non-root UID or writable by group/others (`mode & 0o022 != 0`) and no valid root-owned system binary is installed
- **THEN** elevation MUST fail closed with an error instructing the operator to install a root-owned binary (`0755 root:root`).

### Requirement: REQ-08 macOS Loopback NFSv3 `resvport` Isolation
On macOS, `LoopbackResvportNfsServer` MUST bind a single loopback TCP listener and reject unprivileged direct TCP connections before ONC-RPC parsing.

#### Scenario: Unprivileged loopback client connects from port >= 1024
- **WHEN** a local process connects to the loopback NFSv3 listener from a source port `>= 1024`
- **THEN** `LoopbackResvportNfsServer` MUST immediately close the socket without reading or processing any RPC/NFSv3 request.

### Requirement: REQ-09 Fail-Closed Recovery, Safe Uninstall, and MCP Blocklist
Stopping or crashing `_vault-daemon` MUST leave backing stores locked, `uninstall` MUST protect vaulted data, and MCP MUST forbid all vault tools.

#### Scenario: Uninstall refused while protected vaults exist
- **WHEN** `uninstall_from_manifest` runs while `AlterationKind::VaultBacking` entries exist and `--unprotect-vaults` is false
- **THEN** uninstall MUST fail closed without deleting backing directories or removing vault manifest entries.

#### Scenario: MCP client attempts a vault tool call
- **WHEN** an MCP client invokes any `vault_*` tool via `tools/call` on `:8090`
- **THEN** `api_mcp_jsonrpc` MUST refuse the call via `MCP_BOUNDARY_FORBIDDEN_TOOLS`.

### Requirement: REQ-10 Single-File + Folder Vaulting, Volume Pre-Flight, and On-Volume AEAD Encryption
The system MUST protect both recursive folders and single regular files, reject unsafe system/whole-disk targets, and encrypt backing stores on-volume with `ChaCha20-Poly1305` for permissionless (`FAT32`/`exFAT`) or cross-volume USB drives.

#### Scenario: Whole-volume mountpoint root refused while USB subfolder uses encrypted on-volume backing
- **WHEN** a user runs `protect` against an active volume mountpoint root (e.g. `/media/user/USB` or `D:\`)
- **THEN** `inspect_target_volume` MUST refuse the operation without modifying the drive;
- **WHEN** a user protects a folder or single file on a `vfat`/`exfat` or cross-device volume
- **THEN** the system MUST store 64 KiB chunked `ChaCha20-Poly1305` ciphertext blobs on the target volume while keeping the 256-bit key in root/SYSTEM-only `0600` `keys/<id>.key`, and any byte tamper MUST fail closed on read.

### Requirement: REQ-11 Opaque-UID `:8090` Picker, Headless `watch`, and Native Windows Cloud Filters
The `:8090` File Vault section MUST add targets strictly via RAM-only opaque `node_<uuid>` handles and OS elevation (blocking silent `NOPASSWD` container elevation), headless environments MUST support interactive `ggate vault watch`, and Windows 10/11 MUST support native `cldapi.dll` dehydrated placeholders without third-party drivers.

#### Scenario: Raw filesystem path rejected by `:8090` `POST /api/vault/protect`
- **WHEN** a client sends a raw path string or unknown `target_uid` to `POST /api/vault/protect` on `:8090`, or triggers web elevation in a `NOPASSWD` sudo container without `--confirm-pin`
- **THEN** `:8090` MUST reject the request (`400`/`403`) without elevating or touching disk.
