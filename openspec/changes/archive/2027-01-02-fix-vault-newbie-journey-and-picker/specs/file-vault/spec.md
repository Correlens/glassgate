# file-vault Specification Delta (`fix-vault-newbie-journey-and-picker`)

## MODIFIED Requirements

### Requirement: REQ-07 Cross-Platform Elevation & Root-Owned Binary Verification
`src/host/privilege.rs` MUST verify that elevated vault helpers execute only root-owned, non-user-writable binaries, MUST support Linux `pkexec`, interactive `/dev/tty` `sudo`, and macOS `osascript`, and when refusing a user-writable binary MUST emit a copy-pasteable command using the actual binary path (never an unresolvable bare `sudo <alias>` command when `/usr/local/bin/<slug>` is absent; on macOS using group `wheel` and `mkdir -p /usr/local/bin`).

#### Scenario: User-writable binary refused for vault elevation
- **WHEN** `resolve_vault_privileged_binary` inspects an executable owned by a non-root UID or writable by group/others (`mode & 0o022 != 0`) and no valid root-owned system binary is installed
- **THEN** elevation MUST fail closed with an error instructing the operator to install a root-owned binary (`0755 root:root`) using the resolved executable path (`sudo <exe> vault service install` or `sudo install ...`).

#### Scenario: macOS refusal message
- **WHEN** a user-writable binary is refused on macOS
- **THEN** the message MUST contain `-g wheel` and `mkdir -p /usr/local/bin` and MUST NOT contain `-g root`.

#### Scenario: Unprivileged `vault start -d` without root-owned system binary fails closed with guided command
- **WHEN** a non-root user runs `gtap vault start -d` on Unix while `/usr/local/bin/<slug>` is not installed as a root-owned binary
- **THEN** `vault_start_preflight` MUST fail closed without starting a daemon and MUST include the exact `sudo <current_exe> vault service install` remediation rather than a bare `sudo` hint that fails with `command not found`.

### Requirement: REQ-09 Fail-Closed Recovery, Safe Uninstall, and MCP Blocklist
Stopping or crashing `_vault-daemon` MUST leave backing stores locked, `uninstall` MUST protect vaulted data, stop any running PID-locked proxy daemon, automatically elevate privileged manifest rollbacks before deleting user-space binaries, and preserve the binary, alias symlink, cache, and manifest whenever privileged rollback remains pending, and MCP MUST forbid all vault tools.

#### Scenario: Uninstall refused while protected vaults exist
- **WHEN** `uninstall_from_manifest` runs while `AlterationKind::VaultBacking` entries exist and `--unprotect-vaults` is false
- **THEN** uninstall MUST fail closed without deleting backing directories or removing vault manifest entries.

#### Scenario: Unprivileged uninstall preserves binary when privileged rollback remains pending
- **WHEN** `uninstall_from_manifest_with_options` encounters root-owned manifest entries that cannot be reverted without elevation
- **THEN** uninstall MUST stop any running PID-locked proxy daemon, MUST preserve the user binary, CLI alias symlink, cache directory, and `manifest.json`, MUST emit an exact copy-pasteable elevated uninstall command using the resolved executable path, and MUST exit non-zero.

#### Scenario: MCP client attempts a vault tool call
- **WHEN** an MCP client invokes any `vault_*` tool via `tools/call` on `:8090`
- **THEN** `api_mcp_jsonrpc` MUST refuse the call via `MCP_BOUNDARY_FORBIDDEN_TOOLS`.

### Requirement: REQ-11 Opaque-UID `:8090` Picker, Headless `watch`, and Native Windows Cloud Filters
The `:8090` File Vault section MUST add targets strictly via RAM-only opaque `node_<uuid>` handles and OS elevation (blocking silent `NOPASSWD` container elevation), MUST render header toolbars horizontally and provide resizable/expandable, breadcrumb-navigable, filterable browsing without exposing raw paths in apply requests, headless environments MUST support interactive `ggate vault watch`, and Windows 10/11 MUST support native `cldapi.dll` dehydrated placeholders without third-party drivers.

#### Scenario: Raw filesystem path rejected by `:8090` `POST /api/vault/protect`
- **WHEN** a client sends a raw path string or unknown `target_uid` to `POST /api/vault/protect` on `:8090`, or triggers web elevation in a `NOPASSWD` sudo container without `--confirm-pin`
- **THEN** `:8090` MUST reject the request (`400`/`403`) without elevating or touching disk.

#### Scenario: `:8090` offline banner never emits unprivileged `vault start -d` or broken `sudo gtap` on Unix
- **WHEN** `/api/vault/status` reports `available: false` on Unix while no root-owned `/usr/local/bin/<slug>` binary is installed
- **THEN** `cli_hint` MUST guide the user to run `sudo <resolved_exe> vault service install` (never bare `sudo gtap ...` or non-sudo `gtap vault start -d`).

## ADDED Requirements

### Requirement: REQ-13 Guided File Vault Setup, Doctor Readiness & System Alias Resolution
`ensure_root_system_binary` MUST provision both the root-owned primary binary (`/usr/local/bin/<slug>`) and its alias symlink (`/usr/local/bin/<cli_alias>`), and `run_doctor` MUST surface missing, drifted, or inactive File Vault readiness on non-container Linux/macOS hosts as an actionable warning.

#### Scenario: System alias symlink created alongside root-owned vault binary
- **WHEN** `ensure_root_system_binary` (via `sudo <exe> vault service install`) installs `/usr/local/bin/<slug>` on Unix where `cli_alias != slug`
- **THEN** it MUST also atomically create `/usr/local/bin/<cli_alias>` pointing to `/usr/local/bin/<slug>` so `sudo <cli_alias> vault ...` resolves under `sudo`'s `secure_path`, and MUST refuse to follow symlinks when writing the primary binary.

#### Scenario: `gtap doctor` warns when root/admin File Vault binary or daemon is missing or drifted
- **WHEN** `run_doctor` executes on Linux/macOS (non-container) or Windows and the File Vault privileged binary (`/usr/local/bin/<slug>` on Unix; `%ProgramFiles%\Glasstap\<slug>.exe` on Windows), daemon (`observe.sock` / Named Pipe), or service is missing, version-mismatched, or stopped
- **THEN** `run_doctor` MUST emit a `CheckStatus::Warn` check (`File Vault (Root Privilege Plane)` / `File Vault (Windows Cloud Filters)`) whose remediation contains the exact copy-pasteable OS command (`sudo <exe> vault service install` on Unix, or Administrator PowerShell `gtap vault start -d` / `%ProgramFiles%\Glasstap\` install on Windows).
