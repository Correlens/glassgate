# Changelog

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.2] - 2027-01-01

### Added

- Reusable in-page streaming `<video>` window player (`docs/site/video-player.{js,css}`) and full-size standalone page (`docs/site/player.html`) with `Open in new tab`, `Full screen`, and HTTP byte-range streaming (no download required, strict CSP `media-src`).
- **Guided File Vault readiness in `gtap doctor`**: Checks Linux/macOS root-owned binary (`/usr/local/bin/{glasstap,gtap}`), version drift, and vault daemon/service state—plus Windows `cldapi.dll`, `%ProgramFiles%\Glasstap\`, and observe pipe readiness—emitting `Warn` with copy-pasteable setup commands.

### Fixed

- **Elevated `gtap uninstall`, binary preservation & running daemon cleanup**: `Commands::Uninstall` now stops any running PID-locked proxy daemon and automatically invokes `execute_privileged(PrivilegedOp::UninstallPrivileged)` (Polkit `pkexec` / `/dev/tty sudo` / macOS `osascript` / Windows UAC) to remove root-owned manifest entries (`SystemCa`, `/etc/profile.d/...`, `VaultSystemdUnit`/`VaultLaunchdPlist`, `/usr/local/bin/{glasstap,gtap}`) before deleting user-space binaries; if elevation is declined or unavailable, `uninstall_from_manifest_with_options` preserves the binary, alias symlink, cache, manifest, and config, prints an exact copy-pasteable `sudo <resolved_exe> uninstall ...` command, and exits non-zero instead of deleting the binary needed to finish cleanup.
- **Actionable renamed-project error in `gtap update`**: `upgrade_from_release_with_base` detects when a redirected GitHub Release publishes assets under a renamed binary slug (e.g., `glassgate` -> `glasstap`) and reports the canonical `install.sh` + `uninstall` instructions instead of a raw HTTP 404.
- **File Vault `sudo gtap` & user-space setup journey**: `ensure_root_system_binary_with_alias` now atomically creates `/usr/local/bin/gtap -> /usr/local/bin/glasstap` during `vault service install` (and cleans up the managed symlink on `vault service uninstall`) so `sudo gtap` works under `sudo`'s `secure_path`; `vault start -d`, `resolve_vault_privileged_binary`, `install.sh`, and `:8090` `/api/vault/status` emit exact resolved executable paths instead of broken bare `sudo gtap` or non-sudo Unix `gtap vault start -d` hints.
- **File Vault `:8090` UI layout & Opaque-UID Picker**: Excluded `.toolbar-actions` from `.card-head` column stacking so `Roots` / `Refresh Vault` and Audit Trail filters sit horizontally; made the File Vault Opaque-UID Picker vertically resizable (`resize: vertical`) and expandable (`Expand`/`Compact`), with clickable breadcrumbs, an `Up` button, double-click folder browsing, inline filename filtering, file sizes, and compact `node_<uuid>` pills.

### Tests

- Added 9 unit tests and contract guards covering elevated uninstall binary preservation, privileged-only manifest rollback, vault alias symlink cleanup, renamed-project updater guidance, `gtap doctor` File Vault readiness across Linux/macOS/Windows, and `:8090` UI offline hints & horizontal toolbar layout.

## [0.6.1] - 2027-01-01

### Added

- **Statsig L7 telemetry dissector (`statsig_telemetry`)**: Added built-in decoder (`dissectors/statsig_telemetry/` + `src/dissectors/statsig_telemetry/mod.rs`, priority `16`) for `/v1/rgstr`, `/v1/log_event`, and `/v1/initialize` with gzip decompression, API-key/email/token sanitization, and malformed-JSON handling.
- **HAR 1.2 flow export**: Added `collector::to_har(...)`, `GET /api/flows?format=har`, and CLI `gtap export --format har [-o file] [--host/--process/--verdict]` preserving secret masking by default.
- **Platform walkthroughs & CLI demos**: Added `docs/macos.md` (LaunchAgent, CA rotation, NFSv3 File Vault), `docs/windows.md` (native PowerShell installer, proxy/CA env setup, Cloud Filter File Vault), and 3 VHS demo tapes/GIFs under `docs/demo/`.
- **Explainer video & packaging docs**: Linked the standalone `v0.6.0` explainer video (MP4 + `.srt` release assets) from `README.md` and `docs/site/index.html`, documented Homebrew tap, Claude Code plugin, and `crates.io` install paths, and added an idempotent `publish-crates-io` job to `.github/workflows/release.yml`.

### Changed

- **Decision schema & UI polish**: Renamed `convient.decision v1` schema and UI badges to `glasstap.decision v1`, refreshed all 8 product screenshots and `docs/site/assets/social-preview.png` from live `glasstap`, tightened the `README.md` top screen, and parameterized `GH_BIN` in `scripts/release.sh`.
- **Dependencies & CI actions**: Updated `base64` (`0.23`), `brotli` (`9.1`), `libc` (`0.2.192`), `tokio` (`1.55.1`), `x509-parser` (`0.18`), `actions/upload-pages-artifact` (`v5.0.1`), and `actions/upload-artifact` (`v7.0.2`).

### Tests

- Added 9 unit tests covering `statsig_telemetry`, HAR 1.2 export & secret redaction, and rewrite/redaction validation edge cases (invalid regex, empty pattern, multi-rule UTF-8 preservation, case-insensitive headers, binary/gzip safety, and malformed hex/base64/framing headers).

## [0.6.0] - 2026-12-31

### Added

- **Signed releases & build provenance**: Added `.github/workflows/release.yml` (SHA-pinned Linux/macOS/Windows builds, `SHA256SUMS`, keyless Sigstore `cosign` signing, `actions/attest-build-provenance`, and `verify-release` job), `docs/VERIFY.md`, verifying `install.sh`/`install.ps1`/`gtap update` with Web UI version-diff confirmation and atomic `CAP_NET_ADMIN` preservation, `gtap ca rotate`, and packaging manifests (`flake.nix`, `packaging/`).
- **File Vault CLI & service polish**: Integrated File Vault into top-level CLI help/tagline, `gtap status`/`service`/`restart`, `install.sh --vault-service`, `install.ps1` vault hints, and the Web UI offline service banner.

### Fixed

- **Windows OS-root vault guard bypass (P0-1)**: `is_forbidden_system_path` now delegates to pure `windows_path_is_forbidden`, stripping `\\?\` / `\\?\UNC\` / `\\.\` verbatim prefixes, normalizing separators/case, reading `%SystemRoot%`/`%WINDIR%`/`%ProgramFiles*%`/`%ProgramData%`, and rejecting system roots, descendants, and ancestors of `SystemRoot` before any file I/O.
- **Windows `vault unprotect` deadlock (P0-2)**: Added `AdminRequest::DetachVault` with bounded timeouts over the admin pipe/socket so `vault unprotect` disconnects and unregisters the active Cloud Filter sync root via the daemon before restoring plaintext.
- **`vault start -d` silent false-positive exit (P1-1)**: Added `vault_start_preflight` before spawning `_vault-daemon` and a 3s readiness/liveness poll on `observe.sock` matching the child PID; exits non-zero on failure.
- **CLI rewrite/template hot-reload enforcement (P1-2)**: `rewrites add/remove/enable/disable` and `templates apply/unapply` now return a non-zero error if a daemon is running and live-reload fails.
- **Native Windows `install.ps1` (P1-3)**: Default `install.ps1` downloads `glasstap-<tag>-windows-x86_64.exe` + `.sha256`, verifies SHA-256 (and cosign when installed), and installs `glasstap.exe`/`gtap.exe` to `%LOCALAPPDATA%\glasstap\bin`. WSL2 is now opt-in via `-Wsl`. Updated `README.md`.
- **Windows background daemon detach & PID liveness (P1-4)**: Spawn with `DETACHED_PROCESS | CREATE_NO_WINDOW` and null stdio; `pid_is_alive` uses `OpenProcess` + `GetExitCodeProcess == STILL_ACTIVE`; `stop_running_instance` terminates cleanly on Windows.
- **`sudo` config ownership & read-only vault commands (P2-2)**: `chown_to_effective_user` hands back files created in a parent directory owned by the invoking `SUDO_UID`; `vault status/audit/list/rules` no longer initialize `config.yaml`.
- **macOS elevation hint (P2-3)**: Uses `sudo mkdir -p /usr/local/bin && sudo install -o root -g wheel -m 0755 ...` on macOS.
- **Sidebar tooltip dismissal (P3-1)**: `switchTab` and `hideTip` clear hover timers and dismiss pinned tooltips on tab change.
- **Symlink-safe root file ownership, mode, and staging helpers (G-1)**: `src/config.rs`, `src/proxy/ca.rs`, `src/vault/service.rs`, `src/vault/auth.rs`, `src/vault/mod.rs`, `src/vault/store.rs`, `src/collector.rs`, `src/host/instance.rs`, `src/host/dns.rs`, `src/host/installer.rs`, and `src/host/updater.rs` refuse symlinks via `O_NOFOLLOW`/`O_CLOEXEC`, `fchown`/`lchown`, `chmod_no_follow`, `create_new`, and UUID temp files, and reject `..` traversal when deciding whether to hand files back to `SUDO_UID`.
- **Linux installer SHA-256 verification (G-2)**: `install.sh` fails closed on missing, malformed, or mismatched `.sha256` files for Linux release archives, matching macOS.
- **Configurable TLS auto-passthrough threshold & attribution (G-4)**: Exposed `tls_fail_threshold` (default `3`, `0` disables) in `AppConfig`, `start --tls-fail-threshold`, status/settings API responses, and the Control Center UI; logged `WARN` with process name/PID when a host is auto-bypassed into session passthrough (noting content inspection is disabled for that session).
- **Persistent vault PIN lockout (G-7)**: Persisted `PinFailureState` to `<pin_file>.lockout` (mode `0600`, rejecting symlinks on load), cleared on PIN change or successful verify.
- **Eliminated `unwrap()` on untrusted LLM JSON (G-8)**: Replaced `unwrap()` calls in `src/ai/decisions.rs` and `src/ai/llm.rs` with safe `Value::Object(_)` pattern matches.
- **Rust 1.91+ source-build check (G-9)**: `install.sh` checks for `rustc >= 1.91` before cloning/building from source.
- **Security documentation & cert comments (G-3, G-5, G-6, G-11)**: Documented same-origin checksum limitations, loopback-only `check_same_origin` guidance, and spoofable name-based process attribution caveats in `SECURITY.md`, and clarified leaf certificate `ServerAuth` EKU intent in `src/proxy/ca.rs`.

### Changed

- Renamed from Glassgate to Glasstap to avoid confusion with an unrelated project of the same name.
- Integrated improved offline site under `docs/site/`, and logo kit under `assets/brand/` and `assets/static/brand/` (wired as `:8090` favicon/brand mark).

## [0.5.9] - 2026-12-29

### Added

- **Fail-Closed Cross-Platform File Vault (`glassgate vault` / `ggate vault`)**: Integrated a dual-plane Read + Write + Delete + Rename VFS vault directly into the single `glassgate` binary with zero external C or kext dependencies:
  - **Linux**: Pure-Rust `fuse3` directly over `/dev/fuse` (`mount(2)`, virtual owner UID/GID, kernel `/proc/<pid>` ancestor chain + cached binary SHA-256).
  - **macOS**: Pure-Rust loopback NFSv3 (`nfs3_server`) enforcing `resvport` (`peer_port < 1024`) on a single loopback TCP listener with `libproc` best-effort attribution and `osascript` / `/dev/tty` `sudo` elevation.
  - **Windows 10/11 (native `glassgate.exe`)**: Built-in `cldapi.dll` / `cldflt.sys` Cloud Filter minifilter with 0-byte dehydrated placeholders, kernel `CF_PROCESS_INFO` attribution, `SYSTEM`/`Administrators` Named Pipe & NTFS DACL, and UAC elevation.
  - **Folders, Single Files & USB/Volume Guards**: Protects both recursive folders and individual files, rejects OS/system roots and whole-volume mountpoint roots, breaks pre-existing external hardlinks (`st_nlink > 1`) into fresh inodes, and automatically encrypts backing files on-volume with 64 KiB chunked `ChaCha20-Poly1305` AEAD (key stored only in root/SYSTEM-only `keys/<id>.key`) for `FAT32`/`exFAT` USB drives and separate volumes.
  - **Dual-Plane Approval Console (`:8091`), `:8090` File Vault Tab & Headless `watch`**: Isolated `:8091` WebSocket Approval Console using 60s single-use `#vault_token` -> closure-memory session tokens + 10s WS tickets, DLP sensitivity badges (detector IDs only), 5-minute process-scoped leases, SHA-256 + interpreter-guarded persistent rules, optional PBKDF2 `--confirm-pin`; main `:8090` **File Vault** tab with read-only audit/rules over `observe.sock`, `VAULT TAINTED` outbound flow correlation in `FlowCollector`, and RAM-only opaque `node_<uuid>` picker -> OS elevation seam (with `NOPASSWD` devcontainer guard); interactive headless `ggate vault watch` terminal approval TUI; fail-closed crash/stop unmount, `doctor --fix` stale-mount detach, and `uninstall --unprotect-vaults` data-loss protection.

### Fixed

- **Windows Cloud Filter (`cldapi.dll`) `ACK_DELETE` / `ACK_RENAME` constants, `STATUS_CLOUD_FILE_ACCESS_DENIED`, and delete retry cooldown**: Corrected `CF_OPERATION_TYPE_ACK_DELETE` (`6`) and `CF_OPERATION_TYPE_ACK_RENAME` (`7`) to match `cfapi.h`, switched denial status to exact `STATUS_CLOUD_FILE_ACCESS_DENIED` (`0xC000CF18`), handled `CF_CALLBACK_DELETE_FLAG_IS_UNDELETE` and `CF_CALLBACK_DELETE_FLAG_IS_DIRECTORY`, and added a 2s deny-only `(rel, pid)` cooldown on `DELETE` so immediate PowerShell/Explorer retries fail fast without hanging, guarded by `test_vault_windows_cfapi_enum_abi_guard`.
- **Transparent `nftables`/`iptables` exemption for `:8091`**: Included `vault_ui_port` (`8091`) in `AppConfig::own_listen_ports()` so catch-all transparent mode (`transparent_all_ports: true`) never redirects local `:8091` traffic.
- **`systemd` / `launchd` vault service install error handling and plist XML escaping**: `install_vault_service()` now verifies `systemctl` and `launchctl` exit codes (removing broken unit/plist files on failure), uses `launchctl bootout` + `bootstrap` with legacy fallback for idempotent macOS reinstalls, and XML-escapes interpolated values in `render_vault_launchd_plist()`.
- **Cross-user `uninstall --purge` fail-closed vault guard**: `uninstall_from_manifest_with_options()` now inspects the system-wide `VaultPaths::system_default()` state directory in addition to the invoking user's `manifest.json`, refusing uninstall while any protected vault exists regardless of which user protected it.

## [0.5.8] - 2026-12-29

### Security

- **Fail-closed enforcement for blocklist-only services under `default_action: block`**: A matching service with `allowed_domains: []` and non-empty `blocked_domains` now falls back to global `allowed_domains` and `default_action: block` instead of allowing every non-blocked host, while keeping blocklist-only allow-by-default behavior intact under `default_action: allow`.

### Fixed

- **Exact allowlisted IP literals now work with `mitigations.block_direct_ip: true` (while block always wins)**: Direct IPv4 and IPv6 literals explicitly listed in `allowed_domains` (never wildcards like `*`) are no longer rejected by `mitigation:block_direct_ip`, while all unlisted IPs stay blocked and `blocked_domains` continues to take precedence over `allowed_domains`.
- **Auto-clear conflicting global blocks on service `Allow` & default `net:*` container labels to `global`**: Allowing a domain on a service via `build_rule_preview` / Web UI now also removes any conflicting exact entry from global or wildcard `blocked_domains` / `sinkhole_domains` (shown in the preview diff), and one-click **Allow / Block** on ephemeral container labels (`net:*`, `bridge:*`) defaults to `global` scope instead of creating a narrow per-container-IP service that shadows global `allowed_domains`.

## [0.5.7] - 2026-12-29

### Added

- **Direct SHA-256-verified GitHub Release upgrades (`ggate update` & Web UI)**: `ggate update` now downloads the matching Linux/macOS release archive and `.sha256` checksum from `Correlens/glassgate`, verifies SHA-256 before in-memory tar extraction and atomic swap (preserving Linux `CAP_NET_ADMIN` guidance/capabilities and offering to restart a running daemon), strips `Authorization` across cross-origin CDN redirects, and exposes an explicit **Upgrade** action in the Web UI's **About & Updates** card (disabled for container deployments).
- **Installed-version detection & update prompts in `install.sh` and `ggate install`**: Running `install.sh` (remote one-liner or local checkout) or `ggate install` now detects any currently installed Glassgate version before downloading or compiling and prompts interactively to update, reinstall, or cancel (honoring `-y`/`--yes` and non-interactive pipes cleanly).

### Fixed

- **Updater self-interception in Transparent Mode**: Wired `cfg.socket_mark` (`SO_MARK = 0x1337`) and resolved-address SSRF/loop guards into `src/host/updater.rs` so `"Check Now"` and `ggate update` bypass transparent `nftables` self-redirection instead of failing with `Could not reach api.github.com (tls handshake)` in Transparent Container and Transparent Host modes.

## [0.5.6] - 2026-12-28

### Security

- **Enforced egress policy across all transparent TCP and TLS-passthrough connections**: Transparent proxy mode (`server_speaks_first`, `non_http_passthrough`, `RawTcp`, `HttpOnly`, `ignore_hosts`, and `auto_passthrough`) and explicit `CONNECT` passthrough tunnels now evaluate the egress policy before connecting or forwarding any bytes upstream, matching TLS SNI when available and falling back to the destination IP (with client source-port and process matching, `AUDIT_VIOLATION` logging in `audit` mode, and `SINKHOLED` drop enforcement).
  - **Behavior change for existing deployments**: Raw non-HTTP TCP connections (such as SSH, SMTP, FTP, or database traffic) to destinations that are not allowlisted are now **blocked** instead of passing through unconditionally. Because raw TCP protocols carry no HTTP `Host` header or TLS SNI, destinations known only by IP must be permitted explicitly by adding the destination IP literal to `allowed_domains` and setting `mitigations.block_direct_ip: false` (note that allowing a shared IP permits raw TCP to any service hosted on that IP).

### Fixed

- **Container CA trust installation and `doctor` checks without an OS trust store**: `ggate ca install` (and Control Center CA trust) now still installs into supported Linux trust stores inside containers that have `ca-certificates` (such as devcontainers), while gracefully skipping OS self-trust with clear client-container guidance—and no false `"OS store updated"` warning or `ca install` `doctor` remediation—when running in a minimal container router without an OS trust store layout. On non-container hosts without a recognized trust store layout, the error message now lists the checked store paths and recommends installing `ca-certificates` or appending to the system bundle rather than pointing `SSL_CERT_FILE` at the proxy CA alone.

## [0.5.5] - 2026-12-26

### Added

- **Live NDJSON streaming for AI Analyst tool calls (`POST /api/ai/chat/stream`)**: Emits real-time `status`, `tool_start`, `tool_result`, `done`, and `error` NDJSON events alongside the backwards-compatible `POST /api/ai/chat` endpoint so the AI Analyst drawer displays live step status and running tool pills (`RUN` -> `OK`/`ERR`) as tools execute, plus a **Retry** button and preserved partial tool traces / `Raw LLM Inspector` on mid-turn errors.
- **Bounded transient HTTP & transport retry for AI LLM completions**: Added a shared retry engine (`src/ai/mod.rs`) wired into both OpenAI-compatible and Anthropic providers (and reused by the Decision Engine) that retries transient `408`/`429`/`500`/`502`/`503`/`504`/`529` responses and transient socket resets/timeouts with `Retry-After` / `Retry-After-Ms` support and bounded jittered backoff, while failing fast on non-retryable auth/config errors and hard quota-exhausted `429` responses (`insufficient_quota`, `free_daily_limit_exceeded`, etc.).

### Fixed

- **AI Analyst drawer `mask_secrets` wiring & configured LLM parameters**: Accepted both `allow_unmasked` and `mask_secrets` in `/api/ai/chat` and `/api/ai/chat/stream`, updated the drawer to send `allow_unmasked: !maskSecrets`, and respected configured `ai.llm.max_tokens` (> 0) and `ai.llm.temperature` during agent chat turns.
- **Control Center stale `"AI LLM Engine is OFF"` banner & error badge**: Cleared the yellow warning banner and `Enable AI LLM Now` button immediately when AI LLM is enabled via any control, and labeled `Raw LLM Inspector` error entries as `LLM ERROR` instead of `LOCAL ENGINE`.

### Changed

- **Dependency & CI updates**: Updated Rust dependencies (`webpki-roots` `1.0.12`, `rand` `0.10.5`, `zstd` `0.14.6`, `tower-http` `0.7.1`, `toml` `1.2.3+spec-1.1.0`) and SHA-pinned GitHub Actions workflows.

## [0.5.4] - 2026-12-25

### Security

- **Scoped transparent NAT own-port `RETURN` rules to local destinations**: Restricted `own_listen_ports()` exemptions (`1080`, `8080`, `8090`, `8443`) in both `nftables` (`fib daddr type local`) and `iptables` (`-m addrtype --dst-type LOCAL`) so outbound connections to external hosts on those ports can no longer bypass transparent interception.
- **Closed `$ENV_VAR`, ambient env-fallback, and `extra_headers` AI draft key exfiltration (`C-01`)**: Hardened `apply_llm_patch` and `apply_decision_patch` to require fresh credentials on cross-origin endpoint changes even when stored keys use `$ENV_VAR` references (including rejecting echoed `api_key_display` values) or custom `extra_headers`, and scoped implicit empty-key env fallbacks (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) to their provider's canonical default origin.
- **Isolated Web UI / MCP control plane from HTTP/SOCKS5 proxy and hardened SSRF checks (`C-02`, `C-03`)**: Wired `is_self_control_or_proxy_target` across HTTP proxy, CONNECT, SOCKS5, resolved-address validation, and upstream transport settings; normalized IPv4-mapped IPv6 (`::ffff:...`) and blocked IPv4/IPv6 link-local and cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`) across both proxy and AI HTTP clients; canonicalized `credentials_file` targets against symlink escapes inside `creds/`.
- **Hardened wildcard `--ui-bind 0.0.0.0` DNS-rebinding protection and direct `:8443` listener probes (`L-02`, `L-04`)**: Enforced `Host`-header DNS-rebinding validation on wildcard UI binds (allowing loopback and literal IPs while rejecting arbitrary DNS domain names with `403`), bound the transparent listener to `127.0.0.1` on non-Linux hosts, and rejected direct un-redirected connections (`orig == local_addr`) immediately in `handle_transparent_conn` before protocol peek.
- **Tightened pre-existing private file permissions and container deploy ownership (`C-04`, `L-01`)**: Tightened existing `config.yaml`, `ui.token`, `ca.key`, and log files to `0600` (and `config_dir` to `0700`) on open and `ensure_dirs()`, routed `ai-decisions.jsonl` persistence through the async `ggate-persist` worker with rotation, and enforced `chown 0:0` + root ownership verification in `scripts/deploy-containers.sh`.
- **Hardened MCP `replay_flow` masking and cross-origin header handling (`C-07`)**: Enforced `mask_secrets` when loading base flows in `replay_flow`, stripped sensitive credential headers (`authorization`, `proxy-authorization`, `cookie`, `x-api-key`, `x-goog-api-key`) when overriding target origin without explicit headers, and added full `req_body_b64` / `body_b64` decoding.

### Fixed

- **Direct-IP / no-SNI upstream TLS certificate SAN mirroring**: Peeked and mirrored upstream DNS/IP Subject Alternative Names (`x509-parser`) onto dynamically minted MITM leaf certificates for direct-IP and no-SNI TLS connections (with fallback DNS upstream verification when the upstream cert omits the literal IP), allowing HTTPDNS and IP-literal TLS clients that verify DNS hostnames against IP endpoints to be decrypted cleanly instead of failing with `BadCertificate`.
- **Per-TLS-ClientHello-profile `session_passthrough` scoping**: Scoped automatic TLS-error passthrough entries by a structural ClientHello fingerprint (TLS version, non-GREASE cipher suites, extensions, and ALPN) so one cert-pinned or bundled-root helper library on a host no longer bypasses MITM interception for other TLS stacks talking to the same host.
- **Shared-cache operational log ownership**: Preserved parent-directory ownership on `daemon.log` and `egress-violations.log` at `0600` when running as `root` inside host-owned bind-mounted log directories (without modifying non-root `logs_dir` permissions), while keeping secrets (`config.yaml`, `ui.token`, `ca.key`), captures, and archived flows strictly `0600`/`0700` owned by the running user.
- **Non-root read-only CLI inspection & canonical repository metadata (`C-06`)**: Added `load_config_read_only` so `status`, `doctor` (without `--fix`), `version`, `manifest`, `completions`, `cache status`, and `ai status` never try to create directories or fail with `Permission denied` when run by unprivileged users, and normalized default-brand `repository` metadata to `DEFAULT_REPOSITORY` on load.
- **Concurrency, error handling & lock resilience (`C-05`, `C-06`, `C-07`)**: Added a `Semaphore(128)` to the TCP DNS forwarder, moved `api_flows` queries onto `spawn_blocking` with a 500-file archive scan cap, hoisted `workbench.rs` regexes to `LazyLock`, added warn-once diagnostics for `SO_MARK` failures, checked `iptables` rule-insertion exit codes, returned `400 Bad Request` on malformed `body_b64` in `/api/flows/replay`, recovered poisoned `RwLock`s across Web/MCP handlers, and committed rule updates in memory only after atomic disk persistence succeeds.

## [0.5.3] - 2026-12-25

### Fixed

- **CLI `ggate rewrites` live daemon reload (`GG-18`)**: Fixed `sync_rewrites_to_running_daemon` calling the non-existent `/api/rewrites/bulk` path instead of `PUT /api/rewrites` (and added `/api/rewrites/bulk` as a route alias), so `ggate rewrites add`, `enable`, `disable`, and `remove` take effect immediately in the running daemon without `ggate restart`.
- **CLI `ggate rewrites list` label for `respond` rules (`GG-19`)**: Dispatched target formatting via `RuleAction` so `respond` rules print `-> [LOCAL HTTP <status>]` and `sinkhole` rules print `-> [SINKHOLE 200]` instead of `-> [BLOCKED]`.
- **Web UI AI enable toggles (`GG-15`)**: Deferred persisting `#ai-dec-enabled` and `#ai-llm-enabled` toggles when the engine is unconfigured or the card has unsaved field edits, showing the amber `Unsaved changes` badge and an inline Save prompt instead of silently saving a default provider with a missing API key.

## [0.5.2] - 2026-12-25

### Added

- **`ggate doctor --fix` & Web Inspector Fix Manifest Drift**: Drops stale `manifest.json` records for items removed or reverted outside of Glassgate (for example a deleted shell helper block) without touching the host, exposed via CLI (`ggate doctor --fix`), API (`POST /api/doctor/fix`), and the Control Center Doctor panel.

### Fixed

- **DNS sidecar admin UI port collisions**: The AdGuard Home / Pi-hole sidecar now picks a free loopback admin UI port at start (the configured `dns_ui_port` when free, otherwise the next free port), retries when it loses a race for the port, and reports the port actually published. Previously the fixed default `8091` could collide with Glassgate's own Web UI after a port fallback.
- **Orphaned sidecar containers**: A failed sidecar start now removes the container left in `Created` state, and Doctor flags missing or orphaned (`created`/`dead`/`removing`) tracked DNS containers as manifest drift while pointing remediation to `doctor --fix` instead of `rollback` / `uninstall`.
- **Stale Control Center UI state after mutations**: Invalidated the 5-second Control Center probe cache on DNS start/stop/revert, CA install/uninstall, routing mode changes, rollback, cache clean, and Doctor manifest fix so badges, buttons, DNS admin UI links, and manifest views update immediately.
- **AI rule batches & single-rule suggestions with local responses**: Expanded both the batch and single-rule AI prompts to support `respond` / `sinkhole` with `local_response` and `part: "uri"` for query parameters, normalized `query` / `querystring` part aliases to `uri`, hardened LLM `local_response` parsing (object-style headers, managed framing header stripping, JSON object bodies), wrapped the batch preview table for horizontal overflow, and cleared stale `local_response` fields on non-respond suggestions.
- **Raw model output on AI errors**: Failed batch generation and failed rule suggestions now return model telemetry, and the Web Inspector renders the Raw LLM Inspector expanded automatically on errors as well as on success.
- **Custom dissector modal wording**: Renamed to "New Custom Dissector (declarative manifest)" with an explanation of what it creates.

## [0.5.1] - 2026-12-24

### Added

- **Corporate TLS trust & upstream proxy chaining**: Added `rustls-native-certs` and a unified upstream transport (`src/proxy/upstream.rs`) that loads OS native trust stores (macOS Keychain via `Security.framework`, Linux system stores), `SSL_CERT_FILE` / `SSL_CERT_DIR` / `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS`, and optional `upstream_ca_file` while excluding Glassgate's own MITM CA by DER bytes. Added `upstream_proxy` and `no_proxy` configuration plus `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` fallback with HTTP `CONNECT` chaining and self-listener loop protection across proxy, AI, and updater transports.
- **New CLI workflows**: Added `ggate panel` (alias `ui`, `--no-open`, `--url-only`), local response flags on `ggate rewrites add` (`--sinkhole`, `--status`, `--header`, `--body`, `--body-file`), `ggate ai llm set` and `ggate ai decision set`, `ggate token mcp --format opencode` (and `--format` on `token show --mcp`), and `--update-rc` on `install.sh`.
- **macOS Keychain CA & Zsh support**: Added macOS System Keychain install/status/uninstall support (with a 20s timeout guard for headless authorization prompts), Zsh alias completion (`_ggate`), and `~/.zshrc` targeting with `PATH` export on macOS/zsh.
- **Telemetry template coverage**: Added `statsig.anthropic.com` to `ai-coding-clis` and `all-learned-telemetry`.

### Fixed

- **Upstream `upstream_insecure` parity**: Wired `config.upstream_insecure` consistently into the host daemon `ProxyContext`, dynamic upstream connectors, AI HTTP client, and update checker.
- **HTTP/2 `HEAD` framing**: Stripped body frames and `content-length` on locally generated `HEAD` responses (`502`, `403`, `200 sinkhole`, `respond`) and relayed `HEAD` responses to prevent `nghttp2` `PROTOCOL_ERROR` / `GOAWAY` stream resets.
- **Zombie PID handling & stopped-daemon guard**: Updated `pid_is_alive()` to treat zombie/dead PIDs (`Z`/`X`) as exited on Linux and macOS, detached background daemons with `setsid()`, and made `ggate run` fail fast when no daemon/service is active (with `--allow-stopped` override).
- **macOS `doctor` & `launchd` detection**: Fixed `launchd` plist label detection (`io.github.<slug>.plist` with legacy `io.<slug>.plist` fallback), replaced Linux-only `apt`/`systemd`/`SO_MARK` guidance on macOS with native `brew` and `--launchd` hints, and fixed `can_set_socket_mark()` returning `true` on non-Linux hosts.
- **AI defaults & Web Inspector UX**: Updated default decision models from synthetic IDs to `gemini-2.5-flash` / `gpt-4.1-mini` and raised default `DecisionConfig.timeout_secs` from `15` to `45` for reasoning models. Added dirty-state tracking with an amber `Unsaved changes` badge and warnings when enabling unconfigured engines or probing unsaved drafts. Added a CSP-safe DOM Markdown renderer in the AI Analyst drawer, stacked `.split-2` / `.about-layout` to one column when the drawer is open, made combobox `Escape` close the dropdown without discarding typed text, and eliminated `/favicon.ico` 404 console errors.

## [0.5.0] - 2026-12-16

### Security

- **Protected saved AI keys on endpoint edits**: Changing an LLM or Decision endpoint URL now requires re-entering (or clearing) the API key so a stored key is never sent to a different host, and credential files are confined to `$ENV_VAR` or `creds/`.
- **Complete `Mask: ON` redaction**: Secret masking now covers live WebSocket flow updates, Match & Act rule hits, violation logs, AI Decision summaries, and MCP `get_rewrite_hits` (which also supports `action: "respond"`).
- **Loopback & DNS-rebinding guards**: Blocked replay and upstream connections targeting Glassgate's Web UI port, loopback DNS rebinding, and `169.254.169.254`; enforced `Origin` checks on `/ws/flows`, loopback `Host` checks, `16 MiB` API body limits, and `2 MiB` regex compilation limits.

### Performance & Reliability

- **Background persistence & isolated pools**: Moved flow archiving, log appends, and PCAP writes onto a background worker thread, and isolated upstream HTTP/1.1, HTTP/2, mTLS, and dissector state per proxy instance.
- **Fast Linux socket attribution & unified replay**: Added a `NETLINK_SOCK_DIAG` kernel lookup fast path before `/proc` fallback, bounded router UDP DNS concurrency, unified Web and MCP governed replay, and split `proxy` and `web` internals into focused submodules.
- **UI & updater polish**: Kept sidebar hover tooltips clear of adjacent navigation items and switched `ggate update --check` to semantic version comparison.

## [0.4.0] - 2026-12-15

### Added

- **Match & Act local responses**: Renamed Match & Replace to **Match & Act** (existing CLI commands and API routes remain compatible) and added **Respond locally** (`action: respond`) with custom HTTP status, headers, and body. Rules can start from captured request/response content or the telemetry `200 OK` preset without replaying traffic.
- **Per-flow traffic categorization**: Protocol cells now show readable traffic categories (such as AI inference vs. AI metadata), and you can override a single captured flow's category from the inspector without creating global rules.

### Fixed

- Rules created from the flow inspector keep the selected Request or Response direction, and switching to Block or Sinkhole preserves your chosen direction.
- When a response-side local response replaces an upstream reply, the Response tab separates the captured upstream response from the local response delivered to the client.
- Action previews and Live Rule Hits show `[LOCAL HTTP <status>]` labels instead of `[BLOCKED]` for local responses.
- Missing `sharkd` on the PCAP tab shows a non-blocking warning, disables frame loading, and avoids auto-loading frames after saving a recording.
- Clamped the docked AI Analyst drawer, inspector splitters, and code viewer toolbars so narrow panes stay readable.

## [0.3.0] - 2026-12-15

### Added

- Inspect connections that require a client certificate (mutual TLS) using a configured certificate and key. Glassgate reloads changed identities and checks them with `ggate doctor`.
- Load and remove optional Qoder and Anticells protocol decoders from the CLI, Web Inspector, or MCP. Use `ggate dissectors install qoder_cosy` or `ggate dissectors install anticells_runner`.
- Import the optional Qoder telemetry rules with `ggate templates import qoder-ide-telemetry` before applying them. These rules are no longer enabled through the core template bundle.

### Fixed

- Replayed requests now follow the egress policy and appear in captured traffic. Requests targeting Glassgate's own proxy listeners are rejected.
- Client-certificate connections no longer reuse connections opened before enrolment or automatically bypass inspection after TLS errors.
- Protocol decoders now follow their configured priority. CLI changes refresh the running daemon.
- Compressed response bodies are inspected after decompression. Blocked streaming chunks are withheld and the stream is reset; previously delivered chunks cannot be recalled.
- Added time limits to Wireshark helper calls and TLS/SOCKS handshakes, and larger TLS greeting buffers for modern clients.

### Security

- Limited plugin decompression to prevent excessive memory use.
- Replaced unmaintained date/time and YAML dependencies and updated JSON parsing dependencies. The local dependency scan reported no known advisories.
- Tightened browser-origin validation and access permissions for configuration, captures, and logs.
- Pinned CI actions, added dependency-update checks, and corrected Windows installer argument quoting.

### Performance

- Cached client-certificate connectors and core decoder metadata, reduced request-body copies, buffered capture writes, and avoided live-feed serialization when no viewer is connected.

## [0.2.1] - 2026-12-13

### Added

- **Folder-Based AI-Era Egress Templates (`templates/egress/*.yaml`)**
  - Embedded curated AI-era templates (`ai-coding-clis`, `qoder-ide-telemetry`, `ide-crash-analytics`, `all-learned-telemetry`) layered with custom user templates in `~/.config/glassgate/templates/egress/`.
  - Full add, edit, apply, unapply, and remove support via CLI (`ggate templates` / `ggate fixtures`), Web Inspector, and `/mcp` tools (`list_telemetry_fixtures`, `apply_telemetry_fixture`, `manage_egress_templates`).
  - Evaluates sinkhole and block rules across all matching services without shadowing, and gives explicit `sinkhole_domains` precedence over `block_direct_ip` so direct-IP telemetry endpoints receive synthetic `200 OK` responses without retry storms.
- **Modular Folder-Per-Dissector Architecture (`dissectors/<id>/manifest.json`)**
  - Organized each built-in dissector into its own folder (`dissectors/<id>/manifest.json` + `src/dissectors/<id>/mod.rs`), with runtime enable/disable toggles and custom user dissector folders (`~/.config/glassgate/dissectors/<id>/`) exposed across CLI (`ggate dissectors`), Web UI, and `/mcp`.
- **Qoder Cosy Dissector & Telemetry Template (`qoder_cosy`, `qoder-ide-telemetry`)**
  - Decodes `Encode=1` request bodies (custom base64 permutation + thirds rotation + transparent zstd), `COSY` token envelopes, `cosy-*` transport headers, and SSE agent-chat streams.
  - Sinkholes Alibaba ARMS APM collectors (`^/apm/.*`), product tracking, host-profiling heartbeats, `business/finish` events, SLS XTrace log shipping (`*.log.aliyuncs.com`), and observed Alibaba HTTPDNS/direct-IP endpoints while keeping chat, auth, model list, and quota endpoints functional.
- **Hot-Path Performance & Non-Blocking Concurrency Improvements**
  - Preserved real-time SSE/gRPC streaming when global `block`-only Find & Block rules are active (in-flight chunk inspection instead of full buffering).
  - Eliminated per-request deep clones of policy/config/dissector rules, added zero-copy `Cow` handling for uncompressed bodies, `O(1)` lookup tables for `qoder_cosy`, `SO_ORIGINAL_DST` address reuse in transparent mode, and bounded concurrent background AI decision workers.

## [0.2.0] - 2026-12-13

### Added

- **Qoder Cosy (`Encode=1`) Dissector (`src/dissectors/qoder_cosy/`)**
  - Tier-1 dissector for Qoder IDE and CLI traffic on `*.qoder.sh/algo/api/*`, ordered ahead of generic LLM/SSE dissectors.
- **Container Deployment Helper (`scripts/deploy-containers.sh`)**
  - Automated rollout and health verification helper (`--dry-run`, `--verify-only`) for containerized sandbox deployments.

## [0.1.0] - 2026-12-11

### Added

- **Single-Binary Rust L7 Inspection Engine (`glassgate` / `ggate`)**
  - Explicit HTTP/HTTPS (`:8080`), SOCKS5 (`:1080`), and Linux transparent (`:8443`, `SO_ORIGINAL_DST`) interception with HTTP/1.1 keep-alive and HTTP/2 (`256 KiB` header limit) connection pooling.
  - Self-proxy loop guard (`508 Loop Detected`), automatic `RLIMIT_NOFILE` scaling, `EMFILE`/`ENFILE` accept backoff, and headless `glassgate router` mode with JSONL flow export and synthetic `:53` DNS.
- **Transparent Bypass Prevention & Dual-CA Compatibility**
  - Isolated `nftables` (`glassgate`) and `iptables` rules rejecting outbound `UDP:443` (QUIC/HTTP3) and resetting IPv6 TCP on intercepted ports so browsers fall back to IPv4 interception, paired with `Alt-Svc` header stripping and `AuthorityKeyIdentifier` leaf certificates.
- **Global & Per-Process Policy, Find & Block, DLP Catalog & PCAP Recorder**
  - Fail-closed `egress.yaml` rules with `/proc/net/tcp{,6}` attribution, `rewrites.yaml` engine (`replace`, `block`, `sinkhole`), hot-reloadable `dlp_catalog.yaml`, rootless `.pcap` session recordings, and optional `sharkd` Tier-2 deep dissection.
- **Offline Web Inspector, Non-Blocking AI Analyst & Boundary-Isolated `/mcp` Server**
  - Embedded 100% offline SPA (`rust-embed`), dark/light themes, manifest-tracked `doctor` / `rollback` / `uninstall`, and Streamable HTTP `/mcp` JSON-RPC 2.0 isolating host firewall, Root CA, systemd, and token rotation to the local CLI.
