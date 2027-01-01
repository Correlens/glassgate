<p align="center">
  <img src="assets/logo.svg" alt="Glasstap" width="64" height="64" />
</p>

<h1 align="center">Glasstap</h1>

<p align="center">
  <strong>See every byte a coding agent sends, and redact secrets before they leave. Per process, one Rust binary.</strong>
</p>

<p align="center">
  <a href="https://github.com/Correlens/glasstap/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Correlens/glasstap?color=0f6b3f" /></a>
  <a href="https://crates.io/crates/glasstap"><img alt="crates.io" src="https://img.shields.io/crates/v/glasstap?color=0f6b3f" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-0f6b3f.svg" /></a>
  <a href="https://github.com/Correlens/glasstap/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/badge/CI-Rust%20%2B%20Hygiene-15171c.svg" /></a>
  <a href="docs/VERIFY.md"><img alt="Signed Releases: Cosign + SLSA" src="https://img.shields.io/badge/releases-Cosign%20%2B%20SLSA-15171c.svg" /></a>
  <a href="SECURITY.md"><img alt="Exposure: 127.0.0.1 only" src="https://img.shields.io/badge/exposure-127.0.0.1%20only-15171c.svg" /></a>
</p>

<p align="center">
  <a href="https://correlens.github.io/glasstap/">Live Demo &amp; Docs</a> ·
  <a href="https://correlens.github.io/glasstap/player.html">Watch Video (66s)</a> ·
  <a href="docs/macos.md">macOS Guide</a> ·
  <a href="docs/windows.md">Windows Guide</a> ·
  <a href="docs/VERIFY.md">Verify Releases</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="skills/glasstap.md">Agent Skill</a>
</p>

```bash
# Linux & macOS (SHA-256 + optional cosign v3 bundle verification)
curl -fsSL https://raw.githubusercontent.com/Correlens/glasstap/main/install.sh | bash
# or via Homebrew / Cargo:
brew install correlens/tap/glasstap
cargo install glasstap
```

```powershell
# Windows (native .exe, SHA-256 + optional cosign v3 bundle verification)
irm https://raw.githubusercontent.com/Correlens/glasstap/main/install.ps1 | iex
```

```text
# Claude Code plugin (skill + /glasstap command + SessionStart/Stop egress summary hooks)
/plugin marketplace add Correlens/claude-plugins
/plugin install glasstap@correlens-plugins
```

> **What Glasstap does not do:** Certificate-pinned clients pass through after repeated TLS handshake failures (logged visibly with process attribution); Linux transparent mode and the File Vault daemon require root / `CAP_NET_ADMIN`; macOS and Windows support is younger than Linux; and Glasstap is an egress tap & file gate, not an OS sandbox.

<p align="center">
  <img src="docs/demo/01-overview.gif" alt="Glasstap CLI live proxy & LLM dissection demo" width="100%" />
</p>

<p align="center">
  <a href="https://correlens.github.io/glasstap/player.html"><strong>Watch the 66s explainer video</strong></a> ·
  <a href="https://github.com/Correlens/glasstap/releases/download/v0.6.0/glasstap-explainer-captioned.mp4">Download MP4</a> ·
  <a href="https://github.com/Correlens/glasstap/releases/download/v0.6.0/glasstap-explainer.srt">Captions (.srt)</a>
</p>

| In-Flight Secret Redaction (`gtap rewrites`) | Fail-Closed File Vault (`gtap vault watch`) |
| --- | --- |
| ![Secret Redaction Demo](docs/demo/02-redact.gif) | ![File Vault Approval Demo](docs/demo/03-vault.gif) |

---

## Overview

Glasstap (`glasstap`, short alias `gtap`) is a single native Rust binary by [Correlens](https://correlens.com) for inspecting, gating, rewriting, and recording outbound network traffic and protecting sensitive local files. It combines an explicit HTTP/SOCKS5 proxy, an isolated `nftables` transparent redirector, `/proc` process attribution, fail-closed domain and URI policies, folder-based AI-era egress templates, modular enable/disable protocol dissectors, in-flight Match & Replace and Find & Block rules, a hot-reloadable DLP scanner, a cross-platform fail-closed File Vault (`fuse3` / loopback NFSv3 / Windows Cloud Filters), a local Web Inspector, and a boundary-isolated `/mcp` server for coding agents.

- **Egress Templates**: [`templates/egress/README.md`](templates/egress/README.md) · **Dissector Folders**: [`dissectors/README.md`](dissectors/README.md) · **License & Notice**: [`LICENSE`](LICENSE) (Apache-2.0) · [`NOTICE`](NOTICE)

> **Educational & Authorized Use Disclaimer**: Glasstap is provided strictly for educational purposes, defensive engineering, local observability, and authorized security testing on systems and networks you own or have explicit written permission to inspect. **Correlens and Glasstap contributors accept no responsibility or liability for misuse, unauthorized traffic interception, or damage caused by this software.**

## Gallery (100% Offline Web Inspector)

<p align="center">
  <img src="docs/screenshots/01-live-traffic.png" alt="Glasstap Live Traffic & Tier-1 LLM Dissector" width="100%" />
</p>

| Egress Policy & AI-Era Templates | Modular L7 Dissectors (`dissectors/`) |
| --- | --- |
| ![Policy & Templates](docs/screenshots/02-policy-templates.png) | ![Modular Dissectors](docs/screenshots/03-dissectors.png) |
| **PCAP Session Recorder & Wireshark (`sharkd`)** | **Non-Blocking AI Decisions Workbench** |
| ![PCAP Recorder](docs/screenshots/04-pcap-recorder.png) | ![AI Decisions](docs/screenshots/05-ai-decisions.png) |
| **File Vault Inspector (`:8090`, Read-Only + Opaque-UID Picker)** | **Elevated Approval Console (`:8091`, Dual-Plane)** |
| ![File Vault Inspector](docs/screenshots/06-file-vault.png) | ![File Vault Approval Console](docs/screenshots/07-vault-approval.png) |

<p align="center">
  <img src="docs/screenshots/08-vault-tainted.png" alt="Live Traffic showing VAULT TAINTED correlation badge" width="100%" />
  <br />
  <em>Live outbound request from an approved File Vault reader flagged <code>VAULT TAINTED</code> on <code>:8090</code>.</em>
</p>

---

## Why Correlens Built Glasstap

Product security and CSMS teams working under ISO/SAE 21434, UNECE R155/R156, EU CRA, and NIS2 rely on accurate inventories of what software components exist and where data goes. On modern developer workstations and AI-assisted build environments, IDEs, SDKs, and coding agents frequently send undocumented telemetry, host profilers, and proprietary encoded payloads even when privacy toggles are off.

Correlens open-sourced Glasstap to give engineering teams ground-truth L7 visibility on the wire before software ships: inspect actual outbound protocols locally, verify vendor claims, sinkhole noisy agent telemetry without triggering retry storms, and prevent secret exfiltration across URI, headers, and bodies.

---

## Prerequisites

Install these before building or running Glasstap from source:

- **Rust toolchain (`rustc` / `cargo`)**: Rust 2024 edition (`1.91+`, tested with `1.100`)
- **C linker (`cc` / `gcc`)**: e.g. `build-essential` on Debian/Ubuntu or Xcode Command Line Tools on macOS
- **Git & curl**: required by the one-line installer
- **Optional Linux runtime tools (by feature)**:
  - `nftables` (`nft`) or `iptables` for transparent interception mode
  - `libnss3-tools` (`certutil`) for Chromium/Firefox NSS trust store import (`gtap ca install`)
  - `tshark` (`sharkd`) for deep PCAP protocol trees
  - `docker` or `podman` for the optional Layer-2 DNS sidecar or cross-arch release script
- **Windows users**: WSL2 (recommended) for full transparent mode and Linux builds

---

## Platform support and local release builds

Linux supports explicit proxy and transparent interception. macOS supports explicit proxy mode; Linux firewall redirection and `/proc` process attribution are not available there.

```bash
# Local archives only: these commands never push or publish a release
bash scripts/package-local.sh linux   # Linux x86_64 and arm64, Debian Bookworm
bash scripts/package-local.sh macos   # macOS arm64 and x86_64; run on a Mac with Xcode tools
```

Archives and SHA-256 checksums are saved under `dist/v<VERSION>/`. Cross-built artifacts must still be tested on their native platform.

## Install

### Option 1: Copy an Agent Setup Prompt (Claude Code, Codex, Cursor, Pi)

Paste this prompt into your coding agent so it can inspect the installer first, provision Glasstap, install the agent skill, and register the local `/mcp` server cleanly without printing secrets:

```text
Install and configure Glasstap from https://github.com/Correlens/glasstap on this machine:
1. Fetch or inspect README.md and install.sh first so every step is transparent.
2. Run install.sh (pass --source if building locally with Cargo, or --aliases --yes for release install).
3. Start the background daemon and verify health: `gtap start -d && gtap doctor`.
4. Install the operational skill from skills/glasstap.md (or http://127.0.0.1:8090/skill.md) into my agent skills directory.
5. Register the local loopback /mcp server using `gtap token mcp` (never echo or log the bearer token in chat output).
```

### Option 2: macOS & Linux (Shell Installer or Homebrew)

```bash
# Shell installer
curl -fsSL https://raw.githubusercontent.com/Correlens/glasstap/main/install.sh | bash

# Homebrew (macOS arm64/x86_64 & Linux)
brew install correlens/tap/glasstap
```

On both Linux and macOS this installs the latest published archive for your architecture and requires its matching SHA-256 file (failing closed on missing/mismatched checksums, and verifying the keyless cosign v3 bundle `SHA256SUMS.sigstore.json` when `cosign` is installed). See [`docs/VERIFY.md`](docs/VERIFY.md) for manual verification commands.

To explicitly build from source, install the prerequisites above and run:

```bash
curl -fsSL https://raw.githubusercontent.com/Correlens/glasstap/main/install.sh | bash -s -- --source
```

For a Linux user service, pass `--systemd --enable` (and add `--vault-service` for the separate root-owned File Vault daemon). Releases are built, signed, and attested automatically by `.github/workflows/release.yml`.

### Option 3: Windows (Native `.exe`, PowerShell)

Downloads the latest `glasstap-<tag>-windows-x86_64.exe` release asset, verifies its SHA-256 checksum, and installs `glasstap.exe` + `gtap.exe` into `%LOCALAPPDATA%\glasstap\bin`:

```powershell
irm https://raw.githubusercontent.com/Correlens/glasstap/main/install.ps1 | iex
```

To install inside WSL2 instead, download `install.ps1` and pass `-Wsl`.

### Option 4: Cargo (`crates.io`) or From Source

```bash
# From crates.io
cargo install glasstap

# Or build from source
git clone https://github.com/Correlens/glasstap.git
cd glasstap
cargo build --release
./target/release/glasstap install --aliases

# Optional: allow passwordless CLI transparent mode on Linux (re-run after binary upgrades)
sudo setcap cap_net_admin+eip ~/.local/bin/glasstap

# Optional: trust local Root CA across OS, Python, Node.js, and browsers
sudo gtap ca install

# Start the background daemon and verify health
gtap start -d
gtap doctor
gtap status
```

### Option 5: Claude Code Plugin

Installs the [`glasstap`](https://github.com/Correlens/claude-plugins) skill, `/glasstap` egress summary command, and `SessionStart` / `Stop` hooks (passes bearer token strictly over stdin via `curl -K -`):

```text
/plugin marketplace add Correlens/claude-plugins
/plugin install glasstap@correlens-plugins
```

---

## Capabilities

- **Instant routing modes (`off`, `proxy`, `transparent`, `portal`)**:
  - `proxy`: explicit HTTP/HTTPS (`:8080`) and SOCKS5 (`:1080`) with `eval "$(gtap env)"` and `gtap run -- <cmd>`.
  - `transparent`: isolated IPv4 `nftables` table (`glasstap`, `iptables` fallback) on `:8443` (`SO_ORIGINAL_DST`) that rejects outbound `UDP:443` (QUIC/HTTP3), resets IPv6 TCP on intercepted ports so browsers fall back to IPv4, strips `Alt-Svc` response headers, and supports `--containers` for bridged Docker/Podman traffic without touching `ufw` or `firewalld`.
  - `portal`: drops transparent redirection and restores DHCP DNS for captive-portal Wi-Fi logins.
- **Native process & container attribution**: Maps peer sockets via `/proc/net/tcp{,6}` and `/proc/<pid>/{comm,cgroup}` (with an active-PID LRU fast-path) to binary name, PID, UID, and container ID.
- **Agnostic, extensible AI-era egress templates (`templates/egress/` + `plugins/templates/egress/`)**: Core vendor-neutral templates for AI coding CLIs and crash/OTLP analytics (`ai-coding-clis`, `ide-crash-analytics`, `all-learned-telemetry`) layered with optional loadable plugins (`gtap templates import <id>`) and custom user templates in `~/.config/glasstap/templates/egress/`. Multi-service evaluation prevents service-order shadowing and gives explicit `sinkhole_domains` precedence over `block_direct_ip` so direct-IP telemetry receives local `200 OK` responses without retry storms.
- **In-flight Match & Act (`rewrites.yaml`)**: Plain, Regex, Hex, and Base64 rules for `replace`, `block` (HTTP `403`), `respond` (custom local HTTP status, headers, and body), and legacy `sinkhole` (`200 OK`) across selectable inputs (`uri` with reconstructed `user:pass@host:port/path?query`, `headers`, `body`, `any`, or comma-separated lists like `uri,body`), while keeping uncompressed SSE/gRPC streaming live via pre-forward chunk inspection when `block`-only rules are active.
- **Hot-reloadable DLP catalog (`dlp_catalog.yaml`)**: Built-in and custom regex secret detectors with validation (minimum length 4, 2 MB DFA bounds, empty-match and benign HTTP sample rejection), deduplication, and automatic quarantine of malformed entries.
- **Folder-per-dissector core + loadable plugins (`dissectors/<id>/` & `plugins/dissectors/<id>/`)**: Vendor-neutral built-in decoders for Protobuf wire, Connect-RPC/gRPC, LLM APIs + SSE, Google Clearcut, OTLP/Sentry, OAuth/JWT, WebSocket (RFC 6455), MQTT v3.1.1/v5.0, and Yamux tunnels (`dissectors/<id>/manifest.json`), plus optional loadable plugins (`plugins/dissectors/`, e.g. `qoder_cosy` and schema-driven `anticells_runner` gRPC) that can be loaded/unloaded at runtime via CLI (`gtap dissectors install <id>`), Web UI, or `/mcp`, alongside optional `sharkd` Tier-2 deep inspection and rootless `.pcap` session recordings.
- **100% offline Web Inspector, non-blocking AI queue & `/mcp` server**: Embedded SPA (`rust-embed`) bound to `127.0.0.1:8090` with a 256-bit bearer token, collapsible icon-rail sidebar (`[`), bounded concurrent background AI Decision worker queue (never blocks live proxy traffic), `/llms.txt` + `/skill.md` discovery, and Streamable HTTP `/mcp` JSON-RPC 2.0 with strict CLI boundary isolation.

---

## Match & Act playground

The Match & Act tab retains existing Replace and Block rules and adds **Respond locally**. Configure HTTP status, headers, and body in the existing editor, or start from captured content. Request-side local responses avoid upstream; response-side actions run after the request reached upstream. Captured bodies can be truncated and decoded previews are not automatically re-encoded. Custom gRPC/WebSocket response generation is not supported.

```bash
cargo build --locked
python3 scripts/match-act-playground.py --browser # isolated live proxy + Chromium/Firefox tests
python3 scripts/match-act-playground.py --serve   # inspector :19090, proxy :19080, upstream :19191
```

See `docs/match-act-testing.md` for curl examples. No external AI credentials or traffic are required by the playground.

## Everyday Workflow

Both `glasstap` and the short `gtap` alias work identically.

```bash
# Lifecycle & service management
gtap start                    # foreground (auto-selects free ports unless --strict-ports)
gtap start -d                 # background daemon
gtap start --service          # start via installed systemd user/system service
gtap logs -f                  # follow daemon or journalctl logs
gtap stop                     # stop daemon or active service (fails open)

# Optional systemd setup
gtap install --aliases --systemd --enable
sudo gtap install --system --polkit --systemd-system --enable

# Routing & Root CA
sudo gtap mode transparent              # host TCP 80/443 via isolated nftables table
sudo gtap mode transparent --containers # also intercept bridged containers
sudo gtap mode portal                   # captive-portal safe-pass
sudo gtap mode off                      # revert to direct routing
sudo gtap ca install                    # OS store + Python/Node env profiles + browser NSS

# AI-era egress templates & optional template plugins (aliases: templates / fixtures)
gtap templates list
gtap templates apply all-learned-telemetry
gtap templates import qoder-ide-telemetry && gtap templates apply qoder-ide-telemetry
gtap templates add --id my-agent --sinkhole-domain otel.example.com --block-path "^/telemetry/.*"

# Modular L7 dissectors & optional loadable plugins
gtap dissectors list
gtap dissectors plugins
gtap dissectors install qoder_cosy
gtap dissectors install anticells_runner
gtap dissectors disable oauth_jwt
gtap dissectors enable oauth_jwt

# Find & Block / Match & Replace
gtap rewrites add --block --name "Block Token" --part "uri,body" --pattern "SECRET_TOKEN_99"
gtap rewrites test --block --pattern "SECRET_TOKEN_99" --sample "https://u:SECRET_TOKEN_99@example.com/"
gtap rewrites hits -n 20

# Optional Layer-2 DNS sinkhole (AdGuard Home default, or --provider pihole)
gtap dns on --provider adguard
gtap dns creds
gtap dns off

# Diagnostics, manifest rollback & clean uninstall
gtap doctor
gtap manifest
sudo gtap rollback
gtap uninstall                # keeps ~/.config/glasstap
gtap uninstall --purge        # removes ~/.config/glasstap too
```

> **Daemon vs. Service Elevation**: `gtap start -d` starts unprivileged in explicit proxy mode. Switching to transparent mode uses `cap_net_admin+eip` if set on the binary, or triggers a desktop Polkit (`pkexec`) / terminal `sudo` prompt. Installing a hardened system service (`sudo gtap install --system --systemd-system --enable`) configures `AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH`, so no prompt is needed at startup or mode switch.

---

## Headless Container Router Mode

Run Glasstap as a standalone single-binary transparent router inside an isolated container network namespace (no Web UI, no host firewall mutation, no Python runtime):

```bash
glasstap router \
  --listen-transparent 0.0.0.0:8080 \
  --ca-dir /router/ca \
  --flows-jsonl /captures/flows.jsonl \
  --ignore-hosts "challenges.cloudflare.com,.example.com" \
  --upstream-client-cert "runner.example.com=/var/lib/runner/client.crt.pem:/var/lib/runner/client.key.pem" \
  --tls-fail-threshold 3 \
  --dns-listen 0.0.0.0:53
```

- `--ca-dir`: writes `ca.crt` and `mitmproxy-ca-cert.pem` (`0644`) plus `ca.key` (`0600`).
- `--flows-jsonl`: appends structured JSONL flow records (`f64` epoch `ts`, `attribution_source: "router"`, 2048-byte UTF-8 body cap, wire byte counts preserved across TCP `RST`).
- `--ignore-hosts`: exact or `.suffix` SNI passthrough list; `--tls-fail-threshold` auto-bypasses pinned origins after repeated handshake failures.
- `--upstream-client-cert HOST=CERT_PEM:KEY_PEM`: present a per-host client certificate (PEM chain + PKCS#8/PKCS#1/SEC1 key) on the upstream TLS leg, enabling L7/gRPC inspection of mTLS connections. Repeat for multiple hosts; env `GLASSTAP_UPSTREAM_CLIENT_CERTS` accepts `;`-separated specs. Also available as `upstream_client_certs` entries in `config.yaml`. Connectors are cached and reloaded when certificate or key metadata changes. Missing files fall back to normal TLS during initial enrolment; malformed existing identities reject the connection. Keep key files mode `0600`; decrypted mTLS flow bodies will appear in captures/flows.
- `--dns-listen`: optional in-binary UDP/TCP `:53` synthetic responder for isolated networks.

---

## Model Context Protocol (MCP) Server & Discovery

Glasstap serves a Bearer-authenticated Streamable HTTP MCP endpoint at `POST /mcp` alongside plain-text discovery routes (`/llms.txt`, `/llms-full.txt`, `/skill.md`, `/.well-known/skill.md`):

```bash
# Print ready-to-paste .mcp.json configuration snippet
gtap token mcp

# Print only the raw bearer token for scripts
gtap token show --raw
```

Agents connected over `/mcp` operate strictly inside the L7 inspection and rule plane (`query_flows`, `get_flow_detail`, `create_find_and_block_rule`, `apply_telemetry_fixture`, `manage_egress_templates`, `list_dissectors`, `toggle_dissector`, `manage_dlp_catalog`, `replay_flow`, `pcap_*`). Host firewall, Root CA trust store, systemd service, and token rotation operations remain restricted to the local CLI.

---

## Storage Layout (XDG-Aligned)

- **Durable config & credentials (`~/.config/glasstap/`, override `GLASSTAP_CONFIG_DIR`)**: `config.yaml`, `egress.yaml`, `rewrites.yaml`, `dlp_catalog.yaml`, `dissector_rules.json`, `fingerprints.json`, `semantic_rules.yaml`, `templates/egress/*.yaml`, `dissectors/<id>/manifest.json`, `manifest.json`, and `creds/` (`0700`, holding `ui.token` and `ca/ca.{crt,key}`).
- **Ephemeral cache (`~/.cache/glasstap/`, override `GLASSTAP_CACHE_DIR`)**: `captures/`, `logs/`, `archived-flows/`, `backups/`, `scratch/`, `dns/`, `daemon.pid`.

## Fail-Closed File Vault (`glasstap vault` / `gtap vault`)

Glasstap includes a zero-C, zero-kext **Read + Write + Delete + Rename File Vault** using a **dual-plane privilege architecture** so local coding agents running as `$USER` cannot self-approve file access using Glasstap's `:8090` MCP/UI token:

- **Plane 1 (`http://127.0.0.1:8090`, `$USER`):** Keeps `ui.token` for L7 network inspection and MCP tools, and adds a **File Vault** tab showing protected files/folders, protection modes, active leases/rules, live audit trail, `VAULT TAINTED` outbound flow correlation, and a RAM-only **opaque-UID (`node_<uuid>`) picker** that invokes OS root/admin elevation (`pkexec` / macOS `osascript` / Windows UAC) without passing raw paths over HTTP.
- **Plane 2 (`http://127.0.0.1:8091`, elevated `_vault-daemon`):** Owns `0700` / `SYSTEM`-ACL backing stores, root-only `admin.sock` (`SO_PEERCRED` `uid == 0`) / Windows `SYSTEM` Named Pipe, read-only `observe.sock`, and closure-memory-only approval sessions minted exclusively via `gtap vault panel` (`#vault_token=<60s-one-time>`).
- **Zero-dependency VFS backends:**
  - **Linux:** Pure-Rust `fuse3` directly over `/dev/fuse` (`mount(2)` — zero `libfuse3`, zero `fusermount3`, zero `/etc/fuse.conf` edits).
  - **macOS:** Pure-Rust loopback NFSv3 (`nfs3_server`) enforcing `resvport` (`peer_port < 1024`) on a single loopback listener (zero macFUSE kext).
  - **Windows 10/11 (native `glasstap.exe`):** Built-in `cldapi.dll` / `cldflt.sys` Cloud Filter minifilter with 0-byte dehydrated placeholders and kernel `CF_PROCESS_INFO` attribution (zero WinFsp/Dokan drivers).
- **Folders, single files & external USB drives:** Protects both recursive folders (`gtap vault protect ./secrets`) and single files (`gtap vault protect ./project/.env`), refuses OS roots and whole-disk mountpoint roots, and automatically uses **64 KiB chunked `ChaCha20-Poly1305` on-volume encryption** (with root/SYSTEM-only 256-bit key) for `FAT32`/`exFAT` USB drives or separate volumes.
- **Headless & container modes:** Run `gtap vault watch` for interactive live terminal approvals with zero browser/desktop required. In containers with `NOPASSWD` sudo (such as devcontainers), prefer **Host/Sidecar Vault mode** (or `--confirm-pin`), and never open `:8091` inside an agent-controlled CDP/Playwright browser profile.

```bash
# Protect a folder or single file, start daemon, and open approval UI (or headless watch)
gtap vault protect ./secrets --mode rw
gtap vault protect ./project/.env --mode ro
gtap vault start -d
gtap vault panel --open     # desktop browser (:8091, closure-memory token)
gtap vault watch            # headless SSH / terminal approval loop

# Restore plaintext files cleanly (uninstall refuses if vaults are active unless --unprotect-vaults)
gtap vault unprotect ./secrets
```

| Command | Purpose |
|---|---|
| `gtap vault protect <path> [--mode rw\|ro] [--hide-names] [--encrypted]` | Protect a folder or single file (breaks external hardlinks) |
| `gtap vault unprotect <id\|path>` | Verify integrity and restore plaintext files |
| `gtap vault start [-d]` / `stop` / `status` | Manage elevated `_vault-daemon` (`:8091`, fail-closed on stop/crash) |
| `gtap vault panel [--open]` | Mint a 60s single-use `#vault_token` URL for the `:8091` Approval Console |
| `gtap vault watch` | Headless interactive terminal approval loop (no browser/desktop needed) |
| `gtap vault list` / `decide <id> allow\|deny [--lease 5m] [--remember]` | Inspect and decide pending file access requests from CLI |
| `gtap vault rules` / `unrule <id>` / `audit` | Manage SHA-256 + interpreter-guarded rules and inspect `audit.jsonl` |
| `gtap vault service install\|uninstall` | Manage `systemd` (Linux) or `launchd` (macOS) vault daemon services |
