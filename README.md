<p align="center">
  <img src="assets/logo.svg" alt="Glassgate" width="72" height="72" />
</p>

<h1 align="center">Glassgate</h1>

<p align="center">
  <strong>A standalone Rust L7 egress inspector, policy guard, and match-replace proxy by <a href="https://correlens.com">Correlens</a>.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-0f6b3f.svg" /></a>
  <a href="https://github.com/Correlens/glassgate/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/badge/CI-Rust%20%2B%20Hygiene-15171c.svg" /></a>
  <a href="SECURITY.md"><img alt="Exposure: 127.0.0.1 only" src="https://img.shields.io/badge/exposure-127.0.0.1%20only-15171c.svg" /></a>
</p>

Glassgate is a single native Rust binary (`glassgate`, short alias `ggate`) for inspecting, gating, rewriting, and recording outbound network traffic on Linux hosts and container sandboxes. It combines an explicit HTTP/SOCKS5 proxy, an isolated `nftables` transparent redirector, `/proc` process attribution, fail-closed domain and URI policies, folder-based AI-era egress templates, modular enable/disable protocol dissectors, in-flight Match & Replace and Find & Block rules, a hot-reloadable DLP scanner, a local Web Inspector, and a boundary-isolated `/mcp` server for coding agents.

- **Interactive Web Demo & Docs**: [correlens.github.io/glassgate](https://correlens.github.io/glassgate/)
- **Built by Correlens**: [correlens.com](https://correlens.com) (Product cyber security & CSMS platform for software-defined vehicles, ITS, drones, e-mobility, and fleets)
- **Threat Model & Security**: [`SECURITY.md`](SECURITY.md)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)
- **Agent Runbook**: [`skills/glassgate.md`](skills/glassgate.md)
- **Egress Templates**: [`templates/egress/README.md`](templates/egress/README.md)
- **Dissector Folders**: [`dissectors/README.md`](dissectors/README.md)
- **Contributing**: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **License & Notice**: [`LICENSE`](LICENSE) (Apache-2.0) · [`NOTICE`](NOTICE)

> **Educational & Authorized Use Disclaimer**: Glassgate is provided strictly for educational purposes, defensive engineering, local observability, and authorized security testing on systems and networks you own or have explicit written permission to inspect. **Correlens and Glassgate contributors accept no responsibility or liability for misuse, unauthorized traffic interception, or damage caused by this software.**

---

## Look & Feel (100% Offline Web Inspector)

<p align="center">
  <img src="docs/screenshots/01-live-traffic.png" alt="Glassgate Live Traffic & Tier-1 LLM Dissector" width="100%" />
  <br />
  <em>Live L7 traffic stream with ALLOWED / SINKHOLED / BLOCKED verdicts, process attribution, and inline Tier-1 LLM API dissection.</em>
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

## Why Correlens Built Glassgate

Product security and CSMS teams working under ISO/SAE 21434, UNECE R155/R156, EU CRA, and NIS2 rely on accurate inventories of what software components exist and where data goes. On modern developer workstations and AI-assisted build environments, IDEs, SDKs, and coding agents frequently send undocumented telemetry, host profilers, and proprietary encoded payloads even when privacy toggles are off.

Correlens open-sourced Glassgate to give engineering teams ground-truth L7 visibility on the wire before software ships: inspect actual outbound protocols locally, verify vendor claims, sinkhole noisy agent telemetry without triggering retry storms, and prevent secret exfiltration across URI, headers, and bodies.

---

## Prerequisites

Install these before building or running Glassgate from source:

- **Rust toolchain (`rustc` / `cargo`)**: Rust 2024 edition (`1.91+`, tested with `1.100`)
- **C linker (`cc` / `gcc`)**: e.g. `build-essential` on Debian/Ubuntu or Xcode Command Line Tools on macOS
- **Git & curl**: required by the one-line installer
- **Optional Linux runtime tools (by feature)**:
  - `nftables` (`nft`) or `iptables` for transparent interception mode
  - `libnss3-tools` (`certutil`) for Chromium/Firefox NSS trust store import (`ggate ca install`)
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

Paste this prompt into your coding agent so it can inspect the installer first, provision Glassgate, install the agent skill, and register the local `/mcp` server cleanly without printing secrets:

```text
Install and configure Glassgate from https://github.com/Correlens/glassgate on this machine:
1. Fetch or inspect README.md and install.sh first so every step is transparent.
2. Run install.sh (pass --source if building locally with Cargo, or --aliases --yes for release install).
3. Start the background daemon and verify health: `ggate start -d && ggate doctor`.
4. Install the operational skill from skills/glassgate.md (or http://127.0.0.1:8090/skill.md) into my agent skills directory.
5. Register the local loopback /mcp server using `ggate token mcp` (never echo or log the bearer token in chat output).
```

### Option 2: macOS & Linux

```bash
curl -fsSL https://raw.githubusercontent.com/Correlens/glassgate/main/install.sh | bash
```

On macOS this installs the latest published archive for Apple silicon or Intel and requires
its matching SHA-256 file. A normal install needs neither Git, Rust/Cargo, nor Xcode
Command Line Tools. If a macOS archive or checksum is missing or fails verification,
the installer stops; it does not switch to a source build. Linux keeps its existing install behavior.

To explicitly build from source, install the prerequisites above and run:

```bash
curl -fsSL https://raw.githubusercontent.com/Correlens/glassgate/main/install.sh | bash -s -- --source
```

The **Build macOS release assets** workflow produces separate ARM64 and x86_64 archives
with checksums. Run it at the intended release ref, then attach both archive/checksum pairs
to that release before advertising a default macOS binary install. The workflow does not
publish anything. For a Linux user service, pass `--systemd --enable` explicitly.

### Option 3: Windows (PowerShell + WSL2)

```powershell
irm https://raw.githubusercontent.com/Correlens/glassgate/main/install.ps1 | iex
```

### Option 4: From Source

```bash
git clone https://github.com/Correlens/glassgate.git
cd glassgate
cargo build --release
./target/release/glassgate install --aliases

# Optional: allow passwordless CLI transparent mode on Linux (re-run after binary upgrades)
sudo setcap cap_net_admin+eip ~/.local/bin/glassgate

# Optional: trust local Root CA across OS, Python, Node.js, and browsers
sudo ggate ca install

# Start the background daemon and verify health
ggate start -d
ggate doctor
ggate status
```

---

## Capabilities

- **Instant routing modes (`off`, `proxy`, `transparent`, `portal`)**:
  - `proxy`: explicit HTTP/HTTPS (`:8080`) and SOCKS5 (`:1080`) with `eval "$(ggate env)"` and `ggate run -- <cmd>`.
  - `transparent`: isolated IPv4 `nftables` table (`glassgate`, `iptables` fallback) on `:8443` (`SO_ORIGINAL_DST`) that rejects outbound `UDP:443` (QUIC/HTTP3), resets IPv6 TCP on intercepted ports so browsers fall back to IPv4, strips `Alt-Svc` response headers, and supports `--containers` for bridged Docker/Podman traffic without touching `ufw` or `firewalld`.
  - `portal`: drops transparent redirection and restores DHCP DNS for captive-portal Wi-Fi logins.
- **Native process & container attribution**: Maps peer sockets via `/proc/net/tcp{,6}` and `/proc/<pid>/{comm,cgroup}` (with an active-PID LRU fast-path) to binary name, PID, UID, and container ID.
- **Agnostic, extensible AI-era egress templates (`templates/egress/` + `plugins/templates/egress/`)**: Core vendor-neutral templates for AI coding CLIs and crash/OTLP analytics (`ai-coding-clis`, `ide-crash-analytics`, `all-learned-telemetry`) layered with optional loadable plugins (`ggate templates import <id>`) and custom user templates in `~/.config/glassgate/templates/egress/`. Multi-service evaluation prevents service-order shadowing and gives explicit `sinkhole_domains` precedence over `block_direct_ip` so direct-IP telemetry receives local `200 OK` responses without retry storms.
- **In-flight Match & Act (`rewrites.yaml`)**: Plain, Regex, Hex, and Base64 rules for `replace`, `block` (HTTP `403`), `respond` (custom local HTTP status, headers, and body), and legacy `sinkhole` (`200 OK`) across selectable inputs (`uri` with reconstructed `user:pass@host:port/path?query`, `headers`, `body`, `any`, or comma-separated lists like `uri,body`), while keeping uncompressed SSE/gRPC streaming live via pre-forward chunk inspection when `block`-only rules are active.
- **Hot-reloadable DLP catalog (`dlp_catalog.yaml`)**: Built-in and custom regex secret detectors with validation (minimum length 4, 2 MB DFA bounds, empty-match and benign HTTP sample rejection), deduplication, and automatic quarantine of malformed entries.
- **Folder-per-dissector core + loadable plugins (`dissectors/<id>/` & `plugins/dissectors/<id>/`)**: Vendor-neutral built-in decoders for Protobuf wire, Connect-RPC/gRPC, LLM APIs + SSE, Google Clearcut, OTLP/Sentry, OAuth/JWT, WebSocket (RFC 6455), MQTT v3.1.1/v5.0, and Yamux tunnels (`dissectors/<id>/manifest.json`), plus optional loadable plugins (`plugins/dissectors/`, e.g. `qoder_cosy` and schema-driven `anticells_runner` gRPC) that can be loaded/unloaded at runtime via CLI (`ggate dissectors install <id>`), Web UI, or `/mcp`, alongside optional `sharkd` Tier-2 deep inspection and rootless `.pcap` session recordings.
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

Both `glassgate` and the short `ggate` alias work identically.

```bash
# Lifecycle & service management
ggate start                    # foreground (auto-selects free ports unless --strict-ports)
ggate start -d                 # background daemon
ggate start --service          # start via installed systemd user/system service
ggate logs -f                  # follow daemon or journalctl logs
ggate stop                     # stop daemon or active service (fails open)

# Optional systemd setup
ggate install --aliases --systemd --enable
sudo ggate install --system --polkit --systemd-system --enable

# Routing & Root CA
sudo ggate mode transparent              # host TCP 80/443 via isolated nftables table
sudo ggate mode transparent --containers # also intercept bridged containers
sudo ggate mode portal                   # captive-portal safe-pass
sudo ggate mode off                      # revert to direct routing
sudo ggate ca install                    # OS store + Python/Node env profiles + browser NSS

# AI-era egress templates & optional template plugins (aliases: templates / fixtures)
ggate templates list
ggate templates apply all-learned-telemetry
ggate templates import qoder-ide-telemetry && ggate templates apply qoder-ide-telemetry
ggate templates add --id my-agent --sinkhole-domain otel.example.com --block-path "^/telemetry/.*"

# Modular L7 dissectors & optional loadable plugins
ggate dissectors list
ggate dissectors plugins
ggate dissectors install qoder_cosy
ggate dissectors install anticells_runner
ggate dissectors disable oauth_jwt
ggate dissectors enable oauth_jwt

# Find & Block / Match & Replace
ggate rewrites add --block --name "Block Token" --part "uri,body" --pattern "SECRET_TOKEN_99"
ggate rewrites test --block --pattern "SECRET_TOKEN_99" --sample "https://u:SECRET_TOKEN_99@example.com/"
ggate rewrites hits -n 20

# Optional Layer-2 DNS sinkhole (AdGuard Home default, or --provider pihole)
ggate dns on --provider adguard
ggate dns creds
ggate dns off

# Diagnostics, manifest rollback & clean uninstall
ggate doctor
ggate manifest
sudo ggate rollback
ggate uninstall                # keeps ~/.config/glassgate
ggate uninstall --purge        # removes ~/.config/glassgate too
```

> **Daemon vs. Service Elevation**: `ggate start -d` starts unprivileged in explicit proxy mode. Switching to transparent mode uses `cap_net_admin+eip` if set on the binary, or triggers a desktop Polkit (`pkexec`) / terminal `sudo` prompt. Installing a hardened system service (`sudo ggate install --system --systemd-system --enable`) configures `AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH`, so no prompt is needed at startup or mode switch.

---

## Headless Container Router Mode

Run Glassgate as a standalone single-binary transparent router inside an isolated container network namespace (no Web UI, no host firewall mutation, no Python runtime):

```bash
glassgate router \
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
- `--upstream-client-cert HOST=CERT_PEM:KEY_PEM`: present a per-host client certificate (PEM chain + PKCS#8/PKCS#1/SEC1 key) on the upstream TLS leg, enabling L7/gRPC inspection of mTLS connections. Repeat for multiple hosts; env `GLASSGATE_UPSTREAM_CLIENT_CERTS` accepts `;`-separated specs. Also available as `upstream_client_certs` entries in `config.yaml`. Connectors are cached and reloaded when certificate or key metadata changes. Missing files fall back to normal TLS during initial enrolment; malformed existing identities reject the connection. Keep key files mode `0600`; decrypted mTLS flow bodies will appear in captures/flows.
- `--dns-listen`: optional in-binary UDP/TCP `:53` synthetic responder for isolated networks.

---

## Model Context Protocol (MCP) Server & Discovery

Glassgate serves a Bearer-authenticated Streamable HTTP MCP endpoint at `POST /mcp` alongside plain-text discovery routes (`/llms.txt`, `/llms-full.txt`, `/skill.md`, `/.well-known/skill.md`):

```bash
# Print ready-to-paste .mcp.json configuration snippet
ggate token mcp

# Print only the raw bearer token for scripts
ggate token show --raw
```

Agents connected over `/mcp` operate strictly inside the L7 inspection and rule plane (`query_flows`, `get_flow_detail`, `create_find_and_block_rule`, `apply_telemetry_fixture`, `manage_egress_templates`, `list_dissectors`, `toggle_dissector`, `manage_dlp_catalog`, `replay_flow`, `pcap_*`). Host firewall, Root CA trust store, systemd service, and token rotation operations remain restricted to the local CLI.

---

## Storage Layout (XDG-Aligned)

- **Durable config & credentials (`~/.config/glassgate/`, override `GLASSGATE_CONFIG_DIR`)**: `config.yaml`, `egress.yaml`, `rewrites.yaml`, `dlp_catalog.yaml`, `dissector_rules.json`, `fingerprints.json`, `semantic_rules.yaml`, `templates/egress/*.yaml`, `dissectors/<id>/manifest.json`, `manifest.json`, and `creds/` (`0700`, holding `ui.token` and `ca/ca.{crt,key}`).
- **Ephemeral cache (`~/.cache/glassgate/`, override `GLASSGATE_CACHE_DIR`)**: `captures/`, `logs/`, `archived-flows/`, `backups/`, `scratch/`, `dns/`, `daemon.pid`.

## Fail-Closed File Vault (`glassgate vault` / `ggate vault`)

Glassgate includes a zero-C, zero-kext **Read + Write + Delete + Rename File Vault** using a **dual-plane privilege architecture** so local coding agents running as `$USER` cannot self-approve file access using Glassgate's `:8090` MCP/UI token:

- **Plane 1 (`http://127.0.0.1:8090`, `$USER`):** Keeps `ui.token` for L7 network inspection and MCP tools, and adds a **File Vault** tab showing protected files/folders, protection modes, active leases/rules, live audit trail, `VAULT TAINTED` outbound flow correlation, and a RAM-only **opaque-UID (`node_<uuid>`) picker** that invokes OS root/admin elevation (`pkexec` / macOS `osascript` / Windows UAC) without passing raw paths over HTTP.
- **Plane 2 (`http://127.0.0.1:8091`, elevated `_vault-daemon`):** Owns `0700` / `SYSTEM`-ACL backing stores, root-only `admin.sock` (`SO_PEERCRED` `uid == 0`) / Windows `SYSTEM` Named Pipe, read-only `observe.sock`, and closure-memory-only approval sessions minted exclusively via `ggate vault panel` (`#vault_token=<60s-one-time>`).
- **Zero-dependency VFS backends:**
  - **Linux:** Pure-Rust `fuse3` directly over `/dev/fuse` (`mount(2)` — zero `libfuse3`, zero `fusermount3`, zero `/etc/fuse.conf` edits).
  - **macOS:** Pure-Rust loopback NFSv3 (`nfs3_server`) enforcing `resvport` (`peer_port < 1024`) on a single loopback listener (zero macFUSE kext).
  - **Windows 10/11 (native `glassgate.exe`):** Built-in `cldapi.dll` / `cldflt.sys` Cloud Filter minifilter with 0-byte dehydrated placeholders and kernel `CF_PROCESS_INFO` attribution (zero WinFsp/Dokan drivers).
- **Folders, single files & external USB drives:** Protects both recursive folders (`ggate vault protect ./secrets`) and single files (`ggate vault protect ./project/.env`), refuses OS roots and whole-disk mountpoint roots, and automatically uses **64 KiB chunked `ChaCha20-Poly1305` on-volume encryption** (with root/SYSTEM-only 256-bit key) for `FAT32`/`exFAT` USB drives or separate volumes.
- **Headless & container modes:** Run `ggate vault watch` for interactive live terminal approvals with zero browser/desktop required. In containers with `NOPASSWD` sudo (such as devcontainers), prefer **Host/Sidecar Vault mode** (or `--confirm-pin`), and never open `:8091` inside an agent-controlled CDP/Playwright browser profile.

```bash
# Protect a folder or single file, start daemon, and open approval UI (or headless watch)
ggate vault protect ./secrets --mode rw
ggate vault protect ./project/.env --mode ro
ggate vault start -d
ggate vault panel --open     # desktop browser (:8091, closure-memory token)
ggate vault watch            # headless SSH / terminal approval loop

# Restore plaintext files cleanly (uninstall refuses if vaults are active unless --unprotect-vaults)
ggate vault unprotect ./secrets
```

| Command | Purpose |
|---|---|
| `ggate vault protect <path> [--mode rw\|ro] [--hide-names] [--encrypted]` | Protect a folder or single file (breaks external hardlinks) |
| `ggate vault unprotect <id\|path>` | Verify integrity and restore plaintext files |
| `ggate vault start [-d]` / `stop` / `status` | Manage elevated `_vault-daemon` (`:8091`, fail-closed on stop/crash) |
| `ggate vault panel [--open]` | Mint a 60s single-use `#vault_token` URL for the `:8091` Approval Console |
| `ggate vault watch` | Headless interactive terminal approval loop (no browser/desktop needed) |
| `ggate vault list` / `decide <id> allow\|deny [--lease 5m] [--remember]` | Inspect and decide pending file access requests from CLI |
| `ggate vault rules` / `unrule <id>` / `audit` | Manage SHA-256 + interpreter-guarded rules and inspect `audit.jsonl` |
| `ggate vault service install\|uninstall` | Manage `systemd` (Linux) or `launchd` (macOS) vault daemon services |
