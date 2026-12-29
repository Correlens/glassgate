---
name: glassgate
description: Operational runbook for AI coding agents to operate, inspect, diagnose, and safely manage Glassgate (`ggate` / `glassgate`) via CLI, local REST API, and `/mcp`.
---

# Glassgate: Agent Skill & Diagnostic Runbook

Use this runbook when driving, debugging, or verifying `glassgate` (short alias `ggate`).
Always pass `--no-banner` (and `--json` where supported) for machine-readable output.

## 1. First-Step Triage (Always Run First)

```bash
ggate --no-banner status
ggate --no-banner doctor --json
ggate --no-banner logs -n 80
```

Inspect `doctor --json` before mutating anything:
- `runtime.elevation_strategy`: `direct_root`, `direct_capabilities`, `pkexec_desktop`, `container_direct`, `container_proxy_only`, or `headless_manual_sudo`.
- `checks`: look for any `status == "fail"` or `"warn"` and follow its `remediation` field.
- `what_was_done`: lists every host file/unit/CA/firewall rule tracked in `~/.config/glassgate/manifest.json` and flags external drift.

## 2. Lifecycle, Container Flags & Single-Instance Rules

| Intent | Command |
|---|---|
| Run inline (foreground) | `ggate start` |
| Run detached background daemon | `ggate start -d` (or `--daemon`) |
| Container transparent mode | `ggate start -d --ui-bind 0.0.0.0 --ui-port 8090 --transparent` |
| Headless container router mode | `glassgate router --listen-transparent 0.0.0.0:8080 --ca-dir /router/ca --flows-jsonl /captures/flows.jsonl` |
| Start via installed systemd unit | `ggate start --service` or `ggate service start` |
| Check service installed / enabled / active | `ggate --no-banner status` or `ggate service status` |
| Enable auto-start on login/boot | `ggate service enable` (add `--system` + `sudo` for system unit) |
| Stop daemon or service | `ggate stop` |
| Tail live logs (auto-selects journalctl vs `daemon.log`) | `ggate logs -f` (alias: `ggate log -f`) |
| Tail violation or rewrite hit logs | `ggate logs --source violations` / `--source rewrites` |
| Layer-2 DNS sinkhole (rootless `:5353`) | `ggate dns on --provider adguard` (or `pihole`), `ggate dns creds`, `ggate dns off` |

- **Conflict Guard & Auto-Port Selection**: `start` refuses duplicate Glassgate instances (active `daemon.pid` or `systemd` unit). If an unrelated host process occupies `:8090`/`:8080`/`:1080`/`:8443`, Glassgate automatically picks the next free port (pass `--strict-ports` to fail fast instead) and syncs live ports into `daemon.pid`, `manifest.json` (`runtime_ports`), `ggate env`, `ggate run`, `ggate token`, and transparent firewall rules.
- **Isolated Testing**: separate state completely via `--config-dir /tmp/test-cfg --cache-dir /tmp/test-cache --ui-port 18090 --http-port 18080 --socks-port 0 --transparent-port 0`.
- **Headless Router Diagnostics**: pass `--ignore-hosts <CSV>` for exact/suffix SNI TLS passthrough, `--tls-fail-threshold <N>` for auto-bypass on pinned hosts, `--dns-listen 0.0.0.0:53` for synthetic DNS, and inspect JSONL flow records at `--flows-jsonl <PATH>` (`attribution_source: "router"`).

## 3. Common Failure Diagnosis

1. **`Permission denied (os error 13)` reading `creds/ca/ca.key` or `creds/ui.token`**
   - Cause: an older privileged run created files owned by `root` inside `~/.config/glassgate`.
   - Fix: `sudo chown -R "$USER:$USER" ~/.config/glassgate ~/.cache/glassgate` (re-check with `ggate doctor`).
2. **Port already in use on `:8090` or `:8080`**
   - Unrelated host listeners trigger automatic adjacent-port fallback by default (check actual bound ports via `ggate --no-banner status` or `ggate --no-banner manifest --json`).
   - If `--strict-ports` fails or a duplicate Glassgate is running, check `ggate status` and `ss -tlnp 'sport = :8090 or sport = :8080'`, then stop the conflicting instance (`ggate stop`).
3. **Transparent mode, QUIC/IPv6 bypass prevention & `CAP_NET_ADMIN`**
   - Host transparent mode uses netfilter socket marking (`socket_mark: 0x1337`, `meta mark 0x1337 return`) instead of UID matching so apps running under the same desktop UID as Glassgate are still intercepted without self-redirect loops.
   - To prevent modern browsers from bypassing IPv4 TCP interception via HTTP/3 or Happy Eyeballs, transparent mode rejects outbound `UDP:443` (QUIC) in `nftables`/`iptables`, scopes transparent `REDIRECT` to IPv4 while resetting IPv6 TCP on intercepted ports (`reject with tcp reset`), and strips `Alt-Svc` response headers in the proxy.
   - Setting `SO_MARK` on outbound sockets and propagating ambient `CAP_NET_ADMIN` across `execve` to `nft`/`iptables` requires `cap_net_admin+eip` on the binary (`sudo setcap cap_net_admin+eip ~/.local/bin/glassgate`).
   - **Daemon vs. Service Elevation**:
     - Replacing/upgrading the ELF binary clears Linux file capability xattrs. When launched interactively via `ggate start` or `ggate start -d` on a desktop session, `probe_and_ensure_cap_net_admin` triggers a Polkit (`pkexec`) password prompt to set `cap_net_admin+eip` and re-execs (pass `GLASSGATE_NO_CAP_PROBE=1` in non-interactive shells/agents to skip the prompt).
     - **Service mode**: `sudo ggate install --system --systemd-system --enable` installs a hardened unit with `AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH`, so no Polkit/sudo prompt is needed at startup or mode switch. User-level `--systemd` units run headless without Polkit prompts and require `sudo setcap cap_net_admin+eip ~/.local/bin/glassgate` once after install/upgrade.
   - Container: requires `--cap-add=NET_ADMIN`; otherwise use explicit proxy mode (`eval "$(ggate env)"` or `ggate run -- <cmd>`).
4. **TLS verification errors for clients & browsers**
   - Single command: `ggate run -- <cmd>` (auto-injects `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`).
   - System + all browsers: `ggate ca install` (installs into OS store AND every Chromium/Brave/Chrome shared/Snap/Flatpak `~/.pki/nssdb` + Firefox/LibreWolf/Zen profile via `certutil`, tracking `system_ca` + `browser_ca` in `manifest.json`; check status via `ggate ca status`, revert via `ggate ca uninstall`).
   - Missing `certutil`: `ggate doctor` and `ggate install` warn with the distro install command (`sudo apt install -y libnss3-tools`), or pass `--provision-tools` (`ggate ca install --provision-tools`).
5. **Wi-Fi captive portal or host DNS stuck after DNS sidecar stop**
   - Run `ggate dns off` or `ggate mode portal`.
   - Glassgate reverts `systemd-resolved` and automatically nudges NetworkManager (`nmcli device reapply <iface>` / live DHCP fallback) without toggling Wi-Fi or restarting Docker/Podman.
   - Pi-hole generates a fresh 24-char random password per start in `~/.config/glassgate/creds/dns-pihole.pass` (`0600`); view via `ggate dns creds` (cleared automatically on stop).
6. **`508 Loop Detected` when hitting a proxy port directly**
   - You connected to the HTTP proxy listener port (`:8080`) instead of the Web UI port (`:8090`). Glassgate refuses self-proxy recursion with `508 Loop Detected` and prints the active Web UI URL. Check active ports via `ggate --no-banner status`.
7. **Browser requests bypassing Find & Block / Match & Replace rules**
   - Check `ggate --no-banner status`: if `active_mode` is `proxy` instead of `transparent`, unconfigured browsers route directly to the internet. Enable transparent mode (`ggate mode transparent` or Control Center -> Transparent) so IPv4 TCP interception + `UDP:443`/IPv6 reset + `Alt-Svc` stripping are active.

## 4. Authenticated Local REST API Recipes

Read the `0600` bearer token without printing it into logs or transcripts:

```bash
TOK=$(ggate --no-banner token show --raw)
API=http://127.0.0.1:8090

curl -fsS -H "Authorization: Bearer $TOK" "$API/api/control/status"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/doctor"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/logs?source=daemon&lines=50"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/flows?limit=50&verdict=BLOCKED"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/pcap/record/status"
```

Always validate/test before saving:
- Policy: `POST /api/policy/test` -> `POST /api/policy/validate` -> `POST /api/policy/preview` -> `PUT /api/policy` (use `service: "global"` for top-level global `blocked_domains` / `blocked_paths` / `sinkhole_domains` / `sinkhole_paths` / `allowed_domains` across all processes; use `action: "sinkhole"` or `"sinkhole_path"` to return a synthetic `200 OK` without forwarding upstream; an empty `allowed_domains: []` on a service acts as blocklist-only)
- Rewrites / Block / Sinkhole Rules: `POST /api/rewrites/test` -> `POST /api/rewrites` (or `PUT /api/rewrites/bulk`; `action` supports `"replace"`, `"block"` for HTTP 403, or `"sinkhole"` for synthetic HTTP 200 OK)
- AI Config & Flows: `PUT /api/ai/config` (`timeout_secs` 5-600s, `max_tool_steps` where `0` = unlimited, `default_model`) and `GET /api/flows?q=...` (searches both in-memory ring and archived flows on disk when filtered)
- PCAP Session Recorder: `POST /api/pcap/record/start` (`{"label":"check"}`) -> `POST /api/pcap/record/stop` (saved under `captures/recordings/<hostname>_<timestamp>.pcap`)
- DNS Credentials (Pi-hole): `GET /api/control/dns/creds` (never echo password into logs/chat)

## 5. Find & Block and Match & Replace Rules (CLI & API)

Glassgate unifies in-flight **Find & Replace** (`action: "replace"`), **Find & Block** (`action: "block"`), and **Sinkhole** (`action: "sinkhole"`) in `rewrites.yaml`. All `ggate rewrites` (alias `ggate rule` / `ggate rules`) CLI commands atomically persist to `rewrites.yaml` and **live-reload the running daemon automatically**.

### Selectable Inputs (`--part` / `part`)
- `any` (default for `--block`): scans **URI + Headers + Body**
- `uri`: scans the full canonical URI (`scheme://user:pass@host:port/path?query`), automatically reconstructing `user:pass@` even when HTTP clients move Basic Auth credentials into the `Authorization` header
- `headers`: scans HTTP request and/or response headers
- `body`: scans decompressed HTTP request and/or response bodies (`gzip`, `brotli`, `zstd`, and 5-byte framed Connect-RPC / gRPC payloads)
- Comma-separated combinations: `uri,body`, `uri,headers`, `headers,body`

### CLI Commands (`ggate rewrites` / `ggate rule`)

```bash
# 1. Add an active Find & Block rule across ALL inputs (URI + headers + body, request + response)
ggate --no-banner rewrites add --block --name "Block Token" --pattern "SECRET_TOKEN_9912"

# 2. Add a Find & Block rule targeting specific selectable inputs (e.g. URI and Request Body only)
ggate --no-banner rewrites add --block \
  --name "Block URI+Body" \
  --direction request \
  --part "uri,body" \
  --match-type regex \
  --pattern "TOKEN_[A-Z0-9]{8}"

# 3. Add an in-flight Find & Replace rule
ggate --no-banner rewrites add \
  --name "Swap Header" \
  --action replace \
  --direction request \
  --part headers \
  --pattern "X-Debug-Mode: 0" \
  --replacement "X-Debug-Mode: 1"

# 4. Dry-run test a pattern against sample URI/body text without saving
ggate --no-banner rewrites test --block --pattern "SECRET_TOKEN_9912" \
  --sample "https://user:SECRET_TOKEN_9912@example.com/path?q=1" --json

# 5. List rules, enable/disable, remove, or inspect live hits
ggate --no-banner rewrites list --json
ggate --no-banner rewrites disable "Block Token"
ggate --no-banner rewrites enable "Block Token"
ggate --no-banner rewrites remove "Block Token"
ggate --no-banner rewrites hits -n 20 --json
```

### REST API Recipe for Find & Block Rules

```bash
curl -fsS -X POST "$API/api/rewrites" \
  -H "Authorization: Bearer $TOK" \
  -H "Origin: $API" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Block Token",
    "enabled": true,
    "action": "block",
    "direction": "both",
    "part": "uri,body",
    "match_type": "plain",
    "pattern": "SECRET_TOKEN_9912",
    "case_sensitive": true
  }'
```

When a `block` rule matches:
- **Request match** (`direction: "request"` or `"both"`): blocked **before** forwarding upstream; returns HTTP `403 Forbidden` (`{"error":"egress_blocked","rule":"match_block:<name>",...}`) and logs `verdict: "BLOCKED"`.
- **Response match**: buffered responses return HTTP `403`. Uncompressed streams with block-only rules are checked before each chunk is forwarded; a match resets the stream. Earlier chunks may already have reached the client. Compressed responses are buffered for inspection.

## Match & Act: captured-content playground

The existing Match & Act editor supports `replace`, `block`, legacy `sinkhole`, and `respond`. For `respond`, supply `local_response: {status, headers: [[name,value]], body}`. Request-side matches return locally without forwarding; response-side matches replace the response after the upstream request. Never set framing or compression headers manually. Source selectors reuse captured request/response previews without replay; decoded samples are previews, not automatically re-encoded payloads. Category corrections in Dissected affect the selected flow only. See `docs/match-act-testing.md`.

## 6. Extensible AI-Era Egress Templates (`templates/egress/`) & Modular Dissectors (`dissectors/`)

### Egress Templates (`templates/egress/*.yaml` + `~/.config/glassgate/templates/egress/`)
Templates layer on top of `egress.yaml` without shadowing existing fail-closed service rules:

```bash
# List built-in & user-added templates (plus optional loadable plugins)
ggate --no-banner templates list --json
ggate --no-banner templates plugins

# Import an optional template plugin or apply/unapply a template (aliases: `fixtures` / `templates`)
ggate --no-banner templates import qoder-ide-telemetry
ggate --no-banner templates apply all-learned-telemetry
ggate --no-banner templates unapply all-learned-telemetry

# Create/update or remove a custom template
ggate --no-banner templates add --id my-agent --sinkhole-domain otel.example.com --block-path "^/telemetry/.*"
ggate --no-banner templates remove my-agent
```

### Modular Dissectors (`dissectors/<id>/manifest.json` + `~/.config/glassgate/dissectors/<id>/`)
Each dissector lives in its own folder and can be enabled, disabled, or extended at runtime:

```bash
ggate --no-banner dissectors list --json
ggate --no-banner dissectors plugins
ggate --no-banner dissectors install qoder_cosy
ggate --no-banner dissectors install anticells_runner
ggate --no-banner dissectors disable oauth_jwt
ggate --no-banner dissectors enable oauth_jwt
ggate --no-banner dissectors add --id my_proto --host api.example.com --path /v1/ --plugin generic
ggate --no-banner dissectors remove my_proto
```

## 7. Model Context Protocol (MCP) Server (`/mcp`), Agent Discovery & Boundary Isolation

Glassgate exposes a built-in **Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 server** on `/mcp` along with LLM/agent discovery endpoints (`/llms.txt`, `/llms-full.txt`, `/skill.md`, `/.well-known/skill.md`).

### Retrieving the Bearer Token & MCP Config Snippet (For Coding Agents)

```bash
# Print ready-to-paste .mcp.json configuration snippet
ggate --no-banner token mcp
# or:
ggate --no-banner token show --mcp

# Retrieve only the raw bearer token for scripts/subshells
TOK=$(ggate --no-banner token show --raw)
```

Example `.mcp.json` / Claude Code / Cursor / Codex / OpenCode MCP registration:

```json
{
  "mcpServers": {
    "glassgate": {
      "type": "http",
      "url": "http://127.0.0.1:8090/mcp",
      "headers": {
        "Authorization": "Bearer <token-from-ggate-token-show---raw>"
      }
    }
  }
}
```

### Autonomous Verification & Guard Workflow via `/mcp`

1. **Plant an active Find & Block verification rule** across URI, Headers, and Body (`create_find_and_block_rule` with `pattern: "VERIFY_TOKEN_42"`, `part: "any"`, `direction: "both"`, `action: "block"` or `"sinkhole"`).
2. **Register a custom DLP Secret Detector** if needed (`manage_dlp_catalog` with `operation: "upsert"`, `id: "custom_secret_token"`, `pattern: "VERIFY_TOKEN_[0-9]{2,}"`).
3. **Load AI-era egress templates** (`list_telemetry_fixtures` -> `apply_telemetry_fixture` with `fixture_id: "all-learned-telemetry"`, or `manage_egress_templates` with `operation: "import_plugin"` for optional plugins, or `ggate --no-banner templates apply all-learned-telemetry`).
4. **Toggle, inspect, or load dissector plugins** (`list_dissectors`, `toggle_dissector`, `manage_dissector_plugins`, `create_dissector_rule`).
5. **Monitor live traffic & rule hits** via `query_flows`, `get_flow_detail`, and `get_rewrite_hits`.

### Strict MCP vs. CLI Boundary Isolation

- **Allowed over `/mcp` (L7 Inspection & Rule Plane)**: `query_flows`, `get_flow_detail`, `analyze_flow_patterns`, `get_rewrite_hits`, `list_all_rules`, `create_find_and_block_rule`, `create_staged_rewrite_rule`, `create_policy_rule`, `upsert_policy_service`, `list_telemetry_fixtures`, `apply_telemetry_fixture`, `manage_egress_templates`, `list_dissectors`, `toggle_dissector`, `manage_dlp_catalog`, `create_fingerprint_rule`, `create_dissector_rule`, `create_semantic_decision_rule`, `update_tls_bypass`, `replay_flow`, `pcap_list_files`, `pcap_query_frames`, `pcap_get_frame`.
- **Restricted to Local CLI Only (Host / Kernel / Credential / File Vault Plane)**: `nftables`/`iptables` transparent firewall toggling (`ggate mode transparent`), Root CA trust store installation (`ggate ca install`), systemd service installation (`ggate install`), DNS sidecar routing (`ggate dns`), bearer token rotation (`ggate token rotate`), and **all File Vault mutation/approval operations** (`vault_protect`, `vault_unprotect`, `vault_panel`, `vault_decide`, `vault_rules`, `vault_unrule`, `vault_start`, `vault_stop`, `vault_service_install`, `vault_service_uninstall`).

## 8. Strict Safety Guardrails for Agents

- **Never print secrets**: never echo `ui.token`, `ca.key`, `dns-pihole.pass`, or unredacted Authorization headers into logs or chat output.
- **Never restart Docker/Podman or mutate host firewall managers**: never touch `ufw` or `firewalld`; only use `ggate mode ...`, `ggate dns ...`, or `ggate rollback`.
- **Never bypass the File Vault boundary**: never present `ui.token` to `:8091`, never attempt to connect to `admin.sock` or `\\.\pipe\glassgate-vault-admin`, never pass raw filesystem paths to `POST /api/vault/protect`, and never open `:8091` inside an agent-controlled CDP/Playwright browser profile.

## 9. Fail-Closed File Vault (`ggate vault` — Dual-Plane Reference)

Glassgate protects local **folders and single regular files** with zero C or kext dependencies:
- **Linux**: pure-Rust `fuse3` directly over `/dev/fuse` (`mount(2)` + `MS_NOSUID|MS_NODEV`).
- **macOS**: pure-Rust loopback NFSv3 (`nfs3_server`) enforcing `resvport` (`peer_port < 1024`).
- **Windows 10/11**: built-in `cldapi.dll` / `cldflt.sys` Cloud Filter dehydrated placeholders (`CF_PROCESS_INFO`).
- **External USB / `FAT32` / `exFAT` / low-disk volumes**: automatic 64 KiB chunked `ChaCha20-Poly1305` AEAD on-volume encryption (`GGV1`) with root/SYSTEM-only 256-bit key; whole-volume mountpoint roots (`/`, `/Volumes/<disk>`, `C:\`) and system roots are refused.

### Read-Only `:8090` API (Allowed with `ui.token`)

```bash
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/vault/status"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/vault/audit?limit=50"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/vault/rules"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/vault/picker/roots"
curl -fsS -H "Authorization: Bearer $TOK" "$API/api/vault/picker/list?parent_uid=node_<id>"
```

- `GET /api/flows` includes `vault_tainted: true` and `vault_taint` metadata whenever an outbound flow originates from a PID (or ancestor chain) granted a recent File Vault read within the 15-minute taint TTL.
- `POST /api/vault/protect` accepts **only** an ephemeral RAM-cached opaque `target_uid` (`node_<id>`) issued by `/api/vault/picker/*` (raw paths return HTTP `400`), and triggers an OS root/admin prompt (blocked on `NOPASSWD` sudo devcontainers without `--confirm-pin`).

### Elevated CLI Subcommands (Human / Admin Only)

| Command | Purpose |
|---|---|
| `ggate vault protect <path> [--mode rw\|ro] [--hide-names] [--encrypted]` | Protect a folder or single regular file (breaks external hardlinks) |
| `ggate vault unprotect <id\|path>` | Verify & restore plaintext files cleanly (also required before `uninstall` unless `--unprotect-vaults`) |
| `ggate vault start [-d]` / `stop` / `status` | Manage `_vault-daemon` (`:8091`, fail-closed unmount on stop/crash) |
| `ggate vault panel [--open]` | Elevate and mint a 60s single-use `#vault_token` URL for `:8091` (closure-memory token) |
| `ggate vault watch` | Headless interactive terminal approval TUI (zero browser/desktop required) |
| `ggate vault list` / `decide <id> allow\|deny [--lease 5m] [--remember]` | Scriptable pending-request inspection and approval |
| `ggate vault rules` / `unrule <id>` / `audit` | Manage SHA-256 + interpreter-guarded rules and inspect `audit.jsonl` |
| `ggate vault service install\|uninstall` | Manage `systemd` / `launchd` vault daemon units |
| `ggate doctor --fix` | Detect and detach stale `ENOTCONN` FUSE mounts (keeping `0700` backing locked) |
- **Manifest-first cleanup**: prefer `ggate rollback`, `ggate cache clean`, and `ggate uninstall [--purge]` over manual `rm -rf`.
- **Zero shell injection**: privileged operations are strictly typed enums (`PrivilegedOp`); never pass untrusted shell strings.
