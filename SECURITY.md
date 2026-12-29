# Security Policy

## Threat Model & Boundaries

Glassgate is built for **defensive visibility, policy enforcement, and authorized L7 traffic inspection** on development workstations and isolated container sandboxes.

### What Glassgate enforces by default
- **Loopback-only exposure**: Local Web UI (`127.0.0.1:8090`), explicit HTTP/HTTPS (`127.0.0.1:8080`), SOCKS5 (`127.0.0.1:1080`), and DNS sidecar listeners bind strictly to loopback by default (unless explicitly overridden for isolated container namespaces).
- **Bearer-authenticated API, WebSocket & `/mcp` plane**: Control Plane APIs, `/ws` live flow streaming, and `/mcp` JSON-RPC 2.0 require a 256-bit local bearer token (`~/.config/glassgate/creds/ui.token`, mode `0600`). State-mutating browser requests also enforce loopback `Origin` checks.
- **MCP vs. CLI boundary isolation**: External coding agents connected over `/mcp` can inspect L7 flows and manage L7 policy, template, dissector, rewrite, and DLP rules, while host kernel firewall (`nftables`/`iptables`), Root CA installation, systemd service management, and token rotation remain strictly restricted to the local CLI.
- **Zero-shell privilege elevation**: Privileged operations execute through a closed, typed `PrivilegedOp` enum (`_privileged`) with strict interface/slug/path validation and direct `execve` argv arrays (no shell interpolation).
- **100% offline Web UI & project site**: Zero external CDN scripts, stylesheets, or web fonts, enforcing strict Content-Security-Policy rules.
- **Fail-open emergency cleanup**: Transparent firewall rules live in a dedicated isolated `nftables` table (`glassgate`, or `iptables` chain) and clean up automatically on daemon shutdown or `ggate rollback`, without altering `ufw` or `firewalld`.
- **Dual-plane File Vault isolation (`:8090` vs `:8091`)**: While Plane 1 (`:8090`, `ui.token`) remains agent/MCP-friendly for L7 traffic inspection, Plane 2 (`_vault-daemon`) runs elevated as root / `NT AUTHORITY\SYSTEM`, locks backing stores (`0700` / `SYSTEM` DACL, or 64 KiB chunked `ChaCha20-Poly1305` on-volume blobs with root-only 256-bit keys for `FAT32`/`exFAT`/USB), enforces `SO_PEERCRED`/`LOCAL_PEERCRED` `uid == 0` on `admin.sock` (Windows SDDL `SY`/`BA` on Named Pipe), mints 60s single-use `#vault_token` bootstrap sessions held strictly in JS closure memory (with 10s single-use WS tickets), rejects all `vault_*` calls over MCP, enforces root-owned binary verification before vault elevation, binds persistent rules to executable SHA-256 with an interpreter guard, breaks pre-existing external hardlinks on `protect`, fails **closed** on crash/stop, and refuses `uninstall` without `--unprotect-vaults`.

### Non-goals & operational risks
- **Browser CDP/Playwright boundary for File Vault**: If an AI agent is attached via Chrome DevTools Protocol / Playwright to the *same* browser profile where the human opened `:8091`, that agent controls the browser tab. Always open `:8091` in your normal browser profile (or use `ggate vault watch` / `--confirm-pin`).
- **Same-container `NOPASSWD` sudo**: Inside devcontainers where the non-root agent user has `NOPASSWD:ALL` sudo, same-container root is not a hard boundary; run `_vault-daemon` on the host or an isolated sidecar container with `rslave` mount propagation.
- **Local Root CA trust**: Installing the local Root CA (`ggate ca install`) allows local tools and browsers to trust TLS certificates signed by `~/.config/glassgate/creds/ca/ca.key`. Guard `creds/` (`0700`) carefully; anyone with `ca.key` and network interception capability can sign leaf certificates trusted by that host.
- **Decrypted captures & logs**: `full` logging mode, `.pcap` recordings, and `archived-flows/` can contain plaintext credentials, cookies, and API payloads. Keep DLP masking enabled when sharing outputs and never commit cache/config directories.
- **`CAP_NET_ADMIN` / `CAP_DAC_READ_SEARCH`**: Required only for transparent firewall redirection (`nft`/`iptables`) and cross-user `/proc/<pid>` socket attribution. Explicit proxy mode (`ggate start` + `ggate run -- <cmd>`) works completely unprivileged.

## Authorized Use & Disclaimer

Glassgate is intended strictly for educational use, defensive monitoring, and authorized testing on systems you own or have explicit permission to inspect. Correlens and Glassgate contributors assume no responsibility or liability for misuse, unauthorized traffic interception, or damage caused by this software.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report privately via **GitHub Security Advisories** (`Security` -> `Report a vulnerability` on `https://github.com/Correlens/glassgate`), including:
- Affected component and commit or version
- Reproduction steps or proof of concept
- Potential impact and any suggested remediation

We aim to acknowledge reports within 72 hours and publish a fix or mitigation promptly.
