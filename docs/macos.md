# Glasstap on macOS (Install, LaunchAgent & File Vault)

This guide walks through installing and operating **Glasstap** (`glasstap` / `gtap`) on macOS (Apple Silicon `arm64` and Intel `x86_64`).

> **Scope note:** macOS supports explicit HTTP/SOCKS5 proxy interception (`gtap env`, `gtap run`, or system proxy settings), local Web Inspector (`:8090`), `/mcp`, Root CA trust in Keychain, and the pure-Rust loopback NFSv3 File Vault (`gtap vault`). Linux-only `nftables` transparent redirection is not used on macOS.

## 1. Install

### Option A: Official Shell Installer (SHA-256 + optional Cosign)

```bash
curl -fsSL https://raw.githubusercontent.com/Correlens/glasstap/main/install.sh | bash
```

The installer downloads the matching `arm64` or `x86_64` archive from GitHub Releases, verifies its SHA-256 checksum (failing closed if missing or mismatched), verifies `SHA256SUMS.sigstore.json` when `cosign` is installed, and links both `glasstap` and `gtap` into `~/.local/bin`.

### Option B: Homebrew Tap

```bash
brew install correlens/tap/glasstap
```

Verify the install:

```bash
gtap --no-banner --version
gtap --no-banner doctor
```

## 2. Run as a `launchd` LaunchAgent

To keep the proxy and Web Inspector running automatically when you sign in:

```bash
gtap install --launchd --enable
gtap service status
gtap status
```

Or run an ephemeral background daemon without a LaunchAgent:

```bash
gtap start -d
gtap panel --open
```

Manage the LaunchAgent lifecycle at any time:

```bash
gtap service status
gtap service restart
gtap service stop
gtap service start
```

## 3. Route Coding Agents & Trust the Local Root CA

For a single command (automatically injects `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS`):

```bash
gtap run -- claude
# or export into the current shell:
eval "$(gtap env)"
```

To trust the local Glasstap Root CA in the macOS System Keychain and browser profiles:

```bash
sudo gtap ca install
gtap ca status
```

To rotate the Root CA cleanly (generates a fresh CA keypair and re-installs trust):

```bash
sudo gtap ca rotate
sudo gtap ca install
gtap restart
```

## 4. Optional: Fail-Closed File Vault (Loopback NFSv3)

Glasstap's macOS File Vault uses a pure-Rust loopback NFSv3 server (`resvport` enforced) with **zero macFUSE kext dependencies**. It runs in a separate root-owned privilege plane (Plane 2) so same-UID agents cannot access protected files or approve their own requests.

Install and start the persistent `launchd` LaunchDaemon:

```bash
sudo gtap vault service install
```

Protect a folder or single file, then approve or deny accesses via the isolated `:8091` Approval Console or headless terminal watch:

```bash
sudo gtap vault protect ./secrets --mode rw
sudo gtap vault protect ./project/.env --mode ro
gtap vault status
sudo gtap vault panel --open   # isolated :8091 Approval Console
sudo gtap vault watch          # headless terminal approvals
```

Restore plaintext files cleanly:

```bash
sudo gtap vault unprotect ./secrets
sudo gtap vault unprotect ./project/.env
```

## 5. Uninstall & Troubleshooting

### Clean Uninstall

Unprotect any active File Vaults first (Glasstap refuses to uninstall while vaults remain protected unless `--unprotect-vaults` is passed):

```bash
sudo gtap vault service uninstall   # if installed
gtap uninstall --purge
```

### Troubleshooting

- **Check LaunchAgent status:**
  ```bash
  launchctl list | grep glasstap
  gtap logs -n 80
  ```
- **Check File Vault LaunchDaemon status:**
  ```bash
  sudo launchctl list | grep glasstap
  tail -n 80 /var/log/glasstap-vault.err.log
  ```
- **Verify Keychain CA trust:**
  ```bash
  gtap ca status
  security find-certificate -c "Glasstap" -a /Library/Keychains/System.keychain
  ```
- **Port conflict on `:8090` / `:8080`:** Glasstap automatically picks the next free port and reports the active URLs in `gtap status` (pass `--strict-ports` to fail fast instead).
