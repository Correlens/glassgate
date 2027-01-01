# Glasstap on Windows (Native `.exe` & Cloud Filter File Vault)

This guide walks through installing and running native **Glasstap** (`glasstap.exe` / `gtap.exe`) on Windows 10/11 and Windows Server, including the built-in Cloud Filter File Vault (`cldapi.dll` / `cldflt.sys` — zero WinFsp or Dokan drivers required).

## Windows Native Mode vs. WSL2 Transparent Mode

| Capability | Windows Native (`glasstap.exe`) | WSL2 (`install.ps1 -Wsl`) |
| --- | --- | --- |
| Explicit HTTP/SOCKS5 proxy + Web Inspector (`:8090`) + `/mcp` | Yes | Yes |
| In-flight secret redaction, Find & Block, LLM/MCP dissectors | Yes | Yes |
| Native File Vault backend | Built-in `cldapi.dll` / `cldflt.sys` Cloud Filter placeholders | Linux `fuse3` (`/dev/fuse`) inside WSL2 |
| Kernel transparent redirection (`nftables`) | Not applicable (use `HTTPS_PROXY` / `gtap run`) | Yes (inside WSL2 Linux namespace) |

## 1. Install (PowerShell)

Run the native Windows installer in PowerShell 5.1+ or PowerShell 7+:

```powershell
irm https://raw.githubusercontent.com/Correlens/glasstap/main/install.ps1 | iex
```

What `install.ps1` does:
1. Downloads `glasstap-<tag>-windows-x86_64.exe` and its `.sha256` file from GitHub Releases.
2. Fails closed if the checksum is missing or mismatched.
3. Verifies the keyless Cosign v3 bundle (`SHA256SUMS.sigstore.json`) automatically when `cosign` is installed.
4. Installs `glasstap.exe` and `gtap.exe` into `%LOCALAPPDATA%\glasstap\bin` and adds that folder to your User `PATH`.

Open a new PowerShell window and verify:

```powershell
gtap --no-banner --version
gtap --no-banner doctor
```

*(Prefer WSL2 instead? Download `install.ps1` and run `.\install.ps1 -Wsl`.)*

## 2. Start the Proxy & Web Inspector

```powershell
gtap start -d
gtap status
gtap panel --open
```

Stop or restart the background daemon cleanly:

```powershell
gtap restart
gtap stop
```

## 3. Configure Proxy & CA Environment Variables in PowerShell

Point PowerShell tools, Python, Node.js, and coding agents through Glasstap's local proxy and Root CA:

```powershell
$ca = (gtap --no-banner ca path).Trim()
$env:HTTP_PROXY = "http://127.0.0.1:8080"
$env:HTTPS_PROXY = "http://127.0.0.1:8080"
$env:NO_PROXY = "localhost,127.0.0.1,::1"
$env:SSL_CERT_FILE = $ca
$env:REQUESTS_CA_BUNDLE = $ca
$env:NODE_EXTRA_CA_CERTS = $ca
```

To clear them in the current shell:

```powershell
Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY, Env:NO_PROXY, Env:SSL_CERT_FILE, Env:REQUESTS_CA_BUNDLE, Env:NODE_EXTRA_CA_CERTS -ErrorAction SilentlyContinue
```

Or run a single command with proxy and CA trust injected automatically:

```powershell
gtap run -- curl.exe -sS https://example.com
```

## 4. Native Cloud Filter File Vault (`cldapi.dll`)

Glasstap protects local folders and single files on NTFS using Windows' built-in Cloud Filter minifilter (`cldflt.sys`) with 0-byte dehydrated placeholders and kernel `CF_PROCESS_INFO` process attribution.

Run File Vault administration commands from an **elevated (Administrator) PowerShell** window:

```powershell
# Protect a folder or single file (OS paths like C:\Windows, C:\Program Files, C:\ are refused fail-closed)
gtap vault protect .\secrets --mode rw
gtap vault protect .\project\.env --mode ro

# Start the elevated File Vault daemon (:8091 Approval Console + Named Pipes)
gtap vault start -d
gtap vault status
```

Approve or deny live file access attempts from either the isolated Approval Console or the headless terminal watch:

```powershell
gtap vault panel --open   # opens :8091 Approval Console with a 60s single-use token
gtap vault watch          # interactive terminal approvals (no browser required)
gtap vault audit          # inspect grant/deny audit log
```

Restore plaintext files cleanly and stop the File Vault daemon:

```powershell
gtap vault unprotect .\secrets
gtap vault unprotect .\project\.env
gtap vault stop
```

## 5. Uninstall & Troubleshooting

Unprotect active vaults first (or pass `--unprotect-vaults`), then clean up:

```powershell
gtap stop
gtap uninstall --purge
```

### Troubleshooting

- **Check Cloud Filter service availability:**
  ```powershell
  Get-Service cldflt
  Test-Path C:\Windows\System32\cldapi.dll
  ```
- **Verify release provenance manually (see [`docs/VERIFY.md`](VERIFY.md)):**
  ```powershell
  gh attestation verify glasstap-v0.6.0-windows-x86_64.exe --repo Correlens/glasstap
  ```
- **Logs & diagnostics:** Run `gtap logs -n 80` or `gtap doctor --json`.
