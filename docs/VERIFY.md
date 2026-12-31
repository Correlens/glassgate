# Verifying Glasstap Releases

Every official Glasstap release published from `https://github.com/Correlens/glasstap` ships with:

1. `SHA256SUMS` (and per-asset `.sha256` files)
2. `SHA256SUMS.sigstore.json` (keyless Sigstore cosign v3 bundle containing signature, certificate, and transparency-log proof)
3. GitHub Artifact Attestations (SLSA build provenance tied to `.github/workflows/release.yml`)

Replace `VERSION` below with the release tag (for example `v0.6.0`) and `ASSET` with your archive/binary filename.

## 1. Verify SHA-256 Checksum

### Linux
```bash
sha256sum -c --ignore-missing SHA256SUMS
```

### macOS
```bash
shasum -a 256 -c --ignore-missing SHA256SUMS
```

### Windows (PowerShell)
```powershell
Get-FileHash -Algorithm SHA256 .\glasstap-VERSION-windows-x86_64.exe
Get-Content .\SHA256SUMS | Select-String windows-x86_64
```

## 2. Verify Keyless Cosign Signature

Install `cosign` (https://docs.sigstore.dev/cosign/system_config/installation/), then run:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/Correlens/glasstap/\.github/workflows/release\.yml@refs/tags/v.*$' \
  SHA256SUMS
```

## 3. Verify GitHub Build Provenance (SLSA)

Using the GitHub CLI (`gh`):

```bash
gh attestation verify glasstap-VERSION-linux-x86_64.tar.gz --repo Correlens/glasstap
```

For Windows:

```powershell
gh attestation verify glasstap-VERSION-windows-x86_64.exe --repo Correlens/glasstap
```

## Notes

- Both `install.sh` and `install.ps1` fail closed on missing or mismatched SHA-256 checksums.
- When `cosign` (v3+) is installed on your machine, `install.sh`, `install.ps1`, and `gtap update` automatically verify `SHA256SUMS.sigstore.json` and refuse to install if signature verification fails.
- The existing local Root CA is preserved across upgrades. To generate a fresh `Glasstap Root CA` explicitly, run `sudo gtap ca rotate && sudo gtap ca install` and restart the daemon.
