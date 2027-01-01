# winget (`Correlens.Glasstap`)

Use with any tagged `Correlens/glasstap` Windows release containing `glasstap-v<ver>-windows-x86_64.exe` (or a portable `.zip`).

1. Create a GitHub PAT with `public_repo` scope for opening PRs to `microsoft/winget-pkgs`, and store it as repository secret `WINGET_TOKEN`.
2. Generate or update manifests with `wingetcreate`:
   ```powershell
   wingetcreate new https://github.com/Correlens/glasstap/releases/download/v0.6.1/glasstap-v0.6.1-windows-x86_64.exe
   # Subsequent releases:
   wingetcreate update Correlens.Glasstap `
     --version <VER> `
     --urls https://github.com/Correlens/glasstap/releases/download/v<VER>/glasstap-v<VER>-windows-x86_64.exe `
     --submit `
     --token $env:WINGET_TOKEN
   ```
3. Or enable the `winget` job in `packaging/workflows/publish-packages.yml`.
