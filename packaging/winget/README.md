# winget (`Correlens.Glasstap`)

Activate after the P1 rename to `Correlens/glasstap` and a tagged Windows release containing `glasstap-v<ver>-windows-x86_64.zip` (note: winget prefers a `.zip` archive over a bare `.exe` for portable packages).

1. Create a GitHub PAT with `public_repo` scope for opening PRs to `microsoft/winget-pkgs`, and store it as repository secret `WINGET_TOKEN`.
2. Generate or update manifests with `wingetcreate`:
   ```powershell
   wingetcreate new https://github.com/Correlens/glasstap/releases/download/v0.5.9/glasstap-v0.5.9-windows-x86_64.zip
   # Subsequent releases:
   wingetcreate update Correlens.Glasstap `
     --version <VER> `
     --urls https://github.com/Correlens/glasstap/releases/download/v<VER>/glasstap-v<VER>-windows-x86_64.zip `
     --submit `
     --token $env:WINGET_TOKEN
   ```
3. Or enable the `winget` job in `packaging/workflows/publish-packages.yml`.

Note: `build-windows-release-assets.yml` currently produces a bare `.exe` (`glasstap-v<ver>-windows-x86_64.exe`). Either package it as a `.zip` alongside the `.exe` during P2, or use `wingetcreate` portable `.exe` installer type once tested.
