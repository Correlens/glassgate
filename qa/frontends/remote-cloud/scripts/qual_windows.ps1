$QualTag = if ($env:GLASSTAP_QUAL_TAG) { $env:GLASSTAP_QUAL_TAG } else { "v0.6.2" }
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$Work = "C:\gt_qa"
$Cfg = "$Work\cfg"
$Cache = "$Work\cache"
$VTest = "$Work\vault_test"
$BinDir = "$Work\bin"
$LogFile = "$Work\win_qa.log"
$Pass = 0
$Fail = 0
$Skip = 0

Remove-Item -Path $Work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $Work, $Cfg, $Cache, $BinDir, "$VTest\secrets\sub", "$VTest\project" | Out-Null

function Log([string]$msg) {
    $msg | Out-File -FilePath $LogFile -Append -Encoding utf8
    Write-Host $msg
}

function Record([string]$status, [string]$name, [string]$detail = "") {
    if ($status -eq "PASS") { $script:Pass++ }
    elseif ($status -eq "FAIL") { $script:Fail++ }
    else { $script:Skip++ }
    $suffix = if ($detail) { " -- $detail" } else { "" }
    Log "[$status] $name$suffix"
}

function Run-GT {
    param([string[]]$ArgsList, [int]$TimeoutSec = 25, [string]$CfgDir = $Cfg, [string]$CacheDir = $Cache)
    $label = "glasstap.exe " + ($ArgsList -join " ")
    Log "`n--- CMD: $label ---"
    $rawArgs = @("--config-dir", $CfgDir, "--cache-dir", $CacheDir, "--no-banner") + $ArgsList
    $quotedArgs = $rawArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }
    $outF = "$Work\tmp_out.txt"
    $errF = "$Work\tmp_err.txt"
    Remove-Item $outF, $errF -Force -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath $exePath -ArgumentList $quotedArgs -RedirectStandardOutput $outF -RedirectStandardError $errF -NoNewWindow -PassThru
    $null = $p.Handle
    $done = $p.WaitForExit($TimeoutSec * 1000)
    if ($done) { $p.WaitForExit() }
    $res = @{ ExitCode = -1; TimedOut = (-not $done); Stdout = ""; Stderr = "" }
    if (-not $done) {
        Log "TIMEOUT after ${TimeoutSec}s (PID=$($p.Id))"
        try { $p.Kill() } catch {}
    } else {
        $res.ExitCode = $p.ExitCode
        Log "EXIT_CODE=$($p.ExitCode)"
    }
    if (Test-Path $outF) {
        $t = (Get-Content $outF -Raw -ErrorAction SilentlyContinue)
        if ($t) { $res.Stdout = $t.Trim(); Log ("STDOUT: " + $res.Stdout.Substring(0, [Math]::Min(1800, $res.Stdout.Length))) }
    }
    if (Test-Path $errF) {
        $e = (Get-Content $errF -Raw -ErrorAction SilentlyContinue)
        if ($e) { $res.Stderr = $e.Trim(); Log ("STDERR: " + $res.Stderr.Substring(0, [Math]::Min(1000, $res.Stderr.Length))) }
    }
    return $res
}

Log "=== 0. WINDOWS ENVIRONMENT FINGERPRINT ==="
$os = Get-CimInstance Win32_OperatingSystem
Log ("OS: " + $os.Caption + " " + $os.Version + " Build " + $os.BuildNumber)
Log ("PS: " + $PSVersionTable.PSVersion.ToString())
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Log ("IsAdmin: " + $isAdmin)
Log ("cldapi.dll exists: " + (Test-Path "C:\Windows\System32\cldapi.dll"))
$cldflt = Get-Service -Name cldflt -ErrorAction SilentlyContinue
Log ("cldflt service: " + $(if ($cldflt) { $cldflt.Status } else { "not_found" }))

Log "`n=== 1. COLD ARTIFACT SHA-256 VERIFY & INSTALL ==="
$srcExe = "glasstap-$QualTag-windows-x86_64.exe"
$srcSha = "$srcExe.sha256"
if (-not (Test-Path $srcExe)) { $srcExe = "C:\$srcExe"; $srcSha = "C:\$srcSha" }
$expectedSha = ((Get-Content $srcSha -Raw).Trim() -split '\s+')[0].ToLower()
$actualSha = (Get-FileHash -Path $srcExe -Algorithm SHA256).Hash.ToLower()
if ($expectedSha -eq $actualSha) { Record "PASS" "artifact_sha256_verify" } else { Record "FAIL" "artifact_sha256_verify" }

$exePath = "$BinDir\glasstap.exe"
Copy-Item -Path $srcExe -Destination $exePath -Force
Copy-Item -Path $srcExe -Destination "$BinDir\gtap.exe" -Force

$psScript = "install.ps1"
if (-not (Test-Path $psScript)) { $psScript = "C:\install.ps1" }
if (Test-Path $psScript) {
    $parseErrs = $null
    $tokens = $null
    [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $psScript).Path, [ref]$tokens, [ref]$parseErrs) | Out-Null
    $psText = Get-Content $psScript -Raw
    if ($parseErrs.Count -eq 0 -and $psText -match "File Vault") {
        Record "PASS" "install_ps1_parse_and_vault_hint"
    } else {
        Record "FAIL" "install_ps1_parse_and_vault_hint" ($parseErrs -join "; ")
    }
}

Log "`n=== 2. CORE CLI, HELP & NEWBIE WINDOWS FILE VAULT DOCTOR ==="
$r = Run-GT @("--version")
if ($r.ExitCode -eq 0 -and $r.Stdout -match "glasstap 0\.6\.2") { Record "PASS" "cli_version_062" } else { Record "FAIL" "cli_version_062" }
$hlp = Run-GT @("--help")
if ($hlp.Stdout -match "File Vault") { Record "PASS" "cli_help_mentions_file_vault" } else { Record "FAIL" "cli_help_mentions_file_vault" }

# Newbie check: doctor --json BEFORE vault start MUST warn on Windows File Vault readiness!
$r = Run-GT @("doctor", "--json")
if ($r.ExitCode -eq 0) {
    Record "PASS" "doctor_json"
    try {
        $docObj = $r.Stdout | ConvertFrom-Json
        $vchk = $docObj.checks | Where-Object { $_.name -eq "File Vault (Windows Cloud Filters)" } | Select-Object -First 1
        if ($vchk -and $vchk.status -eq "warn" -and ($vchk.remediation -match "vault start -d")) {
            Record "PASS" "newbie_doctor_warns_windows_vault_readiness"
        } else {
            Record "FAIL" "newbie_doctor_warns_windows_vault_readiness" ($vchk | ConvertTo-Json -Compress)
        }
    } catch {
        Record "FAIL" "newbie_doctor_warns_windows_vault_readiness" $_.Exception.Message
    }
} else {
    Record "FAIL" "doctor_json"
}

Log "`n=== 3. PROXY DAEMON, WEB PANEL (:18090), UI FIXES, REWRITES & MCP ==="
$r = Run-GT @("start", "-d", "--ui-port", "18090", "--http-port", "18080", "--socks-port", "11080", "--transparent-port", "0", "--strict-ports") -TimeoutSec 15
if (-not $r.TimedOut -and $r.ExitCode -eq 0) { Record "PASS" "daemon_start_d" } else { Record "FAIL" "daemon_start_d" }
Start-Sleep -Seconds 3

$st = Run-GT @("status")
if ($st.Stdout -match "RUNNING" -and $st.Stdout -match "File Vault") { Record "PASS" "status_running_and_vault_state" } else { Record "FAIL" "status_running_and_vault_state" }

$tok = (& $exePath --config-dir $Cfg --cache-dir $Cache --no-banner token show --raw 2>$null | Out-String).Trim()
$caPath = (& $exePath --config-dir $Cfg --cache-dir $Cache --no-banner ca path 2>$null | Out-String).Trim()
if ($tok.Length -ge 32 -and (Test-Path $caPath)) { Record "PASS" "token_and_ca_generated" } else { Record "FAIL" "token_and_ca_generated" }
Set-Content -Path "$Work\ui_url.txt" -Value "http://127.0.0.1:18090/?token=$tok#tab=vault" -NoNewline

$brandResp = Invoke-RestMethod -Uri "http://127.0.0.1:18090/api/brand" -TimeoutSec 10
$appName = if ($brandResp.app_name) { $brandResp.app_name } else { $brandResp.brand.app_name }
if ($appName -eq "Glasstap") { Record "PASS" "web_panel_brand_glasstap" } else { Record "FAIL" "web_panel_brand_glasstap" "got=$appName" }

$cssBody = (Invoke-WebRequest -Uri "http://127.0.0.1:18090/app.css" -UseBasicParsing -TimeoutSec 10).Content
$htmlBody = (Invoke-WebRequest -Uri "http://127.0.0.1:18090/" -UseBasicParsing -TimeoutSec 10).Content
if ($cssBody -match ":not\(\.toolbar-actions\)" -and $htmlBody -match "vault-picker-expand") {
    Record "PASS" "web_panel_vault_picker_and_toolbar_fixes_embedded"
} else {
    Record "FAIL" "web_panel_vault_picker_and_toolbar_fixes_embedded"
}

$c1 = & curl.exe -sS -m 15 -o NUL -w "%{http_code}" -x http://127.0.0.1:18080 --ssl-no-revoke --cacert $caPath https://example.com/ 2>&1
if ("$c1" -eq "200") { Record "PASS" "live_proxy_https" } else { Record "FAIL" "live_proxy_https" "c1=$c1" }

$rwOut = Run-GT @("rewrites", "add", "--block", "--pattern", "example.org", "--json")
try {
    $rwObj = $rwOut.Stdout | ConvertFrom-Json
    $blkCode = & curl.exe -s -o NUL -w "%{http_code}" -x http://127.0.0.1:18080 http://example.org/
    if ($rwObj.live_reloaded -eq $true -and "$blkCode" -eq "403") { Record "PASS" "cli_rewrite_hot_reload_blocks" } else { Record "FAIL" "cli_rewrite_hot_reload_blocks" "live=$($rwObj.live_reloaded) code=$blkCode" }
    Run-GT @("rewrites", "remove", $rwObj.rule.id, "--json") | Out-Null
} catch {
    Record "FAIL" "cli_rewrite_hot_reload_blocks" $_.Exception.Message
}

try {
    $mcpBody = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"win-qa","version":"1.0"}}}'
    $mr = Invoke-WebRequest -Uri "http://127.0.0.1:18090/mcp" -Method Post -Headers @{"Authorization"="Bearer $tok";"Content-Type"="application/json";"Accept"="application/json, text/event-stream"} -Body $mcpBody -UseBasicParsing -TimeoutSec 10
    if ($mr.StatusCode -eq 200) { Record "PASS" "mcp_initialize" } else { Record "FAIL" "mcp_initialize" }
} catch {
    Record "FAIL" "mcp_initialize" $_.Exception.Message
}

Log "`n=== 4. WINDOWS NATIVE FILE VAULT (cldapi.dll) - PROTECT, LIVE DENY & ALLOW CONSENT (:8091 + CLI), UNPROTECT ==="
Set-Content -Path "$VTest\secrets\api.key" -Value "WIN_VAULT_SECRET_V062" -NoNewline
Set-Content -Path "$VTest\project\.env" -Value "STRIPE_KEY=sk_live_WIN_V062" -NoNewline

$gr = Run-GT @("vault", "protect", "C:\Windows")
if ($gr.ExitCode -ne 0 -and $gr.Stderr -match "refusing to protect") { Record "PASS" "vault_guard_refuse_windows" } else { Record "FAIL" "vault_guard_refuse_windows" }

$r = Run-GT @("vault", "protect", "$VTest\secrets", "--mode", "rw")
if ($r.ExitCode -eq 0) { Record "PASS" "vault_protect_folder" } else { Record "FAIL" "vault_protect_folder" }
$r = Run-GT @("vault", "protect", "$VTest\project\.env", "--mode", "ro")
if ($r.ExitCode -eq 0) { Record "PASS" "vault_protect_single_file" } else { Record "FAIL" "vault_protect_single_file" }

$r = Run-GT @("vault", "start", "-d") -TimeoutSec 15
if (-not $r.TimedOut -and $r.ExitCode -eq 0) { Record "PASS" "vault_start_d" } else { Record "FAIL" "vault_start_d" }
Start-Sleep -Seconds 3

$vOn = Invoke-RestMethod -Uri "http://127.0.0.1:18090/api/vault/status" -Headers @{"Authorization"="Bearer $tok"} -TimeoutSec 10
if ($vOn.available -eq $true -and $vOn.status.vaults.Count -eq 2) { Record "PASS" "web_panel_vault_observe_online" } else { Record "FAIL" "web_panel_vault_observe_online" }

# Open live Web UI #tab=vault in Microsoft Edge while proxy + File Vault are both online for desktop screenshot
$edgePath = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if (-not (Test-Path $edgePath)) { $edgePath = "C:\Program Files\Microsoft\Edge\Application\msedge.exe" }
if (Test-Path $edgePath) {
    Start-Process -FilePath $edgePath -ArgumentList @("--no-first-run", "--no-default-browser-check", "--start-maximized", "http://127.0.0.1:18090/?token=$tok#tab=vault")
    Start-Sleep -Seconds 5
    Record "PASS" "web_panel_opened_in_edge"
} else {
    Record "SKIP" "web_panel_opened_in_edge" "msedge.exe not found"
}

# Directory listing on live Cloud Filter placeholder folder
$dirErr = ""
try {
    $dirItems = @(Get-ChildItem -LiteralPath "$VTest\secrets" -Force -ErrorAction Stop)
    $dirNames = $dirItems | ForEach-Object { $_.Name }
} catch {
    $dirNames = @()
    $dirErr = $_.Exception.Message
}
if ($dirNames -contains "api.key") {
    Record "PASS" "vault_cfapi_dir_listing" ($dirNames -join ",")
} else {
    Record "FAIL" "vault_cfapi_dir_listing" "names=[$($dirNames -join ',')] err=$dirErr"
}

$panelRes = Run-GT @("vault", "panel")
$bootTok = ""
if ($panelRes.Stdout -match '#vault_token=([A-Za-z0-9_-]+)') { $bootTok = $Matches[1] }
$vsess = ""
try {
    $vpResp = Invoke-WebRequest -Uri "http://127.0.0.1:8091/" -UseBasicParsing -TimeoutSec 10
    $exch = Invoke-RestMethod -Uri "http://127.0.0.1:8091/api/vault/session/exchange" -Method Post -ContentType "application/json" -Body (@{bootstrap_token=$bootTok} | ConvertTo-Json) -TimeoutSec 10
    $vsess = if ($exch.session_token) { $exch.session_token } else { $exch.token }
    if ($vpResp.StatusCode -eq 200 -and $vsess.Length -ge 16) { Record "PASS" "vault_approval_console_8091_auth" } else { Record "FAIL" "vault_approval_console_8091_auth" }
} catch {
    Record "FAIL" "vault_approval_console_8091_auth" $_.Exception.Message
}

# Live DENY via :8091
$denyOut = "$Work\v_deny_out.txt"
$denyErr = "$Work\v_deny_err.txt"
Remove-Item $denyOut, $denyErr -Force -ErrorAction SilentlyContinue
$rp = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-Command", "try { Get-Content -Raw '$VTest\secrets\api.key' } catch { Write-Error `$_.Exception.Message; exit 1 }") -RedirectStandardOutput $denyOut -RedirectStandardError $denyErr -NoNewWindow -PassThru
$null = $rp.Handle
$reqId = ""
for ($i = 0; $i -lt 35; $i++) {
    try {
        $vstate = Invoke-RestMethod -Uri "http://127.0.0.1:8091/api/vault/state" -Headers @{"Authorization"="Bearer $vsess"} -TimeoutSec 5
        if ($vstate.pending.Count -gt 0) { $reqId = $vstate.pending[0].id; break }
    } catch {}
    Start-Sleep -Milliseconds 250
}
if ($reqId) {
    Invoke-RestMethod -Uri "http://127.0.0.1:8091/api/vault/requests/$reqId/decide" -Method Post -Headers @{"Authorization"="Bearer $vsess"} -ContentType "application/json" -Body '{"decision":"deny_once"}' -TimeoutSec 10 | Out-Null
    $done = $rp.WaitForExit(15000)
    if ($done) { $rp.WaitForExit() } else { try { $rp.Kill() } catch {} }
    $rawDout = if (Test-Path $denyOut) { (Get-Content $denyOut -Raw -ErrorAction SilentlyContinue) } else { "" }
    $dout = if ($null -eq $rawDout) { "" } else { [string]$rawDout }
    if ($done -and ($rp.ExitCode -ne 0) -and (-not ($dout -match "WIN_VAULT_SECRET_V062"))) {
        Record "PASS" "vault_consent_deny_via_web_console_8091"
    } else {
        Record "FAIL" "vault_consent_deny_via_web_console_8091" "done=$done rc=$($rp.ExitCode) out=$dout"
    }
} else {
    try { $rp.Kill() } catch {}
    Record "FAIL" "vault_consent_deny_via_web_console_8091" "no pending request"
}

# Live ALLOW via :8091
$allowOut = "$Work\v_allow_out.txt"
$allowErr = "$Work\v_allow_err.txt"
Remove-Item $allowOut, $allowErr -Force -ErrorAction SilentlyContinue
$rp = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-Command", "try { Get-Content -Raw '$VTest\secrets\api.key' } catch { Write-Error `$_.Exception.Message; exit 1 }") -RedirectStandardOutput $allowOut -RedirectStandardError $allowErr -NoNewWindow -PassThru
$null = $rp.Handle
$reqId = ""
for ($i = 0; $i -lt 35; $i++) {
    try {
        $vstate = Invoke-RestMethod -Uri "http://127.0.0.1:8091/api/vault/state" -Headers @{"Authorization"="Bearer $vsess"} -TimeoutSec 5
        if ($vstate.pending.Count -gt 0) { $reqId = $vstate.pending[0].id; break }
    } catch {}
    Start-Sleep -Milliseconds 250
}
if ($reqId) {
    Invoke-RestMethod -Uri "http://127.0.0.1:8091/api/vault/requests/$reqId/decide" -Method Post -Headers @{"Authorization"="Bearer $vsess"} -ContentType "application/json" -Body '{"decision":"allow_once"}' -TimeoutSec 10 | Out-Null
    $done = $rp.WaitForExit(15000)
    if (-not $done) { try { $rp.Kill() } catch {} }
    $aout = if (Test-Path $allowOut) { (Get-Content $allowOut -Raw -ErrorAction SilentlyContinue) } else { "" }
    if ($done -and $rp.ExitCode -eq 0 -and ($aout -match "WIN_VAULT_SECRET_V062")) {
        Record "PASS" "vault_consent_allow_via_web_console_8091"
    } else {
        Record "FAIL" "vault_consent_allow_via_web_console_8091" "done=$done rc=$($rp.ExitCode) out=$aout"
    }
} else {
    try { $rp.Kill() } catch {}
    Record "FAIL" "vault_consent_allow_via_web_console_8091" "no pending request"
}

# Live ALLOW via CLI vault decide
$cliOut = "$Work\v_cli_out.txt"
$cliErr = "$Work\v_cli_err.txt"
Remove-Item $cliOut, $cliErr -Force -ErrorAction SilentlyContinue
$rp = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-Command", "try { Get-Content -Raw '$VTest\project\.env' } catch { Write-Error `$_.Exception.Message; exit 1 }") -RedirectStandardOutput $cliOut -RedirectStandardError $cliErr -NoNewWindow -PassThru
$null = $rp.Handle
$reqId = ""
for ($i = 0; $i -lt 35; $i++) {
    $lr = & $exePath --config-dir $Cfg --cache-dir $Cache --no-banner vault list 2>$null | Out-String
    try {
        $arr = $lr | ConvertFrom-Json
        if ($arr.Count -gt 0) { $reqId = $arr[0].id; break }
    } catch {}
    Start-Sleep -Milliseconds 250
}
if ($reqId) {
    Run-GT @("vault", "decide", $reqId, "allow") | Out-Null
    $done = $rp.WaitForExit(15000)
    if (-not $done) { try { $rp.Kill() } catch {} }
    $cout = if (Test-Path $cliOut) { (Get-Content $cliOut -Raw -ErrorAction SilentlyContinue) } else { "" }
    if ($done -and $rp.ExitCode -eq 0 -and ($cout -match "STRIPE_KEY=sk_live_WIN_V062")) {
        Record "PASS" "vault_consent_allow_via_cli_decide"
    } else {
        Record "FAIL" "vault_consent_allow_via_cli_decide" "done=$done rc=$($rp.ExitCode) out=$cout"
    }
} else {
    try { $rp.Kill() } catch {}
    Record "FAIL" "vault_consent_allow_via_cli_decide" "no pending request"
}

# Unprotect & verify lossless restore
$u1 = Run-GT @("vault", "unprotect", "$VTest\secrets") -TimeoutSec 20
if (-not $u1.TimedOut -and $u1.ExitCode -eq 0) { Record "PASS" "vault_unprotect_folder" } else { Record "FAIL" "vault_unprotect_folder" }
$u2 = Run-GT @("vault", "unprotect", "$VTest\project\.env") -TimeoutSec 20
if (-not $u2.TimedOut -and $u2.ExitCode -eq 0) { Record "PASS" "vault_unprotect_file" } else { Record "FAIL" "vault_unprotect_file" }

$akey = if (Test-Path "$VTest\secrets\api.key") { (Get-Content "$VTest\secrets\api.key" -Raw -ErrorAction SilentlyContinue) } else { "MISSING" }
$envf = if (Test-Path "$VTest\project\.env") { (Get-Content "$VTest\project\.env" -Raw -ErrorAction SilentlyContinue) } else { "MISSING" }
if ($akey -eq "WIN_VAULT_SECRET_V062" -and $envf -eq "STRIPE_KEY=sk_live_WIN_V062") {
    Record "PASS" "vault_lossless_restore"
} else {
    Record "FAIL" "vault_lossless_restore" "akey=$akey envf=$envf"
}

$r = Run-GT @("vault", "stop")
if ($r.ExitCode -eq 0) { Record "PASS" "vault_stop" } else { Record "FAIL" "vault_stop" }

Log "`n=== 5. UNINSTALL STOPS RUNNING PROXY DAEMON & PURGES CLEANLY ==="
# Intentionally do NOT call `gtap stop` first — verify `uninstall --purge` stops the running daemon itself!
$r = Run-GT @("uninstall", "--purge")
Start-Sleep -Seconds 2
$stillAlive = $false
try {
    Invoke-WebRequest -Uri "http://127.0.0.1:18090/api/health" -UseBasicParsing -TimeoutSec 2 | Out-Null
    $stillAlive = $true
} catch { $stillAlive = $false }

if (-not $stillAlive) {
    Record "PASS" "uninstall_stops_running_daemon"
} else {
    Record "FAIL" "uninstall_stops_running_daemon" "panel still reachable on :18090"
}
if ($r.ExitCode -eq 0 -and -not (Test-Path $Cfg) -and -not (Test-Path $Cache)) {
    Record "PASS" "uninstall_purge_clean"
} else {
    Record "FAIL" "uninstall_purge_clean" "rc=$($r.ExitCode)"
}

Log "`n=== SUMMARY: PASS=$Pass FAIL=$Fail SKIP=$Skip ==="
if ($Fail -gt 0) { exit 1 } else { exit 0 }
