#!/usr/bin/env bash
set +e

PASS=0
FAIL=0
SKIP=0
record() {
  local status="$1" name="$2" detail="${3:-}"
  echo "[${status}] ${name}${detail:+ -- ${detail}}"
  case "$status" in
    PASS) PASS=$((PASS+1)) ;;
    FAIL) FAIL=$((FAIL+1)) ;;
    SKIP) SKIP=$((SKIP+1)) ;;
  esac
}
run_cmd() {
  local label="$1"; shift
  echo ""
  echo "--- CMD: ${label} ---"
  LAST_OUT="$("$@" 2>&1)"
  LAST_RC=$?
  printf '%s\n' "$LAST_OUT"
  echo "EXIT_CODE=${LAST_RC}"
  return $LAST_RC
}

echo "=== 0. MACOS ENVIRONMENT FINGERPRINT ==="
sw_vers
uname -a
id
sudo -n true 2>&1 && echo "SUDO_NOPASSWD=YES" || echo "SUDO_NOPASSWD=NO"

echo ""
echo "=== 1. BUILD MACOS DUAL-ARCH RELEASE ARCHIVES (arm64 + x86_64) ==="
SRC_DIR="$HOME/gt_macos_src"
rm -rf "$SRC_DIR"
mkdir -p "$SRC_DIR"
tar -xzf /tmp/glasstap-${GLASSTAP_QUAL_TAG:-v0.6.2}-src.tar.gz -C "$SRC_DIR"

if ! command -v cargo >/dev/null 2>&1; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.100.0 --profile minimal
fi
export PATH="$HOME/.cargo/bin:$PATH"
rustc --version
cargo --version
cd "$SRC_DIR"
export GLASSTAP_BUILD_COMMIT="$(cat /tmp/glasstap-${GLASSTAP_QUAL_TAG:-v0.6.2}-commit.txt 2>/dev/null || echo '')"
bash scripts/package-local.sh macos
BUILD_RC=$?
echo "MACOS_PACKAGE_EXIT_CODE=${BUILD_RC}"
if [ $BUILD_RC -ne 0 ]; then
  record FAIL "macos_dual_arch_package"
  echo "=== SUMMARY: PASS=${PASS} FAIL=${FAIL} SKIP=${SKIP} ==="
  exit 1
fi
record PASS "macos_dual_arch_package"
ls -lh "$SRC_DIR/dist/${GLASSTAP_QUAL_TAG:-v0.6.2}/"
if (cd "$SRC_DIR/dist/${GLASSTAP_QUAL_TAG:-v0.6.2}" && shasum -a 256 -c *.sha256); then
  record PASS "macos_archives_sha256_verify"
else
  record FAIL "macos_archives_sha256_verify"
fi

echo ""
echo "=== 2. COLD INSTALL FROM BUILT ARM64 ARCHIVE, NEWBIE DOCTOR & VAULT JOURNEY ==="
WORK="$HOME/gt_macos_qa"
CFG="$WORK/cfg"
CACHE="$WORK/cache"
VTEST="$WORK/vault_test"
BIN_DIR="$WORK/bin"
rm -rf "$WORK"
sudo rm -f /usr/local/bin/glasstap /usr/local/bin/gtap 2>/dev/null || true
mkdir -p "$WORK" "$CFG" "$CACHE" "$BIN_DIR" "$VTEST/secrets/sub" "$VTEST/project"
tar -xzf "$SRC_DIR/dist/${GLASSTAP_QUAL_TAG:-v0.6.2}/glasstap-${GLASSTAP_QUAL_TAG:-v0.6.2}-macos-arm64.tar.gz" -C "$WORK" glasstap
install -m 0755 "$WORK/glasstap" "$BIN_DIR/glasstap"
GG="$BIN_DIR/glasstap"
otool -L "$GG"
export NO_COLOR=1

run_cmd "glasstap --version" "$GG" --no-banner --version
if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "glasstap 0.6.2"; then
  record PASS "cli_version_062"
else
  record FAIL "cli_version_062" "$LAST_OUT"
fi

run_cmd "cold install" "$GG" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" install --no-copy --bin-dir "$BIN_DIR" --aliases
if [ $LAST_RC -eq 0 ] && [ -L "$BIN_DIR/gtap" ] && [ ! -e "$BIN_DIR/ggate" ] && [ ! -e "$BIN_DIR/glassgate" ]; then
  record PASS "cold_install_gtap_no_legacy_symlinks"
else
  record FAIL "cold_install_gtap_no_legacy_symlinks"
fi
GTAP="$BIN_DIR/gtap"

# Newbie check 1: doctor warns on missing root-owned File Vault binary with full-path sudo hint
run_cmd "doctor --json (before vault setup)" "$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" doctor --json
if [ $LAST_RC -eq 0 ]; then
  record PASS "doctor_json"
  if printf '%s' "$LAST_OUT" | python3 -c "import json,sys; d=json.load(sys.stdin); cs=[c for c in d.get('checks',[]) if c.get('name')=='File Vault (Root Privilege Plane)']; ok=bool(cs and cs[0].get('status')=='warn' and 'sudo ${GG} vault service install' in (cs[0].get('remediation') or '')); sys.exit(0 if ok else 1)"; then
    record PASS "newbie_doctor_warns_vault_with_full_path_hint"
  else
    record FAIL "newbie_doctor_warns_vault_with_full_path_hint" "$LAST_OUT"
  fi
else
  record FAIL "doctor_json"
fi

# Newbie check 2: unprivileged vault start -d fails closed with exact full-path sudo hint
run_cmd "unprivileged vault start -d" "$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" vault start -d
if [ $LAST_RC -ne 0 ] && printf '%s' "$LAST_OUT" | grep -q "sudo ${GG} vault service install"; then
  record PASS "newbie_unprivileged_vault_start_fails_closed_with_exact_hint"
else
  record FAIL "newbie_unprivileged_vault_start_fails_closed_with_exact_hint" "rc=$LAST_RC out=$LAST_OUT"
fi

echo ""
echo "=== 3. PROXY DAEMON, WEB PANEL (:18090), UI FIXES, REWRITES & MCP ==="
run_cmd "start -d" "$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" start -d --ui-port 18090 --http-port 18080 --socks-port 11080 --transparent-port 0 --strict-ports
[ $LAST_RC -eq 0 ] && record PASS "daemon_start_d" || record FAIL "daemon_start_d"
sleep 2

TOK=$("$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" token show --raw | tr -d '\r\n')
CA_PATH=$("$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" ca path | tr -d '\r\n')
[ "${#TOK}" -ge 32 ] && [ -f "$CA_PATH" ] && record PASS "token_and_ca_generated" || record FAIL "token_and_ca_generated"

BRAND_JSON=$(curl -sS http://127.0.0.1:18090/api/brand)
APP_NAME=$(printf '%s' "$BRAND_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("app_name") or d.get("brand",{}).get("app_name",""))')
[ "$APP_NAME" = "Glasstap" ] && record PASS "web_panel_brand_glasstap" || record FAIL "web_panel_brand_glasstap" "got=$APP_NAME"

CSS_BODY=$(curl -sS http://127.0.0.1:18090/app.css)
JS_BODY=$(curl -sS http://127.0.0.1:18090/app.js)
HTML_BODY=$(curl -sS http://127.0.0.1:18090/)
if printf '%s' "$CSS_BODY" | grep -q ':not(.toolbar-actions)' \
  && printf '%s' "$HTML_BODY" | grep -q 'vault-picker-expand' \
  && ! printf '%s' "$JS_BODY" | grep -q '(or run `gtap vault start -d`'; then
  record PASS "web_panel_vault_picker_and_toolbar_fixes_embedded"
else
  record FAIL "web_panel_vault_picker_and_toolbar_fixes_embedded"
fi

V_OFF=$(curl -sS -H "Authorization: Bearer ${TOK}" http://127.0.0.1:18090/api/vault/status)
echo "Vault observe (before start): $V_OFF"
if printf '%s' "$V_OFF" | python3 -c "import json,sys; d=json.load(sys.stdin); ok=(d.get('available') is False and d.get('root_binary_installed') is False and 'sudo ${GG} vault service install' in d.get('cli_hint','') and d.get('ephemeral_hint') is None); sys.exit(0 if ok else 1)"; then
  record PASS "web_panel_vault_offline_truthful_hint"
else
  record FAIL "web_panel_vault_offline_truthful_hint" "$V_OFF"
fi

C1=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18080 --cacert "$CA_PATH" https://example.com/)
C2=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:11080 --cacert "$CA_PATH" https://example.com/)
[ "$C1" = "200" ] && [ "$C2" = "200" ] && record PASS "live_proxy_https_and_socks5" || record FAIL "live_proxy_https_and_socks5" "c1=$C1 c2=$C2"

RW_ADD=$("$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" rewrites add --block --pattern example.org --json)
RW_LIVE=$(echo "$RW_ADD" | python3 -c 'import json,sys; print(str(json.load(sys.stdin).get("live_reloaded")).lower())')
RW_ID=$(echo "$RW_ADD" | python3 -c 'import json,sys; print(json.load(sys.stdin)["rule"]["id"])')
BLK=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18080 http://example.org/)
[ "$RW_LIVE" = "true" ] && [ "$BLK" = "403" ] && record PASS "cli_rewrite_hot_reload_blocks" || record FAIL "cli_rewrite_hot_reload_blocks" "live=$RW_LIVE code=$BLK"
"$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" rewrites remove "$RW_ID" --json >/dev/null 2>&1

MCP_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18090/mcp \
  -H "Authorization: Bearer ${TOK}" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"macos-qa","version":"1.0"}}}')
[ "$MCP_CODE" = "200" ] && record PASS "mcp_initialize" || record FAIL "mcp_initialize" "code=$MCP_CODE"

# Open Web UI in Safari for real macOS desktop screenshot
open -a Safari "http://127.0.0.1:18090/?token=${TOK}#tab=vault" 2>/dev/null || open "http://127.0.0.1:18090/?token=${TOK}#tab=vault" 2>/dev/null || true
osascript -e 'tell application "Safari" to activate' 2>/dev/null || true
sleep 4

echo ""
echo "=== 4. MACOS LOOPBACK NFSV3 FILE VAULT — NEWBIE SUDO SETUP, LAUNCHD, CONSENT & UNPROTECT ==="
echo "MACOS_VAULT_SECRET_V062" > "$VTEST/secrets/api.key"
echo "STRIPE_KEY=sk_live_MACOS_V062" > "$VTEST/project/.env"

if sudo -n true 2>/dev/null; then
  # Real newbie command from doctor: `sudo "$GG" vault service install`!
  run_cmd "newbie vault service install (launchd)" sudo "$GG" --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault service install
  if [ $LAST_RC -eq 0 ] && [ -f /usr/local/bin/glasstap ] && [ -L /usr/local/bin/gtap ] && [ "$(readlink /usr/local/bin/gtap)" = "/usr/local/bin/glasstap" ]; then
    record PASS "vault_launchd_service_install_and_gtap_alias"
  else
    record FAIL "vault_launchd_service_install_and_gtap_alias" "rc=$LAST_RC"
  fi
  sleep 3

  # Verify `sudo gtap --version` works under sudo secure_path!
  run_cmd "sudo gtap --version" sudo gtap --no-banner --version
  if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "glasstap 0.6.2"; then
    record PASS "sudo_gtap_works_under_secure_path"
  else
    record FAIL "sudo_gtap_works_under_secure_path" "$LAST_OUT"
  fi

  # Verify doctor now passes File Vault Readiness!
  run_cmd "doctor --json (after vault service install)" "$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" doctor --json
  if printf '%s' "$LAST_OUT" | python3 -c "import json,sys; d=json.load(sys.stdin); cs=[c for c in d.get('checks',[]) if c.get('name')=='File Vault (Root Privilege Plane)']; sys.exit(0 if (cs and cs[0].get('status')=='pass') else 1)"; then
    record PASS "doctor_vault_readiness_passes_after_service_install"
  else
    record FAIL "doctor_vault_readiness_passes_after_service_install" "$LAST_OUT"
  fi

  run_cmd "sudo gtap vault protect folder rw" sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault protect "$VTEST/secrets" --mode rw
  [ $LAST_RC -eq 0 ] && record PASS "vault_protect_folder" || record FAIL "vault_protect_folder"
  run_cmd "sudo gtap vault protect file ro" sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault protect "$VTEST/project/.env" --mode ro
  [ $LAST_RC -eq 0 ] && record PASS "vault_protect_single_file" || record FAIL "vault_protect_single_file"
  sleep 2

  V_ON=$(curl -sS -H "Authorization: Bearer ${TOK}" http://127.0.0.1:18090/api/vault/status)
  if printf '%s' "$V_ON" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("available") and len(d.get("status",{}).get("vaults",[]))==2 else 1)'; then
    record PASS "web_panel_vault_observe_online"
  else
    record FAIL "web_panel_vault_observe_online" "$V_ON"
  fi

  PANEL_OUT=$(sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault panel 2>&1)
  BOOT_TOK=$(printf '%s\n' "$PANEL_OUT" | grep -oE '#vault_token=[A-Za-z0-9_-]+' | head -n1 | cut -d= -f2)
  VP_CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8091/)
  EXCH=$(curl -sS -X POST http://127.0.0.1:8091/api/vault/session/exchange -H "Content-Type: application/json" -d "{\"bootstrap_token\":\"${BOOT_TOK}\"}")
  VSESS=$(printf '%s' "$EXCH" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("session_token") or d.get("token") or "")')
  [ "$VP_CODE" = "200" ] && [ "${#VSESS}" -ge 16 ] && record PASS "vault_approval_console_8091_auth" || record FAIL "vault_approval_console_8091_auth"

  # Directory listing (`ls -la`) on live loopback NFSv3 mount
  run_cmd "ls -la mounted vault" ls -la "$VTEST/secrets"
  if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "api.key"; then
    record PASS "vault_nfs_ls_la"
  else
    record FAIL "vault_nfs_ls_la" "$LAST_OUT"
  fi

  # Refresh Safari on #tab=vault while File Vault daemon is ONLINE so desktop screenshot shows live vaults
  open -a Safari "http://127.0.0.1:18090/?token=${TOK}#tab=vault" 2>/dev/null || true
  osascript -e 'tell application "Safari" to activate' 2>/dev/null || true
  sleep 3

  # Live Ctrl-C (SIGINT) abort verifies macOS NFSv3 intr mount option
  # Use python3 with explicit SIG_DFL because non-interactive bash sets SIGINT=SIG_IGN on background (&) jobs.
  python3 - "$VTEST/secrets/api.key" <<'PY' >/dev/null 2>&1 &
import signal, subprocess, sys
p = subprocess.Popen(["cat", sys.argv[1]], preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
signal.signal(signal.SIGINT, lambda s, f: p.send_signal(signal.SIGINT))
sys.exit(p.wait())
PY
  INTR_PID=$!
  INTR_REQ=""
  for _ in $(seq 1 35); do
    INTR_REQ=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | python3 -c 'import json,sys; p=json.load(sys.stdin).get("pending",[]); print(p[0]["id"] if p else "")' 2>/dev/null)
    [ -n "$INTR_REQ" ] && break
    sleep 0.2
  done
  if [ -n "$INTR_REQ" ]; then
    kill -INT "$INTR_PID" 2>/dev/null || true
    ABORTED=0
    for _ in $(seq 1 20); do
      if ! kill -0 "$INTR_PID" 2>/dev/null; then ABORTED=1; break; fi
      sleep 0.2
    done
    if [ "$ABORTED" -eq 0 ]; then
      # Fallback deny so script never hangs if kernel NFS cached intr
      curl -sS -X POST "http://127.0.0.1:8091/api/vault/requests/${INTR_REQ}/decide" \
        -H "Authorization: Bearer ${VSESS}" -H "Content-Type: application/json" \
        -d '{"decision":"deny_once"}' >/dev/null 2>&1 || true
      wait "$INTR_PID" 2>/dev/null || true
      record FAIL "vault_nfs_ctrl_c_intr_abort" "cat did not abort on SIGINT within 4s"
    else
      wait "$INTR_PID" 2>/dev/null || true
      record PASS "vault_nfs_ctrl_c_intr_abort"
    fi
  else
    kill "$INTR_PID" 2>/dev/null || true; wait "$INTR_PID" 2>/dev/null || true
    record FAIL "vault_nfs_ctrl_c_intr_abort" "no pending request"
  fi

  # Live DENY via :8091
  rm -f /tmp/mv_deny_out /tmp/mv_deny_rc
  (cat "$VTEST/secrets/api.key" >/tmp/mv_deny_out 2>&1; echo $? > /tmp/mv_deny_rc) &
  RPID=$!
  REQ_ID=""
  for _ in $(seq 1 35); do
    REQ_ID=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | python3 -c 'import json,sys; p=json.load(sys.stdin).get("pending",[]); print(p[0]["id"] if p else "")' 2>/dev/null)
    [ -n "$REQ_ID" ] && break
    sleep 0.2
  done
  if [ -n "$REQ_ID" ]; then
    curl -sS -X POST "http://127.0.0.1:8091/api/vault/requests/${REQ_ID}/decide" \
      -H "Authorization: Bearer ${VSESS}" -H "Content-Type: application/json" \
      -d '{"decision":"deny_once"}' >/dev/null
    wait "$RPID"
    DRC=$(cat /tmp/mv_deny_rc 2>/dev/null || echo 0)
    DOUT=$(cat /tmp/mv_deny_out 2>/dev/null || true)
    if [ "$DRC" != "0" ] && ! printf '%s' "$DOUT" | grep -q "MACOS_VAULT_SECRET_V062"; then
      record PASS "vault_consent_deny_via_web_console_8091"
    else
      record FAIL "vault_consent_deny_via_web_console_8091" "rc=$DRC out=$DOUT"
    fi
  else
    kill "$RPID" 2>/dev/null || true; wait "$RPID" 2>/dev/null || true
    record FAIL "vault_consent_deny_via_web_console_8091" "no pending request"
  fi

  # Live ALLOW via :8091
  rm -f /tmp/mv_allow_out /tmp/mv_allow_rc
  (cat "$VTEST/secrets/api.key" >/tmp/mv_allow_out 2>&1; echo $? > /tmp/mv_allow_rc) &
  RPID=$!
  REQ_ID=""
  for _ in $(seq 1 35); do
    REQ_ID=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | python3 -c 'import json,sys; p=json.load(sys.stdin).get("pending",[]); print(p[0]["id"] if p else "")' 2>/dev/null)
    [ -n "$REQ_ID" ] && break
    sleep 0.2
  done
  if [ -n "$REQ_ID" ]; then
    curl -sS -X POST "http://127.0.0.1:8091/api/vault/requests/${REQ_ID}/decide" \
      -H "Authorization: Bearer ${VSESS}" -H "Content-Type: application/json" \
      -d '{"decision":"allow_once"}' >/dev/null
    wait "$RPID"
    ARC=$(cat /tmp/mv_allow_rc 2>/dev/null || echo 1)
    AOUT=$(cat /tmp/mv_allow_out 2>/dev/null || true)
    if [ "$ARC" = "0" ] && printf '%s' "$AOUT" | grep -q "MACOS_VAULT_SECRET_V062"; then
      record PASS "vault_consent_allow_via_web_console_8091"
    else
      record FAIL "vault_consent_allow_via_web_console_8091" "rc=$ARC out=$AOUT"
    fi
  else
    kill "$RPID" 2>/dev/null || true; wait "$RPID" 2>/dev/null || true
    record FAIL "vault_consent_allow_via_web_console_8091" "no pending request"
  fi

  # Live ALLOW via `sudo gtap vault decide`
  rm -f /tmp/mv_cli_out /tmp/mv_cli_rc
  (cat "$VTEST/project/.env" >/tmp/mv_cli_out 2>&1; echo $? > /tmp/mv_cli_rc) &
  RPID=$!
  REQ_ID=""
  for _ in $(seq 1 35); do
    LIST_JSON=$(sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault list 2>/dev/null)
    REQ_ID=$(printf '%s' "$LIST_JSON" | python3 -c 'import json,sys; p=json.load(sys.stdin); print(p[0]["id"] if p else "")' 2>/dev/null)
    [ -n "$REQ_ID" ] && break
    sleep 0.2
  done
  if [ -n "$REQ_ID" ]; then
    sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault decide "$REQ_ID" allow >/dev/null
    wait "$RPID"
    CRC=$(cat /tmp/mv_cli_rc 2>/dev/null || echo 1)
    COUT=$(cat /tmp/mv_cli_out 2>/dev/null || true)
    if [ "$CRC" = "0" ] && printf '%s' "$COUT" | grep -q "STRIPE_KEY=sk_live_MACOS_V062"; then
      record PASS "vault_consent_allow_via_sudo_gtap_decide"
    else
      record FAIL "vault_consent_allow_via_sudo_gtap_decide" "rc=$CRC out=$COUT"
    fi
  else
    kill "$RPID" 2>/dev/null || true; wait "$RPID" 2>/dev/null || true
    record FAIL "vault_consent_allow_via_sudo_gtap_decide" "no pending request"
  fi

  run_cmd "vault unprotect folder" sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault unprotect "$VTEST/secrets"
  [ $LAST_RC -eq 0 ] && record PASS "vault_unprotect_folder" || record FAIL "vault_unprotect_folder"
  run_cmd "vault unprotect file" sudo gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault unprotect "$VTEST/project/.env"
  [ $LAST_RC -eq 0 ] && record PASS "vault_unprotect_file" || record FAIL "vault_unprotect_file"

  AKEY=$(cat "$VTEST/secrets/api.key" 2>&1)
  ENVF=$(cat "$VTEST/project/.env" 2>&1)
  if [ "$AKEY" = "MACOS_VAULT_SECRET_V062" ] && [ "$ENVF" = "STRIPE_KEY=sk_live_MACOS_V062" ]; then
    record PASS "vault_lossless_restore"
  else
    record FAIL "vault_lossless_restore" "akey=$AKEY envf=$ENVF"
  fi

  echo ""
  echo "=== 5. UNINSTALL WITH RUNNING DAEMON & ROOT-OWNED LAUNCHD/SYSTEM ITEMS ==="
  # Proxy daemon (:18090) AND vault launchd service + /usr/local/bin/{glasstap,gtap} are ALL still active!
  # 5a. Unprivileged uninstall with GLASSTAP_NO_ELEVATE=1 MUST stop proxy daemon, fail non-zero,
  #     and PRESERVE binary + symlink + manifest + cache!
  run_cmd "unprivileged uninstall --purge (GLASSTAP_NO_ELEVATE=1)" env GLASSTAP_NO_ELEVATE=1 "$GTAP" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" uninstall --purge
  UNINST_RC=$LAST_RC
  UNINST_OUT="$LAST_OUT"
  sleep 1
  PANEL_AFTER=$(curl -s -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:18090/api/health 2>/dev/null; true)
  if [ "$PANEL_AFTER" = "000" ]; then
    record PASS "uninstall_stops_running_daemon"
  else
    record FAIL "uninstall_stops_running_daemon" "still serving HTTP $PANEL_AFTER"
  fi
  if [ $UNINST_RC -ne 0 ] && [ -f "$GG" ] && [ -L "$BIN_DIR/gtap" ] && [ -f "$CFG/manifest.json" ] && [ -d "$CACHE" ] && printf '%s' "$UNINST_OUT" | grep -q "sudo "; then
    record PASS "uninstall_preserves_binary_and_prints_working_sudo_hint_on_pending_priv"
  else
    record FAIL "uninstall_preserves_binary_and_prints_working_sudo_hint_on_pending_priv" "rc=$UNINST_RC"
  fi

  # 5b. Elevated uninstall --purge removes LaunchDaemon, /usr/local/bin/{glasstap,gtap}, user binary, cache, config!
  run_cmd "elevated uninstall --purge" sudo "$GG" --no-banner --config-dir "$CFG" --cache-dir "$CACHE" uninstall --purge
  if [ $LAST_RC -eq 0 ] \
    && [ ! -e "$GG" ] \
    && [ ! -e "$BIN_DIR/gtap" ] \
    && [ ! -e "$CFG" ] \
    && [ ! -e "$CACHE" ] \
    && [ ! -e /Library/LaunchDaemons/io.glasstap.vault.plist ] \
    && [ ! -e /usr/local/bin/glasstap ] \
    && [ ! -e /usr/local/bin/gtap ]; then
    record PASS "elevated_uninstall_purge_zero_leftovers"
  else
    record FAIL "elevated_uninstall_purge_zero_leftovers" "rc=$LAST_RC"
  fi
else
  record SKIP "macos_vault_sudo" "no passwordless sudo"
fi

echo ""
echo "=== SUMMARY: PASS=${PASS} FAIL=${FAIL} SKIP=${SKIP} ==="
[ "$FAIL" -eq 0 ]
