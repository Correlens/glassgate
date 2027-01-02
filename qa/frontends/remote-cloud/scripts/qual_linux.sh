#!/usr/bin/env bash
set +e

echo "=== 0. LINUX ENVIRONMENT FINGERPRINT ==="
uname -a
cat /etc/os-release 2>/dev/null | head -n 6 || true
id
whoami
ls -la /dev/fuse 2>&1 || echo "NO_DEV_FUSE"
df -h / /tmp
nproc
HAS_SYSTEMD=0
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  HAS_SYSTEMD=1
fi
echo "HAS_SYSTEMD=${HAS_SYSTEMD}"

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

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1 || true
  apt-get install -y -qq --no-install-recommends bash curl ca-certificates tar gzip jq python3 fuse3 sudo passwd util-linux procps >/dev/null 2>&1 || true
elif command -v apk >/dev/null 2>&1; then
  apk update >/dev/null 2>&1 || true
  for pkg in bash curl ca-certificates tar gzip jq python3 fuse3 sudo shadow util-linux procps; do
    apk add --no-cache "$pkg" >/dev/null 2>&1 || true
  done
fi

TEST_USER="gtqa"
if [ "$(id -u)" -eq 0 ]; then
  if ! id "$TEST_USER" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd -m -s /bin/bash "$TEST_USER"
    elif command -v adduser >/dev/null 2>&1; then
      adduser -D -s /bin/bash "$TEST_USER"
    fi
  fi
  mkdir -p /etc/sudoers.d
  echo "${TEST_USER} ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/99-${TEST_USER}"
  chmod 0440 "/etc/sudoers.d/99-${TEST_USER}"
  AS_USER=(su -s /bin/bash "$TEST_USER" -c)
  USER_HOME="/home/${TEST_USER}"
  mkdir -p "$USER_HOME"
  chown "${TEST_USER}:${TEST_USER}" "$USER_HOME"
else
  TEST_USER="$(whoami)"
  AS_USER=(bash -c)
  USER_HOME="$HOME"
fi
TEST_UID=$(id -u "${TEST_USER}")
TEST_GID=$(id -g "${TEST_USER}")
echo "TEST_USER=${TEST_USER} (uid=${TEST_UID} gid=${TEST_GID}) USER_HOME=${USER_HOME}"

WORK="${USER_HOME}/gt_linux_qa"
CFG="${WORK}/cfg"
CACHE="${WORK}/cache"
BIN_DIR="${WORK}/bin"
VTEST="${WORK}/vault_test"
rm -rf "$WORK" /usr/local/bin/glasstap /usr/local/bin/gtap
mkdir -p "$WORK" "$CFG" "$CACHE" "$BIN_DIR" "$VTEST/secrets/sub" "$VTEST/project"
chown -R "${TEST_USER}:${TEST_USER}" "$WORK"

echo ""
echo "=== 1. COLD RELEASE ARCHIVE VERIFICATION, NEWBIE DOCTOR & VAULT SETUP JOURNEY ==="
ARCHIVE="/tmp/glasstap-${GLASSTAP_QUAL_TAG:-v0.6.2}-linux-x86_64.tar.gz"
if (cd /tmp && sha256sum -c glasstap-${GLASSTAP_QUAL_TAG:-v0.6.2}-linux-x86_64.tar.gz.sha256); then
  record PASS "artifact_sha256_verify"
else
  record FAIL "artifact_sha256_verify"
fi

tar -xzf "$ARCHIVE" -C "$WORK" glasstap
install -o "$TEST_USER" -g "$TEST_USER" -m 0755 "$WORK/glasstap" "$BIN_DIR/glasstap"
GG="$BIN_DIR/glasstap"

run_cmd "glasstap --version" "${AS_USER[@]}" "HOME=${USER_HOME} ${GG} --no-banner --version"
if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "glasstap 0.6.2"; then
  record PASS "cli_version_062"
else
  record FAIL "cli_version_062" "$LAST_OUT"
fi

run_cmd "cold install" "${AS_USER[@]}" "HOME=${USER_HOME} ${GG} --no-banner --config-dir ${CFG} --cache-dir ${CACHE} install --no-copy --bin-dir ${BIN_DIR} --aliases"
if [ $LAST_RC -eq 0 ] && [ -L "$BIN_DIR/gtap" ] && [ ! -e "$BIN_DIR/ggate" ] && [ ! -e "$BIN_DIR/glassgate" ]; then
  record PASS "cold_install_gtap_no_legacy_symlinks"
else
  record FAIL "cold_install_gtap_no_legacy_symlinks"
fi

# Newbie check 1: gtap doctor warns on missing root-owned File Vault binary & gives full-path sudo hint (outside container)
run_cmd "doctor --json (before vault setup)" "${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} doctor --json"
if [ $LAST_RC -eq 0 ]; then
  record PASS "doctor_json"
  IS_CTR=$(printf '%s' "$LAST_OUT" | jq -r '.context.is_container // false')
  echo "doctor context.is_container=${IS_CTR}"
  if [ "$IS_CTR" = "false" ]; then
    if printf '%s' "$LAST_OUT" | jq -e --arg exe "${GG}" '.checks[] | select(.name == "File Vault (Root Privilege Plane)") | .status == "warn" and (.remediation | contains("sudo " + $exe + " vault service install"))' >/dev/null 2>&1; then
      record PASS "newbie_doctor_warns_vault_with_full_path_hint"
    else
      record FAIL "newbie_doctor_warns_vault_with_full_path_hint" "$(printf '%s' "$LAST_OUT" | jq -c '.checks[] | select(.name | contains("Vault"))')"
    fi
  else
    record SKIP "newbie_doctor_warns_vault_with_full_path_hint" "container runtime detected"
  fi
else
  record FAIL "doctor_json"
fi

# Newbie check 2: unprivileged user-space `gtap vault start -d` fails closed (REQ-07) with exact full-path sudo hint
run_cmd "unprivileged vault start -d" "${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} vault start -d"
if [ $LAST_RC -ne 0 ] && printf '%s' "$LAST_OUT" | grep -q "sudo ${GG} vault service install"; then
  record PASS "newbie_unprivileged_vault_start_fails_closed_with_exact_hint"
else
  record FAIL "newbie_unprivileged_vault_start_fails_closed_with_exact_hint" "rc=$LAST_RC out=$LAST_OUT"
fi

echo ""
echo "=== 2. PROXY DAEMON, WEB PANEL (:18090), UI HYGIENE, REWRITES & MCP ==="
run_cmd "start -d" "${AS_USER[@]}" "HOME=${USER_HOME} GLASSTAP_NO_CAP_PROBE=1 ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} start -d --ui-port 18090 --http-port 18080 --socks-port 11080 --transparent-port 0 --strict-ports"
[ $LAST_RC -eq 0 ] && record PASS "daemon_start_d" || record FAIL "daemon_start_d"
sleep 2

run_cmd "gtap status" "${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} status"
if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "RUNNING" && printf '%s' "$LAST_OUT" | grep -q "File Vault"; then
  record PASS "status_running_and_vault_state"
else
  record FAIL "status_running_and_vault_state"
fi

TOK=$("${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} token show --raw" | tr -d '\r\n')
CA_PATH=$("${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} ca path" | tr -d '\r\n')
[ "${#TOK}" -ge 32 ] && [ -f "$CA_PATH" ] && record PASS "token_and_ca_generated" || record FAIL "token_and_ca_generated"

BRAND_JSON=$(curl -sS http://127.0.0.1:18090/api/brand)
APP_NAME=$(printf '%s' "$BRAND_JSON" | jq -r '.app_name // .brand.app_name // empty')
[ "$APP_NAME" = "Glasstap" ] && record PASS "web_panel_brand_glasstap" || record FAIL "web_panel_brand_glasstap" "got=$APP_NAME"

UI_OK=1
for p in / /app.css /app.js /brand/logo.svg /brand/favicon.svg /llms.txt /skill.md /api/health; do
  c=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:18090${p}")
  [ "$c" = "200" ] || UI_OK=0
done
[ "$UI_OK" -eq 1 ] && record PASS "web_panel_static_and_health" || record FAIL "web_panel_static_and_health"

# Verify UI fixes are actually compiled into the released binary's embedded assets
CSS_BODY=$(curl -sS http://127.0.0.1:18090/app.css)
JS_BODY=$(curl -sS http://127.0.0.1:18090/app.js)
HTML_BODY=$(curl -sS http://127.0.0.1:18090/)
if printf '%s' "$CSS_BODY" | grep -q ':not(.toolbar-actions)' \
  && printf '%s' "$HTML_BODY" | grep -q 'vault-picker-expand' \
  && printf '%s' "$HTML_BODY" | grep -q 'vault-picker-filter' \
  && ! printf '%s' "$JS_BODY" | grep -q '(or run `gtap vault start -d`'; then
  record PASS "web_panel_vault_picker_and_toolbar_fixes_embedded"
else
  record FAIL "web_panel_vault_picker_and_toolbar_fixes_embedded"
fi

# Verify /api/vault/status returns truthful full-path sudo hint (no bare broken sudo gtap)
V_OFF=$(curl -sS -H "Authorization: Bearer ${TOK}" http://127.0.0.1:18090/api/vault/status)
echo "Vault observe (before start): $V_OFF"
if printf '%s' "$V_OFF" | jq -e --arg exe "${GG}" '.available == false and .root_binary_installed == false and (.cli_hint | contains("sudo " + $exe + " vault service install")) and (.ephemeral_hint == null)' >/dev/null 2>&1; then
  record PASS "web_panel_vault_offline_truthful_hint"
else
  record FAIL "web_panel_vault_offline_truthful_hint" "$V_OFF"
fi

C1=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18080 --cacert "$CA_PATH" https://example.com/)
C2=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:11080 --cacert "$CA_PATH" https://example.com/)
[ "$C1" = "200" ] && [ "$C2" = "200" ] && record PASS "live_proxy_https_and_socks5" || record FAIL "live_proxy_https_and_socks5" "c1=$C1 c2=$C2"

RW_ADD=$("${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} rewrites add --block --pattern example.org --json" 2>/dev/null)
RW_ID=$(printf '%s' "$RW_ADD" | jq -r '.rule.id')
RW_LIVE=$(printf '%s' "$RW_ADD" | jq -r '.live_reloaded')
BLK=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18080 http://example.org/)
[ "$RW_LIVE" = "true" ] && [ "$BLK" = "403" ] && record PASS "cli_rewrite_hot_reload_blocks" || record FAIL "cli_rewrite_hot_reload_blocks" "live=$RW_LIVE code=$BLK"
"${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} rewrites remove ${RW_ID} --json" >/dev/null 2>&1

MCP_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18090/mcp \
  -H "Authorization: Bearer ${TOK}" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"linux-qa","version":"1.0"}}}')
[ "$MCP_CODE" = "200" ] && record PASS "mcp_initialize" || record FAIL "mcp_initialize" "code=$MCP_CODE"

echo ""
echo "=== 3. LINUX FILE VAULT (FUSE3) — NEWBIE SUDO SETUP, /usr/local/bin/gtap ALIAS, CONSENT & UNPROTECT ==="
echo "LINUX_VAULT_SECRET_V062" > "${VTEST}/secrets/api.key"
echo "STRIPE_KEY=sk_live_V062_SINGLE" > "${VTEST}/project/.env"
chown -R "${TEST_USER}:${TEST_USER}" "$VTEST"

# Run the exact newbie command from doctor: `sudo <user_bin> vault service install`
run_cmd "newbie vault service install" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" "$GG" --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault service install
if [ -f /usr/local/bin/glasstap ] && [ -L /usr/local/bin/gtap ] && [ "$(readlink /usr/local/bin/gtap)" = "/usr/local/bin/glasstap" ]; then
  record PASS "vault_service_install_creates_root_binary_and_gtap_alias"
else
  record FAIL "vault_service_install_creates_root_binary_and_gtap_alias" "rc=$LAST_RC"
fi

# Verify `sudo gtap --version` now resolves under sudo's secure_path!
run_cmd "sudo gtap --version (secure_path)" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --no-banner --version
if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "glasstap 0.6.2"; then
  record PASS "sudo_gtap_works_under_secure_path"
else
  record FAIL "sudo_gtap_works_under_secure_path" "$LAST_OUT"
fi

if [ "$HAS_SYSTEMD" -eq 1 ]; then
  sleep 2
  run_cmd "doctor --json (after vault service install)" "${AS_USER[@]}" "HOME=${USER_HOME} ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} doctor --json"
  if printf '%s' "$LAST_OUT" | jq -e '.checks[] | select(.name == "File Vault (Root Privilege Plane)") | .status == "pass"' >/dev/null 2>&1; then
    record PASS "doctor_vault_readiness_passes_after_service_install"
  else
    record FAIL "doctor_vault_readiness_passes_after_service_install" "$(printf '%s' "$LAST_OUT" | jq -c '.checks[] | select(.name | contains("Vault"))')"
  fi
fi

# Protect folder + single file using `sudo gtap` directly!
run_cmd "sudo gtap vault protect folder rw" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault protect "${VTEST}/secrets" --mode rw
[ $LAST_RC -eq 0 ] && record PASS "vault_protect_folder" || record FAIL "vault_protect_folder"

run_cmd "sudo gtap vault protect file ro" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault protect "${VTEST}/project/.env" --mode ro
[ $LAST_RC -eq 0 ] && record PASS "vault_protect_single_file" || record FAIL "vault_protect_single_file"

# If systemd wasn't active, start ephemeral daemon with `sudo gtap vault start -d`
if [ "$HAS_SYSTEMD" -eq 0 ]; then
  run_cmd "sudo gtap vault start -d" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault start -d
  [ $LAST_RC -eq 0 ] && record PASS "vault_start_d" || record FAIL "vault_start_d"
fi
sleep 2

V_ON=$(curl -sS -H "Authorization: Bearer ${TOK}" http://127.0.0.1:18090/api/vault/status)
echo "Vault observe (while running): $V_ON"
if printf '%s' "$V_ON" | jq -e '.available == true and (.status.vaults | length == 2)' >/dev/null 2>&1; then
  record PASS "web_panel_vault_observe_online"
else
  record FAIL "web_panel_vault_observe_online" "$V_ON"
fi

PANEL_OUT=$(sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault panel 2>&1)
BOOT_TOK=$(printf '%s\n' "$PANEL_OUT" | grep -oE '#vault_token=[A-Za-z0-9_-]+' | head -n1 | cut -d= -f2)
VP_CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8091/)
EXCH=$(curl -sS -X POST http://127.0.0.1:8091/api/vault/session/exchange -H "Content-Type: application/json" -d "{\"bootstrap_token\":\"${BOOT_TOK}\"}")
VSESS=$(printf '%s' "$EXCH" | jq -r '.session_token // .token // empty')
if [ "$VP_CODE" = "200" ] && [ "${#VSESS}" -ge 16 ]; then
  record PASS "vault_approval_console_8091_auth"
else
  record FAIL "vault_approval_console_8091_auth" "code=$VP_CODE exch=$EXCH"
fi

# Directory listing (`ls -al`) verifies readdirplus + stat attributes cleanly on live FUSE3 mount
run_cmd "ls -al mounted vault" "${AS_USER[@]}" "ls -al '${VTEST}/secrets'"
if [ $LAST_RC -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "api.key"; then
  record PASS "vault_fuse_ls_al_readdirplus"
else
  record FAIL "vault_fuse_ls_al_readdirplus" "$LAST_OUT"
fi

# Live Ctrl-C (SIGINT) abort verifies FUSE_INTERRUPT -> EINTR & immediate pending cleanup
# Use python3 with explicit SIG_DFL because non-interactive bash sets SIGINT=SIG_IGN on background (&) jobs.
rm -f /tmp/v_intr_rc
python3 - "${VTEST}/secrets/api.key" "${TEST_USER}" <<'PY' >/dev/null 2>&1 &
import os, pwd, signal, subprocess, sys
path, user = sys.argv[1], sys.argv[2]
pw = pwd.getpwnam(user)
def drop():
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
p = subprocess.Popen(["cat", path], preexec_fn=drop)
signal.signal(signal.SIGINT, lambda s, f: p.send_signal(signal.SIGINT))
rc = p.wait()
open("/tmp/v_intr_rc", "w").write(str(rc))
sys.exit(rc)
PY
INTR_PID=$!
INTR_REQ=""
for _ in $(seq 1 30); do
  INTR_REQ=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | jq -r '.pending[0].id // empty')
  [ -n "$INTR_REQ" ] && break
  sleep 0.2
done
if [ -n "$INTR_REQ" ]; then
  kill -INT "$INTR_PID" 2>/dev/null || true
  ABORTED=0
  for _ in $(seq 1 25); do
    if ! kill -0 "$INTR_PID" 2>/dev/null; then
      ABORTED=1
      break
    fi
    sleep 0.2
  done
  if [ "$ABORTED" -eq 0 ]; then
    for cp in $(pgrep -f "cat ${VTEST}/secrets/api.key" 2>/dev/null || true); do
      kill -TERM "$cp" 2>/dev/null || true
    done
    kill -TERM "$INTR_PID" 2>/dev/null || true
  fi
  wait "$INTR_PID" 2>/dev/null || true
  sleep 0.3
  INTR_RC=$(cat /tmp/v_intr_rc 2>/dev/null || echo none)
  PEND_LEFT=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | jq -r '.pending | length')
  if [ "$ABORTED" -eq 1 ] && [ "$PEND_LEFT" = "0" ]; then
    record PASS "vault_fuse_ctrl_c_eintr_clears_pending" "rc=${INTR_RC}"
  else
    record FAIL "vault_fuse_ctrl_c_eintr_clears_pending" "aborted=$ABORTED rc=${INTR_RC} pending_left=$PEND_LEFT"
  fi
else
  kill "$INTR_PID" 2>/dev/null || true; wait "$INTR_PID" 2>/dev/null || true
  record FAIL "vault_fuse_ctrl_c_eintr_clears_pending" "no pending request"
fi

# Live DENY via :8091
DENY_OUT="/tmp/v_deny_out.txt"
rm -f "$DENY_OUT" /tmp/v_deny_rc
("${AS_USER[@]}" "cat '${VTEST}/secrets/api.key'" >"$DENY_OUT" 2>&1; echo $? > /tmp/v_deny_rc) &
READER_PID=$!
REQ_ID=""
for _ in $(seq 1 30); do
  REQ_ID=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | jq -r '.pending[0].id // empty')
  [ -n "$REQ_ID" ] && break
  sleep 0.2
done
if [ -n "$REQ_ID" ]; then
  curl -sS -X POST "http://127.0.0.1:8091/api/vault/requests/${REQ_ID}/decide" \
    -H "Authorization: Bearer ${VSESS}" -H "Content-Type: application/json" \
    -d '{"decision":"deny_once"}' >/dev/null
  wait "$READER_PID"
  DRC=$(cat /tmp/v_deny_rc 2>/dev/null || echo 0)
  DOUT=$(cat "$DENY_OUT" 2>/dev/null || true)
  if [ "$DRC" != "0" ] && ! printf '%s' "$DOUT" | grep -q "LINUX_VAULT_SECRET_V062"; then
    record PASS "vault_consent_deny_via_web_console_8091"
  else
    record FAIL "vault_consent_deny_via_web_console_8091" "rc=$DRC out=$DOUT"
  fi
else
  kill "$READER_PID" 2>/dev/null || true; wait "$READER_PID" 2>/dev/null || true
  record FAIL "vault_consent_deny_via_web_console_8091" "no pending request"
fi

# Live ALLOW via :8091
ALLOW_OUT="/tmp/v_allow_out.txt"
rm -f "$ALLOW_OUT" /tmp/v_allow_rc
("${AS_USER[@]}" "cat '${VTEST}/secrets/api.key'" >"$ALLOW_OUT" 2>&1; echo $? > /tmp/v_allow_rc) &
READER_PID=$!
REQ_ID=""
for _ in $(seq 1 30); do
  REQ_ID=$(curl -sS -H "Authorization: Bearer ${VSESS}" http://127.0.0.1:8091/api/vault/state | jq -r '.pending[0].id // empty')
  [ -n "$REQ_ID" ] && break
  sleep 0.2
done
if [ -n "$REQ_ID" ]; then
  curl -sS -X POST "http://127.0.0.1:8091/api/vault/requests/${REQ_ID}/decide" \
    -H "Authorization: Bearer ${VSESS}" -H "Content-Type: application/json" \
    -d '{"decision":"allow_once"}' >/dev/null
  wait "$READER_PID"
  ARC=$(cat /tmp/v_allow_rc 2>/dev/null || echo 1)
  AOUT=$(cat "$ALLOW_OUT" 2>/dev/null || true)
  if [ "$ARC" = "0" ] && printf '%s' "$AOUT" | grep -q "LINUX_VAULT_SECRET_V062"; then
    record PASS "vault_consent_allow_via_web_console_8091"
  else
    record FAIL "vault_consent_allow_via_web_console_8091" "rc=$ARC out=$AOUT"
  fi
else
  kill "$READER_PID" 2>/dev/null || true; wait "$READER_PID" 2>/dev/null || true
  record FAIL "vault_consent_allow_via_web_console_8091" "no pending request"
fi

# Live ALLOW via `sudo gtap vault decide`
CLI_OUT="/tmp/v_cli_out.txt"
rm -f "$CLI_OUT" /tmp/v_cli_rc
("${AS_USER[@]}" "cat '${VTEST}/project/.env'" >"$CLI_OUT" 2>&1; echo $? > /tmp/v_cli_rc) &
READER_PID=$!
REQ_ID=""
for _ in $(seq 1 30); do
  LIST_JSON=$(sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault list 2>/dev/null)
  REQ_ID=$(printf '%s' "$LIST_JSON" | jq -r '.[0].id // empty' 2>/dev/null)
  [ -n "$REQ_ID" ] && break
  sleep 0.2
done
if [ -n "$REQ_ID" ]; then
  sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault decide "$REQ_ID" allow >/dev/null
  wait "$READER_PID"
  CRC=$(cat /tmp/v_cli_rc 2>/dev/null || echo 1)
  COUT=$(cat "$CLI_OUT" 2>/dev/null || true)
  if [ "$CRC" = "0" ] && printf '%s' "$COUT" | grep -q "STRIPE_KEY=sk_live_V062_SINGLE"; then
    record PASS "vault_consent_allow_via_sudo_gtap_decide"
  else
    record FAIL "vault_consent_allow_via_sudo_gtap_decide" "rc=$CRC out=$COUT"
  fi
else
  kill "$READER_PID" 2>/dev/null || true; wait "$READER_PID" 2>/dev/null || true
  record FAIL "vault_consent_allow_via_sudo_gtap_decide" "no pending request"
fi

# Unprotect & verify lossless restore
run_cmd "vault unprotect folder" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault unprotect "${VTEST}/secrets"
[ $LAST_RC -eq 0 ] && record PASS "vault_unprotect_folder" || record FAIL "vault_unprotect_folder"
run_cmd "vault unprotect file" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault unprotect "${VTEST}/project/.env"
[ $LAST_RC -eq 0 ] && record PASS "vault_unprotect_file" || record FAIL "vault_unprotect_file"

AKEY=$(cat "${VTEST}/secrets/api.key" 2>&1)
ENVF=$(cat "${VTEST}/project/.env" 2>&1)
if [ "$AKEY" = "LINUX_VAULT_SECRET_V062" ] && [ "$ENVF" = "STRIPE_KEY=sk_live_V062_SINGLE" ]; then
  record PASS "vault_lossless_restore"
else
  record FAIL "vault_lossless_restore" "akey=$AKEY envf=$ENVF"
fi

if [ "$HAS_SYSTEMD" -eq 1 ]; then
  run_cmd "vault service uninstall" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault service uninstall
  if [ $LAST_RC -eq 0 ] && [ ! -e /usr/local/bin/gtap ]; then
    record PASS "vault_service_uninstall_cleans_alias_symlink"
  else
    record FAIL "vault_service_uninstall_cleans_alias_symlink" "rc=$LAST_RC"
  fi
else
  run_cmd "vault stop" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" gtap --config-dir "$CFG" --cache-dir "$CACHE" --no-banner vault stop
  [ $LAST_RC -eq 0 ] && record PASS "vault_stop" || record FAIL "vault_stop"
  rm -f /usr/local/bin/gtap
fi
rm -f /usr/local/bin/glasstap

echo ""
echo "=== 4. UNINSTALL WITH RUNNING DAEMON & ROOT-OWNED MANIFEST ITEMS (REGRESSION GATE) ==="
# Install real system CA + /etc/profile.d/glasstap-ca.sh while proxy daemon is STILL RUNNING on :18090!
run_cmd "sudo ca install (adds root-owned manifest entries)" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" "$GG" --config-dir "$CFG" --cache-dir "$CACHE" --no-banner ca install
[ $LAST_RC -eq 0 ] && record PASS "ca_install_adds_privileged_entries" || record FAIL "ca_install_adds_privileged_entries"

# 4a. Non-root uninstall with elevation disabled MUST:
#   - stop the running proxy daemon on :18090
#   - fail non-zero because root-owned items remain
#   - PRESERVE binary, symlink, manifest, cache, and config (never saw off the branch!)
#   - print a working `sudo <full_bin_path> ... uninstall --purge` command!
run_cmd "unprivileged uninstall --purge (GLASSTAP_NO_ELEVATE=1)" "${AS_USER[@]}" "HOME=${USER_HOME} GLASSTAP_NO_ELEVATE=1 ${BIN_DIR}/gtap --no-banner --config-dir ${CFG} --cache-dir ${CACHE} uninstall --purge"
UNINST_RC=$LAST_RC
UNINST_OUT="$LAST_OUT"
sleep 1
PANEL_AFTER_UNINST=$(curl -s -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:18090/api/health 2>/dev/null; true)
echo "Panel HTTP status after uninstall (expect 000): ${PANEL_AFTER_UNINST}"
if [ "$PANEL_AFTER_UNINST" = "000" ]; then
  record PASS "uninstall_stops_running_daemon"
else
  record FAIL "uninstall_stops_running_daemon" "still serving HTTP $PANEL_AFTER_UNINST"
fi

if [ $UNINST_RC -ne 0 ] && [ -f "$GG" ] && [ -L "$BIN_DIR/gtap" ] && [ -f "$CFG/manifest.json" ] && [ -d "$CACHE" ] && printf '%s' "$UNINST_OUT" | grep -q "sudo ${GG}"; then
  record PASS "uninstall_preserves_binary_and_prints_working_sudo_hint_on_pending_priv"
else
  record FAIL "uninstall_preserves_binary_and_prints_working_sudo_hint_on_pending_priv" "rc=$UNINST_RC bin=$(test -f "$GG" && echo yes || echo no) link=$(test -L "$BIN_DIR/gtap" && echo yes || echo no)"
fi

# 4b. Now execute the elevated uninstall using the preserved binary -> MUST clean EVERYTHING!
run_cmd "elevated uninstall --purge" sudo -H env SUDO_USER="${TEST_USER}" SUDO_UID="${TEST_UID}" SUDO_GID="${TEST_GID}" "$GG" --config-dir "$CFG" --cache-dir "$CACHE" --no-banner uninstall --purge
if [ $LAST_RC -eq 0 ] \
  && [ ! -e "$GG" ] \
  && [ ! -e "$BIN_DIR/gtap" ] \
  && [ ! -e "$CFG" ] \
  && [ ! -e "$CACHE" ] \
  && [ ! -e /etc/profile.d/glasstap-ca.sh ] \
  && [ ! -e /usr/local/share/ca-certificates/glasstap-ca.crt ]; then
  record PASS "elevated_uninstall_purge_zero_leftovers"
else
  record FAIL "elevated_uninstall_purge_zero_leftovers" "rc=$LAST_RC prof=$(test -e /etc/profile.d/glasstap-ca.sh && echo LEFTOVER || echo ok) ca=$(test -e /usr/local/share/ca-certificates/glasstap-ca.crt && echo LEFTOVER || echo ok)"
fi

echo ""
echo "=== SUMMARY: PASS=${PASS} FAIL=${FAIL} SKIP=${SKIP} ==="
[ "$FAIL" -eq 0 ]
