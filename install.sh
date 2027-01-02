#!/usr/bin/env bash
# Glasstap installer for Linux and macOS.
# Works both as a remote one-liner (`curl -fsSL .../install.sh | bash`)
# and inside a local git checkout (`./install.sh [--build] [--aliases] ...`).
set -euo pipefail

DEFAULT_REPO="https://github.com/Correlens/glasstap.git"
RELEASE_API="https://api.github.com/repos/Correlens/glasstap/releases/latest"
DEFAULT_SRC_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/glasstap"
DEFAULT_REF="main"

REPO_URL="${GLASSTAP_REPO:-$DEFAULT_REPO}"
SRC_DIR="${GLASSTAP_DIR:-$DEFAULT_SRC_DIR}"
REF="${GLASSTAP_REF:-$DEFAULT_REF}"
UNAME_S="$(uname -s 2>/dev/null || echo Linux)"
UNAME_M="$(uname -m 2>/dev/null || echo x86_64)"

FORCE_BUILD=0
FORCE_SOURCE=0
SKIP_TESTS=0
APPLY_CAPS="auto"
INSTALL_DIR="${HOME}/.local/bin"
DO_UNINSTALL=0
KEEP_CACHE=0
PURGE_CONFIG=0
AUTOSTART=0
USE_SYSTEMD=0
USE_SYSTEMD_SYS=0
USE_LAUNCHD=0
USE_OPENRC=0
USE_RUNIT=0
USE_CRON=0
ENABLE_SVC=0
USE_VAULT_SERVICE=0
TRUST_CA=0
PROVISION_TOOLS=0
INSTALL_ALIASES=0
UPDATE_RC=0
NON_INTERACTIVE=0
SERVICE_FLAG_SET=0

usage() {
  cat <<'EOF'
Glasstap installer (Linux & macOS)
L7 egress inspector, policy/rewrite proxy, AI & DNS guard, and fail-closed File Vault.

Usage:
  curl -fsSL https://raw.githubusercontent.com/Correlens/glasstap/main/install.sh | bash
  ./install.sh [OPTIONS]

Options:
  --source           Clone/update source and compile with Cargo (even if a release exists)
  --dir PATH         Source checkout directory for remote installs (default: ~/.local/share/glasstap)
  --ref REF          Git branch or tag for remote installs (default: main)
  --repo URL         Git repository URL
  --build            Force a fresh release build via ./build.sh before installing
  --skip-tests       Pass --skip-tests to ./build.sh if building
  --caps             Attempt to set cap_net_admin+eip on the installed binary (Linux)
  --no-caps          Skip checking/restoring cap_net_admin+eip
  --prefix DIR       Install directory (default: ~/.local/bin)
  --autostart        Configure native OS autostart (systemd/launchd/openrc/runit/cron)
  --systemd          Install systemd user service
  --systemd-system   Install systemd system service (requires sudo)
  --launchd          Install macOS launchd service
  --openrc           Install OpenRC service (requires sudo)
  --runit            Install runit service (requires sudo)
  --cron             Install @reboot cron entry
  --enable           Enable & start the installed autostart service immediately
  --vault-service    Also install & start the separate root-owned File Vault service (systemd / launchd; requires sudo)
  --aliases          Add shell helper aliases (~/.zshrc on macOS/zsh, ~/.bash_aliases on bash)
  --update-rc        Ensure install directory is exported on PATH in your shell RC file
  --trust-ca         Trust Root CA across OS, browser NSS stores & tool env profiles
  --provision-tools  Auto-install certutil if missing when trusting CA
  --uninstall        Run manifest-driven uninstall (supports --keep-cache, --purge)
  --keep-cache       Keep ~/.cache/glasstap during --uninstall
  --purge            Remove ~/.config/glasstap during --uninstall
  -y, --yes          Non-interactive mode (accept defaults without prompting)
  -h, --help         Show this help message
EOF
}

find_sbin_tool() {
  local name="$1"
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
    return 0
  fi
  for d in /usr/sbin /sbin /usr/local/sbin; do
    if [[ -x "$d/$name" ]]; then
      echo "$d/$name"
      return 0
    fi
  done
  return 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) FORCE_SOURCE=1; shift ;;
    --dir) SRC_DIR="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --repo) REPO_URL="$2"; shift 2 ;;
    --build) FORCE_BUILD=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --caps) APPLY_CAPS="yes"; shift ;;
    --no-caps) APPLY_CAPS="no"; shift ;;
    --prefix) INSTALL_DIR="$2"; shift 2 ;;
    --autostart) AUTOSTART=1; SERVICE_FLAG_SET=1; shift ;;
    --systemd) USE_SYSTEMD=1; SERVICE_FLAG_SET=1; shift ;;
    --systemd-system) USE_SYSTEMD_SYS=1; SERVICE_FLAG_SET=1; shift ;;
    --launchd) USE_LAUNCHD=1; SERVICE_FLAG_SET=1; shift ;;
    --openrc) USE_OPENRC=1; SERVICE_FLAG_SET=1; shift ;;
    --runit) USE_RUNIT=1; SERVICE_FLAG_SET=1; shift ;;
    --cron) USE_CRON=1; SERVICE_FLAG_SET=1; shift ;;
    --enable) ENABLE_SVC=1; shift ;;
    --vault-service) USE_VAULT_SERVICE=1; shift ;;
    --aliases) INSTALL_ALIASES=1; shift ;;
    --update-rc) UPDATE_RC=1; shift ;;
    --trust-ca) TRUST_CA=1; shift ;;
    --provision-tools) PROVISION_TOOLS=1; shift ;;
    --uninstall) DO_UNINSTALL=1; shift ;;
    --keep-cache) KEEP_CACHE=1; shift ;;
    --purge) PURGE_CONFIG=1; shift ;;
    -y|--yes) NON_INTERACTIVE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

TARGET_BIN="$INSTALL_DIR/glasstap"
TARGET_ALIAS="$INSTALL_DIR/gtap"

detect_installed_binary_and_version() {
  local cand="" out="" ver=""
  if [[ -x "$TARGET_BIN" ]]; then
    cand="$TARGET_BIN"
  elif command -v glasstap >/dev/null 2>&1; then
    cand="$(command -v glasstap)"
  fi
  [[ -n "$cand" && -x "$cand" ]] || return 1
  out="$("$cand" --no-banner --version 2>/dev/null || "$cand" --version 2>/dev/null || true)"
  ver="$(printf '%s\n' "$out" | sed -n 's/.*\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*[-+0-9A-Za-z.]*\).*/\1/p' | head -n 1)"
  [[ -n "$ver" ]] || return 1
  printf '%s\t%s\n' "$cand" "$ver"
}

semver_cmp() {
  local a="${1#v}" b="${2#v}"
  local a_core="${a%%[-+]*}" b_core="${b%%[-+]*}"
  local a_pre=0 b_pre=0
  [[ "$a" == *-* ]] && a_pre=1
  [[ "$b" == *-* ]] && b_pre=1
  local a1 a2 a3 b1 b2 b3
  IFS='.' read -r a1 a2 a3 <<< "$a_core"
  IFS='.' read -r b1 b2 b3 <<< "$b_core"
  a1="${a1:-0}"; a2="${a2:-0}"; a3="${a3:-0}"
  b1="${b1:-0}"; b2="${b2:-0}"; b3="${b3:-0}"
  if (( 10#$a1 != 10#$b1 )); then
    (( 10#$a1 > 10#$b1 )) && echo 1 || echo -1
    return 0
  fi
  if (( 10#$a2 != 10#$b2 )); then
    (( 10#$a2 > 10#$b2 )) && echo 1 || echo -1
    return 0
  fi
  if (( 10#$a3 != 10#$b3 )); then
    (( 10#$a3 > 10#$b3 )) && echo 1 || echo -1
    return 0
  fi
  if (( a_pre != b_pre )); then
    (( a_pre < b_pre )) && echo 1 || echo -1
    return 0
  fi
  echo 0
}

can_prompt_user() {
  [[ "$NON_INTERACTIVE" -eq 0 ]] || return 1
  if [[ "${GLASSTAP_ASSUME_TTY:-0}" == "1" ]]; then
    return 0
  fi
  if [[ -n "$SCRIPT_DIR" && -t 0 ]]; then
    return 0
  fi
  if [[ -z "$SCRIPT_DIR" && -t 1 && -t 2 && -r /dev/tty && -w /dev/tty ]]; then
    return 0
  fi
  return 1
}

prompt_read() {
  local prompt_msg="$1" __out_var="$2" reply=""
  if [[ "${GLASSTAP_ASSUME_TTY:-0}" == "1" ]] || [[ -n "$SCRIPT_DIR" && -t 0 ]]; then
    read -r -p "$prompt_msg" reply || true
  else
    read -r -p "$prompt_msg" reply </dev/tty || true
  fi
  printf -v "$__out_var" '%s' "$reply"
}

confirm_install_or_update() {
  local new_ver="${1#v}" detected="" existing_bin="" installed_ver="" cmp=0 ans=""
  [[ -n "$new_ver" ]] || return 0
  detected="$(detect_installed_binary_and_version || true)"
  [[ -n "$detected" ]] || return 0
  IFS=$'\t' read -r existing_bin installed_ver <<< "$detected"
  [[ -n "$installed_ver" ]] || return 0

  cmp="$(semver_cmp "$new_ver" "$installed_ver")"
  if [[ "$cmp" -eq 1 ]]; then
    echo "==> Detected installed Glasstap v${installed_ver} at ${existing_bin} (available: v${new_ver})."
    if can_prompt_user; then
      prompt_read "==> Update Glasstap from v${installed_ver} to v${new_ver}? [Y/n] " ans
      case "${ans:-Y}" in
        [Nn]*)
          echo "==> Update cancelled (keeping Glasstap v${installed_ver})."
          exit 0
          ;;
      esac
    else
      echo "==> Updating Glasstap v${installed_ver} -> v${new_ver}..."
    fi
  elif [[ "$cmp" -eq 0 ]]; then
    echo "==> Detected Glasstap v${installed_ver} already installed at ${existing_bin}."
    if can_prompt_user && [[ "$FORCE_BUILD" -eq 0 ]]; then
      prompt_read "==> Reinstall Glasstap v${installed_ver} and refresh host integrations? [y/N] " ans
      case "${ans:-N}" in
        [Yy]*) ;;
        *)
          echo "==> Keeping existing Glasstap v${installed_ver}."
          exit 0
          ;;
      esac
    fi
  else
    echo "==> Detected newer Glasstap v${installed_ver} at ${existing_bin} (target: v${new_ver})."
    if can_prompt_user; then
      prompt_read "==> Downgrade Glasstap from v${installed_ver} to v${new_ver}? [y/N] " ans
      case "${ans:-N}" in
        [Yy]*) ;;
        *)
          echo "==> Downgrade cancelled (keeping Glasstap v${installed_ver})."
          exit 0
          ;;
      esac
    fi
  fi
}

# Remote / piped invocation (not inside a local Glasstap checkout)
if [[ -z "$SCRIPT_DIR" || ! -f "$SCRIPT_DIR/Cargo.toml" ]]; then
  if [[ "$DO_UNINSTALL" -eq 1 ]]; then
    if [[ -x "$TARGET_BIN" ]]; then
      U_ARGS=()
      [[ "$KEEP_CACHE" -eq 1 ]] && U_ARGS+=(--keep-cache)
      [[ "$PURGE_CONFIG" -eq 1 ]] && U_ARGS+=(--purge)
      exec "$TARGET_BIN" uninstall "${U_ARGS[@]}"
    fi
    echo "No installed glasstap binary found at $TARGET_BIN." >&2
    exit 1
  fi

  # macOS never silently falls back to a source build.
  macos_release_error() {
    printf 'Error: %s\n' "$1" >&2
    echo "Check https://github.com/Correlens/glasstap/releases/latest for macOS assets." >&2
    echo "To build explicitly with Xcode tools, Git and Rust/Cargo, replace '| bash' with '| bash -s -- --source'." >&2
    exit 1
  }

  REL_OS=""
  case "$UNAME_S" in Linux) REL_OS=linux ;; Darwin) REL_OS=macos ;; esac
  if [[ "$FORCE_SOURCE" -eq 0 && -n "$REL_OS" ]] && command -v curl >/dev/null 2>&1; then
    REL_ARCH=""
    case "$UNAME_M" in
      x86_64|amd64) REL_ARCH="x86_64" ;;
      aarch64|arm64) REL_ARCH="arm64" ;;
    esac
    if [[ -n "$REL_ARCH" ]]; then
      TAG_NAME="$(curl -fsSL "$RELEASE_API" 2>/dev/null | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
      if [[ "$REL_OS" == "macos" && ! "$TAG_NAME" =~ ^v[[:alnum:]][[:alnum:]._-]*$ ]]; then
        macos_release_error "Could not resolve a valid latest release tag."
      fi
      if [[ -n "$TAG_NAME" ]]; then
        confirm_install_or_update "$TAG_NAME"
        HAD_CAP_NET_ADMIN=0
        GETCAP_BIN="$(find_sbin_tool getcap || true)"
        if [[ "$REL_OS" == "linux" && -x "$TARGET_BIN" && -n "$GETCAP_BIN" ]]; then
          if "$GETCAP_BIN" "$TARGET_BIN" 2>/dev/null | grep -q "cap_net_admin"; then
            HAD_CAP_NET_ADMIN=1
          fi
        fi
        WAS_RUNNING=0
        if pgrep -x glasstap >/dev/null 2>&1; then
          WAS_RUNNING=1
        fi
        TMP_REL="$(mktemp -d)"
        trap 'rm -rf -- "$TMP_REL"' EXIT
        TAR_NAME="glasstap-${TAG_NAME}-${REL_OS}-${REL_ARCH}.tar.gz"
        BASE_DL="https://github.com/Correlens/glasstap/releases/download/${TAG_NAME}"
        if curl -fsSL "${BASE_DL}/${TAR_NAME}" -o "${TMP_REL}/${TAR_NAME}" 2>/dev/null; then
          if [[ "$REL_OS" == "macos" ]]; then
            if ! curl -fsSL "${BASE_DL}/${TAR_NAME}.sha256" -o "${TMP_REL}/${TAR_NAME}.sha256" 2>/dev/null; then
              macos_release_error "Required checksum not available for ${TAR_NAME}; nothing installed."
            fi
            EXPECTED_SHA="$(awk 'NR==1 { print tolower($1) }' "${TMP_REL}/${TAR_NAME}.sha256")"
            if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]]; then
              macos_release_error "Invalid SHA-256 checksum for ${TAR_NAME}; nothing installed."
            fi
            if ! ACTUAL_SHA="$(shasum -a 256 "${TMP_REL}/${TAR_NAME}" | awk '{ print $1 }')" ||
               [[ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
              macos_release_error "SHA-256 checksum mismatch for ${TAR_NAME}; nothing installed."
            fi
            echo "==> Verified SHA-256 for ${TAR_NAME}"
            if command -v cosign >/dev/null 2>&1; then
              if curl -fsSL "${BASE_DL}/SHA256SUMS" -o "${TMP_REL}/SHA256SUMS" 2>/dev/null && \
                 curl -fsSL "${BASE_DL}/SHA256SUMS.sigstore.json" -o "${TMP_REL}/SHA256SUMS.sigstore.json" 2>/dev/null; then
                cosign verify-blob \
                  --bundle "${TMP_REL}/SHA256SUMS.sigstore.json" \
                  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
                  --certificate-identity-regexp "^https://github\.com/Correlens/glasstap/\.github/workflows/release\.yml@refs/tags/${TAG_NAME}$" \
                  "${TMP_REL}/SHA256SUMS" >/dev/null
                echo "==> Verified cosign keyless signature for SHA256SUMS"
              fi
            else
              echo "==> Tip: Verify provenance with: gh attestation verify ${TAR_NAME} --repo Correlens/glasstap (see docs/VERIFY.md)"
            fi
            # Extract only the expected payload and do not write archive member paths.
            if ! tar -xOzf "${TMP_REL}/${TAR_NAME}" glasstap > "${TMP_REL}/glasstap" ||
               [[ ! -s "${TMP_REL}/glasstap" ]]; then
              macos_release_error "Missing glasstap binary in ${TAR_NAME}; nothing installed."
            fi
          else
            if ! curl -fsSL "${BASE_DL}/${TAR_NAME}.sha256" -o "${TMP_REL}/${TAR_NAME}.sha256" 2>/dev/null; then
              echo "Error: Required checksum not available for ${TAR_NAME}; nothing installed." >&2
              exit 1
            fi
            EXPECTED_SHA="$(awk 'NR==1 { print tolower($1) }' "${TMP_REL}/${TAR_NAME}.sha256")"
            if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]]; then
              echo "Error: Invalid SHA-256 checksum for ${TAR_NAME}; nothing installed." >&2
              exit 1
            fi
            if ! ACTUAL_SHA="$(sha256sum "${TMP_REL}/${TAR_NAME}" | awk '{ print $1 }')" ||
               [[ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
              echo "Error: SHA-256 checksum mismatch for ${TAR_NAME}; nothing installed." >&2
              exit 1
            fi
            echo "==> Verified SHA-256 for ${TAR_NAME}"
            if command -v cosign >/dev/null 2>&1; then
              if curl -fsSL "${BASE_DL}/SHA256SUMS" -o "${TMP_REL}/SHA256SUMS" 2>/dev/null && \
                 curl -fsSL "${BASE_DL}/SHA256SUMS.sigstore.json" -o "${TMP_REL}/SHA256SUMS.sigstore.json" 2>/dev/null; then
                cosign verify-blob \
                  --bundle "${TMP_REL}/SHA256SUMS.sigstore.json" \
                  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
                  --certificate-identity-regexp "^https://github\.com/Correlens/glasstap/\.github/workflows/release\.yml@refs/tags/${TAG_NAME}$" \
                  "${TMP_REL}/SHA256SUMS" >/dev/null
                echo "==> Verified cosign keyless signature for SHA256SUMS"
              fi
            else
              echo "==> Tip: Verify provenance with: gh attestation verify ${TAR_NAME} --repo Correlens/glasstap (see docs/VERIFY.md)"
            fi
            # Extract only the expected payload and do not write archive member paths.
            if ! tar -xOzf "${TMP_REL}/${TAR_NAME}" glasstap > "${TMP_REL}/glasstap" ||
               [[ ! -s "${TMP_REL}/glasstap" ]]; then
              echo "Error: Missing glasstap binary in ${TAR_NAME}; nothing installed." >&2
              exit 1
            fi
          fi
          chmod +x "${TMP_REL}/glasstap"
          mkdir -p "$INSTALL_DIR"
          mv -f "${TMP_REL}/glasstap" "$TARGET_BIN"
          rm -rf "$TMP_REL"
          trap - EXIT
          if can_prompt_user && [[ "$SERVICE_FLAG_SET" -eq 0 ]]; then
            prompt_read "==> Configure background daemon & OS autostart on login/boot? [y/N] " _svc
            case "${_svc:-N}" in
              [Yy]*)
                AUTOSTART=1
                prompt_read "==> Enable and start the autostart service now? [Y/n] " _en
                case "${_en:-Y}" in
                  [Yy]*) ENABLE_SVC=1 ;;
                esac
                if [[ "$USE_VAULT_SERVICE" -eq 0 ]]; then
                  prompt_read "==> Also install persistent root-owned File Vault service (requires sudo)? [y/N] " _vs
                  case "${_vs:-N}" in
                    [Yy]*) USE_VAULT_SERVICE=1 ;;
                  esac
                fi
                ;;
            esac
          fi
          REL_INST_ARGS=(install --no-copy --bin-dir "$INSTALL_DIR")
          [[ "$AUTOSTART" -eq 1 ]] && REL_INST_ARGS+=(--autostart)
          [[ "$USE_SYSTEMD" -eq 1 ]] && REL_INST_ARGS+=(--systemd)
          [[ "$USE_SYSTEMD_SYS" -eq 1 ]] && REL_INST_ARGS+=(--systemd-system)
          [[ "$USE_LAUNCHD" -eq 1 ]] && REL_INST_ARGS+=(--launchd)
          [[ "$USE_OPENRC" -eq 1 ]] && REL_INST_ARGS+=(--openrc)
          [[ "$USE_RUNIT" -eq 1 ]] && REL_INST_ARGS+=(--runit)
          [[ "$USE_CRON" -eq 1 ]] && REL_INST_ARGS+=(--cron)
          [[ "$ENABLE_SVC" -eq 1 ]] && REL_INST_ARGS+=(--enable)
          [[ "$USE_VAULT_SERVICE" -eq 1 ]] && REL_INST_ARGS+=(--vault-service)
          [[ "$INSTALL_ALIASES" -eq 1 || "$UPDATE_RC" -eq 1 || "$SERVICE_FLAG_SET" -eq 0 ]] && REL_INST_ARGS+=(--aliases)
          [[ "$TRUST_CA" -eq 1 ]] && REL_INST_ARGS+=(--trust-ca)
          [[ "$PROVISION_TOOLS" -eq 1 ]] && REL_INST_ARGS+=(--provision-tools)
          "$TARGET_BIN" "${REL_INST_ARGS[@]}"
          if [[ "$REL_OS" == "linux" ]] && { [[ "$APPLY_CAPS" == "yes" ]] || { [[ "$APPLY_CAPS" == "auto" ]] && [[ "$HAD_CAP_NET_ADMIN" -eq 1 ]]; }; }; then
            SETCAP_BIN="$(find_sbin_tool setcap || true)"
            if [[ -n "$SETCAP_BIN" ]]; then
              if [[ "$(id -u)" -eq 0 ]]; then
                "$SETCAP_BIN" cap_net_admin+eip "$TARGET_BIN"
              elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
                sudo "$SETCAP_BIN" cap_net_admin+eip "$TARGET_BIN" || true
              elif can_prompt_user && command -v sudo >/dev/null 2>&1; then
                sudo "$SETCAP_BIN" cap_net_admin+eip "$TARGET_BIN" || true
              else
                echo "==> Note: Restore CAP_NET_ADMIN for Transparent Host mode: sudo $SETCAP_BIN cap_net_admin+eip $TARGET_BIN"
              fi
            fi
          fi
          echo "==> Installed Glasstap ${TAG_NAME} (${REL_ARCH}) to $TARGET_BIN"
          if [[ "$WAS_RUNNING" -eq 1 && "$ENABLE_SVC" -eq 0 ]] && [[ -z "${GLASSTAP_CACHE_DIR:-}" && -z "${XDG_CACHE_HOME:-}" ]] && pgrep -x glasstap >/dev/null 2>&1; then
            echo "==> Notice: An existing glasstap daemon is running. Restart it to load ${TAG_NAME}:"
            echo "    gtap restart"
          else
            echo "    Next: gtap start -d && gtap doctor"
          fi
          if [[ "$USE_VAULT_SERVICE" -eq 0 ]]; then
            if [[ "$INSTALL_DIR" == "/usr/local/bin" || "$INSTALL_DIR" == "/usr/bin" ]]; then
              echo "    File Vault (optional, separate root/admin plane): sudo gtap vault service install"
            else
              echo "    File Vault (optional, separate root/admin plane): sudo $TARGET_BIN vault service install"
            fi
          fi
          if [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
            RC_HINT="$HOME/.bashrc"
            if [[ "$UNAME_S" == "Darwin" || "${SHELL:-}" == */zsh ]]; then
              RC_HINT="$HOME/.zshrc"
            fi
            echo "    Add $INSTALL_DIR to PATH: export PATH=\"$INSTALL_DIR:\$PATH\" (or re-run with --update-rc / reload $RC_HINT)"
          fi
          exit 0
        fi
        if [[ "$REL_OS" == "macos" ]]; then
          macos_release_error "Could not download macOS release asset ${TAR_NAME}; nothing installed."
        fi
        rm -rf "$TMP_REL"
        trap - EXIT
      fi
    fi
  fi

  if [[ "$FORCE_SOURCE" -eq 0 && "$REL_OS" == "macos" ]]; then
    macos_release_error "The macOS binary installer requires curl and an Apple silicon or Intel x86_64 Mac."
  fi

  # Linux fallback or explicit --source: clone/update and build locally.
  if ! command -v git >/dev/null 2>&1; then
    echo "Error: git is required to install Glasstap from source." >&2
    exit 1
  fi
  if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
    echo "Error: Rust 1.91+ (cargo and rustc) is required to build Glasstap from source. Install via https://rustup.rs" >&2
    exit 1
  fi
  RUSTC_VER="$(rustc --version 2>/dev/null | awk '{ print $2 }' || true)"
  RUSTC_MAJ="$(printf '%s' "$RUSTC_VER" | cut -d. -f1)"
  RUSTC_MIN="$(printf '%s' "$RUSTC_VER" | cut -d. -f2)"
  if [[ "$RUSTC_MAJ" =~ ^[0-9]+$ && "$RUSTC_MIN" =~ ^[0-9]+$ ]]; then
    if [[ "$RUSTC_MAJ" -lt 1 || ( "$RUSTC_MAJ" -eq 1 && "$RUSTC_MIN" -lt 91 ) ]]; then
      echo "Error: Glasstap requires Rust 1.91+ (edition 2024), found rustc ${RUSTC_VER}. Update via: rustup update stable (or https://rustup.rs)" >&2
      exit 1
    fi
  fi
  if [[ -d "$SRC_DIR/.git" ]]; then
    echo "==> Updating existing checkout in $SRC_DIR (ref: $REF)..."
    git -C "$SRC_DIR" fetch --depth 1 origin "$REF"
    git -C "$SRC_DIR" checkout -q "$REF" 2>/dev/null || git -C "$SRC_DIR" checkout -q -B "$REF" FETCH_HEAD
    git -C "$SRC_DIR" pull --ff-only origin "$REF" || true
  else
    mkdir -p "$(dirname "$SRC_DIR")"
    echo "==> Cloning Glasstap into $SRC_DIR..."
    git clone --depth 1 --branch "$REF" "$REPO_URL" "$SRC_DIR"
  fi
  SRC_ARGS=(--prefix "$INSTALL_DIR" --aliases --yes)
  [[ "$FORCE_BUILD" -eq 1 ]] && SRC_ARGS+=(--build)
  [[ "$SKIP_TESTS" -eq 1 ]] && SRC_ARGS+=(--skip-tests)
  [[ "$APPLY_CAPS" == "yes" ]] && SRC_ARGS+=(--caps)
  [[ "$APPLY_CAPS" == "no" ]] && SRC_ARGS+=(--no-caps)
  [[ "$AUTOSTART" -eq 1 ]] && SRC_ARGS+=(--autostart)
  [[ "$USE_SYSTEMD" -eq 1 ]] && SRC_ARGS+=(--systemd)
  [[ "$USE_SYSTEMD_SYS" -eq 1 ]] && SRC_ARGS+=(--systemd-system)
  [[ "$USE_LAUNCHD" -eq 1 ]] && SRC_ARGS+=(--launchd)
  [[ "$USE_OPENRC" -eq 1 ]] && SRC_ARGS+=(--openrc)
  [[ "$USE_RUNIT" -eq 1 ]] && SRC_ARGS+=(--runit)
  [[ "$USE_CRON" -eq 1 ]] && SRC_ARGS+=(--cron)
  [[ "$ENABLE_SVC" -eq 1 ]] && SRC_ARGS+=(--enable)
  [[ "$USE_VAULT_SERVICE" -eq 1 ]] && SRC_ARGS+=(--vault-service)
  [[ "$TRUST_CA" -eq 1 ]] && SRC_ARGS+=(--trust-ca)
  [[ "$PROVISION_TOOLS" -eq 1 ]] && SRC_ARGS+=(--provision-tools)
  exec "$SRC_DIR/install.sh" "${SRC_ARGS[@]}"
fi

cd "$SCRIPT_DIR"
RELEASE_BIN="$SCRIPT_DIR/target/release/glasstap"

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  U_ARGS=()
  [[ "$KEEP_CACHE" -eq 1 ]] && U_ARGS+=(--keep-cache)
  [[ "$PURGE_CONFIG" -eq 1 ]] && U_ARGS+=(--purge)
  if [[ -x "$TARGET_BIN" ]]; then
    "$TARGET_BIN" uninstall "${U_ARGS[@]}"
  elif [[ -x "$RELEASE_BIN" ]]; then
    "$RELEASE_BIN" uninstall "${U_ARGS[@]}"
  else
    echo "No installed binary found to run uninstall; remove $TARGET_BIN manually if present." >&2
  fi
  exit 0
fi

if [[ -f "$SCRIPT_DIR/VERSION" ]]; then
  LOCAL_NEW_VER="$(tr -d '[:space:]' < "$SCRIPT_DIR/VERSION")"
  confirm_install_or_update "$LOCAL_NEW_VER"
fi

NEEDS_BUILD="$FORCE_BUILD"
if [[ ! -x "$RELEASE_BIN" ]]; then
  NEEDS_BUILD=1
elif [[ -n "$(find "$SCRIPT_DIR/src" "$SCRIPT_DIR/assets" "$SCRIPT_DIR/VERSION" "$SCRIPT_DIR/Cargo.toml" -newer "$RELEASE_BIN" 2>/dev/null | head -n 1)" ]]; then
  NEEDS_BUILD=1
fi

if [[ "$NEEDS_BUILD" -eq 1 ]]; then
  BUILD_ARGS=()
  [[ "$SKIP_TESTS" -eq 1 ]] && BUILD_ARGS+=(--skip-tests)
  "$SCRIPT_DIR/build.sh" "${BUILD_ARGS[@]}"
fi

HAD_CAP_NET_ADMIN=0
GETCAP_BIN="$(find_sbin_tool getcap || true)"
SETCAP_BIN="$(find_sbin_tool setcap || true)"
if [[ "$UNAME_S" == "Linux" ]] && [[ -x "$TARGET_BIN" ]] && [[ -n "$GETCAP_BIN" ]]; then
  if "$GETCAP_BIN" "$TARGET_BIN" 2>/dev/null | grep -q "cap_net_admin"; then
    HAD_CAP_NET_ADMIN=1
  fi
fi

mkdir -p "$INSTALL_DIR"
WAS_RUNNING=0
if pgrep -x glasstap >/dev/null 2>&1; then
  WAS_RUNNING=1
fi

if [[ "$INSTALL_DIR" == "${HOME}/.local/bin" ]]; then
  echo "==> Atomically installing/upgrading via gtap update --from-local..."
  "$RELEASE_BIN" update --from-local "$RELEASE_BIN"
else
  echo "==> Atomically installing binary to $TARGET_BIN..."
  TMP_BIN="${TARGET_BIN}.upgrade.tmp.$$"
  cp "$RELEASE_BIN" "$TMP_BIN"
  chmod 0755 "$TMP_BIN"
  mv -f "$TMP_BIN" "$TARGET_BIN"
fi

if [[ ! -L "$TARGET_ALIAS" || "$(readlink "$TARGET_ALIAS")" != "$TARGET_BIN" ]]; then
  ln -sfn "$TARGET_BIN" "$TARGET_ALIAS"
fi

if can_prompt_user; then
  if [[ "$UNAME_S" == "Linux" ]] && [[ "$APPLY_CAPS" == "auto" ]] && [[ "$HAD_CAP_NET_ADMIN" -eq 0 ]]; then
    prompt_read "==> Grant CAP_NET_ADMIN (setcap cap_net_admin+eip) for Transparent Host mode? [Y/n] " _ans
    case "${_ans:-Y}" in
      [Yy]*) APPLY_CAPS="yes" ;;
      *) APPLY_CAPS="no" ;;
    esac
  fi
  if [[ "$SERVICE_FLAG_SET" -eq 0 ]]; then
    prompt_read "==> Configure background daemon & OS autostart on login/boot? [y/N] " _svc
    case "${_svc:-N}" in
      [Yy]*)
        AUTOSTART=1
        prompt_read "==> Enable and start the autostart service now? [Y/n] " _en
        case "${_en:-Y}" in
          [Yy]*) ENABLE_SVC=1 ;;
        esac
        if [[ "$USE_VAULT_SERVICE" -eq 0 ]]; then
          prompt_read "==> Also install persistent root-owned File Vault service (requires sudo)? [y/N] " _vs
          case "${_vs:-N}" in
            [Yy]*) USE_VAULT_SERVICE=1 ;;
          esac
        fi
        ;;
    esac
  fi
fi

INST_ARGS=(install --no-copy --bin-dir "$INSTALL_DIR")
[[ "$AUTOSTART" -eq 1 ]] && INST_ARGS+=(--autostart)
[[ "$USE_SYSTEMD" -eq 1 ]] && INST_ARGS+=(--systemd)
[[ "$USE_SYSTEMD_SYS" -eq 1 ]] && INST_ARGS+=(--systemd-system)
[[ "$USE_LAUNCHD" -eq 1 ]] && INST_ARGS+=(--launchd)
[[ "$USE_OPENRC" -eq 1 ]] && INST_ARGS+=(--openrc)
[[ "$USE_RUNIT" -eq 1 ]] && INST_ARGS+=(--runit)
[[ "$USE_CRON" -eq 1 ]] && INST_ARGS+=(--cron)
[[ "$ENABLE_SVC" -eq 1 ]] && INST_ARGS+=(--enable)
[[ "$USE_VAULT_SERVICE" -eq 1 ]] && INST_ARGS+=(--vault-service)
[[ "$INSTALL_ALIASES" -eq 1 || "$UPDATE_RC" -eq 1 ]] && INST_ARGS+=(--aliases)
[[ "$TRUST_CA" -eq 1 ]] && INST_ARGS+=(--trust-ca)
[[ "$PROVISION_TOOLS" -eq 1 ]] && INST_ARGS+=(--provision-tools)
"$TARGET_BIN" "${INST_ARGS[@]}"

SHOULD_CAP=0
if [[ "$UNAME_S" == "Linux" ]] && { [[ "$APPLY_CAPS" == "yes" ]] || { [[ "$APPLY_CAPS" == "auto" ]] && [[ "$HAD_CAP_NET_ADMIN" -eq 1 ]]; }; }; then
  SHOULD_CAP=1
fi

if [[ "$SHOULD_CAP" -eq 1 ]]; then
  if [[ -z "$SETCAP_BIN" ]]; then
    echo "==> Note: 'setcap' not found (install libcap2-bin / libcap) to apply CAP_NET_ADMIN."
  elif [[ "$(id -u)" -eq 0 ]]; then
    "$SETCAP_BIN" cap_net_admin+eip "$TARGET_BIN"
    echo "==> Applied cap_net_admin+eip to $TARGET_BIN"
  elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo "$SETCAP_BIN" cap_net_admin+eip "$TARGET_BIN"
    echo "==> Applied cap_net_admin+eip to $TARGET_BIN (via sudo)"
  elif [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
    echo "==> Restoring cap_net_admin+eip for Transparent Host mode (requires sudo)..."
    sudo "$SETCAP_BIN" cap_net_admin+eip "$TARGET_BIN" || {
      echo "Note: Run manually if needed: sudo $SETCAP_BIN cap_net_admin+eip $TARGET_BIN"
    }
  else
    echo "==> Note: Transparent Host mode requires CAP_NET_ADMIN on the upgraded binary."
    echo "    Run: sudo $SETCAP_BIN cap_net_admin+eip $TARGET_BIN"
  fi
fi

echo "==> Installed successfully:"
"$TARGET_BIN" --version
ls -la "$TARGET_BIN" "$TARGET_ALIAS"

if [[ "$WAS_RUNNING" -eq 1 && "$ENABLE_SVC" -eq 0 ]] && [[ -z "${GLASSTAP_CACHE_DIR:-}" && -z "${XDG_CACHE_HOME:-}" ]] && pgrep -x glasstap >/dev/null 2>&1; then
  echo "==> Notice: An existing glasstap daemon is running. Restart it to load the new version:"
  echo "    gtap restart"
fi
if [[ "$USE_VAULT_SERVICE" -eq 0 ]]; then
  if [[ "$INSTALL_DIR" == "/usr/local/bin" || "$INSTALL_DIR" == "/usr/bin" ]]; then
    echo "    File Vault (optional, separate root/admin plane): sudo gtap vault service install"
  else
    echo "    File Vault (optional, separate root/admin plane): sudo $TARGET_BIN vault service install"
  fi
fi
