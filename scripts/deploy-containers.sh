#!/usr/bin/env bash
# Deploy a glassgate build into running Glasscage containers:
#   1. Vendor the binary (amd64 + arm64) into the Glasscage checkout via its
#      scripts/update-glassgate-bin.sh (release download with sha256 verify,
#      --build-docker, or a local binary), which also refreshes VERSION + CA bundle.
#   2. Replace the live binary in the main devcontainer (/usr/local/bin/glassgate)
#      and restart the daemon via /usr/local/bin/sentinel.
#   3. Replace the live binary in the standalone sec-router (bind-mounted from the
#      vendored dir) and restart that container.
#   4. Verify version + UI health in both containers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null || true)"
REPO_SLUG="${GLASSGATE_UPSTREAM_REPO:-Correlens/glassgate}"

TAG=""
LOCAL_BIN=""
BUILD=0
GLASSCAGE_DIR="${GLASSCAGE_DIR:-$HOME/workspace/GitHub/glasscage}"
MAIN_CONTAINER="${GLASSGATE_MAIN_CONTAINER:-}"
ROUTER_CONTAINER="${GLASSGATE_ROUTER_CONTAINER:-}"
SKIP_MAIN=0
SKIP_ROUTER=0
VERIFY_ONLY=0
DRY_RUN=0

usage() {
  cat <<EOF
Usage: ./scripts/deploy-containers.sh [OPTIONS]

Deploy glassgate into running Glasscage containers (main devcontainer + sec-router)
from a GitHub release, a local binary, or a fresh docker build, then restart & verify.

Options:
  --tag TAG             GitHub release tag to deploy (default: v$VERSION from this checkout)
  --from-release        Force release-tarball deployment path (same as default with --tag)
  --binary PATH         Deploy a single local amd64 binary instead of a release
  --build               Build both arches from this checkout via update-glassgate-bin.sh --build-docker
  --main CONTAINER      Main devcontainer name (default: auto-discover)
  --router CONTAINER    Sec-router container name (default: auto-discover)
  --glasscage PATH      Glasscage checkout (default: $GLASSCAGE_DIR)
  --skip-main           Skip the main devcontainer
  --skip-router         Skip the sec-router container
  --verify-only         Only verify running versions & health (no vendoring, no restarts)
  --dry-run             Show the plan without touching anything
  -h, --help            Show this help message

Environment:
  GLASSGATE_MAIN_CONTAINER / GLASSGATE_ROUTER_CONTAINER   Preselect target containers.
  GLASSCAGE_DIR                                            Glasscage checkout path.
EOF
}

log() { echo "[*] $*"; }
ok()  { echo "[+] $*"; }
warn(){ echo "[!] $*" >&2; }
die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)           TAG="$2"; shift 2 ;;
    --from-release)  shift ;;
    --binary)        LOCAL_BIN="$2"; shift 2 ;;
    --build)         BUILD=1; shift ;;
    --main)          MAIN_CONTAINER="$2"; shift 2 ;;
    --router)        ROUTER_CONTAINER="$2"; shift 2 ;;
    --glasscage)     GLASSCAGE_DIR="$2"; shift 2 ;;
    --skip-main)     SKIP_MAIN=1; shift ;;
    --skip-router)   SKIP_ROUTER=1; shift ;;
    --verify-only)   VERIFY_ONLY=1; SKIP_MAIN=0; SKIP_ROUTER=0; shift ;;
    --dry-run)       DRY_RUN=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               usage >&2; die "unknown option: $1" ;;
  esac
done

command -v docker >/dev/null 2>&1 || die "docker is required"
[[ -n "$VERSION" ]] || die "VERSION file missing/empty in $REPO_ROOT"
[[ -d "$GLASSCAGE_DIR/.devcontainer" ]] || die "Glasscage checkout not found at $GLASSCAGE_DIR (set GLASSCAGE_DIR)"
UPDATE_BIN="$GLASSCAGE_DIR/scripts/update-glassgate-bin.sh"
[[ -x "$UPDATE_BIN" ]] || die "Glasscage updater script not found: $UPDATE_BIN"
BIN_DIR="$GLASSCAGE_DIR/.devcontainer/sentinel/bin"

# --- Container discovery ---------------------------------------------------------------
containers() { docker ps --format '{{.Names}}'; }

discover_main() {
  [[ -n "$MAIN_CONTAINER" ]] && { echo "$MAIN_CONTAINER"; return 0; }
  local c
  for c in $(containers); do
    if docker exec "$c" test -x /usr/local/bin/glassgate 2>/dev/null \
       && docker exec "$c" test -e /workspace/.devcontainer/sentinel 2>/dev/null; then
      echo "$c"; return 0
    fi
  done
  return 1
}

discover_router() {
  [[ -n "$ROUTER_CONTAINER" ]] && { echo "$ROUTER_CONTAINER"; return 0; }
  local c mounts
  for c in $(containers); do
    mounts="$(docker inspect "$c" --format '{{json .Mounts}}' 2>/dev/null || echo '[]')"
    if echo "$mounts" | grep -q '"Destination":"/glassgate"'; then
      echo "$c"; return 0
    fi
  done
  return 1
}

# --- Vendoring (single source of truth: Glasscage update script) -----------------------
vendor_release() {
  local tag="$1"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "Vendoring $REPO_SLUG $tag (amd64 + arm64, sha256-verified) via Glasscage updater..."
    echo "    would run: $UPDATE_BIN --from-release $tag"
    return 0
  fi
  log "Vendoring $REPO_SLUG $tag (amd64 + arm64, sha256-verified) via Glasscage updater..."
  "$UPDATE_BIN" --from-release "$tag"
}

vendor_build() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "Building & vendoring amd64 + arm64 from $REPO_ROOT via Glasscage updater..."
    echo "    would run: $UPDATE_BIN --build-docker $REPO_ROOT"
    return 0
  fi
  log "Building & vendoring amd64 + arm64 from $REPO_ROOT via Glasscage updater..."
  "$UPDATE_BIN" --build-docker "$REPO_ROOT"
}

vendor_local_binary() {
  local src="$1"
  [[ -f "$src" ]] || die "binary not found: $src"
  file "$src" | grep -q "ELF 64-bit" || die "not an ELF binary: $src"
  log "Vendoring local binary $(basename "$src") as glassgate-linux-amd64..."
  if [[ "$DRY_RUN" -eq 1 ]]; then return 0; fi
  mkdir -p "$BIN_DIR"
  install -m 0755 "$src" "$BIN_DIR/glassgate-linux-amd64"
  (cd "$BIN_DIR" && sha256sum glassgate-linux-amd64 > glassgate-linux-amd64.sha256)
  printf '%s\n' "$VERSION" > "$BIN_DIR/VERSION"
  host_ca="${GLASSGATE_HOST_CA:-${SENTINEL_HOST_CA:-$HOME/.config/glassgate/creds/ca/ca.crt}}"
  if [[ -f "$host_ca" ]]; then
    install -m 0644 "$host_ca" "$BIN_DIR/glassgate-ca.crt"
  fi
  ok "Vendored $BIN_DIR/glassgate-linux-amd64 ($(awk '{print $1}' "$BIN_DIR/glassgate-linux-amd64.sha256" | cut -c1-16)...)"
}

# --- Main devcontainer deployment --------------------------------------------------------
tcp_wait() {
  # Wait until host:port accepts TCP connections (bash /dev/tcp; retries a few times).
  local c="$1" host="$2" port="$3" tries="${4:-10}"
  local i
  for ((i = 0; i < tries; i++)); do
    if docker exec -u 0 "$c" bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

deploy_main() {
  local c="$1"
  log "Main devcontainer: $c"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "    would docker cp $BIN_DIR/glassgate-linux-amd64 -> $c:/usr/local/bin/glassgate"
    echo "    would docker exec -u 0 $c /usr/local/bin/sentinel restart"
    return 0
  fi
  local old_ver
  old_ver="$(docker exec -u 0 "$c" /usr/local/bin/glassgate --version 2>/dev/null || echo unknown)"
  log "Replacing /usr/local/bin/glassgate (was: $old_ver)..."
  docker cp "$BIN_DIR/glassgate-linux-amd64" "$c:/usr/local/bin/glassgate.new"
  docker exec -u 0 "$c" sh -c 'chown 0:0 /usr/local/bin/glassgate.new && chmod 0755 /usr/local/bin/glassgate.new && mv /usr/local/bin/glassgate.new /usr/local/bin/glassgate'
  log "Restarting sentinel daemon..."
  docker exec -u 0 "$c" /usr/local/bin/sentinel restart >/dev/null
  verify_main "$c"
}

verify_main() {
  local c="$1" ver owner
  ver="$(docker exec -u 0 "$c" /usr/local/bin/glassgate --version 2>/dev/null || true)"
  [[ "$ver" == *"$VERSION"* ]] || die "main container binary version '$ver' does not match $VERSION"
  owner="$(docker exec -u 0 "$c" stat -c '%U:%G' /usr/local/bin/glassgate 2>/dev/null || true)"
  [[ "$owner" == "root:root" ]] || die "main container /usr/local/bin/glassgate owned by '$owner' (expected root:root)"
  tcp_wait "$c" 127.0.0.1 8090 \
    || die "main container glassgate UI :8090 not accepting connections after restart"
  local pid
  pid="$(docker exec -u 0 "$c" pgrep -x glassgate | head -1 || true)"
  [[ -n "$pid" ]] || die "no glassgate process running in $c after restart"
  ok "Main container $c: glassgate $VERSION running (pid $pid, UI :8090)"
}

# --- Sec-router deployment ---------------------------------------------------------------
deploy_router() {
  local c="$1" host_src
  # The router bind-mounts the vendored binary read-only as /glassgate, so the
  # vendored file we just updated IS the router's binary; a container restart
  # re-execs it.
  host_src="$(docker inspect "$c" --format '{{json .Mounts}}' \
    | python3 -c 'import json,sys; print(next((m["Source"] for m in json.load(sys.stdin) if m.get("Destination")=="/glassgate"), ""))')"
  [[ -n "$host_src" ]] || die "could not resolve /glassgate bind-mount source for $c"
  log "Sec-router: $c (binary bind-mounted from $host_src)"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "    would docker restart $c (re-exec of the updated vendored binary)"
    return 0
  fi
  local running_sha vendored_sha
  running_sha="$(docker exec "$c" sha256sum /glassgate 2>/dev/null | awk '{print $1}' || true)"
  vendored_sha="$(awk '{print $1}' "$BIN_DIR/glassgate-linux-amd64.sha256")"
  if [[ "$running_sha" == "$vendored_sha" ]]; then
    log "Router binary already matches the vendored $VERSION build; restarting anyway to re-exec."
  fi
  docker restart "$c" >/dev/null
  verify_router "$c"
}

verify_router() {
  local c="$1" ver
  # The router's docker CMD chain runs apt-get + dnsmasq before exec'ing glassgate,
  # so the daemon can take over a minute to appear after a container restart.
  local pid i
  pid="$(docker exec "$c" pgrep -x glassgate | head -1 || true)"
  for ((i = 0; i < 90; i++)); do
    [[ -n "$pid" ]] && break
    sleep 2
    pid="$(docker exec "$c" pgrep -x glassgate | head -1 || true)"
  done
  [[ -n "$pid" ]] || die "no glassgate process running in $c after restart"
  ver="$(docker exec "$c" /glassgate --no-banner --version 2>/dev/null || true)"
  [[ "$ver" == *"$VERSION"* ]] || die "router container binary version '$ver' does not match $VERSION"
  if ! tcp_wait "$c" 127.0.0.1 8090 20; then
    warn "router UI :8090 not accepting connections yet (may still be booting)"
  fi
  ok "Router container $c: glassgate $VERSION running (pid $pid)"
}

# --- Plan ---------------------------------------------------------------------------------
MODE="release"
if [[ "$BUILD" -eq 1 ]]; then MODE="build"; fi
if [[ -n "$LOCAL_BIN" ]]; then MODE="binary"; fi
if [[ "$MODE" == "release" && -z "$TAG" ]]; then TAG="v${VERSION}"; fi

MAIN_C=""; ROUTER_C=""
if [[ "$SKIP_MAIN" -eq 0 ]]; then
  MAIN_C="$(discover_main || true)"
  [[ -n "$MAIN_C" ]] || warn "main devcontainer not discovered (use --main NAME or GLASSGATE_MAIN_CONTAINER)"
fi
if [[ "$SKIP_ROUTER" -eq 0 ]]; then
  ROUTER_C="$(discover_router || true)"
  [[ -n "$ROUTER_C" ]] || warn "sec-router not discovered (use --router NAME or GLASSGATE_ROUTER_CONTAINER)"
fi
[[ -n "$MAIN_C" || -n "$ROUTER_C" ]] || die "no target containers found"

echo "Glassgate container deploy"
echo "  version     : $VERSION"
echo "  mode        : $MODE${TAG:+ ($TAG)}"
echo "  glasscage   : $GLASSCAGE_DIR"
[[ -n "$MAIN_C" ]] && echo "  main        : $MAIN_C"
[[ -n "$ROUTER_C" ]] && echo "  router      : $ROUTER_C"
echo

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  [[ -n "$MAIN_C" ]] && verify_main "$MAIN_C" || log "main devcontainer not verified (not found)"
  [[ -n "$ROUTER_C" ]] && verify_router "$ROUTER_C" || log "sec-router not verified (not found)"
  ok "Verification complete ($VERSION)"
  exit 0
fi

case "$MODE" in
  release) vendor_release "$TAG" ;;
  build)   vendor_build ;;
  binary)  vendor_local_binary "$LOCAL_BIN" ;;
esac

[[ -x "$BIN_DIR/glassgate-linux-amd64" ]] || die "vendored binary missing after update step"
if [[ "$DRY_RUN" -ne 1 ]]; then
  vendored_sha="$(awk '{print $1}' "$BIN_DIR/glassgate-linux-amd64.sha256" 2>/dev/null || sha256sum "$BIN_DIR/glassgate-linux-amd64" | awk '{print $1}')"
  echo "  binary sha  : $vendored_sha"
  [[ "$(sha256sum "$BIN_DIR/glassgate-linux-amd64" | awk '{print $1}')" == "$vendored_sha" ]] \
    || die "vendored binary checksum mismatch"
fi

if [[ -n "$MAIN_C" ]]; then deploy_main "$MAIN_C"; else log "Skipping main devcontainer (--skip-main / not found)"; fi
if [[ -n "$ROUTER_C" ]]; then deploy_router "$ROUTER_C"; else log "Skipping sec-router (--skip-router / not found)"; fi

echo
ok "Deployed glassgate $VERSION${MAIN_C:+ → main:$MAIN_C}${ROUTER_C:+ → router:$ROUTER_C}"
