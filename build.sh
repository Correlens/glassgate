#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PROFILE="release"
RUN_TESTS=1

usage() {
  cat <<'EOF'
Usage: ./build.sh [OPTIONS]

Build Glassgate with optional JS syntax check and Rust test suite.

Options:
  --debug        Build debug binary (target/debug/glassgate) instead of release
  --skip-tests   Skip running `cargo test` before building
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug)
      PROFILE="debug"
      shift
      ;;
    --skip-tests)
      RUN_TESTS=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

VERSION="$(tr -d '[:space:]' < "$SCRIPT_DIR/VERSION" 2>/dev/null || echo "dev")"
GIT_HASH="$(git rev-parse --short HEAD 2>/dev/null || echo "nogit")"

echo "==> Glassgate build (v${VERSION}, git ${GIT_HASH}, profile=${PROFILE})"

if command -v node >/dev/null 2>&1; then
  echo "==> Checking Web UI JavaScript syntax (assets/static/app.js)..."
  node --check "$SCRIPT_DIR/assets/static/app.js"
fi

if [[ "$RUN_TESTS" -eq 1 ]]; then
  echo "==> Running Rust test suite (cargo test)..."
  cargo test
fi

if [[ "$PROFILE" == "release" ]]; then
  echo "==> Compiling optimized release binary (cargo build --release)..."
  cargo build --release
  BIN_PATH="$SCRIPT_DIR/target/release/glassgate"
else
  echo "==> Compiling debug binary (cargo build)..."
  cargo build
  BIN_PATH="$SCRIPT_DIR/target/debug/glassgate"
fi

BIN_SIZE="$(du -h "$BIN_PATH" | awk '{print $1}')"
echo "==> Build complete: $BIN_PATH ($BIN_SIZE)"
"$BIN_PATH" --version
