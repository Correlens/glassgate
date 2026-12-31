#!/usr/bin/env bash
# Build release archives locally. Never tags, pushes, or contacts GitHub Releases.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT="$ROOT/dist/v$VERSION"
TARGET="${1:-native}"
mkdir -p "$OUT"
package() {
  local binary="$1" os="$2" arch="$3" stage archive
  stage="$(mktemp -d)"
  archive="glasstap-v${VERSION}-${os}-${arch}.tar.gz"
  cp "$binary" "$stage/glasstap"
  chmod 755 "$stage/glasstap"
  cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/README.md" "$stage/"
  tar -czf "$OUT/$archive" -C "$stage" glasstap LICENSE NOTICE README.md
  rm -rf "$stage"
  if command -v sha256sum >/dev/null; then
    (cd "$OUT" && sha256sum "$archive" > "$archive.sha256")
  else
    (cd "$OUT" && shasum -a 256 "$archive" > "$archive.sha256")
  fi
  echo "Packaged: $OUT/$archive"
}
case "$TARGET" in
  native)
    cd "$ROOT"
    cargo build --release --locked
    case "$(uname -s)" in Linux) os=linux;; Darwin) os=macos;; *) echo 'Unsupported host OS' >&2; exit 2;; esac
    case "$(uname -m)" in x86_64) arch=x86_64;; aarch64|arm64) arch=arm64;; *) exit 2;; esac
    "$ROOT/target/release/glasstap" --no-banner --version
    package "$ROOT/target/release/glasstap" "$os" "$arch"
    ;;
  linux)
    command -v docker >/dev/null || { echo 'Docker is required for Bookworm builds' >&2; exit 2; }
    # Isolated container; source is read-only, build caches and output stay under dist/.
    COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
    docker run --rm --name "glasstap-build-$$" \
      -e GLASSTAP_BUILD_COMMIT="$COMMIT" \
      -e CARGO_HOME=/out/cargo -e CARGO_TARGET_DIR=/out/target \
      -v "$ROOT:/src:ro" -v "$OUT:/out" -w /src \
      "${GLASSTAP_BUILDER_IMAGE:-rust:1.100-bookworm}" bash -c '
        set -euo pipefail
        export PATH="/usr/local/cargo/bin:$PATH"
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross >/dev/null
        rustup target add aarch64-unknown-linux-gnu
        cargo build --release --locked
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
        export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
        cargo build --release --locked --target aarch64-unknown-linux-gnu
        cp /out/target/release/glasstap /out/glasstap-linux-x86_64
        cp /out/target/aarch64-unknown-linux-gnu/release/glasstap /out/glasstap-linux-arm64
        chmod 755 /out/glasstap-linux-*
        /out/glasstap-linux-x86_64 --no-banner --version
      '
    package "$OUT/glasstap-linux-x86_64" linux x86_64
    package "$OUT/glasstap-linux-arm64" linux arm64
    ;;
  macos)
    [[ "$(uname -s)" == Darwin ]] || { echo 'Blocked: macOS builds require an Apple SDK and macOS build host. Run this command on macOS.' >&2; exit 2; }
    cd "$ROOT"
    for target in aarch64-apple-darwin x86_64-apple-darwin; do
      rustup target add "$target"
      cargo build --release --locked --target "$target"
      case "$target" in aarch64-*) arch=arm64;; *) arch=x86_64;; esac
      package "$ROOT/target/$target/release/glasstap" macos "$arch"
    done
    ;;
  windows)
    command -v docker >/dev/null || { echo 'Docker is required for local Windows cross-builds (or use .github/workflows/build-windows-release-assets.yml).' >&2; exit 2; }
    COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
    EXE="glasstap-v${VERSION}-windows-x86_64.exe"
    docker run --rm --name "glasstap-win-build-$$" \
      -e GLASSTAP_BUILD_COMMIT="$COMMIT" \
      -e CARGO_TARGET_DIR=/tmp/target-win \
      -e CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
      -e CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
      -v "$ROOT:/src:ro" -v "$OUT:/out" -w /src \
      "${GLASSTAP_BUILDER_IMAGE:-rust:1.100-bookworm}" bash -c '
        set -euo pipefail
        export PATH="/usr/local/cargo/bin:$PATH"
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 nasm >/dev/null
        rustup target add x86_64-pc-windows-gnu
        cargo build --release --locked --target x86_64-pc-windows-gnu
        cp /tmp/target-win/x86_64-pc-windows-gnu/release/glasstap.exe "/out/'"$EXE"'"
        chown "$(stat -c "%u:%g" /out)" "/out/'"$EXE"'" || true
        rm -rf /tmp/target-win
      '
    if command -v sha256sum >/dev/null; then
      (cd "$OUT" && sha256sum "$EXE" > "$EXE.sha256")
    else
      (cd "$OUT" && shasum -a 256 "$EXE" > "$EXE.sha256")
    fi
    echo "Packaged: $OUT/$EXE"
    ;;
  *) echo 'Usage: scripts/package-local.sh [native|linux|macos|windows]' >&2; exit 2;;
esac
