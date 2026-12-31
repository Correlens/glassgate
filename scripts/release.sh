#!/usr/bin/env bash
set -euo pipefail

# Note: .github/workflows/release.yml is the canonical signed release pipeline
# (SHA256SUMS, keyless cosign v3 bundle, SLSA build provenance, verify-release).
# Use this script only for manual local Linux releases or fallback uploads.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

REPO_SLUG="Correlens/glasstap"
GH_BIN="${GH_BIN:-gh}"
RUST_BUILDER_IMAGE="${GLASSTAP_BUILDER_IMAGE:-rust:1.100-bookworm}"
ARCH="all"
FROM_ARTIFACT=""
UPLOAD_EXISTING=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh [OPTIONS]

Build (or verify prebuilt Bookworm artifacts), tag v<VERSION>, push main + tag,
and publish stripped Linux binary tarballs + SHA-256 checksums to GitHub Releases
on Correlens/glasstap.

Options:
  --arch ARCH           Target arch: all (default: x86_64 + arm64), x86_64 (amd64), or arm64 (aarch64)
  --from-artifact PATH  Publish an existing glasstap-v<ver>-linux-<arch>.tar.gz
                        (requires explicit --arch x86_64|arm64; skips container cargo build)
  --upload-existing     Upload built artifacts to existing tag v<VERSION> (skips re-tagging;
                        verifies code matches v<VERSION> outside scripts/ and docs)
  --dry-run             Verify version, changelog, and artifacts without tagging or uploading
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-artifact)
      [[ $# -ge 2 ]] || { echo "ERROR: --from-artifact requires a path" >&2; exit 2; }
      FROM_ARTIFACT="$2"
      shift 2
      ;;
    --arch)
      [[ $# -ge 2 ]] || { echo "ERROR: --arch requires a value" >&2; exit 2; }
      ARCH="$2"
      shift 2
      ;;
    --upload-existing)
      UPLOAD_EXISTING=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$ARCH" in
  all)              ARCHES=("x86_64" "arm64") ;;
  x86_64|amd64)     ARCHES=("x86_64") ;;
  arm64|aarch64)    ARCHES=("arm64") ;;
  *)
    echo "ERROR: unsupported --arch '$ARCH' (expected all, x86_64, or arm64)" >&2
    exit 2
    ;;
esac

if [[ -n "$FROM_ARTIFACT" && "${#ARCHES[@]}" -ne 1 ]]; then
  echo "ERROR: --from-artifact requires --arch x86_64 or --arch arm64" >&2
  exit 2
fi

VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION")"
[[ -n "$VERSION" ]] || { echo "ERROR: VERSION file is empty" >&2; exit 1; }
TAG="v${VERSION}"

CARGO_VERSION="$(python3 - "$REPO_ROOT/Cargo.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as fh:
    data = tomllib.load(fh)
print(data.get("package", {}).get("version", ""))
PY
)"
if [[ "$CARGO_VERSION" != "$VERSION" ]]; then
  echo "ERROR: Cargo.toml version ($CARGO_VERSION) != VERSION ($VERSION)" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

NOTES_FILE="$TMP_DIR/notes.md"
python3 - "$REPO_ROOT/CHANGELOG.md" "$VERSION" "$NOTES_FILE" <<'PY'
import re, sys
changelog, ver, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(changelog, encoding="utf-8").read()
m = re.search(rf"^## \[{re.escape(ver)}\][^\n]*\n(.*?)(?=^## \[|\Z)", text, re.M | re.S)
if not m or not m.group(1).strip():
    print(f"ERROR: CHANGELOG.md has no section for [{ver}]", file=sys.stderr)
    sys.exit(1)
open(out_path, "w", encoding="utf-8").write(m.group(1).strip() + "\n")
PY

verify_elf_arch() {
  local bin_path="$1" want_arch="$2"
  local e_machine
  e_machine="$(python3 - "$bin_path" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read(20)
if len(data) < 20 or data[:4] != b"\x7fELF":
    sys.exit(1)
endian = "<" if data[5] == 1 else ">"
print(struct.unpack(endian + "H", data[18:20])[0])
PY
)"
  case "$want_arch" in
    x86_64) [[ "$e_machine" == "62" ]] || { echo "ERROR: expected x86_64 ELF (e_machine=62), got $e_machine" >&2; exit 1; } ;;
    arm64)  [[ "$e_machine" == "183" ]] || { echo "ERROR: expected aarch64 ELF (e_machine=183), got $e_machine" >&2; exit 1; } ;;
  esac
}

ASSETS=()
HOST_ARCH="$(uname -m)"

build_and_package_arch() {
  local target_arch="$1"
  local asset_name="glasstap-${TAG}-linux-${target_arch}.tar.gz"
  local tarball="$TMP_DIR/$asset_name"
  local sha_file="${tarball}.sha256"

  if [[ -n "$FROM_ARTIFACT" ]]; then
    [[ -f "$FROM_ARTIFACT" ]] || { echo "ERROR: artifact not found: $FROM_ARTIFACT" >&2; exit 1; }
    cp "$FROM_ARTIFACT" "$tarball"
    if [[ -f "${FROM_ARTIFACT}.sha256" ]]; then
      local expected_sha
      expected_sha="$(awk '{print $1}' "${FROM_ARTIFACT}.sha256")"
      printf '%s  %s\n' "$expected_sha" "$tarball" | sha256sum -c -
    fi
  else
    command -v docker >/dev/null 2>&1 || { echo "ERROR: docker is required for Bookworm release builds" >&2; exit 1; }
    local out_dir="$TMP_DIR/out-${target_arch}"
    mkdir -p "$out_dir"
    if [[ "$target_arch" == "x86_64" ]]; then
      echo "==> Building stripped Debian Bookworm x86_64 binary (${VERSION}) in ${RUST_BUILDER_IMAGE}..."
      docker run --rm \
        -u "$(id -u):$(id -g)" \
        -e HOME=/tmp \
        -e CARGO_HOME=/tmp/cargo \
        -e CARGO_TARGET_DIR=/tmp/target \
        -v "$REPO_ROOT:/src:ro" \
        -v "$out_dir:/out" \
        -w /src \
        "$RUST_BUILDER_IMAGE" \
        bash -c 'set -euo pipefail; cargo test --locked; cargo build --release --locked; strip /tmp/target/release/glasstap; cp /tmp/target/release/glasstap /out/glasstap'
    else
      echo "==> Cross-compiling stripped Debian Bookworm arm64 (aarch64) binary (${VERSION}) in ${RUST_BUILDER_IMAGE}..."
      docker run --rm \
        -e CARGO_TARGET_DIR=/tmp/target \
        -v "$REPO_ROOT:/src:ro" \
        -v "$out_dir:/out" \
        -w /src \
        "$RUST_BUILDER_IMAGE" \
        bash -c 'set -euo pipefail
          apt-get update -qq
          DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross >/dev/null
          rustup target add aarch64-unknown-linux-gnu
          export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
          export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
          cargo build --release --locked --target aarch64-unknown-linux-gnu
          aarch64-linux-gnu-strip /tmp/target/aarch64-unknown-linux-gnu/release/glasstap
          cp /tmp/target/aarch64-unknown-linux-gnu/release/glasstap /out/glasstap'
    fi
    tar -czf "$tarball" -C "$out_dir" glasstap
  fi

  (cd "$TMP_DIR" && sha256sum "$asset_name" > "${asset_name}.sha256")
  local sha_value
  sha_value="$(awk '{print $1}' "$sha_file")"

  local verify_dir="$TMP_DIR/verify-${target_arch}"
  mkdir -p "$verify_dir"
  tar -xzf "$tarball" -C "$verify_dir" glasstap
  chmod +x "$verify_dir/glasstap"
  verify_elf_arch "$verify_dir/glasstap" "$target_arch"

  local can_exec=0
  if [[ "$target_arch" == "x86_64" && "$HOST_ARCH" == "x86_64" ]]; then
    can_exec=1
  elif [[ "$target_arch" == "arm64" && "$HOST_ARCH" == "aarch64" ]]; then
    can_exec=1
  fi
  if [[ "$can_exec" -eq 1 ]]; then
    local bin_version
    bin_version="$("$verify_dir/glasstap" --version)"
    echo "==> Verified ${target_arch} binary: $bin_version (sha256: $sha_value)"
    if [[ "$bin_version" != *"$VERSION"* ]]; then
      echo "ERROR: extracted binary --version ($bin_version) does not contain $VERSION" >&2
      exit 1
    fi
  else
    echo "==> Verified ${target_arch} ELF binary (cross-arch, sha256: $sha_value)"
  fi

  ASSETS+=("$tarball" "$sha_file")
}

for target_arch in "${ARCHES[@]}"; do
  build_and_package_arch "$target_arch"
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "==> Dry run complete (${#ARCHES[@]} arch(es) verified)"
  exit 0
fi

[[ -n "$GH_BIN" ]] && command -v "$GH_BIN" >/dev/null 2>&1 || { echo "ERROR: gh CLI (or GH_BIN override) is required to publish GitHub Releases" >&2; exit 1; }

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "ERROR: tracked working tree is dirty; commit before releasing" >&2
  exit 1
fi

if [[ "$UPLOAD_EXISTING" -eq 1 ]]; then
  git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null || {
    echo "ERROR: --upload-existing specified but tag $TAG does not exist" >&2
    exit 1
  }
  if [[ -n "$(git diff --name-only "$TAG" HEAD -- ':!scripts/' ':!README.md' ':!.gitignore')" ]]; then
    echo "ERROR: source files changed since $TAG; bump VERSION instead of using --upload-existing" >&2
    exit 1
  fi
  git push public main
else
  if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
    TAG_COMMIT="$(git rev-list -n 1 "$TAG")"
    HEAD_COMMIT="$(git rev-parse HEAD)"
    if [[ "$TAG_COMMIT" != "$HEAD_COMMIT" ]]; then
      echo "ERROR: tag $TAG points to $TAG_COMMIT, not HEAD ($HEAD_COMMIT)" >&2
      exit 1
    fi
  else
    git tag -a "$TAG" -m "Release ${TAG}"
  fi
  git push public main "$TAG"
fi

if "$GH_BIN" release view "$TAG" --repo "$REPO_SLUG" >/dev/null 2>&1; then
  echo "==> Updating existing GitHub Release ${TAG} on ${REPO_SLUG}..."
  "$GH_BIN" release upload "$TAG" "${ASSETS[@]}" --repo "$REPO_SLUG" --clobber
else
  echo "==> Creating GitHub Release ${TAG} on ${REPO_SLUG}..."
  "$GH_BIN" release create "$TAG" "${ASSETS[@]}" \
    --repo "$REPO_SLUG" \
    --title "Glasstap ${TAG}" \
    --notes-file "$NOTES_FILE"
fi

echo "==> Published ${TAG} (${ARCHES[*]}) to https://github.com/${REPO_SLUG}/releases/tag/${TAG}"
