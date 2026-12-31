#!/usr/bin/env python3
"""Exercise the release selection and failure paths without network or real binaries."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
CURL = """#!/bin/bash
set -eu
url=""; dest=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -fsSL) shift ;;
    -o) dest="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) exit 99 ;;
  esac
done
printf '%s\\n' "$url" >> "$TEST_LOG"
case "$url" in
  https://api.github.com/repos/Correlens/glasstap/releases/latest)
    case "$CASE" in
      noapi) exit 22 ;;
      badtag) printf '{"tag_name": "../invalid"}\\n' ;;
      *) printf '{"tag_name": "v0.5.0"}\\n' ;;
    esac ;;
  https://github.com/Correlens/glasstap/releases/download/v0.5.0/*.tar.gz)
    [ "$CASE" != missing ] || exit 22
    case "$CASE" in
      badtar) cp "$ASSETS/badtar-${url##*/}" "$dest" ;;
      *) cp "$ASSETS/${url##*/}" "$dest" ;;
    esac ;;
  https://github.com/Correlens/glasstap/releases/download/v0.5.0/*.tar.gz.sha256)
    case "$CASE" in
      nochecksum) exit 22 ;;
      bad) printf '%064d  archive\\n' 0 > "$dest" ;;
      malformed) printf 'not-a-checksum\\n' > "$dest" ;;
      badtar) cp "$ASSETS/badtar-${url##*/}" "$dest" ;;
      upper) tr 'a-f' 'A-F' < "$ASSETS/${url##*/}" > "$dest" ;;
      *) cp "$ASSETS/${url##*/}" "$dest" ;;
    esac ;;
  *) exit 99 ;;
esac
"""


SHASUM_STUB = """if [ "$1" = "-a" ] && [ "$2" = "256" ]; then shift 2; fi
if command -v sha256sum >/dev/null 2>&1; then exec sha256sum "$@"; fi
exec python3 -c 'import hashlib,sys;[print(hashlib.sha256(open(p,"rb").read()).hexdigest()+"  "+p) for p in sys.argv[1:]]' "$@"
"""


def tool(path, body):
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(0o755)


def run(os_name, arch, scenario, expected, *, keep_old=False, source=False, rustc_version="1.91.0"):
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        tools = work / "bin"
        tools.mkdir()
        (work / "tmp").mkdir()
        (work / "home").mkdir()
        (tools / "curl").write_text(CURL)
        (tools / "curl").chmod(0o755)
        tool(tools / "uname", 'case "$1" in -s) echo "$OS_STUB";; -m) echo "$ARCH_STUB";; esac\n')
        tool(tools / "git", 'echo source-git >> "$TEST_LOG"; exit 42\n')
        tool(tools / "cargo", 'echo unexpected-cargo >> "$TEST_LOG"; exit 45\n')
        tool(tools / "rustc", 'echo "rustc $RUSTC_STUB (stub)"\n')
        tool(tools / "shasum", SHASUM_STUB)
        body = b'#!/bin/bash\nprintf "fixture %s\\n" "$*" >> "$TEST_LOG"\n'
        asset_os = "linux" if os_name == "Linux" else "macos"
        asset_name = f"glasstap-v0.5.0-{asset_os}-{arch}.tar.gz"
        archive = work / asset_name
        with tarfile.open(archive, "w:gz") as tar:
            for member_name, payload, mode in [
                ("glasstap", body, 0o755),
                ("LICENSE", b"Apache-2.0\n", 0o644),
                ("../evil-traversal-test", b"nope\n", 0o644),
            ]:
                metadata = tarfile.TarInfo(member_name)
                metadata.size = len(payload)
                metadata.mode = mode
                tar.addfile(metadata, io.BytesIO(payload))
        archive.with_suffix(".gz.sha256").write_text(
            hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + asset_name + "\n"
        )
        badtar_archive = work / f"badtar-{asset_name}"
        with tarfile.open(badtar_archive, "w:gz") as tar:
            metadata = tarfile.TarInfo("README.md")
            metadata.size = 6
            metadata.mode = 0o644
            tar.addfile(metadata, io.BytesIO(b"hello\n"))
        (work / f"badtar-{asset_name}.sha256").write_text(
            hashlib.sha256(badtar_archive.read_bytes()).hexdigest() + "  " + asset_name + "\n"
        )
        log = work / "fetch.log"
        home = work / "home"
        installed = home / ".local/bin/glasstap"
        if keep_old:
            installed.parent.mkdir(parents=True)
            installed.write_bytes(b"untouched\n")
        env = dict(PATH=f"{tools}:/usr/bin:/bin", HOME=str(home), TMPDIR=str(work / "tmp"),
                   TEST_LOG=str(log), OS_STUB=os_name, ARCH_STUB=arch, CASE=scenario, ASSETS=str(work), RUSTC_STUB=rustc_version)
        result = subprocess.run(
            ["/bin/bash", "-s", "--", *(["--source"] if source else [])],
            input=INSTALLER.read_text(), text=True, capture_output=True, env=env, check=False,
        )
        stdout, stderr = result.stdout, result.stderr
        requests = log.read_text() if log.exists() else ""
        if expected == "success":
            assert result.returncode == 0 and installed.read_bytes() == body, (stdout, stderr)
            assert f"/{asset_name}\n" in requests, requests
            assert f"fixture install --no-copy --bin-dir {home / '.local/bin'} --aliases\n" in requests, requests
            assert not (work / "evil-traversal-test").exists()
            assert not (home / ".local/bin/evil-traversal-test").exists()
        elif expected == "source":
            assert result.returncode == 42 and "source-git\n" in requests, (stdout, stderr, requests)
        else:
            assert result.returncode == 1 and expected in stderr, (stdout, stderr)
            assert b"untouched\n" == installed.read_bytes() if keep_old else not installed.exists()
        assert "unexpected-cargo" not in requests
        assert ("source-git" in requests) == (expected == "source")
        assert not list((work / "tmp").iterdir()), "release temp directory was not cleaned"
        print(f"PASS {os_name} {arch}: {scenario} => {expected}")


def run_version_prompt(os_name, arch, installed_ver, answer, expected_outcome):
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        tools = work / "bin"
        tools.mkdir()
        (work / "tmp").mkdir()
        home = work / "home"
        home.mkdir()
        (tools / "curl").write_text(CURL)
        (tools / "curl").chmod(0o755)
        tool(tools / "uname", 'case "$1" in -s) echo "$OS_STUB";; -m) echo "$ARCH_STUB";; esac\n')
        tool(tools / "git", 'echo source-git >> "$TEST_LOG"; exit 42\n')
        tool(tools / "cargo", 'echo unexpected-cargo >> "$TEST_LOG"; exit 45\n')
        tool(tools / "rustc", 'echo "rustc $RUSTC_STUB (stub)"\n')
        tool(tools / "shasum", SHASUM_STUB)

        new_body = b'#!/bin/bash\nprintf "fixture %s\\n" "$*" >> "$TEST_LOG"\n'
        asset_os = "linux" if os_name == "Linux" else "macos"
        asset_name = f"glasstap-v0.5.0-{asset_os}-{arch}.tar.gz"
        archive = work / asset_name
        with tarfile.open(archive, "w:gz") as tar:
            metadata = tarfile.TarInfo("glasstap")
            metadata.size = len(new_body)
            metadata.mode = 0o755
            tar.addfile(metadata, io.BytesIO(new_body))
        archive.with_suffix(".gz.sha256").write_text(
            hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + asset_name + "\n"
        )

        # Pre-install an existing glasstap stub reporting installed_ver
        installed = home / ".local/bin/glasstap"
        installed.parent.mkdir(parents=True)
        old_body = f'#!/bin/bash\necho "glasstap {installed_ver}"\n'.encode()
        installed.write_bytes(old_body)
        installed.chmod(0o755)

        # Copy install.sh into temp dir (no Cargo.toml) so script runs remote release path
        # while reading prompt answers cleanly from stdin.
        script_copy = work / "install.sh"
        script_copy.write_text(INSTALLER.read_text())
        script_copy.chmod(0o755)

        log = work / "fetch.log"
        env = dict(
            PATH=f"{tools}:/usr/bin:/bin",
            HOME=str(home),
            TMPDIR=str(work / "tmp"),
            TEST_LOG=str(log),
            OS_STUB=os_name,
            ARCH_STUB=arch,
            CASE="good",
            ASSETS=str(work),
            GLASSTAP_ASSUME_TTY="1",
            RUSTC_STUB="1.91.0",
        )
        result = subprocess.run(
            ["/bin/bash", str(script_copy)],
            input=answer,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        stdout, stderr = result.stdout, result.stderr
        requests = log.read_text() if log.exists() else ""
        assert result.returncode == 0, (stdout, stderr)
        assert f"v{installed_ver}" in stdout, (stdout, stderr)
        if expected_outcome == "cancelled":
            assert installed.read_bytes() == old_body, "binary should stay untouched when declined"
            assert f"/{asset_name}\n" not in requests, f"should not download tarball when declined: {requests}"
        elif expected_outcome == "updated":
            assert installed.read_bytes() == new_body, (stdout, stderr)
            assert f"/{asset_name}\n" in requests, requests
        print(f"PASS prompt {os_name} {arch}: installed={installed_ver} answer={answer!r} => {expected_outcome}")


if __name__ == "__main__":
    run("Darwin", "arm64", "good", "success")
    run("Darwin", "arm64", "upper", "success")
    run("Darwin", "x86_64", "good", "success")
    run("Darwin", "arm64", "missing", "Could not download macOS release asset")
    run("Darwin", "arm64", "nochecksum", "Required checksum not available")
    run("Darwin", "arm64", "malformed", "Invalid SHA-256 checksum")
    run("Darwin", "arm64", "bad", "SHA-256 checksum mismatch", keep_old=True)
    run("Darwin", "arm64", "badtar", "Missing glasstap binary in", keep_old=True)
    run("Darwin", "arm64", "noapi", "Could not resolve a valid latest release tag")
    run("Darwin", "arm64", "badtag", "Could not resolve a valid latest release tag")
    run("Darwin", "i386", "good", "requires curl and an Apple silicon or Intel x86_64 Mac")
    run("Darwin", "arm64", "good", "source", source=True)
    run("Linux", "x86_64", "good", "success")
    run("Linux", "x86_64", "upper", "success")
    run("Linux", "arm64", "good", "success")
    run("Linux", "x86_64", "nochecksum", "Required checksum not available")
    run("Linux", "x86_64", "malformed", "Invalid SHA-256 checksum")
    run("Linux", "x86_64", "bad", "SHA-256 checksum mismatch", keep_old=True)
    run("Linux", "x86_64", "badtar", "Missing glasstap binary in", keep_old=True)
    run("Linux", "x86_64", "missing", "source")
    run("Linux", "x86_64", "good", "Glasstap requires Rust 1.91+", source=True, rustc_version="1.85.0")
    run_version_prompt("Linux", "x86_64", "0.4.0", "n\n", "cancelled")
    run_version_prompt("Linux", "x86_64", "0.4.0", "y\n", "updated")
    run_version_prompt("Linux", "x86_64", "0.5.0", "\n", "cancelled")
    run_version_prompt("Darwin", "arm64", "0.4.0", "\n", "updated")
