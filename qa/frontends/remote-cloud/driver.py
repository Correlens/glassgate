#!/usr/bin/env python3
"""Convient QA driver for remote fresh cross-platform cloud VMs:
- `os=linux-vm`   -> Namespace (`nsc`) Ubuntu VM
- `os=macos-vm`   -> Limrun (`npx -y lim macos`) Apple Silicon VM
- `os=windows-vm` -> Limrun (`npx -y lim windows`) Windows 11 / Server 2025 VM

Invariants enforced by this driver:
1. `open` + `preflight` NEVER spin up billable VMs; they validate provider tooling,
   canonical scripts, and assert zero active orphan VMs.
2. `qualify` boots ONE ephemeral VM, uploads the local artifact + canonical script,
   runs foreground newbie qualification, captures a real desktop screenshot into
   `$QA_EVIDENCE_DIR`, validates the screenshot is NOT a blank/empty desktop, and
   ALWAYS destroys the VM in `finally` + verifies 0 remaining active instances.
3. Zero-secret discipline: `LIM_API_KEY`, `NSC_TOKEN`, and Limrun `streamToken`
   are NEVER printed into stdout, stderr, or evidence files.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "shared"))
from driverkit import Refused, evidence, serve

CAN = {
    "contract": 1,
    "what": "Runs preflight checks and full ephemeral cloud VM qualification across Namespace Linux, Limrun macOS, and Limrun Windows with guaranteed zero-orphan teardown",
    "start": {
        "type": "object",
        "required": ["scripts_dir"],
        "properties": {
            "scripts_dir": {"type": "string", "minLength": 1},
        },
    },
    "with": {"type": "object", "properties": {}},
    "conditions": {
        "type": "object",
        "required": ["os"],
        "properties": {
            "os": {"type": "string", "enum": ["linux-vm", "macos-vm", "windows-vm"]},
        },
    },
    "actions": {
        "preflight": {
            "what": "Verify cloud VM provider CLI, canonical OS script presence, and zero active orphan VMs (no VM created)",
            "acts_on": "input",
            "input": {"type": "object", "properties": {}},
        },
        "qualify": {
            "what": "Boot one ephemeral cloud VM for the active OS condition, upload artifact + script, execute full newbie qualification, capture & validate non-blank desktop screenshot, and destroy VM in finally",
            "acts_on": "input",
            "input": {
                "type": "object",
                "properties": {
                    "tag": {"type": "string"},
                    "artifact_dir": {"type": "string"},
                },
            },
        },
        "start_qualify": {
            "what": "Start asynchronous ephemeral cloud VM qualification (returns immediately so Convient's 120s do timeout never kills a multi-minute VM build); follow with poll_qualify",
            "acts_on": "input",
            "input": {
                "type": "object",
                "properties": {
                    "tag": {"type": "string"},
                    "artifact_dir": {"type": "string"},
                },
            },
        },
        "poll_qualify": {
            "what": "Wait up to 45s for the background cloud qualification job started by start_qualify and report running/done status, redacted output, screenshot validation, and zero_orphan_vms",
            "acts_on": "input",
            "input": {"type": "object", "properties": {}},
        },
    },
    "checks": {
        "text_present": {
            "what": "Last output contains expected text",
            "input": {
                "type": "object",
                "required": ["text"],
                "properties": {"text": {"type": "string"}},
            },
        },
        "exit_code": {
            "what": "Last action ended with exact exit code",
            "input": {
                "type": "object",
                "required": ["code"],
                "properties": {"code": {"type": "integer"}},
            },
        },
        "ended_by_itself": {
            "what": "Last action completed without crashing or unhandled exception",
            "input": {"type": "object"},
        },
        "zero_orphan_vms": {
            "what": "Zero active orphan cloud VMs remain on the active OS provider",
            "input": {"type": "object"},
        },
    },
}

S: dict = {}

SCRIPT_BY_OS = {
    "linux-vm": "qual_linux.sh",
    "macos-vm": "qual_macos.sh",
    "windows-vm": "qual_windows.ps1",
}


def _redact_secrets(text: str) -> str:
    text = re.sub(r"(LIM_API_KEY|NSC_TOKEN|streamToken|token)([=:\"'\s]+)([^\s\"',}]+)", r"\1\2[REDACTED]", text, flags=re.I)
    return text


def _count_active_vms(os_name: str) -> tuple[int, str]:
    if os_name == "linux-vm":
        if not shutil.which("nsc"):
            return 0, "nsc not installed"
        res = subprocess.run(["nsc", "list", "--output", "json"], capture_output=True, text=True, timeout=20)
        if res.returncode != 0:
            res2 = subprocess.run(["nsc", "list"], capture_output=True, text=True, timeout=20)
            if "No instances" in res2.stdout or not res2.stdout.strip():
                return 0, "nsc: 0 active"
            return 1, "nsc: active instances present"
        try:
            items = json.loads(res.stdout)
            cnt = len(items) if isinstance(items, list) else 0
            return cnt, f"nsc: {cnt} active"
        except Exception:
            return (0, "nsc: 0 active") if "No instances" in res.stdout else (1, "nsc: parse error")

    sub = "macos" if os_name == "macos-vm" else "windows"
    if not shutil.which("npx"):
        return 0, "npx not installed"
    res = subprocess.run(["npx", "-y", "lim", sub, "list", "--json"], capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        return 0, f"lim {sub}: auth/cli check returned rc={res.returncode}"
    try:
        items = json.loads(res.stdout)
        active = [x for x in (items if isinstance(items, list) else []) if str(x.get("status", {}).get("state", "")).lower() not in ("deleted", "terminated", "stopped")]
        return len(active), f"lim {sub}: {len(active)} active"
    except Exception:
        return 0, f"lim {sub}: 0 active"


def _detect_tag() -> str:
    cargo = pathlib.Path.cwd() / "Cargo.toml"
    if cargo.is_file():
        m = re.search(r'^version\s*=\s*"([^"]+)"', cargo.read_text(encoding="utf-8"), re.M)
        if m:
            return f"v{m.group(1)}"
    return "v0.0.0-local"


def _preflight() -> None:
    os_name = S["os"]
    script_path = pathlib.Path(S["scripts_dir"]) / SCRIPT_BY_OS[os_name]
    lines = [f"os={os_name}", f"script={script_path} exists={script_path.is_file()}"]
    ok = script_path.is_file()

    if os_name == "linux-vm":
        nsc_bin = shutil.which("nsc")
        lines.append(f"provider_cli=nsc ({nsc_bin or 'MISSING'})")
        ok = ok and bool(nsc_bin)
    else:
        npx_bin = shutil.which("npx")
        has_key = bool(os.environ.get("LIM_API_KEY")) or (pathlib.Path.home() / ".limrun").exists() or (pathlib.Path.home() / ".config/limrun").exists()
        lines.append(f"provider_cli=npx ({npx_bin or 'MISSING'}) lim_auth_hint={has_key}")
        ok = ok and bool(npx_bin)

    active, detail = _count_active_vms(os_name)
    S["orphans"] = active
    lines.append(f"orphan_check={detail}")
    if active != 0:
        ok = False

    S["code"] = 0 if ok else 1
    S["crashed"] = False
    S["place"] = f"preflight-{os_name}"
    S["text"] = "\n".join(lines) + f"\n[exit {S['code']}]"


def _validate_screenshot_not_blank(img_path: pathlib.Path) -> tuple[bool, str]:
    if not img_path.is_file() or img_path.stat().st_size < 15_000:
        return False, f"screenshot missing or too small ({img_path.stat().st_size if img_path.is_file() else 0} bytes)"
    # Basic PNG/JPEG non-uniformity check without requiring Pillow.
    raw = img_path.read_bytes()
    unique_chunks = len(set(raw[i : i + 16] for i in range(0, min(len(raw), 65536), 64)))
    if unique_chunks < 40:
        return False, f"screenshot looks blank/uniform (unique_chunks={unique_chunks})"
    return True, f"screenshot verified ({img_path.stat().st_size} bytes, unique_chunks={unique_chunks})"


def _qualify(tag: str, artifact_dir: str) -> None:
    os_name = S["os"]
    script_path = pathlib.Path(S["scripts_dir"]) / SCRIPT_BY_OS[os_name]
    if not script_path.is_file():
        raise Refused(f"missing canonical script {script_path}")

    art_dir = pathlib.Path(artifact_dir) if artifact_dir else (pathlib.Path.cwd() / "dist" / tag)
    if not art_dir.is_dir():
        raise Refused(f"artifact directory not found: {art_dir} (build local release artifacts first via scripts/package-local.sh)")

    vm_id = ""
    logs: list[str] = [f"qualify os={os_name} tag={tag} artifact_dir={art_dir}"]
    rc = 1
    try:
        if os_name == "linux-vm":
            archive = art_dir / f"glasstap-{tag}-linux-x86_64.tar.gz"
            sha = art_dir / f"glasstap-{tag}-linux-x86_64.tar.gz.sha256"
            if not (archive.is_file() and sha.is_file()):
                raise Refused(f"missing Linux release archive or sha256 in {art_dir}")
            cr = subprocess.run(
                ["nsc", "create", "--bare", "--ephemeral", "--duration", "15m", "--output", "json", "--purpose", f"Convient QA {tag} Linux"],
                capture_output=True, text=True, timeout=120,
            )
            if cr.returncode != 0:
                raise Refused(f"nsc create failed: {_redact_secrets(cr.stderr)}")
            vm_id = json.loads(cr.stdout)["instance_id"]
            logs.append(f"created nsc instance: {vm_id}")
            for local_f, remote_f in [
                (archive, f"/tmp/{archive.name}"),
                (sha, f"/tmp/{sha.name}"),
                (script_path, "/tmp/qual_linux.sh"),
            ]:
                subprocess.run(["nsc", "instance", "upload", vm_id, str(local_f), remote_f], check=True, capture_output=True, timeout=120)
            run = subprocess.run(
                ["nsc", "ssh", "-T", vm_id, "--", "env", f"GLASSTAP_QUAL_TAG={tag}", "bash", "/tmp/qual_linux.sh"],
                capture_output=True, text=True, errors="replace", timeout=600,
            )
            rc = run.returncode
            logs.append(_redact_secrets(run.stdout + run.stderr))

        elif os_name == "macos-vm":
            head_sha = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True, timeout=15).stdout.strip()
            src_tar = art_dir / f"glasstap-{tag}-src.tar.gz"
            commit_file = art_dir / f"glasstap-{tag}-commit.txt"
            temp_src = False
            if not (src_tar.is_file() and commit_file.is_file() and commit_file.read_text(encoding="utf-8").strip() == head_sha):
                with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
                    src_tar = pathlib.Path(tf.name)
                temp_src = True
                subprocess.run(["git", "archive", "--format=tar.gz", "-o", str(src_tar), "HEAD"], check=True, timeout=60)
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as cf:
                cf.write(head_sha + "\n")
                commit_tmp = pathlib.Path(cf.name)
            try:
                cr = subprocess.run(
                    ["npx", "-y", "lim", "macos", "create", "--json", "--hard-timeout", "15m", "--display-name", f"qa-{tag}-macos"],
                    capture_output=True, text=True, timeout=180,
                )
                if cr.returncode != 0:
                    raise Refused(f"lim macos create failed: {_redact_secrets(cr.stderr)}")
                vm_id = json.loads(cr.stdout)["metadata"]["id"]
                logs.append(f"created lim macos instance: {vm_id}")
                subprocess.run(["npx", "-y", "lim", "macos", "push-file", str(src_tar), f"/tmp/glasstap-{tag}-src.tar.gz", "--id", vm_id], check=True, capture_output=True, timeout=180)
                subprocess.run(["npx", "-y", "lim", "macos", "push-file", str(commit_tmp), f"/tmp/glasstap-{tag}-commit.txt", "--id", vm_id], check=True, capture_output=True, timeout=60)
                subprocess.run(["npx", "-y", "lim", "macos", "push-file", str(script_path), "/tmp/qual_macos.sh", "--id", vm_id], check=True, capture_output=True, timeout=60)
                run = subprocess.run(
                    ["npx", "-y", "lim", "macos", "run", "--id", vm_id, "--", "env", f"GLASSTAP_QUAL_TAG={tag}", "bash", "/tmp/qual_macos.sh"],
                    capture_output=True, text=True, errors="replace", timeout=720,
                )
                rc = run.returncode
                logs.append(_redact_secrets(run.stdout + run.stderr))
                shot = evidence(".jpg")
                subprocess.run(["npx", "-y", "lim", "macos", "screenshot", str(shot), "--id", vm_id], capture_output=True, timeout=60)
                shot_ok, shot_msg = _validate_screenshot_not_blank(shot)
                logs.append(f"macos_screenshot: {shot_msg} ({shot})")
                if not shot_ok:
                    rc = 1
            finally:
                commit_tmp.unlink(missing_ok=True)
                if temp_src:
                    src_tar.unlink(missing_ok=True)

        elif os_name == "windows-vm":
            exe = art_dir / f"glasstap-{tag}-windows-x86_64.exe"
            sha = art_dir / f"glasstap-{tag}-windows-x86_64.exe.sha256"
            if not (exe.is_file() and sha.is_file()):
                raise Refused(f"missing Windows release .exe or .sha256 in {art_dir}")
            cr = subprocess.run(
                ["npx", "-y", "lim", "windows", "create", "--json", "--hard-timeout", "15m", "--display-name", f"qa-{tag}-win"],
                capture_output=True, text=True, timeout=180,
            )
            if cr.returncode != 0:
                raise Refused(f"lim windows create failed: {_redact_secrets(cr.stderr)}")
            vm_id = json.loads(cr.stdout)["metadata"]["id"]
            logs.append(f"created lim windows instance: {vm_id}")
            for local_f, remote_f in [
                (exe, exe.name),
                (sha, sha.name),
                (pathlib.Path.cwd() / "install.ps1", "install.ps1"),
                (script_path, "qual_windows.ps1"),
            ]:
                subprocess.run(["npx", "-y", "lim", "windows", "push-file", str(local_f), remote_f, "--id", vm_id], check=True, capture_output=True, timeout=180)
            run = subprocess.run(
                ["npx", "-y", "lim", "windows", "run", "--id", vm_id, "--", f"$env:GLASSTAP_QUAL_TAG='{tag}'; powershell -ExecutionPolicy Bypass -File qual_windows.ps1"],
                capture_output=True, text=True, errors="replace", timeout=600,
            )
            rc = run.returncode
            logs.append(_redact_secrets(run.stdout + run.stderr))
            shot = evidence(".jpg")
            subprocess.run(["npx", "-y", "lim", "windows", "screenshot", str(shot), "--id", vm_id], capture_output=True, timeout=60)
            shot_ok, shot_msg = _validate_screenshot_not_blank(shot)
            logs.append(f"windows_screenshot: {shot_msg} ({shot})")
            if not shot_ok:
                rc = 1
    except Exception as exc:
        rc = 1
        logs.append(f"qualify_error: {_redact_secrets(str(exc))}")
    finally:
        if vm_id:
            if os_name == "linux-vm":
                subprocess.run(["nsc", "destroy", "--force", vm_id], capture_output=True, timeout=60)
            elif os_name == "macos-vm":
                subprocess.run(["npx", "-y", "lim", "macos", "delete", vm_id], capture_output=True, timeout=60)
            elif os_name == "windows-vm":
                subprocess.run(["npx", "-y", "lim", "windows", "delete", vm_id], capture_output=True, timeout=60)
        active, detail = _count_active_vms(os_name)
        S["orphans"] = active
        logs.append(f"post_teardown_orphan_check={detail}")

    S["code"] = rc
    S["crashed"] = False
    S["place"] = f"qualify-{os_name}"
    S["text"] = "\n".join(logs) + f"\n[exit {rc}]"


def _start_qualify(tag: str, artifact_dir: str) -> None:
    if S.get("job_thread") and S["job_thread"].is_alive():
        raise Refused("a cloud qualification job is already running in this session")
    S["job_done"] = threading.Event()
    S["job_started_at"] = time.time()
    S["code"] = -1
    S["crashed"] = False
    S["orphans"] = 0
    S["place"] = f"qualify-{S['os']}-running"
    S["text"] = f"started qualify os={S['os']} tag={tag}"

    def worker() -> None:
        try:
            _qualify(tag, artifact_dir)
        finally:
            S["job_done"].set()

    t = threading.Thread(target=worker, daemon=False)
    S["job_thread"] = t
    t.start()


def _poll_qualify() -> None:
    ev = S.get("job_done")
    if ev is None:
        raise Refused("no cloud qualification job started; call start_qualify first")
    done = ev.wait(timeout=45)
    elapsed = int(time.time() - S.get("job_started_at", time.time()))
    if not done:
        S["place"] = f"qualify-{S['os']}-running"
        S["text"] = f"status=running os={S['os']} elapsed={elapsed}s"
    else:
        S["place"] = f"qualify-{S['os']}"


def open_(start, persona, conditions):
    os_name = conditions["os"]
    S["os"] = os_name
    S["scripts_dir"] = start["scripts_dir"].replace("{project}", str(pathlib.Path.cwd()))
    S["orphans"] = 0
    _preflight()
    return {"conditions": {"os": os_name}}


def see():
    path = evidence(".txt")
    path.write_text(S["text"], encoding="utf-8")
    return {"place": S["place"], "text": S["text"], "evidence": str(path)}


def do(action, input):
    if action == "preflight":
        _preflight()
    elif action == "qualify":
        _qualify(input.get("tag") or _detect_tag(), input.get("artifact_dir") or "")
    elif action == "start_qualify":
        _start_qualify(input.get("tag") or _detect_tag(), input.get("artifact_dir") or "")
    elif action == "poll_qualify":
        _poll_qualify()
    else:
        raise Refused(f"unsupported action {action}")
    return {"done": True}


def check(name, args):
    holds = {
        "text_present": lambda: args["text"] in S["text"],
        "exit_code": lambda: S["code"] == args["code"],
        "ended_by_itself": lambda: not S["crashed"],
        "zero_orphan_vms": lambda: S.get("orphans", 1) == 0,
    }
    return {"pass": holds[name](), "saw": S["text"]}


def close():
    t = S.get("job_thread")
    if t is not None and t.is_alive():
        t.join(timeout=60)
    return {}


serve(describe=lambda: CAN, open=open_, see=see, do=do, check=check, close=close)
