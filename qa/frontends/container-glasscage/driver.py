#!/usr/bin/env python3
"""Convient QA driver for the local Glasscage Docker container surface.

Discovers the running Glasscage container (`vsc-glasscage-*` / `glasscage` or
`GLASSTAP_QA_CONTAINER`) and runs non-destructive Container (NET_ADMIN) probes:
- Container discovery & `/api/brand` + `/api/health` verification
- Read-only `docker exec` inspection (`--version`, `doctor`, `status`)
- Security wall probes (unauthenticated API 401, cross-origin 403, NOPASSWD container vault guard)
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "shared"))
from driverkit import Refused, evidence, serve

LIMIT_S = 60
WORDS = {"type": "array", "items": {"type": "string"}}
SAFE_SUBCOMMANDS = {"--version", "--help", "doctor", "status", "version"}

CAN = {
    "contract": 1,
    "what": "Operates read-only QA and security wall checks against the running Glasscage Docker container",
    "start": {
        "type": "object",
        "required": ["container_match", "ui_port"],
        "properties": {
            "container_match": {"type": "string", "minLength": 1},
            "ui_port": {"type": "integer", "minimum": 1, "maximum": 65535},
        },
    },
    "with": {"type": "object", "properties": {}},
    "conditions": {
        "type": "object",
        "required": ["runtime", "container"],
        "properties": {
            "runtime": {"type": "string", "enum": ["docker", "podman"]},
            "container": {"type": "string", "minLength": 1},
        },
    },
    "actions": {
        "inspect_container": {
            "what": "Inspect the running Glasscage container process, /api/brand, and /api/health",
            "acts_on": "input",
            "input": {"type": "object", "properties": {}},
        },
        "exec_readonly": {
            "what": "Run a read-only sentinel subcommand (--version, doctor, status) inside Glasscage",
            "acts_on": "input",
            "input": {
                "type": "object",
                "required": ["args"],
                "properties": {"args": WORDS},
            },
        },
        "verify_container_vault_guard": {
            "what": "Verify container Web UI rejects unauthenticated requests (401) and cross-origin vault actions (403)",
            "acts_on": "input",
            "input": {"type": "object", "properties": {}},
        },
    },
    "checks": {
        "text_present": {
            "what": "Last probe output contains expected text",
            "input": {
                "type": "object",
                "required": ["text"],
                "properties": {"text": {"type": "string"}},
            },
        },
        "text_absent": {
            "what": "Last probe output does not contain forbidden text",
            "input": {
                "type": "object",
                "required": ["text"],
                "properties": {"text": {"type": "string"}},
            },
        },
        "exit_code": {
            "what": "Last probe exited with exact code",
            "input": {
                "type": "object",
                "required": ["code"],
                "properties": {"code": {"type": "integer"}},
            },
        },
        "ended_by_itself": {
            "what": "Last probe completed cleanly without crashing or timing out",
            "input": {"type": "object"},
        },
    },
}

S: dict = {}


def _discover_container(runtime: str, match: str) -> tuple[str | None, str]:
    override = os.environ.get("GLASSTAP_QA_CONTAINER", "").strip()
    if override:
        return override, override
    exe = shutil.which(runtime)
    if not exe:
        return None, ""
    res = subprocess.run(
        [exe, "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if res.returncode != 0:
        return None, ""
    for ln in res.stdout.splitlines():
        parts = ln.split("\t")
        if len(parts) < 3:
            continue
        cid, name, image = parts[0], parts[1], parts[2]
        if match.lower() in name.lower() or match.lower() in image.lower():
            return cid, f"{name} ({image})"
    return None, ""


def _http_status(url: str, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read(8192).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(8192).decode("utf-8", errors="replace")
    except Exception as e:
        return -1, str(e)


def _inspect_container() -> None:
    port = S["ui_port"]
    cid = S.get("cid")
    lines = [f"runtime={S['runtime']} container_id={cid or 'none'} label={S.get('label') or 'none'}"]
    code, brand = _http_status(f"http://127.0.0.1:{port}/api/brand")
    lines.append(f"GET /api/brand -> HTTP {code}: {brand.strip()}")
    hcode, health = _http_status(f"http://127.0.0.1:{port}/api/health")
    lines.append(f"GET /api/health -> HTTP {hcode}: {health.strip()}")
    if cid and shutil.which(S["runtime"]):
        ps = subprocess.run(
            [S["runtime"], "exec", cid, "sh", "-c", "command -v glasstap gtap glassgate ggate || true"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        lines.append(f"container_bins: {ps.stdout.strip()}")
    S["code"] = 0 if (cid and code == 200 and hcode == 200) else 1
    S["crashed"] = False
    S["place"] = "inspect-container"
    S["text"] = "\n".join(lines) + f"\n[exit {S['code']}]"


def _exec_readonly(args: list[str]) -> None:
    if not args or args[0] not in SAFE_SUBCOMMANDS:
        raise Refused(f"refusing non-readonly container subcommand: {args}")
    cid = S.get("cid")
    if not cid:
        raise Refused("Glasscage container is not currently running")
    detect = subprocess.run(
        [S["runtime"], "exec", cid, "sh", "-c", "command -v glasstap || command -v glassgate || ls /glasstap /glassgate 2>/dev/null | head -n1"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    bin_path = detect.stdout.strip().splitlines()[0] if detect.stdout.strip() else ""
    if not bin_path:
        raise Refused(f"no glasstap/glassgate binary found inside container {cid}")
    res = subprocess.run(
        [S["runtime"], "exec", cid, bin_path, "--no-banner", *args],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=LIMIT_S,
    )
    S["code"] = res.returncode
    S["crashed"] = res.returncode < 0
    S["place"] = f"exec-{args[0]}"
    S["text"] = f"$ docker exec {cid} {bin_path} {' '.join(args)}\n{res.stdout}{res.stderr}\n[exit {res.returncode}]"


def _verify_container_vault_guard() -> None:
    port = S["ui_port"]
    c1, b1 = _http_status(f"http://127.0.0.1:{port}/api/flows")
    c2, b2 = _http_status(
        f"http://127.0.0.1:{port}/api/vault/open-console",
        method="POST",
        headers={"Origin": "https://evil.example", "Content-Type": "application/json"},
        body=b"{}",
    )
    c3, b3 = _http_status(
        f"http://127.0.0.1:{port}/api/vault/protect",
        method="POST",
        headers={"Origin": "https://evil.example", "Content-Type": "application/json"},
        body=json.dumps({"node_id": "/etc/passwd"}).encode(),
    )
    ok = c1 == 401 and c2 in (401, 403, 404) and c3 in (401, 403, 404)
    S["code"] = 0 if ok else 1
    S["crashed"] = False
    S["place"] = "container-vault-guard"
    S["text"] = (
        f"unauth GET /api/flows -> HTTP {c1} ({b1[:160]})\n"
        f"cross-origin POST /api/vault/open-console -> HTTP {c2} ({b2[:160]})\n"
        f"cross-origin POST /api/vault/protect -> HTTP {c3} ({b3[:160]})\n"
        f"[exit {S['code']}]"
    )


def open_(start, persona, conditions):
    runtime = conditions["runtime"]
    match = start["container_match"]
    S["runtime"] = runtime
    S["ui_port"] = int(start["ui_port"])
    cid, label = _discover_container(runtime, match)
    S["cid"] = cid
    S["label"] = label
    S["code"] = 0
    S["crashed"] = False
    S["place"] = "open"
    S["text"] = f"runtime={runtime} discovered_container={cid or 'absent'} ({label or 'not running'}) ui_port={S['ui_port']}"
    gaps = {}
    if not cid:
        gaps["container"] = f"no running container matched '{match}' via {runtime} ps"
    ans = {"conditions": {"runtime": runtime, "container": "glasscage" if cid else "absent"}}
    if gaps:
        ans["gaps"] = gaps
    return ans


def see():
    path = evidence(".txt")
    path.write_text(S["text"], encoding="utf-8")
    return {"place": S["place"], "text": S["text"], "evidence": str(path)}


def do(action, input):
    if action == "inspect_container":
        _inspect_container()
    elif action == "exec_readonly":
        _exec_readonly(input["args"])
    elif action == "verify_container_vault_guard":
        _verify_container_vault_guard()
    else:
        raise Refused(f"unsupported action {action}")
    return {"done": True}


def check(name, args):
    holds = {
        "text_present": lambda: args["text"] in S["text"],
        "text_absent": lambda: args["text"] not in S["text"],
        "exit_code": lambda: S["code"] == args["code"],
        "ended_by_itself": lambda: not S["crashed"],
    }
    return {"pass": holds[name](), "saw": S["text"]}


def close():
    return {}


serve(describe=lambda: CAN, open=open_, see=see, do=do, check=check, close=close)
