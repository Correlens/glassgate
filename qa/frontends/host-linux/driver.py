#!/usr/bin/env python3
"""Convient QA driver for the local Linux/Ubuntu host Glasstap surface.

Covers:
- CLI commands (`doctor`, `status`, `vault status`, `vault audit`, `--version`, etc.)
- Live host service & `/usr/local/bin/{glasstap,gtap}` symlink/root-ownership probe
- Isolated `dbus-run-session` interactive notification click round-trip (`_vault-notify`)
- Targeted FUSE3 (`readdirplus`, `Ctrl-C` `EINTR`) and `uninstall` safety tests
"""
from __future__ import annotations

import json
import os
import pathlib
import platform
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "shared"))
from driverkit import Refused, evidence, serve

LIMIT_S = 180
WORDS = {"type": "array", "items": {"type": "string"}}

CAN = {
    "contract": 1,
    "what": "Operates Glasstap on the local Linux/Ubuntu host (CLI, doctor, FUSE3/uninstall proofs, isolated D-Bus interactive notification round-trip)",
    "start": {
        "type": "object",
        "required": ["binary"],
        "properties": {
            "binary": {"type": "string", "minLength": 1},
        },
    },
    "with": {
        "type": "object",
        "properties": {
            "env": {"type": "object", "additionalProperties": {"type": "string"}},
        },
    },
    "conditions": {
        "type": "object",
        "required": ["host", "columns"],
        "properties": {
            "host": {"type": "string", "minLength": 1},
            "columns": {"type": "string", "pattern": "^[1-9][0-9]*$"},
        },
    },
    "actions": {
        "cli": {
            "what": "Run a glasstap CLI subcommand on the local Linux host",
            "acts_on": "input",
            "input": {
                "type": "object",
                "required": ["args"],
                "properties": {
                    "args": WORDS,
                    "input": {"type": "string"},
                },
            },
        },
        "host_services_probe": {
            "what": "Inspect live host gtap doctor, vault status, /usr/local/bin/{glasstap,gtap}, and systemd services",
            "acts_on": "input",
            "input": {"type": "object", "properties": {}},
        },
        "dbus_notify_roundtrip": {
            "what": "Run _vault-notify against a real isolated dbus-run-session mock org.freedesktop.Notifications daemon and verify clickable ActionInvoked + ActivationToken",
            "acts_on": "input",
            "input": {"type": "object", "properties": {}},
        },
        "fuse_and_uninstall_tests": {
            "what": "Run FUSE3 readdirplus, FUSE_INTERRUPT Ctrl-C EINTR, D-Bus wire encoding, and uninstall binary-preservation tests",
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
        "text_absent": {
            "what": "Last output does not contain forbidden text",
            "input": {
                "type": "object",
                "required": ["text"],
                "properties": {"text": {"type": "string"}},
            },
        },
        "exit_code": {
            "what": "Last command exited with exact return code",
            "input": {
                "type": "object",
                "required": ["code"],
                "properties": {"code": {"type": "integer"}},
            },
        },
        "ended_by_itself": {
            "what": "Last action completed cleanly without timeout, signal crash, or Python traceback",
            "input": {"type": "object"},
        },
    },
}

S: dict = {}


def _resolve_binary(raw: str) -> str:
    cand = raw.replace("{project}", str(pathlib.Path.cwd()))
    if pathlib.Path(cand).is_file():
        return cand
    for fallback in (
        pathlib.Path.home() / ".local/bin/glasstap",
        pathlib.Path("/usr/local/bin/glasstap"),
    ):
        if fallback.is_file():
            return str(fallback)
    which = shutil.which("glasstap") or shutil.which("gtap")
    if which:
        return which
    raise Refused(f"glasstap binary not found (tried {cand}, ~/.local/bin/glasstap, /usr/local/bin/glasstap)")


def _run_cmd(argv: list[str], place: str, given: str = "", env: dict | None = None, cwd: str | None = None) -> None:
    try:
        done = subprocess.run(
            argv,
            input=given,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            cwd=cwd or S["cwd"],
            env=env or S["env"],
            timeout=LIMIT_S,
        )
        S["code"] = done.returncode
        printed = (done.stdout or "") + (done.stderr or "")
    except subprocess.TimeoutExpired:
        S["code"] = None
        printed = f"timed out after {LIMIT_S}s\n"
    S["crashed"] = S["code"] is None or S["code"] < 0 or "Traceback (most recent call last)" in printed
    S["place"] = place
    S["text"] = f"$ {' '.join(argv)}\n{printed}\n[exit {S['code']}]"


def _host_services_probe() -> None:
    lines: list[str] = []
    sys_bin = pathlib.Path("/usr/local/bin/glasstap")
    sys_alias = pathlib.Path("/usr/local/bin/gtap")
    if sys_bin.exists():
        st = sys_bin.stat()
        lines.append(f"root_bin: {sys_bin} uid={st.st_uid} gid={st.st_gid} mode={oct(stat.S_IMODE(st.st_mode))}")
    else:
        lines.append("root_bin: MISSING")
    if sys_alias.is_symlink():
        lines.append(f"root_alias: {sys_alias} -> {os.readlink(sys_alias)}")
    else:
        lines.append("root_alias: MISSING_OR_NOT_SYMLINK")

    overall_rc = 0
    for label, sub in [
        ("doctor", [S["binary"], "--no-banner", "doctor"]),
        ("vault_status", [S["binary"], "--no-banner", "vault", "status"]),
    ]:
        res = subprocess.run(sub, capture_output=True, text=True, errors="replace", env=S["env"], timeout=30)
        lines.append(f"=== {label} (rc={res.returncode}) ===")
        lines.append((res.stdout + res.stderr).strip())
        if res.returncode != 0:
            overall_rc = res.returncode

    S["code"] = overall_rc
    S["crashed"] = False
    S["place"] = "host-services-probe"
    S["text"] = "\n".join(lines) + f"\n[exit {overall_rc}]"


def _dbus_notify_roundtrip() -> None:
    if not shutil.which("dbus-run-session"):
        raise Refused("dbus-run-session not installed on host")
    harness = r'''
import json, subprocess, sys
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib

binary = sys.argv[1]
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
xml = """
<node>
  <interface name="org.freedesktop.Notifications">
    <method name="Notify">
      <arg type="s" name="app_name" direction="in"/>
      <arg type="u" name="replaces_id" direction="in"/>
      <arg type="s" name="app_icon" direction="in"/>
      <arg type="s" name="summary" direction="in"/>
      <arg type="s" name="body" direction="in"/>
      <arg type="as" name="actions" direction="in"/>
      <arg type="a{sv}" name="hints" direction="in"/>
      <arg type="i" name="expire_timeout" direction="in"/>
      <arg type="u" name="id" direction="out"/>
    </method>
    <method name="CloseNotification">
      <arg type="u" name="id" direction="in"/>
    </method>
    <signal name="ActionInvoked">
      <arg type="u" name="id"/>
      <arg type="s" name="action_key"/>
    </signal>
    <signal name="ActivationToken">
      <arg type="u" name="id"/>
      <arg type="s" name="token"/>
    </signal>
    <signal name="NotificationClosed">
      <arg type="u" name="id"/>
      <arg type="u" name="reason"/>
    </signal>
  </interface>
</node>
"""
node_info = Gio.DBusNodeInfo.new_for_xml(xml)
loop = GLib.MainLoop()
captured = {}

def on_call(conn, sender, obj_path, iface, method, params, invocation):
    if method == "Notify":
        app_name, replaces_id, icon, summary, body, actions, hints, timeout = params.unpack()
        captured["summary"] = summary
        captured["body"] = body
        captured["actions"] = list(actions)
        captured["urgency"] = hints.get("urgency")
        invocation.return_value(GLib.Variant("(u)", (77,)))
        def fire_click():
            conn.emit_signal(sender, "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
                             "ActivationToken", GLib.Variant("(us)", (77, "tok-wayland-qa")))
            conn.emit_signal(sender, "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
                             "ActionInvoked", GLib.Variant("(us)", (77, "open")))
            return False
        GLib.timeout_add(150, fire_click)
    elif method == "CloseNotification":
        invocation.return_value(None)

bus.register_object("/org/freedesktop/Notifications", node_info.interfaces[0], on_call, None, None)
Gio.bus_own_name_on_connection(bus, "org.freedesktop.Notifications", Gio.BusNameOwnerFlags.NONE, None, None)

proc = subprocess.Popen(
    [binary, "--no-banner", "_vault-notify",
     "--title", "Glasstap File Vault — Approval Required",
     "--body", "cat (pid 999) wants to READ top_secret/my_password.txt",
     "--timeout-secs", "10"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
)
def poll_proc():
    if proc.poll() is not None:
        loop.quit()
        return False
    return True
GLib.timeout_add(50, poll_proc)
GLib.timeout_add(8000, lambda: (proc.kill(), loop.quit(), False)[-1])
loop.run()
out, err = proc.communicate(timeout=2)
print(json.dumps({"rc": proc.returncode, "captured": captured, "helper_out": out.strip(), "helper_err": err.strip()}))
sys.exit(0 if proc.returncode == 0 and '"action":"open"' in out and '"activation_token":"tok-wayland-qa"' in out else 1)
'''
    _run_cmd(
        ["dbus-run-session", "--", "python3", "-c", harness, S["binary"]],
        place="dbus-notify-roundtrip",
    )


def _fuse_and_uninstall_tests() -> None:
    _run_cmd(
        [
            "cargo",
            "test",
            "--bin",
            "glasstap",
            "--locked",
            "--",
            "test_linux_fuse_interrupt_aborts_pending_open_with_eintr",
            "test_linux_fuse_readdirplus_lists_aead_files_without_enosys",
            "test_linux_dbus_notify_address_parsing_and_wire_encoding",
            "test_uninstall_preserves_binary_and_cache_when_privileged_rollback_pending",
            "test_doctor_warns_when_vault_root_binary_missing",
        ],
        place="fuse-and-uninstall-tests",
        cwd=str(pathlib.Path.cwd()),
    )


def open_(start, persona, conditions):
    S["tmp"] = tempfile.TemporaryDirectory(prefix="qa-host-linux-")
    S["cwd"] = S["tmp"].name
    S["binary"] = _resolve_binary(start["binary"])
    told = persona.get("env", {}) if isinstance(persona, dict) else {}
    S["env"] = {**os.environ, "COLUMNS": conditions["columns"], **told}
    real_host = "ubuntu-linux" if platform.system().lower() == "linux" else platform.system().lower()
    _run_cmd([S["binary"], "--no-banner", "--version"], place="open")
    return {"conditions": {"host": real_host, "columns": S["env"]["COLUMNS"]}}


def see():
    path = evidence(".txt")
    path.write_text(S["text"], encoding="utf-8")
    return {"place": S["place"], "text": S["text"], "evidence": str(path)}


def do(action, input):
    if action == "cli":
        _run_cmd([S["binary"], "--no-banner", *input["args"]], place=input["args"][0] if input["args"] else "cli", given=input.get("input", ""))
    elif action == "host_services_probe":
        _host_services_probe()
    elif action == "dbus_notify_roundtrip":
        _dbus_notify_roundtrip()
    elif action == "fuse_and_uninstall_tests":
        _fuse_and_uninstall_tests()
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
    tmp = S.get("tmp")
    if tmp is not None:
        tmp.cleanup()
        S["tmp"] = None
    return {}


serve(describe=lambda: CAN, open=open_, see=see, do=do, check=check, close=close)
