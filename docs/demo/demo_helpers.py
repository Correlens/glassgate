#!/usr/bin/env python3
"""Local mock servers for reproducible Glasstap VHS demo recordings."""
import http.server
import json
import os
import socket
import sys
import time


def run_llm_mock(port: int) -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", "replace")
            if self.path.startswith("/v1/upload"):
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = raw
                payload = {"upstream_received": parsed}
            else:
                payload = {
                    "id": "chatcmpl-demo-01",
                    "object": "chat.completion",
                    "model": "claude-sonnet-4",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "Checked 3 files; no exposed secrets found.",
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 42,
                        "completion_tokens": 14,
                        "total_tokens": 56,
                    },
                }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()


def run_vault_admin_mock(sock_path: str) -> None:
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(8)
    now = int(time.time())
    pending = [
        {
            "id": "vreq_9a82f1c40b21",
            "vault_id": "vlt_072e3a081131",
            "vault_name": "secrets",
            "rel_path": ".env",
            "hide_names": False,
            "op": "read",
            "caller": {
                "pid": 2128,
                "uid": 1000,
                "gid": 1000,
                "comm": "cat",
                "exe_path": "/usr/bin/cat",
                "exe_sha256": "a1b2c3d4e5f678901234567890abcdef",
                "cmdline": "cat secrets/.env",
                "ancestors": [],
                "attribution": "kernel_verified",
            },
            "caller_chain": "cat <- bash <- claude",
            "dlp_tags": ["aws_access_key", "stripe_secret_key"],
            "created_at": "2027-01-01T12:00:00Z",
            "expires_at_epoch": now + 120,
            "is_interpreter": False,
        },
        {
            "id": "vreq_3c44d8e2910a",
            "vault_id": "vlt_072e3a081131",
            "vault_name": "secrets",
            "rel_path": "api.key",
            "hide_names": False,
            "op": "read",
            "caller": {
                "pid": 2190,
                "uid": 1000,
                "gid": 1000,
                "comm": "python3",
                "exe_path": "/usr/bin/python3",
                "exe_sha256": "9f8e7d6c5b4a3210fedcba9876543210",
                "cmdline": "python3 deploy.py",
                "ancestors": [],
                "attribution": "kernel_verified",
            },
            "caller_chain": "python3 <- bash",
            "dlp_tags": ["openai_key"],
            "created_at": "2027-01-01T12:00:04Z",
            "expires_at_epoch": now + 120,
            "is_interpreter": True,
        },
    ]
    while True:
        conn, _ = srv.accept()
        raw = conn.recv(65536).decode("utf-8", "replace").strip()
        req = json.loads(raw) if raw else {}
        op = req.get("op")
        if op == "list_pending":
            resp = {"status": "ok", "data": pending}
        elif op == "decide":
            rid = req.get("request_id")
            dec = req.get("decision")
            pending[:] = [x for x in pending if x["id"] != rid]
            outcome = "denied" if "deny" in str(dec) else "granted"
            resp = {
                "status": "ok",
                "data": {"request_id": rid, "outcome": outcome, "decision": dec},
            }
        else:
            resp = {"status": "ok", "data": {}}
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        conn.close()


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "http":
        run_llm_mock(int(sys.argv[2]))
    elif mode == "vault":
        run_vault_admin_mock(sys.argv[2])
    else:
        sys.exit(2)
