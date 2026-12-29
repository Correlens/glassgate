#!/usr/bin/env python3
"""Repository hygiene guard for CI and pre-publish verification.

Checks:
1. No hardcoded personal home paths, legacy usernames, or private repository mounts in tracked files.
2. No tracked credential/runtime artifacts or local override files.
3. No legacy internal sentinel fallbacks in runtime source, web UI, installers, or docs.
4. All offline Web UI and docs/site/ HTML files have zero external script/style/font/img tags
   and valid local asset references.
5. No leftover template placeholders or em-dash overuse in docs/site/.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def git_tracked_files() -> list[str]:
    res = subprocess.run(
        ["git", "ls-files"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return []
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]


def main() -> int:
    errors: list[str] = []
    tracked = git_tracked_files()

    forbidden_prefixes = ("creds/", "captures/", "logs/", "archived-flows/", "target/")
    forbidden_exts = (".pem", ".key", ".p12", ".pfx", ".token")
    legacy_guard_prefixes = ("src/", "assets/", "docs/", "templates/", "dissectors/", "plugins/")
    legacy_guard_files = {"README.md", "install.sh", "install.ps1", "build.sh", "brand.toml"}
    core_vendor_guard_prefixes = ("src/dissectors/", "dissectors/", "templates/egress/")

    for rel in tracked:
        if any(rel.startswith(p) for p in forbidden_prefixes) or rel.endswith(forbidden_exts):
            errors.append(f"Sensitive or runtime artifact is tracked in git: {rel}")

        p = ROOT / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        if re.search(r"(/home/[a-z0-9_-]+/|/Users/[a-z0-9_-]+/|192\.168\.(?!0\.0/16\b)[0-9]+\.[0-9]+)", text):
            errors.append(f"{rel} contains a hardcoded personal home path or private LAN IP")

        if rel != "scripts/check-repo-hygiene.py" and ("chemo" + "uri") in text.lower():
            errors.append(f"{rel} contains stale personal GitHub namespace")

        if any(rel.startswith(px) for px in legacy_guard_prefixes) or rel in legacy_guard_files:
            if re.search(r"\b(egress-" + r"sentinel|SENTINEL_[A-Z0-9_]+|x-sentinel-|X-Sentinel-)\b", text):
                errors.append(f"{rel} contains legacy sentinel fallback/header identifier")

        if any(rel.startswith(px) for px in core_vendor_guard_prefixes) and not rel.endswith("README.md"):
            if re.search(r"\b(qoder_cosy|anticells_runner|theantitech)\b", text, re.I):
                errors.append(
                    f"{rel} contains vendor/plugin-specific identifier in core engine (keep in plugins/)"
                )

    # Verify offline integrity of docs/site/ and assets/static/
    for base_rel in ("docs/site", "assets/static"):
        base_dir = ROOT / base_rel
        if not base_dir.is_dir():
            continue
        for html_file in sorted(base_dir.rglob("*.html")):
            html_text = html_file.read_text(encoding="utf-8", errors="replace")
            rel_html = html_file.relative_to(ROOT)
            for tag_re, label in [
                (r'<script[^>]+src=["\'](https?:|//)', "external script"),
                (r'<link(?![^>]*\brel=["\']canonical["\'])[^>]+href=["\'](https?:|//)', "external stylesheet/font link"),
                (r'<img[^>]+src=["\'](https?:|//)', "external image"),
            ]:
                if re.search(tag_re, html_text, re.I):
                    errors.append(f"{rel_html} contains {label} (must be 100% offline)")

            for m in re.finditer(r'(?:src|href)=["\']([^"\'#?]+)["\']', html_text):
                ref = m.group(1)
                if ref.startswith(("http://", "https://", "mailto:", "data:", "#")):
                    continue
                if base_rel == "assets/static":
                    target = (base_dir / ref.lstrip("/")).resolve()
                else:
                    target = (html_file.parent / ref).resolve()
                if not target.is_file():
                    errors.append(f"{rel_html} references missing local asset: {ref}")

            if base_rel == "docs/site":
                if re.search(r"\{\{[A-Z0-9_]+\}\}", html_text):
                    errors.append(f"{rel_html} contains unresolved template placeholder")

                if "—" in html_text:
                    errors.append(f"{rel_html} contains em-dash character '—'")

    if errors:
        print("[hygiene] FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"[hygiene] OK - verified {len(tracked)} tracked files and offline site assets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
