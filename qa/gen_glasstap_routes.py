#!/usr/bin/env python3
"""Generate Glasstap Web UI & Approval Console route inventory from source files."""
from __future__ import annotations

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> None:
    index_html = (ROOT / "assets/static/index.html").read_text(encoding="utf-8")
    tabs = re.findall(r'data-tab="([a-z0-9_-]+)"', index_html)
    seen: set[str] = set()
    routes: list[dict[str, str]] = [
        {"path": "/", "h1": "Glasstap", "auth": "bearer"},
    ]
    for tab in tabs:
        if tab in seen:
            continue
        seen.add(tab)
        routes.append({"path": f"/#tab={tab}", "h1": tab, "auth": "bearer"})
    print(json.dumps(routes, indent=2))


if __name__ == "__main__":
    main()
