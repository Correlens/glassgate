---
paths:
  - "qa/**"
---

# Glasstap Convient QA Guardrails

- **One harness for all 5 Glasstap surfaces:**
  1. `web` (`driver.use: browser`) — `:8090` Web UI across desktop (`1440x900`), laptop (`1024x768`), and mobile (`390x844`).
  2. `host-linux` (`qa/frontends/host-linux/driver.py`) — local Ubuntu/Linux host (`gtap doctor`, `~/.local/bin` newbie flow, FUSE3 `readdirplus` + `Ctrl-C` `EINTR`, pure-Rust session D-Bus `_vault-notify` click, `uninstall` binary preservation).
  3. `container-glasscage` (`qa/frontends/container-glasscage/driver.py`) — local Docker Glasscage container (`Container (NET_ADMIN)` proxy, `:8090` health, `NOPASSWD` sudo web-vault guard).
  4. `remote-cloud` (`qa/frontends/remote-cloud/driver.py`) — ephemeral remote fresh Linux (`nsc`), Apple Silicon macOS (`lim macos`), and Windows (`lim windows`) VMs with mandatory `finally` zero-orphan teardown and non-blank desktop screenshot validation.
- **No render / no measurement, no verdict:** Every finding cites evidence in `$QA_EVIDENCE_DIR` or `var/uiqa/`.
- **Drive as the persona, never as super-user:** Respect every `must_not` wall in `qa/personas.json` and per-frontend `personas/*.json`.
- **Never leak secrets or personal paths:** Keep `LIM_API_KEY`, `NSC_TOKEN`, bearer tokens, and `#vault_token` out of logs, evidence text, and committed files.
- **Validate every driver with `convient qa driver check <id> --trust-repo-commands`** whenever a driver changes.
