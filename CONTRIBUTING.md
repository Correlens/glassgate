# Contributing to Glassgate

Thanks for contributing to Glassgate. The codebase is organized around clean modular Rust seams and folder-based templates so AI-era egress templates, protocol dissectors, policy rules, and UI updates stay isolated and testable.

## Repository Seams

| What you want to add | Files to touch | Reference |
| --- | --- | --- |
| **New AI-era egress template** | `templates/egress/<id>.yaml` | `templates/egress/README.md`, `plugins/templates/egress/qoder-ide-telemetry.yaml` |
| **New L7 protocol dissector** | `dissectors/<name>/manifest.json`, `src/dissectors/<name>/mod.rs`, `src/dissectors/mod.rs` | `dissectors/README.md`, `src/dissectors/ws_frames/mod.rs` |
| **Policy evaluation or merge logic** | `src/policy.rs`, `src/tests.rs` | `evaluate_policy_with_port()`, `apply_telemetry_fixture_from()` |
| **Match & Replace / Block rule logic** | `src/rewrite.rs`, `src/proxy/mod.rs` | `src/tests.rs` |
| **MCP / AI tool capability** | `src/ai/tools.rs`, `src/web/mod.rs` (`MCP_BOUNDARY_FORBIDDEN_TOOLS`) | `skills/glassgate.md` |
| **Web UI / documentation / landing site** | `assets/static/`, `README.md`, `docs/site/` | `docs/site/README.md` |

## Rules for Pull Requests

1. **Bind local services to `127.0.0.1` by default**: Never expose the Web UI or proxy on `0.0.0.0` unless explicitly opted in.
2. **Preserve MCP boundary isolation**: Never allow `/mcp` tools to invoke host firewall, Root CA, systemd, or token rotation actions.
3. **Never shell out with untrusted strings**: Privileged helpers must go through typed `PrivilegedOp` variants and direct argv execution.
4. **Keep Web UI & `docs/site/` 100% offline**: Zero external CDN scripts, stylesheets, fonts, or analytics.
5. **Run all local checks before opening a PR.**

## Running Checks Locally

```bash
# Rust test suite (unit & live MITM integration tests)
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
osv-scanner --lockfile=Cargo.lock

# Web UI & site JavaScript syntax checks
node --check assets/static/app.js docs/site/site.js docs/site/tui.js docs/site/preview-demo/demo.js

# Shell syntax checks
bash -n build.sh install.sh uninstall.sh scripts/release.sh

# Repository hygiene check
python3 scripts/check-repo-hygiene.py
```

## Pull Request Process

1. Fork the repo and create a focused branch (`git checkout -b feat/my-change`).
2. Add or update unit/integration tests in `src/tests.rs`.
3. Verify all checks above pass locally.
4. Open a pull request explaining the motivation, any security boundary impact, and verification steps.
