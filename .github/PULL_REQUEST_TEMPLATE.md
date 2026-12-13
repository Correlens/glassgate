## Summary

<!-- Describe what changed and why. -->

## Security & Boundary Impact

- [ ] Loopback-only (`127.0.0.1`) defaults preserved
- [ ] `/mcp` boundary isolation preserved (no host/kernel/CA/service tools exposed over MCP)
- [ ] Zero external network assets added to `assets/static/` or `docs/site/`

## Verification

- [ ] `cargo test --locked`
- [ ] `node --check assets/static/app.js docs/site/site.js docs/site/tui.js docs/site/preview-demo/demo.js`
- [ ] `bash -n build.sh install.sh uninstall.sh scripts/release.sh`
- [ ] `python3 scripts/check-repo-hygiene.py`
