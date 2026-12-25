# Modular L7 Dissectors (`dissectors/`)

Each protocol dissector lives in its own folder under `dissectors/<id>/manifest.json` (paired with its Rust implementation in `src/dissectors/<id>/mod.rs` or a declarative `manifest.json` rule set).

Users can enable, disable, load optional plugins (`plugins/dissectors/*`), or add/remove dissectors at runtime via:
- CLI: `ggate dissectors list`, `ggate dissectors plugins`, `ggate dissectors install <id|dir>`, `ggate dissectors enable <id>`, `ggate dissectors disable <id>`
- Web Inspector: **Dissectors** tab (per-dissector toggle + one-click optional plugin loading + custom declarative dissector manifests)
- MCP: `list_dissectors`, `toggle_dissector`, `manage_dissector_plugins`, `create_dissector_rule`
- Filesystem: `~/.config/glassgate/dissectors/<id>/manifest.json`

Vendor-specific dissectors (such as `qoder_cosy` and `anticells_runner`) live in [`plugins/dissectors/`](../plugins/README.md) rather than core `dissectors/`, so the core binary stays vendor-neutral while allowing one-command plugin loading.

## Adding a Community Dissector

1. Create `dissectors/<id>/manifest.json` with `id`, `name`, `priority`, `category`, `enabled`, `description`, and optional `hosts` / `paths` / `delegate_plugin`.
2. For custom wire encodings, add `src/dissectors/<id>/mod.rs` and register it in `src/dissectors/mod.rs`.
3. Add unit tests in `src/tests.rs` and run `cargo test --locked`.
