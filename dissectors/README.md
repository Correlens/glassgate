# Modular L7 Dissectors (`dissectors/`)

Each protocol dissector lives in its own folder under `dissectors/<id>/manifest.json` (paired with its Rust implementation in `src/dissectors/<id>/mod.rs` or a declarative `manifest.json` rule set).

Users can enable, disable, add, or remove dissectors at runtime via:
- CLI: `ggate dissectors list`, `ggate dissectors enable <id>`, `ggate dissectors disable <id>`
- Web Inspector: **Dissectors** tab (per-dissector toggle + custom folder rules)
- MCP: `list_dissectors`, `toggle_dissector`, `create_dissector_rule`
- Filesystem: `~/.config/glassgate/dissectors/<id>/manifest.json`

## Adding a Community Dissector

1. Create `dissectors/<id>/manifest.json` with `id`, `name`, `priority`, `category`, `enabled`, `description`, and optional `hosts` / `paths` / `delegate_plugin`.
2. For custom wire encodings, add `src/dissectors/<id>/mod.rs` and register it in `src/dissectors/mod.rs`.
3. Add unit tests in `src/tests.rs` and run `cargo test --locked`.
