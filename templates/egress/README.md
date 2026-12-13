# AI-Era Egress Policy Templates (`templates/egress/`)

This directory holds curated, community-contributable egress policy templates for AI coding CLIs, IDE agent harnesses, LLM gateways, and telemetry/observability endpoints.

Each `.yaml` file is embedded into the `glassgate` binary at build time and can be layered on top of a user's `egress.yaml` via:
- CLI: `ggate templates list` / `ggate templates apply <id>` (also `ggate fixtures ...`)
- Web Inspector: **Policy & Guard -> Telemetry & Egress Templates**
- MCP / AI tools: `list_telemetry_fixtures`, `apply_telemetry_fixture`, `manage_egress_templates`

Users can also place custom `.yaml` templates inside `~/.config/glassgate/templates/egress/` (or add/edit/remove them from the CLI, Web UI, or MCP).

## Contributing a New Template

1. Create `templates/egress/<id>.yaml` matching the schema in existing packs:
   - `id`, `name`, `category` (`ai_agents`, `analytics`, `llm_gateways`, `comprehensive`)
   - `recommended_action` (`sinkhole`, `block`, or `sinkhole_and_block`)
   - `description`
   - `blocked_domains`, `blocked_paths`, `sinkhole_domains`, `sinkhole_paths`
   - `services` (process-scoped rules)
2. Keep telemetry endpoints in `sinkhole_*` when clients retry aggressively on HTTP `403`.
3. Run `cargo test --locked` and `python3 scripts/check-repo-hygiene.py`.
