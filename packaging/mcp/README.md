# MCP Registry & Directory Listings

## Uniform two-sentence listing copy

Use the same two sentences across Glama, PulseMCP, mcp.so, and Smithery:

> See every byte a coding agent sends, and redact secrets before they leave, per process, in one Rust binary. Glasstap decodes outbound LLM/MCP traffic locally and exposes a boundary-isolated Streamable HTTP MCP endpoint (`/mcp`) for querying flows, managing match-and-block/replace rules, and inspecting PCAPs without granting host firewall or CA privileges.

Screenshot: `docs/site/assets/screenshots/01-live-traffic.png`.

## Official MCP Registry (`registry.modelcontextprotocol.io`) constraint

`server.json` follows the `2025-12-11` schema and points to the real local endpoint `http://127.0.0.1:8090/mcp` with `Authorization: Bearer {mcp_token}` (output of `gtap token mcp`).

Note on publication: `registry.modelcontextprotocol.io` primarily serves public HTTPS `remotes` or distributable `packages` (`npm`, `pypi`, `oci`, `nuget`, `mcpb`). Because Glasstap is a local loopback proxy and intentionally does not expose a public cloud MCP server:

- Verify whether the registry validator accepts loopback `http://127.0.0.1:8090/mcp` when publishing via `mcp-publisher`.
- If loopback remote URLs are rejected, either ship a tiny stdio-to-HTTP bridge package (npm/OCI) pointing to `http://127.0.0.1:8090/mcp`, or skip the official registry and list directly in Glama, PulseMCP, mcp.so, and Smithery linking to the repo.
