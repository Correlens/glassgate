# Optional Loadable Plugins (`plugins/`)

Vendor- and product-specific protocol dissectors and egress templates live here as **optional, loadable plugins** rather than being compiled into the core Glassgate engine.

The core `glassgate` binary ships only generic, protocol-standard dissectors (`clearcut`, `otlp_telemetry`, `connect_rpc`, `llm_api`, `google_checkin`, `google_rpc`, `ws_frames`, `oauth_jwt`, `form_git`, `generic`) plus generic codec primitives (schema-driven gRPC/Protobuf wire decoding, custom base64 substitution + rotation + bounded zstd decoding, and JSON-wrapped SSE reassembly) that any plugin folder can compose declaratively.

## Available Plugins

### Dissector Plugins (`plugins/dissectors/`)
- **`qoder_cosy`** (`plugins/dissectors/qoder_cosy/manifest.json`): Decodes Qoder IDE/CLI Cosy-gateway traffic (`Encode=1` custom base64 substitution + thirds rotation + bounded zstd bodies, `COSY` auth token envelopes, `cosy-*` transport headers, and SSE chat/tool/thinking reassembly).
- **`anticells_runner`** (`plugins/dissectors/anticells_runner/manifest.json` + `schema.json`): Schema-driven gRPC/Protobuf dissector for `runner.v1.RunnerService` (`Register`, `PullJobs`, `ReportResults`, `JobSpec`, `Credentials`, `JobEvent`).

### Egress Template Plugins (`plugins/templates/egress/`)
- **`qoder-ide-telemetry`** (`plugins/templates/egress/qoder-ide-telemetry.yaml`): Sinkholes Qoder IDE/CLI ARMS APM collectors, tracking, host-profiling heartbeats, SLS XTrace log shipping, and HTTPDNS/direct-IP beacons with synthetic `200 OK` while keeping inference/auth functional.

## Loading & Unloading Plugins

```bash
# List available & installed plugins
ggate dissectors plugins
ggate dissectors install ./plugins/dissectors/qoder_cosy
ggate dissectors install ./plugins/dissectors/anticells_runner

# Load an optional egress template plugin and apply it
ggate templates import ./plugins/templates/egress/qoder-ide-telemetry.yaml
ggate templates apply qoder-ide-telemetry

# Disable or remove at any time
ggate dissectors disable qoder_cosy
ggate dissectors remove qoder_cosy
```

Or drop any plugin folder directly into `~/.config/glassgate/dissectors/<id>/` (and `.yaml` templates into `~/.config/glassgate/templates/egress/`), or install/remove them from the Web Inspector (**Dissectors** / **Policy & Guard**) or `/mcp` tools.
