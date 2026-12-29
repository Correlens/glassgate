use super::*;

/// Boundary-isolated MCP tool allowlist: exposes L7 inspection, match-and-block/sinkhole rule creation,
/// telemetry fixtures, DLP catalog management, and flow replay, while strictly excluding host/kernel
/// privilege escalation (`nftables`/`iptables`, Root CA installation, systemd services, token rotation).
pub const MCP_BOUNDARY_FORBIDDEN_TOOLS: &[&str] = &[
    "firewall_enable",
    "firewall_disable",
    "mode_transparent",
    "ca_install",
    "ca_uninstall",
    "service_install",
    "dns_route_host",
    "token_rotate",
    "rollback_host",
    "vault_protect",
    "vault_unprotect",
    "vault_panel",
    "vault_decide",
    "vault_rules",
    "vault_unrule",
    "vault_start",
    "vault_stop",
    "vault_service_install",
    "vault_service_uninstall",
];

pub(super) async fn api_mcp_discovery(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let scheme = &cfg.brand.slug;
    let app_name = &cfg.brand.app_name;
    let tools: Vec<Value> = published_tool_defs()
        .into_iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.parameters,
            })
        })
        .collect();
    Json(json!({
        "protocol": "mcp-streamable-http",
        "protocolVersion": "2024-11-05",
        "serverInfo": {
            "name": cfg.brand.slug,
            "title": cfg.brand.app_name,
            "version": crate::brand::APP_VERSION,
        },
        "boundary_isolation": {
            "allowed_plane": "L7 flow inspection (including read-only vault_tainted correlation), match-and-block/replace/sinkhole rules, telemetry fixtures, DLP catalog, PCAP analysis, and flow replay",
            "cli_only_plane": MCP_BOUNDARY_FORBIDDEN_TOOLS,
        },
        "tools": tools,
        "resources": [
            { "uri": format!("{scheme}://docs/skill.md"), "name": format!("{app_name} Agent Skill Runbook"), "mimeType": "text/markdown" },
            { "uri": format!("{scheme}://docs/llms.txt"), "name": "LLM Discovery Index", "mimeType": "text/plain" },
            { "uri": format!("{scheme}://status/summary"), "name": "Live Traffic & Engine Stats Summary", "mimeType": "application/json" },
            { "uri": format!("{scheme}://policy/egress.yaml"), "name": "Active Egress Policy YAML", "mimeType": "text/yaml" },
            { "uri": format!("{scheme}://rules/rewrites.yaml"), "name": "Active Match & Replace / Find & Block Rules", "mimeType": "text/yaml" }
        ]
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct JsonRpcRequest {
    #[allow(dead_code)]
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

pub(super) async fn api_mcp_jsonrpc(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    // notifications/initialized has no id and expects 202 Accepted or empty 200
    if req.method.starts_with("notifications/") && req.id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let rpc_id = req.id.clone().unwrap_or(Value::Null);
    let ok_resp = |result: Value| -> Response {
        Json(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": result,
        }))
        .into_response()
    };
    let err_resp = |code: i32, message: String| -> Response {
        Json(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": code,
                "message": message,
            }
        }))
        .into_response()
    };

    match req.method.as_str() {
        "initialize" => {
            let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
            let client_ver = req
                .params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            ok_resp(json!({
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": cfg.brand.slug,
                    "version": crate::brand::APP_VERSION
                },
                "instructions": format!(
                    "{} MCP Server (boundary-isolated L7 inspection & rule plane). Use create_find_and_block_rule to plant a match-and-block rule, query_flows or get_rewrite_hits to monitor live traffic hits, and apply_telemetry_fixture to load telemetry blacklists/sinkholes. Host firewall/CA/service mutations are restricted to the local CLI.",
                    cfg.brand.app_name
                )
            }))
        }
        "ping" => ok_resp(json!({})),
        "tools/list" => {
            let tools: Vec<Value> = published_tool_defs()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.parameters,
                    })
                })
                .collect();
            ok_resp(json!({ "tools": tools }))
        }
        "tools/call" => {
            let tool_name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if tool_name.is_empty() {
                return err_resp(-32602, "Missing tool 'name' in tools/call params".into());
            }
            if MCP_BOUNDARY_FORBIDDEN_TOOLS
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&tool_name))
            {
                let cli = state.config.read().unwrap_or_else(|e| e.into_inner()).brand.cli_alias.clone();
                return ok_resp(json!({
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": format!("Boundary Isolation Policy: Tool '{tool_name}' mutates host kernel/CA/service state and is restricted to the local CLI (`{cli} mode`, `{cli} ca`, `{cli} service`).")
                    }]
                }));
            }
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let harness = ToolHarness {
                config: state.config.clone(),
                paths: state.paths.clone(),
                policy: state.policy.clone(),
                policy_raw: state.policy_raw.clone(),
                rewrites: state.rewrites.clone(),
                custom_rules: state.custom_rules.clone(),
                custom_rules_raw: state.custom_rules_raw.clone(),
                fingerprints: state.fingerprints.clone(),
                semantic_rules: state.semantic_rules.clone(),
                collector: state.collector.clone(),
                proxy_ctx: state.proxy_ctx.clone(),
                sharkd: state.sharkd.clone(),
            };
            let call = crate::ai::llm::LlmToolCall {
                id: format!("mcp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                name: tool_name,
                arguments: args,
            };
            let mask = state.mask_secrets.load(Ordering::Relaxed);
            let mut ui_actions = Vec::new();
            // External MCP agents execute L7 rule mutations directly (`auto_execute_mutations = true`)
            // within the L7 boundary and broadcast UI refresh actions over WebSocket.
            match execute_tool(&harness, &call, mask, true, &mut ui_actions).await {
                Ok(val) => {
                    for act in &ui_actions {
                        state.collector.broadcast_event(json!({
                            "type": "ui_action",
                            "action": act,
                        }));
                    }
                    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into());
                    ok_resp(json!({
                        "isError": false,
                        "content": [{
                            "type": "text",
                            "text": pretty,
                        }],
                        "structuredContent": val,
                    }))
                }
                Err(err_msg) => ok_resp(json!({
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": err_msg,
                    }]
                })),
            }
        }
        "resources/list" => {
            let brand = state.config.read().unwrap_or_else(|e| e.into_inner()).brand.clone();
            let scheme = &brand.slug;
            let app_name = &brand.app_name;
            ok_resp(json!({
                "resources": [
                    { "uri": format!("{scheme}://docs/skill.md"), "name": format!("{app_name} Agent Skill Runbook"), "mimeType": "text/markdown" },
                    { "uri": format!("{scheme}://docs/llms.txt"), "name": "LLM Discovery Index", "mimeType": "text/plain" },
                    { "uri": format!("{scheme}://status/summary"), "name": "Live Traffic & Engine Stats Summary", "mimeType": "application/json" },
                    { "uri": format!("{scheme}://policy/egress.yaml"), "name": "Active Egress Policy YAML", "mimeType": "text/yaml" },
                    { "uri": format!("{scheme}://rules/rewrites.yaml"), "name": "Active Match & Replace / Find & Block Rules", "mimeType": "text/yaml" }
                ]
            }))
        }
        "resources/read" => {
            let uri = req
                .params
                .get("uri")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let slug = state.config.read().unwrap_or_else(|e| e.into_inner()).brand.slug.clone();
            let path = uri
                .strip_prefix(&format!("{slug}://"))
                .unwrap_or("");
            match path {
                "docs/skill.md" => ok_resp(json!({
                    "contents": [{ "uri": uri, "mimeType": "text/markdown", "text": SKILL_MD }]
                })),
                "docs/llms.txt" => ok_resp(json!({
                    "contents": [{ "uri": uri, "mimeType": "text/plain", "text": SKILL_MD }]
                })),
                "status/summary" => {
                    let st = state.collector.stats();
                    let txt = serde_json::to_string_pretty(&st).unwrap_or_default();
                    ok_resp(json!({
                        "contents": [{ "uri": uri, "mimeType": "application/json", "text": txt }]
                    }))
                }
                "policy/egress.yaml" => {
                    let raw = state.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
                    ok_resp(json!({
                        "contents": [{ "uri": uri, "mimeType": "text/yaml", "text": raw }]
                    }))
                }
                "rules/rewrites.yaml" => {
                    let rules = state.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let txt = serde_saphyr::to_string(&rules).unwrap_or_default();
                    ok_resp(json!({
                        "contents": [{ "uri": uri, "mimeType": "text/yaml", "text": txt }]
                    }))
                }
                _ => err_resp(-32602, format!("Unknown resource URI '{uri}'")),
            }
        }
        "prompts/list" => ok_resp(json!({
            "prompts": [
                {
                    "name": "block-pattern-and-monitor",
                    "description": "Set an active Find & Block rule across URI/headers/body and monitor live traffic for hits."
                },
                {
                    "name": "sinkhole-telemetry-endpoints",
                    "description": "Load vendored telemetry fixtures and sinkhole noisy beacon endpoints with synthetic 200 OK."
                }
            ]
        })),
        other => err_resp(-32601, format!("Method '{other}' not found on MCP server")),
    }
}

