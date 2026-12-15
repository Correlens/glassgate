use crate::ai::llm::{LlmMessage, LlmRequest, LlmToolCall, LlmToolDef, complete_llm};
use crate::ai::semantic::{
    SemanticDecisionRule, SemanticInputSlices, atomic_save_semantic_rules, normalize_semantic_rule,
};
use crate::ai::workbench::{LlmTelemetryMeta, PROMPT_INJECTION_GUARD_SYSTEM};
use crate::collector::{
    FlowQuery, FlowRecord, mask_json_value, mask_secret_text, scan_dlp, synthesize_flow_pcap_bytes,
};
use crate::config::{AppConfig, AppPaths, save_config};
use crate::dissectors::{
    CustomRule, CustomRulesFile, DissectionInput, delete_dissector_folder,
    install_dissector_plugin, list_optional_dissector_plugins, load_dissector_catalog,
    save_custom_rules, set_dissector_enabled,
};
use crate::fingerprints::{
    FingerprintRule, atomic_save_fingerprints, evaluate_fingerprints, normalize_fingerprint_rule,
};
use crate::policy::{EgressPolicy, atomic_save_policy, build_rule_preview, evaluate_policy};
use crate::proxy::{
    MAX_BUFFERED_BODY_BYTES, ProxyContext, dissect_with_active_catalog, is_self_proxy_target,
    reload_dissector_catalog, send_upstream_request,
};
use crate::rewrite::{RewriteRule, atomic_save_rules, dry_run_test, normalize_rule};
use crate::sharkd::SharkdBridge;
use crate::time_util::{now_rfc3339, now_rfc3339_and_epoch};
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

#[derive(Clone)]
pub struct ToolHarness {
    pub config: Arc<RwLock<AppConfig>>,
    pub paths: AppPaths,
    pub policy: Arc<RwLock<EgressPolicy>>,
    pub policy_raw: Arc<RwLock<String>>,
    pub rewrites: Arc<RwLock<Vec<RewriteRule>>>,
    pub custom_rules: Arc<RwLock<Vec<CustomRule>>>,
    pub custom_rules_raw: Arc<RwLock<String>>,
    pub fingerprints: Arc<RwLock<Vec<FingerprintRule>>>,
    pub semantic_rules: Arc<RwLock<Vec<SemanticDecisionRule>>>,
    pub collector: Arc<crate::collector::FlowCollector>,
    pub proxy_ctx: Arc<ProxyContext>,
    pub sharkd: Arc<SharkdBridge>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiContext {
    pub active_tab: String,
    pub live_filter: Option<Value>,
    pub selected_flow_id: Option<String>,
    pub inspector_open: bool,
    pub inspector_subtab: Option<String>,
    pub pcap_file: Option<String>,
    pub pcap_filter: Option<String>,
    pub selected_pcap_frame: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessageInput {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolTraceEntry {
    pub id: String,
    pub name: String,
    pub arguments: Value,
    pub ok: bool,
    pub result_preview: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentChatResult {
    pub ok: bool,
    pub reply: String,
    pub tool_trace: Vec<ToolTraceEntry>,
    pub ui_actions: Vec<Value>,
    pub llm_meta: LlmTelemetryMeta,
}

pub fn published_tool_defs() -> Vec<LlmToolDef> {
    vec![
        LlmToolDef {
            name: "query_flows".into(),
            description: "Search captured live/recent HTTP/HTTPS/WS/gRPC flows in Glassgate's ring buffer without changing the UI filter.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "q": { "type": "string", "description": "Deep substring or regex search across host, path, headers, bodies, and dissected payloads" },
                    "host": { "type": "string" },
                    "path": { "type": "string" },
                    "process": { "type": "string" },
                    "verdict": { "type": "string", "enum": ["ALLOWED", "BLOCKED", "SINKHOLED", "DLP_ALERT", "PASSTHROUGH", "ERROR", "REWRITTEN"] },
                    "method": { "type": "string" },
                    "dissector": { "type": "string" },
                    "status_code": { "type": "integer" },
                    "rewritten": { "type": "boolean" },
                    "limit": { "type": "integer", "default": 50 }
                }
            }),
        },
        LlmToolDef {
            name: "set_live_filter".into(),
            description: "Apply a filter to the Live Traffic view in the UI so both existing rows and newly arriving live traffic are filtered to match what the operator wants to focus on.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "q": { "type": "string" },
                    "host": { "type": "string" },
                    "path": { "type": "string" },
                    "process": { "type": "string" },
                    "verdict": { "type": "string" },
                    "method": { "type": "string" },
                    "dissector": { "type": "string" },
                    "status_code": { "type": "integer" },
                    "rewritten": { "type": "boolean" }
                }
            }),
        },
        LlmToolDef {
            name: "clear_live_filter".into(),
            description: "Clear all active Live Traffic filters in the UI so the operator sees all traffic again.".into(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        LlmToolDef {
            name: "highlight_flows".into(),
            description: "Highlight specific flow IDs in the Live Traffic table with a color and reason badge, optionally focusing only highlighted rows.".into(),
            parameters: json!({
                "type": "object",
                "required": ["flow_ids", "reason"],
                "properties": {
                    "flow_ids": { "type": "array", "items": { "type": "string" } },
                    "color": { "type": "string", "enum": ["amber", "purple", "blue", "red", "green"], "default": "amber" },
                    "reason": { "type": "string" },
                    "focus_highlighted": { "type": "boolean", "default": false }
                }
            }),
        },
        LlmToolDef {
            name: "clear_flow_highlights".into(),
            description: "Clear AI packet highlights in the Live Traffic view.".into(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        LlmToolDef {
            name: "get_flow_detail".into(),
            description: "Inspect a single captured flow in detail: headers, request/response body previews, Tier 1 L7 dissection, matched fingerprints, and optional Tier 2 Wireshark/sharkd tree.".into(),
            parameters: json!({
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "string" },
                    "include_bodies": { "type": "boolean", "default": true },
                    "include_tier2": { "type": "boolean", "default": false }
                }
            }),
        },
        LlmToolDef {
            name: "open_flow_inspector".into(),
            description: "Open or focus a specific flow in the UI Flow Inspector panel.".into(),
            parameters: json!({
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "string" },
                    "subtab": { "type": "string", "enum": ["overview", "dissected", "request", "response", "rewrites", "replay"] }
                }
            }),
        },
        LlmToolDef {
            name: "analyze_flow_patterns".into(),
            description: "Aggregate and fingerprint traffic patterns across recent flows: top endpoints, recurring headers, SDK signatures, JSON keys, telemetry paths, DLP/fingerprint alerts, and upload/download ratios.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "process": { "type": "string" },
                    "limit": { "type": "integer", "default": 150 }
                }
            }),
        },
        LlmToolDef {
            name: "pcap_list_files".into(),
            description: "List available .pcap / .pcapng capture and session recording files on disk.".into(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        LlmToolDef {
            name: "pcap_query_frames".into(),
            description: "Load a PCAP file in Wireshark sharkd and list frames matching an optional Wireshark display filter.".into(),
            parameters: json!({
                "type": "object",
                "required": ["file"],
                "properties": {
                    "file": { "type": "string", "description": "Relative capture name from pcap_list_files (e.g. recordings/foo.pcap)" },
                    "filter": { "type": "string", "description": "Optional Wireshark display filter (e.g. http.host contains \"kimi.com\")" },
                    "limit": { "type": "integer", "default": 80 }
                }
            }),
        },
        LlmToolDef {
            name: "pcap_get_frame".into(),
            description: "Inspect a single PCAP frame's full Wireshark protocol dissection tree and hex/text layers via sharkd.".into(),
            parameters: json!({
                "type": "object",
                "required": ["file", "frame_num"],
                "properties": {
                    "file": { "type": "string" },
                    "frame_num": { "type": "integer" }
                }
            }),
        },
        LlmToolDef {
            name: "pcap_set_filter".into(),
            description: "Update the PCAP Viewer UI to load a capture file with a Wireshark display filter.".into(),
            parameters: json!({
                "type": "object",
                "required": ["file", "filter"],
                "properties": {
                    "file": { "type": "string" },
                    "filter": { "type": "string" }
                }
            }),
        },
        LlmToolDef {
            name: "pcap_highlight_frames".into(),
            description: "Highlight specific frame numbers in the PCAP Viewer table with a color and reason badge.".into(),
            parameters: json!({
                "type": "object",
                "required": ["frame_nums", "reason"],
                "properties": {
                    "frame_nums": { "type": "array", "items": { "type": "integer" } },
                    "color": { "type": "string", "enum": ["amber", "purple", "blue", "red", "green"], "default": "amber" },
                    "reason": { "type": "string" }
                }
            }),
        },
        LlmToolDef {
            name: "replay_flow".into(),
            description: "Replay a captured HTTP/HTTPS request (optionally with modified method, path, headers, or body) and return the live upstream response.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "flow_id": { "type": "string", "description": "Optional base flow_id to clone request details from" },
                    "method": { "type": "string" },
                    "scheme": { "type": "string", "enum": ["https", "http"] },
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "path": { "type": "string" },
                    "headers": { "type": "array", "items": { "type": "array", "items": { "type": "string" } } },
                    "body_text": { "type": "string" }
                }
            }),
        },
        LlmToolDef {
            name: "list_all_rules".into(),
            description: "Read active rules across all Glassgate rule layers: Access Policy (egress.yaml), TLS Bypass (ignore_hosts), Match & Replace (rewrites.yaml), Fingerprints (fingerprints.json), Dissectors (dissector_rules.json), and Semantic AI Rules (semantic_rules.yaml).".into(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        LlmToolDef {
            name: "create_policy_rule".into(),
            description: "Create, update, or remove an Egress Access Policy rule in egress.yaml. Supports global rules across ALL processes/services (set service='global' or '*') as well as per-service/process rules (e.g. service='cli-app', process='node').".into(),
            parameters: json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["allow", "block", "block_path", "sinkhole", "sinkhole_path", "remove"], "description": "Use 'allow' to whitelist a domain, 'block' to block a domain, 'block_path' to block a URI path regex/substring, 'sinkhole'/'sinkhole_path' to return a synthetic 200 OK without contacting upstream, or 'remove' to delete a domain/path from a rule." },
                    "service": { "type": "string", "description": "Target service name in egress.yaml, or 'global' / '*' to apply across ALL processes and services regardless of caller." },
                    "domain": { "type": "string", "description": "Hostname or wildcard pattern (e.g. 'metrics.example.org' or '*.sentry.io'). Required for allow/block." },
                    "path_pattern": { "type": "string", "description": "URI path substring or regex (required when action='block_path')." },
                    "process": { "type": "string", "description": "Optional process name matcher (e.g. 'curl', 'node', 'python'). Omit or set to '*' for a global rule." },
                    "apply_now": { "type": "boolean", "default": false }
                }
            }),
        },
        LlmToolDef {
            name: "upsert_policy_service".into(),
            description: "Create, edit, or delete a complete service rule block in egress.yaml (including its process matchers, source_ports, allowed_domains, blocked_domains, and blocked_paths), or update top-level policy mode/default_action.".into(),
            parameters: json!({
                "type": "object",
                "required": ["service"],
                "properties": {
                    "service": { "type": "string", "description": "Service rule name to create, update, or delete (or 'global' to edit top-level global lists)." },
                    "operation": { "type": "string", "enum": ["merge", "replace", "delete"], "default": "merge", "description": "'merge' adds to existing lists; 'replace' overwrites lists provided; 'delete' removes the service rule." },
                    "enabled": { "type": "boolean", "default": true },
                    "description": { "type": "string" },
                    "processes": { "type": "array", "items": { "type": "string" }, "description": "Process names matched by this service (e.g. ['node', 'curl']). Empty or ['*'] makes it match all processes." },
                    "source_ports": { "type": "array", "items": { "type": "integer" } },
                    "allowed_domains": { "type": "array", "items": { "type": "string" } },
                    "blocked_domains": { "type": "array", "items": { "type": "string" } },
                    "blocked_paths": { "type": "array", "items": { "type": "string" } },
                    "apply_now": { "type": "boolean", "default": false }
                }
            }),
        },
        LlmToolDef {
            name: "update_tls_bypass".into(),
            description: "Add or remove a hostname/wildcard in TLS SNI Passthrough (ignore_hosts) so cert-pinned/mTLS traffic bypasses decryption.".into(),
            parameters: json!({
                "type": "object",
                "required": ["domain", "action"],
                "properties": {
                    "domain": { "type": "string" },
                    "action": { "type": "string", "enum": ["add", "remove"] },
                    "apply_now": { "type": "boolean", "default": true }
                }
            }),
        },
        LlmToolDef {
            name: "create_staged_rewrite_rule".into(),
            description: "Create a Match & Replace (or Find & Block) rule in rewrites.yaml for mutating or blocking headers, full URI (scheme://user:pass@host:port/path?query), URL paths, or payloads, optionally dry-run testing it against a sample flow.".into(),
            parameters: json!({
                "type": "object",
                "required": ["name", "direction", "part", "match_type", "pattern"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "action": { "type": "string", "enum": ["replace", "block", "sinkhole"], "default": "replace", "description": "'replace' modifies matching bytes in-flight; 'block' drops matching requests or responses with HTTP 403; 'sinkhole' drops matching requests with a synthetic HTTP 200 OK." },
                    "direction": { "type": "string", "enum": ["request", "response", "both"] },
                    "part": { "type": "string", "description": "Input(s) to scan: 'any' (URI+headers+body), 'uri' (full URI including user:pass@host/path?query), 'url_path', 'headers', 'body', or a comma-separated combination such as 'uri,body' or 'uri,headers'." },
                    "match_type": { "type": "string", "enum": ["plain", "regex", "hex", "base64"] },
                    "pattern": { "type": "string" },
                    "replacement": { "type": "string", "default": "" },
                    "case_sensitive": { "type": "boolean", "default": true },
                    "enabled": { "type": "boolean", "default": false, "description": "Set to true to activate immediately, or false to stage inactive." },
                    "process": { "type": "string", "default": "" },
                    "host": { "type": "string", "default": "" },
                    "path": { "type": "string", "default": "" },
                    "sample_flow_id": { "type": "string" }
                }
            }),
        },
        LlmToolDef {
            name: "create_find_and_block_rule".into(),
            description: "Create a Find & Block rule in rewrites.yaml (`action: 'block'`) that inspects selectable inputs (URI including user:pass@host:port/path?query, HTTP headers, request body, and/or response body) and blocks the request or response (HTTP 403) when the pattern matches.".into(),
            parameters: json!({
                "type": "object",
                "required": ["name", "pattern"],
                "properties": {
                    "name": { "type": "string", "description": "Descriptive rule name (e.g. 'Block Token XYZ')" },
                    "description": { "type": "string" },
                    "pattern": { "type": "string", "description": "Substring, regex, hex, or base64 pattern to detect and block" },
                    "direction": { "type": "string", "enum": ["request", "response", "both"], "default": "both", "description": "'request' blocks outbound requests, 'response' blocks inbound responses, 'both' blocks either." },
                    "part": { "type": "string", "default": "any", "description": "Selectable inputs to inspect: 'any' (URI + headers + body), 'uri' (full URI including user@pass:host/path?param), 'headers', 'body', or comma-separated combinations like 'uri,body' or 'uri,headers'." },
                    "match_type": { "type": "string", "enum": ["plain", "regex", "hex", "base64"], "default": "plain" },
                    "case_sensitive": { "type": "boolean", "default": true },
                    "enabled": { "type": "boolean", "default": true, "description": "Active by default so matching traffic is blocked immediately (set false to stage inactive)." },
                    "process": { "type": "string", "default": "" },
                    "host": { "type": "string", "default": "" },
                    "path": { "type": "string", "default": "" }
                }
            }),
        },
        LlmToolDef {
            name: "create_fingerprint_rule".into(),
            description: "Create a Pattern Detection / Fingerprint rule in fingerprints.json to tag and color-highlight matching traffic without blocking or altering bytes.".into(),
            parameters: json!({
                "type": "object",
                "required": ["name", "part", "match_type", "pattern"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "part": { "type": "string", "enum": ["any", "headers", "body", "url_path", "host", "dissection"] },
                    "match_type": { "type": "string", "enum": ["plain", "regex", "header_exists"] },
                    "pattern": { "type": "string" },
                    "severity": { "type": "string", "enum": ["info", "warn", "high"], "default": "warn" },
                    "color": { "type": "string", "enum": ["amber", "purple", "blue", "red", "green"], "default": "amber" },
                    "process": { "type": "string", "default": "" },
                    "host": { "type": "string", "default": "" },
                    "path": { "type": "string", "default": "" }
                }
            }),
        },
        LlmToolDef {
            name: "create_dissector_rule".into(),
            description: "Map custom hostnames/paths to a built-in Tier 1 L7 dissector plugin in dissector_rules.json.".into(),
            parameters: json!({
                "type": "object",
                "required": ["name", "plugin", "hosts"],
                "properties": {
                    "name": { "type": "string" },
                    "plugin": { "type": "string", "enum": ["clearcut", "otlp_telemetry", "connect_rpc", "llm_api", "google_checkin", "google_rpc", "ws_frames", "oauth_jwt", "form_git", "generic"] },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "paths": { "type": "array", "items": { "type": "string" }, "default": [] }
                }
            }),
        },
        LlmToolDef {
            name: "create_semantic_decision_rule".into(),
            description: "Create an asynchronous offline Semantic AI Decision Rule in semantic_rules.yaml evaluated by the Decision Engine with confidence scoring and optional auto-enforcement.".into(),
            parameters: json!({
                "type": "object",
                "required": ["name", "prompt"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "prompt": { "type": "string" },
                    "scope_process": { "type": "string", "default": "" },
                    "scope_host": { "type": "string", "default": "" },
                    "scope_path": { "type": "string", "default": "" },
                    "action_mode": { "type": "string", "enum": ["suggest", "auto_enforce"], "default": "suggest" },
                    "auto_threshold": { "type": "number", "default": 0.90 },
                    "enforce_action": { "type": "string", "enum": ["block_domain", "block_path", "tls_passthrough", "highlight", "allow"], "default": "block_path" },
                    "enabled": { "type": "boolean", "default": true }
                }
            }),
        },
        LlmToolDef {
            name: "list_telemetry_fixtures".into(),
            description: "List built-in (templates/egress/*.yaml) and user-added egress telemetry templates for AI coding CLIs, IDE agent harnesses, and crash/OTLP analytics.".into(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        LlmToolDef {
            name: "apply_telemetry_fixture".into(),
            description: "Load and merge any built-in or user-imported egress telemetry template into egress.yaml with automatic deduplication (call list_telemetry_fixtures to see all active & optional plugin IDs including 'ai-coding-clis', 'ide-crash-analytics', 'all-learned-telemetry', and imported plugin templates).".into(),
            parameters: json!({
                "type": "object",
                "required": ["fixture_id"],
                "properties": {
                    "fixture_id": { "type": "string", "description": "Template ID from list_telemetry_fixtures" },
                    "mode_override": { "type": "string", "enum": ["default", "sinkhole", "block"], "default": "default", "description": "'default' uses the template's recommended block/sinkhole split; 'sinkhole' routes all domains/paths into 200 OK sinkhole; 'block' routes all into 403 block." },
                    "apply_now": { "type": "boolean", "default": true }
                }
            }),
        },
        LlmToolDef {
            name: "manage_egress_templates".into(),
            description: "Import an optional egress template plugin, unapply a template from egress.yaml, or add/edit/delete custom egress templates in ~/.config/glassgate/templates/egress/.".into(),
            parameters: json!({
                "type": "object",
                "required": ["operation", "id"],
                "properties": {
                    "operation": { "type": "string", "enum": ["import_plugin", "unapply", "upsert", "delete"] },
                    "id": { "type": "string", "description": "Template ID or .yaml path" },
                    "name": { "type": "string" },
                    "category": { "type": "string", "default": "ai_agents" },
                    "recommended_action": { "type": "string", "enum": ["sinkhole", "block", "sinkhole_and_block"], "default": "sinkhole_and_block" },
                    "description": { "type": "string" },
                    "blocked_domains": { "type": "array", "items": { "type": "string" } },
                    "blocked_paths": { "type": "array", "items": { "type": "string" } },
                    "sinkhole_domains": { "type": "array", "items": { "type": "string" } },
                    "sinkhole_paths": { "type": "array", "items": { "type": "string" } }
                }
            }),
        },
        LlmToolDef {
            name: "list_dissectors".into(),
            description: "List all active modular L7 protocol dissectors (core dissectors/<id>/ folders and installed plugins) plus optional loadable plugins in plugins/dissectors/.".into(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        LlmToolDef {
            name: "toggle_dissector".into(),
            description: "Enable or disable a built-in or installed plugin L7 protocol dissector at runtime (persists to ~/.config/glassgate/dissectors/<id>/manifest.json).".into(),
            parameters: json!({
                "type": "object",
                "required": ["id", "enabled"],
                "properties": {
                    "id": { "type": "string", "description": "Dissector ID from list_dissectors (e.g. 'otlp_telemetry', 'clearcut', 'llm_api', or an installed plugin)" },
                    "enabled": { "type": "boolean" }
                }
            }),
        },
        LlmToolDef {
            name: "manage_dissector_plugins".into(),
            description: "List, install (load), or remove optional L7 dissector plugins (from plugins/dissectors/<id> or a local plugin directory) into ~/.config/glassgate/dissectors/.".into(),
            parameters: json!({
                "type": "object",
                "required": ["operation"],
                "properties": {
                    "operation": { "type": "string", "enum": ["list", "install", "remove"] },
                    "id": { "type": "string", "description": "Plugin ID (e.g. 'qoder_cosy', 'anticells_runner') or path to a plugin directory" }
                }
            }),
        },
        LlmToolDef {
            name: "manage_dlp_catalog".into(),
            description: "List, add, toggle, or remove detectors in the configurable DLP Secret Detection Catalog (dlp_catalog.yaml). Automatically deduplicates against built-ins and rejects corrupted, empty, or overbroad regexes.".into(),
            parameters: json!({
                "type": "object",
                "required": ["operation"],
                "properties": {
                    "operation": { "type": "string", "enum": ["list", "upsert", "toggle", "delete"] },
                    "id": { "type": "string", "description": "Detector ID (alphanumeric/underscore/hyphen, e.g. 'custom_token_rule')" },
                    "name": { "type": "string" },
                    "category": { "type": "string", "default": "credential" },
                    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high" },
                    "description": { "type": "string" },
                    "pattern": { "type": "string", "description": "Rust regex pattern (>= 4 chars, validated against benign traffic and empty-match risks)" },
                    "enabled": { "type": "boolean", "default": true }
                }
            }),
        },
        LlmToolDef {
            name: "get_rewrite_hits".into(),
            description: "Inspect recent Match & Replace, Find & Block, and Sinkhole rule triggers (including rule name, action, process, host, path, and matched before/after snippets).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 50 },
                    "rule_name": { "type": "string", "description": "Optional filter by rule name or ID" },
                    "action": { "type": "string", "enum": ["replace", "block", "sinkhole"] }
                }
            }),
        },
    ]
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn opt_u16(args: &Value, key: &str) -> Option<u16> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&n| n > 0)
}

fn flow_query_from_args(args: &Value, mask: bool, default_limit: usize) -> FlowQuery {
    FlowQuery {
        q: opt_str(args, "q"),
        host: opt_str(args, "host"),
        path: opt_str(args, "path"),
        process: opt_str(args, "process"),
        verdict: opt_str(args, "verdict"),
        method: opt_str(args, "method"),
        dissector: opt_str(args, "dissector"),
        status_code: opt_u16(args, "status_code"),
        rewritten_only: args.get("rewritten").and_then(|v| v.as_bool()).unwrap_or(false),
        min_up: args.get("min_up").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
        limit: args
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(default_limit as u64)
            .clamp(1, 300) as usize,
        mask_secrets: mask,
    }
}

fn clip_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let b = s.floor_char_boundary(max_bytes);
    format!("{}...[+{}B]", &s[..b], s.len().saturating_sub(b))
}

pub async fn execute_tool(
    harness: &ToolHarness,
    call: &LlmToolCall,
    mask_secrets: bool,
    auto_execute_mutations: bool,
    ui_actions: &mut Vec<Value>,
) -> Result<Value, String> {
    let args = &call.arguments;
    match call.name.as_str() {
        "query_flows" => {
            let fq = flow_query_from_args(args, mask_secrets, 50);
            let flows = harness.collector.query_flows(&fq);
            Ok(json!({ "count": flows.len(), "flows": flows }))
        }
        "set_live_filter" => {
            let fq = flow_query_from_args(args, mask_secrets, 300);
            let flows = harness.collector.query_flows(&fq);
            let filter_obj = json!({
                "q": fq.q,
                "host": fq.host,
                "path": fq.path,
                "process": fq.process,
                "verdict": fq.verdict,
                "method": fq.method,
                "dissector": fq.dissector,
                "status_code": fq.status_code,
                "rewritten": fq.rewritten_only,
            });
            ui_actions.push(json!({
                "type": "set_live_filter",
                "filter": filter_obj,
                "matching_count": flows.len(),
            }));
            Ok(json!({
                "applied": true,
                "matching_count": flows.len(),
                "filter": filter_obj,
                "sample_flows": flows.into_iter().take(20).collect::<Vec<_>>(),
            }))
        }
        "clear_live_filter" => {
            ui_actions.push(json!({ "type": "clear_live_filter" }));
            Ok(json!({ "cleared": true }))
        }
        "highlight_flows" => {
            let flow_ids: Vec<String> = args
                .get("flow_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let color = opt_str(args, "color").unwrap_or_else(|| "amber".into());
            let reason = opt_str(args, "reason").unwrap_or_else(|| "AI Highlighted".into());
            let focus = args
                .get("focus_highlighted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            ui_actions.push(json!({
                "type": "highlight_flows",
                "flow_ids": flow_ids,
                "color": color,
                "reason": reason,
                "focus_highlighted": focus,
            }));
            Ok(json!({
                "highlighted_count": flow_ids.len(),
                "flow_ids": flow_ids,
                "color": color,
                "focus_highlighted": focus,
            }))
        }
        "clear_flow_highlights" => {
            ui_actions.push(json!({ "type": "clear_flow_highlights" }));
            Ok(json!({ "cleared": true }))
        }
        "get_flow_detail" => {
            let fid = opt_str(args, "flow_id").ok_or_else(|| "flow_id is required".to_string())?;
            let Some(flow) = harness.collector.get_flow(&fid, mask_secrets) else {
                return Err(format!("Flow '{fid}' not found"));
            };
            let include_bodies = args
                .get("include_bodies")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let include_tier2 = args
                .get("include_tier2")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let tier2 = if include_tier2 {
                let pcap = synthesize_flow_pcap_bytes(&flow);
                harness.sharkd.dissect_synthetic_pcap(&pcap).await.ok()
            } else {
                None
            };
            let req_body = if include_bodies {
                clip_str(&flow.req_body_preview, 6000)
            } else {
                String::new()
            };
            let resp_body = if include_bodies {
                clip_str(&flow.resp_body_preview, 4000)
            } else {
                String::new()
            };
            let dis = flow.dissection.as_ref().map(|d| {
                if mask_secrets {
                    mask_json_value(d)
                } else {
                    d.clone()
                }
            });
            Ok(json!({
                "id": flow.id,
                "timestamp": flow.timestamp,
                "process": flow.process,
                "pid": flow.pid,
                "method": flow.method,
                "scheme": flow.scheme,
                "host": flow.host,
                "sni": flow.sni,
                "path": flow.path,
                "dst_ip": flow.dst_ip,
                "dst_port": flow.dst_port,
                "status_code": flow.status_code,
                "duration_ms": flow.duration_ms,
                "req_bytes": flow.req_bytes,
                "resp_bytes": flow.resp_bytes,
                "verdict": flow.verdict,
                "rule_name": flow.rule_name,
                "reason": flow.reason,
                "dlp_alerts": flow.dlp_alerts,
                "matched_fingerprints": flow.matched_fingerprints,
                "req_headers": flow.req_headers,
                "resp_headers": flow.resp_headers,
                "req_body_preview": req_body,
                "resp_body_preview": resp_body,
                "dissection": dis,
                "tier2_wireshark": tier2,
            }))
        }
        "open_flow_inspector" => {
            let fid = opt_str(args, "flow_id").ok_or_else(|| "flow_id is required".to_string())?;
            let subtab = opt_str(args, "subtab").unwrap_or_else(|| "overview".into());
            ui_actions.push(json!({
                "type": "open_flow",
                "flow_id": fid,
                "subtab": subtab,
            }));
            Ok(json!({ "opened": fid, "subtab": subtab }))
        }
        "analyze_flow_patterns" => {
            let host_f = opt_str(args, "host").map(|s| s.to_ascii_lowercase());
            let proc_f = opt_str(args, "process").map(|s| s.to_ascii_lowercase());
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(150)
                .clamp(10, 500) as usize;
            let flows: Vec<FlowRecord> = harness
                .collector
                .list_flows_full(limit, mask_secrets)
                .into_iter()
                .filter(|f| {
                    host_f
                        .as_ref()
                        .is_none_or(|h| f.host.to_ascii_lowercase().contains(h))
                        && proc_f
                            .as_ref()
                            .is_none_or(|p| f.process.to_ascii_lowercase().contains(p))
                })
                .collect();
            Ok(summarize_patterns(&flows))
        }
        "pcap_list_files" => {
            let files = harness.sharkd.list_captures();
            Ok(json!({
                "sharkd_available": harness.sharkd.is_bridge_available(),
                "files": files,
            }))
        }
        "pcap_query_frames" => {
            let file = opt_str(args, "file").ok_or_else(|| "file is required".to_string())?;
            let filter = opt_str(args, "filter");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(80)
                .clamp(1, 300);
            harness
                .sharkd
                .call("load", json!({ "file": file }))
                .await
                .map_err(|e| e.to_string())?;
            let mut params = json!({ "limit": limit });
            if let Some(ref f) = filter {
                params["filter"] = Value::String(f.clone());
            }
            let frames = harness
                .sharkd
                .call("frames", params)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "file": file, "filter": filter, "frames": frames }))
        }
        "pcap_get_frame" => {
            let file = opt_str(args, "file").ok_or_else(|| "file is required".to_string())?;
            let frame_num = args
                .get("frame_num")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "frame_num is required".to_string())?;
            harness
                .sharkd
                .call("load", json!({ "file": file }))
                .await
                .map_err(|e| e.to_string())?;
            let detail = harness
                .sharkd
                .call(
                    "frame",
                    json!({ "frame": frame_num, "proto": true, "bytes": false }),
                )
                .await
                .map_err(|e| e.to_string())?;
            let txt = serde_json::to_string(&detail).unwrap_or_default();
            let safe_txt = if mask_secrets {
                mask_secret_text(&txt)
            } else {
                txt
            };
            let clipped = clip_str(&safe_txt, 14_000);
            Ok(json!({
                "file": file,
                "frame_num": frame_num,
                "dissection_json": clipped,
            }))
        }
        "pcap_set_filter" => {
            let file = opt_str(args, "file").ok_or_else(|| "file is required".to_string())?;
            let filter = args
                .get("filter")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            harness
                .sharkd
                .call("load", json!({ "file": file }))
                .await
                .map_err(|e| e.to_string())?;
            let mut params = json!({ "limit": 200 });
            if !filter.is_empty() {
                params["filter"] = Value::String(filter.clone());
            }
            let frames = harness
                .sharkd
                .call("frames", params)
                .await
                .map_err(|e| e.to_string())?;
            let count = frames.as_array().map(|a| a.len()).unwrap_or(0);
            ui_actions.push(json!({
                "type": "set_pcap_filter",
                "file": file,
                "filter": filter,
                "matching_count": count,
            }));
            Ok(json!({
                "applied": true,
                "file": file,
                "filter": filter,
                "matching_count": count,
            }))
        }
        "pcap_highlight_frames" => {
            let frame_nums: Vec<u64> = args
                .get("frame_nums")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default();
            let color = opt_str(args, "color").unwrap_or_else(|| "amber".into());
            let reason = opt_str(args, "reason").unwrap_or_else(|| "AI Highlighted".into());
            ui_actions.push(json!({
                "type": "highlight_pcap_frames",
                "frame_nums": frame_nums,
                "color": color,
                "reason": reason,
            }));
            Ok(json!({ "highlighted_frames": frame_nums, "color": color, "reason": reason }))
        }
        "replay_flow" => {
            let base = opt_str(args, "flow_id")
                .and_then(|id| harness.collector.get_flow(&id, false));
            let method = opt_str(args, "method")
                .or_else(|| base.as_ref().map(|f| f.method.clone()))
                .unwrap_or_else(|| "GET".into());
            let scheme = opt_str(args, "scheme")
                .or_else(|| base.as_ref().map(|f| f.scheme.clone()))
                .unwrap_or_else(|| "https".into());
            let host = opt_str(args, "host")
                .or_else(|| base.as_ref().map(|f| f.host.clone()))
                .ok_or_else(|| "host or flow_id is required".to_string())?;
            let port = opt_u16(args, "port")
                .or_else(|| base.as_ref().map(|f| f.dst_port))
                .unwrap_or(if scheme == "http" { 80 } else { 443 });
            let path = opt_str(args, "path")
                .or_else(|| base.as_ref().map(|f| f.path.clone()))
                .unwrap_or_else(|| "/".into());
            let headers: Vec<(String, String)> = if let Some(arr) = args.get("headers").and_then(|v| v.as_array()) {
                arr.iter()
                    .filter_map(|item| {
                        let pair = item.as_array()?;
                        Some((
                            pair.first()?.as_str()?.to_string(),
                            pair.get(1)?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            } else {
                base.as_ref().map(|f| f.req_headers.clone()).unwrap_or_default()
            };
            let body_bytes = if let Some(txt) = args.get("body_text").and_then(|v| v.as_str()) {
                txt.as_bytes().to_vec()
            } else {
                base.as_ref()
                    .map(|f| f.req_body_preview.as_bytes().to_vec())
                    .unwrap_or_default()
            };
            let is_tls = scheme.eq_ignore_ascii_case("https") || port == 443;
            {
                let cfg_snap = harness
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if is_self_proxy_target(&cfg_snap, &host, port) {
                    return Err(format!(
                        "Refused self-proxy replay loop targeting own proxy listener ({host}:{port})"
                    ));
                }
            }
            let eval = {
                let pol = harness.policy.read().unwrap_or_else(|e| e.into_inner());
                evaluate_policy(
                    &pol,
                    &host,
                    Some("ggate-replay"),
                    is_tls.then_some(host.as_str()),
                    Some(&path),
                )
            };
            let req_preview = crate::proxy::preview_bytes(&body_bytes, 65_536);
            let dlp_alerts = scan_dlp(&headers, &req_preview);
            if !eval.allowed {
                let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
                harness.collector.record(FlowRecord {
                    id: format!("fl-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
                    timestamp,
                    ts_epoch,
                    proto: "HTTP/1.1".to_string(),
                    method: method.clone(),
                    scheme: scheme.clone(),
                    host: host.clone(),
                    sni: if is_tls { host.clone() } else { String::new() },
                    path: path.clone(),
                    dst_ip: String::new(),
                    dst_port: port,
                    src_port: 0,
                    process: "ggate-replay".to_string(),
                    pid: std::process::id(),
                    uid: None,
                    container: None,
                    status_code: 403,
                    duration_ms: 0,
                    req_bytes: body_bytes.len(),
                    resp_bytes: 0,
                    verdict: "BLOCKED".to_string(),
                    rule_name: eval.rule_name.clone(),
                    reason: eval.reason.clone(),
                    req_headers: headers,
                    resp_headers: Vec::new(),
                    req_body_preview: req_preview,
                    resp_body_preview: String::new(),
                    req_body_b64: None,
                    resp_body_b64: None,
                    dlp_alerts,
                    rewrites: Vec::new(),
                    matched_fingerprints: Vec::new(),
                    dissection: None,
                    pinned: false,
                    passthrough: false,
                });
                return Err(format!(
                    "Replay blocked by egress policy ({}): {}",
                    eval.rule_name, eval.reason
                ));
            }

            let req_ct = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let prefer_h2 = req_ct.to_ascii_lowercase().contains("application/grpc")
                || req_ct.to_ascii_lowercase().contains("application/connect+");
            let started = std::time::Instant::now();
            let (resp, dst_ip, h2) = send_upstream_request(
                &harness.proxy_ctx,
                is_tls,
                prefer_h2,
                &host,
                port,
                &method,
                &path,
                &headers,
                body_bytes.clone(),
            )
            .await
            .map_err(|e| format!("Replay failed: {e}"))?;
            let status = resp.status().as_u16();
            let mut r_hdrs: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            let collected = Limited::new(resp.into_body(), MAX_BUFFERED_BODY_BYTES)
                .collect()
                .await
                .map(|c| c.to_bytes().to_vec())
                .unwrap_or_default();
            let resp_ct = r_hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let dissection = {
                let custom = harness.custom_rules.read().unwrap_or_else(|e| e.into_inner());
                dissect_with_active_catalog(
                    &DissectionInput {
                        method: &method,
                        host: &host,
                        path: &path,
                        req_headers: &headers,
                        req_content_type: &req_ct,
                        req_body: &body_bytes,
                        resp_content_type: &resp_ct,
                        resp_body: &collected,
                    },
                    &custom,
                )
            };
            let preview = crate::proxy::preview_bytes(&collected, 8000);
            let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
            harness.collector.record(FlowRecord {
                id: format!("fl-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
                timestamp,
                ts_epoch,
                proto: if h2 { "HTTP/2" } else { "HTTP/1.1" }.to_string(),
                method: method.clone(),
                scheme: scheme.clone(),
                host: host.clone(),
                sni: if is_tls { host.clone() } else { String::new() },
                path: path.clone(),
                dst_ip: dst_ip.clone(),
                dst_port: port,
                src_port: 0,
                process: "ggate-replay".to_string(),
                pid: std::process::id(),
                uid: None,
                container: None,
                status_code: status,
                duration_ms: started.elapsed().as_millis() as u64,
                req_bytes: body_bytes.len(),
                resp_bytes: collected.len(),
                verdict: if !dlp_alerts.is_empty() && eval.verdict == "ALLOWED" {
                    "DLP_ALERT".to_string()
                } else {
                    eval.verdict
                },
                rule_name: eval.rule_name,
                reason: "Replayed flow via AI/MCP tool".to_string(),
                req_headers: headers,
                resp_headers: r_hdrs.clone(),
                req_body_preview: req_preview,
                resp_body_preview: preview.clone(),
                req_body_b64: None,
                resp_body_b64: None,
                dlp_alerts,
                rewrites: Vec::new(),
                matched_fingerprints: Vec::new(),
                dissection: Some(dissection),
                pinned: false,
                passthrough: false,
            });
            let safe_preview = if mask_secrets {
                mask_secret_text(&preview)
            } else {
                preview
            };
            if mask_secrets {
                for (k, v) in &mut r_hdrs {
                    if k.eq_ignore_ascii_case("set-cookie") {
                        *v = "[REDACTED]".into();
                    } else {
                        *v = mask_secret_text(v);
                    }
                }
            }
            let replay_out = json!({
                "status_code": status,
                "dst_ip": dst_ip,
                "negotiated_h2": h2,
                "headers": r_hdrs,
                "body_preview": safe_preview,
            });
            ui_actions.push(json!({
                "type": "replay_result",
                "request": { "method": method, "scheme": scheme, "host": host, "port": port, "path": path },
                "response": replay_out,
            }));
            Ok(replay_out)
        }
        "list_all_rules" => {
            let pol = harness.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
            let cfg = harness.config.read().unwrap_or_else(|e| e.into_inner()).clone();
            let rewrites = harness.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
            let fps = harness.fingerprints.read().unwrap_or_else(|e| e.into_inner()).clone();
            let dissectors = harness.custom_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
            let semantic = harness.semantic_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
            Ok(json!({
                "access_policy": pol,
                "tls_bypass_ignore_hosts": cfg.ignore_hosts,
                "match_and_replace_rules": rewrites,
                "fingerprint_rules": fps,
                "custom_dissector_rules": dissectors,
                "semantic_decision_rules": semantic,
            }))
        }
        "create_policy_rule" => {
            let action = opt_str(args, "action").ok_or_else(|| "action is required".to_string())?;
            let process = opt_str(args, "process");
            let service = opt_str(args, "service")
                .or_else(|| process.clone())
                .unwrap_or_else(|| "global".to_string());
            let domain = opt_str(args, "domain").unwrap_or_default();
            let path_pat = opt_str(args, "path_pattern");
            let apply_now = args.get("apply_now").and_then(|v| v.as_bool()).unwrap_or(false);
            let raw_yaml = harness.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
            let alias = harness.config.read().unwrap_or_else(|e| e.into_inner()).brand.cli_alias.clone();
            let prev = build_rule_preview(
                &raw_yaml,
                &service,
                &domain,
                &action,
                process.as_deref(),
                None,
                0,
                path_pat.as_deref(),
                &alias,
            )
            .map_err(|e| e.to_string())?;

            if apply_now && auto_execute_mutations {
                let (parsed, backup) = atomic_save_policy(
                    &prev.new_yaml,
                    &harness.paths.policy_file,
                    &harness.paths.policy_backups_dir,
                )
                .map_err(|e| e.to_string())?;
                *harness.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed;
                *harness.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = prev.new_yaml.clone();
                ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                Ok(json!({
                    "applied": true,
                    "backup": backup,
                    "service": prev.service,
                    "domain": prev.domain,
                    "action": prev.action,
                    "diff": prev.diff,
                }))
            } else {
                ui_actions.push(json!({
                    "type": "propose_policy",
                    "service": prev.service,
                    "domain": prev.domain,
                    "action": prev.action,
                    "path_pattern": prev.path_pattern,
                    "process": process,
                }));
                Ok(json!({
                    "applied": false,
                    "proposed": true,
                    "note": "Policy change preview generated for operator confirmation.",
                    "service": prev.service,
                    "diff": prev.diff,
                }))
            }
        }
        "upsert_policy_service" => {
            let service = opt_str(args, "service").ok_or_else(|| "service is required".to_string())?;
            let op = opt_str(args, "operation").unwrap_or_else(|| "merge".into());
            let apply_now = args.get("apply_now").and_then(|v| v.as_bool()).unwrap_or(false);
            let raw_yaml = harness.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
            let mut pol: EgressPolicy = serde_saphyr::from_str(&raw_yaml).map_err(|e| e.to_string())?;

            let str_vec = |key: &str| -> Option<Vec<String>> {
                args.get(key).and_then(|v| v.as_array()).map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
                        .collect()
                })
            };
            let port_vec = |key: &str| -> Option<Vec<u16>> {
                args.get(key).and_then(|v| v.as_array()).map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
                        .collect()
                })
            };

            if crate::policy::is_global_scope_name(&service) {
                if let Some(ad) = str_vec("allowed_domains") {
                    if op == "replace" {
                        pol.allowed_domains = ad;
                    } else {
                        for d in ad {
                            if !pol.allowed_domains.contains(&d) {
                                pol.allowed_domains.push(d);
                            }
                        }
                    }
                }
                if let Some(bd) = str_vec("blocked_domains") {
                    if op == "replace" {
                        pol.blocked_domains = bd;
                    } else {
                        for d in bd {
                            if !pol.blocked_domains.contains(&d) {
                                pol.blocked_domains.push(d);
                            }
                        }
                    }
                }
                if let Some(bp) = str_vec("blocked_paths") {
                    if op == "replace" {
                        pol.blocked_paths = bp;
                    } else {
                        for p in bp {
                            if !pol.blocked_paths.contains(&p) {
                                pol.blocked_paths.push(p);
                            }
                        }
                    }
                }
            } else if op == "delete" {
                pol.services.retain(|s| !s.name.eq_ignore_ascii_case(&service));
            } else {
                let idx = match pol.services.iter().position(|s| s.name.eq_ignore_ascii_case(&service)) {
                    Some(i) => i,
                    None => {
                        pol.services.push(crate::policy::ServiceRule {
                            name: service.clone(),
                            enabled: true,
                            description: format!("Egress policy for {service}"),
                            ..Default::default()
                        });
                        pol.services.len() - 1
                    }
                };
                let svc = &mut pol.services[idx];
                if let Some(en) = args.get("enabled").and_then(|v| v.as_bool()) {
                    svc.enabled = en;
                }
                if let Some(desc) = opt_str(args, "description") {
                    svc.description = desc;
                }
                if let Some(procs) = str_vec("processes") {
                    if op == "replace" || svc.matcher.processes.is_empty() {
                        svc.matcher.processes = procs;
                    } else {
                        for p in procs {
                            if !svc.matcher.processes.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                                svc.matcher.processes.push(p);
                            }
                        }
                    }
                }
                if let Some(ports) = port_vec("source_ports") {
                    svc.matcher.source_ports = ports;
                }
                if let Some(ad) = str_vec("allowed_domains") {
                    if op == "replace" {
                        svc.allowed_domains = ad;
                    } else {
                        for d in ad {
                            if !svc.allowed_domains.contains(&d) {
                                svc.allowed_domains.push(d);
                            }
                        }
                    }
                }
                if let Some(bd) = str_vec("blocked_domains") {
                    if op == "replace" {
                        svc.blocked_domains = bd;
                    } else {
                        for d in bd {
                            if !svc.blocked_domains.contains(&d) {
                                svc.blocked_domains.push(d);
                            }
                        }
                    }
                }
                if let Some(bp) = str_vec("blocked_paths") {
                    if op == "replace" {
                        svc.blocked_paths = bp;
                    } else {
                        for p in bp {
                            if !svc.blocked_paths.contains(&p) {
                                svc.blocked_paths.push(p);
                            }
                        }
                    }
                }
            }

            let errs = crate::policy::validate_policy(&pol);
            if !errs.is_empty() {
                return Err(format!("Policy validation failed: {}", errs.join("; ")));
            }
            let new_yaml = serde_saphyr::to_string(&pol).map_err(|e| e.to_string())?;
            let diff = crate::policy::simple_unified_diff(&raw_yaml, &new_yaml, "a/egress.yaml", "b/egress.yaml");

            if apply_now && auto_execute_mutations {
                let (parsed, backup) = atomic_save_policy(
                    &new_yaml,
                    &harness.paths.policy_file,
                    &harness.paths.policy_backups_dir,
                )
                .map_err(|e| e.to_string())?;
                *harness.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed;
                *harness.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = new_yaml;
                ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                Ok(json!({ "applied": true, "service": service, "operation": op, "backup": backup, "diff": diff }))
            } else {
                ui_actions.push(json!({
                    "type": "propose_policy_yaml",
                    "service": service,
                    "operation": op,
                    "new_yaml": new_yaml,
                    "diff": diff,
                }));
                Ok(json!({
                    "applied": false,
                    "proposed": true,
                    "service": service,
                    "operation": op,
                    "diff": diff,
                }))
            }
        }
        "update_tls_bypass" => {
            let domain = opt_str(args, "domain").ok_or_else(|| "domain is required".to_string())?;
            let action = opt_str(args, "action").unwrap_or_else(|| "add".into());
            let apply_now = args.get("apply_now").and_then(|v| v.as_bool()).unwrap_or(true);
            if apply_now && auto_execute_mutations {
                let snap = {
                    let mut cfg = harness.config.write().unwrap_or_else(|e| e.into_inner());
                    if action == "remove" {
                        cfg.ignore_hosts.retain(|h| !h.eq_ignore_ascii_case(&domain));
                    } else if !cfg.ignore_hosts.iter().any(|h| h.eq_ignore_ascii_case(&domain)) {
                        cfg.ignore_hosts.push(domain.clone());
                    }
                    cfg.clone()
                };
                save_config(&snap, &harness.paths.config_file).map_err(|e| e.to_string())?;
                ui_actions.push(json!({ "type": "refresh_rules", "layer": "tls_bypass" }));
                Ok(json!({ "applied": true, "action": action, "domain": domain, "ignore_hosts": snap.ignore_hosts }))
            } else {
                ui_actions.push(json!({
                    "type": "propose_tls_bypass",
                    "domain": domain,
                    "action": action,
                }));
                Ok(json!({ "applied": false, "proposed": true, "domain": domain, "action": action }))
            }
        }
        "create_staged_rewrite_rule" | "create_find_and_block_rule" => {
            let is_block_tool = call.name == "create_find_and_block_rule";
            let action = if is_block_tool {
                "block".to_string()
            } else {
                opt_str(args, "action").unwrap_or_else(|| "replace".into())
            };
            let default_enabled = is_block_tool;
            let enabled = args
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(default_enabled);
            let candidate = RewriteRule {
                id: String::new(),
                name: opt_str(args, "name").ok_or_else(|| "name is required".to_string())?,
                description: opt_str(args, "description").unwrap_or_default(),
                enabled,
                is_template: false,
                action,
                direction: opt_str(args, "direction").unwrap_or_else(|| {
                    if is_block_tool {
                        "both".into()
                    } else {
                        "request".into()
                    }
                }),
                part: opt_str(args, "part").unwrap_or_else(|| {
                    if is_block_tool {
                        "any".into()
                    } else {
                        "body".into()
                    }
                }),
                match_type: opt_str(args, "match_type").unwrap_or_else(|| "plain".into()),
                pattern: opt_str(args, "pattern").ok_or_else(|| "pattern is required".to_string())?,
                replacement: args
                    .get("replacement")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                case_sensitive: args
                    .get("case_sensitive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true),
                max_replacements: args
                    .get("max_replacements")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize,
                process: opt_str(args, "process").unwrap_or_default(),
                host: opt_str(args, "host").unwrap_or_default(),
                path: opt_str(args, "path").unwrap_or_default(),
                ai_generated: true,
                ai_batch_id: "ai-chat".into(),
                local_response: None,
                ai_topic: if is_block_tool {
                    "AI Find & Block Rule".into()
                } else {
                    "AI Analyst Rule".into()
                },
                created_at: now_rfc3339(),
            };
            let norm = normalize_rule(candidate).map_err(|e| e.to_string())?;
            let dry_run = opt_str(args, "sample_flow_id")
                .and_then(|fid| harness.collector.get_flow(&fid, mask_secrets))
                .and_then(|f| {
                    let sample = if norm.part == "headers" {
                        f.req_headers
                            .iter()
                            .map(|(k, v)| format!("{k}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    } else if norm.direction == "response" {
                        f.resp_body_preview
                    } else {
                        f.req_body_preview
                    };
                    dry_run_test(norm.clone(), &sample, "text").ok()
                });
            let mut rules = harness.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
            rules.insert(0, norm.clone());
            let saved =
                atomic_save_rules(&rules, &harness.paths.rewrites_file).map_err(|e| e.to_string())?;
            *harness.rewrites.write().unwrap_or_else(|e| e.into_inner()) = saved;
            ui_actions.push(json!({ "type": "refresh_rules", "layer": "rewrites", "rule_id": norm.id }));
            Ok(json!({
                "created": true,
                "staged": !norm.enabled,
                "enabled": norm.enabled,
                "action": norm.action,
                "rule": norm,
                "dry_run": dry_run,
                "deep_link": format!("#tab=rewrites&rule={}", norm.id),
            }))
        }
        "create_fingerprint_rule" => {
            let candidate = FingerprintRule {
                id: String::new(),
                name: opt_str(args, "name").ok_or_else(|| "name is required".to_string())?,
                description: opt_str(args, "description").unwrap_or_default(),
                enabled: true,
                severity: opt_str(args, "severity").unwrap_or_else(|| "warn".into()),
                color: opt_str(args, "color").unwrap_or_else(|| "amber".into()),
                part: opt_str(args, "part").unwrap_or_else(|| "any".into()),
                match_type: opt_str(args, "match_type").unwrap_or_else(|| "plain".into()),
                pattern: opt_str(args, "pattern").ok_or_else(|| "pattern is required".to_string())?,
                case_sensitive: args.get("case_sensitive").and_then(|v| v.as_bool()).unwrap_or(false),
                process: opt_str(args, "process").unwrap_or_default(),
                host: opt_str(args, "host").unwrap_or_default(),
                path: opt_str(args, "path").unwrap_or_default(),
                ai_generated: true,
                created_at: now_rfc3339(),
            };
            let norm = normalize_fingerprint_rule(candidate).map_err(|e| e.to_string())?;
            let mut fps = harness.fingerprints.read().unwrap_or_else(|e| e.into_inner()).clone();
            fps.insert(0, norm.clone());
            let saved = atomic_save_fingerprints(&fps, &harness.paths.fingerprints_file).map_err(|e| e.to_string())?;
            *harness.fingerprints.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
            harness.collector.set_fingerprint_rules(saved);

            let recent = harness.collector.list_flows_full(200, mask_secrets);
            let matched_ids: Vec<String> = recent
                .iter()
                .filter(|f| !evaluate_fingerprints(std::slice::from_ref(&norm), f).is_empty())
                .map(|f| f.id.clone())
                .collect();
            if !matched_ids.is_empty() {
                ui_actions.push(json!({
                    "type": "highlight_flows",
                    "flow_ids": matched_ids,
                    "color": norm.color,
                    "reason": format!("Fingerprint: {}", norm.name),
                }));
            }
            ui_actions.push(json!({ "type": "refresh_rules", "layer": "fingerprints" }));
            Ok(json!({
                "created": true,
                "rule": norm,
                "retroactive_match_count": matched_ids.len(),
                "matched_flow_ids": matched_ids,
            }))
        }
        "create_dissector_rule" => {
            let name = opt_str(args, "name").ok_or_else(|| "name is required".to_string())?;
            let plugin = opt_str(args, "plugin").ok_or_else(|| "plugin is required".to_string())?;
            let valid_plugins: Vec<String> =
                load_dissector_catalog(&harness.paths.dissectors_dir)
                    .into_iter()
                    .map(|d| d.id)
                    .collect();
            if !valid_plugins.iter().any(|p| p == &plugin) {
                return Err(format!("Unknown dissector plugin '{plugin}'"));
            }
            let hosts: Vec<String> = args
                .get("hosts")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let paths: Vec<String> = args
                .get("paths")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let mut rules = harness.custom_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
            let rule = CustomRule { name, plugin, hosts, paths };
            rules.push(rule.clone());
            let file_doc = CustomRulesFile {
                version: "1.0".into(),
                description: "Custom host/path rules that map additional traffic endpoints to registered dissectors.".into(),
                rules,
            };
            let raw_json = serde_json::to_string_pretty(&file_doc).map_err(|e| e.to_string())?;
            let parsed = save_custom_rules(&raw_json, &harness.paths.custom_rules_file).map_err(|e| e.to_string())?;
            *harness.custom_rules.write().unwrap_or_else(|e| e.into_inner()) = parsed.rules;
            *harness.custom_rules_raw.write().unwrap_or_else(|e| e.into_inner()) = raw_json;
            ui_actions.push(json!({ "type": "refresh_rules", "layer": "dissectors" }));
            Ok(json!({ "created": true, "rule": rule }))
        }
        "create_semantic_decision_rule" => {
            let candidate = SemanticDecisionRule {
                id: String::new(),
                name: opt_str(args, "name").ok_or_else(|| "name is required".to_string())?,
                description: opt_str(args, "description").unwrap_or_default(),
                enabled: args.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                is_preset: false,
                prompt: opt_str(args, "prompt").ok_or_else(|| "prompt is required".to_string())?,
                scope_process: opt_str(args, "scope_process").unwrap_or_default(),
                scope_host: opt_str(args, "scope_host").unwrap_or_default(),
                scope_path: opt_str(args, "scope_path").unwrap_or_default(),
                only_passed_traffic: true,
                inputs: SemanticInputSlices::default(),
                action_mode: opt_str(args, "action_mode").unwrap_or_else(|| "suggest".into()),
                auto_threshold: args.get("auto_threshold").and_then(|v| v.as_f64()).unwrap_or(0.90),
                enforce_action: opt_str(args, "enforce_action").unwrap_or_else(|| "block_path".into()),
                created_at: now_rfc3339(),
            };
            let mut rules = harness.semantic_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
            let norm = normalize_semantic_rule(candidate).map_err(|e| e.to_string())?;
            rules.insert(0, norm.clone());
            let saved = atomic_save_semantic_rules(&rules, &harness.paths.semantic_rules_file).map_err(|e| e.to_string())?;
            *harness.semantic_rules.write().unwrap_or_else(|e| e.into_inner()) = saved;
            ui_actions.push(json!({ "type": "refresh_rules", "layer": "semantic" }));
            Ok(json!({ "created": true, "rule": norm }))
        }
        "list_telemetry_fixtures" => {
            let fixtures = crate::policy::load_egress_templates(&harness.paths.templates_egress_dir);
            let optional_plugins =
                crate::policy::list_optional_egress_template_plugins(&harness.paths.templates_egress_dir);
            Ok(json!({
                "count": fixtures.len(),
                "templates_dir": harness.paths.templates_egress_dir.display().to_string(),
                "fixtures": fixtures,
                "optional_plugins": optional_plugins,
            }))
        }
        "apply_telemetry_fixture" => {
            let fid = opt_str(args, "fixture_id")
                .ok_or_else(|| "fixture_id is required".to_string())?;
            let mode_ov = opt_str(args, "mode_override")
                .filter(|m| !m.eq_ignore_ascii_case("default"));
            let apply_now = args.get("apply_now").and_then(|v| v.as_bool()).unwrap_or(true);
            let templates = crate::policy::load_egress_templates(&harness.paths.templates_egress_dir);
            let raw_yaml = harness.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
            let (prev, fixture, added_count) = crate::policy::apply_telemetry_fixture_from(
                &templates,
                &raw_yaml,
                &fid,
                mode_ov.as_deref(),
            )
            .map_err(|e| e.to_string())?;

            if apply_now && auto_execute_mutations {
                let (parsed, backup) = atomic_save_policy(
                    &prev.new_yaml,
                    &harness.paths.policy_file,
                    &harness.paths.policy_backups_dir,
                )
                .map_err(|e| e.to_string())?;
                *harness.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed;
                *harness.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = prev.new_yaml.clone();
                ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                Ok(json!({
                    "applied": true,
                    "fixture_id": fixture.id,
                    "fixture_name": fixture.name,
                    "added_entries": added_count,
                    "backup": backup,
                    "diff": prev.diff,
                }))
            } else {
                ui_actions.push(json!({
                    "type": "propose_policy_yaml",
                    "service": "global",
                    "operation": format!("fixture:{}", fixture.id),
                    "new_yaml": prev.new_yaml,
                    "diff": prev.diff,
                }));
                Ok(json!({
                    "applied": false,
                    "proposed": true,
                    "fixture_id": fixture.id,
                    "added_entries": added_count,
                    "diff": prev.diff,
                }))
            }
        }
        "manage_egress_templates" => {
            let op = opt_str(args, "operation").ok_or_else(|| "operation is required".to_string())?;
            let id = opt_str(args, "id").ok_or_else(|| "id is required".to_string())?;
            let templates = crate::policy::load_egress_templates(&harness.paths.templates_egress_dir);
            let str_vec = |key: &str| -> Vec<String> {
                args.get(key)
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            match op.to_ascii_lowercase().as_str() {
                "import_plugin" | "import" => {
                    let (saved, all) = crate::policy::import_egress_template_plugin(
                        &harness.paths.templates_egress_dir,
                        &id,
                    )
                    .map_err(|e| e.to_string())?;
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                    Ok(json!({ "imported": true, "template": saved, "total_templates": all.len() }))
                }
                "unapply" => {
                    let raw_yaml = harness.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let (prev, fixture, removed) = crate::policy::unapply_telemetry_fixture_from(
                        &templates,
                        &raw_yaml,
                        &id,
                    )
                    .map_err(|e| e.to_string())?;
                    let (parsed, backup) = atomic_save_policy(
                        &prev.new_yaml,
                        &harness.paths.policy_file,
                        &harness.paths.policy_backups_dir,
                    )
                    .map_err(|e| e.to_string())?;
                    *harness.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed;
                    *harness.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = prev.new_yaml.clone();
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                    Ok(json!({
                        "unapplied": true,
                        "fixture_id": fixture.id,
                        "removed_entries": removed,
                        "backup": backup,
                    }))
                }
                "upsert" => {
                    let tpl = crate::policy::TelemetryFixture {
                        id: id.clone(),
                        name: opt_str(args, "name").unwrap_or_else(|| id.clone()),
                        category: opt_str(args, "category").unwrap_or_else(|| "ai_agents".into()),
                        recommended_action: opt_str(args, "recommended_action").unwrap_or_else(|| "sinkhole_and_block".into()),
                        description: opt_str(args, "description").unwrap_or_default(),
                        blocked_domains: str_vec("blocked_domains"),
                        blocked_paths: str_vec("blocked_paths"),
                        sinkhole_domains: str_vec("sinkhole_domains"),
                        sinkhole_paths: str_vec("sinkhole_paths"),
                        services: Vec::new(),
                        builtin: false,
                        source_path: None,
                    };
                    let (saved, all) = crate::policy::save_user_egress_template(
                        &harness.paths.templates_egress_dir,
                        tpl,
                    )
                    .map_err(|e| e.to_string())?;
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                    Ok(json!({ "saved": true, "template": saved, "total_templates": all.len() }))
                }
                "delete" => {
                    let all = crate::policy::delete_user_egress_template(
                        &harness.paths.templates_egress_dir,
                        &id,
                    )
                    .map_err(|e| e.to_string())?;
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "policy" }));
                    Ok(json!({ "deleted": id, "total_templates": all.len() }))
                }
                other => Err(format!("Unknown manage_egress_templates operation '{other}'")),
            }
        }
        "list_dissectors" => {
            let catalog = load_dissector_catalog(&harness.paths.dissectors_dir);
            let optional_plugins = list_optional_dissector_plugins(&harness.paths.dissectors_dir);
            Ok(json!({
                "count": catalog.len(),
                "dissectors_dir": harness.paths.dissectors_dir.display().to_string(),
                "dissectors": catalog,
                "optional_plugins": optional_plugins,
            }))
        }
        "toggle_dissector" => {
            let id = opt_str(args, "id").ok_or_else(|| "id is required".to_string())?;
            let enabled = args.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let (updated, catalog) = set_dissector_enabled(
                &harness.paths.dissectors_dir,
                &id,
                enabled,
            )
            .map_err(|e| e.to_string())?;
            reload_dissector_catalog(catalog.clone());
            ui_actions.push(json!({ "type": "refresh_rules", "layer": "dissectors" }));
            Ok(json!({ "ok": true, "dissector": updated, "count": catalog.len() }))
        }
        "manage_dissector_plugins" => {
            let op = opt_str(args, "operation").unwrap_or_else(|| "list".into());
            match op.to_ascii_lowercase().as_str() {
                "list" => {
                    let plugins = list_optional_dissector_plugins(&harness.paths.dissectors_dir);
                    Ok(json!({ "count": plugins.len(), "plugins": plugins }))
                }
                "install" | "load" => {
                    let id = opt_str(args, "id")
                        .ok_or_else(|| "id (or plugin path) is required for install".to_string())?;
                    let (installed, catalog) =
                        install_dissector_plugin(&harness.paths.dissectors_dir, &id)
                            .map_err(|e| e.to_string())?;
                    reload_dissector_catalog(catalog.clone());
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "dissectors" }));
                    Ok(json!({
                        "installed": true,
                        "plugin": installed,
                        "active_dissectors": catalog.len(),
                    }))
                }
                "remove" | "uninstall" | "delete" => {
                    let id = opt_str(args, "id")
                        .ok_or_else(|| "id is required for remove".to_string())?;
                    let catalog = delete_dissector_folder(&harness.paths.dissectors_dir, &id)
                        .map_err(|e| e.to_string())?;
                    reload_dissector_catalog(catalog.clone());
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "dissectors" }));
                    Ok(json!({
                        "removed": id,
                        "active_dissectors": catalog.len(),
                    }))
                }
                other => Err(format!("Unknown manage_dissector_plugins operation '{other}'")),
            }
        }
        "manage_dlp_catalog" => {
            let op = opt_str(args, "operation").unwrap_or_else(|| "list".into());
            let mut cat_file = crate::fingerprints::load_or_seed_dlp_catalog(&harness.paths.dlp_catalog_file);
            match op.as_str() {
                "list" => {
                    let st = crate::collector::current_dlp_catalog_state();
                    Ok(json!({
                        "catalog": st,
                        "file": harness.paths.dlp_catalog_file.display().to_string(),
                    }))
                }
                "upsert" => {
                    let id = opt_str(args, "id").ok_or_else(|| "id is required for upsert".to_string())?;
                    let pat = opt_str(args, "pattern").ok_or_else(|| "pattern is required for upsert".to_string())?;
                    let rule = crate::fingerprints::DlpDetectorRule {
                        id: id.clone(),
                        name: opt_str(args, "name").unwrap_or_else(|| id.clone()),
                        category: opt_str(args, "category").unwrap_or_else(|| "credential".into()),
                        severity: opt_str(args, "severity").unwrap_or_else(|| "high".into()),
                        description: opt_str(args, "description").unwrap_or_default(),
                        pattern: pat,
                        enabled: args.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                        builtin: false,
                    };
                    // Reject corrupted or overbroad regex immediately
                    crate::fingerprints::validate_dlp_detector(&rule)?;
                    // Check deduplication against built-ins
                    if crate::fingerprints::builtin_dlp_catalog()
                        .iter()
                        .any(|b| b.id.eq_ignore_ascii_case(&rule.id) || b.pattern == rule.pattern)
                    {
                        return Err(format!(
                            "Detector '{}' duplicates an existing built-in DLP detector",
                            rule.id
                        ));
                    }
                    if let Some(pos) = cat_file
                        .detectors
                        .iter()
                        .position(|d| d.id.eq_ignore_ascii_case(&rule.id))
                    {
                        cat_file.detectors[pos] = rule.clone();
                    } else {
                        cat_file.detectors.push(rule.clone());
                    }
                    crate::fingerprints::atomic_save_dlp_catalog(&cat_file, &harness.paths.dlp_catalog_file)
                        .map_err(|e| e.to_string())?;
                    let st = crate::collector::reload_dlp_engine(Some(&cat_file));
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "fingerprints" }));
                    Ok(json!({
                        "saved": true,
                        "detector": rule,
                        "catalog": st,
                    }))
                }
                "toggle" => {
                    let id = opt_str(args, "id").ok_or_else(|| "id is required for toggle".to_string())?;
                    let enabled = args.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                    let is_builtin = crate::fingerprints::builtin_dlp_catalog()
                        .iter()
                        .any(|b| b.id.eq_ignore_ascii_case(&id));
                    if is_builtin {
                        cat_file.disabled_builtins.retain(|x| !x.eq_ignore_ascii_case(&id));
                        if !enabled {
                            cat_file.disabled_builtins.push(id.clone());
                        }
                    } else if let Some(d) = cat_file
                        .detectors
                        .iter_mut()
                        .find(|d| d.id.eq_ignore_ascii_case(&id))
                    {
                        d.enabled = enabled;
                    } else {
                        return Err(format!("DLP detector '{id}' not found"));
                    }
                    crate::fingerprints::atomic_save_dlp_catalog(&cat_file, &harness.paths.dlp_catalog_file)
                        .map_err(|e| e.to_string())?;
                    let st = crate::collector::reload_dlp_engine(Some(&cat_file));
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "fingerprints" }));
                    Ok(json!({ "toggled": id, "enabled": enabled, "catalog": st }))
                }
                "delete" => {
                    let id = opt_str(args, "id").ok_or_else(|| "id is required for delete".to_string())?;
                    if crate::fingerprints::builtin_dlp_catalog()
                        .iter()
                        .any(|b| b.id.eq_ignore_ascii_case(&id))
                    {
                        return Err(format!(
                            "Cannot delete built-in detector '{id}' — use operation='toggle' with enabled=false to disable it"
                        ));
                    }
                    let before = cat_file.detectors.len();
                    cat_file.detectors.retain(|d| !d.id.eq_ignore_ascii_case(&id));
                    if cat_file.detectors.len() == before {
                        return Err(format!("Custom DLP detector '{id}' not found"));
                    }
                    crate::fingerprints::atomic_save_dlp_catalog(&cat_file, &harness.paths.dlp_catalog_file)
                        .map_err(|e| e.to_string())?;
                    let st = crate::collector::reload_dlp_engine(Some(&cat_file));
                    ui_actions.push(json!({ "type": "refresh_rules", "layer": "fingerprints" }));
                    Ok(json!({ "deleted": id, "catalog": st }))
                }
                other => Err(format!("Unknown DLP operation '{other}'")),
            }
        }
        "get_rewrite_hits" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 500) as usize;
            let r_filter = opt_str(args, "rule_name").map(|s| s.to_ascii_lowercase());
            let a_filter = opt_str(args, "action").map(|s| s.to_ascii_lowercase());
            let hits: Vec<_> = harness
                .collector
                .rewrite_hits(500)
                .into_iter()
                .filter(|h| {
                    r_filter.as_ref().is_none_or(|rf| {
                        h.rule_name.to_ascii_lowercase().contains(rf)
                            || h.rule_id.to_ascii_lowercase().contains(rf)
                    }) && a_filter
                        .as_ref()
                        .is_none_or(|af| h.action.eq_ignore_ascii_case(af))
                })
                .take(limit)
                .collect();
            Ok(json!({ "count": hits.len(), "hits": hits }))
        }
        other => Err(format!("Unknown harness tool '{other}'")),
    }
}

type EndpointCounter = (usize, usize, usize, usize, usize);

fn summarize_patterns(flows: &[FlowRecord]) -> Value {
    let mut endpoints: BTreeMap<(String, String), EndpointCounter> = BTreeMap::new();
    let mut dissectors: HashMap<String, usize> = HashMap::new();
    let mut header_freq: HashMap<String, usize> = HashMap::new();
    let mut json_keys: HashMap<String, usize> = HashMap::new();
    let mut flagged_ids = Vec::new();

    for f in flows {
        let key = (f.process.clone(), f.host.clone());
        let ent = endpoints.entry(key).or_insert((0, 0, 0, 0, 0));
        ent.0 += 1;
        ent.1 += f.req_bytes;
        ent.2 += f.resp_bytes;
        if f.verdict == "BLOCKED" {
            ent.3 += 1;
        }
        if !f.dlp_alerts.is_empty() || !f.matched_fingerprints.is_empty() {
            ent.4 += 1;
            if flagged_ids.len() < 40 {
                flagged_ids.push(json!({
                    "flow_id": f.id,
                    "host": f.host,
                    "path": f.path,
                    "dlp": f.dlp_alerts,
                    "fingerprints": f.matched_fingerprints.iter().map(|h| &h.rule_name).collect::<Vec<_>>(),
                }));
            }
        }
        if let Some(d) = f.dissection.as_ref().and_then(|v| v.get("dissector")).and_then(|v| v.as_str()) {
            *dissectors.entry(d.to_string()).or_insert(0) += 1;
        }
        for (hk, _) in &f.req_headers {
            let kl = hk.to_ascii_lowercase();
            if kl.starts_with("x-") || kl == "user-agent" {
                *header_freq.entry(kl).or_insert(0) += 1;
            }
        }
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&f.req_body_preview) {
            for k in map.keys().take(20) {
                *json_keys.entry(k.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut ep_list: Vec<Value> = endpoints
        .into_iter()
        .map(|((proc_n, host), (count, up, down, blk, flags))| {
            json!({
                "process": proc_n,
                "host": host,
                "requests": count,
                "up_bytes": up,
                "down_bytes": down,
                "blocked": blk,
                "flagged": flags,
            })
        })
        .collect();
    ep_list.sort_by_key(|v| std::cmp::Reverse(v["requests"].as_u64()));
    ep_list.truncate(25);

    let mut top_headers: Vec<(String, usize)> = header_freq.into_iter().collect();
    top_headers.sort_by_key(|b| std::cmp::Reverse(b.1));
    top_headers.truncate(20);

    let mut top_keys: Vec<(String, usize)> = json_keys.into_iter().collect();
    top_keys.sort_by_key(|b| std::cmp::Reverse(b.1));
    top_keys.truncate(25);

    json!({
        "analyzed_flow_count": flows.len(),
        "top_endpoints": ep_list,
        "dissector_breakdown": dissectors,
        "recurring_custom_headers": top_headers,
        "recurring_json_body_keys": top_keys,
        "flagged_samples": flagged_ids,
    })
}

#[allow(clippy::result_large_err)]
pub async fn run_agent_chat(
    harness: &ToolHarness,
    messages_in: &[ChatMessageInput],
    ui_ctx: &UiContext,
    allow_unmasked: bool,
    auto_execute_mutations: bool,
) -> Result<AgentChatResult, (LlmTelemetryMeta, String)> {
    let llm_cfg = harness
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ai
        .llm
        .clone();
    if !llm_cfg.enabled || llm_cfg.default_model.trim().is_empty() {
        let err_meta = LlmTelemetryMeta {
            source: "llm_error".into(),
            provider_name: llm_cfg.name.clone(),
            api: llm_cfg.api,
            model: llm_cfg.default_model.clone(),
            latency_ms: 0,
            http_status: None,
            request_url: llm_cfg.base_url.clone(),
            usage: None,
            thinking: None,
            raw_text: "AI LLM Engine is disabled or has no model configured.".into(),
            raw_response: None,
        };
        return Err((
            err_meta,
            "AI LLM Engine is disabled or no default model is configured. Enable it in Control Center -> AI LLM Engine.".into(),
        ));
    }

    let mask_secrets = !allow_unmasked;
    let mut ctx_summary = format!(
        "Current UI Context: active_tab={}, inspector_open={}, inspector_subtab={}, selected_flow_id={}, active_live_filter={}, pcap_file={}, pcap_filter={}, selected_pcap_frame={}",
        ui_ctx.active_tab,
        ui_ctx.inspector_open,
        ui_ctx.inspector_subtab.as_deref().unwrap_or("none"),
        ui_ctx.selected_flow_id.as_deref().unwrap_or("none"),
        ui_ctx.live_filter.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "none".into()),
        ui_ctx.pcap_file.as_deref().unwrap_or("none"),
        ui_ctx.pcap_filter.as_deref().unwrap_or("none"),
        ui_ctx.selected_pcap_frame.map(|n| n.to_string()).unwrap_or_else(|| "none".into()),
    );
    if let Some(ref fid) = ui_ctx.selected_flow_id
        && let Some(f) = harness.collector.get_flow(fid, mask_secrets) {
            ctx_summary.push_str(&format!(
                "\nFocused Flow Summary: {} {}://{}{} (process={}, status={}, verdict={}, dissector={})",
                f.method,
                f.scheme,
                f.host,
                f.path,
                f.process,
                f.status_code,
                f.verdict,
                f.dissection.as_ref().and_then(|d| d.get("dissector")).and_then(|v| v.as_str()).unwrap_or("none")
            ));
        }

    let sys_prompt = format!(
        "You are the Glassgate AI Analyst & Harness Controller.\n\
{PROMPT_INJECTION_GUARD_SYSTEM}\n\
{ctx_summary}\n\n\
You control Glassgate through its published tools:\n\
- Use `set_live_filter` / `clear_live_filter` when the user asks to filter or show specific Live Traffic (this filters both existing and newly streaming packets in the UI).\n\
- Use `highlight_flows` / `pcap_highlight_frames` to visually mark interesting, anomalous, or matching packets for analysis.\n\
- Use `get_flow_detail` / `pcap_query_frames` / `pcap_get_frame` when inspecting packets or PCAP frames.\n\
- Use `analyze_flow_patterns` to find recurring endpoints, beacons, SDKs, or leaks.\n\
- Use `replay_flow` when asked to replay or test a modified request.\n\
- Choose the EXACT right rule type for the operator's goal:\n\
  * `create_policy_rule` / `upsert_policy_service` (`egress.yaml`) for allowing/blocking/removing domains or URI paths. Set `service: \"global\"` (or `\"*\"`) when the operator wants to block or allow a domain across ALL processes/services regardless of caller, or specify a custom service/process name (e.g. `service: \"cli-app\"`, `process: \"node\"`).\n\
  * `update_tls_bypass` (`ignore_hosts`) for cert-pinned / mTLS TLS passthrough.\n\
  * `create_find_and_block_rule` (`rewrites.yaml`, `action: \"block\"`) for Find & Block rules when a pattern is found in URI (`scheme://user:pass@host:port/path?query`), headers, request body, or response body (selectable via `part`: `'any'`, `'uri'`, `'headers'`, `'body'`, `'uri,body'`, etc.).\n\
  * `create_staged_rewrite_rule` (`rewrites.yaml`, `action: \"replace\"`) for modifying headers, URLs, or payloads in-flight.\n\
  * `create_fingerprint_rule` (`fingerprints.json`) for tagging/highlighting patterns without blocking.\n\
  * `create_dissector_rule` (`dissector_rules.json`) for routing endpoints to protocol decoders.\n\
  * `create_semantic_decision_rule` (`semantic_rules.yaml`) for async semantic AI judgment rules.\n\
Be concise, factual, and cite exact flow IDs, frame numbers, hosts, and tool outputs."
    );

    let mut msgs: Vec<LlmMessage> = messages_in
        .iter()
        .filter(|m| !m.content.trim().is_empty())
        .map(|m| LlmMessage {
            role: if m.role == "assistant" { "assistant".into() } else { "user".into() },
            content: m.content.clone(),
            ..Default::default()
        })
        .collect();
    if msgs.is_empty() {
        return Err((
            LlmTelemetryMeta::local_fallback(&llm_cfg, "empty", &json!({})),
            "Empty chat message".into(),
        ));
    }

    let tools = published_tool_defs();
    let mut tool_trace = Vec::new();
    let mut ui_actions = Vec::new();
    let mut last_meta: Option<LlmTelemetryMeta> = None;

    // 0 means unlimited (up to a hard 256-step safety ceiling against runaway infinite loops)
    let max_steps: usize = if llm_cfg.max_tool_steps == 0 {
        256
    } else {
        (llm_cfg.max_tool_steps as usize).clamp(1, 512)
    };
    let mut prev_call_sig = String::new();
    let mut repeat_sig_count = 0usize;

    for _step in 0..max_steps {
        let req = LlmRequest {
            model: llm_cfg.default_model.clone(),
            messages: msgs.clone(),
            system: Some(sys_prompt.clone()),
            max_tokens: Some(if llm_cfg.thinking_enabled { 4096 } else { 2048 }),
            temperature: Some(0.1),
            thinking_enabled: llm_cfg.thinking_enabled,
            thinking_effort: llm_cfg.thinking_effort,
            json_mode: false,
            tools: tools.clone(),
        };
        let res = complete_llm(&llm_cfg, &req).await.map_err(|e| {
            (LlmTelemetryMeta::from_error(&llm_cfg, &e), e.to_string())
        })?;
        last_meta = Some(LlmTelemetryMeta::from_response(&llm_cfg, &res));

        if res.tool_calls.is_empty() {
            return Ok(AgentChatResult {
                ok: true,
                reply: res.text,
                tool_trace,
                ui_actions,
                llm_meta: last_meta.unwrap(),
            });
        }

        let step_sig = res
            .tool_calls
            .iter()
            .map(|c| format!("{}:{}", c.name, c.arguments))
            .collect::<Vec<_>>()
            .join("|");
        if step_sig == prev_call_sig {
            repeat_sig_count += 1;
        } else {
            prev_call_sig = step_sig;
            repeat_sig_count = 0;
        }

        msgs.push(LlmMessage::assistant_tool_calls(
            res.text.clone(),
            res.tool_calls.clone(),
        ));
        for tc in &res.tool_calls {
            let out_res = execute_tool(
                harness,
                tc,
                mask_secrets,
                auto_execute_mutations,
                &mut ui_actions,
            )
            .await;
            let (ok, payload_val) = match out_res {
                Ok(v) => (true, v),
                Err(err_s) => (false, json!({ "error": err_s })),
            };
            let serialized = serde_json::to_string(&payload_val).unwrap_or_else(|_| "{}".into());
            tool_trace.push(ToolTraceEntry {
                id: tc.id.clone(),
                name: tc.name.clone(),
                arguments: tc.arguments.clone(),
                ok,
                result_preview: clip_str(&serialized, 500),
            });
            msgs.push(LlmMessage::tool_result(
                tc.id.clone(),
                tc.name.clone(),
                clip_str(&serialized, 18_000),
            ));
        }

        if repeat_sig_count >= 2 {
            break;
        }
    }

    // Final synthesis turn with tools disabled so the model always answers the operator
    // with what it found instead of returning a bare step-limit message.
    msgs.push(LlmMessage {
        role: "user".into(),
        content: "Tool execution budget reached or repeated calls detected. Based on the tool outputs gathered so far, provide your complete diagnosis and answer to the operator now without calling further tools.".into(),
        ..Default::default()
    });
    let synth_req = LlmRequest {
        model: llm_cfg.default_model.clone(),
        messages: msgs,
        system: Some(sys_prompt),
        max_tokens: Some(if llm_cfg.thinking_enabled { 4096 } else { 2048 }),
        temperature: Some(0.1),
        thinking_enabled: llm_cfg.thinking_enabled,
        thinking_effort: llm_cfg.thinking_effort,
        json_mode: false,
        tools: Vec::new(),
    };
    if let Ok(synth_res) = complete_llm(&llm_cfg, &synth_req).await {
        last_meta = Some(LlmTelemetryMeta::from_response(&llm_cfg, &synth_res));
        if !synth_res.text.trim().is_empty() {
            return Ok(AgentChatResult {
                ok: true,
                reply: synth_res.text,
                tool_trace,
                ui_actions,
                llm_meta: last_meta.unwrap(),
            });
        }
    }

    Ok(AgentChatResult {
        ok: true,
        reply: format!(
            "Reached tool-execution step limit ({max_steps} steps). Review the tool results above or ask a follow-up question."
        ),
        tool_trace,
        ui_actions,
        llm_meta: last_meta
            .unwrap_or_else(|| LlmTelemetryMeta::local_fallback(&llm_cfg, "chat", &json!({}))),
    })
}
