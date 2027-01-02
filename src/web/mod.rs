pub(crate) mod auth;
mod mcp;
use crate::ai::{
    AiModelInfo, AuthMode, DecisionConfig, LlmApiKind, LlmConfig, ThinkingEffort,
    build_ai_config_view,
    decisions::{SCHEMA_VERSION, list_decision_models, probe_decision_eval},
    llm::{
        LlmMessage, LlmRequest, complete_llm, ping_llm_model, probe_llm_connection,
        refresh_llm_models,
    },
    semantic::{
        SemanticDecisionRule, SemanticEvalContext, atomic_save_semantic_rules,
        curated_semantic_presets, evaluate_semantic_rule_on_flow, normalize_semantic_rule,
    },
    tools::{
        AgentChatEvent, ChatMessageInput, ToolHarness, UiContext, execute_tool,
        published_tool_defs, run_agent_chat, run_agent_chat_with_events,
    },
    workbench::{
        LlmTelemetryMeta, PROMPT_INJECTION_GUARD_SYSTEM, analyze_flow_with_ai,
        compute_rewrites_diff, generate_topic_rules_batch, parse_and_validate_single_rule,
        synthesize_topic_rules_fallback, translate_natural_language_query, wrap_untrusted_traffic,
    },
};
use crate::brand::{BuildInfo, CHANGELOG_MD, README_MD, SKILL_MD};
use crate::collector::{
    FlowCollector, FlowQuery, current_dlp_catalog_state, mask_secret_text, reload_dlp_engine,
    synthesize_flow_pcap_bytes, synthesize_http_pcap_bytes,
};
use crate::config::{
    AppConfig, AppPaths, DnsProvider, LoggingMode, atomic_write_text, save_config,
};
use crate::dissectors::{
    CustomRule, DissectionInput, DissectorMeta, delete_dissector_folder,
    install_dissector_plugin, list_optional_dissector_plugins, load_dissector_catalog,
    registered_dissectors, save_custom_rules, set_dissector_enabled, upsert_dissector_folder,
};
use crate::dns::{
    disable_sidecar, dns_creds_path, enable_sidecar, read_dns_password, sidecar_status,
};
use crate::fingerprints::{
    DlpDetectorRule, FingerprintRule, atomic_save_dlp_catalog, atomic_save_fingerprints,
    builtin_dlp_catalog, curated_fingerprint_presets, load_or_seed_dlp_catalog,
    normalize_fingerprint_rule, validate_dlp_detector,
};
use crate::host::dns::detect_default_interface;
use crate::host::doctor::{append_ai_live_probes, run_doctor};
use crate::host::firewall::{current_uid, status as fw_status};
use crate::host::instance::{
    PortReassignment, probe_service_status, read_running_instance, read_tail_lines,
    write_instance_lock,
};
use crate::host::manifest::{RuntimePortsSnapshot, SystemManifest, record_runtime_ports};
use crate::host::privilege::{PrivilegedOp, RuntimeContext, execute_privileged};
use crate::policy::{
    EgressPolicy, TelemetryFixture, apply_telemetry_fixture_from, atomic_save_policy,
    build_rule_preview, delete_user_egress_template, evaluate_policy,
    import_egress_template_plugin, list_optional_egress_template_plugins, load_egress_templates,
    save_user_egress_template, unapply_telemetry_fixture_from, validate_policy,
};
use crate::proxy::ProxyContext;
use crate::proxy::ProxySupervisor;
use crate::proxy::ca::CaAuthority;
use crate::proxy::{GovernedReplayInput, ReplayError, execute_governed_replay};
use crate::rewrite::{
    RewriteRule, atomic_save_rules, built_in_templates, dry_run_test, normalize_rule,
};
use crate::sharkd::SharkdBridge;
use crate::time_util::now_rfc3339;
use anyhow::{Context, Result};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use futures_util::StreamExt;
use rand::Rng;
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

static CONTROL_PROBES_CACHE: OnceLock<RwLock<Option<(Instant, Value)>>> = OnceLock::new();

pub fn invalidate_control_status_cache() {
    if let Some(lock) = CONTROL_PROBES_CACHE.get()
        && let Ok(mut g) = lock.write() {
            *g = None;
        }
}

fn cached_slow_control_probes(state: &AppState, cfg: &AppConfig) -> Value {
    let lock = CONTROL_PROBES_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(g) = lock.read()
        && let Some((ts, ref val)) = *g
            && ts.elapsed() < Duration::from_secs(5) {
                return val.clone();
            }
    let dns = sidecar_status(cfg, Some(&state.paths));
    let manifest = SystemManifest::load(&state.paths.manifest_file, &cfg.brand.slug);
    let cache = state.paths.cache_stats();
    let runtime = RuntimeContext::probe(&cfg.brand.slug);
    let instance = read_running_instance(&state.paths, cfg);
    let service = probe_service_status(cfg);
    let ca_trust = crate::proxy::ca::probe_ca_trust_status(&state.paths, &cfg.brand.slug);
    let val = json!({
        "dns": dns,
        "manifest": manifest,
        "cache": cache,
        "runtime": runtime,
        "instance": instance,
        "service": service,
        "ca_trust": ca_trust,
    });
    if let Ok(mut g) = lock.write() {
        *g = Some((Instant::now(), val.clone()));
    }
    val
}
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(RustEmbed)]
#[folder = "assets/static"]
pub(crate) struct StaticAssets;

pub struct AppState {
    pub config: Arc<RwLock<AppConfig>>,
    pub paths: AppPaths,
    pub policy: Arc<RwLock<EgressPolicy>>,
    pub policy_raw: Arc<RwLock<String>>,
    pub rewrites: Arc<RwLock<Vec<RewriteRule>>>,
    pub custom_rules: Arc<RwLock<Vec<CustomRule>>>,
    pub custom_rules_raw: Arc<RwLock<String>>,
    pub fingerprints: Arc<RwLock<Vec<FingerprintRule>>>,
    pub semantic_rules: Arc<RwLock<Vec<SemanticDecisionRule>>>,
    pub collector: Arc<FlowCollector>,
    pub ca: Arc<CaAuthority>,
    pub supervisor: Arc<ProxySupervisor>,
    pub proxy_ctx: Arc<ProxyContext>,
    pub sharkd: Arc<SharkdBridge>,
    pub token: Arc<RwLock<String>>,
    pub mask_secrets: AtomicBool,
}

pub use auth::{load_or_create_token, rotate_token};
#[cfg(test)]
#[allow(unused_imports)]
pub use mcp::MCP_BOUNDARY_FORBIDDEN_TOOLS;
pub(crate) use auth::check_same_origin;
use auth::{check_auth, enforce_loopback_origin_middleware, forbidden_origin, unauthorized};
use mcp::{api_mcp_discovery, api_mcp_jsonrpc};

pub fn build_router(state: Arc<AppState>) -> Router {
    let csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss: ws://127.0.0.1:* ws://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

    Router::new()
        // Public health, brand identity & SOTA LLM/Agent discovery docs
        .route("/api/health", get(api_health))
        .route("/api/brand", get(api_brand))
        .route("/llms.txt", get(serve_llms_txt))
        .route("/llms-full.txt", get(serve_llms_full_txt))
        .route("/skill.md", get(serve_skill_md))
        .route("/.well-known/skill.md", get(serve_skill_md))
        // Model Context Protocol (MCP) Streamable HTTP endpoint (Bearer-authenticated, boundary-isolated)
        .route("/mcp", get(api_mcp_discovery).post(api_mcp_jsonrpc))
        // Authenticated metadata & control plane
        .route("/api/meta", get(api_meta))
        .route("/api/control/status", get(api_control_status))
        .route("/api/control/proxy/start", post(api_proxy_start))
        .route("/api/control/proxy/stop", post(api_proxy_stop))
        .route("/api/control/proxy/restart", post(api_proxy_restart))
        .route(
            "/api/control/settings",
            get(api_get_settings).post(api_update_settings),
        )
        .route(
            "/api/ai/config",
            get(api_get_ai_config).post(api_update_ai_config),
        )
        .route("/api/ai/llm/models", post(api_ai_llm_models))
        .route("/api/ai/llm/test", post(api_ai_llm_test))
        .route("/api/ai/decision/models", post(api_ai_decision_models))
        .route("/api/ai/decision/test", post(api_ai_decision_test))
        .route(
            "/api/ai/decisions",
            get(api_get_ai_decisions).delete(api_clear_ai_decisions),
        )
        .route("/api/ai/decision/enqueue", post(api_ai_decision_enqueue))
        .route("/api/ai/rewrites/suggest", post(api_ai_rewrite_suggest))
        .route(
            "/api/ai/rewrites/generate-batch",
            post(api_ai_rewrite_generate_batch),
        )
        .route(
            "/api/ai/rewrites/commit-batch",
            post(api_ai_rewrite_commit_batch),
        )
        .route(
            "/api/ai/rewrites/activate-batch",
            post(api_ai_rewrite_activate_batch),
        )
        .route("/api/ai/query/translate", post(api_ai_query_translate))
        .route("/api/ai/flows/ask", post(api_ai_flow_ask))
        .route("/api/ai/tools", get(api_ai_tools))
        .route("/api/ai/chat", post(api_ai_chat))
        .route("/api/ai/chat/stream", post(api_ai_chat_stream))
        .route(
            "/api/semantic-rules",
            get(api_get_semantic_rules).post(api_upsert_semantic_rule),
        )
        .route("/api/semantic-rules/{id}", delete(api_delete_semantic_rule))
        .route(
            "/api/fingerprints",
            get(api_get_fingerprints).post(api_upsert_fingerprint),
        )
        .route("/api/fingerprints/{id}", delete(api_delete_fingerprint))
        .route(
            "/api/dlp",
            get(api_get_dlp_catalog).post(api_manage_dlp_catalog),
        )
        .route("/api/rewrites/templates", get(api_rewrite_templates))
        .route("/api/control/routing", post(api_control_routing))
        .route("/api/control/dns", post(api_control_dns))
        .route("/api/control/dns/creds", get(api_control_dns_creds))
        .route("/api/control/ca", post(api_control_ca))
        .route("/api/control/rollback", post(api_control_rollback))
        .route("/api/doctor", get(api_doctor))
        .route("/api/doctor/fix", post(api_doctor_fix))
        .route("/api/logs", get(api_logs))
        .route("/api/manifest", get(api_get_manifest))
        .route("/api/cache/clean", post(api_clean_cache))
        .route("/api/ca/cert", get(api_download_ca))
        // Flows & stats
        .route("/api/flows", get(api_flows))
        .route("/api/flows/clear", post(api_flows_clear))
        .route("/api/flows/{id}", get(api_flow_detail))
        .route("/api/flows/{id}/deep-dissect", post(api_flow_deep_dissect))
        .route("/api/flows/{id}/pin", post(api_flow_pin))
        .route("/api/flows/{id}/classification", post(api_flow_classification))
        .route("/api/flows/replay", post(api_flow_replay))
        .route("/api/flows/{id}/download/{dir}", get(api_flow_download))
        .route("/api/endpoints", get(api_endpoints))
        .route("/api/stats", get(api_stats))
        .route("/api/violations", get(api_violations))
        // Egress Policy & Extensible Telemetry Templates
        .route("/api/policy", get(api_get_policy).put(api_save_policy))
        .route("/api/policy/validate", post(api_validate_policy))
        .route("/api/policy/test", post(api_test_policy))
        .route("/api/policy/preview", post(api_preview_policy))
        .route(
            "/api/policy/fixtures",
            get(api_get_policy_fixtures).post(api_save_policy_fixture),
        )
        .route(
            "/api/policy/fixtures/import",
            post(api_import_policy_fixture_plugin),
        )
        .route("/api/policy/fixtures/{id}", delete(api_delete_policy_fixture))
        .route(
            "/api/policy/fixtures/apply",
            post(api_apply_policy_fixture),
        )
        .route(
            "/api/policy/fixtures/unapply",
            post(api_unapply_policy_fixture),
        )
        // Match & Replace
        .route(
            "/api/rewrites",
            get(api_get_rewrites)
                .post(api_upsert_rewrite)
                .put(api_save_rewrites),
        )
        .route("/api/rewrites/bulk", put(api_save_rewrites))
        .route("/api/rewrites/{id}", delete(api_delete_rewrite))
        .route("/api/rewrites/test", post(api_test_rewrite))
        .route(
            "/api/rewrites/hits",
            get(api_rewrite_hits).delete(api_clear_rewrite_hits),
        )
        // L7 Dissectors & Loadable Plugins
        .route("/api/dissectors", get(api_get_dissectors))
        .route(
            "/api/dissectors/plugins",
            get(api_get_dissector_plugins).post(api_install_dissector_plugin),
        )
        .route("/api/dissectors/{id}/toggle", post(api_toggle_dissector))
        .route("/api/dissectors/folder", post(api_save_dissector_folder))
        .route(
            "/api/dissectors/folder/{id}",
            delete(api_delete_dissector_folder),
        )
        .route("/api/dissectors/custom", put(api_save_custom_dissectors))
        .route("/api/dissectors/test", post(api_test_dissector))
        // Wireshark / sharkd PCAP
        .route("/api/pcap/files", get(api_pcap_files))
        .route("/api/pcap/recording/start", post(api_pcap_recording_start))
        .route("/api/pcap/recording/stop", post(api_pcap_recording_stop))
        .route("/api/pcap/frames", get(api_pcap_frames))
        .route("/api/pcap/frame/{num}", get(api_pcap_frame))
        .route("/api/update/check", get(api_update_check))
        .route("/api/update/apply", post(api_update_apply))
        // File Vault (read-only observe.sock telemetry + RAM-only opaque-UID picker -> OS elevation seam)
        .route("/api/vault/status", get(api_vault_observe_status))
        .route("/api/vault/audit", get(api_vault_observe_audit))
        .route("/api/vault/rules", get(api_vault_observe_rules))
        .route("/api/vault/picker/roots", get(api_vault_picker_roots))
        .route("/api/vault/picker/list", get(api_vault_picker_list))
        .route("/api/vault/protect", post(api_vault_protect_by_uid))
        .route("/api/vault/unprotect", post(api_vault_unprotect_by_id))
        .route("/api/vault/open-console", post(api_vault_open_console))
        // WebSocket live feed
        .route("/ws/flows", get(ws_flows))
        // Embedded offline SPA assets
        .route("/favicon.ico", get(|| async { serve_asset("brand/favicon-32.png") }))
        .route("/", get(serve_index))
        .route("/{*path}", get(serve_static))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_loopback_origin_middleware,
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(csp),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .with_state(state)
}

async fn serve_index() -> Response {
    serve_asset("index.html")
}

async fn serve_static(AxumPath(path): AxumPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() {
        return serve_asset("index.html");
    }
    serve_asset(clean)
}

fn serve_asset(path: &str) -> Response {
    if let Some(file) = StaticAssets::get(path) {
        let mime = match Path::new(path).extension().and_then(|s| s.to_str()) {
            Some("html") => "text/html; charset=utf-8",
            Some("css") => "text/css; charset=utf-8",
            Some("js") => "application/javascript; charset=utf-8",
            Some("svg") => "image/svg+xml",
            Some("json") => "application/json",
            Some("png") => "image/png",
            _ => "application/octet-stream",
        };
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, HeaderValue::from_static(mime))],
            file.data,
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

async fn api_health() -> impl IntoResponse {
    Json(json!({ "ok": true }))
}

async fn api_brand(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let info = BuildInfo::current(cfg.brand);
    Json(json!({
        "app_name": info.brand.app_name,
        "slug": info.brand.slug,
        "cli_alias": info.brand.cli_alias,
        "tagline": info.brand.tagline,
        "version": info.version,
        "git_hash": info.git_hash,
        "build_date": info.build_date,
    }))
}

async fn api_meta(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let info = BuildInfo::current(cfg.brand.clone());
    Json(json!({
        "build": info,
        "changelog_md": CHANGELOG_MD,
        "paths": {
            "config_dir": state.paths.config_dir.display().to_string(),
            "creds_dir": state.paths.creds_dir.display().to_string(),
            "cache_dir": state.paths.cache_dir.display().to_string(),
            "scratch_dir": state.paths.scratch_dir.display().to_string(),
            "manifest_file": state.paths.manifest_file.display().to_string(),
            "config_file": state.paths.config_file.display().to_string(),
            "policy_file": state.paths.policy_file.display().to_string(),
            "rewrites_file": state.paths.rewrites_file.display().to_string(),
            "custom_rules_file": state.paths.custom_rules_file.display().to_string(),
            "fingerprints_file": state.paths.fingerprints_file.display().to_string(),
            "semantic_rules_file": state.paths.semantic_rules_file.display().to_string(),
            "protos_dir": state.paths.protos_dir.display().to_string(),
            "recordings_dir": state.collector.recordings_dir().display().to_string(),
            "ca_cert": state.paths.ca_cert.display().to_string(),
            "token_file": state.paths.token_file.display().to_string(),
            "archive_dir": state.paths.archive_flows_dir.display().to_string(),
            "captures_dir": state.paths.captures_dir.display().to_string(),
        },
        "runtime": RuntimeContext::probe(&cfg.brand.slug),
        "sharkd_available": state.sharkd.is_bridge_available(),
        "proto_files": state.sharkd.list_proto_files(),
        "mask_secrets": state.mask_secrets.load(Ordering::Relaxed),
        "logging_mode": state.collector.logging_mode(),
        "ring_capacity": state.collector.ring_capacity(),
        "ignore_hosts": cfg.ignore_hosts,
        "http_proxy_port": cfg.http_proxy_port,
        "socks5_port": cfg.socks5_port,
        "transparent_port": cfg.transparent_port,
        "transparent_ports": cfg.effective_transparent_ports(),
        "transparent_all_ports": cfg.transparent_all_ports,
        "auto_passthrough_on_tls_error": cfg.auto_passthrough_on_tls_error,
        "tls_fail_threshold": cfg.tls_fail_threshold,
    }))
    .into_response()
}

async fn api_control_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let proxy = state.supervisor.status().await;
    let firewall = fw_status(&cfg);
    let stats = state.collector.stats();
    let slow = cached_slow_control_probes(&state, &cfg);
    let active_mode = if firewall.active {
        if firewall.containers_enabled {
            "transparent-containers"
        } else {
            "transparent"
        }
    } else if proxy.running {
        "proxy"
    } else {
        "direct"
    };
    Json(json!({
        "runtime": slow.get("runtime").cloned().unwrap_or(Value::Null),
        "instance": slow.get("instance").cloned().unwrap_or(Value::Null),
        "service": slow.get("service").cloned().unwrap_or(Value::Null),
        "config_file": state.paths.config_file.display().to_string(),
        "active_mode": active_mode,
        "proxy": proxy,
        "firewall": firewall,
        "dns": slow.get("dns").cloned().unwrap_or(Value::Null),
        "ca_trust": slow.get("ca_trust").cloned().unwrap_or(Value::Null),
        "pcap_recording": state.collector.pcap_recording_status(),
        "stats": stats,
        "manifest": slow.get("manifest").cloned().unwrap_or(Value::Null),
        "cache": slow.get("cache").cloned().unwrap_or(Value::Null),
        "mask_secrets": state.mask_secrets.load(Ordering::Relaxed),
        "logging_mode": state.collector.logging_mode(),
        "ring_capacity": state.collector.ring_capacity(),
        "ignore_hosts": cfg.ignore_hosts,
        "http_proxy_port": cfg.http_proxy_port,
        "socks5_port": cfg.socks5_port,
        "transparent_port": cfg.transparent_port,
        "transparent_ports": cfg.effective_transparent_ports(),
        "transparent_all_ports": cfg.transparent_all_ports,
        "auto_passthrough_on_tls_error": cfg.auto_passthrough_on_tls_error,
        "tls_fail_threshold": cfg.tls_fail_threshold,
        "session_passthrough_hosts": state.supervisor.session_passthrough_hosts(),
    }))
    .into_response()
}

fn sync_runtime_ports_after_proxy_change(
    state: &AppState,
    proxy_reassignments: &[PortReassignment],
) {
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let my_pid = std::process::id();
    let now = now_rfc3339();
    let mut merged: Vec<PortReassignment> = Vec::new();
    if let Some(mut inst) = read_running_instance(&state.paths, &cfg) {
        if inst.pid == my_pid {
            merged.extend(
                inst.port_reassignments
                    .into_iter()
                    .filter(|r| r.service == "web_ui"),
            );
            merged.extend(proxy_reassignments.iter().cloned());
            inst.http_port = cfg.http_proxy_port;
            inst.socks5_port = Some(cfg.socks5_port);
            inst.transparent_port = Some(cfg.transparent_port);
            inst.port_reassignments = merged.clone();
            let _ = write_instance_lock(&state.paths, &inst);
        }
    } else {
        merged.extend(proxy_reassignments.iter().cloned());
    }
    record_runtime_ports(
        &state.paths.manifest_file,
        &cfg.brand.slug,
        RuntimePortsSnapshot {
            pid: my_pid,
            ui_bind: cfg.ui_bind,
            ui_port: cfg.ui_port,
            proxy_bind: cfg.proxy_bind,
            http_proxy_port: cfg.http_proxy_port,
            socks5_port: cfg.socks5_port,
            transparent_port: cfg.transparent_port,
            reassignments: merged,
            updated_at: now,
        },
    );
}

async fn api_proxy_start(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match state.supervisor.start().await {
        Ok(st) => {
            sync_runtime_ports_after_proxy_change(&state, &st.port_reassignments);
            Json(json!({ "ok": true, "proxy": st })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_proxy_stop(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    // Fail-open guarantee: if transparent firewall redirection is active, remove it BEFORE
    // stopping proxy listeners so host/container traffic is never sent to a closed port!
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut fw_note = None;
    if fw_status(&cfg).active {
        match run_priv_blocking(PrivilegedOp::FirewallDisable, cfg.clone(), state.paths.clone()).await {
            Ok(out) => fw_note = Some(out.message),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": format!("Refusing to stop proxy while transparent firewall redirection is still active ({e}). Switch routing mode to Direct/Proxy first.")
                    })),
                )
                    .into_response();
            }
        }
    }
    let st = state.supervisor.stop().await;
    invalidate_control_status_cache();
    Json(json!({ "ok": true, "proxy": st, "firewall_note": fw_note, "firewall": fw_status(&cfg) })).into_response()
}

async fn api_proxy_restart(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match state.supervisor.restart().await {
        Ok(st) => {
            sync_runtime_ports_after_proxy_change(&state, &st.port_reassignments);
            Json(json!({ "ok": true, "proxy": st })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_get_settings(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Json(json!({
        "config_file": state.paths.config_file.display().to_string(),
        "mask_secrets": state.mask_secrets.load(Ordering::Relaxed),
        "logging_mode": state.collector.logging_mode(),
        "ring_buffer_size": state.collector.ring_capacity(),
        "ignore_hosts": cfg.ignore_hosts,
        "dns_provider": cfg.dns_provider,
        "http_proxy_port": cfg.http_proxy_port,
        "socks5_port": cfg.socks5_port,
        "transparent_port": cfg.transparent_port,
        "transparent_ports": cfg.effective_transparent_ports(),
        "transparent_all_ports": cfg.transparent_all_ports,
        "auto_passthrough_on_tls_error": cfg.auto_passthrough_on_tls_error,
        "tls_fail_threshold": cfg.tls_fail_threshold,
        "session_passthrough_hosts": state.supervisor.session_passthrough_hosts(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SettingsUpdate {
    mask_secrets: Option<bool>,
    logging_mode: Option<String>,
    ring_buffer_size: Option<usize>,
    ignore_hosts: Option<Vec<String>>,
    dns_provider: Option<String>,
    http_proxy_port: Option<u16>,
    socks5_port: Option<u16>,
    transparent_port: Option<u16>,
    transparent_ports: Option<Vec<u16>>,
    transparent_all_ports: Option<bool>,
    auto_passthrough_on_tls_error: Option<bool>,
    tls_fail_threshold: Option<u32>,
    clear_session_passthrough: Option<bool>,
}

async fn api_update_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SettingsUpdate>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }

    let mut listeners_changed = false;
    let mut firewall_ports_changed = false;
    let mut parsed_logging_mode: Option<LoggingMode> = None;
    let mut clamped_ring: Option<usize> = None;

    let mut draft = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(m) = body.mask_secrets {
        draft.redact_secrets_default = m;
    }
    if let Some(ref lm) = body.logging_mode {
        match lm.parse::<LoggingMode>() {
            Ok(mode) => {
                draft.logging_mode = mode;
                parsed_logging_mode = Some(mode);
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    }
    if let Some(sz) = body.ring_buffer_size {
        let clamped = sz.clamp(50, 10_000);
        draft.ring_buffer_size = clamped;
        clamped_ring = Some(clamped);
    }
    if let Some(ih) = body.ignore_hosts {
        draft.ignore_hosts = ih
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(ref dp) = body.dns_provider
        && let Ok(p) = dp.parse::<DnsProvider>() {
            draft.dns_provider = p;
        }
    if let Some(p) = body.http_proxy_port {
        if p == 0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "http_proxy_port must be 1..65535" })),
            )
                .into_response();
        }
        if draft.http_proxy_port != p {
            draft.http_proxy_port = p;
            listeners_changed = true;
        }
    }
    if let Some(p) = body.socks5_port
        && draft.socks5_port != p {
            draft.socks5_port = p;
            listeners_changed = true;
        }
    if let Some(p) = body.transparent_port
        && draft.transparent_port != p {
            draft.transparent_port = p;
            listeners_changed = true;
            firewall_ports_changed = true;
        }
    if let Some(ports) = body.transparent_ports {
        let mut clean: Vec<u16> = ports.into_iter().filter(|&p| p > 0).collect();
        clean.sort_unstable();
        clean.dedup();
        if clean.len() > 64 {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Maximum 64 custom transparent ports; enable Intercept All TCP Ports instead." }))).into_response();
        }
        if clean.is_empty() {
            clean = vec![80, 443];
        }
        if draft.transparent_ports != clean {
            draft.transparent_ports = clean;
            firewall_ports_changed = true;
        }
    }
    if let Some(all_p) = body.transparent_all_ports
        && draft.transparent_all_ports != all_p {
            draft.transparent_all_ports = all_p;
            firewall_ports_changed = true;
        }
    if let Some(ap) = body.auto_passthrough_on_tls_error {
        draft.auto_passthrough_on_tls_error = ap;
    }
    if let Some(th) = body.tls_fail_threshold {
        draft.tls_fail_threshold = th;
    }

    // Reject conflicting non-zero listener ports inside this instance before committing
    let mut seen_ports: Vec<(u16, &str)> = vec![
        (draft.ui_port, "Web UI"),
        (draft.http_proxy_port, "HTTP/HTTPS Proxy"),
    ];
    if draft.socks5_port > 0 {
        seen_ports.push((draft.socks5_port, "SOCKS5 Proxy"));
    }
    if draft.transparent_port > 0 {
        seen_ports.push((draft.transparent_port, "Transparent Listener"));
    }
    for i in 0..seen_ports.len() {
        for j in (i + 1)..seen_ports.len() {
            if seen_ports[i].0 == seen_ports[j].0 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Port {} cannot be used by both {} and {}.", seen_ports[i].0, seen_ports[i].1, seen_ports[j].1) })),
                )
                    .into_response();
            }
        }
    }

    // Commit validated changes atomically
    if let Some(m) = body.mask_secrets {
        state.mask_secrets.store(m, Ordering::Relaxed);
    }
    if body.clear_session_passthrough == Some(true) {
        state.supervisor.clear_session_passthrough();
    }
    if let Some(mode) = parsed_logging_mode {
        state.collector.set_logging_mode(mode);
    }
    if let Some(clamped) = clamped_ring {
        state.collector.set_ring_capacity(clamped);
    }
    let snap = {
        let mut cfg = state.config.write().unwrap_or_else(|e| e.into_inner());
        *cfg = draft.clone();
        draft
    };
    crate::proxy::upstream::set_global_transport_settings(
        crate::proxy::upstream::transport_settings_from_config(&snap),
    );
    let _ = save_config(&snap, &state.paths.config_file);

    let mut notes: Vec<String> = Vec::new();
    if listeners_changed && state.supervisor.status().await.running {
        match state.supervisor.restart().await {
            Ok(st) => {
                sync_runtime_ports_after_proxy_change(&state, &st.port_reassignments);
                if st.port_reassignments.is_empty() {
                    notes.push("Proxy listeners restarted on updated ports.".to_string());
                } else {
                    let ra = st
                        .port_reassignments
                        .iter()
                        .map(|r| format!("{} {}:{}", r.service, r.requested, r.assigned))
                        .collect::<Vec<_>>()
                        .join(", ");
                    notes.push(format!(
                        "Requested port(s) already in use on host — auto-reassigned ({ra})."
                    ));
                }
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(
                        json!({ "error": format!("Saved config, but proxy restart failed: {e}") }),
                    ),
                )
                    .into_response();
            }
        }
    }
    let live_cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let fw_now = fw_status(&live_cfg);
    if firewall_ports_changed && fw_now.active && live_cfg.transparent_port > 0 {
        let op = PrivilegedOp::FirewallEnable {
            proxy_uid: current_uid(),
            include_containers: fw_now.containers_enabled,
            transparent_port: live_cfg.transparent_port,
            intercept_ports: live_cfg.effective_transparent_ports(),
            all_ports: live_cfg.transparent_all_ports,
        };
        match run_priv_blocking(op, live_cfg.clone(), state.paths.clone()).await {
            Ok(out) => notes.push(format!("Firewall rules updated ({}).", out.message)),
            Err(e) => notes.push(format!(
                "Firewall re-apply skipped ({e}); re-enable Transparent mode to apply."
            )),
        }
    }

    Json(json!({
        "ok": true,
        "config_file": state.paths.config_file.display().to_string(),
        "notes": notes,
        "mask_secrets": state.mask_secrets.load(Ordering::Relaxed),
        "logging_mode": state.collector.logging_mode(),
        "ring_buffer_size": state.collector.ring_capacity(),
        "ignore_hosts": live_cfg.ignore_hosts,
        "dns_provider": live_cfg.dns_provider,
        "http_proxy_port": live_cfg.http_proxy_port,
        "socks5_port": live_cfg.socks5_port,
        "transparent_port": live_cfg.transparent_port,
        "transparent_ports": live_cfg.effective_transparent_ports(),
        "transparent_all_ports": live_cfg.transparent_all_ports,
        "auto_passthrough_on_tls_error": live_cfg.auto_passthrough_on_tls_error,
        "tls_fail_threshold": live_cfg.tls_fail_threshold,
        "session_passthrough_hosts": state.supervisor.session_passthrough_hosts(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RoutingReq {
    mode: String,
    #[serde(default)]
    containers: bool,
}

async fn run_priv_blocking(
    op: PrivilegedOp,
    cfg: AppConfig,
    paths: AppPaths,
) -> Result<crate::host::privilege::PrivilegedOutcome> {
    let res = tokio::task::spawn_blocking(move || execute_privileged(&op, &cfg, &paths))
        .await
        .map_err(|e| anyhow::anyhow!("privileged task panicked: {e}"))?;
    invalidate_control_status_cache();
    res
}

async fn api_control_routing(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<RoutingReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let paths = state.paths.clone();
    match body.mode.to_ascii_lowercase().as_str() {
        "direct" => {
            let fw_before = fw_status(&cfg);
            let mut elevated_via = "none".to_string();
            if fw_before.active {
                match run_priv_blocking(PrivilegedOp::FirewallDisable, cfg.clone(), paths.clone()).await {
                    Ok(out) => elevated_via = out.elevated_via,
                    Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
                }
            }
            invalidate_control_status_cache();
            Json(json!({
                "ok": true,
                "mode": "direct",
                "elevated_via": elevated_via,
                "detail": "Direct host routing active (transparent firewall redirection disabled; proxy engine state unchanged).",
                "proxy": state.supervisor.status().await,
                "firewall": fw_status(&cfg)
            }))
            .into_response()
        }
        "off" => {
            let fw_before = fw_status(&cfg);
            let mut elevated_via = "none".to_string();
            if fw_before.active {
                match run_priv_blocking(PrivilegedOp::FirewallDisable, cfg.clone(), paths.clone()).await {
                    Ok(out) => elevated_via = out.elevated_via,
                    Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
                }
            }
            let st = state.supervisor.stop().await;
            invalidate_control_status_cache();
            Json(json!({ "ok": true, "mode": "off", "detail": "Firewall redirection removed and proxy listeners stopped.", "elevated_via": elevated_via, "proxy": st, "firewall": fw_status(&cfg) })).into_response()
        }
        "proxy" => {
            let fw_before = fw_status(&cfg);
            if fw_before.active
                && let Err(e) = run_priv_blocking(PrivilegedOp::FirewallDisable, cfg.clone(), paths.clone()).await {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
                }
            match state.supervisor.start().await {
                Ok(st) => {
                    sync_runtime_ports_after_proxy_change(&state, &st.port_reassignments);
                    invalidate_control_status_cache();
                    Json(json!({ "ok": true, "mode": "proxy", "proxy": st, "firewall": fw_status(&cfg) })).into_response()
                }
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
            }
        }
        "transparent" => {
            let live_cfg_pre = state
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if live_cfg_pre.socket_mark > 0
                && !crate::host::privilege::can_set_socket_mark(live_cfg_pre.socket_mark)
            {
                let exe_disp = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| live_cfg_pre.brand.slug.clone());
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": format!(
                            "Running proxy lacks CAP_NET_ADMIN (required for SO_MARK=0x{:x} loop prevention). Run `sudo setcap cap_net_admin+eip {exe_disp}` and restart `{}`.",
                            live_cfg_pre.socket_mark,
                            live_cfg_pre.brand.cli_alias
                        )
                    })),
                )
                    .into_response();
            }
            match state.supervisor.start().await {
                Ok(st) => sync_runtime_ports_after_proxy_change(&state, &st.port_reassignments),
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
            }
            let live_cfg = state
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let op = PrivilegedOp::FirewallEnable {
                proxy_uid: current_uid(),
                include_containers: body.containers,
                transparent_port: live_cfg.transparent_port,
                intercept_ports: live_cfg.effective_transparent_ports(),
                all_ports: live_cfg.transparent_all_ports,
            };
            match run_priv_blocking(op, live_cfg.clone(), paths).await {
                Ok(out) => {
                    invalidate_control_status_cache();
                    Json(json!({
                        "ok": true,
                        "mode": "transparent",
                        "elevated_via": out.elevated_via,
                        "detail": out.message,
                        "firewall": fw_status(&live_cfg),
                    }))
                    .into_response()
                }
                Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
            }
        }
        "portal" => {
            let mut notes = Vec::new();
            if fw_status(&cfg).active {
                match run_priv_blocking(PrivilegedOp::FirewallDisable, cfg.clone(), paths.clone()).await {
                    Ok(out) => notes.push(out.message),
                    Err(e) => notes.push(format!("Firewall: {e}")),
                }
            }
            let ctx = RuntimeContext::probe(&cfg.brand.slug);
            if !ctx.is_container {
                if let Some(iface) = detect_default_interface() {
                    match run_priv_blocking(PrivilegedOp::DnsRevert { interface: iface }, cfg.clone(), paths).await {
                        Ok(out) => notes.push(out.message),
                        Err(e) => notes.push(format!("DNS: {e}")),
                    }
                }
            } else {
                notes.push("Container mode: host systemd-resolved skipped.".to_string());
            }
            invalidate_control_status_cache();
            Json(json!({
                "ok": true,
                "mode": "portal",
                "detail": if notes.is_empty() {
                    "Captive portal safe-pass active.".to_string()
                } else {
                    notes.join(" · ")
                },
                "firewall": fw_status(&cfg),
            }))
            .into_response()
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Unknown mode '{other}' (use off|proxy|transparent|portal)") })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DnsReq {
    action: String,
    provider: Option<String>,
    #[serde(default = "default_true")]
    route_host: bool,
}

fn default_true() -> bool {
    true
}

async fn api_control_dns(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DnsReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let snap = {
        let mut cfg = state.config.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref p) = body.provider
            && let Ok(prov) = p.parse::<DnsProvider>() {
                cfg.dns_provider = prov;
            }
        cfg.clone()
    };
    let _ = save_config(&snap, &state.paths.config_file);
    let paths = state.paths.clone();

    match body.action.to_ascii_lowercase().as_str() {
        "start" | "on" => {
            let snap_c = snap.clone();
            let paths_c = paths.clone();
            let start_res = tokio::task::spawn_blocking(move || {
                enable_sidecar(&snap_c, &paths_c, snap_c.dns_provider, false)
            })
            .await
            .map_err(|e| anyhow::anyhow!("DNS start task panicked: {e}"))
            .and_then(|r| r);
            match start_res {
                Ok(st) => {
                    let mut msg = format!(
                        "{} DNS sidecar started on {}.",
                        snap.dns_provider, st.dns_endpoint
                    );
                    if st.has_password {
                        msg = format!(
                            "{msg} Fresh random Pi-hole admin password provisioned — use Show or Copy below."
                        );
                    }
                    if body.route_host
                        && let (Ok(ip), Some(iface)) =
                            (snap.dns_listen_ip.parse(), detect_default_interface())
                        {
                            match run_priv_blocking(
                                PrivilegedOp::DnsRoute {
                                    dns_ip: ip,
                                    dns_port: st.dns_port,
                                    interface: iface,
                                },
                                snap.clone(),
                                paths.clone(),
                            )
                            .await
                            {
                                Ok(out) => msg = format!("{msg} {}", out.message),
                                Err(e) => msg = format!("{msg} (Host DNS route skipped: {e})"),
                            }
                        }
                    invalidate_control_status_cache();
                    Json(json!({ "ok": true, "message": msg, "dns": sidecar_status(&snap, Some(&paths)) })).into_response()
                }
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        "stop" | "off" => {
            let cur_dns = sidecar_status(&snap, Some(&paths)).host_dns;
            let ctx = RuntimeContext::probe(&snap.brand.slug);
            let mut revert_note = String::new();
            let needs_revert = cur_dns.sinkhole_routed
                || cur_dns.current_servers.is_empty()
                || !cur_dns.default_route;
            if needs_revert && !ctx.is_container
                && let Some(iface) = detect_default_interface() {
                    match run_priv_blocking(
                        PrivilegedOp::DnsRevert { interface: iface },
                        snap.clone(),
                        paths.clone(),
                    )
                    .await
                    {
                        Ok(out) => revert_note = format!(" {}", out.message),
                        Err(e) => {
                            if cur_dns.sinkhole_routed {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({ "error": format!("Could not revert host DNS before stopping sidecar (keeping container running so internet stays up): {e}") })),
                                )
                                    .into_response();
                            }
                        }
                    }
                }
            let snap_c = snap.clone();
            let paths_c = paths.clone();
            let stop_res =
                tokio::task::spawn_blocking(move || disable_sidecar(&snap_c, Some(&paths_c)))
                    .await
                    .map_err(|e| anyhow::anyhow!("DNS stop task panicked: {e}"))
                    .and_then(|r| r);
            match stop_res {
                Ok(st) => {
                    invalidate_control_status_cache();
                    Json(json!({
                        "ok": true,
                        "message": format!("DNS sidecar stopped.{revert_note}"),
                        "dns": st
                    }))
                    .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        "revert" => {
            let Some(iface) = detect_default_interface() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "No default host interface detected." })),
                )
                    .into_response();
            };
            match run_priv_blocking(PrivilegedOp::DnsRevert { interface: iface }, snap.clone(), paths.clone()).await {
                Ok(out) => {
                    invalidate_control_status_cache();
                    Json(json!({ "ok": true, "message": out.message, "elevated_via": out.elevated_via, "dns": sidecar_status(&snap, Some(&paths)) })).into_response()
                }
                Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
            }
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Unknown DNS action '{other}'") })),
        )
            .into_response(),
    }
}

async fn api_control_dns_creds(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let snap = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let st = sidecar_status(&snap, Some(&state.paths));
    let password = if st.has_password {
        read_dns_password(&state.paths)
    } else {
        None
    };
    Json(json!({
        "provider": st.provider,
        "running": st.running,
        "ui_url": st.ui_url,
        "has_password": st.has_password,
        "password": password,
        "creds_file": dns_creds_path(&state.paths).display().to_string(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CaControlReq {
    action: String,
    #[serde(default)]
    provision_tools: bool,
}

async fn api_control_ca(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CaControlReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let paths = state.paths.clone();
    let op = match body.action.to_ascii_lowercase().as_str() {
        "install" => PrivilegedOp::CaInstall {
            provision_tools: body.provision_tools,
        },
        "uninstall" | "remove" => PrivilegedOp::CaUninstall,
        "rotate" => PrivilegedOp::CaRotate,
        other => return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": format!("Unknown CA action '{other}' (use install|uninstall|rotate)") }),
            ),
        )
            .into_response(),
    };
    match run_priv_blocking(op, cfg.clone(), paths.clone()).await {
        Ok(out) => {
            invalidate_control_status_cache();
            let ca_trust = crate::proxy::ca::probe_ca_trust_status(&paths, &cfg.brand.slug);
            Json(json!({
                "ok": true,
                "message": out.message,
                "elevated_via": out.elevated_via,
                "ca_trust": ca_trust,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct RollbackReq {
    #[serde(default)]
    include_ca: bool,
}

async fn api_control_rollback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<RollbackReq>>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let include_ca = body.map(|b| b.include_ca).unwrap_or(false);
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let paths = state.paths.clone();
    match run_priv_blocking(PrivilegedOp::Rollback { include_ca }, cfg, paths).await {
        Ok(out) => {
            invalidate_control_status_cache();
            Json(json!({ "ok": true, "message": out.message, "elevated_via": out.elevated_via }))
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_doctor(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let probe = q
        .get("probe")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let cfg_probe = cfg.clone();
    let paths = state.paths.clone();
    match tokio::task::spawn_blocking(move || run_doctor(&cfg, &paths)).await {
        Ok(mut rep) => {
            if probe {
                append_ai_live_probes(&mut rep, &cfg_probe).await;
            }
            Json(rep).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_doctor_fix(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let paths = state.paths.clone();
    match tokio::task::spawn_blocking(move || {
        let pruned = crate::host::doctor::prune_drifted_manifest_entries(&cfg, &paths)?;
        let report = run_doctor(&cfg, &paths);
        Ok::<_, anyhow::Error>((pruned, report))
    })
    .await
    {
        Ok(Ok((pruned, report))) => {
            invalidate_control_status_cache();
            Json(json!({
                "ok": true,
                "pruned": pruned,
                "report": report,
            }))
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct DecisionPatch {
    enabled: Option<bool>,
    provider: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
    clear_api_key: Option<bool>,
    endpoint: Option<String>,
    account_id: Option<String>,
    timeout_secs: Option<u64>,
    models: Option<Vec<AiModelInfo>>,
}

#[derive(Deserialize, Default)]
struct LlmPatch {
    enabled: Option<bool>,
    api: Option<LlmApiKind>,
    name: Option<String>,
    base_url: Option<String>,
    auth_mode: Option<AuthMode>,
    api_key: Option<String>,
    clear_api_key: Option<bool>,
    auth_header: Option<bool>,
    credentials_file: Option<String>,
    gcp_project: Option<String>,
    gcp_location: Option<String>,
    default_model: Option<String>,
    max_tokens: Option<u32>,
    temperature: Option<Option<f32>>,
    thinking_enabled: Option<bool>,
    thinking_effort: Option<ThinkingEffort>,
    timeout_secs: Option<u64>,
    max_tool_steps: Option<u32>,
    extra_headers: Option<std::collections::BTreeMap<String, String>>,
    models: Option<Vec<AiModelInfo>>,
}

#[derive(Deserialize, Default)]
struct AiConfigUpdatePayload {
    decision: Option<DecisionPatch>,
    llm: Option<LlmPatch>,
}

fn url_origin_key(raw: &str) -> Option<(String, String, u16)> {
    crate::ai::url_origin_key(raw)
}

fn has_fresh_secret_for_origin_change(spec: Option<&str>, prev_key: &str) -> bool {
    let Some(raw) = spec.map(str::trim) else {
        return false;
    };
    if raw.is_empty() || raw.contains("••••") {
        return false;
    }
    // UI populates api_key_display with "$ENV_VAR" verbatim; echoing the unchanged stored
    // env reference across an origin change must not bypass the origin-change guard.
    if crate::ai::parse_env_ref(prev_key).is_some() && raw == prev_key.trim() {
        return false;
    }
    true
}

fn validate_confined_credentials_file(raw: &str, creds_dir: &Path) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('$') {
        return Ok(trimmed.to_string());
    }
    let p = Path::new(trimmed);
    for comp in p.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("credentials_file must not contain '..' path traversal".into());
        }
    }
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        creds_dir.join(p)
    };
    let canon_creds = fs::canonicalize(creds_dir).unwrap_or_else(|_| creds_dir.to_path_buf());
    // If the target exists (including as a symlink), canonicalize the target itself so a
    // symlink planted inside creds_dir cannot escape to files outside creds_dir.
    if fs::symlink_metadata(&candidate).is_ok() {
        let canon_target = fs::canonicalize(&candidate).map_err(|e| {
            format!(
                "credentials_file could not be resolved inside {}: {e}",
                creds_dir.display()
            )
        })?;
        if !canon_target.starts_with(&canon_creds) {
            return Err(format!(
                "credentials_file resolves outside {} (symlink escape rejected)",
                creds_dir.display()
            ));
        }
        return Ok(canon_target.display().to_string());
    }
    let mut ancestor = candidate.parent();
    while let Some(dir) = ancestor {
        if fs::symlink_metadata(dir).is_ok() {
            let canon_anc = fs::canonicalize(dir).map_err(|e| {
                format!(
                    "credentials_file parent could not be resolved inside {}: {e}",
                    creds_dir.display()
                )
            })?;
            if !canon_anc.starts_with(&canon_creds) {
                return Err(format!(
                    "credentials_file must be an $ENV_VAR or reside inside {}",
                    creds_dir.display()
                ));
            }
            return Ok(candidate.display().to_string());
        }
        ancestor = dir.parent();
    }
    Err(format!(
        "credentials_file must be an $ENV_VAR or reside inside {}",
        creds_dir.display()
    ))
}

fn apply_decision_patch(target: &mut DecisionConfig, patch: DecisionPatch) -> Result<(), String> {
    target.schema_version = SCHEMA_VERSION;
    let prev_origin = url_origin_key(&target.endpoint);
    let prev_fallback = crate::ai::decision_fallback_env(&target.provider, &target.endpoint);
    let had_stored_secret = !target.api_key.trim().is_empty()
        || crate::ai::resolve_secret_spec(&target.api_key, prev_fallback)
            .value
            .is_some();
    let fresh_key = has_fresh_secret_for_origin_change(patch.api_key.as_deref(), &target.api_key);

    if let Some(ref v) = patch.endpoint {
        let next = v.trim();
        if had_stored_secret
            && patch.clear_api_key != Some(true)
            && !fresh_key
            && url_origin_key(next) != prev_origin
        {
            return Err(
                "Changing the Decision provider endpoint requires re-entering the API key (or clearing it first).".into(),
            );
        }
        target.endpoint = next.to_string();
    }
    if let Some(v) = patch.enabled {
        target.enabled = v;
    }
    if let Some(v) = patch.provider {
        let clean = v.trim().to_ascii_lowercase();
        if !clean.is_empty() {
            if had_stored_secret
                && patch.clear_api_key != Some(true)
                && !fresh_key
                && target.endpoint.trim().is_empty()
                && clean != target.provider
            {
                return Err(
                    "Switching the Decision provider with a saved API key requires re-entering the API key.".into(),
                );
            }
            target.provider = clean;
        }
    }
    if let Some(v) = patch.model {
        target.model = v.trim().to_string();
    }
    if patch.clear_api_key == Some(true) {
        target.api_key.clear();
    } else if let Some(v) = patch.api_key {
        let t = v.trim();
        if !t.contains("••••") {
            target.api_key = t.to_string();
        }
    }
    if let Some(v) = patch.account_id {
        let t = v.trim();
        target.account_id = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if let Some(v) = patch.timeout_secs {
        target.timeout_secs = v.clamp(3, 120);
    }
    if let Some(v) = patch.models {
        target.models = v;
    }
    Ok(())
}

fn apply_llm_patch(
    target: &mut LlmConfig,
    patch: LlmPatch,
    creds_dir: &Path,
) -> Result<(), String> {
    let prev_origin = url_origin_key(&target.base_url);
    let prev_fallback = crate::ai::llm_fallback_env(target.api, &target.base_url);
    let had_stored_secret = !target.api_key.trim().is_empty()
        || crate::ai::resolve_secret_spec(&target.api_key, prev_fallback)
            .value
            .is_some();
    let fresh_key = has_fresh_secret_for_origin_change(patch.api_key.as_deref(), &target.api_key);

    if let Some(ref v) = patch.base_url {
        let next = v.trim();
        let origin_changed = url_origin_key(next) != prev_origin;
        if origin_changed {
            if had_stored_secret && patch.clear_api_key != Some(true) && !fresh_key {
                return Err(
                    "Changing the LLM endpoint URL requires re-entering the API key (or clearing it first).".into(),
                );
            }
            if !target.extra_headers.is_empty() && patch.extra_headers.is_none() {
                return Err(
                    "Changing the LLM endpoint URL with saved custom headers requires re-specifying or clearing extra_headers.".into(),
                );
            }
        }
        target.base_url = next.to_string();
    }
    if let Some(v) = patch.credentials_file {
        target.credentials_file = validate_confined_credentials_file(&v, creds_dir)?;
    }
    if let Some(v) = patch.enabled {
        target.enabled = v;
    }
    if let Some(v) = patch.api {
        target.api = v;
    }
    if let Some(v) = patch.name {
        target.name = v.trim().to_string();
    }
    if let Some(v) = patch.auth_mode {
        target.auth_mode = v;
    }
    if patch.clear_api_key == Some(true) {
        target.api_key.clear();
    } else if let Some(v) = patch.api_key {
        let t = v.trim();
        if !t.contains("••••") {
            target.api_key = t.to_string();
        }
    }
    if let Some(v) = patch.auth_header {
        target.auth_header = v;
    }
    if let Some(v) = patch.gcp_project {
        target.gcp_project = v.trim().to_string();
    }
    if let Some(v) = patch.gcp_location {
        target.gcp_location = v.trim().to_string();
    }
    if let Some(v) = patch.default_model {
        target.default_model = v.trim().to_string();
    }
    if let Some(v) = patch.max_tokens {
        target.max_tokens = v.clamp(32, 262_144);
    }
    if let Some(v) = patch.temperature {
        target.temperature = v.map(|t| t.clamp(0.0, 2.0));
    }
    if let Some(v) = patch.thinking_enabled {
        target.thinking_enabled = v;
    }
    if let Some(v) = patch.thinking_effort {
        target.thinking_effort = v;
    }
    if let Some(v) = patch.timeout_secs {
        target.timeout_secs = v.clamp(5, 600);
    }
    if let Some(v) = patch.max_tool_steps {
        target.max_tool_steps = v.min(512);
    }
    if let Some(v) = patch.extra_headers {
        target.extra_headers = v;
    }
    if let Some(v) = patch.models {
        target.models = v;
    }
    Ok(())
}

async fn api_get_ai_config(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let ai = state.config.read().unwrap_or_else(|e| e.into_inner()).ai.clone();
    Json(build_ai_config_view(&ai)).into_response()
}

async fn api_update_ai_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AiConfigUpdatePayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Cross-origin state mutation denied" })),
        )
            .into_response();
    }
    let updated = {
        let mut cfg = state.config.write().unwrap_or_else(|e| e.into_inner());
        let mut next = cfg.clone();
        if let Some(dp) = payload.decision
            && let Err(e) = apply_decision_patch(&mut next.ai.decision, dp)
        {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
        if let Some(lp) = payload.llm
            && let Err(e) = apply_llm_patch(&mut next.ai.llm, lp, &state.paths.creds_dir)
        {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
        *cfg = next.clone();
        next
    };
    if let Err(e) = save_config(&updated, &state.paths.config_file) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to persist config.yaml: {e}") })),
        )
            .into_response();
    }
    Json(json!({
        "ok": true,
        "config_file": state.paths.config_file.display().to_string(),
        "ai": build_ai_config_view(&updated.ai),
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct LlmModelsPayload {
    #[serde(default)]
    draft: Option<LlmPatch>,
    #[serde(default)]
    save: bool,
}

async fn api_ai_llm_models(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<LlmModelsPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mut llm_cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).ai.llm.clone();
    if let Some(draft) = payload.draft
        && let Err(e) = apply_llm_patch(&mut llm_cfg, draft, &state.paths.creds_dir)
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response();
    }
    let res = refresh_llm_models(&llm_cfg).await;
    if payload.save && res.ok && !res.models.is_empty() {
        let updated = {
            let mut cfg = state.config.write().unwrap_or_else(|e| e.into_inner());
            cfg.ai.llm.models = res.models.clone();
            cfg.clone()
        };
        let _ = save_config(&updated, &state.paths.config_file);
    }
    Json(res).into_response()
}

#[derive(Deserialize, Default)]
struct LlmTestPayload {
    #[serde(default = "default_test_mode_ping")]
    mode: String,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    draft: Option<LlmPatch>,
}

fn default_test_mode_ping() -> String {
    "ping".to_string()
}

async fn api_ai_llm_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<LlmTestPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mut llm_cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).ai.llm.clone();
    if let Some(draft) = payload.draft
        && let Err(e) = apply_llm_patch(&mut llm_cfg, draft, &state.paths.creds_dir)
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response();
    }
    let res = if payload.mode.eq_ignore_ascii_case("connection") {
        probe_llm_connection(&llm_cfg).await
    } else {
        ping_llm_model(&llm_cfg, payload.prompt.as_deref()).await
    };
    Json(res).into_response()
}

#[derive(Deserialize, Default)]
struct DecisionModelsPayload {
    #[serde(default)]
    draft: Option<DecisionPatch>,
    #[serde(default)]
    save: bool,
}

async fn api_ai_decision_models(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DecisionModelsPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mut dec_cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).ai.decision.clone();
    if let Some(draft) = payload.draft
        && let Err(e) = apply_decision_patch(&mut dec_cfg, draft)
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response();
    }
    let res = list_decision_models(&dec_cfg).await;
    if payload.save && res.ok && !res.models.is_empty() {
        let updated = {
            let mut cfg = state.config.write().unwrap_or_else(|e| e.into_inner());
            cfg.ai.decision.models = res.models.clone();
            cfg.clone()
        };
        let _ = save_config(&updated, &state.paths.config_file);
    }
    Json(res).into_response()
}

#[derive(Deserialize, Default)]
struct DecisionTestPayload {
    #[serde(default = "default_test_mode_decision")]
    mode: String,
    #[serde(default)]
    sample_state: Option<Value>,
    #[serde(default)]
    question: Option<String>,
    #[serde(default)]
    draft: Option<DecisionPatch>,
}

fn default_test_mode_decision() -> String {
    "decision".to_string()
}

async fn api_ai_decision_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DecisionTestPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mut dec_cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).ai.decision.clone();
    if let Some(draft) = payload.draft
        && let Err(e) = apply_decision_patch(&mut dec_cfg, draft)
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response();
    }
    if payload.mode.eq_ignore_ascii_case("connection") {
        let res = list_decision_models(&dec_cfg).await;
        return Json(json!({
            "ok": res.ok,
            "mode": "connection",
            "provider": res.provider,
            "model": dec_cfg.model,
            "calibrated": crate::ai::decisions::is_calibrated(&dec_cfg.provider, &dec_cfg.model),
            "latency_ms": res.latency_ms,
            "http_status": res.http_status,
            "request_url": res.request_url,
            "summary": if res.ok {
                format!("Connected ({} models, {}ms){}", res.models.len(), res.latency_ms, res.note.as_deref().map(|n| format!(" · {n}")).unwrap_or_default())
            } else {
                format!("FAILED: {}", res.error.as_deref().unwrap_or("connection failed"))
            },
            "error": res.error,
            "raw_response": res.raw_response,
        }))
        .into_response();
    }
    let res = probe_decision_eval(&dec_cfg, payload.sample_state, payload.question).await;
    Json(res).into_response()
}

async fn api_get_ai_decisions(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mask = state.mask_secrets.load(Ordering::Relaxed);
    let mut decisions = state.collector.ai_decisions(200);
    if mask {
        decisions = decisions
            .into_iter()
            .map(crate::collector::mask_ai_decision_item)
            .collect();
    }
    Json(json!({
        "decisions": decisions,
    }))
    .into_response()
}

async fn api_clear_ai_decisions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    state.collector.clear_ai_decisions();
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct EnqueueDecisionPayload {
    flow_id: String,
    #[serde(default)]
    custom_question: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    mask_secrets: Option<bool>,
    #[serde(default)]
    include_request_headers: Option<bool>,
    #[serde(default)]
    include_request_body: Option<bool>,
    #[serde(default)]
    include_response_headers: Option<bool>,
    #[serde(default)]
    include_response_body: Option<bool>,
    #[serde(default)]
    include_dissection: Option<bool>,
    #[serde(default)]
    include_rules_context: Option<bool>,
    #[serde(default)]
    action_mode: Option<String>,
    #[serde(default)]
    auto_threshold: Option<f64>,
    #[serde(default)]
    enforce_action: Option<String>,
}

async fn api_ai_decision_enqueue(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<EnqueueDecisionPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let flow_id = payload.flow_id.trim().to_string();
    if flow_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "flow_id is required" })),
        )
            .into_response();
    }
    let mut rule = if let Some(ref rid) = payload.rule_id {
        state
            .semantic_rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|r| r.id == rid.trim())
            .cloned()
            .or_else(|| {
                curated_semantic_presets()
                    .into_iter()
                    .find(|p| p.id == rid.trim())
            })
            .unwrap_or_default()
    } else {
        SemanticDecisionRule {
            id: String::new(),
            name: "Ad-hoc Flow Triage".to_string(),
            enabled: true,
            ..Default::default()
        }
    };
    if let Some(ref q) = payload.custom_question
        && !q.trim().is_empty() {
            rule.prompt = q.trim().to_string();
        }
    if let Some(m) = payload.mask_secrets {
        rule.inputs.mask_secrets = m;
    }
    if let Some(v) = payload.include_request_headers {
        rule.inputs.include_request_headers = v;
    }
    if let Some(v) = payload.include_request_body {
        rule.inputs.include_request_body = v;
    }
    if let Some(v) = payload.include_response_headers {
        rule.inputs.include_response_headers = v;
    }
    if let Some(v) = payload.include_response_body {
        rule.inputs.include_response_body = v;
    }
    if let Some(v) = payload.include_dissection {
        rule.inputs.include_dissection = v;
    }
    if let Some(v) = payload.include_rules_context {
        rule.inputs.include_rules_context = v;
    }
    if let Some(ref am) = payload.action_mode {
        rule.action_mode = am.trim().to_ascii_lowercase();
    }
    if let Some(th) = payload.auto_threshold {
        rule.auto_threshold = th.clamp(0.5, 1.0);
    }
    if let Some(ref ea) = payload.enforce_action {
        rule.enforce_action = ea.trim().to_ascii_lowercase();
    }

    let Some(flow) = state.collector.get_flow(&flow_id, rule.inputs.mask_secrets) else {
        return (
            StatusCode::NOT_FOUND,
            Json(
                json!({ "error": format!("Flow '{flow_id}' not found in ring buffer or archive") }),
            ),
        )
            .into_response();
    };
    let dec_cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ai
        .decision
        .clone();

    let eval_ctx = SemanticEvalContext {
        config: state.config.clone(),
        paths: state.paths.clone(),
        policy: state.policy.clone(),
        policy_raw: state.policy_raw.clone(),
        rewrites: state.rewrites.clone(),
        fingerprints: state.fingerprints.clone(),
        semantic_rules: state.semantic_rules.clone(),
        collector: state.collector.clone(),
    };

    let queued_preview = json!({
        "flow_id": flow.id,
        "rule_name": rule.name,
        "provider": dec_cfg.provider,
        "model": dec_cfg.model,
        "mask_secrets": rule.inputs.mask_secrets,
        "action_mode": rule.action_mode,
    });

    tokio::spawn(async move {
        let _ = evaluate_semantic_rule_on_flow(&eval_ctx, &dec_cfg, &flow, &rule).await;
    });

    Json(json!({
        "ok": true,
        "item": queued_preview,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SuggestRewritePayload {
    intent: String,
    #[serde(default)]
    flow_id: Option<String>,
    #[serde(default)]
    sample: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    process: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

async fn api_ai_rewrite_suggest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<SuggestRewritePayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let intent = payload.intent.trim();
    if intent.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": "Please describe what you want the Match & Replace rule to do." }),
            ),
        )
            .into_response();
    }

    let llm_cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ai
        .llm
        .clone();

    // Load optional flow with strict secret masking (`mask = true`)
    let masked_flow = payload
        .flow_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|fid| state.collector.get_flow(fid, true));

    let raw_sample = payload
        .sample
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(mask_secret_text)
        .or_else(|| {
            masked_flow.as_ref().map(|f| {
                if payload.direction.as_deref() == Some("response") {
                    f.resp_body_preview.clone()
                } else if !f.req_body_preview.is_empty() {
                    f.req_body_preview.clone()
                } else {
                    f.resp_body_preview.clone()
                }
            })
        })
        .unwrap_or_default();

    let sample_bound = raw_sample.floor_char_boundary(2500);
    let sample_redacted = mask_secret_text(&raw_sample[..sample_bound]);
    let intent_redacted = mask_secret_text(intent);

    let host_ctx = payload
        .host
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| masked_flow.as_ref().map(|f| f.host.clone()))
        .unwrap_or_default();
    let proc_ctx = payload
        .process
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| masked_flow.as_ref().map(|f| f.process.clone()))
        .unwrap_or_default();
    let path_ctx = payload
        .path
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| masked_flow.as_ref().map(|f| f.path.clone()))
        .unwrap_or_default();
    let dir_ctx = payload
        .direction
        .clone()
        .unwrap_or_else(|| "request".to_string());
    let part_ctx = payload.part.clone().unwrap_or_else(|| "body".to_string());

    let sys_prompt = format!(
        "You are an expert L7 proxy Match & Act rule generator for Glasstap.\n\
{PROMPT_INJECTION_GUARD_SYSTEM}\n\
Return ONLY a valid JSON object with these exact keys: \
{{\"name\": string, \"description\": string, \"action\": \"replace\"|\"block\"|\"sinkhole\"|\"respond\", \"local_response\": null or {{\"status\": integer, \"headers\": [[string,string]], \"body\": string}}, \"direction\": \"request\"|\"response\"|\"both\", \
\"part\": \"any\"|\"uri\"|\"headers\"|\"body\"|\"uri,body\"|\"url_path\", \"match_type\": \"plain\"|\"regex\"|\"hex\"|\"base64\", \
\"pattern\": string, \"replacement\": string, \"case_sensitive\": boolean, \"max_replacements\": integer, \
\"process\": string, \"host\": string, \"path\": string}}. \
To answer a matching request with a custom local response (mock, stub, canary), use action \"respond\" with direction \"request\", a non-empty pattern, and local_response (status, headers, body); for other actions set local_response to null. \
Query parameters are part of the URI: match them with part \"uri\". \
Do not wrap in markdown fences or add commentary. Prefer exact 'plain' or clean Rust 'regex' patterns ($1 capture groups)."
    );

    let wrapped_sample = wrap_untrusted_traffic("sample_payload", &sample_redacted, 2500);
    let user_prompt = format!(
        "Operator intent: {intent_redacted}\n\
Context defaults: direction={dir_ctx}, part={part_ctx}, process={proc_ctx}, host={host_ctx}, path={path_ctx}\n\
{wrapped_sample}\n\n\
Produce the single JSON rule object that satisfies the operator intent on this sample."
    );

    let llm_req = LlmRequest {
        model: llm_cfg.default_model.clone(),
        messages: vec![LlmMessage::user(user_prompt)],
        system: Some(sys_prompt),
        max_tokens: Some(if llm_cfg.thinking_enabled { 3072 } else { 1536 }),
        temperature: Some(0.1),
        thinking_enabled: llm_cfg.thinking_enabled,
        thinking_effort: llm_cfg.thinking_effort,
        json_mode: true,
        ..Default::default()
    };

    let (mut normalized, llm_meta) = if llm_cfg.enabled && !llm_cfg.default_model.trim().is_empty()
    {
        match complete_llm(&llm_cfg, &llm_req).await {
            Ok(res) => {
                let meta = LlmTelemetryMeta::from_response(&llm_cfg, &res);
                match parse_and_validate_single_rule(
                    &res.text,
                    &intent_redacted,
                    &dir_ctx,
                    &part_ctx,
                    &proc_ctx,
                    &host_ctx,
                    &path_ctx,
                ) {
                    Ok(n) => (n, meta),
                    Err(e) => {
                        return (
                            StatusCode::BAD_GATEWAY,
                            Json(json!({
                                "ok": false,
                                "error": format!("Suggested rule failed contract validation: {e}"),
                                "raw_text": res.text,
                                "llm_meta": meta,
                            })),
                        )
                            .into_response();
                    }
                }
            }
            Err(e) => {
                let err_meta = LlmTelemetryMeta::from_error(&llm_cfg, &e);
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "ok": false,
                        "error": format!("AI LLM suggestion failed: {}", e.message),
                        "raw_text": err_meta.raw_text,
                        "llm_meta": err_meta,
                    })),
                )
                    .into_response();
            }
        }
    } else {
        // Offline / unconfigured fallback so UI Rule Suggester still works out-of-the-box
        let batch = match synthesize_topic_rules_fallback(
            &intent_redacted,
            Some(&host_ctx),
            Some(&proc_ctx),
            "ai-suggest",
        ) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                )
                    .into_response();
            }
        };
        let rule = batch.rules.into_iter().next().unwrap_or_default();
        let val = serde_json::to_value(&rule).unwrap_or(Value::Null);
        let meta = LlmTelemetryMeta::local_fallback(
            &llm_cfg,
            "AI LLM not enabled — synthesized via local rule template engine",
            &val,
        );
        (rule, meta)
    };

    normalized.enabled = true;
    normalized.ai_generated = true;

    let dry_run = if !sample_redacted.is_empty() {
        dry_run_test(normalized.clone(), &sample_redacted, "text").ok()
    } else {
        None
    };

    let existing_rules = state.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
    let diff = compute_rewrites_diff(&existing_rules, std::slice::from_ref(&normalized));

    Json(json!({
        "ok": true,
        "provider_name": llm_meta.provider_name,
        "api": llm_meta.api,
        "model": llm_meta.model,
        "latency_ms": llm_meta.latency_ms,
        "usage": llm_meta.usage,
        "raw_text": llm_meta.raw_text,
        "llm_meta": llm_meta,
        "rule": normalized,
        "dry_run": dry_run,
        "diff": diff,
        "target_file": state.paths.rewrites_file.display().to_string(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct GenerateBatchPayload {
    topic: String,
    #[serde(default)]
    constraints: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    process: Option<String>,
}

async fn api_ai_rewrite_generate_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<GenerateBatchPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let topic = payload.topic.trim();
    if topic.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Please enter a topic or security/privacy goal." })),
        )
            .into_response();
    }
    let llm_cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ai
        .llm
        .clone();

    match generate_topic_rules_batch(
        &llm_cfg,
        topic,
        payload.constraints.as_deref(),
        payload.host.as_deref(),
        payload.process.as_deref(),
    )
    .await
    {
        Ok((contract, llm_meta)) => {
            let existing = state.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
            let diff = compute_rewrites_diff(&existing, &contract.rules);
            Json(json!({
                "ok": true,
                "batch_id": contract.batch_id,
                "topic": contract.topic,
                "summary": contract.summary,
                "rationale": contract.rationale,
                "rules": contract.rules,
                "diff": diff,
                "target_module": "Match & Replace",
                "target_file": state.paths.rewrites_file.display().to_string(),
                "llm_meta": llm_meta,
            }))
            .into_response()
        }
        Err(e) => {
            let meta = e
                .downcast_ref::<crate::ai::workbench::AiContractError>()
                .map(|c| c.meta.as_ref().clone());
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "ok": false,
                    "error": e.to_string(),
                    "raw_text": meta.as_ref().map(|m| m.raw_text.clone()),
                    "llm_meta": meta,
                })),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct CommitBatchPayload {
    rules: Vec<RewriteRule>,
    #[serde(default)]
    batch_id: Option<String>,
    #[serde(default)]
    topic: Option<String>,
}

async fn api_ai_rewrite_commit_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CommitBatchPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    if payload.rules.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "No rules provided in batch." })),
        )
            .into_response();
    }
    let batch_id = payload
        .batch_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("aib-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
    let topic = payload
        .topic
        .unwrap_or_else(|| "AI Staged Rule Batch".to_string());
    let now = now_rfc3339();

    let mut staged_rules = Vec::with_capacity(payload.rules.len());
    let mut rule_ids = Vec::with_capacity(payload.rules.len());
    for mut r in payload.rules {
        r.id.clear(); // mint fresh unique IDs
        r.enabled = false; // MUST be inserted in inactive/staged state!
        r.is_template = false;
        r.ai_generated = true;
        r.ai_batch_id = batch_id.clone();
        if r.ai_topic.trim().is_empty() {
            r.ai_topic = topic.clone();
        }
        if r.created_at.trim().is_empty() {
            r.created_at = now.clone();
        }
        match normalize_rule(r) {
            Ok(norm) => {
                rule_ids.push(norm.id.clone());
                staged_rules.push(norm);
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("Batch rule validation failed: {e}") })),
                )
                    .into_response();
            }
        }
    }

    let rules_guard = state.rewrites.write().unwrap_or_else(|e| e.into_inner());
    // Insert newly staged AI rules at the top so they are immediately visible & grouped together
    let mut combined = staged_rules.clone();
    combined.extend(rules_guard.iter().cloned());
    drop(rules_guard);

    match atomic_save_rules(&combined, &state.paths.rewrites_file) {
        Ok(saved) => {
            *state.rewrites.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({
                "ok": true,
                "added_count": staged_rules.len(),
                "batch_id": batch_id,
                "topic": topic,
                "rule_ids": rule_ids,
                "staged_rules": staged_rules,
                "rules": saved,
                "target_module": "Match & Replace",
                "target_file": state.paths.rewrites_file.display().to_string(),
                "deep_link": format!("#tab=rewrites&batch={batch_id}"),
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ActivateBatchPayload {
    batch_id: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

async fn api_ai_rewrite_activate_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<ActivateBatchPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let bid = payload.batch_id.trim();
    if bid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "batch_id is required" })),
        )
            .into_response();
    }
    let mut rules = state.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut updated_count = 0usize;
    for r in &mut rules {
        if r.ai_batch_id == bid {
            r.enabled = payload.enabled;
            updated_count += 1;
        }
    }
    if updated_count == 0 {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("No rules found for batch '{bid}'") })),
        )
            .into_response();
    }
    match atomic_save_rules(&rules, &state.paths.rewrites_file) {
        Ok(saved) => {
            *state.rewrites.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({
                "ok": true,
                "batch_id": bid,
                "enabled": payload.enabled,
                "updated_count": updated_count,
                "rules": saved,
                "target_module": "Match & Replace",
                "target_file": state.paths.rewrites_file.display().to_string(),
                "deep_link": format!("#tab=rewrites&batch={bid}"),
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct QueryTranslatePayload {
    #[serde(default = "default_live_target")]
    target: String,
    query: String,
}

fn default_live_target() -> String {
    "live".to_string()
}

async fn api_ai_query_translate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<QueryTranslatePayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let q_trim = payload.query.trim();
    if q_trim.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Please enter a natural-language traffic question." })),
        )
            .into_response();
    }
    let llm_cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ai
        .llm
        .clone();
    let procs = state.collector.list_processes();
    let dissectors: Vec<String> = registered_dissectors()
        .into_iter()
        .map(|d| d.id.to_string())
        .collect();

    let (translation, llm_meta) = translate_natural_language_query(
        &llm_cfg,
        &payload.target,
        q_trim,
        &procs,
        &dissectors,
    )
    .await;

    let mask = state.mask_secrets.load(Ordering::Relaxed);
    let matching_flows = if let Some(ref lf) = translation.live_filter {
        let fq = lf.to_flow_query(300, mask);
        Some(state.collector.query_flows(&fq))
    } else {
        None
    };

    Json(json!({
        "ok": true,
        "translation": translation,
        "matching_count": matching_flows.as_ref().map(|v| v.len()),
        "flows": matching_flows,
        "llm_meta": llm_meta,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct FlowAskPayload {
    flow_id: String,
    #[serde(default = "default_explain_preset")]
    preset: String,
    #[serde(default)]
    question: Option<String>,
    #[serde(default)]
    tier2_summary: Option<Value>,
}

fn default_explain_preset() -> String {
    "explain".to_string()
}

async fn api_ai_flow_ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<FlowAskPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let fid = payload.flow_id.trim();
    if fid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "flow_id is required" })),
        )
            .into_response();
    }
    // Always fetch flow with secret masking enabled (`mask = true`)
    let Some(masked_flow) = state.collector.get_flow(fid, true) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("Flow '{fid}' not found") })),
        )
            .into_response();
    };
    let llm_cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ai
        .llm
        .clone();

    let (analysis, llm_meta) = analyze_flow_with_ai(
        &llm_cfg,
        &masked_flow,
        &payload.preset,
        payload.question.as_deref(),
        payload.tier2_summary.as_ref(),
    )
    .await;

    let existing = state.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
    let rewrites_diff = if !analysis.suggested_rewrites.is_empty() {
        Some(compute_rewrites_diff(&existing, &analysis.suggested_rewrites))
    } else {
        None
    };

    Json(json!({
        "ok": true,
        "analysis": analysis,
        "rewrites_diff": rewrites_diff,
        "target_file": state.paths.rewrites_file.display().to_string(),
        "llm_meta": llm_meta,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LogsQuery {
    #[serde(default = "default_log_source")]
    source: String,
    #[serde(default = "default_log_lines")]
    lines: usize,
}

fn default_log_source() -> String {
    "daemon".to_string()
}

fn default_log_lines() -> usize {
    120
}

async fn api_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let limit = q.lines.clamp(1, 2000);
    let path = match q.source.to_ascii_lowercase().as_str() {
        "daemon" => &state.paths.daemon_log,
        "violations" => &state.paths.violations_log,
        "rewrites" => &state.paths.rewrite_hits_log,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Unknown log source '{other}' (use daemon|violations|rewrites)") })),
            )
                .into_response()
        }
    };
    match read_tail_lines(path, limit) {
        Ok(lines) => Json(json!({
            "source": q.source,
            "path": path.display().to_string(),
            "lines": lines,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_get_manifest(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let slug = state.config.read().unwrap_or_else(|e| e.into_inner()).brand.slug.clone();
    let manifest = SystemManifest::load(&state.paths.manifest_file, &slug);
    let cache = state.paths.cache_stats();
    Json(json!({ "manifest": manifest, "cache": cache })).into_response()
}

#[derive(Deserialize)]
struct CleanCacheReq {
    #[serde(default)]
    include_dns: bool,
}

async fn api_clean_cache(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<CleanCacheReq>>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let include_dns = body.map(|b| b.include_dns).unwrap_or(false);
    match state.paths.clean_cache(include_dns) {
        Ok(freed) => {
            invalidate_control_status_cache();
            Json(json!({
                "ok": true,
                "freed_bytes": freed,
                "cache": state.paths.cache_stats(),
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_download_ca(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&state, &headers, q.get("token").map(|s| s.as_str())) {
        return unauthorized();
    }
    let slug = state.config.read().unwrap_or_else(|e| e.into_inner()).brand.slug.clone();
    let pem = state.ca.ca_cert_pem().to_string();
    let disp = format!("attachment; filename=\"{slug}-ca.crt\"");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-pem-file"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&disp)
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
        ],
        pem,
    )
        .into_response()
}

#[derive(Deserialize)]
struct FlowsParams {
    q: Option<String>,
    host: Option<String>,
    path: Option<String>,
    process: Option<String>,
    verdict: Option<String>,
    method: Option<String>,
    dissector: Option<String>,
    status_code: Option<u16>,
    rewritten: Option<bool>,
    min_up: Option<usize>,
    limit: Option<usize>,
    format: Option<String>,
    mask: Option<bool>,
}

async fn api_flows(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(p): Query<FlowsParams>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mask_secrets = p
        .mask
        .unwrap_or_else(|| state.mask_secrets.load(Ordering::Relaxed));
    let want_har = p
        .format
        .as_deref()
        .is_some_and(|fmt| fmt.eq_ignore_ascii_case("har"));
    let flow_q = FlowQuery {
        q: p.q,
        host: p.host,
        path: p.path,
        process: p.process,
        verdict: p.verdict,
        method: p.method,
        dissector: p.dissector,
        status_code: p.status_code,
        rewritten_only: p.rewritten.unwrap_or(false),
        min_up: p.min_up.unwrap_or(0),
        limit: p.limit.unwrap_or(300),
        mask_secrets,
    };
    let collector = state.collector.clone();
    if want_har {
        let app_name = state
            .config
            .read()
            .map(|c| c.brand.app_name.clone())
            .unwrap_or_else(|_| crate::brand::DEFAULT_APP_NAME.to_string());
        let records = tokio::task::spawn_blocking(move || collector.query_flow_records(&flow_q))
            .await
            .unwrap_or_default();
        // `query_flow_records` already applied `mask_secrets` when true; keep `false` here to avoid double-masking.
        let har = crate::collector::to_har(&records, &app_name, crate::brand::APP_VERSION, false);
        let body = serde_json::to_vec_pretty(&har).unwrap_or_else(|_| b"{}".to_vec());
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=\"glasstap-flows.har\""),
                ),
            ],
            body,
        )
            .into_response();
    }
    let flows = tokio::task::spawn_blocking(move || collector.query_flows(&flow_q))
        .await
        .unwrap_or_default();
    let processes = state.collector.list_processes();
    Json(json!({ "flows": flows, "processes": processes })).into_response()
}

async fn api_flows_clear(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    state.collector.clear_memory();
    Json(json!({ "ok": true })).into_response()
}

async fn api_flow_detail(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mask = state.mask_secrets.load(Ordering::Relaxed);
    if let Some(mut flow) = state.collector.get_flow(&id, mask) {
        // Recompute dissection with the current dissector catalog/schema so archived or
        // pre-upgrade flows render with the latest named protocol fields.
        if !mask && flow.dissection.as_ref().and_then(|d| d.get("classification_source")).and_then(|v| v.as_str()) != Some("user") && flow.dissection.as_ref().and_then(|d| d.get("delivered_response")).is_none() {
            let req_body = flow
                .req_body_b64
                .as_deref()
                .and_then(|b| B64.decode(b).ok())
                .unwrap_or_else(|| flow.req_body_preview.as_bytes().to_vec());
            let resp_body = flow
                .resp_body_b64
                .as_deref()
                .and_then(|b| B64.decode(b).ok())
                .unwrap_or_else(|| flow.resp_body_preview.as_bytes().to_vec());
            let header_ct = |hdrs: &[(String, String)]| {
                hdrs.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            let req_ct = header_ct(&flow.req_headers);
            let resp_ct = header_ct(&flow.resp_headers);
            let custom_rules = state
                .custom_rules
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let inp = DissectionInput {
                method: &flow.method,
                host: &flow.host,
                path: &flow.path,
                req_headers: &flow.req_headers,
                req_content_type: &req_ct,
                req_body: &req_body,
                resp_content_type: &resp_ct,
                resp_body: &resp_body,
            };
            flow.dissection = Some(state.proxy_ctx.dissect_with_catalog(&inp, &custom_rules));
        }
        return Json(json!({ "flow": flow, "source": "snapshot" })).into_response();
    }
    // Fallback: check rewrite hits log for a summary record
    let hits: Vec<_> = state
        .collector
        .rewrite_hits(500)
        .into_iter()
        .filter(|h| h.flow_id == id)
        .collect();
    if !hits.is_empty() {
        return Json(json!({
            "flow": null,
            "source": "log_summary",
            "rewrite_hits": hits,
        }))
        .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "flow not found" })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct PinBody {
    pinned: bool,
}

#[derive(Deserialize)]
struct FlowClassification { category: String }

async fn api_flow_classification(State(state): State<Arc<AppState>>, headers: HeaderMap, AxumPath(id): AxumPath<String>, Json(body): Json<FlowClassification>) -> Response {
    if !check_auth(&state, &headers, None) { return unauthorized(); }
    match state.collector.classify_flow(&id, &body.category) {
        Ok(_) => Json(json!({"ok":true,"category":body.category})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error":e.to_string()}))).into_response(),
    }
}

async fn api_flow_pin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<PinBody>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match state.collector.pin_flow(&id, body.pinned) {
        Some(f) => Json(json!({ "ok": true, "pinned": f.pinned })).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "flow not found in memory" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct FlowReplayReq {
    method: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    headers: Vec<(String, String)>,
    body_text: Option<String>,
    body_b64: Option<String>,
    /// Force HTTP/2 upstream negotiation (auto-enabled for gRPC/Connect content types).
    prefer_h2: Option<bool>,
}

async fn api_flow_replay(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<FlowReplayReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }

    let raw_body = if let Some(b64) = body.body_b64 {
        match B64.decode(b64.trim()) {
            Ok(bytes) => bytes,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Invalid base64 in body_b64: {e}") })),
                )
                    .into_response();
            }
        }
    } else if let Some(txt) = body.body_text {
        txt.into_bytes()
    } else {
        Vec::new()
    };

    match execute_governed_replay(
        &state.proxy_ctx,
        GovernedReplayInput {
            method: body.method,
            scheme: body.scheme,
            host: body.host,
            port: body.port,
            path: body.path,
            headers: body.headers,
            body: raw_body,
            prefer_h2: body.prefer_h2,
            source_reason: "Replayed flow via Web Inspector".to_string(),
        },
    )
    .await
    {
        Ok(out) => Json(json!({
            "ok": true,
            "status_code": out.status_code,
            "headers": out.headers,
            "body_preview": out.body_preview,
            "body_b64": out.body_b64,
            "dissection": out.dissection,
            "dst_ip": out.dst_ip,
            "negotiated_h2": out.negotiated_h2,
        }))
        .into_response(),
        Err(ReplayError::SelfLoop(msg)) => {
            (StatusCode::LOOP_DETECTED, Json(json!({ "error": msg }))).into_response()
        }
        Err(ReplayError::PolicyBlocked(msg)) => {
            (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response()
        }
        Err(ReplayError::Upstream(msg)) => {
            (StatusCode::BAD_GATEWAY, Json(json!({ "error": msg }))).into_response()
        }
    }
}

async fn api_flow_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, dir)): AxumPath<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&state, &headers, q.get("token").map(|s| s.as_str())) {
        return unauthorized();
    }
    let mask = state.mask_secrets.load(Ordering::Relaxed);
    let Some(flow) = state.collector.get_flow(&id, mask) else {
        return (StatusCode::NOT_FOUND, "Flow not found").into_response();
    };
    let (bytes, fname) = match dir.as_str() {
        "req" | "request" => {
            let b = flow
                .req_body_b64
                .as_deref()
                .and_then(|s| B64.decode(s).ok())
                .unwrap_or_else(|| flow.req_body_preview.as_bytes().to_vec());
            (b, format!("{id}-request.bin"))
        }
        "resp" | "response" => {
            let b = flow
                .resp_body_b64
                .as_deref()
                .and_then(|s| B64.decode(s).ok())
                .unwrap_or_else(|| flow.resp_body_preview.as_bytes().to_vec());
            (b, format!("{id}-response.bin"))
        }
        _ => return (StatusCode::BAD_REQUEST, "dir must be req or resp").into_response(),
    };
    let disp = format!("attachment; filename=\"{fname}\"");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&disp)
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
        ],
        bytes,
    )
        .into_response()
}

async fn api_endpoints(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let pol = state.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let endpoints = state.collector.endpoints(&pol);
    Json(json!({ "endpoints": endpoints })).into_response()
}

async fn api_stats(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    Json(state.collector.stats()).into_response()
}

async fn api_violations(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mask = state.mask_secrets.load(Ordering::Relaxed);
    let mut lines = state.collector.read_violation_log(200);
    if mask {
        lines = lines
            .into_iter()
            .map(|l| crate::collector::mask_secret_text(&l))
            .collect();
    }
    Json(json!({ "lines": lines })).into_response()
}

async fn api_get_policy(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let raw = state.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
    let parsed = state.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    Json(json!({ "yaml": raw, "policy": parsed })).into_response()
}

#[derive(Deserialize)]
struct YamlPayload {
    yaml: String,
}

async fn api_validate_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<YamlPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match serde_saphyr::from_str::<EgressPolicy>(&body.yaml) {
        Ok(p) => {
            let errors = validate_policy(&p);
            Json(json!({ "valid": errors.is_empty(), "errors": errors })).into_response()
        }
        Err(e) => Json(json!({ "valid": false, "errors": [format!("YAML syntax error: {e}")] }))
            .into_response(),
    }
}

async fn api_save_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<YamlPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match atomic_save_policy(
        &body.yaml,
        &state.paths.policy_file,
        &state.paths.policy_backups_dir,
    ) {
        Ok((parsed, backup)) => {
            *state.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed.clone();
            *state.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = body.yaml;
            Json(json!({ "ok": true, "backup": backup, "policy": parsed })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PolicyTestReq {
    host: String,
    process: Option<String>,
    sni: Option<String>,
    path: Option<String>,
}

async fn api_test_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PolicyTestReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let pol = state.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let res = evaluate_policy(
        &pol,
        &body.host,
        body.process.as_deref(),
        body.sni.as_deref(),
        body.path.as_deref(),
    );
    Json(res).into_response()
}

#[derive(Deserialize)]
struct PolicyPreviewReq {
    service: String,
    domain: String,
    action: String,
    process: Option<String>,
    dst_ip: Option<String>,
    path_pattern: Option<String>,
}

async fn api_preview_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PolicyPreviewReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let raw = state.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
    let alias = state.config.read().unwrap_or_else(|e| e.into_inner()).brand.cli_alias.clone();
    match build_rule_preview(
        &raw,
        &body.service,
        &body.domain,
        &body.action,
        body.process.as_deref(),
        body.dst_ip.as_deref(),
        current_uid(),
        body.path_pattern.as_deref(),
        &alias,
    ) {
        Ok(preview) => Json(preview).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_get_rewrites(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let rules = state.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
    let yaml = serde_saphyr::to_string(&crate::rewrite::RewriteFile {
        version: "1.0".to_string(),
        rules: rules.clone(),
    })
    .unwrap_or_default();
    Json(json!({ "rules": rules, "yaml": yaml })).into_response()
}

async fn api_upsert_rewrite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rule): Json<RewriteRule>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let norm = match normalize_rule(rule) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let mut snap = state
        .rewrites
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(pos) = snap.iter().position(|r| r.id == norm.id) {
        snap[pos] = norm.clone();
    } else {
        snap.push(norm.clone());
    }
    match atomic_save_rules(&snap, &state.paths.rewrites_file) {
        Ok(saved) => {
            *state.rewrites.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({ "ok": true, "rule": norm, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SaveRewritesBody {
    rules: Option<Vec<RewriteRule>>,
    yaml: Option<String>,
}

async fn api_save_rewrites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SaveRewritesBody>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let parsed_rules = if let Some(list) = body.rules {
        list
    } else if let Some(yaml) = body.yaml {
        match serde_saphyr::from_str::<crate::rewrite::RewriteFile>(&yaml) {
            Ok(rf) => rf.rules,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "rules or yaml required" })),
        )
            .into_response();
    };

    match atomic_save_rules(&parsed_rules, &state.paths.rewrites_file) {
        Ok(saved) => {
            *state.rewrites.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({ "ok": true, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_rewrite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mut snap = state
        .rewrites
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let before = snap.len();
    snap.retain(|r| r.id != id);
    if snap.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "rule not found" })),
        )
            .into_response();
    }
    match atomic_save_rules(&snap, &state.paths.rewrites_file) {
        Ok(saved) => {
            *state.rewrites.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({ "ok": true, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct RewriteTestReq {
    rule: RewriteRule,
    sample: String,
    #[serde(default = "default_text_fmt")]
    input_format: String,
}

fn default_text_fmt() -> String {
    "text".to_string()
}

async fn api_test_rewrite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<RewriteTestReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match dry_run_test(body.rule, &body.sample, &body.input_format) {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_rewrite_hits(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mask = state.mask_secrets.load(Ordering::Relaxed);
    let mut hits = state.collector.rewrite_hits(200);
    if mask {
        hits = hits
            .into_iter()
            .map(crate::collector::mask_rewrite_hit)
            .collect();
    }
    Json(json!({ "hits": hits })).into_response()
}

async fn api_clear_rewrite_hits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    state.collector.clear_rewrite_hits();
    Json(json!({ "ok": true })).into_response()
}

async fn api_get_dissectors(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let plugins = load_dissector_catalog(&state.paths.dissectors_dir);
    state.proxy_ctx.reload_dissector_catalog(plugins.clone());
    let optional_plugins = list_optional_dissector_plugins(&state.paths.dissectors_dir);
    let custom_raw = state.custom_rules_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
    let custom = state.custom_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
    Json(json!({
        "dissectors": plugins,
        "optional_plugins": optional_plugins,
        "dissectors_dir": state.paths.dissectors_dir.display().to_string(),
        "custom_rules": custom,
        "custom_rules_json": custom_raw,
        "sharkd_available": state.sharkd.is_bridge_available(),
        "protos_dir": state.paths.protos_dir.display().to_string(),
        "proto_files": state.sharkd.list_proto_files(),
    }))
    .into_response()
}

async fn api_get_dissector_plugins(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let optional_plugins = list_optional_dissector_plugins(&state.paths.dissectors_dir);
    Json(json!({
        "plugins": optional_plugins,
        "dissectors_dir": state.paths.dissectors_dir.display().to_string(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct InstallPluginReq {
    id: String,
}

async fn api_install_dissector_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<InstallPluginReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match install_dissector_plugin(&state.paths.dissectors_dir, &body.id) {
        Ok((installed, catalog)) => {
            state.proxy_ctx.reload_dissector_catalog(catalog.clone());
            let optional_plugins = list_optional_dissector_plugins(&state.paths.dissectors_dir);
            Json(json!({
                "ok": true,
                "plugin": installed,
                "dissectors": catalog,
                "optional_plugins": optional_plugins,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ToggleDissectorReq {
    enabled: bool,
}

async fn api_toggle_dissector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ToggleDissectorReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    match set_dissector_enabled(&state.paths.dissectors_dir, &id, body.enabled) {
        Ok((entry, catalog)) => {
            state.proxy_ctx.reload_dissector_catalog(catalog.clone());
            Json(json!({ "ok": true, "dissector": entry, "dissectors": catalog })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_save_dissector_folder(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(entry): Json<DissectorMeta>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    match upsert_dissector_folder(&state.paths.dissectors_dir, entry) {
        Ok((saved, catalog)) => {
            state.proxy_ctx.reload_dissector_catalog(catalog.clone());
            Json(json!({ "ok": true, "dissector": saved, "dissectors": catalog })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_dissector_folder(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    match delete_dissector_folder(&state.paths.dissectors_dir, &id) {
        Ok(catalog) => {
            state.proxy_ctx.reload_dissector_catalog(catalog.clone());
            Json(json!({ "ok": true, "dissectors": catalog })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_flow_deep_dissect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let mask = state.mask_secrets.load(Ordering::Relaxed);
    let Some(flow) = state.collector.get_flow(&id, mask) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Flow '{id}' not found") })),
        )
            .into_response();
    };
    let pcap_bytes = synthesize_flow_pcap_bytes(&flow);
    match state.sharkd.dissect_synthetic_pcap(&pcap_bytes).await {
        Ok(res) => Json(json!({
            "ok": res.get("available").and_then(|v| v.as_bool()).unwrap_or(false),
            "flow_id": flow.id,
            "tier2": res,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "flow_id": flow.id,
                "error": format!("Wireshark sharkd deep dissection failed: {e}"),
            })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct CustomJsonBody {
    json: String,
}

async fn api_save_custom_dissectors(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CustomJsonBody>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match save_custom_rules(&body.json, &state.paths.custom_rules_file) {
        Ok(parsed) => {
            *state.custom_rules.write().unwrap_or_else(|e| e.into_inner()) = parsed.rules.clone();
            *state.custom_rules_raw.write().unwrap_or_else(|e| e.into_inner()) = body.json;
            Json(json!({ "ok": true, "custom_rules": parsed.rules })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DissectorTestReq {
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    content_type: String,
    #[serde(default)]
    payload: String,
    #[serde(default = "default_text_fmt")]
    input_format: String,
    #[serde(default)]
    deep_wireshark: bool,
}

async fn api_test_dissector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DissectorTestReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let bytes = match body.input_format.as_str() {
        "hex" => match crate::rewrite::parse_hex_bytes(&body.payload) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        },
        "base64" => match crate::rewrite::parse_base64_bytes(&body.payload) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        },
        _ => body.payload.as_bytes().to_vec(),
    };
    let custom = state.custom_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut res = state.proxy_ctx.dissect_with_catalog(
        &DissectionInput {
            method: "POST",
            host: &body.host,
            path: &body.path,
            req_headers: &[],
            req_content_type: &body.content_type,
            req_body: &bytes,
            resp_content_type: "",
            resp_body: &[],
        },
        &custom,
    );
    if body.deep_wireshark {
        let pcap = synthesize_http_pcap_bytes(
            "POST",
            &body.host,
            &body.path,
            &body.content_type,
            &bytes,
        );
        let tier2 = match state.sharkd.dissect_synthetic_pcap(&pcap).await {
            Ok(v) => v,
            Err(e) => json!({
                "available": false,
                "engine": "wireshark/sharkd",
                "error": format!("sharkd error: {e}"),
            }),
        };
        if let Some(obj) = res.as_object_mut() {
            obj.insert("tier2_wireshark".to_string(), tier2);
        }
    }
    Json(res).into_response()
}

async fn api_pcap_files(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    Json(json!({
        "sharkd_available": SharkdBridge::is_available(),
        "captures_dir": state.paths.captures_dir.display().to_string(),
        "recordings_dir": state.collector.recordings_dir().display().to_string(),
        "recording": state.collector.pcap_recording_status(),
        "files": state.sharkd.list_captures(),
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct PcapRecordStartReq {
    label: Option<String>,
}

async fn api_pcap_recording_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<PcapRecordStartReq>>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let label = body.and_then(|b| b.0.label);
    match state.collector.start_pcap_recording(label.as_deref()) {
        Ok(rec) => Json(json!({ "ok": true, "recording": rec })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_pcap_recording_stop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let rec = state.collector.stop_pcap_recording();
    Json(json!({
        "ok": true,
        "recording": rec,
        "files": state.sharkd.list_captures(),
    }))
    .into_response()
}

async fn api_update_check(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let res = crate::host::updater::check_for_update(&cfg).await;
    Json(res).into_response()
}

async fn api_update_apply(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    if crate::host::privilege::detect_container() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Container deployments should be upgraded by redeploying or pinning the container binary rather than mutating the running container."
            })),
        )
            .into_response();
    }
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let paths = state.paths.clone();
    match crate::host::updater::upgrade_from_github_release(&cfg, &paths).await {
        Ok(outcome) => Json(json!({
            "ok": true,
            "previous_version": outcome.previous_version,
            "version": outcome.version,
            "asset_name": outcome.asset_name,
            "sha256": outcome.sha256,
            "target": outcome.target,
            "message": outcome.message,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "error": e.to_string(),
            })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PcapFramesQuery {
    file: String,
    filter: Option<String>,
    limit: Option<usize>,
}

async fn api_pcap_frames(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PcapFramesQuery>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if let Err(e) = state.sharkd.call("load", json!({ "file": q.file })).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let mut params = json!({ "limit": q.limit.unwrap_or(200).min(1000) });
    if let Some(f) = q.filter.filter(|s| !s.trim().is_empty()) {
        params["filter"] = Value::String(f);
    }
    match state.sharkd.call("frames", params).await {
        Ok(val) => Json(json!({ "frames": val })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_pcap_frame(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(num): AxumPath<u64>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match state
        .sharkd
        .call(
            "frame",
            json!({ "frame": num, "proto": true, "bytes": true }),
        )
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_ai_tools(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    Json(json!({ "tools": published_tool_defs() })).into_response()
}

#[derive(Deserialize)]
struct AiChatPayload {
    messages: Vec<ChatMessageInput>,
    #[serde(default)]
    ui_context: UiContext,
    #[serde(default)]
    allow_unmasked: Option<bool>,
    #[serde(default)]
    mask_secrets: Option<bool>,
    #[serde(default)]
    auto_execute_mutations: bool,
}

async fn api_ai_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AiChatPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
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
    let allow_unmasked = payload
        .allow_unmasked
        .unwrap_or_else(|| payload.mask_secrets.map(|m| !m).unwrap_or(false));
    match run_agent_chat(
        &harness,
        &payload.messages,
        &payload.ui_context,
        allow_unmasked,
        payload.auto_execute_mutations,
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "error": err.error,
                "llm_meta": err.llm_meta,
                "tool_trace": err.tool_trace,
                "ui_actions": err.ui_actions,
            })),
        )
            .into_response(),
    }
}

async fn api_ai_chat_stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AiChatPayload>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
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
    let allow_unmasked = payload
        .allow_unmasked
        .unwrap_or_else(|| payload.mask_secrets.map(|m| !m).unwrap_or(false));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<AgentChatEvent>();
    let messages = payload.messages;
    let ui_context = payload.ui_context;
    let auto_execute_mutations = payload.auto_execute_mutations;

    tokio::spawn(async move {
        match run_agent_chat_with_events(
            &harness,
            &messages,
            &ui_context,
            allow_unmasked,
            auto_execute_mutations,
            Some(tx.clone()),
        )
        .await
        {
            Ok(result) => {
                let _ = tx.send(AgentChatEvent::Done { result });
            }
            Err(err) => {
                let _ = tx.send(AgentChatEvent::Error {
                    error: err.error,
                    llm_meta: err.llm_meta,
                    tool_trace: err.tool_trace,
                    ui_actions: err.ui_actions,
                });
            }
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let ev = rx.recv().await?;
        let mut line = serde_json::to_string(&ev).unwrap_or_else(|e| {
            json!({ "type": "error", "error": format!("serialize event: {e}") }).to_string()
        });
        line.push('\n');
        Some((Ok::<_, std::convert::Infallible>(bytes::Bytes::from(line)), rx))
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(axum::body::Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn api_get_semantic_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let rules = state.semantic_rules.read().unwrap_or_else(|e| e.into_inner()).clone();
    Json(json!({
        "rules": rules,
        "presets": curated_semantic_presets(),
        "file": state.paths.semantic_rules_file.display().to_string(),
    }))
    .into_response()
}

async fn api_upsert_semantic_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rule): Json<SemanticDecisionRule>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let norm = match normalize_semantic_rule(rule) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let mut snap = state
        .semantic_rules
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(pos) = snap.iter().position(|r| r.id == norm.id) {
        snap[pos] = norm.clone();
    } else {
        snap.insert(0, norm.clone());
    }
    match atomic_save_semantic_rules(&snap, &state.paths.semantic_rules_file) {
        Ok(saved) => {
            *state
                .semantic_rules
                .write()
                .unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({ "ok": true, "rule": norm, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_semantic_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let mut snap = state
        .semantic_rules
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let before = snap.len();
    snap.retain(|r| r.id != id);
    if snap.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "semantic rule not found" })),
        )
            .into_response();
    }
    match atomic_save_semantic_rules(&snap, &state.paths.semantic_rules_file) {
        Ok(saved) => {
            *state
                .semantic_rules
                .write()
                .unwrap_or_else(|e| e.into_inner()) = saved.clone();
            Json(json!({ "ok": true, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_get_fingerprints(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let rules = state.fingerprints.read().unwrap_or_else(|e| e.into_inner()).clone();
    let dlp_state = current_dlp_catalog_state();
    Json(json!({
        "rules": rules,
        "presets": curated_fingerprint_presets(),
        "builtin_dlp": dlp_state.active_detectors,
        "dlp_catalog": dlp_state,
        "dlp_file": state.paths.dlp_catalog_file.display().to_string(),
        "file": state.paths.fingerprints_file.display().to_string(),
    }))
    .into_response()
}

async fn api_upsert_fingerprint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rule): Json<FingerprintRule>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let norm = match normalize_fingerprint_rule(rule) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let mut snap = state
        .fingerprints
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(pos) = snap.iter().position(|r| r.id == norm.id) {
        snap[pos] = norm.clone();
    } else {
        snap.insert(0, norm.clone());
    }
    match atomic_save_fingerprints(&snap, &state.paths.fingerprints_file) {
        Ok(saved) => {
            *state
                .fingerprints
                .write()
                .unwrap_or_else(|e| e.into_inner()) = saved.clone();
            state.collector.set_fingerprint_rules(saved.clone());
            Json(json!({ "ok": true, "rule": norm, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_fingerprint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let mut snap = state
        .fingerprints
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let before = snap.len();
    snap.retain(|r| r.id != id);
    if snap.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "fingerprint rule not found" })),
        )
            .into_response();
    }
    match atomic_save_fingerprints(&snap, &state.paths.fingerprints_file) {
        Ok(saved) => {
            *state
                .fingerprints
                .write()
                .unwrap_or_else(|e| e.into_inner()) = saved.clone();
            state.collector.set_fingerprint_rules(saved.clone());
            Json(json!({ "ok": true, "rules": saved })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_rewrite_templates(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    Json(json!({ "templates": built_in_templates() })).into_response()
}

/// Public SOTA `llms.txt` index (llmstxt.org standard) for LLM & coding-agent discovery.
async fn serve_llms_txt(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let body = format!(
        "# {app_name} (v{ver})\n\n\
> {tagline}\n\n\
{app_name} (`{alias}` / `{slug}`) is a standalone, single-binary Rust L7 egress inspector, fail-closed policy guard, in-flight Match & Replace / Find & Block / Telemetry Sinkhole proxy, Model Context Protocol (MCP) server, and dual-plane fail-closed File Vault (`{alias} vault` on Linux `/dev/fuse`, macOS loopback NFSv3 `resvport`, and Windows Cloud Filters `cldapi.dll`).\n\n\
## Agent Documentation & Operational Runbooks\n\
- [Agent Skill & Diagnostic Runbook](/skill.md): Full CLI, REST API, Find & Block, Telemetry Sinkhole, File Vault, and MCP operational runbook (`skills/{slug}.md`).\n\
- [Full LLM Documentation Bundle](/llms-full.txt): Combined README, Agent Skill Runbook, and MCP tool catalog in a single plain-text document.\n\
- [Model Context Protocol (MCP) Server](/mcp): Streamable HTTP JSON-RPC 2.0 MCP endpoint (`POST /mcp` with `Authorization: Bearer <token>` from `{alias} token mcp`).\n\n\
## Read-Only File Vault Observation (`:8090`, `ui.token`)\n\
- `GET /api/vault/status`, `GET /api/vault/audit`, `GET /api/vault/rules` (sanitized read-only telemetry over `observe.sock`).\n\
- `GET /api/vault/picker/roots`, `GET /api/vault/picker/list?parent_uid=node_<id>` (ephemeral RAM-only opaque UIDs; raw paths rejected).\n\
- `GET /api/flows` tags correlated outbound traffic with `vault_tainted: true` and `vault_taint` metadata.\n\n\
## Boundary Isolation (MCP vs. CLI)\n\
- **Allowed via `/mcp` (L7 Inspection & Rule Plane)**: `query_flows`, `get_flow_detail`, `analyze_flow_patterns`, `get_rewrite_hits`, `list_all_rules`, `create_find_and_block_rule`, `create_staged_rewrite_rule`, `create_policy_rule`, `upsert_policy_service`, `list_telemetry_fixtures`, `apply_telemetry_fixture`, `manage_dlp_catalog`, `create_fingerprint_rule`, `create_dissector_rule`, `create_semantic_decision_rule`, `update_tls_bypass`, `replay_flow`, `pcap_list_files`, `pcap_query_frames`, `pcap_get_frame`.\n\
- **Restricted to CLI Only (Host / Kernel / Credential / File Vault Plane)**: `nftables`/`iptables` transparent firewall toggling (`{alias} mode transparent`), Root CA trust store installation (`{alias} ca install`), systemd service installation, DNS sidecar routing, bearer token rotation (`{alias} token rotate`), and all File Vault mutation/approval operations (`vault_protect`, `vault_unprotect`, `vault_panel`, `vault_decide`, `vault_rules`, `vault_unrule`, `vault_start`, `vault_stop`, `vault_service_install`, `vault_service_uninstall`).\n",
        app_name = cfg.brand.app_name,
        ver = crate::brand::APP_VERSION,
        tagline = cfg.brand.tagline,
        alias = cfg.brand.cli_alias,
        slug = cfg.brand.slug,
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
        body,
    )
        .into_response()
}

/// Public `llms-full.txt` combining README, `skills/glasstap.md`, and published MCP tool schemas.
async fn serve_llms_full_txt() -> Response {
    let tools_json = serde_json::to_string_pretty(&published_tool_defs()).unwrap_or_default();
    let body = format!(
        "# Glasstap - Complete LLM & Agent Reference (llms-full.txt)\n\n\
================================================================================\n\
SECTION 1: AGENT SKILL & OPERATIONAL RUNBOOK (/skill.md)\n\
================================================================================\n\n\
{SKILL_MD}\n\n\
================================================================================\n\
SECTION 2: ARCHITECTURE & USER GUIDE (README.md)\n\
================================================================================\n\n\
{README_MD}\n\n\
================================================================================\n\
SECTION 3: PUBLISHED MCP & HARNESS TOOL SCHEMAS (/mcp)\n\
================================================================================\n\n\
{tools_json}\n"
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
        body,
    )
        .into_response()
}

/// Public `/skill.md` and `/.well-known/skill.md` serving `skills/glasstap.md`.
async fn serve_skill_md() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/markdown; charset=utf-8"))],
        SKILL_MD,
    )
        .into_response()
}

async fn api_get_policy_fixtures(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    Json(json!({
        "templates_dir": state.paths.templates_egress_dir.display().to_string(),
        "fixtures": load_egress_templates(&state.paths.templates_egress_dir),
        "optional_plugins": list_optional_egress_template_plugins(&state.paths.templates_egress_dir),
    }))
    .into_response()
}

async fn api_import_policy_fixture_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<InstallPluginReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    match import_egress_template_plugin(&state.paths.templates_egress_dir, &body.id) {
        Ok((saved, all)) => Json(json!({
            "ok": true,
            "template": saved,
            "fixtures": all,
            "optional_plugins": list_optional_egress_template_plugins(&state.paths.templates_egress_dir),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_save_policy_fixture(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(tpl): Json<TelemetryFixture>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    match save_user_egress_template(&state.paths.templates_egress_dir, tpl) {
        Ok((saved, all)) => Json(json!({
            "ok": true,
            "template": saved,
            "fixtures": all,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_policy_fixture(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    match delete_user_egress_template(&state.paths.templates_egress_dir, &id) {
        Ok(all) => Json(json!({ "ok": true, "deleted": id, "fixtures": all })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ApplyFixtureReq {
    fixture_id: String,
    #[serde(default)]
    mode_override: Option<String>,
    #[serde(default)]
    preview_only: bool,
}

async fn api_apply_policy_fixture(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ApplyFixtureReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let templates = load_egress_templates(&state.paths.templates_egress_dir);
    let raw = state.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mode_ov = body
        .mode_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"));
    let (preview, fixture, added_count) =
        match apply_telemetry_fixture_from(&templates, &raw, &body.fixture_id, mode_ov) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };
    if body.preview_only {
        return Json(json!({
            "ok": true,
            "applied": false,
            "fixture": fixture,
            "added_entries": added_count,
            "preview": preview,
        }))
        .into_response();
    }
    match atomic_save_policy(
        &preview.new_yaml,
        &state.paths.policy_file,
        &state.paths.policy_backups_dir,
    ) {
        Ok((parsed, backup)) => {
            *state.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed.clone();
            *state.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = preview.new_yaml.clone();
            Json(json!({
                "ok": true,
                "applied": true,
                "fixture": fixture,
                "added_entries": added_count,
                "backup": backup,
                "yaml": preview.new_yaml,
                "diff": preview.diff,
                "policy": parsed,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct UnapplyFixtureReq {
    fixture_id: String,
    #[serde(default)]
    preview_only: bool,
}

async fn api_unapply_policy_fixture(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UnapplyFixtureReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let templates = load_egress_templates(&state.paths.templates_egress_dir);
    let raw = state.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
    let (preview, fixture, removed_count) =
        match unapply_telemetry_fixture_from(&templates, &raw, &body.fixture_id) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };
    if body.preview_only {
        return Json(json!({
            "ok": true,
            "applied": false,
            "fixture": fixture,
            "removed_entries": removed_count,
            "preview": preview,
        }))
        .into_response();
    }
    match atomic_save_policy(
        &preview.new_yaml,
        &state.paths.policy_file,
        &state.paths.policy_backups_dir,
    ) {
        Ok((parsed, backup)) => {
            *state.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed.clone();
            *state.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = preview.new_yaml.clone();
            Json(json!({
                "ok": true,
                "unapplied": true,
                "fixture": fixture,
                "removed_entries": removed_count,
                "backup": backup,
                "yaml": preview.new_yaml,
                "diff": preview.diff,
                "policy": parsed,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_get_dlp_catalog(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let st = current_dlp_catalog_state();
    Json(json!({
        "catalog": st,
        "file": state.paths.dlp_catalog_file.display().to_string(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ManageDlpReq {
    operation: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

async fn api_manage_dlp_catalog(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ManageDlpReq>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let mut cat_file = load_or_seed_dlp_catalog(&state.paths.dlp_catalog_file);
    let op = body.operation.trim().to_ascii_lowercase();
    match op.as_str() {
        "upsert" | "add" => {
            let id = body.id.unwrap_or_default().trim().to_string();
            let pat = body.pattern.unwrap_or_default().trim().to_string();
            let rule = DlpDetectorRule {
                id: id.clone(),
                name: body
                    .name
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| id.clone()),
                category: body
                    .category
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "credential".into()),
                severity: body
                    .severity
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "high".into()),
                description: body.description.unwrap_or_default().trim().to_string(),
                pattern: pat,
                enabled: body.enabled.unwrap_or(true),
                builtin: false,
            };
            if let Err(reason) = validate_dlp_detector(&rule) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Rejected DLP detector '{}': {reason}", rule.id) })),
                )
                    .into_response();
            }
            if builtin_dlp_catalog()
                .iter()
                .any(|b| b.id.eq_ignore_ascii_case(&rule.id) || b.pattern == rule.pattern)
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": format!("Deduplicated: detector '{}' matches an existing built-in DLP detector", rule.id)
                    })),
                )
                    .into_response();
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
            if let Err(e) = atomic_save_dlp_catalog(&cat_file, &state.paths.dlp_catalog_file) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
            let st = reload_dlp_engine(Some(&cat_file));
            Json(json!({
                "ok": true,
                "detector": rule,
                "catalog": st,
                "file": state.paths.dlp_catalog_file.display().to_string(),
            }))
            .into_response()
        }
        "toggle" => {
            let id = body.id.unwrap_or_default().trim().to_string();
            let enabled = body.enabled.unwrap_or(true);
            let is_builtin = builtin_dlp_catalog()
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
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": format!("DLP detector '{id}' not found") })),
                )
                    .into_response();
            }
            if let Err(e) = atomic_save_dlp_catalog(&cat_file, &state.paths.dlp_catalog_file) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
            let st = reload_dlp_engine(Some(&cat_file));
            Json(json!({ "ok": true, "id": id, "enabled": enabled, "catalog": st })).into_response()
        }
        "delete" | "remove" => {
            let id = body.id.unwrap_or_default().trim().to_string();
            if builtin_dlp_catalog()
                .iter()
                .any(|b| b.id.eq_ignore_ascii_case(&id))
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Built-in detector '{id}' cannot be deleted (use toggle to disable it)") })),
                )
                    .into_response();
            }
            let before = cat_file.detectors.len();
            cat_file.detectors.retain(|d| !d.id.eq_ignore_ascii_case(&id));
            if cat_file.detectors.len() == before {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": format!("Custom DLP detector '{id}' not found") })),
                )
                    .into_response();
            }
            if let Err(e) = atomic_save_dlp_catalog(&cat_file, &state.paths.dlp_catalog_file) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
            let st = reload_dlp_engine(Some(&cat_file));
            Json(json!({ "ok": true, "deleted": id, "catalog": st })).into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Unknown DLP operation '{op}' (use upsert|toggle|delete)") })),
        )
            .into_response(),
    }
}

async fn ws_flows(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    if !check_auth(&state, &headers, q.get("token").map(|s| s.as_str())) {
        return unauthorized();
    }
    ws.on_upgrade(move |socket| handle_ws_client(socket, state))
}

async fn handle_ws_client(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.collector.subscribe();
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(val) => {
                        let out_val = if state.mask_secrets.load(Ordering::Relaxed) {
                            crate::collector::mask_json_value(&val)
                        } else {
                            val
                        };
                        let txt = out_val.to_string();
                        if socket.send(Message::Text(txt.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

pub(crate) fn vault_picker_cache() -> &'static crate::vault::picker::VaultNodePickerCache {
    static CACHE: OnceLock<crate::vault::picker::VaultNodePickerCache> = OnceLock::new();
    CACHE.get_or_init(crate::vault::picker::VaultNodePickerCache::new)
}

fn resolve_observe_sock_path() -> PathBuf {
    if let Some(p) = crate::brand::env_var("VAULT_OBSERVE_SOCK") {
        return PathBuf::from(p);
    }
    crate::vault::VaultPaths::system_default().observe_sock()
}

/// Read-only File Vault status for `:8090`, returning `vault service install` or service start hints.
async fn api_vault_observe_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let sock = resolve_observe_sock_path();
    let nopasswd_sudo = crate::host::privilege::detect_nopasswd_sudo();
    match crate::vault::observe_client::fetch_observe_status(&sock).await {
        Ok(st) => Json(json!({
            "available": true,
            "nopasswd_sudo": nopasswd_sudo,
            "status": st,
        }))
        .into_response(),
        Err(e) => {
            let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
            let vsvc = crate::vault::service::probe_vault_service_status(&cfg.brand.slug);
            let root_binary_installed =
                crate::host::privilege::resolve_vault_privileged_binary(&cfg.brand.slug).is_ok();
            let cli_hint = if cfg!(windows) {
                format!("{} vault start -d", cfg.brand.cli_alias)
            } else if vsvc.installed {
                if cfg!(target_os = "linux") {
                    format!("sudo systemctl start {}", vsvc.unit_name)
                } else {
                    format!("sudo launchctl kickstart -k system/{}", vsvc.unit_name)
                }
            } else {
                crate::host::privilege::vault_service_install_cli_hint(
                    &cfg.brand.slug,
                    &cfg.brand.cli_alias,
                )
            };
            let ephemeral_hint = if cfg!(windows) {
                None
            } else if root_binary_installed {
                let alias_p = crate::vault::service::system_alias_path(&cfg.brand.cli_alias);
                let cmd = if alias_p.exists() {
                    cfg.brand.cli_alias.clone()
                } else {
                    crate::vault::service::system_binary_path(&cfg.brand.slug)
                        .display()
                        .to_string()
                };
                Some(format!("sudo {cmd} vault start -d"))
            } else {
                None
            };
            Json(json!({
                "available": false,
                "nopasswd_sudo": nopasswd_sudo,
                "root_binary_installed": root_binary_installed,
                "message": format!("File Vault daemon is not running ({e})"),
                "cli_hint": cli_hint,
                "ephemeral_hint": ephemeral_hint,
                "status": {
                    "running": false,
                    "pid": 0,
                    "backend": if cfg!(target_os = "linux") { "linux-fuse3" } else if cfg!(target_os = "macos") { "macos-nfsv3-resvport" } else { "windows-cldapi" },
                    "ui_bind": cfg.vault_ui_bind,
                    "ui_port": cfg.vault_ui_port,
                    "pending_count": 0,
                    "active_leases": 0,
                    "rule_count": 0,
                    "confirm_pin_required": false,
                    "vaults": []
                }
            }))
            .into_response()
        }
    }
}

async fn api_vault_observe_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let sock = resolve_observe_sock_path();
    match crate::vault::observe_client::fetch_observe_audit(&sock, limit).await {
        Ok(entries) => Json(json!({ "available": true, "entries": entries })).into_response(),
        Err(_) => Json(json!({ "available": false, "entries": [] })).into_response(),
    }
}

async fn api_vault_observe_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let sock = resolve_observe_sock_path();
    match crate::vault::observe_client::fetch_observe_rules(&sock).await {
        Ok(payload) => Json(json!({
            "available": true,
            "rules": payload.rules,
            "leases": payload.leases,
        }))
        .into_response(),
        Err(_) => Json(json!({
            "available": false,
            "rules": [],
            "leases": [],
        }))
        .into_response(),
    }
}

async fn current_protected_path_map() -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    let sock = resolve_observe_sock_path();
    if let Ok(st) = crate::vault::observe_client::fetch_observe_status(&sock).await {
        for v in st.vaults {
            map.insert(PathBuf::from(&v.logical_path), v.id);
        }
    }
    map
}

async fn api_vault_picker_roots(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let protected = current_protected_path_map().await;
    let items = vault_picker_cache().list_roots(&protected);
    Json(json!({ "items": items })).into_response()
}

async fn api_vault_picker_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    let Some(parent_uid) = q.get("parent_uid").map(String::as_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing_parent_uid", "message": "parent_uid (node_...) is required" })),
        )
            .into_response();
    };
    if !parent_uid.starts_with("node_") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "raw_path_forbidden", "message": "Raw filesystem paths are forbidden; use opaque node_ UID handles" })),
        )
            .into_response();
    }
    let protected = current_protected_path_map().await;
    match vault_picker_cache().list_children(parent_uid, &protected) {
        Ok(items) => Json(json!({ "parent_uid": parent_uid, "items": items })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_picker_uid", "message": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct WebVaultProtectBody {
    /// Opaque RAM-only `node_<uuid>` handle issued by `/api/vault/picker/*`.
    /// Raw filesystem paths are rejected.
    target_uid: String,
    #[serde(default = "default_rw_str")]
    mode: String,
    #[serde(default)]
    hide_names: bool,
    #[serde(default)]
    force_encrypted: bool,
}

fn default_rw_str() -> String {
    "rw".to_string()
}

async fn api_vault_protect_by_uid(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<WebVaultProtectBody>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    if !body.target_uid.starts_with("node_") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "raw_path_forbidden",
                "message": "Raw paths are rejected; select a file or folder via the opaque UID picker."
            })),
        )
            .into_response();
    }
    let Some((canonical_path, _kind)) = vault_picker_cache().resolve_uid(&body.target_uid) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "expired_or_unknown_uid",
                "message": "Picker handle expired or unknown. Refresh the File Vault picker and try again."
            })),
        )
            .into_response();
    };

    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mode = match body.mode.parse::<crate::vault::VaultMode>() {
        Ok(m) => m,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_mode", "message": e.to_string() })),
            )
                .into_response();
        }
    };

    // Guard against silent NOPASSWD sudo elevation from same-UID agents inside devcontainers.
    if crate::host::privilege::detect_nopasswd_sudo() {
        let pin_present = crate::vault::VaultPaths::system_default().pin_file().is_file();
        if !pin_present {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "nopasswd_container_guard",
                    "message": "Passwordless sudo detected in this environment: silent web-triggered vault elevation is disabled to prevent same-UID agent abuse. Run from terminal or enable `--confirm-pin`.",
                    "cli_hint": format!("{} vault protect \"{}\" --mode {}", cfg.brand.cli_alias, canonical_path.display(), mode)
                })),
            )
                .into_response();
        }
    }

    let op = PrivilegedOp::VaultProtect {
        target: canonical_path.clone(),
        mode,
        hide_names: body.hide_names,
        force_encrypted: body.force_encrypted,
    };
    let paths = state.paths.clone();
    let res = tokio::task::spawn_blocking(move || {
        crate::host::privilege::execute_privileged(&op, &cfg, &paths)
    })
    .await;

    match res {
        Ok(Ok(outcome)) => Json(json!({
            "ok": true,
            "elevated_via": outcome.elevated_via,
            "message": outcome.message,
        }))
        .into_response(),
        Ok(Err(e)) => {
            let msg = e.to_string();
            let cli_alias = state
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .brand
                .cli_alias
                .clone();
            let requires_cli = msg.contains("Run from terminal") || msg.contains("root-owned binary");
            (
                if requires_cli {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                },
                Json(json!({
                    "error": if requires_cli { "elevation_requires_cli" } else { "vault_protect_failed" },
                    "message": msg,
                    "requires_cli": requires_cli,
                    "cli_hint": format!("{} vault protect \"{}\" --mode {}", cli_alias, canonical_path.display(), mode),
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal", "message": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct WebVaultUnprotectBody {
    /// Vault ID (`vlt_<hex>`) reported by `/api/vault/status`. Raw filesystem paths are rejected.
    vault_id: String,
}

async fn api_vault_unprotect_by_id(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<WebVaultUnprotectBody>,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let vid = body.vault_id.trim();
    if !vid.starts_with("vlt_")
        || vid.len() > 64
        || !vid.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_vault_id",
                "message": "Invalid vault_id; expected a registered `vlt_...` identifier."
            })),
        )
            .into_response();
    }

    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    if crate::host::privilege::detect_nopasswd_sudo() {
        let pin_present = crate::vault::VaultPaths::system_default().pin_file().is_file();
        if !pin_present {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "nopasswd_container_guard",
                    "message": "Passwordless sudo detected: silent web-triggered vault elevation is disabled unless `--confirm-pin` is enabled.",
                    "cli_hint": format!("sudo {} vault unprotect {vid}", cfg.brand.cli_alias)
                })),
            )
                .into_response();
        }
    }

    let op = PrivilegedOp::VaultUnprotect {
        target_or_id: vid.to_string(),
    };
    let paths = state.paths.clone();
    let res = tokio::task::spawn_blocking(move || {
        crate::host::privilege::execute_privileged(&op, &cfg, &paths)
    })
    .await;

    match res {
        Ok(Ok(outcome)) => Json(json!({
            "ok": true,
            "elevated_via": outcome.elevated_via,
            "message": outcome.message,
        }))
        .into_response(),
        Ok(Err(e)) => {
            let cli_alias = state
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .brand
                .cli_alias
                .clone();
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "vault_unprotect_failed",
                    "message": e.to_string(),
                    "cli_hint": if cfg!(windows) {
                        format!("{cli_alias} vault unprotect {vid}")
                    } else {
                        format!("sudo {cli_alias} vault unprotect {vid}")
                    },
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal", "message": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_vault_open_console(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state, &headers, None) {
        return unauthorized();
    }
    if !check_same_origin(&headers) {
        return forbidden_origin();
    }
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    if crate::host::privilege::detect_nopasswd_sudo() {
        let pin_present = crate::vault::VaultPaths::system_default().pin_file().is_file();
        if !pin_present {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "nopasswd_container_guard",
                    "message": "Passwordless sudo detected: run `sudo gtap vault panel --open` or `sudo gtap vault watch` from your terminal.",
                    "cli_hint": format!("sudo {} vault panel --open", cfg.brand.cli_alias)
                })),
            )
                .into_response();
        }
    }

    let paths = state.paths.clone();
    let res = tokio::task::spawn_blocking(move || {
        crate::host::privilege::execute_privileged(&PrivilegedOp::VaultMintSession, &cfg, &paths)
    })
    .await;

    match res {
        Ok(Ok(outcome)) => {
            let parsed: serde_json::Value =
                serde_json::from_str(&outcome.message).unwrap_or_default();
            let Some(url) = parsed["url"].as_str().filter(|u| !u.is_empty()) else {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "error": "mint_parse_failed",
                        "message": format!("Unexpected mint response: {}", outcome.message)
                    })),
                )
                    .into_response();
            };
            Json(json!({
                "ok": true,
                "url": url,
                "expires_in_secs": parsed["expires_in_secs"].as_u64().unwrap_or(60),
                "elevated_via": outcome.elevated_via,
            }))
            .into_response()
        }
        Ok(Err(e)) => {
            let cli_alias = state
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .brand
                .cli_alias
                .clone();
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "vault_mint_failed",
                    "message": e.to_string(),
                    "cli_hint": if cfg!(windows) {
                        format!("{cli_alias} vault panel --open")
                    } else {
                        format!("sudo {cli_alias} vault panel --open")
                    },
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal", "message": e.to_string() })),
        )
            .into_response(),
    }
}
