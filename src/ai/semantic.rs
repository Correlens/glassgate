use crate::ai::{
    DecisionConfig,
    decisions::{DecisionAnswer, DecisionQuestion, DecisionRequest, SCHEMA_VERSION, evaluate_decision, is_calibrated},
};
use crate::collector::{AiDecisionItem, FlowCollector, FlowRecord, mask_flow, mask_json_value, mask_secret_text};
use crate::config::{AppConfig, AppPaths, atomic_write_text, save_config};
use crate::fingerprints::FingerprintRule;
use crate::policy::{EgressPolicy, atomic_save_policy, build_rule_preview, matches_domain, matches_path};
use crate::rewrite::RewriteRule;
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use uuid::Uuid;

pub const DEFAULT_SEMANTIC_RULES_YAML: &str = r#"# Semantic AI Decision Rules
# Evaluated asynchronously offline by the AI Decision Engine.
# Create custom rules or clone a curated preset from the Rules / AI Decisions view.
version: "1.0"
rules: []
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticInputSlices {
    pub include_request_headers: bool,
    pub include_request_body: bool,
    pub include_response_headers: bool,
    pub include_response_body: bool,
    pub include_dissection: bool,
    pub include_rules_context: bool,
    /// Mask detected secrets/Authorization/Cookies before sending to the Decision model (recommended: true).
    pub mask_secrets: bool,
    /// Max byte budget for compacted flow state sent to the model (0 = auto from model context_window).
    pub max_context_bytes: usize,
}

impl Default for SemanticInputSlices {
    fn default() -> Self {
        Self {
            include_request_headers: true,
            include_request_body: true,
            include_response_headers: false,
            include_response_body: false,
            include_dissection: true,
            include_rules_context: true,
            mask_secrets: true,
            max_context_bytes: 12_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticDecisionRule {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// When true, matching incoming flows are queued offline to the background Decision worker.
    pub enabled: bool,
    #[serde(default)]
    pub is_preset: bool,
    /// Natural-language semantic rule evaluated against the compacted flow state.
    pub prompt: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope_process: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope_path: String,
    /// Skip flows already blocked by static egress policy so AI focuses on traffic that passed.
    pub only_passed_traffic: bool,
    pub inputs: SemanticInputSlices,
    /// "suggest" (queue for human review with quick actions) or "auto_enforce" (act automatically above threshold).
    pub action_mode: String,
    /// Confidence threshold in [0.50, 1.0] required for auto-enforcement.
    pub auto_threshold: f64,
    /// Action to recommend or auto-enforce: "block_domain" | "block_path" | "tls_passthrough" | "highlight" | "allow".
    pub enforce_action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
}

impl Default for SemanticDecisionRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "Untitled Semantic Rule".to_string(),
            description: String::new(),
            enabled: false,
            is_preset: false,
            prompt: "Evaluate whether this outbound flow is unauthorized telemetry, tracking, or harmful data exfiltration.".to_string(),
            scope_process: String::new(),
            scope_host: String::new(),
            scope_path: String::new(),
            only_passed_traffic: true,
            inputs: SemanticInputSlices::default(),
            action_mode: "suggest".to_string(),
            auto_threshold: 0.90,
            enforce_action: "block_path".to_string(),
            created_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticRulesFile {
    #[serde(default = "default_ver")]
    pub version: String,
    #[serde(default)]
    pub rules: Vec<SemanticDecisionRule>,
}

fn default_ver() -> String {
    "1.0".to_string()
}

pub fn curated_semantic_presets() -> Vec<SemanticDecisionRule> {
    vec![
        SemanticDecisionRule {
            id: "preset-sem-telemetry".into(),
            name: "Telemetry & Beacon Detector".into(),
            description: "Detects product analytics, telemetry beacons, crash dumps, and tracking identifiers missed by static domain lists.".into(),
            enabled: false,
            is_preset: true,
            prompt: "Determine the probability in [0.0, 1.0] that this outbound request is product telemetry, usage analytics, experiment tracking, or background diagnostics rather than core user-requested functionality.".into(),
            scope_process: String::new(),
            scope_host: String::new(),
            scope_path: String::new(),
            only_passed_traffic: true,
            inputs: SemanticInputSlices::default(),
            action_mode: "suggest".into(),
            auto_threshold: 0.90,
            enforce_action: "block_path".into(),
            created_at: String::new(),
        },
        SemanticDecisionRule {
            id: "preset-sem-malicious".into(),
            name: "Harmful / Malicious Exfiltration Guard".into(),
            description: "Evaluates whether outbound traffic exhibits suspicious command-and-control, unexpected third-party data exfiltration, or harmful behavior.".into(),
            enabled: false,
            is_preset: true,
            prompt: "Determine the probability in [0.0, 1.0] that this outbound flow represents malicious activity, unauthorized command-and-control, or covert exfiltration of local workspace/system data.".into(),
            scope_process: String::new(),
            scope_host: String::new(),
            scope_path: String::new(),
            only_passed_traffic: true,
            inputs: SemanticInputSlices {
                include_request_headers: true,
                include_request_body: true,
                include_response_headers: true,
                include_response_body: true,
                include_dissection: true,
                include_rules_context: true,
                mask_secrets: true,
                max_context_bytes: 16_000,
            },
            action_mode: "suggest".into(),
            auto_threshold: 0.92,
            enforce_action: "block_domain".into(),
            created_at: String::new(),
        },
        SemanticDecisionRule {
            id: "preset-sem-secret-leak".into(),
            name: "Semantic Credential & PII Leak Check".into(),
            description: "Detects contextual PII, private keys, or credentials sent to unexpected hosts beyond static regex patterns.".into(),
            enabled: false,
            is_preset: true,
            prompt: "Determine the probability in [0.0, 1.0] that this outbound request is transmitting sensitive secrets, authentication tokens, PII, or private source code to an inappropriate or unverified destination.".into(),
            scope_process: String::new(),
            scope_host: String::new(),
            scope_path: String::new(),
            only_passed_traffic: true,
            inputs: SemanticInputSlices::default(),
            action_mode: "suggest".into(),
            auto_threshold: 0.90,
            enforce_action: "block_domain".into(),
            created_at: String::new(),
        },
        SemanticDecisionRule {
            id: "preset-sem-tls-pin".into(),
            name: "Pinned / Binary Protocol Classifier".into(),
            description: "Identifies cert-pinned apps or non-HTTP binary endpoints that should be placed on TLS Passthrough.".into(),
            enabled: false,
            is_preset: true,
            prompt: "Determine the probability in [0.0, 1.0] that this connection belongs to a certificate-pinned client, mTLS service, or binary protocol that should bypass TLS MITM inspection.".into(),
            scope_process: String::new(),
            scope_host: String::new(),
            scope_path: String::new(),
            only_passed_traffic: false,
            inputs: SemanticInputSlices {
                include_request_headers: true,
                include_request_body: false,
                include_response_headers: true,
                include_response_body: false,
                include_dissection: true,
                include_rules_context: true,
                mask_secrets: true,
                max_context_bytes: 6_000,
            },
            action_mode: "suggest".into(),
            auto_threshold: 0.88,
            enforce_action: "tls_passthrough".into(),
            created_at: String::new(),
        },
    ]
}

pub fn normalize_semantic_rule(mut r: SemanticDecisionRule) -> Result<SemanticDecisionRule> {
    if r.id.trim().is_empty() || r.id.starts_with("preset-") {
        r.id = format!("sem-{}", &Uuid::new_v4().simple().to_string()[..8]);
    } else {
        r.id = r.id.trim().to_string();
    }
    r.is_preset = false;
    r.name = r.name.trim().to_string();
    if r.name.is_empty() {
        anyhow::bail!("Semantic rule name is required.");
    }
    r.prompt = r.prompt.trim().to_string();
    if r.prompt.is_empty() {
        anyhow::bail!("Semantic rule prompt/question is required.");
    }
    r.action_mode = r.action_mode.trim().to_ascii_lowercase();
    if !matches!(r.action_mode.as_str(), "suggest" | "auto_enforce") {
        r.action_mode = "suggest".to_string();
    }
    r.auto_threshold = r.auto_threshold.clamp(0.50, 1.0);
    r.enforce_action = r.enforce_action.trim().to_ascii_lowercase();
    if !matches!(
        r.enforce_action.as_str(),
        "block_domain" | "block_path" | "tls_passthrough" | "highlight" | "allow"
    ) {
        r.enforce_action = "block_path".to_string();
    }
    r.description = r.description.trim().to_string();
    r.scope_process = r.scope_process.trim().to_string();
    r.scope_host = r.scope_host.trim().to_string();
    r.scope_path = r.scope_path.trim().to_string();
    if r.inputs.max_context_bytes == 0 {
        r.inputs.max_context_bytes = 12_000;
    } else {
        r.inputs.max_context_bytes = r.inputs.max_context_bytes.clamp(1024, 200_000);
    }
    if r.created_at.trim().is_empty() {
        r.created_at = Utc::now().to_rfc3339();
    }
    Ok(r)
}

pub fn load_or_seed_semantic_rules(path: &Path) -> Result<Vec<SemanticDecisionRule>> {
    if !path.exists() {
        atomic_write_text(path, DEFAULT_SEMANTIC_RULES_YAML, 0o644)?;
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let parsed: SemanticRulesFile = serde_yaml::from_str(&raw)
        .with_context(|| format!("parse semantic rules YAML {}", path.display()))?;
    Ok(parsed
        .rules
        .into_iter()
        .filter_map(|r| normalize_semantic_rule(r).ok())
        .collect())
}

pub fn atomic_save_semantic_rules(
    rules: &[SemanticDecisionRule],
    path: &Path,
) -> Result<Vec<SemanticDecisionRule>> {
    let mut norm = Vec::with_capacity(rules.len());
    for r in rules {
        norm.push(normalize_semantic_rule(r.clone())?);
    }
    let doc = SemanticRulesFile {
        version: "1.0".to_string(),
        rules: norm.clone(),
    };
    let yaml = format!(
        "# Semantic AI Decision Rules\n{}",
        serde_yaml::to_string(&doc)?
    );
    atomic_write_text(path, &yaml, 0o644)?;
    Ok(norm)
}

pub fn semantic_rule_matches_flow(rule: &SemanticDecisionRule, flow: &FlowRecord) -> bool {
    if rule.only_passed_traffic
        && (flow.verdict == "BLOCKED" || flow.verdict == "AUDIT_VIOLATION")
    {
        return false;
    }
    if !rule.scope_process.is_empty() && rule.scope_process != "*" {
        let pl = flow.process.to_ascii_lowercase();
        let ok = rule
            .scope_process
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .any(|p| pl.contains(&p));
        if !ok {
            return false;
        }
    }
    if !rule.scope_host.is_empty()
        && rule.scope_host != "*"
        && !matches_domain(&flow.host, &rule.scope_host)
    {
        return false;
    }
    if !rule.scope_path.is_empty()
        && rule.scope_path != "*"
        && !matches_path(&flow.path, &rule.scope_path)
    {
        return false;
    }
    true
}

fn clip_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let b = s.floor_char_boundary(max_bytes);
    format!("{}...[truncated {} B]", &s[..b], s.len().saturating_sub(b))
}

/// Build a compacted, budget-aware JSON state object for the Decision Engine from configurable
/// flow slices and active rule context.
pub fn build_compacted_decision_state(
    raw_flow: &FlowRecord,
    rule: &SemanticDecisionRule,
    model_context_window: Option<u64>,
    policy: &EgressPolicy,
    ignore_hosts: &[String],
    rewrites: &[RewriteRule],
    fingerprints: &[FingerprintRule],
) -> Value {
    let flow = if rule.inputs.mask_secrets {
        mask_flow(raw_flow.clone())
    } else {
        raw_flow.clone()
    };

    let model_budget_bytes = model_context_window
        .map(|toks| ((toks as usize).saturating_mul(2)).clamp(2048, 120_000))
        .unwrap_or(100_000);
    let total_budget = rule.inputs.max_context_bytes.min(model_budget_bytes).max(1024);
    let body_budget = (total_budget / 2).clamp(512, 32_768);
    let resp_budget = (total_budget / 4).clamp(256, 16_384);

    let mut obj = serde_json::Map::new();
    obj.insert("flow_id".into(), json!(flow.id));
    obj.insert("process".into(), json!(flow.process));
    obj.insert("container".into(), json!(flow.container));
    obj.insert("method".into(), json!(flow.method));
    obj.insert("scheme".into(), json!(flow.scheme));
    obj.insert("host".into(), json!(flow.host));
    obj.insert("sni".into(), json!(flow.sni));
    obj.insert("path".into(), json!(flow.path));
    obj.insert("status_code".into(), json!(flow.status_code));
    obj.insert("req_bytes".into(), json!(flow.req_bytes));
    obj.insert("resp_bytes".into(), json!(flow.resp_bytes));
    obj.insert("policy_verdict".into(), json!(flow.verdict));
    obj.insert("policy_rule".into(), json!(flow.rule_name));
    obj.insert("dlp_alerts".into(), json!(flow.dlp_alerts));
    obj.insert("matched_fingerprints".into(), json!(flow.matched_fingerprints));
    obj.insert("secrets_masked".into(), json!(rule.inputs.mask_secrets));

    if rule.inputs.include_request_headers {
        let hdrs: Vec<(String, String)> = flow.req_headers.iter().take(24).cloned().collect();
        obj.insert("req_headers".into(), json!(hdrs));
    }
    if rule.inputs.include_request_body && !flow.req_body_preview.is_empty() {
        let excerpt = clip_utf8(&flow.req_body_preview, body_budget);
        obj.insert(
            "req_body_excerpt".into(),
            json!(if rule.inputs.mask_secrets {
                mask_secret_text(&excerpt)
            } else {
                excerpt
            }),
        );
    }
    if rule.inputs.include_response_headers {
        let hdrs: Vec<(String, String)> = flow.resp_headers.iter().take(20).cloned().collect();
        obj.insert("resp_headers".into(), json!(hdrs));
    }
    if rule.inputs.include_response_body && !flow.resp_body_preview.is_empty() {
        let excerpt = clip_utf8(&flow.resp_body_preview, resp_budget);
        obj.insert(
            "resp_body_excerpt".into(),
            json!(if rule.inputs.mask_secrets {
                mask_secret_text(&excerpt)
            } else {
                excerpt
            }),
        );
    }
    if rule.inputs.include_dissection {
        if let Some(ref dis) = flow.dissection {
            let d = if rule.inputs.mask_secrets {
                mask_json_value(dis)
            } else {
                dis.clone()
            };
            let serialized = serde_json::to_string(&d).unwrap_or_default();
            if serialized.len() > 4096 {
                obj.insert("dissection_excerpt".into(), json!(clip_utf8(&serialized, 4096)));
            } else {
                obj.insert("dissection".into(), d);
            }
        }
    }
    if rule.inputs.include_rules_context {
        let svc_examples: Vec<Value> = policy
            .services
            .iter()
            .take(8)
            .map(|s| {
                json!({
                    "name": s.name,
                    "processes": s.matcher.processes,
                    "allowed_domains": s.allowed_domains.iter().take(8).collect::<Vec<_>>(),
                    "blocked_domains": s.blocked_domains.iter().take(8).collect::<Vec<_>>(),
                    "blocked_paths": s.blocked_paths.iter().take(8).collect::<Vec<_>>(),
                })
            })
            .collect();
        let active_rewrites: Vec<Value> = rewrites
            .iter()
            .filter(|r| r.enabled)
            .take(8)
            .map(|r| json!({ "name": r.name, "host": r.host, "part": r.part }))
            .collect();
        let active_fps: Vec<Value> = fingerprints
            .iter()
            .filter(|f| f.enabled)
            .take(8)
            .map(|f| json!({ "name": f.name, "severity": f.severity }))
            .collect();
        obj.insert(
            "existing_rules_context".into(),
            json!({
                "egress_policy_mode": policy.mode,
                "default_action": policy.default_action,
                "service_examples": svc_examples,
                "tls_bypass_hosts": ignore_hosts.iter().take(15).collect::<Vec<_>>(),
                "active_rewrites": active_rewrites,
                "active_fingerprints": active_fps,
            }),
        );
    }

    Value::Object(obj)
}

#[derive(Clone)]
pub struct SemanticEvalContext {
    pub config: Arc<RwLock<AppConfig>>,
    pub paths: AppPaths,
    pub policy: Arc<RwLock<EgressPolicy>>,
    pub policy_raw: Arc<RwLock<String>>,
    pub rewrites: Arc<RwLock<Vec<RewriteRule>>>,
    pub fingerprints: Arc<RwLock<Vec<FingerprintRule>>>,
    pub semantic_rules: Arc<RwLock<Vec<SemanticDecisionRule>>>,
    pub collector: Arc<FlowCollector>,
}

fn apply_auto_enforcement(
    ctx: &SemanticEvalContext,
    flow: &FlowRecord,
    action: &str,
    rule_name: &str,
    confidence: f64,
) -> Option<String> {
    let act = action.trim().to_ascii_lowercase();
    match act.as_str() {
        "block_domain" | "block" | "block_path" | "allow" => {
            let policy_action = if act == "block_domain" || act == "block" {
                "block"
            } else if act == "block_path" {
                "block_path"
            } else {
                "allow"
            };
            let service = if flow.process.trim().is_empty() {
                "default".to_string()
            } else {
                flow.process.clone()
            };
            let raw_yaml = ctx.policy_raw.read().unwrap_or_else(|e| e.into_inner()).clone();
            let alias = ctx.config.read().unwrap_or_else(|e| e.into_inner()).brand.cli_alias.clone();
            let path_pat = if policy_action == "block_path" {
                Some(flow.path.split('?').next().unwrap_or(&flow.path))
            } else {
                None
            };
            if let Ok(prev) = build_rule_preview(
                &raw_yaml,
                &service,
                &flow.host,
                policy_action,
                Some(&flow.process),
                Some(&flow.dst_ip),
                0,
                path_pat,
                &alias,
            ) {
                if prev.changed {
                    if let Ok((parsed, _)) = atomic_save_policy(
                        &prev.new_yaml,
                        &ctx.paths.policy_file,
                        &ctx.paths.policy_backups_dir,
                    ) {
                        *ctx.policy.write().unwrap_or_else(|e| e.into_inner()) = parsed;
                        *ctx.policy_raw.write().unwrap_or_else(|e| e.into_inner()) = prev.new_yaml;
                        return Some(format!(
                            "Auto-enforced {} on {}{} for '{}' ({:.1}% >= threshold, rule: {})",
                            policy_action.to_uppercase(),
                            flow.host,
                            path_pat.unwrap_or(""),
                            prev.service,
                            confidence * 100.0,
                            rule_name
                        ));
                    }
                } else {
                    return Some(format!("Policy already enforces {policy_action} on {}", flow.host));
                }
            }
            None
        }
        "tls_passthrough" => {
            let host = flow.host.trim().to_string();
            if host.is_empty() {
                return None;
            }
            let snap = {
                let mut cfg = ctx.config.write().unwrap_or_else(|e| e.into_inner());
                if !cfg.ignore_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    cfg.ignore_hosts.push(host.clone());
                }
                cfg.clone()
            };
            let _ = save_config(&snap, &ctx.paths.config_file);
            Some(format!(
                "Auto-added '{}' to TLS Passthrough (ignore_hosts) at {:.1}% confidence (rule: {})",
                host,
                confidence * 100.0,
                rule_name
            ))
        }
        "highlight" => {
            ctx.collector.broadcast_event(json!({
                "type": "ui_action",
                "action": "highlight_flows",
                "flow_ids": [flow.id],
                "color": "amber",
                "reason": format!("Semantic rule '{rule_name}' ({:.1}%)", confidence * 100.0),
            }));
            Some(format!(
                "Auto-highlighted flow {} ({:.1}% confidence, rule: {})",
                flow.id,
                confidence * 100.0,
                rule_name
            ))
        }
        _ => None,
    }
}

pub async fn evaluate_semantic_rule_on_flow(
    ctx: &SemanticEvalContext,
    dec_cfg: &DecisionConfig,
    flow: &FlowRecord,
    rule: &SemanticDecisionRule,
) -> AiDecisionItem {
    let item_id = format!("aid-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let now_iso = Utc::now().to_rfc3339();
    let calibrated = is_calibrated(&dec_cfg.provider, &dec_cfg.model);

    let mut item = AiDecisionItem {
        id: item_id,
        flow_id: flow.id.clone(),
        timestamp: now_iso,
        status: "running".to_string(),
        process: flow.process.clone(),
        method: flow.method.clone(),
        host: flow.host.clone(),
        path: flow.path.clone(),
        verdict: flow.verdict.clone(),
        provider: dec_cfg.provider.clone(),
        model: dec_cfg.model.clone(),
        calibrated,
        rule_id: if rule.id.is_empty() { None } else { Some(rule.id.clone()) },
        rule_name: Some(rule.name.clone()),
        summary: format!("Evaluating '{}' with {} ({})...", rule.name, dec_cfg.provider, dec_cfg.model),
        ..Default::default()
    };
    ctx.collector.upsert_ai_decision(item.clone());

    let model_ctx = dec_cfg
        .models
        .iter()
        .find(|m| m.id == dec_cfg.model)
        .and_then(|m| m.context_window);
    let policy = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let ignore_hosts = ctx.config.read().unwrap_or_else(|e| e.into_inner()).ignore_hosts.clone();
    let rewrites = ctx.rewrites.read().unwrap_or_else(|e| e.into_inner()).clone();
    let fingerprints = ctx.fingerprints.read().unwrap_or_else(|e| e.into_inner()).clone();

    let state_obj = build_compacted_decision_state(
        flow,
        rule,
        model_ctx,
        &policy,
        &ignore_hosts,
        &rewrites,
        &fingerprints,
    );

    let mut questions = BTreeMap::new();
    questions.insert(
        "suspicious_exfil".to_string(),
        DecisionQuestion::Noul {
            instructions: rule.prompt.clone(),
        },
    );
    let mut criteria = BTreeMap::new();
    criteria.insert("allow".to_string(), "Legitimate expected application traffic; allow domain.".to_string());
    criteria.insert("block_domain".to_string(), "Unwanted telemetry, malicious, or suspicious host; block entire domain.".to_string());
    criteria.insert("block_path".to_string(), "Shared host where only this specific URI path should be blocked.".to_string());
    criteria.insert("tls_passthrough".to_string(), "Certificate-pinned or binary protocol host that should bypass TLS decryption.".to_string());
    criteria.insert("inspect".to_string(), "Ambiguous payload requiring manual inspection, fingerprint, or Match & Replace rule.".to_string());
    questions.insert(
        "recommended_action".to_string(),
        DecisionQuestion::Choice {
            instructions: "Select the best action for this flow given the rule and context.".to_string(),
            criteria,
        },
    );

    let req = DecisionRequest {
        schema_version: SCHEMA_VERSION,
        state: state_obj,
        questions,
    };

    let started = std::time::Instant::now();
    match evaluate_decision(dec_cfg, &req).await {
        Ok(res) => {
            let prob = res
                .answers
                .get("suspicious_exfil")
                .or_else(|| res.answers.get("rule_match"))
                .and_then(|a| match a {
                    DecisionAnswer::Noul { probability, .. } => Some(*probability),
                    _ => None,
                });
            let (rec_act, act_probs) = res
                .answers
                .get("recommended_action")
                .and_then(|a| match a {
                    DecisionAnswer::Choice { choice, probabilities } => {
                        Some((Some(choice.clone()), probabilities.clone()))
                    }
                    _ => None,
                })
                .unwrap_or((None, BTreeMap::new()));

            let pct = prob.map(|p| format!("{:.1}%", p * 100.0)).unwrap_or_else(|| "-".into());
            let mut act_label = rec_act.clone().unwrap_or_else(|| rule.enforce_action.clone());

            if rule.action_mode == "auto_enforce" {
                if let Some(p) = prob {
                    if p >= rule.auto_threshold {
                        let target_action = if rule.enforce_action.is_empty() {
                            act_label.as_str()
                        } else {
                            rule.enforce_action.as_str()
                        };
                        if let Some(detail) = apply_auto_enforcement(ctx, flow, target_action, &rule.name, p) {
                            item.auto_enforced = true;
                            item.enforced_action_detail = Some(detail);
                            act_label = target_action.to_string();
                        }
                    }
                }
            }

            item.status = "completed".to_string();
            item.calibrated = res.calibrated;
            item.model = res.model;
            item.suspicion_prob = prob;
            item.recommended_action = rec_act.or_else(|| Some(act_label.clone()));
            item.action_probabilities = act_probs;
            item.latency_ms = res.latency_ms;
            item.summary = if item.auto_enforced {
                format!("[{}] {} · AUTO-ENFORCED: {} ({}ms)", rule.name, pct, act_label, res.latency_ms)
            } else {
                format!("[{}] Match: {} · Suggest: {} ({}ms)", rule.name, pct, act_label, res.latency_ms)
            };
            ctx.collector.upsert_ai_decision(item.clone());
            item
        }
        Err(e) => {
            item.status = "failed".to_string();
            item.latency_ms = started.elapsed().as_millis() as u64;
            item.error = Some(e.message.clone());
            item.summary = format!("[{}] Failed: {}", rule.name, e.message);
            ctx.collector.upsert_ai_decision(item.clone());
            item
        }
    }
}

pub fn spawn_semantic_decision_worker(ctx: SemanticEvalContext) -> mpsc::Sender<FlowRecord> {
    let (tx, mut rx) = mpsc::channel::<FlowRecord>(256);
    let concurrency = Arc::new(tokio::sync::Semaphore::new(4));
    tokio::spawn(async move {
        while let Some(flow) = rx.recv().await {
            let dec_cfg = {
                let cfg = ctx.config.read().unwrap_or_else(|e| e.into_inner());
                cfg.ai.decision.clone()
            };
            if !dec_cfg.enabled {
                continue;
            }
            let rules: Vec<SemanticDecisionRule> = ctx
                .semantic_rules
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|r| r.enabled && semantic_rule_matches_flow(r, &flow))
                .cloned()
                .collect();
            if rules.is_empty() {
                continue;
            }
            let Ok(permit) = concurrency.clone().acquire_owned().await else {
                break;
            };
            let ctx_task = ctx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                for rule in rules {
                    let _ = evaluate_semantic_rule_on_flow(&ctx_task, &dec_cfg, &flow, &rule).await;
                }
            });
        }
    });
    tx
}
