use crate::collector::FlowRecord;
use crate::config::atomic_write_text;
use crate::policy::{matches_domain, matches_path};
use anyhow::{Context, Result};
use chrono::Utc;
use dashmap::DashMap;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

static FINGERPRINT_REGEX_CACHE: LazyLock<DashMap<(String, bool), Regex>> =
    LazyLock::new(DashMap::new);

fn cached_fp_regex(pattern: &str, case_sensitive: bool) -> Option<Regex> {
    let key = (pattern.to_string(), case_sensitive);
    if let Some(rx) = FINGERPRINT_REGEX_CACHE.get(&key) {
        return Some(rx.value().clone());
    }
    let rx = RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .build()
        .ok()?;
    if FINGERPRINT_REGEX_CACHE.len() < 4096 {
        FINGERPRINT_REGEX_CACHE.insert(key, rx.clone());
    }
    Some(rx)
}
use std::fs;
use std::path::Path;
use uuid::Uuid;

pub const DEFAULT_FINGERPRINTS_JSON: &str = r#"{
  "version": "1.0",
  "rules": []
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FingerprintRule {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub enabled: bool,
    pub severity: String,   // "info" | "warn" | "high"
    pub color: String,      // "amber" | "purple" | "blue" | "red" | "green"
    pub part: String,       // "any" | "headers" | "body" | "url_path" | "host" | "dissection"
    pub match_type: String, // "plain" | "regex" | "header_exists"
    pub pattern: String,
    pub case_sensitive: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default)]
    pub ai_generated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
}

impl Default for FingerprintRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "Untitled Fingerprint".to_string(),
            description: String::new(),
            enabled: true,
            severity: "info".to_string(),
            color: "amber".to_string(),
            part: "any".to_string(),
            match_type: "plain".to_string(),
            pattern: String::new(),
            case_sensitive: false,
            process: String::new(),
            host: String::new(),
            path: String::new(),
            ai_generated: false,
            created_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintsFile {
    #[serde(default = "default_ver")]
    pub version: String,
    #[serde(default)]
    pub rules: Vec<FingerprintRule>,
}

fn default_ver() -> String {
    "1.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintHit {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub color: String,
    pub matched_in: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DlpDetectorRule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub description: String,
    pub pattern: String,
    pub enabled: bool,
    #[serde(default)]
    pub builtin: bool,
}

impl Default for DlpDetectorRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            category: "credential".to_string(),
            severity: "high".to_string(),
            description: String::new(),
            pattern: String::new(),
            enabled: true,
            builtin: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DlpCatalogFile {
    pub version: String,
    #[serde(default)]
    pub disabled_builtins: Vec<String>,
    #[serde(default)]
    pub detectors: Vec<DlpDetectorRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedDlpDetector {
    pub id: String,
    pub pattern: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DlpCatalogState {
    pub active_detectors: Vec<DlpDetectorRule>,
    pub rejected: Vec<RejectedDlpDetector>,
    pub deduplicated_count: usize,
}

pub fn builtin_dlp_catalog() -> Vec<DlpDetectorRule> {
    vec![
        DlpDetectorRule {
            id: "google_oauth".into(),
            name: "Google OAuth2 Access Token".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "Google OAuth2 access tokens (ya29.*)".into(),
            pattern: r"ya29\.[A-Za-z0-9_\-]{20,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "google_api_key".into(),
            name: "Google / Firebase API Key".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "Google / Firebase API keys (AIza*)".into(),
            pattern: r"AIza[0-9A-Za-z_\-]{35}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "openai_key".into(),
            name: "OpenAI API Key".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "OpenAI API keys (sk-*, sk-proj-*)".into(),
            pattern: r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "anthropic_key".into(),
            name: "Anthropic API Key".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "Anthropic API keys (sk-ant-*)".into(),
            pattern: r"sk-ant-[A-Za-z0-9_\-]{20,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "github_token".into(),
            name: "GitHub PAT / OAuth Token".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "GitHub tokens (ghp_*, gho_*, github_pat_*)".into(),
            pattern: r"(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "aws_access_key".into(),
            name: "AWS IAM Access Key ID".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "AWS IAM Access Key IDs (AKIA*)".into(),
            pattern: r"AKIA[0-9A-Z]{16}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "jwt_token".into(),
            name: "Signed JSON Web Token (JWT)".into(),
            category: "token".into(),
            severity: "medium".into(),
            description: "Signed JSON Web Tokens (eyJ*.eyJ*.*)".into(),
            pattern: r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "private_key".into(),
            name: "PEM Private Key Block".into(),
            category: "key".into(),
            severity: "critical".into(),
            description: "PEM private key blocks (RSA / EC / OpenSSH)".into(),
            pattern: r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "bearer_header".into(),
            name: "HTTP Authorization Bearer".into(),
            category: "token".into(),
            severity: "high".into(),
            description: "HTTP Authorization: Bearer tokens".into(),
            pattern: r"(?i)authorization:\s*bearer\s+\S{16,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "slack_token".into(),
            name: "Slack Bot / User Token".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "Slack workspace/bot tokens (xox*)".into(),
            pattern: r"xox[baprs]-[A-Za-z0-9\-]{10,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "stripe_key".into(),
            name: "Stripe Secret / Restricted Key".into(),
            category: "credential".into(),
            severity: "high".into(),
            description: "Stripe live/test secret keys (sk_live_*, rk_*)".into(),
            pattern: r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}".into(),
            enabled: true,
            builtin: true,
        },
        DlpDetectorRule {
            id: "generic_secret_kv".into(),
            name: "Generic Inline Secret Key/Value".into(),
            category: "credential".into(),
            severity: "medium".into(),
            description: "Inline JSON/form fields (api_key, access_token, client_secret, password)".into(),
            pattern: r#"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|refresh[_-]?token|password|secret)["']?\s*[:=]\s*["'][A-Za-z0-9_\-\.~+/=]{12,}["']"#.into(),
            enabled: true,
            builtin: true,
        },
    ]
}

/// Validates a DLP detector rule for corruption, empty/overbroad matching risk, or DFA blowup.
pub fn validate_dlp_detector(rule: &DlpDetectorRule) -> std::result::Result<Regex, String> {
    let id = rule.id.trim();
    if id.is_empty() || id.len() > 64 {
        return Err("Detector ID must be 1..64 characters".into());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!(
            "Detector ID '{id}' contains invalid characters (use alphanumeric, '_', '-')"
        ));
    }
    let pat = rule.pattern.trim();
    if pat.is_empty() {
        return Err("Regex pattern cannot be empty".into());
    }
    if pat.len() < 4 {
        return Err(format!(
            "Pattern '{pat}' is too short (< 4 chars) and risks false-positive saturation"
        ));
    }
    let rx = RegexBuilder::new(pat)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| format!("Invalid or unsafe regex: {e}"))?;

    // Overbroad safety probes: reject patterns that match empty strings or trivial English words
    if rx.is_match("") {
        return Err("Overbroad regex: matches empty string (zero-length match risk)".into());
    }
    for benign in ["hello", "1234", "true", "application/json", "GET / HTTP/1.1"] {
        if rx.is_match(benign) {
            return Err(format!(
                "Overbroad regex: matches benign HTTP traffic sample '{benign}'"
            ));
        }
    }
    Ok(rx)
}

/// Merges built-in DLP detectors with user-configured detectors from `dlp_catalog.yaml`,
/// deduplicating by ID or canonical regex pattern and quarantining corrupted/overbroad rules
/// into `rejected` so a bad custom detector never breaks proxy startup or traffic scanning.
pub fn compile_dlp_catalog(custom_file: Option<&DlpCatalogFile>) -> DlpCatalogState {
    let mut active_detectors = Vec::new();
    let mut rejected = Vec::new();
    let mut deduplicated_count = 0usize;
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_patterns = std::collections::HashSet::new();

    let disabled: std::collections::HashSet<String> = custom_file
        .map(|f| {
            f.disabled_builtins
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    for mut b in builtin_dlp_catalog() {
        let id_low = b.id.to_ascii_lowercase();
        if disabled.contains(&id_low) {
            b.enabled = false;
        }
        seen_ids.insert(id_low);
        seen_patterns.insert(b.pattern.trim().to_string());
        active_detectors.push(b);
    }

    if let Some(cf) = custom_file {
        for item in &cf.detectors {
            let mut d = item.clone();
            d.id = d.id.trim().to_string();
            d.pattern = d.pattern.trim().to_string();
            d.builtin = false;
            if d.name.trim().is_empty() {
                d.name = d.id.clone();
            }
            if d.category.trim().is_empty() {
                d.category = "custom".to_string();
            }
            if d.severity.trim().is_empty() {
                d.severity = "high".to_string();
            }
            let id_low = d.id.to_ascii_lowercase();
            if seen_ids.contains(&id_low) || seen_patterns.contains(&d.pattern) {
                deduplicated_count += 1;
                continue;
            }
            match validate_dlp_detector(&d) {
                Ok(_) => {
                    seen_ids.insert(id_low);
                    seen_patterns.insert(d.pattern.clone());
                    active_detectors.push(d);
                }
                Err(reason) => {
                    rejected.push(RejectedDlpDetector {
                        id: if d.id.is_empty() {
                            "<unnamed>".into()
                        } else {
                            d.id
                        },
                        pattern: d.pattern,
                        reason,
                    });
                }
            }
        }
    }

    DlpCatalogState {
        active_detectors,
        rejected,
        deduplicated_count,
    }
}

pub fn load_or_seed_dlp_catalog(path: &Path) -> DlpCatalogFile {
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_yaml::from_str::<DlpCatalogFile>(&raw) {
                return parsed;
            }
            if let Ok(parsed) = serde_json::from_str::<DlpCatalogFile>(&raw) {
                return parsed;
            }
        }
    }
    DlpCatalogFile {
        version: "1.0".to_string(),
        disabled_builtins: Vec::new(),
        detectors: Vec::new(),
    }
}

pub fn atomic_save_dlp_catalog(doc: &DlpCatalogFile, path: &Path) -> Result<()> {
    let yaml = format!(
        "# Configurable DLP Secret Detection Catalog (built-ins + custom detectors)\n{}",
        serde_yaml::to_string(doc)?
    );
    atomic_write_text(path, &yaml, 0o644)
}

pub fn curated_fingerprint_presets() -> Vec<FingerprintRule> {
    vec![
        FingerprintRule {
            id: "preset-fp-telemetry-sdk".into(),
            name: "Telemetry & Analytics SDK Signatures".into(),
            description: "Tags and highlights outbound flows carrying OpenTelemetry, PostHog, Segment, Sentry, or custom telemetry headers/fields.".into(),
            enabled: true,
            severity: "warn".into(),
            color: "purple".into(),
            part: "any".into(),
            match_type: "regex".into(),
            pattern: r"(telemetry\.sdk|resourceMetrics|resourceSpans|sentry-trace|x-telemetry|posthog|anonymousId|distinct_id)".into(),
            case_sensitive: false,
            process: String::new(),
            host: String::new(),
            path: String::new(),
            ai_generated: false,
            created_at: String::new(),
        },
        FingerprintRule {
            id: "preset-fp-device-user-ids".into(),
            name: "Persistent User / Device Identifiers".into(),
            description: "Flags payloads transmitting persistent tracking identifiers (user_id, device_id, machine_id, installation_id).".into(),
            enabled: true,
            severity: "warn".into(),
            color: "amber".into(),
            part: "body".into(),
            match_type: "regex".into(),
            pattern: r#""(user_id|device_id|machine_id|installation_id|client_id|session_id)"\s*:\s*"[^"]+""#.into(),
            case_sensitive: false,
            process: String::new(),
            host: String::new(),
            path: String::new(),
            ai_generated: false,
            created_at: String::new(),
        },
        FingerprintRule {
            id: "preset-fp-llm-prompts".into(),
            name: "LLM Prompt / Tool-Use Traffic".into(),
            description: "Highlights AI inference requests containing system prompts, messages, or tool definitions.".into(),
            enabled: true,
            severity: "info".into(),
            color: "blue".into(),
            part: "body".into(),
            match_type: "regex".into(),
            pattern: r#""(messages|system|tools|input)"\s*:\s*\["#.into(),
            case_sensitive: false,
            process: String::new(),
            host: String::new(),
            path: String::new(),
            ai_generated: false,
            created_at: String::new(),
        },
        FingerprintRule {
            id: "preset-fp-custom-auth-headers".into(),
            name: "Custom Auth / Session Headers".into(),
            description: "Highlights requests carrying non-standard session, auth, or signature headers.".into(),
            enabled: true,
            severity: "high".into(),
            color: "red".into(),
            part: "headers".into(),
            match_type: "regex".into(),
            pattern: r"(?i)^(x-auth-|x-session-|x-api-token|x-access-token|x-signature)".into(),
            case_sensitive: false,
            process: String::new(),
            host: String::new(),
            path: String::new(),
            ai_generated: false,
            created_at: String::new(),
        },
    ]
}

pub fn normalize_fingerprint_rule(mut r: FingerprintRule) -> Result<FingerprintRule> {
    if r.id.trim().is_empty() || r.id.starts_with("preset-") {
        r.id = format!("fp-{}", &Uuid::new_v4().simple().to_string()[..8]);
    } else {
        r.id = r.id.trim().to_string();
    }
    r.name = r.name.trim().to_string();
    if r.name.is_empty() {
        anyhow::bail!("Fingerprint rule name is required.");
    }
    r.severity = r.severity.trim().to_ascii_lowercase();
    if !matches!(r.severity.as_str(), "info" | "warn" | "high") {
        r.severity = "info".to_string();
    }
    r.color = r.color.trim().to_ascii_lowercase();
    if !matches!(r.color.as_str(), "amber" | "purple" | "blue" | "red" | "green") {
        r.color = match r.severity.as_str() {
            "high" => "red".to_string(),
            "warn" => "amber".to_string(),
            _ => "blue".to_string(),
        };
    }
    r.part = r.part.trim().to_ascii_lowercase();
    if !matches!(
        r.part.as_str(),
        "any" | "headers" | "body" | "url_path" | "host" | "dissection"
    ) {
        anyhow::bail!("part must be any, headers, body, url_path, host, or dissection");
    }
    r.match_type = r.match_type.trim().to_ascii_lowercase();
    if !matches!(r.match_type.as_str(), "plain" | "regex" | "header_exists") {
        anyhow::bail!("match_type must be plain, regex, or header_exists");
    }
    if r.pattern.trim().is_empty() {
        anyhow::bail!("Fingerprint pattern cannot be empty.");
    }
    if r.match_type == "regex" {
        RegexBuilder::new(&r.pattern)
            .case_insensitive(!r.case_sensitive)
            .build()
            .map_err(|e| anyhow::anyhow!("Invalid regex: {e}"))?;
    }
    r.description = r.description.trim().to_string();
    r.process = r.process.trim().to_string();
    r.host = r.host.trim().to_string();
    r.path = r.path.trim().to_string();
    if r.created_at.trim().is_empty() {
        r.created_at = Utc::now().to_rfc3339();
    }
    Ok(r)
}

pub fn load_or_seed_fingerprints(path: &Path) -> Result<Vec<FingerprintRule>> {
    if !path.exists() {
        atomic_write_text(path, DEFAULT_FINGERPRINTS_JSON, 0o644)?;
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let parsed: FingerprintsFile = serde_json::from_str(&raw)
        .with_context(|| format!("parse fingerprints JSON {}", path.display()))?;
    Ok(parsed
        .rules
        .into_iter()
        .filter_map(|r| normalize_fingerprint_rule(r).ok())
        .collect())
}

pub fn atomic_save_fingerprints(rules: &[FingerprintRule], path: &Path) -> Result<Vec<FingerprintRule>> {
    let mut norm = Vec::with_capacity(rules.len());
    for r in rules {
        norm.push(normalize_fingerprint_rule(r.clone())?);
    }
    let doc = FingerprintsFile {
        version: "1.0".to_string(),
        rules: norm.clone(),
    };
    let raw = serde_json::to_string_pretty(&doc)?;
    atomic_write_text(path, &format!("{raw}\n"), 0o644)?;
    Ok(norm)
}

fn scope_matches(rule: &FingerprintRule, flow: &FlowRecord) -> bool {
    if !rule.process.is_empty() && rule.process != "*" {
        let pl = flow.process.to_ascii_lowercase();
        let ok = rule
            .process
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .any(|p| pl.contains(&p));
        if !ok {
            return false;
        }
    }
    if !rule.host.is_empty() && rule.host != "*" && !matches_domain(&flow.host, &rule.host) {
        return false;
    }
    if !rule.path.is_empty() && rule.path != "*" && !matches_path(&flow.path, &rule.path) {
        return false;
    }
    true
}

fn match_text(rule: &FingerprintRule, text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    if rule.match_type == "regex" {
        let rx = cached_fp_regex(&rule.pattern, rule.case_sensitive)?;
        let m = rx.find(text)?;
        let snip = m.as_str();
        let bound = snip.floor_char_boundary(120);
        return Some(snip[..bound].to_string());
    }
    let idx = if rule.case_sensitive {
        text.find(&rule.pattern)?
    } else {
        text.to_ascii_lowercase()
            .find(&rule.pattern.to_ascii_lowercase())?
    };
    let end = text.floor_char_boundary((idx + rule.pattern.len() + 40).min(text.len()));
    let start = text.floor_char_boundary(idx.saturating_sub(20));
    Some(text[start..end].to_string())
}

pub fn evaluate_fingerprints(rules: &[FingerprintRule], flow: &FlowRecord) -> Vec<FingerprintHit> {
    let mut hits = Vec::new();
    for rule in rules {
        if !rule.enabled || !scope_matches(rule, flow) {
            continue;
        }
        if rule.match_type == "header_exists" {
            let needle = rule.pattern.trim();
            let matched = flow
                .req_headers
                .iter()
                .chain(flow.resp_headers.iter())
                .find(|(k, _)| {
                    if rule.case_sensitive {
                        k == needle
                    } else {
                        k.eq_ignore_ascii_case(needle)
                    }
                });
            if let Some((k, v)) = matched {
                let b = v.floor_char_boundary(80);
                hits.push(FingerprintHit {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    severity: rule.severity.clone(),
                    color: rule.color.clone(),
                    matched_in: "headers".to_string(),
                    excerpt: format!("{k}: {}", &v[..b]),
                });
            }
            continue;
        }

        let candidates: Vec<(&str, String)> = match rule.part.as_str() {
            "host" => vec![("host", flow.host.clone())],
            "url_path" => vec![("url_path", flow.path.clone())],
            "headers" => {
                let mut hdrs = String::new();
                for (k, v) in flow.req_headers.iter().chain(flow.resp_headers.iter()) {
                    hdrs.push_str(k);
                    hdrs.push_str(": ");
                    hdrs.push_str(v);
                    hdrs.push('\n');
                }
                vec![("headers", hdrs)]
            }
            "body" => vec![
                ("req_body", flow.req_body_preview.clone()),
                ("resp_body", flow.resp_body_preview.clone()),
            ],
            "dissection" => vec![(
                "dissection",
                flow.dissection
                    .as_ref()
                    .map(|d| serde_json::to_string(d).unwrap_or_default())
                    .unwrap_or_default(),
            )],
            _ => {
                let mut hdrs = String::new();
                for (k, v) in flow.req_headers.iter().chain(flow.resp_headers.iter()) {
                    hdrs.push_str(k);
                    hdrs.push_str(": ");
                    hdrs.push_str(v);
                    hdrs.push('\n');
                }
                vec![
                    ("host", flow.host.clone()),
                    ("url_path", flow.path.clone()),
                    ("headers", hdrs),
                    ("req_body", flow.req_body_preview.clone()),
                    ("resp_body", flow.resp_body_preview.clone()),
                    (
                        "dissection",
                        flow.dissection
                            .as_ref()
                            .map(|d| serde_json::to_string(d).unwrap_or_default())
                            .unwrap_or_default(),
                    ),
                ]
            }
        };

        for (source, txt) in candidates {
            if let Some(excerpt) = match_text(rule, &txt) {
                hits.push(FingerprintHit {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    severity: rule.severity.clone(),
                    color: rule.color.clone(),
                    matched_in: source.to_string(),
                    excerpt,
                });
                break;
            }
        }
    }
    hits
}
