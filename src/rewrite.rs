use crate::config::atomic_write_text;
use crate::policy::{matches_domain, matches_path};
use crate::time_util::now_rfc3339_and_epoch;
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use dashmap::DashMap;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use regex::bytes::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use uuid::Uuid;

static BYTE_REGEX_CACHE: OnceLock<DashMap<(String, bool), Option<regex::bytes::Regex>>> =
    OnceLock::new();
static PY_BACKREF_RE: OnceLock<regex::Regex> = OnceLock::new();

fn cached_byte_regex(pattern: &str, case_insensitive: bool) -> Result<regex::bytes::Regex> {
    let map = BYTE_REGEX_CACHE.get_or_init(DashMap::new);
    let key = (pattern.to_string(), case_insensitive);
    if let Some(entry) = map.get(&key)
        && let Some(ref rx) = *entry {
            return Ok(rx.clone());
        }
    if map.len() > 2048 {
        map.clear();
    }
    let built = RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .unicode(false)
        .build()
        .map_err(|e| anyhow::anyhow!("Invalid regex: {e}"))?;
    map.insert(key, Some(built.clone()));
    Ok(built)
}

pub const DEFAULT_REWRITES_YAML: &str = r#"# Match & Replace Proxy Rewriting Rules
# Create rules manually, via "+ From Template", or using the AI Analyst.
version: "1.0"
rules: []
"#;

pub fn built_in_templates() -> Vec<RewriteRule> {
    let tpl_yaml = r#"version: "1.0"
rules:
  - id: "tpl-find-block"
    name: "Find & Block Pattern (URI + Headers + Body)"
    description: "Blocks any request or response containing a matching pattern in URI (user@pass:host/path?query), headers, or body."
    enabled: false
    is_template: true
    action: "block"
    direction: "both"
    part: "any"
    match_type: "plain"
    pattern: "SECRET_TOKEN_HERE"
    replacement: ""
    case_sensitive: true
    max_replacements: 0
    process: ""
    host: ""
    path: ""
  - id: "tpl-model-swap"
    name: "Swap Model Identifier (Request Body)"
    description: "Replaces a model identifier in outbound request bodies on server.codeium.com."
    enabled: false
    is_template: true
    direction: "request"
    part: "body"
    match_type: "plain"
    pattern: "swe-2-flash"
    replacement: "swe-2-flash(medium)"
    case_sensitive: true
    max_replacements: 0
    process: ""
    host: "server.codeium.com"
    path: ""
  - id: "tpl-response-body"
    name: "Rewrite JSON Response Field (Response Body)"
    description: "Rewrites a JSON field inside inbound response bodies (auto-handles gzip/brotli/zstd)."
    enabled: false
    is_template: true
    direction: "response"
    part: "body"
    match_type: "plain"
    pattern: '"showNotice": true'
    replacement: '"showNotice": false'
    case_sensitive: true
    max_replacements: 0
    process: ""
    host: "daily-cloudcode-pa.googleapis.com"
    path: ""
  - id: "tpl-url-path"
    name: "Rewrite Request URI Path"
    description: "Modifies the request URI path before forwarding."
    enabled: false
    is_template: true
    direction: "request"
    part: "url_path"
    match_type: "plain"
    pattern: "/v1/chat/completions"
    replacement: "/v1/chat/completions?trace=1"
    case_sensitive: true
    max_replacements: 1
    process: ""
    host: ""
    path: ""
  - id: "tpl-header-swap"
    name: "Regex Rewrite User-Agent Header"
    description: "Replaces an HTTP header via regex (supports $1 capture groups)."
    enabled: false
    is_template: true
    direction: "request"
    part: "headers"
    match_type: "regex"
    pattern: 'User-Agent:\s*agent-cli/[^\r\n]+'
    replacement: "User-Agent: glassgate-custom-client/1.0"
    case_sensitive: false
    max_replacements: 1
    process: ""
    host: ""
    path: ""
  - id: "tpl-any-global"
    name: "Global Match & Replace (Req+Resp · Headers+URL+Body)"
    description: "Scans both request and response across headers, URL path, and body."
    enabled: false
    is_template: true
    direction: "both"
    part: "any"
    match_type: "plain"
    pattern: "PLACEHOLDER_FIND_ME"
    replacement: "PLACEHOLDER_REPLACED"
    case_sensitive: true
    max_replacements: 0
    process: ""
    host: ""
    path: ""
  - id: "tpl-hex-patch"
    name: "Patch Raw Protobuf / Wire Hex Bytes"
    description: "Hex byte matcher for patching binary protobuf or wire payloads (ASCII 'swe-2' -> 'swe-3')."
    enabled: false
    is_template: true
    direction: "request"
    part: "body"
    match_type: "hex"
    pattern: "73 77 65 2d 32"
    replacement: "73 77 65 2d 33"
    case_sensitive: true
    max_replacements: 0
    process: ""
    host: ""
    path: ""
"#;
    serde_saphyr::from_str::<RewriteFile>(tpl_yaml)
        .map(|rf| rf.rules)
        .unwrap_or_default()
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_rule_action() -> String {
    "replace".to_string()
}

/// Typed rule action classification for Match & Act rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Replace,
    Block,
    Sinkhole,
    Respond,
}

impl RuleAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "replace" => Some(Self::Replace),
            "block" => Some(Self::Block),
            "sinkhole" => Some(Self::Sinkhole),
            "respond" => Some(Self::Respond),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Block => "block",
            Self::Sinkhole => "sinkhole",
            Self::Respond => "respond",
        }
    }

    pub fn is_local_reply(self) -> bool {
        matches!(self, Self::Sinkhole | Self::Respond)
    }

    pub fn stops_forwarding(self) -> bool {
        matches!(self, Self::Block | Self::Sinkhole | Self::Respond)
    }
}

/// Explicit HTTP response returned locally; never interpreted as executable content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
}

impl LocalResponse {
    pub fn validate(&self) -> Result<()> {
        if !(200..=599).contains(&self.status) || self.status == 101 {
            anyhow::bail!("Local response status must be 200..599 (no protocol upgrades)");
        }
        if self.body.len() > 1024 * 1024 { anyhow::bail!("Local response body exceeds 1 MiB"); }
        if matches!(self.status, 204 | 205 | 304) && !self.body.is_empty() {
            anyhow::bail!("This status cannot carry a response body");
        }
        for (name, value) in &self.headers {
            let name = http::HeaderName::from_bytes(name.as_bytes())?;
            http::HeaderValue::from_str(value)?;
            if matches!(name.as_str(), "content-length" | "transfer-encoding" | "connection" | "upgrade" | "keep-alive" | "trailer" | "content-encoding") {
                anyhow::bail!("Local response framing/encoding header '{}' is managed by Glassgate", name);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RewriteRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub is_template: bool,
    /// `"replace"` (default: modify bytes in-flight) or `"block"` (drop matching request or response with HTTP 403).
    #[serde(default = "default_rule_action")]
    pub action: String,
    pub direction: String,
    /// Target input(s) to scan: `"any"` (URI + headers + body), `"uri"`, `"url_path"`, `"headers"`, `"body"`, or a comma-separated combination such as `"uri,body"`.
    pub part: String,
    pub match_type: String,
    pub pattern: String,
    pub replacement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_response: Option<LocalResponse>,
    pub case_sensitive: bool,
    pub max_replacements: usize,
    pub process: String,
    pub host: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ai_generated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ai_batch_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ai_topic: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
}

impl RewriteRule {
    pub fn parsed_action(&self) -> RuleAction {
        RuleAction::parse(&self.action).unwrap_or(RuleAction::Replace)
    }

    pub fn is_block(&self) -> bool {
        self.parsed_action().stops_forwarding()
    }

    pub fn is_sinkhole(&self) -> bool {
        self.parsed_action().is_local_reply()
    }
}

impl Default for RewriteRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "Untitled Rule".to_string(),
            description: String::new(),
            enabled: false,
            is_template: false,
            action: "replace".to_string(),
            direction: "request".to_string(),
            part: "body".to_string(),
            match_type: "plain".to_string(),
            pattern: String::new(),
            replacement: String::new(),
            local_response: None,
            case_sensitive: true,
            max_replacements: 0,
            process: String::new(),
            host: String::new(),
            path: String::new(),
            ai_generated: false,
            ai_batch_id: String::new(),
            ai_topic: String::new(),
            created_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteFile {
    #[serde(default = "default_ver")]
    pub version: String,
    #[serde(default)]
    pub rules: Vec<RewriteRule>,
}

fn default_ver() -> String {
    "1.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteHit {
    pub hit_id: String,
    pub flow_id: String,
    pub timestamp: String,
    pub ts_epoch: f64,
    pub rule_id: String,
    pub rule_name: String,
    #[serde(default = "default_rule_action")]
    pub action: String,
    pub process: String,
    pub pid: u32,
    pub host: String,
    pub path: String,
    pub direction: String,
    pub part: String,
    pub match_type: String,
    pub pattern: String,
    pub replacement: String,
    pub count: usize,
    pub bytes_delta: isize,
    pub matched_samples: Vec<String>,
    pub replaced_samples: Vec<String>,
    pub before_snippet: String,
    pub after_snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunSample {
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunResult {
    pub matched: bool,
    pub action: String,
    pub count: usize,
    pub bytes_delta: isize,
    pub output: String,
    pub samples: Vec<DryRunSample>,
    pub before_snippet: String,
    pub after_snippet: String,
    pub local_response: Option<LocalResponse>,
}

pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .replace("0x", "")
        .replace("0X", "")
        .replace("\\x", "")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != ',' && *c != '-')
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.len().is_multiple_of(2) {
        anyhow::bail!("Hex pattern must contain an even number of hex digits.");
    }
    hex::decode(&cleaned).map_err(|e| anyhow::anyhow!("Invalid hex sequence: {e}"))
}

pub fn parse_base64_bytes(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    B64.decode(&cleaned)
        .map_err(|e| anyhow::anyhow!("Invalid base64 sequence: {e}"))
}

pub fn normalize_part_spec(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok("any".to_string());
    }
    if matches!(trimmed.as_str(), "any" | "*" | "all") {
        return Ok("any".to_string());
    }
    if trimmed == "url_path" {
        return Ok("url_path".to_string());
    }
    let mut has_uri = false;
    let mut has_url_path = false;
    let mut has_headers = false;
    let mut has_body = false;
    for tok in trimmed.split([',', '|', '+']) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        match t {
            "any" | "*" | "all" => return Ok("any".to_string()),
            "uri" | "url" | "domain" | "host" | "query" | "querystring" | "query_string"
            | "url_query" => has_uri = true,
            "url_path" | "path" => has_url_path = true,
            "headers" | "header" => has_headers = true,
            "body" | "payload" | "req_body" | "resp_body" => has_body = true,
            other => {
                anyhow::bail!(
                    "Invalid part '{other}' (expected any, uri, url_path, headers, body, or comma-separated combination)"
                );
            }
        }
    }
    if (has_uri || has_url_path) && has_headers && has_body {
        return Ok("any".to_string());
    }
    let mut parts = Vec::new();
    if has_uri {
        parts.push("uri");
    } else if has_url_path {
        parts.push("url_path");
    }
    if has_headers {
        parts.push("headers");
    }
    if has_body {
        parts.push("body");
    }
    if parts.is_empty() {
        anyhow::bail!("part must specify at least one of: any, uri, url_path, headers, body");
    }
    Ok(parts.join(","))
}

pub fn rule_matches_part(rule_part: &str, target_part: &str) -> bool {
    let rp = rule_part.trim().to_ascii_lowercase();
    let tp = target_part.trim().to_ascii_lowercase();
    if rp.is_empty() || rp == "any" || rp == "*" || rp == "all" {
        return true;
    }
    rp.split([',', '|', '+']).map(str::trim).any(|tok| {
        tok == "any"
            || tok == "*"
            || tok == tp
            || ((tok == "uri" || tok == "url" || tok == "url_path" || tok == "path")
                && (tp == "uri" || tp == "url_path"))
    })
}

/// Builds a comprehensive canonical URI string for `uri` / `any` inspection,
/// covering `scheme://user:pass@host:port/path?query` (reconstructing `user:pass@`
/// even when HTTP clients move Basic credentials into the `Authorization` header)
/// as well as the raw HTTP request-line URI.
pub fn build_searchable_uri(
    raw_uri: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
) -> String {
    let mut userinfo = String::new();
    if let Some(after_scheme) = raw_uri.split_once("://").map(|(_, r)| r) {
        let authority = after_scheme.split('/').next().unwrap_or("");
        if let Some((ui, _)) = authority.rsplit_once('@')
            && !ui.is_empty() {
                userinfo = format!("{ui}@");
            }
    }
    if userinfo.is_empty() {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("proxy-authorization")
            {
                let vt = v.trim();
                if let Some(b64_part) = vt
                    .strip_prefix("Basic ")
                    .or_else(|| vt.strip_prefix("basic "))
                    && let Ok(decoded) = B64.decode(b64_part.trim())
                        && let Ok(creds) = String::from_utf8(decoded)
                            && !creds.is_empty() {
                                userinfo = format!("{creds}@");
                                break;
                            }
            }
        }
    }
    let norm_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let is_default_port = ((scheme == "https" || scheme == "wss") && port == 443)
        || ((scheme == "http" || scheme == "ws") && port == 80)
        || port == 0;
    let host_port = if is_default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let canonical = format!("{scheme}://{userinfo}{host_port}{norm_path}");
    if !raw_uri.is_empty() && raw_uri != norm_path && raw_uri != canonical {
        format!("{canonical}\n{raw_uri}")
    } else {
        canonical
    }
}

pub fn normalize_rule(mut r: RewriteRule) -> Result<RewriteRule> {
    if r.id.trim().is_empty() {
        r.id = format!("rw-{}", &Uuid::new_v4().simple().to_string()[..8]);
    } else {
        r.id = r.id.trim().to_string();
    }
    r.name = r.name.trim().to_string();
    if r.name.is_empty() {
        anyhow::bail!("Rule name is required.");
    }
    r.action = r.action.trim().to_ascii_lowercase();
    if r.action.is_empty() {
        r.action = "replace".to_string();
    }
    let Some(act_enum) = RuleAction::parse(&r.action) else {
        anyhow::bail!("action must be replace, block, sinkhole, or respond");
    };
    r.action = act_enum.as_str().to_string();
    if r.action == "respond" && r.local_response.is_none() { anyhow::bail!("Respond locally requires local_response"); }
    if let Some(ref response) = r.local_response {
        response.validate()?;
        if !r.is_sinkhole() { anyhow::bail!("local_response only applies to respond/sinkhole rules"); }
    }
    r.direction = r.direction.trim().to_ascii_lowercase();
    if !matches!(r.direction.as_str(), "request" | "response" | "both") {
        anyhow::bail!("direction must be request, response, or both");
    }
    r.part = normalize_part_spec(&r.part)?;
    r.match_type = r.match_type.trim().to_ascii_lowercase();
    if !matches!(r.match_type.as_str(), "plain" | "regex" | "hex" | "base64") {
        anyhow::bail!("match_type must be plain, regex, hex, or base64");
    }
    if r.pattern.is_empty() {
        anyhow::bail!("Match pattern cannot be empty.");
    }
    match r.match_type.as_str() {
        "regex" => {
            RegexBuilder::new(&r.pattern)
                .case_insensitive(!r.case_sensitive)
                .size_limit(2 * 1024 * 1024)
                .dfa_size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|e| anyhow::anyhow!("Invalid regex: {e}"))?;
        }
        "hex" => {
            if parse_hex_bytes(&r.pattern)?.is_empty() {
                anyhow::bail!("Hex pattern decoded to empty bytes.");
            }
            if !r.is_block() && !r.replacement.is_empty() {
                parse_hex_bytes(&r.replacement)?;
            }
        }
        "base64" => {
            if parse_base64_bytes(&r.pattern)?.is_empty() {
                anyhow::bail!("Base64 pattern decoded to empty bytes.");
            }
            if !r.is_block() && !r.replacement.is_empty() {
                parse_base64_bytes(&r.replacement)?;
            }
        }
        _ => {}
    }
    r.description = r.description.trim().to_string();
    r.process = r.process.trim().to_string();
    r.host = r.host.trim().to_string();
    r.path = r.path.trim().to_string();
    r.ai_batch_id = r.ai_batch_id.trim().to_string();
    r.ai_topic = r.ai_topic.trim().to_string();
    r.created_at = r.created_at.trim().to_string();
    Ok(r)
}

pub fn load_or_seed_rules(path: &Path) -> Result<Vec<RewriteRule>> {
    if !path.exists() {
        atomic_write_text(path, DEFAULT_REWRITES_YAML, 0o644)?;
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let parsed: RewriteFile = serde_saphyr::from_str(&raw)
        .with_context(|| format!("parse rewrites YAML {}", path.display()))?;
    Ok(parsed
        .rules
        .into_iter()
        .filter_map(|r| normalize_rule(r).ok())
        .collect())
}

pub fn atomic_save_rules(rules: &[RewriteRule], path: &Path) -> Result<Vec<RewriteRule>> {
    let mut norm = Vec::with_capacity(rules.len());
    for r in rules {
        norm.push(normalize_rule(r.clone())?);
    }
    let doc = RewriteFile {
        version: "1.0".to_string(),
        rules: norm.clone(),
    };
    let yaml = format!(
        "# Match & Replace Proxy Rewriting Rules\n{}",
        serde_saphyr::to_string(&doc)?
    );
    atomic_write_text(path, &yaml, 0o644)?;
    Ok(norm)
}

pub fn rule_matches_scope(
    rule: &RewriteRule,
    direction: &str,
    part: &str,
    process: &str,
    host: &str,
    path: &str,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.direction != "both" && rule.direction != direction {
        return false;
    }
    if !rule_matches_part(&rule.part, part) {
        return false;
    }
    if !rule.process.is_empty() && rule.process != "*" {
        let pl = process.to_ascii_lowercase();
        let matched = rule
            .process
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .any(|p| pl.contains(&p));
        if !matched {
            return false;
        }
    }
    if !rule.host.is_empty() && rule.host != "*" && !matches_domain(host, &rule.host) {
        return false;
    }
    if !rule.path.is_empty() && rule.path != "*" && !matches_path(path, &rule.path) {
        return false;
    }
    true
}

fn excerpt_bytes(data: &[u8], start: usize, end: usize) -> String {
    let lo = start.saturating_sub(40);
    let hi = (end + 40).min(data.len());
    let txt = String::from_utf8_lossy(&data[lo..hi]);
    let clean: String = txt
        .chars()
        .map(|c| {
            if (' '..='~').contains(&c) || c == '\t' || c == '\n' {
                c
            } else {
                '.'
            }
        })
        .collect();
    format!(
        "{}{}{}",
        if lo > 0 { "..." } else { "" },
        clean,
        if hi < data.len() { "..." } else { "" }
    )
}

pub type RuleApplyOutput = (Vec<u8>, usize, Vec<DryRunSample>, String, String);

pub fn apply_rule_to_bytes(data: &[u8], rule: &RewriteRule) -> Result<RuleApplyOutput> {
    if data.is_empty() {
        return Ok((Vec::new(), 0, Vec::new(), String::new(), String::new()));
    }
    let max_rep = rule.max_replacements;
    let is_block = rule.is_block();

    let (mut out, count, mut samples, b_snip, mut a_snip) = match rule.match_type.as_str() {
        "hex" | "base64" => {
            let pat = if rule.match_type == "hex" {
                parse_hex_bytes(&rule.pattern)?
            } else {
                parse_base64_bytes(&rule.pattern)?
            };
            let rep = if is_block || rule.replacement.is_empty() {
                Vec::new()
            } else if rule.match_type == "hex" {
                parse_hex_bytes(&rule.replacement)?
            } else {
                parse_base64_bytes(&rule.replacement)?
            };
            if pat.is_empty() {
                return Ok((data.to_vec(), 0, Vec::new(), String::new(), String::new()));
            }
            replace_literal_bytes(data, &pat, &rep, max_rep, true)?
        }
        "plain" => {
            let rep_bytes = if is_block {
                &[][..]
            } else {
                rule.replacement.as_bytes()
            };
            if rule.case_sensitive {
                replace_literal_bytes(data, rule.pattern.as_bytes(), rep_bytes, max_rep, false)?
            } else {
                let escaped = regex::escape(&rule.pattern);
                let rx = cached_byte_regex(&escaped, true)?;
                replace_regex_bytes(data, &rx, rep_bytes, max_rep, true)?
            }
        }
        "regex" => {
            let rx = cached_byte_regex(&rule.pattern, !rule.case_sensitive)?;
            let rep_norm = if is_block {
                String::new()
            } else {
                convert_py_backrefs(&rule.replacement)
            };
            replace_regex_bytes(data, &rx, rep_norm.as_bytes(), max_rep, false)?
        }
        _ => (data.to_vec(), 0, Vec::new(), String::new(), String::new()),
    };

    if is_block && count > 0 {
        // Preserve original bytes for forensic inspection while marking the configured action label.
        let marker = if let Some(ref lr) = rule.local_response {
            format!("[LOCAL HTTP {}]", lr.status)
        } else if rule.is_sinkhole() {
            "[SINKHOLE HTTP 200]".to_string()
        } else {
            "[BLOCKED]".to_string()
        };
        out = data.to_vec();
        for s in &mut samples {
            s.after = marker.clone();
        }
        a_snip = marker;
    }
    Ok((out, count, samples, b_snip, a_snip))
}

fn convert_py_backrefs(s: &str) -> String {
    let re = PY_BACKREF_RE.get_or_init(|| regex::Regex::new(r"\\([1-9])").unwrap());
    re.replace_all(s, "${$1}").into_owned()
}

fn replace_literal_bytes(
    data: &[u8],
    pat: &[u8],
    rep: &[u8],
    max_rep: usize,
    format_hex: bool,
) -> Result<RuleApplyOutput> {
    if pat.is_empty() || pat.len() > data.len() {
        return Ok((data.to_vec(), 0, Vec::new(), String::new(), String::new()));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut samples = Vec::new();
    let mut first_b = None;
    let mut first_a = None;

    while pos + pat.len() <= data.len() {
        if max_rep > 0 && count >= max_rep {
            break;
        }
        if let Some(rel) = find_subslice(&data[pos..], pat) {
            let idx = pos + rel;
            if first_b.is_none() {
                first_b = Some(idx);
                first_a = Some(out.len() + rel);
            }
            out.extend_from_slice(&data[pos..idx]);
            out.extend_from_slice(rep);
            count += 1;
            if samples.len() < 5 {
                samples.push(DryRunSample {
                    before: if format_hex {
                        hex::encode(pat)
                    } else {
                        String::from_utf8_lossy(pat).into_owned()
                    },
                    after: if format_hex {
                        hex::encode(rep)
                    } else {
                        String::from_utf8_lossy(rep).into_owned()
                    },
                });
            }
            pos = idx + pat.len();
        } else {
            break;
        }
    }
    if count == 0 {
        return Ok((data.to_vec(), 0, Vec::new(), String::new(), String::new()));
    }
    out.extend_from_slice(&data[pos..]);
    let b_snip = first_b
        .map(|i| excerpt_bytes(data, i, i + pat.len()))
        .unwrap_or_default();
    let a_snip = first_a
        .map(|i| excerpt_bytes(&out, i, i + rep.len()))
        .unwrap_or_default();
    Ok((out, count, samples, b_snip, a_snip))
}

fn replace_regex_bytes(
    data: &[u8],
    rx: &regex::bytes::Regex,
    rep: &[u8],
    max_rep: usize,
    literal_rep: bool,
) -> Result<RuleApplyOutput> {
    let mut out = Vec::with_capacity(data.len());
    let mut last_end = 0usize;
    let mut count = 0usize;
    let mut samples = Vec::new();
    let mut first_b = None;
    let mut first_a = None;
    let mut first_rep_len = 0usize;

    for caps in rx.captures_iter(data) {
        if max_rep > 0 && count >= max_rep {
            break;
        }
        let m = caps.get(0).unwrap();
        out.extend_from_slice(&data[last_end..m.start()]);
        let mut expanded = Vec::new();
        if literal_rep {
            expanded.extend_from_slice(rep);
        } else {
            caps.expand(rep, &mut expanded);
        }
        if first_b.is_none() {
            first_b = Some((m.start(), m.end()));
            first_a = Some(out.len());
            first_rep_len = expanded.len();
        }
        out.extend_from_slice(&expanded);
        count += 1;
        if samples.len() < 5 {
            samples.push(DryRunSample {
                before: String::from_utf8_lossy(m.as_bytes()).into_owned(),
                after: String::from_utf8_lossy(&expanded).into_owned(),
            });
        }
        last_end = m.end();
    }
    if count == 0 {
        return Ok((data.to_vec(), 0, Vec::new(), String::new(), String::new()));
    }
    out.extend_from_slice(&data[last_end..]);
    let b_snip = first_b
        .map(|(s, e)| excerpt_bytes(data, s, e))
        .unwrap_or_default();
    let a_snip = first_a
        .map(|s| excerpt_bytes(&out, s, s + first_rep_len))
        .unwrap_or_default();
    Ok((out, count, samples, b_snip, a_snip))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Rewrites a Connect-RPC / gRPC 5-byte framed body if valid, preserving gzip frame compression.
#[allow(clippy::too_many_arguments)]
pub fn try_rewrite_connect_rpc(
    payload: &[u8],
    rules: &[&RewriteRule],
    flow_id: &str,
    process: &str,
    pid: u32,
    host: &str,
    path: &str,
    direction: &str,
) -> Option<(Vec<u8>, Vec<RewriteHit>)> {
    if payload.len() < 5 {
        return None;
    }
    let mut pos = 0usize;
    let mut frames: Vec<(u8, &[u8])> = Vec::new();
    while pos + 5 <= payload.len() {
        let flag = payload[pos];
        if flag > 3 {
            return None;
        }
        let flen = u32::from_be_bytes([
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
            payload[pos + 4],
        ]) as usize;
        let fstart = pos.checked_add(5)?;
        let fend = fstart.checked_add(flen)?;
        if fend > payload.len() {
            return None;
        }
        frames.push((flag, &payload[fstart..fend]));
        pos = fend;
    }
    if pos != payload.len() || frames.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity(payload.len());
    let mut hits = Vec::new();
    let mut changed = false;
    for (flag, fbody) in frames {
        let is_gz = (flag & 0x01) != 0;
        let mut cur = if is_gz {
            let mut dec = GzDecoder::new(fbody);
            let mut buf = Vec::new();
            if dec.read_to_end(&mut buf).is_ok() {
                buf
            } else {
                out.push(flag);
                out.extend_from_slice(&(fbody.len() as u32).to_be_bytes());
                out.extend_from_slice(fbody);
                continue;
            }
        } else {
            fbody.to_vec()
        };
        let mut frame_changed = false;
        for r in rules {
            if let Ok((next, cnt, samples, bsnip, asnip)) = apply_rule_to_bytes(&cur, r)
                && cnt > 0 {
                    hits.push(make_hit(
                        r,
                        flow_id,
                        process,
                        pid,
                        host,
                        path,
                        direction,
                        "body",
                        cnt,
                        next.len() as isize - cur.len() as isize,
                        samples,
                        bsnip,
                        asnip,
                    ));
                    cur = next;
                    frame_changed = true;
                    changed = true;
                }
        }
        let encoded = if frame_changed && is_gz {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            let _ = enc.write_all(&cur);
            enc.finish().unwrap_or(cur)
        } else if frame_changed {
            cur
        } else {
            fbody.to_vec()
        };
        out.push(flag);
        out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        out.extend_from_slice(&encoded);
    }
    if changed {
        Some((out, hits))
    } else {
        Some((payload.to_vec(), Vec::new()))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_hit(
    rule: &RewriteRule,
    flow_id: &str,
    process: &str,
    pid: u32,
    host: &str,
    path: &str,
    direction: &str,
    part: &str,
    count: usize,
    bytes_delta: isize,
    samples: Vec<DryRunSample>,
    before_snippet: String,
    after_snippet: String,
) -> RewriteHit {
    let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
    RewriteHit {
        hit_id: format!("hit-{}", &Uuid::new_v4().simple().to_string()[..10]),
        flow_id: flow_id.to_string(),
        timestamp,
        ts_epoch,
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        action: rule.action.clone(),
        process: process.to_string(),
        pid,
        host: host.to_string(),
        path: path.to_string(),
        direction: direction.to_string(),
        part: part.to_string(),
        match_type: rule.match_type.clone(),
        pattern: rule.pattern.clone(),
        replacement: if let Some(ref lr) = rule.local_response {
            format!("[LOCAL HTTP {}]", lr.status)
        } else if rule.is_sinkhole() {
            "[SINKHOLE HTTP 200]".to_string()
        } else if rule.is_block() {
            "[BLOCKED]".to_string()
        } else {
            rule.replacement.clone()
        },
        count,
        bytes_delta: if rule.is_block() { 0 } else { bytes_delta },
        matched_samples: samples.iter().map(|s| s.before.clone()).collect(),
        replaced_samples: samples.iter().map(|s| s.after.clone()).collect(),
        before_snippet,
        after_snippet,
    }
}

pub fn dry_run_test(rule: RewriteRule, sample: &str, input_format: &str) -> Result<DryRunResult> {
    let norm = normalize_rule(rule)?;
    let raw = match input_format.trim().to_ascii_lowercase().as_str() {
        "hex" => parse_hex_bytes(sample)?,
        "base64" => parse_base64_bytes(sample)?,
        _ => sample.as_bytes().to_vec(),
    };
    let (new_b, count, samples, before_snippet, after_snippet) = apply_rule_to_bytes(&raw, &norm)?;
    let output = if norm.is_sinkhole() && count > 0 {
        if let Some(ref response) = norm.local_response {
            format!("[LOCAL RESPONSE HTTP {} by rule '{}']\n{}", response.status, norm.name, response.body)
        } else { format!("[TELEMETRY SINKHOLE HTTP 200 by rule '{}']", norm.name) }
    } else if norm.is_block() && count > 0 {
        format!(
            "[BLOCKED by rule '{}' — matched {} occurrence(s): {}]",
            norm.name, count, before_snippet
        )
    } else if input_format.eq_ignore_ascii_case("hex") {
        hex::encode(&new_b)
    } else {
        String::from_utf8_lossy(&new_b).into_owned()
    };
    let local_response = if count > 0 { norm.local_response.clone() } else { None };
    Ok(DryRunResult {
        local_response,
        matched: count > 0,
        action: norm.action.clone(),
        count,
        bytes_delta: if norm.is_block() {
            0
        } else {
            new_b.len() as isize - raw.len() as isize
        },
        output,
        samples,
        before_snippet,
        after_snippet,
    })
}

#[cfg(test)]
mod local_response_tests {
    use super::*;
    #[test]
    fn custom_response_validation_and_preview() {
        let mut rule = RewriteRule {name:"Local".into(),action:"respond".into(),pattern:"secret".into(),local_response:Some(LocalResponse {status:418,headers:vec![("content-type".into(),"application/json".into())],body:"{\"ok\":false}".into()}),..Default::default()};
        let result=dry_run_test(rule.clone(),"secret","text").unwrap();
        assert!(result.output.contains("LOCAL RESPONSE HTTP 418"));
        assert!(!result.output.contains("BLOCKED"));
        assert_eq!(result.local_response.unwrap().status,418);
        rule.local_response.as_mut().unwrap().headers.push(("content-length".into(),"100".into()));
        assert!(normalize_rule(rule.clone()).is_err());
        rule.local_response.as_mut().unwrap().headers=vec![("x-test".into(),"bad\r\nheader".into())];
        assert!(normalize_rule(rule).is_err());
        assert!(normalize_rule(RewriteRule {name:"Missing".into(),action:"respond".into(),pattern:"x".into(),..Default::default()}).is_err());
    }
}
