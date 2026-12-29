use crate::config::atomic_write_text;
use crate::time_util::now_compact_utc;
use anyhow::{Context, Result};
use dashmap::DashMap;
use regex::Regex;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::OnceLock;

#[derive(RustEmbed)]
#[folder = "templates/egress"]
struct EmbeddedEgressTemplates;

#[derive(RustEmbed)]
#[folder = "plugins/templates/egress"]
struct EmbeddedOptionalEgressTemplates;

static PATH_REGEX_CACHE: OnceLock<DashMap<String, Option<Regex>>> = OnceLock::new();

fn cached_path_regex(pattern: &str) -> Option<Regex> {
    let map = PATH_REGEX_CACHE.get_or_init(DashMap::new);
    if let Some(entry) = map.get(pattern) {
        return entry.clone();
    }
    if map.len() > 2048 {
        let drop_keys: Vec<String> = map.iter().take(128).map(|e| e.key().clone()).collect();
        for k in drop_keys {
            map.remove(&k);
        }
    }
    let compiled = regex::RegexBuilder::new(pattern)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .ok();
    map.insert(pattern.to_string(), compiled.clone());
    compiled
}

pub const DEFAULT_POLICY_YAML: &str = r#"# Declarative Egress Policy
# Fail-closed per matched process/service; unlisted processes follow default_action.
version: "1.0"
enabled: true
mode: "enforce"         # "enforce" (block violations) or "audit" (log only)
default_action: "allow" # "allow" or "block" for unlisted processes

mitigations:
  block_direct_ip: true
  enforce_sni_host_match: true

services:
  - name: "antigravity"
    enabled: true
    description: "Antigravity CLI (agy) fail-closed egress whitelist (blocks Clearcut telemetry)"
    match:
      processes:
        - "agy"
    allowed_domains:
      - "accounts.google.com"
      - "oauth2.googleapis.com"
      - "www.googleapis.com"
      - "daily-cloudcode-pa.googleapis.com"
      - "aicode.googleapis.com"
      - "generativelanguage.googleapis.com"
      - "github.com"
      - "api.github.com"
      - "raw.githubusercontent.com"
      - "gist.github.com"

  - name: "devin"
    enabled: true
    description: "Devin CLI egress policy (allows inference, blocks Sentry/Unleash & in-band analytics)"
    match:
      processes:
        - "devin"
    allowed_domains:
      - "server.codeium.com"
      - "github.com"
      - "api.github.com"
      - "raw.githubusercontent.com"
      - "gist.github.com"
    blocked_domains:
      - "unleash.codeium.com"
      - "*.ingest.sentry.io"
      - "*.ingest.us.sentry.io"
      - "api.devin.ai"
      - "static.devin.ai"
    blocked_paths:
      - ".*/exa\\.product_analytics_pb.*"
      - ".*/exa\\.telemetry.*"
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Mitigations {
    #[allow(dead_code)]
    #[serde(default, skip_serializing)]
    pub block_dns_tunneling: bool,
    pub block_direct_ip: bool,
    pub enforce_sni_host_match: bool,
}

impl Default for Mitigations {
    fn default() -> Self {
        Self {
            block_dns_tunneling: false,
            block_direct_ip: true,
            enforce_sni_host_match: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceMatch {
    pub processes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceRule {
    pub name: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(rename = "match")]
    pub matcher: ServiceMatch,
    pub allowed_domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinkhole_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinkhole_paths: Vec<String>,
}

impl Default for ServiceRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            description: String::new(),
            matcher: ServiceMatch::default(),
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            blocked_paths: Vec::new(),
            sinkhole_domains: Vec::new(),
            sinkhole_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressPolicy {
    pub version: String,
    pub enabled: bool,
    pub mode: String,
    pub default_action: String,
    pub mitigations: Mitigations,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinkhole_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinkhole_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    pub services: Vec<ServiceRule>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            version: "1.0".to_string(),
            enabled: true,
            mode: "enforce".to_string(),
            default_action: "allow".to_string(),
            mitigations: Mitigations::default(),
            blocked_domains: Vec::new(),
            blocked_paths: Vec::new(),
            sinkhole_domains: Vec::new(),
            sinkhole_paths: Vec::new(),
            allowed_domains: Vec::new(),
            services: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EvalResult {
    pub allowed: bool,
    pub verdict: String,
    pub rule_name: String,
    pub reason: String,
    pub matched_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sinkhole: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSnippets {
    pub resolved_ips: Vec<String>,
    pub yaml: String,
    pub nftables: String,
    pub iptables: String,
    pub verify_cli: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulePreview {
    pub service: String,
    pub domain: String,
    pub path_pattern: String,
    pub action: String,
    pub new_yaml: String,
    pub diff: String,
    pub changed: bool,
    pub snippets: RuleSnippets,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryFixtureService {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub blocked_paths: Vec<String>,
    #[serde(default)]
    pub sinkhole_domains: Vec<String>,
    #[serde(default)]
    pub sinkhole_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryFixture {
    pub id: String,
    pub name: String,
    #[serde(default = "default_ai_category")]
    pub category: String,
    #[serde(default = "default_rec_action")]
    pub recommended_action: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub blocked_paths: Vec<String>,
    #[serde(default)]
    pub sinkhole_domains: Vec<String>,
    #[serde(default)]
    pub sinkhole_paths: Vec<String>,
    #[serde(default)]
    pub services: Vec<TelemetryFixtureService>,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

fn default_ai_category() -> String {
    "ai_agents".to_string()
}

fn default_rec_action() -> String {
    "sinkhole_and_block".to_string()
}

pub fn sanitize_template_id(raw: &str) -> Result<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!("Template ID must be 1..64 alphanumeric, '-' or '_' characters.");
    }
    Ok(clean)
}

fn fixture_sort_key(id: &str) -> (u8, String) {
    let rank = match id {
        "ai-coding-clis" => 0,
        "ide-crash-analytics" => 1,
        "all-learned-telemetry" => 2,
        _ => 10,
    };
    (rank, id.to_string())
}

pub fn vendored_telemetry_fixtures() -> Vec<TelemetryFixture> {
    let mut list = Vec::new();
    for path in EmbeddedEgressTemplates::iter() {
        if !path.ends_with(".yaml") && !path.ends_with(".yml") {
            continue;
        }
        if let Some(file) = EmbeddedEgressTemplates::get(&path)
            && let Ok(mut fx) = serde_saphyr::from_slice::<TelemetryFixture>(&file.data)
        {
            fx.builtin = true;
            fx.source_path = Some(format!("templates/egress/{path}"));
            list.push(fx);
        }
    }
    list.sort_by_key(|f| fixture_sort_key(&f.id));
    list
}

/// Lists optional vendor/ecosystem egress template plugins shipped in `plugins/templates/egress/*.yaml`
/// (not active in core until imported into `~/.config/glassgate/templates/egress/`).
pub fn list_optional_egress_template_plugins(user_dir: &Path) -> Vec<TelemetryFixture> {
    let installed = load_egress_templates(user_dir);
    let mut list = Vec::new();
    for path in EmbeddedOptionalEgressTemplates::iter() {
        if !path.ends_with(".yaml") && !path.ends_with(".yml") {
            continue;
        }
        if let Some(file) = EmbeddedOptionalEgressTemplates::get(&path)
            && let Ok(mut fx) = serde_saphyr::from_slice::<TelemetryFixture>(&file.data)
        {
            fx.builtin = false;
            fx.source_path = installed
                .iter()
                .find(|t| t.id == fx.id)
                .and_then(|t| t.source_path.clone())
                .or_else(|| Some(format!("plugins/templates/egress/{path}")));
            list.push(fx);
        }
    }
    list.sort_by_key(|f| fixture_sort_key(&f.id));
    list
}

/// Imports an optional egress template plugin by ID (from `plugins/templates/egress/`) or
/// from a local `.yaml` file path into `user_dir`.
pub fn import_egress_template_plugin(
    user_dir: &Path,
    source_or_id: &str,
) -> Result<(TelemetryFixture, Vec<TelemetryFixture>)> {
    let trimmed = source_or_id.trim();
    let candidate = Path::new(trimmed);
    if candidate.is_file() {
        let raw = fs::read_to_string(candidate)
            .with_context(|| format!("read template file {}", candidate.display()))?;
        let mut tpl: TelemetryFixture = serde_saphyr::from_str(&raw)
            .with_context(|| format!("parse template YAML {}", candidate.display()))?;
        if tpl.id.trim().is_empty()
            && let Some(stem) = candidate.file_stem().and_then(|s| s.to_str())
        {
            tpl.id = stem.to_string();
        }
        return save_user_egress_template(user_dir, tpl);
    }

    let clean_id = sanitize_template_id(trimmed)?;
    for ext in ["yaml", "yml"] {
        let rel = format!("{clean_id}.{ext}");
        if let Some(asset) = EmbeddedOptionalEgressTemplates::get(&rel) {
            let tpl: TelemetryFixture = serde_saphyr::from_slice(&asset.data)
                .with_context(|| format!("parse optional template plugin {rel}"))?;
            return save_user_egress_template(user_dir, tpl);
        }
    }
    anyhow::bail!(
        "Egress template plugin '{trimmed}' not found (pass a plugin ID from `ggate templates plugins` or a path to a .yaml file)"
    )
}

/// Loads built-in templates from `templates/egress/*.yaml` layered with user-created or
/// customized templates inside `~/.config/glassgate/templates/egress/*.yaml`.
pub fn load_egress_templates(user_dir: &Path) -> Vec<TelemetryFixture> {
    let mut by_id: HashMap<String, TelemetryFixture> = vendored_telemetry_fixtures()
        .into_iter()
        .map(|f| (f.id.to_ascii_lowercase(), f))
        .collect();

    if let Ok(entries) = fs::read_dir(user_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext != "yaml" && ext != "yml" {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&p) else {
                continue;
            };
            let Ok(mut fx) = serde_saphyr::from_str::<TelemetryFixture>(&raw) else {
                continue;
            };
            if fx.id.trim().is_empty()
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                fx.id = stem.to_string();
            }
            let Ok(clean_id) = sanitize_template_id(&fx.id) else {
                continue;
            };
            fx.id = clean_id.clone();
            fx.builtin = by_id.get(&clean_id).is_some_and(|b| b.builtin);
            fx.source_path = Some(p.display().to_string());
            by_id.insert(clean_id, fx);
        }
    }

    let mut out: Vec<TelemetryFixture> = by_id.into_values().collect();
    out.sort_by_key(|f| fixture_sort_key(&f.id));
    out
}

pub fn save_user_egress_template(
    user_dir: &Path,
    mut tpl: TelemetryFixture,
) -> Result<(TelemetryFixture, Vec<TelemetryFixture>)> {
    let clean_id = sanitize_template_id(&tpl.id)?;
    tpl.id = clean_id.clone();
    if tpl.name.trim().is_empty() {
        tpl.name = clean_id.clone();
    }
    let builtins = vendored_telemetry_fixtures();
    tpl.builtin = builtins.iter().any(|b| b.id == clean_id);
    fs::create_dir_all(user_dir)?;
    let dst = user_dir.join(format!("{clean_id}.yaml"));
    tpl.source_path = Some(dst.display().to_string());
    let mut serializable = tpl.clone();
    serializable.source_path = None;
    let yaml = serde_saphyr::to_string(&serializable)?;
    atomic_write_text(&dst, &yaml, 0o644)?;
    let all = load_egress_templates(user_dir);
    Ok((tpl, all))
}

pub fn delete_user_egress_template(user_dir: &Path, id: &str) -> Result<Vec<TelemetryFixture>> {
    let clean_id = sanitize_template_id(id)?;
    let mut removed = false;
    for ext in ["yaml", "yml"] {
        let p = user_dir.join(format!("{clean_id}.{ext}"));
        if p.is_file() {
            fs::remove_file(&p)?;
            removed = true;
        }
    }
    if !removed {
        anyhow::bail!("No custom user template found for '{id}' (built-in templates can be overridden by saving with the same ID).");
    }
    Ok(load_egress_templates(user_dir))
}

/// Merges a telemetry template into `raw_yaml` with automatic deduplication.
/// `mode_override`: `None` uses the template's recommended split (`blocked_*` + `sinkhole_*`),
/// `Some("sinkhole")` routes all domains/paths into `sinkhole_*`, and `Some("block")` routes all into `blocked_*`.
#[allow(dead_code)]
pub fn apply_telemetry_fixture(
    raw_yaml: &str,
    fixture_id: &str,
    mode_override: Option<&str>,
) -> Result<(RulePreview, TelemetryFixture, usize)> {
    let templates = vendored_telemetry_fixtures();
    apply_telemetry_fixture_from(&templates, raw_yaml, fixture_id, mode_override)
}

pub fn apply_telemetry_fixture_from(
    templates: &[TelemetryFixture],
    raw_yaml: &str,
    fixture_id: &str,
    mode_override: Option<&str>,
) -> Result<(RulePreview, TelemetryFixture, usize)> {
    let fixture = templates
        .iter()
        .find(|f| f.id.eq_ignore_ascii_case(fixture_id.trim()))
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("Unknown telemetry template '{fixture_id}'"))?;

    let mut updated: EgressPolicy = serde_saphyr::from_str(raw_yaml)?;
    let mut added_count = 0usize;
    let force_sinkhole = mode_override.is_some_and(|m| m.eq_ignore_ascii_case("sinkhole"));
    let force_block = mode_override.is_some_and(|m| m.eq_ignore_ascii_case("block"));

    let push_uniq = |list: &mut Vec<String>, item: &str, cnt: &mut usize| {
        if !list.iter().any(|x| x.eq_ignore_ascii_case(item)) {
            list.push(item.to_string());
            *cnt += 1;
        }
    };

    for d in &fixture.blocked_domains {
        if force_sinkhole {
            push_uniq(&mut updated.sinkhole_domains, d, &mut added_count);
        } else {
            push_uniq(&mut updated.blocked_domains, d, &mut added_count);
        }
    }
    for p in &fixture.blocked_paths {
        if force_sinkhole {
            push_uniq(&mut updated.sinkhole_paths, p, &mut added_count);
        } else {
            push_uniq(&mut updated.blocked_paths, p, &mut added_count);
        }
    }
    for d in &fixture.sinkhole_domains {
        if force_block {
            push_uniq(&mut updated.blocked_domains, d, &mut added_count);
        } else {
            push_uniq(&mut updated.sinkhole_domains, d, &mut added_count);
        }
    }
    for p in &fixture.sinkhole_paths {
        if force_block {
            push_uniq(&mut updated.blocked_paths, p, &mut added_count);
        } else {
            push_uniq(&mut updated.sinkhole_paths, p, &mut added_count);
        }
    }

    for fsvc in &fixture.services {
        let idx = match updated
            .services
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(&fsvc.name))
        {
            Some(i) => i,
            None => {
                updated.services.push(ServiceRule {
                    name: fsvc.name.clone(),
                    enabled: true,
                    description: fsvc.description.clone(),
                    matcher: ServiceMatch {
                        processes: fsvc.processes.clone(),
                        source_ports: Vec::new(),
                    },
                    ..Default::default()
                });
                added_count += 1;
                updated.services.len() - 1
            }
        };
        let svc = &mut updated.services[idx];
        for pr in &fsvc.processes {
            push_uniq(&mut svc.matcher.processes, pr, &mut added_count);
        }
        for d in &fsvc.blocked_domains {
            if force_sinkhole {
                push_uniq(&mut svc.sinkhole_domains, d, &mut added_count);
            } else {
                push_uniq(&mut svc.blocked_domains, d, &mut added_count);
            }
        }
        for d in &fsvc.sinkhole_domains {
            if force_block {
                push_uniq(&mut svc.blocked_domains, d, &mut added_count);
            } else {
                push_uniq(&mut svc.sinkhole_domains, d, &mut added_count);
            }
        }
        for p in &fsvc.blocked_paths {
            push_uniq(&mut svc.blocked_paths, p, &mut added_count);
        }
        for p in &fsvc.sinkhole_paths {
            push_uniq(&mut svc.sinkhole_paths, p, &mut added_count);
        }
    }

    let errs = validate_policy(&updated);
    if !errs.is_empty() {
        anyhow::bail!("Template merge produced invalid policy: {}", errs.join("; "));
    }
    let new_yaml = serde_saphyr::to_string(&updated)?;
    let diff = simple_unified_diff(raw_yaml, &new_yaml, "a/egress.yaml", "b/egress.yaml");
    let changed = !diff.is_empty();
    let preview = RulePreview {
        service: "global".into(),
        domain: fixture.id.clone(),
        path_pattern: String::new(),
        action: format!("fixture:{}", fixture.id),
        new_yaml,
        diff,
        changed,
        snippets: RuleSnippets {
            resolved_ips: Vec::new(),
            yaml: format!("# Applied template '{}' ({added_count} new entries)", fixture.name),
            nftables: "# L7 telemetry domains & paths enforced by Glassgate proxy".into(),
            iptables: "# L7 telemetry domains & paths enforced by Glassgate proxy".into(),
            verify_cli: format!("ggate fixtures apply {}", fixture.id),
        },
    };
    Ok((preview, fixture, added_count))
}

/// Removes domains/paths contributed by a telemetry template from `raw_yaml`.
pub fn unapply_telemetry_fixture_from(
    templates: &[TelemetryFixture],
    raw_yaml: &str,
    fixture_id: &str,
) -> Result<(RulePreview, TelemetryFixture, usize)> {
    let fixture = templates
        .iter()
        .find(|f| f.id.eq_ignore_ascii_case(fixture_id.trim()))
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("Unknown telemetry template '{fixture_id}'"))?;

    let mut updated: EgressPolicy = serde_saphyr::from_str(raw_yaml)?;
    let mut removed_count = 0usize;

    let remove_items = |list: &mut Vec<String>, items: &[String], cnt: &mut usize| {
        let before = list.len();
        list.retain(|existing| !items.iter().any(|it| existing.eq_ignore_ascii_case(it)));
        *cnt += before.saturating_sub(list.len());
    };

    remove_items(&mut updated.blocked_domains, &fixture.blocked_domains, &mut removed_count);
    remove_items(&mut updated.sinkhole_domains, &fixture.blocked_domains, &mut removed_count);
    remove_items(&mut updated.blocked_domains, &fixture.sinkhole_domains, &mut removed_count);
    remove_items(&mut updated.sinkhole_domains, &fixture.sinkhole_domains, &mut removed_count);

    remove_items(&mut updated.blocked_paths, &fixture.blocked_paths, &mut removed_count);
    remove_items(&mut updated.sinkhole_paths, &fixture.blocked_paths, &mut removed_count);
    remove_items(&mut updated.blocked_paths, &fixture.sinkhole_paths, &mut removed_count);
    remove_items(&mut updated.sinkhole_paths, &fixture.sinkhole_paths, &mut removed_count);

    for fsvc in &fixture.services {
        if let Some(idx) = updated
            .services
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(&fsvc.name))
        {
            let svc = &mut updated.services[idx];
            remove_items(&mut svc.blocked_domains, &fsvc.blocked_domains, &mut removed_count);
            remove_items(&mut svc.sinkhole_domains, &fsvc.blocked_domains, &mut removed_count);
            remove_items(&mut svc.blocked_domains, &fsvc.sinkhole_domains, &mut removed_count);
            remove_items(&mut svc.sinkhole_domains, &fsvc.sinkhole_domains, &mut removed_count);
            remove_items(&mut svc.blocked_paths, &fsvc.blocked_paths, &mut removed_count);
            remove_items(&mut svc.sinkhole_paths, &fsvc.blocked_paths, &mut removed_count);
            remove_items(&mut svc.blocked_paths, &fsvc.sinkhole_paths, &mut removed_count);
            remove_items(&mut svc.sinkhole_paths, &fsvc.sinkhole_paths, &mut removed_count);
            if svc.allowed_domains.is_empty()
                && svc.blocked_domains.is_empty()
                && svc.blocked_paths.is_empty()
                && svc.sinkhole_domains.is_empty()
                && svc.sinkhole_paths.is_empty()
            {
                updated.services.remove(idx);
            }
        }
    }

    let errs = validate_policy(&updated);
    if !errs.is_empty() {
        anyhow::bail!("Template removal produced invalid policy: {}", errs.join("; "));
    }
    let new_yaml = serde_saphyr::to_string(&updated)?;
    let diff = simple_unified_diff(raw_yaml, &new_yaml, "a/egress.yaml", "b/egress.yaml");
    let changed = !diff.is_empty();
    let preview = RulePreview {
        service: "global".into(),
        domain: fixture.id.clone(),
        path_pattern: String::new(),
        action: format!("unapply:{}", fixture.id),
        new_yaml,
        diff,
        changed,
        snippets: RuleSnippets {
            resolved_ips: Vec::new(),
            yaml: format!("# Removed template '{}' ({removed_count} entries)", fixture.name),
            nftables: "# L7 telemetry domains & paths enforced by Glassgate proxy".into(),
            iptables: "# L7 telemetry domains & paths enforced by Glassgate proxy".into(),
            verify_cli: format!("ggate fixtures unapply {}", fixture.id),
        },
    };
    Ok((preview, fixture, removed_count))
}

pub fn matches_domain(host: &str, pattern: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.trim_end_matches('.');
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    let h_ip = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h);
    let p_ip = p
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(p);
    if let (Ok(hip), Ok(pip)) = (h_ip.parse::<IpAddr>(), p_ip.parse::<IpAddr>()) {
        return hip == pip;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

fn is_exact_ip_entry(entry: &str, target_ip: IpAddr) -> bool {
    let clean = entry.trim();
    let unbracketed = clean
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(clean);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip == target_ip)
}

pub fn matches_path(path: &str, pattern: &str) -> bool {
    let path = path.trim();
    let pattern = pattern.trim();
    if path.is_empty() || pattern.is_empty() {
        return false;
    }
    if let Some(rx_str) = pattern.strip_prefix("re:") {
        return cached_path_regex(rx_str)
            .map(|r| r.is_match(path))
            .unwrap_or(false);
    }
    if [".*", r"\.", "^", "$", "(", "[", "|", "+"]
        .iter()
        .any(|tok| pattern.contains(tok))
    {
        return cached_path_regex(pattern)
            .map(|r| r.is_match(path))
            .unwrap_or(false);
    }
    if pattern.contains('*') || pattern.contains('?') {
        let escaped = regex::escape(pattern)
            .replace(r"\*", ".*")
            .replace(r"\?", ".");
        let rx_str = format!("^{escaped}$");
        return cached_path_regex(&rx_str)
            .map(|r| r.is_match(path))
            .unwrap_or(false);
    }
    let pl = path.to_ascii_lowercase();
    let patl = pattern.to_ascii_lowercase();
    pl.contains(&patl) || pl.starts_with(&patl)
}

pub fn is_valid_domain_pattern(pattern: &str) -> bool {
    let p = pattern.trim();
    if p.is_empty() || p.len() > 253 {
        return false;
    }
    if p == "*" {
        return true;
    }
    let unbracketed = p
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(p);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return true;
    }
    let body = p.strip_prefix("*.").unwrap_or(p);
    !body.is_empty()
        && body.split('.').all(|lbl| {
            !lbl.is_empty()
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

pub fn validate_policy(policy: &EgressPolicy) -> Vec<String> {
    let mut errors = Vec::new();
    if policy.mode != "enforce" && policy.mode != "audit" {
        errors.push(format!(
            "'mode' must be 'enforce' or 'audit', got '{}'",
            policy.mode
        ));
    }
    if policy.default_action != "allow" && policy.default_action != "block" {
        errors.push(format!(
            "'default_action' must be 'allow' or 'block', got '{}'",
            policy.default_action
        ));
    }
    for d in &policy.allowed_domains {
        if !is_valid_domain_pattern(d) {
            errors.push(format!("allowed_domains invalid pattern: '{d}'."));
        }
    }
    for d in &policy.blocked_domains {
        if !is_valid_domain_pattern(d) {
            errors.push(format!("blocked_domains invalid pattern: '{d}'."));
        }
    }
    for d in &policy.sinkhole_domains {
        if !is_valid_domain_pattern(d) {
            errors.push(format!("sinkhole_domains invalid pattern: '{d}'."));
        }
    }
    for p in &policy.blocked_paths {
        if p.trim().is_empty() {
            errors.push("blocked_paths contains empty entry.".to_string());
        }
    }
    for p in &policy.sinkhole_paths {
        if p.trim().is_empty() {
            errors.push("sinkhole_paths contains empty entry.".to_string());
        }
    }
    let mut seen = HashSet::new();
    for (idx, svc) in policy.services.iter().enumerate() {
        if svc.name.trim().is_empty() {
            errors.push(format!("services[{idx}].name must be non-empty."));
        } else if !seen.insert(svc.name.to_ascii_lowercase()) {
            errors.push(format!("Duplicate service name: '{}'.", svc.name));
        }
        for d in &svc.allowed_domains {
            if !is_valid_domain_pattern(d) {
                errors.push(format!(
                    "services[{idx}].allowed_domains invalid pattern: '{d}'."
                ));
            }
        }
        for d in &svc.blocked_domains {
            if !is_valid_domain_pattern(d) {
                errors.push(format!(
                    "services[{idx}].blocked_domains invalid pattern: '{d}'."
                ));
            }
        }
        for d in &svc.sinkhole_domains {
            if !is_valid_domain_pattern(d) {
                errors.push(format!(
                    "services[{idx}].sinkhole_domains invalid pattern: '{d}'."
                ));
            }
        }
        for p in &svc.blocked_paths {
            if p.trim().is_empty() {
                errors.push(format!(
                    "services[{idx}].blocked_paths contains empty entry."
                ));
            }
        }
        for p in &svc.sinkhole_paths {
            if p.trim().is_empty() {
                errors.push(format!(
                    "services[{idx}].sinkhole_paths contains empty entry."
                ));
            }
        }
    }
    errors
}

pub fn evaluate_policy(
    policy: &EgressPolicy,
    host: &str,
    process_name: Option<&str>,
    sni: Option<&str>,
    path: Option<&str>,
) -> EvalResult {
    evaluate_policy_with_port(policy, host, process_name, sni, path, None)
}

pub fn evaluate_policy_with_port(
    policy: &EgressPolicy,
    host: &str,
    process_name: Option<&str>,
    sni: Option<&str>,
    path: Option<&str>,
    src_port: Option<u16>,
) -> EvalResult {
    let raw_host = host.trim();
    let host_no_port = if let Some(rest) = raw_host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if raw_host.parse::<IpAddr>().is_ok() {
        raw_host
    } else {
        raw_host.split(':').next().unwrap_or("")
    };
    let host_clean = host_no_port.to_ascii_lowercase();
    let proc_clean = process_name.unwrap_or("").trim();
    let enforce = policy.mode == "enforce";

    if !policy.enabled {
        return EvalResult {
            allowed: true,
            verdict: "ALLOWED".to_string(),
            rule_name: "disabled".to_string(),
            reason: "Egress guard is disabled".to_string(),
            matched_pattern: None,
            sinkhole: false,
        };
    }

    let matched_services = find_matching_services_with_port(policy, proc_clean, src_port);

    // Explicit sinkhole_domains take precedence over block_direct_ip so direct-IP telemetry
    // endpoints (e.g. Alibaba HTTPDNS) return a local synthetic 200 OK instead of retry-inducing 403s
    // while still never leaving the host.
    if host_clean.parse::<IpAddr>().is_ok() {
        for sh in &policy.sinkhole_domains {
            if matches_domain(&host_clean, sh) {
                return EvalResult {
                    allowed: true,
                    verdict: if enforce {
                        "SINKHOLED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: "global".to_string(),
                    reason: format!(
                        "Direct IP '{host_clean}' matches global sinkhole_domains ({sh}) (synthetic 200 OK)"
                    ),
                    matched_pattern: Some(sh.clone()),
                    sinkhole: enforce,
                };
            }
        }
        for svc in &policy.services {
            if !svc.enabled || !is_wildcard_service(svc) {
                continue;
            }
            for sh in &svc.sinkhole_domains {
                if matches_domain(&host_clean, sh) {
                    return EvalResult {
                        allowed: true,
                        verdict: if enforce {
                            "SINKHOLED"
                        } else {
                            "AUDIT_VIOLATION"
                        }
                        .to_string(),
                        rule_name: svc.name.clone(),
                        reason: format!(
                            "Direct IP '{host_clean}' matches global service '{}' sinkhole_domains ({sh}) (synthetic 200 OK)",
                            svc.name
                        ),
                        matched_pattern: Some(sh.clone()),
                        sinkhole: enforce,
                    };
                }
            }
        }
        for svc in &matched_services {
            for sh in &svc.sinkhole_domains {
                if matches_domain(&host_clean, sh) {
                    return EvalResult {
                        allowed: true,
                        verdict: if enforce {
                            "SINKHOLED"
                        } else {
                            "AUDIT_VIOLATION"
                        }
                        .to_string(),
                        rule_name: svc.name.clone(),
                        reason: format!(
                            "Direct IP '{host_clean}' matches sinkhole_domains ({sh}) for '{}' (synthetic 200 OK)",
                            svc.name
                        ),
                        matched_pattern: Some(sh.clone()),
                        sinkhole: enforce,
                    };
                }
            }
        }
    }

    // Direct IP mitigation (blocks unlisted direct-IP connections; explicitly allowlisted
    // exact IP literals still pass through to blocked_domains -> allowed_domains so
    // block_domains always wins while allowlisted IPs work without disabling block_direct_ip).
    if policy.mitigations.block_direct_ip
        && !host_clean.is_empty()
        && let Ok(target_ip) = host_clean.parse::<IpAddr>()
    {
        let managed = !matched_services.is_empty() || policy.default_action == "block";
        if managed {
            let allowlisted_svcs: Vec<&ServiceRule> = matched_services
                .iter()
                .copied()
                .filter(|s| !s.allowed_domains.is_empty())
                .collect();
            let explicitly_allowlisted = if !allowlisted_svcs.is_empty() {
                allowlisted_svcs.iter().any(|svc| {
                    svc.allowed_domains
                        .iter()
                        .any(|a| is_exact_ip_entry(a, target_ip))
                })
            } else {
                policy
                    .allowed_domains
                    .iter()
                    .any(|a| is_exact_ip_entry(a, target_ip))
                    || policy
                        .services
                        .iter()
                        .filter(|s| s.enabled && is_wildcard_service(s))
                        .any(|s| {
                            s.allowed_domains
                                .iter()
                                .any(|a| is_exact_ip_entry(a, target_ip))
                        })
            };
            if !explicitly_allowlisted {
                return EvalResult {
                    allowed: !enforce,
                    verdict: if enforce {
                        "BLOCKED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: "mitigation:block_direct_ip".to_string(),
                    reason: format!("Direct IP destination forbidden: {host_clean}"),
                    matched_pattern: None,
                    sinkhole: false,
                };
            }
        }
    }

    // Domain fronting (SNI vs Host) mitigation
    if policy.mitigations.enforce_sni_host_match
        && let Some(sni_val) = sni
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            && !host_clean.is_empty()
                && sni_val != host_clean
                && !matches_domain(&host_clean, &sni_val)
            {
                return EvalResult {
                    allowed: !enforce,
                    verdict: if enforce {
                        "BLOCKED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: "mitigation:domain_fronting".to_string(),
                    reason: format!("SNI mismatch: SNI '{sni_val}' != Host '{host_clean}'"),
                    matched_pattern: None,
                    sinkhole: false,
                };
            }

    // Global / generic policy rules (evaluated across all processes before per-service rules)
    for sh in &policy.sinkhole_domains {
        if matches_domain(&host_clean, sh) {
            return EvalResult {
                allowed: true,
                verdict: if enforce {
                    "SINKHOLED"
                } else {
                    "AUDIT_VIOLATION"
                }
                .to_string(),
                rule_name: "global".to_string(),
                reason: format!(
                    "Domain '{host_clean}' matches global sinkhole_domains ({sh}) (synthetic 200 OK)"
                ),
                matched_pattern: Some(sh.clone()),
                sinkhole: enforce,
            };
        }
    }
    if let Some(p) = path.filter(|s| !s.is_empty()) {
        for sp in &policy.sinkhole_paths {
            if matches_path(p, sp) {
                return EvalResult {
                    allowed: true,
                    verdict: if enforce {
                        "SINKHOLED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: "global".to_string(),
                    reason: format!(
                        "Path '{p}' matches global sinkhole_paths ({sp}) (synthetic 200 OK)"
                    ),
                    matched_pattern: Some(sp.clone()),
                    sinkhole: enforce,
                };
            }
        }
    }
    for blocked in &policy.blocked_domains {
        if matches_domain(&host_clean, blocked) {
            return EvalResult {
                allowed: !enforce,
                verdict: if enforce {
                    "BLOCKED"
                } else {
                    "AUDIT_VIOLATION"
                }
                .to_string(),
                rule_name: "global".to_string(),
                reason: format!("Domain '{host_clean}' matches global blocked_domains ({blocked})"),
                matched_pattern: Some(blocked.clone()),
                sinkhole: false,
            };
        }
    }
    if let Some(p) = path.filter(|s| !s.is_empty()) {
        for bp in &policy.blocked_paths {
            if matches_path(p, bp) {
                return EvalResult {
                    allowed: !enforce,
                    verdict: if enforce {
                        "BLOCKED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: "global".to_string(),
                    reason: format!("Path '{p}' matches global blocked_paths ({bp})"),
                    matched_pattern: Some(bp.clone()),
                    sinkhole: false,
                };
            }
        }
    }
    for svc in &policy.services {
        if !svc.enabled || !is_wildcard_service(svc) {
            continue;
        }
        for sh in &svc.sinkhole_domains {
            if matches_domain(&host_clean, sh) {
                return EvalResult {
                    allowed: true,
                    verdict: if enforce {
                        "SINKHOLED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: svc.name.clone(),
                    reason: format!(
                        "Domain '{host_clean}' matches global service '{}' sinkhole_domains ({sh}) (synthetic 200 OK)",
                        svc.name
                    ),
                    matched_pattern: Some(sh.clone()),
                    sinkhole: enforce,
                };
            }
        }
        if let Some(p) = path.filter(|s| !s.is_empty()) {
            for sp in &svc.sinkhole_paths {
                if matches_path(p, sp) {
                    return EvalResult {
                        allowed: true,
                        verdict: if enforce {
                            "SINKHOLED"
                        } else {
                            "AUDIT_VIOLATION"
                        }
                        .to_string(),
                        rule_name: svc.name.clone(),
                        reason: format!(
                            "Path '{p}' matches global service '{}' sinkhole_paths ({sp}) (synthetic 200 OK)",
                            svc.name
                        ),
                        matched_pattern: Some(sp.clone()),
                        sinkhole: enforce,
                    };
                }
            }
        }
        for blocked in &svc.blocked_domains {
            if matches_domain(&host_clean, blocked) {
                return EvalResult {
                    allowed: !enforce,
                    verdict: if enforce {
                        "BLOCKED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: svc.name.clone(),
                    reason: format!(
                        "Domain '{host_clean}' matches global service '{}' blocked_domains ({blocked})",
                        svc.name
                    ),
                    matched_pattern: Some(blocked.clone()),
                    sinkhole: false,
                };
            }
        }
        if let Some(p) = path.filter(|s| !s.is_empty()) {
            for bp in &svc.blocked_paths {
                if matches_path(p, bp) {
                    return EvalResult {
                        allowed: !enforce,
                        verdict: if enforce {
                            "BLOCKED"
                        } else {
                            "AUDIT_VIOLATION"
                        }
                        .to_string(),
                        rule_name: svc.name.clone(),
                        reason: format!(
                            "Path '{p}' matches global service '{}' blocked_paths ({bp})",
                            svc.name
                        ),
                        matched_pattern: Some(bp.clone()),
                        sinkhole: false,
                    };
                }
            }
        }
    }

    if matched_services.is_empty() {
        for allowed in &policy.allowed_domains {
            if matches_domain(&host_clean, allowed) {
                return EvalResult {
                    allowed: true,
                    verdict: "ALLOWED".to_string(),
                    rule_name: "global".to_string(),
                    reason: format!(
                        "Domain '{host_clean}' matches global allowed_domains ({allowed})"
                    ),
                    matched_pattern: Some(allowed.clone()),
                    sinkhole: false,
                };
            }
        }
        for gsvc in &policy.services {
            if !gsvc.enabled || !is_wildcard_service(gsvc) {
                continue;
            }
            for allowed in &gsvc.allowed_domains {
                if matches_domain(&host_clean, allowed) {
                    return EvalResult {
                        allowed: true,
                        verdict: "ALLOWED".to_string(),
                        rule_name: gsvc.name.clone(),
                        reason: format!(
                            "Domain '{host_clean}' matches global service '{}' allowed_domains ({allowed})",
                            gsvc.name
                        ),
                        matched_pattern: Some(allowed.clone()),
                        sinkhole: false,
                    };
                }
            }
        }
        if policy.default_action == "allow" {
            return EvalResult {
                allowed: true,
                verdict: "ALLOWED".to_string(),
                rule_name: "default_allow".to_string(),
                reason: format!(
                    "Process '{}' has no matching rule (default_action: allow)",
                    if proc_clean.is_empty() {
                        "unknown"
                    } else {
                        proc_clean
                    }
                ),
                matched_pattern: None,
                sinkhole: false,
            };
        }
        return EvalResult {
            allowed: !enforce,
            verdict: if enforce {
                "BLOCKED"
            } else {
                "AUDIT_VIOLATION"
            }
            .to_string(),
            rule_name: "default_block".to_string(),
            reason: format!(
                "Process '{}' not permitted for egress",
                if proc_clean.is_empty() {
                    "unknown"
                } else {
                    proc_clean
                }
            ),
            matched_pattern: None,
            sinkhole: false,
        };
    }

    // Evaluate sinkhole & block rules across ALL matching services (prevents shadowing when
    // templates append a companion service below an existing fail-closed service rule).
    for svc in &matched_services {
        for sh in &svc.sinkhole_domains {
            if matches_domain(&host_clean, sh) {
                return EvalResult {
                    allowed: true,
                    verdict: if enforce {
                        "SINKHOLED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: svc.name.clone(),
                    reason: format!(
                        "Domain '{host_clean}' matches sinkhole_domains ({sh}) (synthetic 200 OK)"
                    ),
                    matched_pattern: Some(sh.clone()),
                    sinkhole: enforce,
                };
            }
        }

        if let Some(p) = path.filter(|s| !s.is_empty()) {
            for sp in &svc.sinkhole_paths {
                if matches_path(p, sp) {
                    return EvalResult {
                        allowed: true,
                        verdict: if enforce {
                            "SINKHOLED"
                        } else {
                            "AUDIT_VIOLATION"
                        }
                        .to_string(),
                        rule_name: svc.name.clone(),
                        reason: format!(
                            "Path '{p}' matches sinkhole_paths ({sp}) (synthetic 200 OK)"
                        ),
                        matched_pattern: Some(sp.clone()),
                        sinkhole: enforce,
                    };
                }
            }
        }

        for blocked in &svc.blocked_domains {
            if matches_domain(&host_clean, blocked) {
                return EvalResult {
                    allowed: !enforce,
                    verdict: if enforce {
                        "BLOCKED"
                    } else {
                        "AUDIT_VIOLATION"
                    }
                    .to_string(),
                    rule_name: svc.name.clone(),
                    reason: format!("Domain '{host_clean}' matches blocked_domains ({blocked})"),
                    matched_pattern: Some(blocked.clone()),
                    sinkhole: false,
                };
            }
        }

        if let Some(p) = path.filter(|s| !s.is_empty()) {
            for bp in &svc.blocked_paths {
                if matches_path(p, bp) {
                    return EvalResult {
                        allowed: !enforce,
                        verdict: if enforce {
                            "BLOCKED"
                        } else {
                            "AUDIT_VIOLATION"
                        }
                        .to_string(),
                        rule_name: svc.name.clone(),
                        reason: format!("Path '{p}' matches blocked_paths ({bp})"),
                        matched_pattern: Some(bp.clone()),
                        sinkhole: false,
                    };
                }
            }
        }
    }

    // Any matching service with a non-empty allowed_domains enforces fail-closed allowlisting
    // (a blocklist-only template service with allowed_domains: [] never punches a hole).
    let allowlisted_services: Vec<&ServiceRule> = matched_services
        .iter()
        .copied()
        .filter(|s| !s.allowed_domains.is_empty())
        .collect();

    if allowlisted_services.is_empty() {
        if policy.default_action == "block" {
            for allowed in &policy.allowed_domains {
                if matches_domain(&host_clean, allowed) {
                    return EvalResult {
                        allowed: true,
                        verdict: "ALLOWED".to_string(),
                        rule_name: "global".to_string(),
                        reason: format!(
                            "Domain '{host_clean}' matches global allowed_domains ({allowed})"
                        ),
                        matched_pattern: Some(allowed.clone()),
                        sinkhole: false,
                    };
                }
            }
            for gsvc in &policy.services {
                if !gsvc.enabled || !is_wildcard_service(gsvc) {
                    continue;
                }
                for allowed in &gsvc.allowed_domains {
                    if matches_domain(&host_clean, allowed) {
                        return EvalResult {
                            allowed: true,
                            verdict: "ALLOWED".to_string(),
                            rule_name: gsvc.name.clone(),
                            reason: format!(
                                "Domain '{host_clean}' matches global service '{}' allowed_domains ({allowed})",
                                gsvc.name
                            ),
                            matched_pattern: Some(allowed.clone()),
                            sinkhole: false,
                        };
                    }
                }
            }
            return EvalResult {
                allowed: !enforce,
                verdict: if enforce {
                    "BLOCKED"
                } else {
                    "AUDIT_VIOLATION"
                }
                .to_string(),
                rule_name: "default_block".to_string(),
                reason: format!(
                    "Domain '{host_clean}' is not in global allowed_domains (default_action: block)"
                ),
                matched_pattern: None,
                sinkhole: false,
            };
        }
        let primary = matched_services[0];
        return EvalResult {
            allowed: true,
            verdict: "ALLOWED".to_string(),
            rule_name: primary.name.clone(),
            reason: format!(
                "Allowed (service '{}' has no allowed_domains whitelist restriction)",
                primary.name
            ),
            matched_pattern: None,
            sinkhole: false,
        };
    }

    for svc in &allowlisted_services {
        for allowed in &svc.allowed_domains {
            if matches_domain(&host_clean, allowed) {
                return EvalResult {
                    allowed: true,
                    verdict: "ALLOWED".to_string(),
                    rule_name: svc.name.clone(),
                    reason: format!("Domain '{host_clean}' matches allowed_domains ({allowed})"),
                    matched_pattern: Some(allowed.clone()),
                    sinkhole: false,
                };
            }
        }
    }

    let primary = allowlisted_services[0];
    EvalResult {
        allowed: !enforce,
        verdict: if enforce {
            "BLOCKED"
        } else {
            "AUDIT_VIOLATION"
        }
        .to_string(),
        rule_name: primary.name.clone(),
        reason: format!(
            "Domain '{host_clean}' is not in allowed_domains for '{}'",
            primary.name
        ),
        matched_pattern: None,
        sinkhole: false,
    }
}

fn is_wildcard_service(svc: &ServiceRule) -> bool {
    let n = svc.name.trim().to_ascii_lowercase();
    if matches!(n.as_str(), "*" | "global" | "all" | "any") {
        return true;
    }
    svc.matcher.source_ports.is_empty()
        && (svc.matcher.processes.is_empty()
            || svc.matcher.processes.iter().any(|p| {
                matches!(
                    p.trim().to_ascii_lowercase().as_str(),
                    "*" | "all" | "any" | "global"
                )
            }))
}

pub fn is_global_scope_name(s: &str) -> bool {
    let clean = s.trim().to_ascii_lowercase();
    clean.is_empty() || matches!(clean.as_str(), "*" | "global" | "all" | "any")
}

pub fn is_ephemeral_container_label(s: &str) -> bool {
    let clean = s.trim().to_ascii_lowercase();
    clean.starts_with("net:") || clean.starts_with("bridge:")
}

pub fn is_synthetic_rule_name(s: &str) -> bool {
    let clean = s.trim().to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "default_allow"
            | "default_block"
            | "default_action"
            | "disabled"
            | "auto_passthrough"
            | "ignore_hosts"
            | "non_http_passthrough"
            | "server_speaks_first"
            | "raw_tcp"
            | "http_only"
            | "tls_handshake"
    ) || clean.starts_with("mitigation:")
}

fn find_matching_services_with_port<'a>(
    policy: &'a EgressPolicy,
    proc_name: &str,
    src_port: Option<u16>,
) -> Vec<&'a ServiceRule> {
    let proc_low = proc_name.to_ascii_lowercase();
    policy
        .services
        .iter()
        .filter(|svc| {
            if !svc.enabled || is_wildcard_service(svc) {
                return false;
            }
            let proc_match = !proc_low.is_empty()
                && svc.matcher.processes.iter().any(|p| {
                    let pl = p.trim().to_ascii_lowercase();
                    !pl.is_empty() && proc_low.contains(&pl)
                });
            let port_match =
                src_port.is_some_and(|sp| sp > 0 && svc.matcher.source_ports.contains(&sp));
            proc_match || port_match
        })
        .collect()
}

pub fn load_or_seed_policy(path: &Path) -> Result<(EgressPolicy, String)> {
    if !path.exists() {
        atomic_write_text(path, DEFAULT_POLICY_YAML, 0o644)?;
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let parsed: EgressPolicy = serde_saphyr::from_str(&raw)
        .with_context(|| format!("parse policy YAML {}", path.display()))?;
    Ok((parsed, raw))
}

pub fn atomic_save_policy(
    raw_yaml: &str,
    path: &Path,
    backup_dir: &Path,
) -> Result<(EgressPolicy, String)> {
    let parsed: EgressPolicy =
        serde_saphyr::from_str(raw_yaml).map_err(|e| anyhow::anyhow!("Invalid YAML syntax: {e}"))?;
    let errs = validate_policy(&parsed);
    if !errs.is_empty() {
        anyhow::bail!("Policy schema validation failed: {}", errs.join("; "));
    }
    let mut backup_path = String::new();
    if path.exists() {
        fs::create_dir_all(backup_dir)?;
        let ts = now_compact_utc();
        let dst = backup_dir.join(format!("egress.{ts}.yaml"));
        fs::copy(path, &dst)?;
        backup_path = dst.display().to_string();
    }
    let normalized = if raw_yaml.ends_with('\n') {
        raw_yaml.to_string()
    } else {
        format!("{raw_yaml}\n")
    };
    atomic_write_text(path, &normalized, 0o644)?;
    Ok((parsed, backup_path))
}

#[allow(clippy::too_many_arguments)]
pub fn build_rule_preview(
    raw_yaml: &str,
    service: &str,
    domain: &str,
    action: &str,
    process_name: Option<&str>,
    dst_ip: Option<&str>,
    uid: u32,
    path_pattern: Option<&str>,
    cli_alias: &str,
) -> Result<RulePreview> {
    let domain_clean = domain.trim().to_ascii_lowercase();
    let raw_service = service.trim();
    let mut raw_proc = process_name
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_synthetic_rule_name(s));
    let service_clean = if is_synthetic_rule_name(raw_service) {
        match raw_proc {
            Some(p) if !is_ephemeral_container_label(p) => p,
            _ => {
                raw_proc = None;
                "global"
            }
        }
    } else {
        raw_service
    };
    let path_clean = path_pattern.unwrap_or("").trim();
    if !matches!(
        action,
        "allow"
            | "block"
            | "block_path"
            | "sinkhole"
            | "sinkhole_path"
            | "remove"
            | "delete"
    ) {
        anyhow::bail!(
            "action must be 'allow', 'block', 'block_path', 'sinkhole', 'sinkhole_path', or 'remove'"
        );
    }
    if action == "block_path" || action == "sinkhole_path" {
        if path_clean.is_empty() {
            anyhow::bail!("path_pattern is required for '{action}'");
        }
    } else if action == "remove" || action == "delete" {
        if path_clean.is_empty() && !is_valid_domain_pattern(&domain_clean) {
            anyhow::bail!("valid domain pattern or path_pattern is required for 'remove'");
        }
    } else if !is_valid_domain_pattern(&domain_clean) {
        anyhow::bail!("invalid domain pattern: '{domain_clean}'");
    }

    let mut updated: EgressPolicy = serde_saphyr::from_str(raw_yaml)?;
    let explicit_global = !raw_service.is_empty() && is_global_scope_name(raw_service);
    let is_global = explicit_global
        || (is_global_scope_name(service_clean) && raw_proc.is_none_or(is_global_scope_name));

    let svc_name = if is_global {
        match action {
            "allow" => {
                if !updated
                    .allowed_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&domain_clean))
                {
                    updated.allowed_domains.push(domain_clean.clone());
                }
                updated
                    .blocked_domains
                    .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                updated
                    .sinkhole_domains
                    .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                for gsvc in &mut updated.services {
                    if gsvc.enabled && is_wildcard_service(gsvc) {
                        gsvc.blocked_domains
                            .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                        gsvc.sinkhole_domains
                            .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    }
                }
            }
            "block_path" => {
                if !updated.blocked_paths.iter().any(|p| p == path_clean) {
                    updated.blocked_paths.push(path_clean.to_string());
                }
            }
            "sinkhole" => {
                updated
                    .allowed_domains
                    .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                if !updated
                    .sinkhole_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&domain_clean))
                {
                    updated.sinkhole_domains.push(domain_clean.clone());
                }
            }
            "sinkhole_path" => {
                if !updated.sinkhole_paths.iter().any(|p| p == path_clean) {
                    updated.sinkhole_paths.push(path_clean.to_string());
                }
            }
            "remove" | "delete" => {
                if !domain_clean.is_empty() {
                    updated
                        .allowed_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    updated
                        .blocked_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    updated
                        .sinkhole_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                }
                if !path_clean.is_empty() {
                    updated.blocked_paths.retain(|p| p != path_clean);
                    updated.sinkhole_paths.retain(|p| p != path_clean);
                }
            }
            _ => {
                updated
                    .allowed_domains
                    .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                if !updated
                    .blocked_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&domain_clean))
                {
                    updated.blocked_domains.push(domain_clean.clone());
                }
            }
        }
        "global".to_string()
    } else {
        let effective_svc = if is_global_scope_name(service_clean) {
            raw_proc.unwrap_or("custom")
        } else {
            service_clean
        };
        let target_idx = updated
            .services
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(effective_svc))
            .or_else(|| {
                raw_proc.and_then(|pn| {
                    let pnl = pn.to_ascii_lowercase();
                    updated.services.iter().position(|s| {
                        !is_wildcard_service(s)
                            && s.matcher.processes.iter().any(|p| {
                                let pl = p.trim().to_ascii_lowercase();
                                !pl.is_empty() && (pl == pnl || pnl.contains(&pl))
                            })
                    })
                })
            });

        let idx = match target_idx {
            Some(i) => i,
            None => {
                let proc_entry = raw_proc.unwrap_or(effective_svc).trim().to_string();
                let mut initial_allowed = Vec::new();
                if action == "block_path" && is_valid_domain_pattern(&domain_clean) {
                    initial_allowed.push(domain_clean.clone());
                }
                updated.services.push(ServiceRule {
                    name: effective_svc.to_string(),
                    enabled: true,
                    description: format!("Egress policy for {effective_svc}"),
                    matcher: ServiceMatch {
                        processes: if is_global_scope_name(&proc_entry) {
                            Vec::new()
                        } else {
                            vec![proc_entry]
                        },
                        source_ports: Vec::new(),
                    },
                    allowed_domains: initial_allowed,
                    blocked_domains: Vec::new(),
                    blocked_paths: Vec::new(),
                    sinkhole_domains: Vec::new(),
                    sinkhole_paths: Vec::new(),
                });
                updated.services.len() - 1
            }
        };

        let svc_name_out = {
            let svc = &mut updated.services[idx];
            if let Some(pn) = raw_proc.filter(|p| !is_global_scope_name(p))
                && !svc
                    .matcher
                    .processes
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(pn))
            {
                svc.matcher.processes.push(pn.to_string());
            }
            match action {
                "allow" => {
                    if !svc
                        .allowed_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&domain_clean))
                    {
                        svc.allowed_domains.push(domain_clean.clone());
                    }
                    svc.blocked_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    svc.sinkhole_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                }
                "block_path" => {
                    if !svc.blocked_paths.iter().any(|p| p == path_clean) {
                        svc.blocked_paths.push(path_clean.to_string());
                    }
                }
                "sinkhole" => {
                    svc.allowed_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    if !svc
                        .sinkhole_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&domain_clean))
                    {
                        svc.sinkhole_domains.push(domain_clean.clone());
                    }
                }
                "sinkhole_path" => {
                    if !svc.sinkhole_paths.iter().any(|p| p == path_clean) {
                        svc.sinkhole_paths.push(path_clean.to_string());
                    }
                }
                "remove" | "delete" => {
                    if !domain_clean.is_empty() {
                        svc.allowed_domains
                            .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                        svc.blocked_domains
                            .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                        svc.sinkhole_domains
                            .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    }
                    if !path_clean.is_empty() {
                        svc.blocked_paths.retain(|p| p != path_clean);
                        svc.sinkhole_paths.retain(|p| p != path_clean);
                    }
                }
                _ => {
                    svc.allowed_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    if !svc
                        .blocked_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&domain_clean))
                    {
                        svc.blocked_domains.push(domain_clean.clone());
                    }
                }
            }
            svc.name.clone()
        };
        if action == "allow" {
            // Block always wins at evaluation time, so allowing a domain on a service
            // must also clear any conflicting exact global/wildcard block or sinkhole.
            updated
                .blocked_domains
                .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
            updated
                .sinkhole_domains
                .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
            for gsvc in &mut updated.services {
                if gsvc.enabled && is_wildcard_service(gsvc) {
                    gsvc.blocked_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                    gsvc.sinkhole_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain_clean));
                }
            }
        }
        svc_name_out
    };

    let errs = validate_policy(&updated);
    if !errs.is_empty() {
        anyhow::bail!("Resulting policy invalid: {}", errs.join("; "));
    }

    let new_yaml = serde_saphyr::to_string(&updated)?;
    let diff = simple_unified_diff(raw_yaml, &new_yaml, "a/egress.yaml", "b/egress.yaml");
    let changed = !diff.is_empty();
    let snippets = generate_snippets(
        &svc_name,
        &domain_clean,
        action,
        dst_ip,
        uid,
        path_clean,
        cli_alias,
    );

    Ok(RulePreview {
        service: svc_name,
        domain: domain_clean,
        path_pattern: path_clean.to_string(),
        action: action.to_string(),
        new_yaml,
        diff,
        changed,
        snippets,
    })
}

fn generate_snippets(
    service: &str,
    domain: &str,
    action: &str,
    dst_ip: Option<&str>,
    uid: u32,
    path_clean: &str,
    cli_alias: &str,
) -> RuleSnippets {
    if action == "block_path" {
        return RuleSnippets {
            resolved_ips: Vec::new(),
            yaml: format!("  - name: \"{service}\"\n    blocked_paths:\n      - \"{path_clean}\""),
            nftables: "# URI/path blocking is enforced at L7 by the Glassgate proxy engine."
                .to_string(),
            iptables: "# URI/path blocking is enforced at L7 by the Glassgate proxy engine."
                .to_string(),
            verify_cli: format!(
                "{cli_alias} egress test {domain} --process {service} --path '{path_clean}'"
            ),
        };
    }
    let mut ips = Vec::new();
    if let Some(ip) = dst_ip.filter(|s| !s.is_empty()) {
        ips.push(ip.to_string());
    } else {
        let clean = domain.trim_start_matches("*.");
        if let Ok(iter) = (clean, 443).to_socket_addrs() {
            for addr in iter {
                let ip = addr.ip().to_string();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
                if ips.len() >= 4 {
                    break;
                }
            }
        }
    }
    let target_ips = if ips.is_empty() {
        vec!["<DEST_IP>".to_string()]
    } else {
        ips.clone()
    };
    let yaml = if action == "allow" {
        format!("  - name: \"{service}\"\n    allowed_domains:\n      - \"{domain}\"")
    } else {
        format!("  - name: \"{service}\"\n    blocked_domains:\n      - \"{domain}\"")
    };
    let nftables = target_ips
        .iter()
        .map(|ip| {
            if action == "allow" {
                format!("sudo nft add rule inet filter output meta skuid {uid} ip daddr {ip} tcp dport 443 accept")
            } else {
                format!("sudo nft insert rule inet filter output meta skuid {uid} ip daddr {ip} reject with tcp reset")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let iptables = target_ips
        .iter()
        .map(|ip| {
            if action == "allow" {
                format!("sudo iptables -I OUTPUT 1 -m owner --uid-owner {uid} -d {ip}/32 -p tcp --dport 443 -j RETURN")
            } else {
                format!("sudo iptables -I OUTPUT 1 -m owner --uid-owner {uid} -d {ip}/32 -p tcp -j REJECT --reject-with tcp-reset")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    RuleSnippets {
        resolved_ips: ips,
        yaml,
        nftables,
        iptables,
        verify_cli: format!("{cli_alias} egress test {domain} --process {service}"),
    }
}

pub fn simple_unified_diff(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    if old == new {
        return String::new();
    }
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut out = format!("--- {old_name}\n+++ {new_name}\n");
    let mut i = 0usize;
    let mut j = 0usize;
    while i < old_lines.len() || j < new_lines.len() {
        if i < old_lines.len() && j < new_lines.len() && old_lines[i] == new_lines[j] {
            i += 1;
            j += 1;
            continue;
        }
        out.push_str(&format!("@@ -{},1 +{},1 @@\n", i + 1, j + 1));
        let mut matched = false;
        for look in 1..=6 {
            if j + look < new_lines.len()
                && i < old_lines.len()
                && old_lines[i] == new_lines[j + look]
            {
                for k in 0..look {
                    out.push_str(&format!("+{}\n", new_lines[j + k]));
                }
                j += look;
                matched = true;
                break;
            }
            if i + look < old_lines.len()
                && j < new_lines.len()
                && old_lines[i + look] == new_lines[j]
            {
                for k in 0..look {
                    out.push_str(&format!("-{}\n", old_lines[i + k]));
                }
                i += look;
                matched = true;
                break;
            }
        }
        if !matched {
            if i < old_lines.len() {
                out.push_str(&format!("-{}\n", old_lines[i]));
                i += 1;
            }
            if j < new_lines.len() {
                out.push_str(&format!("+{}\n", new_lines[j]));
                j += 1;
            }
        }
    }
    out
}
