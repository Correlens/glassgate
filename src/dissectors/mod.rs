pub mod clearcut;
pub mod connect_rpc;
pub mod form_git;
pub mod generic;
pub mod google_checkin;
pub mod google_rpc;
pub mod llm_api;
pub mod oauth_jwt;
pub mod otlp_telemetry;
pub mod protobuf_wire;
pub mod qoder_cosy;
pub mod ws_frames;

use crate::config::atomic_write_text;
use crate::policy::matches_domain;
use anyhow::{Context, Result};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

const DEFAULT_CUSTOM_RULES_JSON: &str = include_str!("../../assets/schemas/custom_rules.json");

#[derive(RustEmbed)]
#[folder = "dissectors"]
struct EmbeddedDissectorManifests;

pub struct DissectionInput<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub req_headers: &'a [(String, String)],
    pub req_content_type: &'a str,
    pub req_body: &'a [u8],
    pub resp_content_type: &'a str,
    pub resp_body: &'a [u8],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub name: String,
    pub plugin: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRulesFile {
    #[serde(default = "default_ver")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rules: Vec<CustomRule>,
}

fn default_ver() -> String {
    "1.0".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DissectorMeta {
    pub id: String,
    pub name: String,
    pub priority: u32,
    pub category: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate_plugin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

pub fn registered_dissectors() -> Vec<DissectorMeta> {
    let mut items = Vec::new();
    for path in EmbeddedDissectorManifests::iter() {
        if !path.ends_with("manifest.json") {
            continue;
        }
        if let Some(file) = EmbeddedDissectorManifests::get(&path) {
            if let Ok(mut meta) = serde_json::from_slice::<DissectorMeta>(&file.data) {
                meta.builtin = true;
                if meta.folder.is_none() {
                    meta.folder = Some(format!("dissectors/{}", meta.id));
                }
                items.push(meta);
            }
        }
    }
    items.sort_by_key(|m| (m.priority, m.id.clone()));
    items
}

pub fn sanitize_dissector_id(raw: &str) -> Result<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!("Dissector ID must be 1..64 alphanumeric, '_' or '-' characters.");
    }
    Ok(clean)
}

/// Loads built-in folder manifests (`dissectors/<id>/manifest.json`) layered with user
/// folder overrides and custom dissectors under `~/.config/glassgate/dissectors/<id>/manifest.json`.
pub fn load_dissector_catalog(dissectors_dir: &Path) -> Vec<DissectorMeta> {
    let mut by_id: HashMap<String, DissectorMeta> = registered_dissectors()
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();

    if let Ok(entries) = fs::read_dir(dissectors_dir) {
        for entry in entries.flatten() {
            let dir_path = entry.path();
            if !dir_path.is_dir() {
                continue;
            }
            let manifest_path = dir_path.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(mut meta) = serde_json::from_str::<DissectorMeta>(&raw) else {
                continue;
            };
            if meta.id.trim().is_empty() {
                if let Some(stem) = dir_path.file_name().and_then(|s| s.to_str()) {
                    meta.id = stem.to_string();
                }
            }
            let id_key = meta.id.trim().to_ascii_lowercase();
            if id_key.is_empty() {
                continue;
            }
            meta.id = id_key.clone();
            if let Some(existing) = by_id.get_mut(&id_key) {
                existing.enabled = meta.enabled;
                if !meta.name.trim().is_empty() {
                    existing.name = meta.name;
                }
                if !meta.description.trim().is_empty() {
                    existing.description = meta.description;
                }
                if meta.priority > 0 {
                    existing.priority = meta.priority;
                }
                if !meta.hosts.is_empty() {
                    existing.hosts = meta.hosts;
                }
                if !meta.paths.is_empty() {
                    existing.paths = meta.paths;
                }
                existing.folder = Some(dir_path.display().to_string());
            } else {
                meta.builtin = false;
                meta.folder = Some(dir_path.display().to_string());
                if meta.priority == 0 {
                    meta.priority = 25;
                }
                if meta.category.trim().is_empty() {
                    meta.category = "custom".to_string();
                }
                by_id.insert(id_key, meta);
            }
        }
    }

    let mut out: Vec<DissectorMeta> = by_id.into_values().collect();
    out.sort_by_key(|m| (m.priority, m.id.clone()));
    out
}

pub fn set_dissector_enabled(
    dissectors_dir: &Path,
    id: &str,
    enabled: bool,
) -> Result<(DissectorMeta, Vec<DissectorMeta>)> {
    let clean_id = sanitize_dissector_id(id)?;
    let catalog = load_dissector_catalog(dissectors_dir);
    let Some(mut target) = catalog.into_iter().find(|d| d.id == clean_id) else {
        anyhow::bail!("Unknown dissector '{id}'");
    };
    target.enabled = enabled;
    let folder = dissectors_dir.join(&clean_id);
    fs::create_dir_all(&folder)?;
    let manifest_path = folder.join("manifest.json");
    target.folder = Some(folder.display().to_string());
    let pretty = serde_json::to_string_pretty(&target)?;
    atomic_write_text(&manifest_path, &format!("{pretty}\n"), 0o644)?;
    let updated = load_dissector_catalog(dissectors_dir);
    Ok((target, updated))
}

pub fn upsert_dissector_folder(
    dissectors_dir: &Path,
    mut entry: DissectorMeta,
) -> Result<(DissectorMeta, Vec<DissectorMeta>)> {
    let clean_id = sanitize_dissector_id(&entry.id)?;
    entry.id = clean_id.clone();
    if entry.name.trim().is_empty() {
        entry.name = clean_id.clone();
    }
    if entry.category.trim().is_empty() {
        entry.category = "custom".to_string();
    }
    if entry.priority == 0 {
        entry.priority = 25;
    }
    let builtins = registered_dissectors();
    entry.builtin = builtins.iter().any(|b| b.id == clean_id);
    let folder = dissectors_dir.join(&clean_id);
    fs::create_dir_all(&folder)?;
    entry.folder = Some(folder.display().to_string());
    let manifest_path = folder.join("manifest.json");
    let pretty = serde_json::to_string_pretty(&entry)?;
    atomic_write_text(&manifest_path, &format!("{pretty}\n"), 0o644)?;
    let updated = load_dissector_catalog(dissectors_dir);
    Ok((entry, updated))
}

pub fn delete_dissector_folder(dissectors_dir: &Path, id: &str) -> Result<Vec<DissectorMeta>> {
    let clean_id = sanitize_dissector_id(id)?;
    let folder = dissectors_dir.join(&clean_id);
    if !folder.exists() {
        anyhow::bail!("No user dissector override/folder exists for '{id}'");
    }
    fs::remove_dir_all(&folder)?;
    Ok(load_dissector_catalog(dissectors_dir))
}

pub fn load_or_seed_custom_rules(path: &Path) -> Result<(CustomRulesFile, String)> {
    if !path.exists() {
        atomic_write_text(path, DEFAULT_CUSTOM_RULES_JSON, 0o644)?;
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let parsed: CustomRulesFile = serde_json::from_str(&raw)
        .with_context(|| format!("parse custom dissector rules {}", path.display()))?;
    Ok((parsed, raw))
}

pub fn save_custom_rules(raw_json: &str, path: &Path) -> Result<CustomRulesFile> {
    let parsed: CustomRulesFile =
        serde_json::from_str(raw_json).map_err(|e| anyhow::anyhow!("Invalid JSON syntax: {e}"))?;
    let pretty = serde_json::to_string_pretty(&parsed)?;
    atomic_write_text(path, &format!("{pretty}\n"), 0o644)?;
    Ok(parsed)
}

fn run_plugin(plugin_id: &str, inp: &DissectionInput<'_>) -> Value {
    match plugin_id {
        "clearcut" => clearcut::dissect(inp),
        "otlp_telemetry" => otlp_telemetry::dissect(inp),
        "connect_rpc" => connect_rpc::dissect(inp),
        "qoder_cosy" => qoder_cosy::dissect(inp),
        "llm_api" => llm_api::dissect(inp),
        "google_checkin" => google_checkin::dissect(inp),
        "google_rpc" => google_rpc::dissect(inp),
        "ws_frames" => ws_frames::dissect(inp),
        "oauth_jwt" => oauth_jwt::dissect(inp),
        "form_git" => form_git::dissect(inp),
        _ => generic::dissect(inp),
    }
}

#[allow(dead_code)]
pub fn dissect_flow(inp: &DissectionInput<'_>, custom_rules: &[CustomRule]) -> Value {
    dissect_flow_with_catalog(inp, custom_rules, &[])
}

pub fn dissect_flow_with_catalog(
    inp: &DissectionInput<'_>,
    custom_rules: &[CustomRule],
    catalog: &[DissectorMeta],
) -> Value {
    let disabled: HashSet<&str> = catalog
        .iter()
        .filter(|d| !d.enabled)
        .map(|d| d.id.as_str())
        .collect();
    let is_enabled = |id: &str| !disabled.contains(id);

    // 1. Check user custom rules (dissector_rules.json) first
    for rule in custom_rules {
        if !is_enabled(&rule.plugin) {
            continue;
        }
        let host_ok =
            rule.hosts.is_empty() || rule.hosts.iter().any(|h| matches_domain(inp.host, h));
        let path_ok = rule.paths.is_empty()
            || rule
                .paths
                .iter()
                .any(|p| inp.path.starts_with(p) || inp.path.contains(p));
        if host_ok && path_ok {
            let mut res = run_plugin(&rule.plugin, inp);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("custom_rule".to_string(), Value::String(rule.name.clone()));
            }
            return res;
        }
    }

    // 2. Check declarative custom folder dissectors (`~/.config/glassgate/dissectors/<id>/manifest.json`)
    for d in catalog {
        if d.builtin || !d.enabled || (d.hosts.is_empty() && d.paths.is_empty()) {
            continue;
        }
        let host_ok =
            d.hosts.is_empty() || d.hosts.iter().any(|h| matches_domain(inp.host, h));
        let path_ok = d.paths.is_empty()
            || d.paths
                .iter()
                .any(|p| inp.path.starts_with(p) || inp.path.contains(p));
        if host_ok && path_ok {
            let target_plugin = d.delegate_plugin.as_deref().unwrap_or("generic");
            let mut res = run_plugin(target_plugin, inp);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("dissector".to_string(), Value::String(d.id.clone()));
                obj.insert("custom_dissector".to_string(), Value::String(d.name.clone()));
            }
            return res;
        }
    }

    // 3. Built-in priority order (<1ms inline Rust dissectors), honoring enable/disable state
    if is_enabled("clearcut") && clearcut::matches(inp) {
        return clearcut::dissect(inp);
    }
    if is_enabled("otlp_telemetry") && otlp_telemetry::matches(inp) {
        return otlp_telemetry::dissect(inp);
    }
    if is_enabled("connect_rpc") && connect_rpc::matches(inp) {
        return connect_rpc::dissect(inp);
    }
    if is_enabled("qoder_cosy") && qoder_cosy::matches(inp) {
        return qoder_cosy::dissect(inp);
    }
    if is_enabled("llm_api") && llm_api::matches(inp) {
        return llm_api::dissect(inp);
    }
    if is_enabled("google_checkin") && google_checkin::matches(inp) {
        return google_checkin::dissect(inp);
    }
    if is_enabled("google_rpc") && google_rpc::matches(inp) {
        return google_rpc::dissect(inp);
    }
    if is_enabled("ws_frames") && ws_frames::matches(inp) {
        return ws_frames::dissect(inp);
    }
    if is_enabled("oauth_jwt") && oauth_jwt::matches(inp) {
        return oauth_jwt::dissect(inp);
    }
    if is_enabled("form_git") && form_git::matches(inp) {
        return form_git::dissect(inp);
    }
    if is_enabled("generic") {
        generic::dissect(inp)
    } else {
        serde_json::json!({
            "dissector": "disabled",
            "protocol": "HTTP",
            "category": "http",
            "confidence": 0.0,
            "summary": format!("Dissection disabled · {} {}", inp.method, inp.host),
            "fields": {},
        })
    }
}
