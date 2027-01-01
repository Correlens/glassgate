pub mod clearcut;
pub mod codec_plugin;
pub mod connect_rpc;
pub mod form_git;
pub mod generic;
pub mod google_checkin;
pub mod google_rpc;
pub mod llm_api;
pub mod oauth_jwt;
pub mod otlp_telemetry;
pub mod protobuf_wire;
pub mod statsig_telemetry;
pub mod ws_frames;

use crate::config::atomic_write_text;
use crate::dissectors::codec_plugin::{
    AuthTokenSpec, HeaderMatchSpec, RequestCodecSpec, ResponseCodecSpec, build_b64_reverse_table,
    dissect_declarative_codec, header_rule_matches, looks_custom_b64_encoded,
};
use crate::dissectors::connect_rpc::GrpcMethodSpec;
use crate::dissectors::protobuf_wire::{SchemaMap, parse_schema_json};
use crate::policy::matches_domain;
use anyhow::{Context, Result};
use dashmap::DashMap;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const DEFAULT_CUSTOM_RULES_JSON: &str = include_str!("../../assets/schemas/custom_rules.json");

#[derive(RustEmbed)]
#[folder = "dissectors"]
struct EmbeddedDissectorManifests;

#[derive(RustEmbed)]
#[folder = "plugins/dissectors"]
struct EmbeddedOptionalPlugins;

static PLUGIN_SCHEMA_CACHE: OnceLock<DashMap<String, Arc<SchemaMap>>> = OnceLock::new();

fn load_cached_plugin_schema(folder: Option<&str>, schema_file: Option<&str>) -> Option<Arc<SchemaMap>> {
    let folder_str = folder?;
    let schema_rel = schema_file?;
    if schema_rel.contains("..") || Path::new(schema_rel).is_absolute() {
        return None;
    }
    let full_path = Path::new(folder_str).join(schema_rel);
    let key = full_path.display().to_string();
    let cache = PLUGIN_SCHEMA_CACHE.get_or_init(DashMap::new);
    if let Some(hit) = cache.get(&key) {
        return Some(hit.clone());
    }
    let raw = fs::read_to_string(&full_path).ok()?;
    let parsed = Arc::new(parse_schema_json(&raw));
    if cache.len() > 128 {
        cache.clear();
    }
    cache.insert(key, parsed.clone());
    Some(parsed)
}

pub fn invalidate_plugin_schema_cache() {
    if let Some(cache) = PLUGIN_SCHEMA_CACHE.get() {
        cache.clear();
    }
}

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_headers: Vec<HeaderMatchSpec>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub match_encoded_body: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate_plugin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_file: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grpc_methods: BTreeMap<String, GrpcMethodSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_codec: Option<RequestCodecSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_spec: Option<AuthTokenSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extract_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_codec: Option<ResponseCodecSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub default_fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OptionalDissectorPluginInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub priority: u32,
    pub description: String,
    pub installed: bool,
    pub enabled: bool,
    pub files: Vec<String>,
}

static CORE_DISSECTOR_CATALOG: OnceLock<Vec<DissectorMeta>> = OnceLock::new();

fn cached_core_dissectors() -> &'static [DissectorMeta] {
    CORE_DISSECTOR_CATALOG.get_or_init(|| {
        let mut items = Vec::new();
        for path in EmbeddedDissectorManifests::iter() {
            if !path.ends_with("manifest.json") {
                continue;
            }
            if let Some(file) = EmbeddedDissectorManifests::get(&path)
                && let Ok(mut meta) = serde_json::from_slice::<DissectorMeta>(&file.data)
            {
                meta.builtin = true;
                if meta.folder.is_none() {
                    meta.folder = Some(format!("dissectors/{}", meta.id));
                }
                items.push(meta);
            }
        }
        items.sort_by_key(|m| (m.priority, m.id.clone()));
        items
    })
}

/// Core protocol dissectors compiled into Glasstap (vendor-neutral).
pub fn registered_dissectors() -> Vec<DissectorMeta> {
    cached_core_dissectors().to_vec()
}

/// Lists optional vendor/ecosystem dissector plugins bundled in `plugins/dissectors/*`
/// (not active in core unless explicitly installed into `~/.config/glasstap/dissectors/`).
pub fn list_optional_dissector_plugins(dissectors_dir: &Path) -> Vec<OptionalDissectorPluginInfo> {
    let active = load_dissector_catalog(dissectors_dir);
    let mut by_id: BTreeMap<String, (DissectorMeta, Vec<String>)> = BTreeMap::new();

    for path in EmbeddedOptionalPlugins::iter() {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() < 2 {
            continue;
        }
        let pid = parts[0].to_string();
        let rel_file = parts[1..].join("/");
        let entry = by_id
            .entry(pid.clone())
            .or_insert_with(|| (DissectorMeta::default(), Vec::new()));
        entry.1.push(rel_file.clone());
        if rel_file == "manifest.json"
            && let Some(file) = EmbeddedOptionalPlugins::get(&path)
            && let Ok(meta) = serde_json::from_slice::<DissectorMeta>(&file.data)
        {
            entry.0 = meta;
        }
    }

    let mut out = Vec::new();
    for (pid, (meta, mut files)) in by_id {
        if meta.id.is_empty() {
            continue;
        }
        files.sort();
        let installed_entry = active.iter().find(|d| d.id == meta.id && !d.builtin);
        out.push(OptionalDissectorPluginInfo {
            id: pid,
            name: meta.name,
            category: meta.category,
            priority: meta.priority,
            description: meta.description,
            installed: installed_entry.is_some(),
            enabled: installed_entry.is_some_and(|d| d.enabled),
            files,
        });
    }
    out.sort_by_key(|p| (p.priority, p.id.clone()));
    out
}

/// Installs an optional dissector plugin either by catalog ID (from `plugins/dissectors/<id>`)
/// or from a local filesystem directory/manifest path into `dissectors_dir/<id>/`.
pub fn install_dissector_plugin(
    dissectors_dir: &Path,
    source_or_id: &str,
) -> Result<(DissectorMeta, Vec<DissectorMeta>)> {
    let src_trimmed = source_or_id.trim();
    let candidate_path = Path::new(src_trimmed);

    // 1. Local directory or manifest.json file path
    if candidate_path.exists() {
        let src_dir = if candidate_path.is_file() {
            candidate_path
                .parent()
                .ok_or_else(|| anyhow::anyhow!("invalid manifest path '{src_trimmed}'"))?
        } else {
            candidate_path
        };
        let manifest_path = if candidate_path.is_file() {
            candidate_path.to_path_buf()
        } else {
            src_dir.join("manifest.json")
        };
        let raw = fs::read_to_string(&manifest_path)
            .with_context(|| format!("read plugin manifest {}", manifest_path.display()))?;
        let mut meta: DissectorMeta = serde_json::from_str(&raw)
            .with_context(|| format!("parse plugin manifest {}", manifest_path.display()))?;
        let clean_id = sanitize_dissector_id(&meta.id)?;
        meta.id = clean_id.clone();
        meta.builtin = false;

        let dst_dir = dissectors_dir.join(&clean_id);
        fs::create_dir_all(&dst_dir)?;
        // Copy auxiliary files (e.g. schema.json) from src_dir if different from dst_dir
        if src_dir.canonicalize().ok() != dst_dir.canonicalize().ok()
            && let Ok(entries) = fs::read_dir(src_dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && let Some(fname) = p.file_name().and_then(|s| s.to_str())
                    && fname != "manifest.json"
                {
                    let content = fs::read_to_string(&p)
                        .with_context(|| format!("read plugin asset {}", p.display()))?;
                    atomic_write_text(&dst_dir.join(fname), &content, 0o644)?;
                }
            }
        }
        meta.folder = Some(dst_dir.display().to_string());
        let pretty = serde_json::to_string_pretty(&meta)?;
        atomic_write_text(&dst_dir.join("manifest.json"), &format!("{pretty}\n"), 0o644)?;
        invalidate_plugin_schema_cache();
        let catalog = load_dissector_catalog(dissectors_dir);
        return Ok((meta, catalog));
    }

    // 2. Embedded optional plugin ID from `plugins/dissectors/<id>/`
    let clean_id = sanitize_dissector_id(src_trimmed)?;
    let prefix = format!("{clean_id}/");
    let matching_files: Vec<String> = EmbeddedOptionalPlugins::iter()
        .filter(|p| p.starts_with(&prefix))
        .map(|p| p.to_string())
        .collect();
    if matching_files.is_empty() {
        anyhow::bail!(
            "Dissector plugin '{src_trimmed}' not found (pass a plugin ID from `gtap dissectors plugins` or a directory containing manifest.json)"
        );
    }

    let dst_dir = dissectors_dir.join(&clean_id);
    fs::create_dir_all(&dst_dir)?;
    for rel in &matching_files {
        let sub = &rel[prefix.len()..];
        if sub.contains('/') || sub.contains("..") {
            continue;
        }
        if let Some(asset) = EmbeddedOptionalPlugins::get(rel) {
            let text = std::str::from_utf8(&asset.data)
                .with_context(|| format!("UTF-8 asset {rel}"))?;
            atomic_write_text(&dst_dir.join(sub), text, 0o644)?;
        }
    }
    invalidate_plugin_schema_cache();
    let catalog = load_dissector_catalog(dissectors_dir);
    let installed = catalog
        .iter()
        .find(|d| d.id == clean_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("installed plugin '{clean_id}' missing valid manifest.json"))?;
    Ok((installed, catalog))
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

/// Loads built-in core folder manifests (`dissectors/<id>/manifest.json`) layered with user
/// folder overrides and installed plugins under `~/.config/glasstap/dissectors/<id>/manifest.json`.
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
            if meta.id.trim().is_empty()
                && let Some(stem) = dir_path.file_name().and_then(|s| s.to_str())
            {
                meta.id = stem.to_string();
            }
            let Ok(id_key) = sanitize_dissector_id(&meta.id) else {
                continue;
            };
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
                if !meta.exclude_paths.is_empty() {
                    existing.exclude_paths = meta.exclude_paths;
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
    invalidate_plugin_schema_cache();
    let updated = load_dissector_catalog(dissectors_dir);
    Ok((entry, updated))
}

pub fn delete_dissector_folder(dissectors_dir: &Path, id: &str) -> Result<Vec<DissectorMeta>> {
    let clean_id = sanitize_dissector_id(id)?;
    let folder: PathBuf = dissectors_dir.join(&clean_id);
    if !folder.exists() {
        anyhow::bail!("No user dissector override/plugin folder exists for '{id}'");
    }
    fs::remove_dir_all(&folder)?;
    invalidate_plugin_schema_cache();
    Ok(load_dissector_catalog(dissectors_dir))
}

pub fn load_or_seed_custom_rules(path: &Path) -> Result<(CustomRulesFile, String)> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_write_text(path, DEFAULT_CUSTOM_RULES_JSON, 0o644)?;
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("read custom dissector rules {}", path.display()))?;
    let parsed: CustomRulesFile = serde_json::from_str(&raw)
        .with_context(|| format!("parse custom dissector rules {}", path.display()))?;
    Ok((parsed, raw))
}

pub fn save_custom_rules(raw_json: &str, path: &Path) -> Result<CustomRulesFile> {
    let parsed: CustomRulesFile =
        serde_json::from_str(raw_json).context("Invalid JSON for custom dissector rules")?;
    atomic_write_text(path, raw_json, 0o644)?;
    Ok(parsed)
}

fn builtin_matches(id: &str, inp: &DissectionInput<'_>) -> bool {
    match id {
        "clearcut" => clearcut::matches(inp),
        "otlp_telemetry" => otlp_telemetry::matches(inp),
        "statsig_telemetry" => statsig_telemetry::matches(inp),
        "connect_rpc" => connect_rpc::matches(inp),
        "llm_api" => llm_api::matches(inp),
        "google_checkin" => google_checkin::matches(inp),
        "google_rpc" => google_rpc::matches(inp),
        "ws_frames" => ws_frames::matches(inp),
        "oauth_jwt" => oauth_jwt::matches(inp),
        "form_git" => form_git::matches(inp),
        "generic" => true,
        _ => false,
    }
}

fn run_plugin(plugin_id: &str, inp: &DissectionInput<'_>) -> Value {
    match plugin_id {
        "clearcut" => clearcut::dissect(inp),
        "otlp_telemetry" => otlp_telemetry::dissect(inp),
        "statsig_telemetry" => statsig_telemetry::dissect(inp),
        "connect_rpc" => connect_rpc::dissect(inp),
        "llm_api" => llm_api::dissect(inp),
        "google_checkin" => google_checkin::dissect(inp),
        "google_rpc" => google_rpc::dissect(inp),
        "ws_frames" => ws_frames::dissect(inp),
        "oauth_jwt" => oauth_jwt::dissect(inp),
        "form_git" => form_git::dissect(inp),
        _ => generic::dissect(inp),
    }
}

fn plugin_entry_matches(d: &DissectorMeta, inp: &DissectionInput<'_>) -> bool {
    let path_low = inp.path.to_ascii_lowercase();
    if d.exclude_paths
        .iter()
        .any(|ex| !ex.is_empty() && path_low.starts_with(&ex.to_ascii_lowercase()))
    {
        return false;
    }

    let has_selectors = !d.hosts.is_empty()
        || !d.paths.is_empty()
        || !d.match_headers.is_empty()
        || d.match_encoded_body;
    if !has_selectors {
        return false;
    }

    let header_hit = !d.match_headers.is_empty()
        && d.match_headers
            .iter()
            .any(|hr| header_rule_matches(inp.req_headers, hr));
    if header_hit {
        return true;
    }

    let host_ok = d.hosts.is_empty() || d.hosts.iter().any(|h| matches_domain(inp.host, h));
    if !host_ok {
        return false;
    }

    let path_ok = d.paths.is_empty()
        || d.paths
            .iter()
            .any(|p| inp.path.starts_with(p) || inp.path.contains(p));
    if path_ok && (!d.paths.is_empty() || !d.hosts.is_empty()) {
        // When `match_encoded_body` is also set alongside hosts+paths, allow either path match
        // OR encoded-body match on those hosts (e.g. `?Encode=1` on arbitrary subpaths).
        if !d.paths.is_empty() {
            return true;
        }
        if !d.match_encoded_body {
            return true;
        }
    }

    if d.match_encoded_body {
        if path_low.contains("encode=1") {
            return true;
        }
        if let Some(ref rc) = d.request_codec
            && rc.kind == "custom_b64_thirds_rotation"
        {
            let pad = rc.padding_char.as_bytes().first().copied().unwrap_or(b'=');
            if let Some(tbl) = build_b64_reverse_table(rc.alphabet.as_bytes(), pad)
                && looks_custom_b64_encoded(inp.req_body, &tbl)
            {
                return true;
            }
        }
    }

    false
}

fn execute_plugin_entry(d: &DissectorMeta, inp: &DissectionInput<'_>) -> Value {
    // 1. Declarative custom codec plugin (e.g. custom base64/zstd request + token + SSE envelope)
    if d.request_codec.is_some()
        || d.response_codec.is_some()
        || d.auth_token_spec.is_some()
        || !d.extract_headers.is_empty()
    {
        return dissect_declarative_codec(
            &d.id,
            &d.name,
            &d.category,
            d.protocol.as_deref(),
            &d.default_fields,
            d.auth_token_spec.as_ref(),
            &d.extract_headers,
            d.request_codec.as_ref(),
            d.response_codec.as_ref(),
            inp,
        );
    }

    // 2. Schema-driven gRPC / Connect-RPC plugin (`delegate_plugin = "connect_rpc"` + `schema_file`)
    let target_plugin = d.delegate_plugin.as_deref().unwrap_or("generic");
    let mut res = if target_plugin == "connect_rpc" && d.schema_file.is_some() {
        let schema_arc = load_cached_plugin_schema(d.folder.as_deref(), d.schema_file.as_deref());
        let methods = (!d.grpc_methods.is_empty()).then_some(&d.grpc_methods);
        connect_rpc::dissect_with_schema(
            inp,
            schema_arc.as_deref(),
            methods,
            d.protocol.as_deref().or(Some(d.name.as_str())),
        )
    } else {
        run_plugin(target_plugin, inp)
    };

    if let Some(obj) = res.as_object_mut() {
        obj.insert("dissector".to_string(), Value::String(d.id.clone()));
        obj.insert("custom_dissector".to_string(), Value::String(d.name.clone()));
        if let Some(ref proto) = d.protocol {
            obj.insert("protocol".to_string(), Value::String(proto.clone()));
        }
    }
    res
}

#[cfg(test)]
pub fn dissect_flow(inp: &DissectionInput<'_>, custom_rules: &[CustomRule]) -> Value {
    dissect_flow_with_catalog(inp, custom_rules, &[])
}

pub fn dissect_flow_with_catalog(
    inp: &DissectionInput<'_>,
    custom_rules: &[CustomRule],
    catalog: &[DissectorMeta],
) -> Value {
    let active_catalog: &[DissectorMeta] = if catalog.is_empty() {
        cached_core_dissectors()
    } else {
        catalog
    };

    let disabled: HashSet<&str> = active_catalog
        .iter()
        .filter(|d| !d.enabled)
        .map(|d| d.id.as_str())
        .collect();
    let is_enabled = |id: &str| !disabled.contains(id);

    // 1. Check user custom rules (`dissector_rules.json`) first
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
            if let Some(d) = active_catalog
                .iter()
                .find(|d| !d.builtin && d.id == rule.plugin)
            {
                let mut res = execute_plugin_entry(d, inp);
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("custom_rule".to_string(), Value::String(rule.name.clone()));
                }
                return res;
            }
            let mut res = run_plugin(&rule.plugin, inp);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("custom_rule".to_string(), Value::String(rule.name.clone()));
            }
            return res;
        }
    }

    // 2. Evaluate all enabled dissectors (both core built-ins and installed folder plugins)
    //    strictly in priority-sorted order (`(priority, id)`).
    let mut ordered: Vec<&DissectorMeta> = active_catalog.iter().filter(|d| d.enabled).collect();
    ordered.sort_by_key(|d| (d.priority, d.id.as_str()));

    for d in ordered {
        if d.builtin {
            // Optional user host/path narrowing on a built-in override
            if !d.hosts.is_empty() && !d.hosts.iter().any(|h| matches_domain(inp.host, h)) {
                continue;
            }
            if !d.paths.is_empty()
                && !d
                    .paths
                    .iter()
                    .any(|p| inp.path.starts_with(p) || inp.path.contains(p))
            {
                continue;
            }
            if d.id == "generic" {
                return generic::dissect(inp);
            }
            if builtin_matches(&d.id, inp) {
                return run_plugin(&d.id, inp);
            }
        } else if plugin_entry_matches(d, inp) {
            return execute_plugin_entry(d, inp);
        }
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
