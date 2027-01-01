use crate::config::{AppConfig, AppPaths, LoggingMode, atomic_write_text};
use crate::fingerprints::{
    DlpCatalogFile, DlpCatalogState, FingerprintHit, FingerprintRule, compile_dlp_catalog,
    evaluate_fingerprints, validate_dlp_detector,
};
use crate::policy::{EgressPolicy, evaluate_policy};
use crate::rewrite::RewriteHit;
use crate::time_util::{now_compact_local, now_rfc3339, now_unix_secs_u32};
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};

pub const ROUTER_FLOW_BODY_MAX_BYTES: usize = 2048;

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let end = s.floor_char_boundary(max_bytes);
    s[..end].to_string()
}

pub fn unix_epoch_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouterFlowEntry {
    pub ts: f64,
    pub app: String,
    pub app_resolved: bool,
    pub attribution_source: String,
    pub host: String,
    pub dest_ip: String,
    pub dest_port: u16,
    pub method: String,
    pub path: String,
    pub url: String,
    pub status: u16,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub tls: bool,
    pub tls_passthrough: bool,
    pub req_body: String,
    pub resp_body: String,
}

impl RouterFlowEntry {
    pub fn from_flow_record(flow: &FlowRecord) -> Self {
        let ts = if flow.ts_epoch > 0.0 {
            flow.ts_epoch
        } else {
            unix_epoch_secs_f64()
        };
        let host = if !flow.host.is_empty() {
            flow.host.clone()
        } else {
            flow.dst_ip.clone()
        };
        let app = if !host.is_empty() {
            host.clone()
        } else {
            "?".to_string()
        };

        let is_dns = flow.method.eq_ignore_ascii_case("DNS") || flow.proto.eq_ignore_ascii_case("DNS");
        let is_tls_tunnel = flow.proto.eq_ignore_ascii_case("TLS-TUNNEL");
        let is_handshake_err =
            flow.method.eq_ignore_ascii_case("HANDSHAKE") || flow.verdict == "TLS_ERROR";

        let (method, path, url, status, tls, tls_passthrough, req_body, resp_body) = if is_dns {
            (
                "DNS".to_string(),
                String::new(),
                String::new(),
                0,
                false,
                false,
                String::new(),
                String::new(),
            )
        } else if is_tls_tunnel {
            (
                String::new(),
                String::new(),
                String::new(),
                0,
                true,
                false,
                truncate_utf8_bytes(&flow.req_body_preview, ROUTER_FLOW_BODY_MAX_BYTES),
                truncate_utf8_bytes(&flow.resp_body_preview, ROUTER_FLOW_BODY_MAX_BYTES),
            )
        } else if flow.passthrough {
            let is_tls = flow.proto.starts_with("TLS")
                || flow.scheme.eq_ignore_ascii_case("https")
                || flow.scheme.eq_ignore_ascii_case("tls");
            (
                if is_tls {
                    "TLS-PASSTHROUGH".to_string()
                } else {
                    String::new()
                },
                String::new(),
                String::new(),
                0,
                is_tls,
                is_tls,
                String::new(),
                String::new(),
            )
        } else if is_handshake_err {
            (
                "TLS-ERROR".to_string(),
                String::new(),
                String::new(),
                0,
                true,
                false,
                String::new(),
                String::new(),
            )
        } else {
            let is_tls = matches!(
                flow.scheme.to_ascii_lowercase().as_str(),
                "https" | "wss" | "tls"
            ) || flow.proto.eq_ignore_ascii_case("WSS");
            let scheme = if flow.scheme.is_empty() {
                if is_tls { "https" } else { "http" }
            } else {
                flow.scheme.as_str()
            };
            let path = if flow.path.is_empty() {
                "/".to_string()
            } else {
                flow.path.clone()
            };
            let url = format_http_url(scheme, &host, flow.dst_port, &path);
            (
                flow.method.clone(),
                path,
                url,
                flow.status_code,
                is_tls,
                false,
                truncate_utf8_bytes(&flow.req_body_preview, ROUTER_FLOW_BODY_MAX_BYTES),
                truncate_utf8_bytes(&flow.resp_body_preview, ROUTER_FLOW_BODY_MAX_BYTES),
            )
        };

        Self {
            ts,
            app,
            app_resolved: false,
            attribution_source: "router".to_string(),
            host,
            dest_ip: flow.dst_ip.clone(),
            dest_port: flow.dst_port,
            method,
            path,
            url,
            status,
            bytes_up: flow.req_bytes as u64,
            bytes_down: flow.resp_bytes as u64,
            tls,
            tls_passthrough,
            req_body,
            resp_body,
        }
    }
}

fn format_http_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
    if host.is_empty() {
        return String::new();
    }
    let is_default_port = port == 0
        || (matches!(scheme, "http" | "ws") && port == 80)
        || (matches!(scheme, "https" | "wss") && port == 443);
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if is_default_port {
        format!("{scheme}://{formatted_host}{path}")
    } else {
        format!("{scheme}://{formatted_host}:{port}{path}")
    }
}

/// Append-only (`O_APPEND`) NDJSON writer for `--flows-jsonl`.
/// Degrades gracefully by logging a warning to stderr if the target path is unwritable.
pub struct FlowsJsonlWriter {
    path: PathBuf,
    file: Mutex<Option<BufWriter<File>>>,
    warned: AtomicBool,
}

impl FlowsJsonlWriter {
    pub fn new(path: PathBuf) -> Arc<Self> {
        let mut warned = false;
        let file = match open_flows_append(&path) {
            Ok(f) => Some(BufWriter::new(f)),
            Err(e) => {
                eprintln!("[warn] flows.jsonl unwritable ({}): {e}", path.display());
                warned = true;
                None
            }
        };
        Arc::new(Self {
            path,
            file: Mutex::new(file),
            warned: AtomicBool::new(warned),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_entry(&self, entry: &RouterFlowEntry) {
        let Ok(line) = serde_json::to_string(entry) else {
            return;
        };
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            match open_flows_append(&self.path) {
                Ok(f) => {
                    *guard = Some(BufWriter::new(f));
                    self.warned.store(false, Ordering::Relaxed);
                }
                Err(e) => {
                    if !self.warned.swap(true, Ordering::Relaxed) {
                        eprintln!(
                            "[warn] flows.jsonl unwritable ({}): {e}",
                            self.path.display()
                        );
                    }
                    return;
                }
            }
        }
        if let Some(ref mut f) = *guard
            && let Err(e) = writeln!(f, "{line}").and_then(|()| f.flush())
        {
            if !self.warned.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "[warn] flows.jsonl write failed ({}): {e}",
                    self.path.display()
                );
            }
            *guard = None;
        }
    }
}

fn open_private_append(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(f)
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(f)
}

fn open_flows_append(path: &Path) -> std::io::Result<File> {
    open_private_append(path)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultFlowTaint {
    pub audit_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub path_hint: String,
    pub process_chain: String,
    #[serde(default)]
    pub dlp_tags: Vec<String>,
    pub granted_at_epoch: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowRecord {
    pub id: String,
    pub timestamp: String,
    pub ts_epoch: f64,
    pub proto: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub sni: String,
    pub path: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub src_port: u16,
    pub process: String,
    pub pid: u32,
    pub uid: Option<u32>,
    pub container: Option<String>,
    pub status_code: u16,
    pub duration_ms: u64,
    pub req_bytes: usize,
    pub resp_bytes: usize,
    pub verdict: String,
    pub rule_name: String,
    pub reason: String,
    pub req_headers: Vec<(String, String)>,
    pub resp_headers: Vec<(String, String)>,
    pub req_body_preview: String,
    pub resp_body_preview: String,
    pub req_body_b64: Option<String>,
    pub resp_body_b64: Option<String>,
    pub dlp_alerts: Vec<String>,
    pub rewrites: Vec<RewriteHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_fingerprints: Vec<FingerprintHit>,
    pub dissection: Option<Value>,
    pub pinned: bool,
    pub passthrough: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_taint: Option<VaultFlowTaint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointSummary {
    pub process: String,
    pub rule_name: String,
    pub domain: String,
    pub policy_status: String,
    pub requests: usize,
    pub blocked: usize,
    pub rewritten: usize,
    pub dlp_alerts: usize,
    pub up_bytes: usize,
    pub down_bytes: usize,
    pub up_down_ratio: f64,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSummary {
    pub total_flows: usize,
    pub ring_size: usize,
    pub ring_capacity: usize,
    pub archived_flows: usize,
    pub blocked_flows: usize,
    pub rewritten_flows: usize,
    pub dlp_flows: usize,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub logging_mode: LoggingMode,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowQuery {
    pub q: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub process: Option<String>,
    pub verdict: Option<String>,
    pub method: Option<String>,
    pub dissector: Option<String>,
    pub status_code: Option<u16>,
    pub rewritten_only: bool,
    pub min_up: usize,
    pub limit: usize,
    pub mask_secrets: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AiDecisionItem {
    pub id: String,
    pub flow_id: String,
    pub timestamp: String,
    pub status: String, // "queued" | "running" | "completed" | "failed"
    pub process: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub verdict: String,
    pub provider: String,
    pub model: String,
    pub calibrated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default)]
    pub auto_enforced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_action_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspicion_prob: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_action: Option<String>,
    #[serde(default)]
    pub action_probabilities: std::collections::BTreeMap<String, f64>,
    pub summary: String,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct Inner {
    flows: VecDeque<FlowRecord>,
    ring_capacity: usize,
    max_archived: usize,
    logging_mode: LoggingMode,
    rewrite_hits: VecDeque<RewriteHit>,
    ai_decisions: VecDeque<AiDecisionItem>,
    total_flows: usize,
    blocked_flows: usize,
    rewritten_flows: usize,
    dlp_flows: usize,
    total_up_bytes: u64,
    total_down_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcapRecordingStatus {
    pub active: bool,
    pub file: Option<String>,
    pub rel_path: Option<String>,
    pub full_path: Option<String>,
    pub started_at: Option<String>,
    pub packet_count: u64,
    pub bytes_written: u64,
}

struct ActivePcapRecorder {
    file_name: String,
    rel_path: String,
    full_path: PathBuf,
    started_at: String,
    writer: BufWriter<File>,
    packet_count: u64,
    bytes_written: u64,
}

enum PersistJob {
    RecordFlow {
        flow: Box<FlowRecord>,
        archive: bool,
        max_archived: usize,
        violation: bool,
        rewrite_hits: bool,
    },
    ArchiveOnly {
        flow: Box<FlowRecord>,
        max_archived: usize,
    },
    AiDecision {
        item: Box<AiDecisionItem>,
    },
    Flush(std::sync::mpsc::SyncSender<()>),
}

pub struct FlowCollector {
    inner: RwLock<Inner>,
    paths: AppPaths,
    tx: broadcast::Sender<Value>,
    pcap: Arc<Mutex<Option<ActivePcapRecorder>>>,
    archived_files: Arc<Mutex<VecDeque<PathBuf>>>,
    fingerprint_rules: RwLock<Vec<FingerprintRule>>,
    bg_eval_tx: RwLock<Option<mpsc::Sender<FlowRecord>>>,
    flows_jsonl: RwLock<Option<Arc<FlowsJsonlWriter>>>,
    persist_tx: Option<std::sync::mpsc::SyncSender<PersistJob>>,
    vault_taints: dashmap::DashMap<u32, VaultFlowTaint>,
}

const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
const VAULT_TAINT_TTL_SECS: u64 = 900;

pub fn rotate_log_if_needed(path: &Path, max_bytes: u64) {
    if let Ok(meta) = fs::metadata(path)
        && meta.len() >= max_bytes {
            let rotated = path.with_extension(
                path.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| format!("{e}.1"))
                    .unwrap_or_else(|| "1".to_string()),
            );
            let _ = fs::rename(path, rotated);
        }
}

fn init_archived_files_queue(dir: &Path) -> VecDeque<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return VecDeque::new();
    };
    let mut files: Vec<_> = entries
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .filter_map(|e| {
            let mtime = e.metadata().ok()?.modified().ok()?;
            Some((mtime, e.path()))
        })
        .collect();
    files.sort_by_key(|(t, _)| *t);
    files.into_iter().map(|(_, p)| p).collect()
}

struct CompiledDlpEngine {
    patterns: Vec<(String, Regex)>,
    regex_set: RegexSet,
    state: DlpCatalogState,
}

static DLP_ENGINE: OnceLock<RwLock<Arc<CompiledDlpEngine>>> = OnceLock::new();

fn build_compiled_dlp_engine(custom_file: Option<&DlpCatalogFile>) -> Arc<CompiledDlpEngine> {
    let state = compile_dlp_catalog(custom_file);
    let mut patterns = Vec::new();
    let mut exprs = Vec::new();
    for d in &state.active_detectors {
        if !d.enabled {
            continue;
        }
        if let Ok(rx) = validate_dlp_detector(d) {
            exprs.push(d.pattern.clone());
            patterns.push((d.id.clone(), rx));
        }
    }
    let regex_set = RegexSet::new(&exprs).unwrap_or_else(|_| RegexSet::empty());
    Arc::new(CompiledDlpEngine {
        patterns,
        regex_set,
        state,
    })
}

fn current_dlp_engine() -> Arc<CompiledDlpEngine> {
    let lock = DLP_ENGINE.get_or_init(|| RwLock::new(build_compiled_dlp_engine(None)));
    lock.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn reload_dlp_engine(custom_file: Option<&DlpCatalogFile>) -> DlpCatalogState {
    let built = build_compiled_dlp_engine(custom_file);
    let st = built.state.clone();
    let lock = DLP_ENGINE.get_or_init(|| RwLock::new(built.clone()));
    *lock.write().unwrap_or_else(|e| e.into_inner()) = built;
    st
}

pub fn current_dlp_catalog_state() -> DlpCatalogState {
    current_dlp_engine().state.clone()
}

pub fn scan_dlp(headers: &[(String, String)], body_preview: &str) -> Vec<String> {
    let max_slice = body_preview.floor_char_boundary(32_768);
    let mut combined = String::with_capacity(max_slice + 1024);
    for (k, v) in headers {
        combined.push_str(k);
        combined.push_str(": ");
        combined.push_str(v);
        combined.push('\n');
    }
    combined.push_str(&body_preview[..max_slice]);

    let engine = current_dlp_engine();
    engine
        .regex_set
        .matches(&combined)
        .into_iter()
        .filter_map(|idx| engine.patterns.get(idx).map(|(label, _)| label.clone()))
        .collect()
}

pub fn mask_secret_text(s: &str) -> String {
    let engine = current_dlp_engine();
    if !engine.regex_set.is_match(s) {
        return s.to_string();
    }
    let mut out = s.to_string();
    for (label, rx) in &engine.patterns {
        out = rx
            .replace_all(&out, format!("[REDACTED:{label}]").as_str())
            .into_owned();
    }
    out
}

pub fn mask_json_value(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(mask_secret_text(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(mask_json_value).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "authorization"
                        | "cookie"
                        | "set-cookie"
                        | "x-api-key"
                        | "x-goog-api-key"
                        | "api_key"
                        | "apikey"
                        | "client_secret"
                        | "refresh_token"
                        | "access_token"
                        | "id_token"
                        | "password"
                        | "private_key"
                ) {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(k.clone(), mask_json_value(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub fn mask_flow(mut flow: FlowRecord) -> FlowRecord {
    flow.req_headers = flow
        .req_headers
        .into_iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("cookie")
                || k.eq_ignore_ascii_case("x-api-key")
                || k.eq_ignore_ascii_case("x-goog-api-key")
                || k.eq_ignore_ascii_case("proxy-authorization")
            {
                (k, "[REDACTED]".to_string())
            } else {
                (k, mask_secret_text(&v))
            }
        })
        .collect();
    flow.resp_headers = flow
        .resp_headers
        .into_iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("set-cookie") {
                (k, "[REDACTED]".to_string())
            } else {
                (k, mask_secret_text(&v))
            }
        })
        .collect();
    flow.path = mask_secret_text(&flow.path);
    flow.reason = mask_secret_text(&flow.reason);
    flow.req_body_preview = mask_secret_text(&flow.req_body_preview);
    flow.resp_body_preview = mask_secret_text(&flow.resp_body_preview);
    flow.req_body_b64 = None;
    flow.resp_body_b64 = None;
    flow.rewrites = flow.rewrites.into_iter().map(mask_rewrite_hit).collect();
    for fp in &mut flow.matched_fingerprints {
        fp.excerpt = mask_secret_text(&fp.excerpt);
    }
    flow.dissection = flow.dissection.as_ref().map(mask_json_value);
    flow
}

pub fn mask_rewrite_hit(mut hit: RewriteHit) -> RewriteHit {
    hit.path = mask_secret_text(&hit.path);
    hit.before_snippet = mask_secret_text(&hit.before_snippet);
    hit.after_snippet = mask_secret_text(&hit.after_snippet);
    hit.matched_samples = hit
        .matched_samples
        .into_iter()
        .map(|s| mask_secret_text(&s))
        .collect();
    hit.replaced_samples = hit
        .replaced_samples
        .into_iter()
        .map(|s| mask_secret_text(&s))
        .collect();
    hit
}

pub fn mask_ai_decision_item(mut item: AiDecisionItem) -> AiDecisionItem {
    item.path = mask_secret_text(&item.path);
    item.summary = mask_secret_text(&item.summary);
    item.enforced_action_detail = item
        .enforced_action_detail
        .map(|d| mask_secret_text(&d));
    item.error = item.error.map(|e| mask_secret_text(&e));
    item
}

impl FlowCollector {
    pub fn new(
        paths: AppPaths,
        ring_capacity: usize,
        max_archived: usize,
        mode: LoggingMode,
    ) -> Arc<Self> {
        let (tx, _) = broadcast::channel(512);
        let mut rewrite_hits = VecDeque::new();
        // Reload historical rewrite hits if present
        if let Ok(raw) = fs::read_to_string(&paths.rewrite_hits_log) {
            for line in raw.lines().rev().take(200) {
                if let Ok(hit) = serde_json::from_str::<RewriteHit>(line) {
                    rewrite_hits.push_front(hit);
                }
            }
        }
        let mut ai_decisions = VecDeque::new();
        let ai_log = paths.logs_dir.join("ai-decisions.jsonl");
        if let Ok(raw) = fs::read_to_string(&ai_log) {
            for line in raw.lines().rev().take(200) {
                if let Ok(item) = serde_json::from_str::<AiDecisionItem>(line) {
                    ai_decisions.push_front(item);
                }
            }
        }
        let archived_queue = init_archived_files_queue(&paths.archive_flows_dir);
        let pcap = Arc::new(Mutex::new(None));
        let archived_files = Arc::new(Mutex::new(archived_queue));
        let persist_tx = Some(spawn_persist_worker(
            paths.clone(),
            pcap.clone(),
            archived_files.clone(),
        ));
        Arc::new(Self {
            inner: RwLock::new(Inner {
                flows: VecDeque::with_capacity(ring_capacity.max(32)),
                ring_capacity: ring_capacity.max(32),
                max_archived: max_archived.max(50),
                logging_mode: mode,
                rewrite_hits,
                ai_decisions,
                total_flows: 0,
                blocked_flows: 0,
                rewritten_flows: 0,
                dlp_flows: 0,
                total_up_bytes: 0,
                total_down_bytes: 0,
            }),
            paths,
            tx,
            pcap,
            archived_files,
            fingerprint_rules: RwLock::new(Vec::new()),
            bg_eval_tx: RwLock::new(None),
            flows_jsonl: RwLock::new(None),
            persist_tx,
            vault_taints: dashmap::DashMap::new(),
        })
    }

    /// Headless collector for container router mode: pure in-memory ring buffer +
    /// append-only `flows.jsonl` writer, with zero XDG/disk history reads.
    pub fn new_router(flows_jsonl: Arc<FlowsJsonlWriter>, ring_capacity: usize) -> Arc<Self> {
        let (tx, _) = broadcast::channel(256);
        let cfg = AppConfig {
            config_dir: Some("/nonexistent-router-cfg".to_string()),
            cache_dir: Some("/nonexistent-router-cache".to_string()),
            ..Default::default()
        };
        let paths = AppPaths::resolve(&cfg);
        Arc::new(Self {
            inner: RwLock::new(Inner {
                flows: VecDeque::with_capacity(ring_capacity.max(32)),
                ring_capacity: ring_capacity.max(32),
                max_archived: 50,
                logging_mode: LoggingMode::Memory,
                rewrite_hits: VecDeque::new(),
                ai_decisions: VecDeque::new(),
                total_flows: 0,
                blocked_flows: 0,
                rewritten_flows: 0,
                dlp_flows: 0,
                total_up_bytes: 0,
                total_down_bytes: 0,
            }),
            paths,
            tx,
            pcap: Arc::new(Mutex::new(None)),
            archived_files: Arc::new(Mutex::new(VecDeque::new())),
            fingerprint_rules: RwLock::new(Vec::new()),
            bg_eval_tx: RwLock::new(None),
            flows_jsonl: RwLock::new(Some(flows_jsonl)),
            persist_tx: None,
            vault_taints: dashmap::DashMap::new(),
        })
    }

    pub fn set_fingerprint_rules(&self, rules: Vec<FingerprintRule>) {
        if let Ok(mut g) = self.fingerprint_rules.write() {
            *g = rules;
        }
    }

    pub fn set_background_eval_sender(&self, sender: mpsc::Sender<FlowRecord>) {
        if let Ok(mut g) = self.bg_eval_tx.write() {
            *g = Some(sender);
        }
    }

    pub fn broadcast_event(&self, ev: Value) {
        let _ = self.tx.send(ev);
    }

    pub fn list_flows_full(&self, limit: usize, mask: bool) -> Vec<FlowRecord> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.flows
            .iter()
            .rev()
            .take(limit.clamp(1, 2000))
            .map(|f| if mask { mask_flow(f.clone()) } else { f.clone() })
            .collect()
    }

    pub fn recordings_dir(&self) -> PathBuf {
        self.paths.captures_dir.join("recordings")
    }

    pub fn pcap_recording_status(&self) -> PcapRecordingStatus {
        let guard = self.pcap.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(rec) => PcapRecordingStatus {
                active: true,
                file: Some(rec.file_name.clone()),
                rel_path: Some(rec.rel_path.clone()),
                full_path: Some(rec.full_path.display().to_string()),
                started_at: Some(rec.started_at.clone()),
                packet_count: rec.packet_count,
                bytes_written: rec.bytes_written,
            },
            None => PcapRecordingStatus {
                active: false,
                file: None,
                rel_path: None,
                full_path: None,
                started_at: None,
                packet_count: 0,
                bytes_written: 0,
            },
        }
    }

    pub fn start_pcap_recording(&self, label: Option<&str>) -> anyhow::Result<PcapRecordingStatus> {
        let mut guard = self.pcap.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.as_ref() {
            return Ok(PcapRecordingStatus {
                active: true,
                file: Some(rec.file_name.clone()),
                rel_path: Some(rec.rel_path.clone()),
                full_path: Some(rec.full_path.display().to_string()),
                started_at: Some(rec.started_at.clone()),
                packet_count: rec.packet_count,
                bytes_written: rec.bytes_written,
            });
        }
        let rec_dir = self.recordings_dir();
        fs::create_dir_all(&rec_dir)?;
        let host = detect_hostname();
        let ts = now_compact_local();
        let clean_label: String = label
            .unwrap_or("")
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(32)
            .collect();
        let file_name = if clean_label.is_empty() {
            format!("{host}_{ts}.pcap")
        } else {
            format!("{host}_{clean_label}_{ts}.pcap")
        };
        let full_path = rec_dir.join(&file_name);
        let rel_path = format!("recordings/{file_name}");
        let mut writer = BufWriter::new(create_private_file(&full_path)?);
        // Standard little-endian libpcap global header (v2.4, snaplen 65535, LINKTYPE_ETHERNET=1)
        let mut hdr = Vec::with_capacity(24);
        hdr.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        hdr.extend_from_slice(&2u16.to_le_bytes());
        hdr.extend_from_slice(&4u16.to_le_bytes());
        hdr.extend_from_slice(&0i32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.extend_from_slice(&65535u32.to_le_bytes());
        hdr.extend_from_slice(&1u32.to_le_bytes());
        writer.write_all(&hdr)?;
        writer.flush()?;
        let started_at = now_rfc3339();
        let status = PcapRecordingStatus {
            active: true,
            file: Some(file_name.clone()),
            rel_path: Some(rel_path.clone()),
            full_path: Some(full_path.display().to_string()),
            started_at: Some(started_at.clone()),
            packet_count: 0,
            bytes_written: 24,
        };
        *guard = Some(ActivePcapRecorder {
            file_name,
            rel_path,
            full_path,
            started_at,
            writer,
            packet_count: 0,
            bytes_written: 24,
        });
        Ok(status)
    }

    pub fn stop_pcap_recording(&self) -> PcapRecordingStatus {
        self.flush_persistence();
        let mut guard = self.pcap.lock().unwrap_or_else(|e| e.into_inner());
        match guard.take() {
            Some(mut rec) => {
                let _ = rec.writer.flush();
                PcapRecordingStatus {
                    active: false,
                    file: Some(rec.file_name),
                    rel_path: Some(rec.rel_path),
                    full_path: Some(rec.full_path.display().to_string()),
                    started_at: Some(rec.started_at),
                    packet_count: rec.packet_count,
                    bytes_written: rec.bytes_written,
                }
            }
            None => PcapRecordingStatus {
                active: false,
                file: None,
                rel_path: None,
                full_path: None,
                started_at: None,
                packet_count: 0,
                bytes_written: 0,
            },
        }
    }

    fn write_flow_to_pcap(&self, flow: &FlowRecord) {
        persist_flow_to_pcap(&self.pcap, flow);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.tx.subscribe()
    }

    pub fn set_logging_mode(&self, mode: LoggingMode) {
        if let Ok(mut g) = self.inner.write() {
            g.logging_mode = mode;
        }
    }

    pub fn logging_mode(&self) -> LoggingMode {
        self.inner
            .read()
            .map(|g| g.logging_mode)
            .unwrap_or_default()
    }

    pub fn set_ring_capacity(&self, cap: usize) {
        let cap = cap.clamp(32, 20_000);
        if let Ok(mut g) = self.inner.write() {
            g.ring_capacity = cap;
            while g.flows.len() > cap {
                g.flows.pop_front();
            }
        }
    }

    pub fn ring_capacity(&self) -> usize {
        self.inner.read().map(|g| g.ring_capacity).unwrap_or(500)
    }

    pub fn clear_memory(&self) {
        if let Ok(mut g) = self.inner.write() {
            g.flows.clear();
        }
    }

    pub fn record_vault_taint(&self, pids: &[u32], taint: VaultFlowTaint) {
        let now = crate::vault::store::now_unix_secs();
        self.vault_taints
            .retain(|_, v| now.saturating_sub(v.granted_at_epoch) <= VAULT_TAINT_TTL_SECS);
        for &pid in pids {
            if pid > 1 {
                self.vault_taints.insert(pid, taint.clone());
            }
        }
    }

    pub fn lookup_vault_taint(&self, pid: u32) -> Option<VaultFlowTaint> {
        if pid <= 1 {
            return None;
        }
        let now = crate::vault::store::now_unix_secs();
        if let Some(hit) = self.vault_taints.get(&pid)
            && now.saturating_sub(hit.granted_at_epoch) <= VAULT_TAINT_TTL_SECS
        {
            return Some(hit.value().clone());
        }
        #[cfg(target_os = "linux")]
        {
            let mut cur = pid;
            for _ in 0..6 {
                let Ok(status) = fs::read_to_string(format!("/proc/{cur}/status")) else {
                    break;
                };
                let ppid = status
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("PPid:")
                            .and_then(|r| r.trim().parse::<u32>().ok())
                    })
                    .unwrap_or(0);
                if ppid <= 1 || ppid == cur {
                    break;
                }
                if let Some(hit) = self.vault_taints.get(&ppid)
                    && now.saturating_sub(hit.granted_at_epoch) <= VAULT_TAINT_TTL_SECS
                {
                    return Some(hit.value().clone());
                }
                cur = ppid;
            }
        }
        None
    }

    pub fn record(&self, mut flow: FlowRecord) {
        if flow.vault_taint.is_none() && flow.pid > 1 {
            flow.vault_taint = self.lookup_vault_taint(flow.pid);
        }
        if let Ok(fp_rules) = self.fingerprint_rules.read()
            && !fp_rules.is_empty() {
                let fp_hits = evaluate_fingerprints(&fp_rules, &flow);
                if !fp_hits.is_empty() {
                    flow.matched_fingerprints = fp_hits;
                }
            }
        let is_blocked = flow.verdict == "BLOCKED" || flow.verdict == "AUDIT_VIOLATION";
        let is_rewritten = !flow.rewrites.is_empty();
        let is_dlp = !flow.dlp_alerts.is_empty();
        let is_fp = !flow.matched_fingerprints.is_empty();
        let is_vault_tainted = flow.vault_taint.is_some();
        let is_flagged =
            is_blocked || is_rewritten || is_dlp || is_fp || is_vault_tainted || flow.pinned;

        let (mode, max_archived, live_stats) = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            g.total_flows += 1;
            if is_blocked {
                g.blocked_flows += 1;
            }
            if is_rewritten {
                g.rewritten_flows += 1;
            }
            if is_dlp {
                g.dlp_flows += 1;
            }
            g.total_up_bytes += flow.req_bytes as u64;
            g.total_down_bytes += flow.resp_bytes as u64;

            for hit in &flow.rewrites {
                g.rewrite_hits.push_back(hit.clone());
                if g.rewrite_hits.len() > 500 {
                    g.rewrite_hits.pop_front();
                }
            }

            g.flows.push_back(flow.clone());
            while g.flows.len() > g.ring_capacity {
                g.flows.pop_front();
            }
            (
                g.logging_mode,
                g.max_archived,
                serde_json::json!({
                    "total_flows": g.total_flows,
                    "blocked_flows": g.blocked_flows,
                    "rewritten_flows": g.rewritten_flows,
                    "dlp_flows": g.dlp_flows,
                }),
            )
        };

        // Selective disk persistence + PCAP session recording offloaded to background worker
        let (do_archive, do_violation, do_rewrites) = match mode {
            LoggingMode::Memory => (false, false, false),
            LoggingMode::Flagged => (is_flagged, is_blocked, is_rewritten),
            LoggingMode::Full => (true, is_blocked, is_rewritten),
        };
        let pcap_active = self
            .pcap
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        if do_archive || do_violation || do_rewrites || pcap_active {
            if let Some(ref ptx) = self.persist_tx {
                let job = PersistJob::RecordFlow {
                    flow: Box::new(flow.clone()),
                    archive: do_archive,
                    max_archived,
                    violation: do_violation,
                    rewrite_hits: do_rewrites,
                };
                if ptx.try_send(job).is_err() {
                    if do_archive {
                        let _ = self.archive_flow(&flow, max_archived);
                    }
                    if do_violation {
                        self.append_violation_log(&flow);
                    }
                    if do_rewrites {
                        self.append_rewrite_hits(&flow.rewrites);
                    }
                    self.write_flow_to_pcap(&flow);
                }
            } else {
                if do_archive {
                    let _ = self.archive_flow(&flow, max_archived);
                }
                if do_violation {
                    self.append_violation_log(&flow);
                }
                if do_rewrites {
                    self.append_rewrite_hits(&flow.rewrites);
                }
                self.write_flow_to_pcap(&flow);
            }
        }

        // Append to headless router NDJSON ledger if attached
        if let Ok(fj) = self.flows_jsonl.read()
            && let Some(ref writer) = *fj {
                let entry = RouterFlowEntry::from_flow_record(&flow);
                writer.write_entry(&entry);
            }

        // Non-blocking enqueue to offline background Semantic Decision Engine (if wired)
        if let Ok(bg) = self.bg_eval_tx.read()
            && let Some(ref sender) = *bg {
                let _ = sender.try_send(flow.clone());
            }

        // Broadcast compact live event + stats over WebSocket only when at least one subscriber is connected
        if self.tx.receiver_count() > 0 {
            let summary = flow_to_summary_json(&flow);
            let _ = self.tx.send(serde_json::json!({
                "type": "flow",
                "flow": summary,
                "stats": live_stats,
            }));
        }
    }

    /// Change the purpose of this captured flow only; never creates host-wide rules.
    pub fn classify_flow(&self, id: &str, category: &str) -> anyhow::Result<FlowRecord> {
        if !matches!(category, "ai_inference" | "ai_metadata" | "telemetry" | "auth" | "rpc" | "http" | "realtime" | "vcs") {
            anyhow::bail!("Unknown traffic category");
        }
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let flow = inner.flows.iter_mut().find(|f| f.id == id).ok_or_else(|| anyhow::anyhow!("Captured flow not in memory"))?;
        let dis = flow.dissection.get_or_insert_with(|| serde_json::json!({"dissector":"generic"}));
        let obj = dis.as_object_mut().ok_or_else(|| anyhow::anyhow!("Invalid dissection"))?;
        obj.insert("category".into(), serde_json::json!(category));
        obj.insert("classification_source".into(), serde_json::json!("user"));
        let snapshot = flow.clone();
        let max = inner.max_archived;
        drop(inner);
        self.archive_flow(&snapshot, max)?;
        Ok(snapshot)
    }

    pub fn pin_flow(&self, id: &str, pinned: bool) -> Option<FlowRecord> {
        let mut found = None;
        let max_arch;
        {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            max_arch = g.max_archived;
            for f in g.flows.iter_mut() {
                if f.id == id {
                    f.pinned = pinned;
                    found = Some(f.clone());
                    break;
                }
            }
        }
        if let Some(ref f) = found
            && pinned
        {
            if let Some(ref ptx) = self.persist_tx {
                if ptx
                    .try_send(PersistJob::ArchiveOnly {
                        flow: Box::new(f.clone()),
                        max_archived: max_arch,
                    })
                    .is_err()
                {
                    let _ = self.archive_flow(f, max_arch);
                }
            } else {
                let _ = self.archive_flow(f, max_arch);
            }
        }
        found
    }

    /// Blocks briefly until queued background disk persistence jobs (archive JSON, violation/rewrite logs, PCAP) complete.
    pub fn flush_persistence(&self) {
        if let Some(ref ptx) = self.persist_tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if ptx.send(PersistJob::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(std::time::Duration::from_secs(5));
            }
        }
    }

    fn archive_flow(&self, flow: &FlowRecord, max_archived: usize) -> anyhow::Result<()> {
        persist_archive_flow(&self.paths, &self.archived_files, flow, max_archived)
    }

    fn append_violation_log(&self, flow: &FlowRecord) {
        persist_violation_log(&self.paths, flow);
    }

    fn append_rewrite_hits(&self, hits: &[RewriteHit]) {
        persist_rewrite_hits(&self.paths, hits);
    }

    pub fn get_flow(&self, id: &str, mask: bool) -> Option<FlowRecord> {
        let in_mem = {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            g.flows.iter().rev().find(|f| f.id == id).cloned()
        };
        let flow = in_mem.or_else(|| self.load_archived_flow(id))?;
        Some(if mask { mask_flow(flow) } else { flow })
    }

    fn load_archived_flow(&self, id: &str) -> Option<FlowRecord> {
        let safe_id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if safe_id.is_empty() {
            return None;
        }
        let path = self.paths.archive_flows_dir.join(format!("{safe_id}.json"));
        if !path.exists() {
            self.flush_persistence();
        }
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str::<FlowRecord>(&raw).ok()
    }

    pub fn query_flow_records(&self, q: &FlowQuery) -> Vec<FlowRecord> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let q_lower =
            q.q.as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
        let q_regex =
            q.q.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| {
                    regex::RegexBuilder::new(s)
                        .case_insensitive(true)
                        .size_limit(2 * 1024 * 1024)
                        .dfa_size_limit(2 * 1024 * 1024)
                        .build()
                        .ok()
                });
        let limit = if q.limit == 0 { 250 } else { q.limit.min(2000) };

        let matches_query = |f: &FlowRecord| -> bool {
            if let Some(ref h) = q.host {
                let h_trim = h.trim();
                if !h_trim.is_empty() {
                    let hl = h_trim.to_ascii_lowercase();
                    let fh = f.host.to_ascii_lowercase();
                    let fsni = f.sni.to_ascii_lowercase();
                    if !fh.contains(&hl)
                        && !fsni.contains(&hl)
                        && !crate::policy::matches_domain(&f.host, h_trim)
                    {
                        return false;
                    }
                }
            }
            if let Some(ref pth) = q.path {
                let p_trim = pth.trim();
                if !p_trim.is_empty() {
                    let pl = p_trim.to_ascii_lowercase();
                    if !f.path.to_ascii_lowercase().contains(&pl)
                        && !crate::policy::matches_path(&f.path, p_trim)
                    {
                        return false;
                    }
                }
            }
            if let Some(code) = q.status_code
                && code > 0
                && f.status_code != code
            {
                return false;
            }
            if let Some(ref p) = q.process {
                let p_trim = p.trim();
                if !p_trim.is_empty()
                    && !f.process.eq_ignore_ascii_case(p_trim)
                    && !f
                        .process
                        .to_ascii_lowercase()
                        .contains(&p_trim.to_ascii_lowercase())
                {
                    return false;
                }
            }
            if let Some(ref v) = q.verdict
                && !v.is_empty()
            {
                if v.eq_ignore_ascii_case("REWRITTEN") {
                    if f.rewrites.is_empty() {
                        return false;
                    }
                } else if v.eq_ignore_ascii_case("DLP_ALERT") {
                    if f.dlp_alerts.is_empty() {
                        return false;
                    }
                } else if !f.verdict.eq_ignore_ascii_case(v) {
                    return false;
                }
            }
            if let Some(ref m) = q.method
                && !m.is_empty()
                && !f.method.eq_ignore_ascii_case(m)
            {
                return false;
            }
            if let Some(ref d) = q.dissector
                && !d.is_empty()
            {
                let fd = f
                    .dissection
                    .as_ref()
                    .and_then(|v| v.get("dissector"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !fd.eq_ignore_ascii_case(d) {
                    return false;
                }
            }
            if q.rewritten_only && f.rewrites.is_empty() {
                return false;
            }
            if q.min_up > 0 && f.req_bytes < q.min_up {
                return false;
            }
            if let Some(ref ql) = q_lower
                && !flow_matches_deep_search(f, ql, q_regex.as_ref())
            {
                return false;
            }
            true
        };

        let mut out = Vec::new();
        let mut seen_ids = std::collections::HashSet::new();
        for f in g.flows.iter().rev() {
            if !matches_query(f) {
                continue;
            }
            seen_ids.insert(f.id.clone());
            let rec = if q.mask_secrets {
                mask_flow(f.clone())
            } else {
                f.clone()
            };
            out.push(rec);
            if out.len() >= limit {
                break;
            }
        }
        drop(g);

        let has_filter = q_lower.is_some()
            || q.host.as_ref().is_some_and(|s| !s.trim().is_empty())
            || q.path.as_ref().is_some_and(|s| !s.trim().is_empty())
            || q.process.as_ref().is_some_and(|s| !s.trim().is_empty())
            || q.verdict.as_ref().is_some_and(|s| !s.trim().is_empty())
            || q.method.as_ref().is_some_and(|s| !s.trim().is_empty())
            || q.dissector.as_ref().is_some_and(|s| !s.trim().is_empty())
            || q.status_code.is_some_and(|c| c > 0)
            || q.rewritten_only
            || q.min_up > 0;

        if has_filter && out.len() < limit {
            const MAX_ARCHIVE_SCAN_FILES: usize = 500;
            let queued_paths: Vec<PathBuf> = self
                .archived_files
                .lock()
                .map(|q| q.iter().rev().take(MAX_ARCHIVE_SCAN_FILES).cloned().collect())
                .unwrap_or_default();
            for path in queued_paths {
                if out.len() >= limit {
                    break;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if seen_ids.contains(stem) {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(f) = serde_json::from_str::<FlowRecord>(&raw) else {
                    continue;
                };
                if seen_ids.contains(&f.id) || !matches_query(&f) {
                    continue;
                }
                seen_ids.insert(f.id.clone());
                let rec = if q.mask_secrets { mask_flow(f) } else { f };
                out.push(rec);
            }
        }
        out
    }

    pub fn query_flows(&self, q: &FlowQuery) -> Vec<Value> {
        self.query_flow_records(q)
            .iter()
            .map(flow_to_summary_json)
            .collect()
    }

    pub fn list_processes(&self) -> Vec<String> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut set: Vec<String> = g
            .flows
            .iter()
            .map(|f| f.process.clone())
            .filter(|p| !p.is_empty())
            .collect();
        set.sort();
        set.dedup();
        set
    }

    pub fn rewrite_hits(&self, limit: usize) -> Vec<RewriteHit> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.rewrite_hits
            .iter()
            .rev()
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }

    pub fn clear_rewrite_hits(&self) {
        if let Ok(mut g) = self.inner.write() {
            g.rewrite_hits.clear();
        }
        let _ = fs::write(&self.paths.rewrite_hits_log, "");
    }

    pub fn upsert_ai_decision(&self, item: AiDecisionItem) {
        let mode = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = g
                .ai_decisions
                .iter_mut()
                .find(|d| d.id == item.id || d.flow_id == item.flow_id)
            {
                *existing = item.clone();
            } else {
                g.ai_decisions.push_back(item.clone());
                while g.ai_decisions.len() > 300 {
                    g.ai_decisions.pop_front();
                }
            }
            g.logging_mode
        };

        if mode != LoggingMode::Memory && (item.status == "completed" || item.status == "failed") {
            let job = PersistJob::AiDecision {
                item: Box::new(item.clone()),
            };
            if let Some(ref tx) = self.persist_tx {
                if tx.try_send(job).is_err() {
                    persist_ai_decision(&self.paths, &item);
                }
            } else {
                persist_ai_decision(&self.paths, &item);
            }
        }

        if self.tx.receiver_count() > 0 {
            let _ = self.tx.send(serde_json::json!({
                "type": "ai_decision",
                "item": item,
            }));
        }
    }

    pub fn ai_decisions(&self, limit: usize) -> Vec<AiDecisionItem> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.ai_decisions
            .iter()
            .rev()
            .take(limit.clamp(1, 300))
            .cloned()
            .collect()
    }

    pub fn clear_ai_decisions(&self) {
        if let Ok(mut g) = self.inner.write() {
            g.ai_decisions.clear();
        }
        let _ = fs::write(self.paths.logs_dir.join("ai-decisions.jsonl"), "");
    }

    pub fn endpoints(&self, policy: &EgressPolicy) -> Vec<EndpointSummary> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut agg: HashMap<(String, String), EndpointSummary> = HashMap::new();
        for f in &g.flows {
            let key = (f.process.clone(), f.host.clone());
            let entry = agg.entry(key).or_insert_with(|| {
                let ev = evaluate_policy(policy, &f.host, Some(&f.process), None, None);
                let policy_status = if ev.rule_name == "default_allow" || ev.rule_name == "disabled"
                {
                    "UNLISTED".to_string()
                } else if ev.allowed {
                    "WHITELISTED".to_string()
                } else {
                    "BLOCKED".to_string()
                };
                EndpointSummary {
                    process: f.process.clone(),
                    rule_name: ev.rule_name,
                    domain: f.host.clone(),
                    policy_status,
                    requests: 0,
                    blocked: 0,
                    rewritten: 0,
                    dlp_alerts: 0,
                    up_bytes: 0,
                    down_bytes: 0,
                    up_down_ratio: 0.0,
                    last_seen: f.timestamp.clone(),
                }
            });
            entry.requests += 1;
            if f.verdict == "BLOCKED" || f.verdict == "AUDIT_VIOLATION" {
                entry.blocked += 1;
            }
            if !f.rewrites.is_empty() {
                entry.rewritten += 1;
            }
            if !f.dlp_alerts.is_empty() {
                entry.dlp_alerts += 1;
            }
            entry.up_bytes += f.req_bytes;
            entry.down_bytes += f.resp_bytes;
            entry.last_seen = f.timestamp.clone();
        }
        let mut list: Vec<EndpointSummary> = agg
            .into_values()
            .map(|mut e| {
                e.up_down_ratio = if e.down_bytes == 0 {
                    if e.up_bytes > 0 {
                        e.up_bytes as f64
                    } else {
                        0.0
                    }
                } else {
                    ((e.up_bytes as f64 / e.down_bytes as f64) * 100.0).round() / 100.0
                };
                e
            })
            .collect();
        list.sort_by(|a, b| {
            b.requests
                .cmp(&a.requests)
                .then_with(|| b.up_bytes.cmp(&a.up_bytes))
        });
        list
    }

    pub fn stats(&self) -> StatsSummary {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let archived = self
            .archived_files
            .lock()
            .map(|q| q.len())
            .unwrap_or(0);
        StatsSummary {
            total_flows: g.total_flows,
            ring_size: g.flows.len(),
            ring_capacity: g.ring_capacity,
            archived_flows: archived,
            blocked_flows: g.blocked_flows,
            rewritten_flows: g.rewritten_flows,
            dlp_flows: g.dlp_flows,
            total_up_bytes: g.total_up_bytes,
            total_down_bytes: g.total_down_bytes,
            logging_mode: g.logging_mode,
        }
    }

    pub fn read_violation_log(&self, max_lines: usize) -> Vec<String> {
        self.flush_persistence();
        let Ok(raw) = fs::read_to_string(&self.paths.violations_log) else {
            return Vec::new();
        };
        let lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        let skip = lines.len().saturating_sub(max_lines);
        lines.into_iter().skip(skip).rev().collect()
    }
}

fn spawn_persist_worker(
    paths: AppPaths,
    pcap: Arc<Mutex<Option<ActivePcapRecorder>>>,
    archived_files: Arc<Mutex<VecDeque<PathBuf>>>,
) -> std::sync::mpsc::SyncSender<PersistJob> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<PersistJob>(1024);
    let _ = std::thread::Builder::new()
        .name("gtap-persist".into())
        .spawn(move || {
            while let Ok(job) = rx.recv() {
                match job {
                    PersistJob::RecordFlow {
                        flow,
                        archive,
                        max_archived,
                        violation,
                        rewrite_hits,
                    } => {
                        if archive {
                            let _ = persist_archive_flow(&paths, &archived_files, &flow, max_archived);
                        }
                        if violation {
                            persist_violation_log(&paths, &flow);
                        }
                        if rewrite_hits {
                            persist_rewrite_hits(&paths, &flow.rewrites);
                        }
                        persist_flow_to_pcap(&pcap, &flow);
                    }
                    PersistJob::ArchiveOnly { flow, max_archived } => {
                        let _ = persist_archive_flow(&paths, &archived_files, &flow, max_archived);
                    }
                    PersistJob::AiDecision { item } => {
                        persist_ai_decision(&paths, &item);
                    }
                    PersistJob::Flush(ack) => {
                        if let Ok(mut guard) = pcap.lock()
                            && let Some(rec) = guard.as_mut()
                        {
                            let _ = rec.writer.flush();
                        }
                        let _ = ack.send(());
                    }
                }
            }
        });
    tx
}

fn persist_archive_flow(
    paths: &AppPaths,
    archived_files: &Mutex<VecDeque<PathBuf>>,
    flow: &FlowRecord,
    max_archived: usize,
) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.archive_flows_dir)?;
    let safe_id: String = flow
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let dst = paths.archive_flows_dir.join(format!("{safe_id}.json"));
    let serialized = serde_json::to_string(flow)?;
    atomic_write_text(&dst, &serialized, 0o600)?;

    let mut q = archived_files.lock().unwrap_or_else(|e| e.into_inner());
    if !q.iter().any(|p| p == &dst) {
        q.push_back(dst);
    }
    while q.len() > max_archived {
        if let Some(old) = q.pop_front() {
            let _ = fs::remove_file(old);
        }
    }
    Ok(())
}

fn persist_violation_log(paths: &AppPaths, flow: &FlowRecord) {
    let _ = fs::create_dir_all(&paths.logs_dir);
    rotate_log_if_needed(&paths.violations_log, MAX_LOG_FILE_BYTES);
    if let Ok(mut f) = open_private_append(&paths.violations_log) {
        crate::config::chown_to_parent_dir_owner_if_root(&paths.violations_log);
        let _ = writeln!(
            f,
            "{} [{}] {}:{} -> {}{} ({}: {})",
            flow.timestamp,
            flow.verdict,
            flow.process,
            flow.pid,
            flow.host,
            flow.path,
            flow.rule_name,
            flow.reason
        );
    }
}

fn persist_rewrite_hits(paths: &AppPaths, hits: &[RewriteHit]) {
    let _ = fs::create_dir_all(&paths.logs_dir);
    rotate_log_if_needed(&paths.rewrite_hits_log, MAX_LOG_FILE_BYTES);
    if let Ok(mut f) = open_private_append(&paths.rewrite_hits_log) {
        for hit in hits {
            if let Ok(line) = serde_json::to_string(hit) {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

fn persist_ai_decision(paths: &AppPaths, item: &AiDecisionItem) {
    let _ = fs::create_dir_all(&paths.logs_dir);
    let ai_log = paths.logs_dir.join("ai-decisions.jsonl");
    rotate_log_if_needed(&ai_log, MAX_LOG_FILE_BYTES);
    if let Ok(mut f) = open_private_append(&ai_log)
        && let Ok(line) = serde_json::to_string(item)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn persist_flow_to_pcap(pcap: &Mutex<Option<ActivePcapRecorder>>, flow: &FlowRecord) {
    let mut guard = pcap.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = guard.as_mut() else { return };

    let dst_ip = flow
        .dst_ip
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(198, 18, 0, 1));
    let src_ip = Ipv4Addr::new(127, 0, 0, 1);
    let src_port = if flow.src_port == 0 {
        49152
    } else {
        flow.src_port
    };
    let dst_port = if flow.dst_port == 0 {
        80
    } else {
        flow.dst_port
    };

    let mut req_payload = format!(
        "{} {} HTTP/1.1\r\n",
        flow.method,
        if flow.path.is_empty() { "/" } else { &flow.path }
    );
    let mut has_host = false;
    for (k, v) in &flow.req_headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req_payload.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host && !flow.host.is_empty() {
        req_payload.push_str(&format!("Host: {}\r\n", flow.host));
    }
    req_payload.push_str(&format!(
        "X-Glasstap-Process: {} (pid {})\r\n",
        flow.process, flow.pid
    ));
    req_payload.push_str(&format!(
        "X-Glasstap-Verdict: {} ({})\r\n",
        flow.verdict, flow.rule_name
    ));
    req_payload.push_str("\r\n");
    req_payload.push_str(&flow.req_body_preview);

    let mut resp_payload = format!(
        "HTTP/1.1 {} {}\r\n",
        if flow.status_code == 0 { 200 } else { flow.status_code },
        if flow.verdict == "BLOCKED" { "Forbidden" } else { "OK" }
    );
    for (k, v) in &flow.resp_headers {
        resp_payload.push_str(&format!("{k}: {v}\r\n"));
    }
    resp_payload.push_str("\r\n");
    resp_payload.push_str(&flow.resp_body_preview);

    let ts_sec = flow.ts_epoch.trunc().max(0.0) as u32;
    let ts_usec = ((flow.ts_epoch.fract().max(0.0)) * 1_000_000.0) as u32;
    let req_bytes = req_payload.as_bytes();
    let resp_bytes = resp_payload.as_bytes();

    let mut c_seq: u32 = 1000;
    let mut s_seq: u32 = 5000;
    type TcpSegment<'a> = (Ipv4Addr, u16, Ipv4Addr, u16, u32, u32, u8, &'a [u8]);
    let frames: Vec<TcpSegment<'_>> = {
        let mut f = vec![
            (src_ip, src_port, dst_ip, dst_port, c_seq, 0, 0x02, &[][..]),
            (dst_ip, dst_port, src_ip, src_port, s_seq, c_seq + 1, 0x12, &[][..]),
            (src_ip, src_port, dst_ip, dst_port, c_seq + 1, s_seq + 1, 0x10, &[][..]),
        ];
        c_seq += 1;
        s_seq += 1;
        for chunk in req_bytes.chunks(1400) {
            f.push((src_ip, src_port, dst_ip, dst_port, c_seq, s_seq, 0x18, chunk));
            c_seq = c_seq.wrapping_add(chunk.len() as u32);
        }
        for chunk in resp_bytes.chunks(1400) {
            f.push((dst_ip, dst_port, src_ip, src_port, s_seq, c_seq, 0x18, chunk));
            s_seq = s_seq.wrapping_add(chunk.len() as u32);
        }
        f.push((src_ip, src_port, dst_ip, dst_port, c_seq, s_seq, 0x11, &[][..]));
        f
    };

    for (sip, sp, dip, dp, seq, ack, flags, payload) in frames {
        let pkt = build_eth_ipv4_tcp_frame(sip, sp, dip, dp, seq, ack, flags, payload);
        let len = pkt.len() as u32;
        let mut rec_hdr = [0u8; 16];
        rec_hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        rec_hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec_hdr[8..12].copy_from_slice(&len.to_le_bytes());
        rec_hdr[12..16].copy_from_slice(&len.to_le_bytes());
        if rec.writer.write_all(&rec_hdr).is_ok() && rec.writer.write_all(&pkt).is_ok() {
            rec.packet_count += 1;
            rec.bytes_written += 16 + pkt.len() as u64;
        }
    }
}

/// Pre- & post-dissection full-content search across headers, raw bodies, and decoded dissection JSON.
fn flow_matches_deep_search(f: &FlowRecord, q_lower: &str, rx: Option<&Regex>) -> bool {
    let hit = |s: &str| {
        if s.to_ascii_lowercase().contains(q_lower) {
            return true;
        }
        rx.is_some_and(|r| r.is_match(s))
    };
    if hit(&f.host)
        || hit(&f.sni)
        || hit(&f.path)
        || hit(&f.process)
        || hit(&f.dst_ip)
        || hit(&f.verdict)
        || hit(&f.rule_name)
        || hit(&f.reason)
        || hit(&f.req_body_preview)
        || hit(&f.resp_body_preview)
    {
        return true;
    }
    for (k, v) in &f.req_headers {
        if hit(k) || hit(v) {
            return true;
        }
    }
    for (k, v) in &f.resp_headers {
        if hit(k) || hit(v) {
            return true;
        }
    }
    for rw in &f.rewrites {
        if hit(&rw.rule_name)
            || hit(&rw.pattern)
            || hit(&rw.replacement)
            || hit(&rw.before_snippet)
            || hit(&rw.after_snippet)
        {
            return true;
        }
    }
    if let Some(ref dis) = f.dissection
        && let Ok(s) = serde_json::to_string(dis)
            && hit(&s) {
                return true;
            }
    for fp in &f.matched_fingerprints {
        if hit(&fp.rule_name) || hit(&fp.excerpt) {
            return true;
        }
    }
    false
}

fn parse_har_query_string(path: &str) -> Vec<Value> {
    let Some((_, qs)) = path.split_once('?') else {
        return Vec::new();
    };
    qs.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            serde_json::json!({ "name": k, "value": v })
        })
        .collect()
}

fn find_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn har_http_version(proto: &str) -> &'static str {
    let p = proto.to_ascii_lowercase();
    if p.contains("h2") || p.contains("2") {
        "HTTP/2.0"
    } else if p.contains("1.0") {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    }
}

/// Serializes captured `FlowRecord`s into a valid HAR 1.2 (HTTP Archive) JSON document.
/// When `mask_secrets` is `true`, each flow passes through `mask_flow` before serialization so
/// redacted credentials and secrets are never exported in plaintext.
pub fn to_har(
    flows: &[FlowRecord],
    creator_name: &str,
    creator_version: &str,
    mask_secrets: bool,
) -> Value {
    let entries: Vec<Value> = flows
        .iter()
        .map(|raw_flow| {
            let owned;
            let f = if mask_secrets {
                owned = mask_flow(raw_flow.clone());
                &owned
            } else {
                raw_flow
            };
            let scheme = if f.scheme.trim().is_empty() {
                "https"
            } else {
                f.scheme.as_str()
            };
            let path = if f.path.starts_with('/') {
                f.path.as_str()
            } else if f.path.is_empty() {
                "/"
            } else {
                f.path.as_str()
            };
            let default_port = if scheme.eq_ignore_ascii_case("http") {
                80
            } else {
                443
            };
            let authority = if f.dst_port != 0 && f.dst_port != default_port {
                format!("{}:{}", f.host, f.dst_port)
            } else {
                f.host.clone()
            };
            let url = if path.starts_with("http://") || path.starts_with("https://") {
                path.to_string()
            } else if path.starts_with('/') {
                format!("{scheme}://{authority}{path}")
            } else {
                format!("{scheme}://{authority}/{path}")
            };

            let http_ver = har_http_version(&f.proto);
            let req_headers: Vec<Value> = f
                .req_headers
                .iter()
                .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                .collect();
            let resp_headers: Vec<Value> = f
                .resp_headers
                .iter()
                .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                .collect();
            let req_mime = find_header_ci(&f.req_headers, "content-type")
                .unwrap_or("application/octet-stream");
            let resp_mime = find_header_ci(&f.resp_headers, "content-type")
                .unwrap_or("application/octet-stream");
            let redirect_url = find_header_ci(&f.resp_headers, "location").unwrap_or("");
            let status_text = http::StatusCode::from_u16(f.status_code)
                .ok()
                .and_then(|s| s.canonical_reason())
                .unwrap_or("");

            let mut request = serde_json::json!({
                "method": if f.method.is_empty() { "GET" } else { f.method.as_str() },
                "url": url,
                "httpVersion": http_ver,
                "cookies": [],
                "headers": req_headers,
                "queryString": parse_har_query_string(&f.path),
                "headersSize": -1,
                "bodySize": f.req_bytes as i64,
            });
            if !f.req_body_preview.is_empty() {
                request["postData"] = serde_json::json!({
                    "mimeType": req_mime,
                    "text": f.req_body_preview,
                });
            }

            let response = serde_json::json!({
                "status": f.status_code,
                "statusText": status_text,
                "httpVersion": http_ver,
                "cookies": [],
                "headers": resp_headers,
                "content": {
                    "size": f.resp_bytes as i64,
                    "mimeType": resp_mime,
                    "text": f.resp_body_preview,
                },
                "redirectURL": redirect_url,
                "headersSize": -1,
                "bodySize": f.resp_bytes as i64,
            });

            serde_json::json!({
                "startedDateTime": f.timestamp,
                "time": f.duration_ms,
                "request": request,
                "response": response,
                "cache": {},
                "timings": {
                    "send": 0,
                    "wait": f.duration_ms,
                    "receive": 0,
                },
                "serverIPAddress": f.dst_ip,
                "_glasstap": {
                    "id": f.id,
                    "process": f.process,
                    "pid": f.pid,
                    "verdict": f.verdict,
                    "rule_name": f.rule_name,
                    "dlp_alerts": f.dlp_alerts,
                    "rewrite_count": f.rewrites.len(),
                    "vault_tainted": f.vault_taint.is_some(),
                },
            })
        })
        .collect();

    serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": creator_name,
                "version": creator_version,
            },
            "pages": [],
            "entries": entries,
        }
    })
}

pub fn flow_to_summary_json(f: &FlowRecord) -> Value {
    let dissector_id = f
        .dissection
        .as_ref()
        .and_then(|v| v.get("dissector"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let dissector_summary = f
        .dissection
        .as_ref()
        .and_then(|v| v.get("summary"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let dissector_category = f
        .dissection
        .as_ref()
        .and_then(|v| v.get("category"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    serde_json::json!({
        "total_bytes": f.req_bytes.saturating_add(f.resp_bytes),
        "id": f.id,
        "timestamp": f.timestamp,
        "ts_epoch": f.ts_epoch,
        "proto": f.proto,
        "method": f.method,
        "scheme": f.scheme,
        "host": f.host,
        "sni": f.sni,
        "path": f.path,
        "dst_ip": f.dst_ip,
        "dst_port": f.dst_port,
        "process": f.process,
        "pid": f.pid,
        "container": f.container,
        "status_code": f.status_code,
        "duration_ms": f.duration_ms,
        "req_bytes": f.req_bytes,
        "resp_bytes": f.resp_bytes,
        "verdict": f.verdict,
        "rule_name": f.rule_name,
        "reason": f.reason,
        "dlp_alerts": f.dlp_alerts,
        "matched_fingerprints": f.matched_fingerprints,
        "rewrite_count": f.rewrites.len(),
        "dissector": dissector_id,
        "dissector_summary": dissector_summary,
        "dissector_category": dissector_category,
        "dissector_operation": f.dissection.as_ref().and_then(|d| d.get("operation")),
        "pinned": f.pinned,
        "passthrough": f.passthrough,
        "vault_tainted": f.vault_taint.is_some(),
        "vault_taint": f.vault_taint,
    })
}

fn detect_hostname() -> String {
    let raw = fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "host".to_string());
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if clean.is_empty() {
        "host".to_string()
    } else {
        clean
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        let word = u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
pub fn build_eth_ipv4_tcp_frame(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total_len = (20 + 20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);
    // Ethernet header (14 bytes): dst MAC, src MAC, EtherType 0x0800 (IPv4)
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&[0x08, 0x00]);

    // IPv4 header (20 bytes)
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[6] = 0x40; // Don't Fragment
    ip[8] = 64; // TTL
    ip[9] = 6; // TCP
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(&ip);

    // TCP header (20 bytes)
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&tcp);
    pkt.extend_from_slice(payload);
    pkt
}

fn append_pcap_record(out: &mut Vec<u8>, ts_sec: u32, ts_usec: u32, pkt: &[u8]) {
    let len = pkt.len() as u32;
    out.extend_from_slice(&ts_sec.to_le_bytes());
    out.extend_from_slice(&ts_usec.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(pkt);
}

fn pcap_global_header() -> [u8; 24] {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes());
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes());
    hdr[8..12].copy_from_slice(&0i32.to_le_bytes());
    hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
    hdr[16..20].copy_from_slice(&65535u32.to_le_bytes());
    hdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    hdr
}

#[allow(clippy::too_many_arguments)]
fn write_tcp_exchange_pcap(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    ts_sec: u32,
    ts_usec: u32,
    c2s_bytes: &[u8],
    s2c_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + c2s_bytes.len() + s2c_bytes.len() + 512);
    out.extend_from_slice(&pcap_global_header());

    let mut c_seq: u32 = 1000;
    let mut s_seq: u32 = 5000;
    let handshake = [
        (src_ip, src_port, dst_ip, dst_port, c_seq, 0u32, 0x02u8),
        (dst_ip, dst_port, src_ip, src_port, s_seq, c_seq + 1, 0x12u8),
        (
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            c_seq + 1,
            s_seq + 1,
            0x10u8,
        ),
    ];
    for (sip, sp, dip, dp, seq, ack, flags) in handshake {
        let pkt = build_eth_ipv4_tcp_frame(sip, sp, dip, dp, seq, ack, flags, &[]);
        append_pcap_record(&mut out, ts_sec, ts_usec, &pkt);
    }
    c_seq = c_seq.wrapping_add(1);
    s_seq = s_seq.wrapping_add(1);

    for chunk in c2s_bytes.chunks(1400) {
        let pkt = build_eth_ipv4_tcp_frame(
            src_ip, src_port, dst_ip, dst_port, c_seq, s_seq, 0x18, chunk,
        );
        append_pcap_record(&mut out, ts_sec, ts_usec, &pkt);
        c_seq = c_seq.wrapping_add(chunk.len() as u32);
    }
    for chunk in s2c_bytes.chunks(1400) {
        let pkt = build_eth_ipv4_tcp_frame(
            dst_ip, dst_port, src_ip, src_port, s_seq, c_seq, 0x18, chunk,
        );
        append_pcap_record(&mut out, ts_sec, ts_usec, &pkt);
        s_seq = s_seq.wrapping_add(chunk.len() as u32);
    }
    let fin = build_eth_ipv4_tcp_frame(
        src_ip, src_port, dst_ip, dst_port, c_seq, s_seq, 0x11, &[],
    );
    append_pcap_record(&mut out, ts_sec, ts_usec, &fin);
    out
}

/// Synthesize a single-flow `.pcap` byte buffer suitable for on-demand Tier 2 Wireshark/`sharkd`
/// dissection. Uses binary `req_body_b64`/`resp_body_b64` when available and port 80 for
/// decrypted HTTP exchanges so Wireshark applies its full L7 HTTP/JSON/Protobuf/MIME tree.
pub fn synthesize_flow_pcap_bytes(flow: &FlowRecord) -> Vec<u8> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

    let dst_ip = flow
        .dst_ip
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(198, 18, 0, 1));
    let src_ip = Ipv4Addr::new(127, 0, 0, 1);
    let src_port = if flow.src_port == 0 {
        49152
    } else {
        flow.src_port
    };
    let ts_sec = flow.ts_epoch.trunc().max(0.0) as u32;
    let ts_usec = ((flow.ts_epoch.fract().max(0.0)) * 1_000_000.0) as u32;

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

    // Raw TCP/TLS-passthrough flows preserve original destination port & raw wire bytes
    if flow.passthrough || flow.method.eq_ignore_ascii_case("TUNNEL") {
        let dst_port = if flow.dst_port == 0 { 443 } else { flow.dst_port };
        return write_tcp_exchange_pcap(
            src_ip, src_port, dst_ip, dst_port, ts_sec, ts_usec, &req_body, &resp_body,
        );
    }

    // Decrypted HTTP exchange: emit valid HTTP/1.1 on port 80 so Wireshark's L7 HTTP dissector runs
    let mut req_wire = Vec::with_capacity(512 + req_body.len());
    let path = if flow.path.is_empty() { "/" } else { &flow.path };
    let method = if flow.method.is_empty() { "GET" } else { &flow.method };
    let _ = write!(req_wire, "{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    for (k, v) in &flow.req_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "content-length" || kl == "transfer-encoding" || kl == "content-encoding" {
            continue;
        }
        if kl == "host" {
            has_host = true;
        }
        let _ = write!(req_wire, "{k}: {v}\r\n");
    }
    if !has_host && !flow.host.is_empty() {
        let _ = write!(req_wire, "Host: {}\r\n", flow.host);
    }
    let _ = write!(
        req_wire,
        "X-Glasstap-Process: {} (pid {})\r\nX-Glasstap-Original-Port: {}\r\nContent-Length: {}\r\n\r\n",
        flow.process,
        flow.pid,
        flow.dst_port,
        req_body.len()
    );
    req_wire.extend_from_slice(&req_body);

    let mut resp_wire = Vec::with_capacity(512 + resp_body.len());
    let status = if flow.status_code == 0 { 200 } else { flow.status_code };
    let reason = if flow.verdict == "BLOCKED" {
        "Forbidden"
    } else {
        "OK"
    };
    let _ = write!(resp_wire, "HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in &flow.resp_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "content-length" || kl == "transfer-encoding" || kl == "content-encoding" {
            continue;
        }
        let _ = write!(resp_wire, "{k}: {v}\r\n");
    }
    let _ = write!(resp_wire, "Content-Length: {}\r\n\r\n", resp_body.len());
    resp_wire.extend_from_slice(&resp_body);

    write_tcp_exchange_pcap(
        src_ip, src_port, dst_ip, 80, ts_sec, ts_usec, &req_wire, &resp_wire,
    )
}

/// Synthesize a `.pcap` from an arbitrary Dissector Playground payload for Tier 2 `sharkd` analysis.
pub fn synthesize_http_pcap_bytes(
    method: &str,
    host: &str,
    path: &str,
    content_type: &str,
    req_body: &[u8],
) -> Vec<u8> {
    let mut req_wire = Vec::with_capacity(256 + req_body.len());
    let m = if method.trim().is_empty() { "POST" } else { method.trim() };
    let p = if path.trim().is_empty() { "/" } else { path.trim() };
    let h = if host.trim().is_empty() { "playground.local" } else { host.trim() };
    let _ = write!(req_wire, "{m} {p} HTTP/1.1\r\nHost: {h}\r\n");
    if !content_type.trim().is_empty() {
        let _ = write!(req_wire, "Content-Type: {}\r\n", content_type.trim());
    }
    let _ = write!(req_wire, "Content-Length: {}\r\n\r\n", req_body.len());
    req_wire.extend_from_slice(req_body);

    write_tcp_exchange_pcap(
        Ipv4Addr::new(127, 0, 0, 1),
        50000,
        Ipv4Addr::new(198, 18, 0, 1),
        80,
        now_unix_secs_u32(),
        0,
        &req_wire,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    )
}
