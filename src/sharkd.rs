use crate::time_util::system_time_to_rfc3339;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use uuid::Uuid;

const ALLOWED_METHODS: &[&str] = &[
    "status",
    "load",
    "frames",
    "frame",
    "follow",
    "tap",
    "intervals",
    "check",
    "complete",
];

#[derive(Debug, Clone, Serialize)]
pub struct CaptureFileInfo {
    pub name: String,
    pub folder: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified: String,
}

/// RAII temporary `.pcap` file guard — guarantees cleanup even on early return or panic.
pub struct TempPcapFileGuard {
    path: PathBuf,
}

impl TempPcapFileGuard {
    pub fn create(dir: &Path, bytes: &[u8]) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("create ephemeral pcap dir {}", dir.display()))?;
        let fname = format!("flow-{}.pcap", Uuid::new_v4().simple());
        let path = dir.join(fname);
        fs::write(&path, bytes)
            .with_context(|| format!("write temporary synthetic pcap {}", path.display()))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPcapFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct SharkdProc {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    loaded_file: Option<String>,
    proto_fingerprint: String,
}

pub struct SharkdBridge {
    captures_dir: PathBuf,
    protos_dir: Option<PathBuf>,
    bin_override: Option<PathBuf>,
    /// Dedicated warm daemon for PCAP Viewer tab (`/api/pcap/frames` + `/api/pcap/frame/{n}`)
    proc: Mutex<Option<SharkdProc>>,
    /// Dedicated warm daemon for Tier 2 on-demand single-flow deep dissection (never clobbers PCAP tab!)
    on_demand_proc: Mutex<Option<SharkdProc>>,
}

impl SharkdBridge {
    #[allow(dead_code)]
    pub fn new(captures_dir: PathBuf) -> Self {
        Self {
            captures_dir,
            protos_dir: None,
            bin_override: None,
            proc: Mutex::new(None),
            on_demand_proc: Mutex::new(None),
        }
    }

    pub fn new_with_protos(captures_dir: PathBuf, protos_dir: Option<PathBuf>) -> Self {
        Self {
            captures_dir,
            protos_dir,
            bin_override: None,
            proc: Mutex::new(None),
            on_demand_proc: Mutex::new(None),
        }
    }

    /// Constructor allowing tests to inject a missing/custom `sharkd` binary path to verify graceful fallback.
    #[allow(dead_code)]
    pub fn new_with_binary(
        captures_dir: PathBuf,
        protos_dir: Option<PathBuf>,
        bin_override: PathBuf,
    ) -> Self {
        Self {
            captures_dir,
            protos_dir,
            bin_override: Some(bin_override),
            proc: Mutex::new(None),
            on_demand_proc: Mutex::new(None),
        }
    }

    pub fn is_available() -> bool {
        which_sharkd().is_some()
    }

    pub fn is_bridge_available(&self) -> bool {
        self.resolve_binary().is_some()
    }

    fn resolve_binary(&self) -> Option<PathBuf> {
        if let Some(ref custom) = self.bin_override {
            return if custom.is_file() {
                Some(custom.clone())
            } else {
                None
            };
        }
        which_sharkd()
    }

    /// Lists custom `.proto` files discovered in `~/.config/glassgate/protos/`.
    pub fn list_proto_files(&self) -> Vec<String> {
        let Some(dir) = self.protos_dir.as_deref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        collect_proto_files_rec(dir, dir, &mut out);
        out.sort();
        out
    }

    /// Computes a lightweight fingerprint of `.proto` files so `sharkd` reloads automatically
    /// when a user drops a new `.proto` file into `~/.config/glassgate/protos/`.
    fn proto_fingerprint(&self) -> String {
        let Some(dir) = self.protos_dir.as_deref() else {
            return String::new();
        };
        let files = self.list_proto_files();
        if files.is_empty() {
            return String::new();
        }
        let mut parts = Vec::with_capacity(files.len());
        for rel in files {
            let full = dir.join(&rel);
            let mtime = fs::metadata(&full)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            parts.push(format!("{rel}:{mtime}"));
        }
        parts.join("|")
    }

    /// Prepares an isolated Wireshark XDG config directory containing `protobuf_search_paths`
    /// and `preferences` so `sharkd` automatically loads custom `.proto` definitions.
    pub fn prepare_wireshark_config_dir(&self) -> Result<Option<PathBuf>> {
        let Some(protos_dir) = self.protos_dir.as_deref() else {
            return Ok(None);
        };
        if !protos_dir.exists() {
            return Ok(None);
        }
        let xdg_root = self.captures_dir.join(".sharkd-xdg");
        let ws_dir = xdg_root.join("wireshark");
        fs::create_dir_all(&ws_dir)
            .with_context(|| format!("create sharkd wireshark config dir {}", ws_dir.display()))?;

        // Escape quotes/backslashes per Wireshark UAT format: "<dir>","TRUE"
        let escaped_dir = protos_dir
            .display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let uat_content = format!(
            "# Auto-generated by Glassgate for custom .proto dissection\n\"{escaped_dir}\",\"TRUE\"\n"
        );
        fs::write(ws_dir.join("protobuf_search_paths"), uat_content)?;

        let prefs_content = "\
# Auto-generated by Glassgate
protobuf.preload_protos: TRUE
protobuf.pbf_as_hf: TRUE
protobuf.try_dissect_as_string: TRUE
";
        fs::write(ws_dir.join("preferences"), prefs_content)?;
        Ok(Some(xdg_root))
    }

    pub fn list_captures(&self) -> Vec<CaptureFileInfo> {
        let mut list = Vec::new();
        let dirs = [
            (String::new(), self.captures_dir.clone()),
            (
                "recordings".to_string(),
                self.captures_dir.join("recordings"),
            ),
        ];
        for (folder, dir) in dirs {
            if let Ok(entries) = fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    if !p.is_file() {
                        continue;
                    }
                    let ext = p
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !matches!(ext.as_str(), "pcap" | "pcapng" | "cap") {
                        continue;
                    }
                    if let Ok(meta) = e.metadata() {
                        let modified = meta
                            .modified()
                            .ok()
                            .map(system_time_to_rfc3339)
                            .unwrap_or_default();
                        let fname = e.file_name().to_string_lossy().into_owned();
                        let rel_name = if folder.is_empty() {
                            fname
                        } else {
                            format!("{folder}/{fname}")
                        };
                        list.push(CaptureFileInfo {
                            name: rel_name,
                            folder: folder.clone(),
                            path: p.display().to_string(),
                            size_bytes: meta.len(),
                            modified,
                        });
                    }
                }
            }
        }
        list.sort_by(|a, b| b.modified.cmp(&a.modified));
        list
    }

    fn resolve_confined_capture(&self, file_arg: &str) -> Result<PathBuf> {
        let rel = Path::new(file_arg.trim());
        if rel.is_absolute() {
            anyhow::bail!("absolute capture paths are not permitted");
        }
        let mut safe_rel = PathBuf::new();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(s) => safe_rel.push(s),
                _ => anyhow::bail!("invalid capture path component in '{file_arg}'"),
            }
        }
        if safe_rel.as_os_str().is_empty() {
            anyhow::bail!("invalid capture filename");
        }
        let candidate = self.captures_dir.join(&safe_rel);
        let canon_dir = fs::canonicalize(&self.captures_dir)
            .with_context(|| format!("captures dir missing: {}", self.captures_dir.display()))?;
        let canon_file = fs::canonicalize(&candidate)
            .with_context(|| format!("capture file not found: {}", safe_rel.display()))?;
        if !canon_file.starts_with(&canon_dir) {
            anyhow::bail!("path escapes captures directory");
        }
        Ok(canon_file)
    }

    async fn rpc_on_slot(
        &self,
        slot: &Mutex<Option<SharkdProc>>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let fp = self.proto_fingerprint();
        let mut guard = slot.lock().await;
        let needs_spawn = match guard.as_ref() {
            None => true,
            Some(p) => p.proto_fingerprint != fp,
        };
        if needs_spawn {
            *guard = Some(self.spawn_sharkd_with_config(fp)?);
        }
        let proc = guard.as_mut().unwrap();
        let res = send_rpc_line(proc, method, &params).await;
        match res {
            Ok(val) => {
                if method == "load" {
                    proc.loaded_file = params
                        .get("file")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                }
                Ok(val)
            }
            Err(e) => {
                // Drop broken process handle so next call restarts cleanly
                *guard = None;
                Err(e)
            }
        }
    }

    pub async fn call(&self, method: &str, mut params: Value) -> Result<Value> {
        if !ALLOWED_METHODS.contains(&method) {
            anyhow::bail!("sharkd method '{method}' is not permitted");
        }
        if method == "load" {
            let file_str = params
                .get("file")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing 'file' parameter"))?;
            let resolved = self.resolve_confined_capture(file_str)?;
            if let Some(obj) = params.as_object_mut() {
                obj.insert("file".to_string(), json!(resolved.display().to_string()));
            }
        }
        self.rpc_on_slot(&self.proc, method, params).await
    }

    /// Tier 2 On-Demand Deep Dissection:
    /// Synthesizes an ephemeral `.pcap` (RAII-cleaned on drop), loads it into the dedicated warm
    /// `on_demand_proc` `sharkd` daemon under a single mutex transaction (concurrent-safe, never
    /// clobbers PCAP tab state), extracts frame summaries + full Wireshark protocol trees.
    pub async fn dissect_synthetic_pcap(&self, pcap_bytes: &[u8]) -> Result<Value> {
        let started = Instant::now();
        let loaded_protos = self.list_proto_files();
        let protos_dir_str = self
            .protos_dir
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        if !self.is_bridge_available() {
            return Ok(json!({
                "available": false,
                "engine": "wireshark/sharkd",
                "error": "Wireshark sharkd binary not found on host. Tier 1 Rust dissectors remain 100% functional. Install via `sudo apt install tshark` (provides /usr/bin/sharkd) to enable Tier 2 deep dissection.",
                "protos_dir": protos_dir_str,
                "loaded_protos": loaded_protos,
                "frame_count": 0,
                "frames": [],
                "latency_ms": started.elapsed().as_millis() as u64,
            }));
        }

        let ephemeral_dir = self.captures_dir.join(".ephemeral");
        let temp_pcap = TempPcapFileGuard::create(&ephemeral_dir, pcap_bytes)?;
        let file_path_str = temp_pcap.path().display().to_string();

        let fp = self.proto_fingerprint();
        let mut guard = self.on_demand_proc.lock().await;
        let needs_spawn = match guard.as_ref() {
            None => true,
            Some(p) => p.proto_fingerprint != fp,
        };
        if needs_spawn {
            *guard = Some(self.spawn_sharkd_with_config(fp)?);
        }
        let proc = guard.as_mut().unwrap();

        let load_res = send_rpc_line(proc, "load", &json!({ "file": file_path_str })).await;
        if let Err(e) = load_res {
            *guard = None;
            return Err(e);
        }
        proc.loaded_file = Some(file_path_str);

        let frames_val = match send_rpc_line(proc, "frames", &json!({ "limit": 64 })).await {
            Ok(v) => v,
            Err(e) => {
                *guard = None;
                return Err(e);
            }
        };

        let frame_list = frames_val.as_array().cloned().unwrap_or_default();
        let mut detailed_frames = Vec::new();
        let mut protocols_seen: Vec<String> = Vec::new();

        // Inspect all L7/non-handshake frames (or up to 16 frames total)
        for fr in &frame_list {
            let num = fr.get("num").and_then(|v| v.as_u64()).unwrap_or(0);
            if num == 0 {
                continue;
            }
            let cols = fr
                .get("c")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let proto_col = cols
                .get(4)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let info_col = cols
                .get(6)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !proto_col.is_empty() && !protocols_seen.contains(&proto_col) {
                protocols_seen.push(proto_col.clone());
            }

            // Skip bare TCP SYN/SYN-ACK/ACK/FIN handshake packets when L7 frames exist, unless total frames <= 6
            let is_tcp_ctrl = proto_col == "TCP"
                && (info_col.contains("[SYN]")
                    || info_col.contains("[SYN, ACK]")
                    || info_col.contains("[FIN, ACK]")
                    || (info_col.contains("[ACK]") && info_col.contains("Len=0")));
            if is_tcp_ctrl && frame_list.len() > 6 {
                continue;
            }
            if detailed_frames.len() >= 16 {
                break;
            }

            let detail = match send_rpc_line(
                proc,
                "frame",
                &json!({ "frame": num, "proto": true, "bytes": false }),
            )
            .await
            {
                Ok(v) => v,
                Err(_) => continue,
            };
            detailed_frames.push(json!({
                "num": num,
                "protocol": proto_col,
                "info": info_col,
                "cols": cols,
                "tree": detail.get("tree").cloned().unwrap_or(json!([])),
            }));
        }

        // `temp_pcap` drops here and removes the temporary `.pcap` file cleanly.
        drop(temp_pcap);

        Ok(json!({
            "available": true,
            "engine": "wireshark/sharkd",
            "protos_dir": protos_dir_str,
            "loaded_protos": loaded_protos,
            "protocols_detected": protocols_seen,
            "frame_count": frame_list.len(),
            "dissected_frame_count": detailed_frames.len(),
            "frames": detailed_frames,
            "latency_ms": started.elapsed().as_millis() as u64,
        }))
    }

    fn spawn_sharkd_with_config(&self, proto_fingerprint: String) -> Result<SharkdProc> {
        let bin = self.resolve_binary().ok_or_else(|| {
            anyhow::anyhow!("sharkd binary not found (install wireshark-common / tshark)")
        })?;
        let mut cmd = Command::new(bin);
        cmd.arg("-")
            .kill_on_drop(true)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());

        if let Ok(Some(xdg_dir)) = self.prepare_wireshark_config_dir() {
            cmd.env("XDG_CONFIG_HOME", xdg_dir);
        }

        let mut child = cmd.spawn().context("spawn sharkd")?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
        Ok(SharkdProc {
            _child: child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 0,
            loaded_file: None,
            proto_fingerprint,
        })
    }
}

async fn send_rpc_line(proc: &mut SharkdProc, method: &str, params: &Value) -> Result<Value> {
    proc.next_id += 1;
    let id = proc.next_id;
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let line = format!("{}\n", serde_json::to_string(&req)?);
    proc.stdin
        .write_all(line.as_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("sharkd write failed: {e}"))?;
    let _ = proc.stdin.flush().await;

    // Skip non-JSON startup banners or Protobuf warning lines printed by sharkd on stdout,
    // bounded by a strict 15-second IPC timeout so a wedged sharkd never deadlocks the mutex.
    tokio::time::timeout(Duration::from_secs(15), async {
        for _ in 0..256 {
            let mut resp_line = String::new();
            let n = proc.stdout.read_line(&mut resp_line).await?;
            if n == 0 {
                anyhow::bail!("sharkd process closed stdout");
            }
            let trimmed = resp_line.trim();
            if trimmed.is_empty() || !trimmed.starts_with('{') {
                continue;
            }
            let parsed: Value = serde_json::from_str(trimmed)
                .with_context(|| format!("invalid sharkd response: {trimmed}"))?;
            if let Some(err) = parsed.get("error") {
                anyhow::bail!("sharkd error: {err}");
            }
            return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
        }
        anyhow::bail!("sharkd produced too many non-JSON lines without a JSON-RPC response")
    })
    .await
    .map_err(|_| anyhow::anyhow!("sharkd JSON-RPC timed out after 15s"))?
}

fn collect_proto_files_rec(base: &Path, cur: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_proto_files_rec(base, &p, out);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("proto"))
            && let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.display().to_string());
            }
    }
}

fn which_sharkd() -> Option<PathBuf> {
    for p in ["/usr/bin/sharkd", "/usr/local/bin/sharkd"] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("sharkd");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
