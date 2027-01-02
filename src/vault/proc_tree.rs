use dashmap::DashMap;
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionConfidence {
    KernelVerified,
    BestEffortInferred,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcAncestor {
    pub pid: u32,
    pub comm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_dev_ino: Option<(u64, u64)>,
    pub cmdline: String,
    #[serde(default)]
    pub ancestors: Vec<ProcAncestor>,
    pub attribution: AttributionConfidence,
}

impl CallerIdentity {
    pub fn breadcrumb(&self) -> String {
        let mut parts: Vec<&str> = self
            .ancestors
            .iter()
            .rev()
            .map(|a| a.comm.as_str())
            .filter(|s| !s.is_empty())
            .collect();
        if !self.comm.is_empty() {
            parts.push(&self.comm);
        }
        if parts.is_empty() {
            format!("pid:{}", self.pid)
        } else {
            parts.join(" -> ")
        }
    }

    pub fn ancestor_pids(&self) -> Vec<u32> {
        self.ancestors.iter().map(|a| a.pid).collect()
    }

    pub fn session_root_pid(&self) -> u32 {
        self.ancestors.last().map(|a| a.pid).unwrap_or(self.pid)
    }

    pub fn unknown(uid: u32, gid: u32, attribution: AttributionConfidence) -> Self {
        Self {
            pid: 0,
            uid,
            gid,
            comm: "unknown".to_string(),
            exe_path: None,
            exe_sha256: None,
            exe_dev_ino: None,
            cmdline: String::new(),
            ancestors: Vec::new(),
            attribution,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedExeHash {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    sha256: String,
}

#[derive(Default)]
pub struct ExeHashCache {
    entries: DashMap<PathBuf, CachedExeHash>,
}

impl ExeHashCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn hash_path(&self, path: &Path) -> Option<(String, (u64, u64))> {
        let meta = fs::metadata(path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        #[cfg(unix)]
        let (dev, ino, mtime, mtime_nsec) = (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec());
        #[cfg(not(unix))]
        let (dev, ino, mtime, mtime_nsec) = {
            let mt = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            (0u64, 0u64, mt, 0i64)
        };
        let size = meta.len();

        if let Some(hit) = self.entries.get(path)
            && hit.dev == dev
            && hit.ino == ino
            && hit.size == size
            && hit.mtime == mtime
            && hit.mtime_nsec == mtime_nsec
        {
            return Some((hit.sha256.clone(), (dev, ino)));
        }

        let sha256 = compute_file_sha256(path).ok()?;
        if self.entries.len() > 2048 {
            self.entries.clear();
        }
        self.entries.insert(
            path.to_path_buf(),
            CachedExeHash {
                dev,
                ino,
                size,
                mtime,
                mtime_nsec,
                sha256: sha256.clone(),
            },
        );
        Some((sha256, (dev, ino)))
    }
}

pub fn compute_file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut ctx = Context::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    Ok(hex::encode(digest.as_ref()))
}

#[cfg(target_os = "linux")]
pub fn inspect_caller_pid(
    pid: u32,
    fallback_uid: u32,
    fallback_gid: u32,
    cache: &ExeHashCache,
) -> CallerIdentity {
    if pid == 0 {
        return CallerIdentity::unknown(
            fallback_uid,
            fallback_gid,
            AttributionConfidence::KernelVerified,
        );
    }

    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let comm = fs::read_to_string(proc_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("pid:{pid}"));

    let cmdline = fs::read(proc_dir.join("cmdline"))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();

    let exe_link = fs::read_link(proc_dir.join("exe")).ok();
    let exe_path = exe_link
        .as_ref()
        .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string());

    // Hash via /proc/<pid>/exe directly so a deleted/replaced binary still hashes the live image.
    let proc_exe = proc_dir.join("exe");
    let (exe_sha256, exe_dev_ino) = cache
        .hash_path(&proc_exe)
        .or_else(|| exe_link.as_deref().and_then(|p| cache.hash_path(p)))
        .map(|(h, di)| (Some(h), Some(di)))
        .unwrap_or((None, None));

    let (ppid, uid, gid) = parse_linux_status(&proc_dir.join("status"), fallback_uid, fallback_gid);

    let mut ancestors = Vec::new();
    let mut cur_ppid = ppid;
    let mut seen = vec![pid];
    for _ in 0..8 {
        if cur_ppid <= 1 || seen.contains(&cur_ppid) {
            break;
        }
        seen.push(cur_ppid);
        let pdir = PathBuf::from(format!("/proc/{cur_ppid}"));
        let pcomm = match fs::read_to_string(pdir.join("comm")) {
            Ok(s) => s.trim().to_string(),
            Err(_) => break,
        };
        let pexe = fs::read_link(pdir.join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().to_string());
        ancestors.push(ProcAncestor {
            pid: cur_ppid,
            comm: pcomm,
            exe: pexe,
        });
        let (next_ppid, _, _) = parse_linux_status(&pdir.join("status"), uid, gid);
        cur_ppid = next_ppid;
    }

    CallerIdentity {
        pid,
        uid,
        gid,
        comm,
        exe_path,
        exe_sha256,
        exe_dev_ino,
        cmdline,
        ancestors,
        attribution: AttributionConfidence::KernelVerified,
    }
}

#[cfg(target_os = "linux")]
fn parse_linux_status(status_path: &Path, fallback_uid: u32, fallback_gid: u32) -> (u32, u32, u32) {
    let mut ppid = 0u32;
    let mut uid = fallback_uid;
    let mut gid = fallback_gid;
    if let Ok(text) = fs::read_to_string(status_path) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                if let Ok(v) = rest.trim().parse::<u32>() {
                    ppid = v;
                }
            } else if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next()
                    && let Ok(v) = first.parse::<u32>()
                {
                    uid = v;
                }
            } else if let Some(rest) = line.strip_prefix("Gid:")
                && let Some(first) = rest.split_whitespace().next()
                && let Ok(v) = first.parse::<u32>()
            {
                gid = v;
            }
        }
    }
    (ppid, uid, gid)
}

#[cfg(target_os = "macos")]
pub fn inspect_caller_macos_inferred(
    mount_path: &Path,
    fallback_uid: u32,
    fallback_gid: u32,
    cache: &ExeHashCache,
) -> CallerIdentity {
    // Best-effort macOS libproc attribution: scan processes owned by fallback_uid whose cwd
    // starts with mount_path (or fall back to unknown inferred identity).
    unsafe extern "C" {
        fn proc_listpids(
            r#type: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    const PROC_ALL_PIDS: u32 = 1;
    let mut pids = vec![0i32; 2048];
    let bytes = unsafe {
        proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut libc::c_void,
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if bytes > 0 {
        let count = (bytes as usize) / std::mem::size_of::<i32>();
        let my_pid = std::process::id() as i32;
        let mount_str = mount_path.to_string_lossy();
        for &pid in &pids[..count.min(pids.len())] {
            if pid <= 1 || pid == my_pid {
                continue;
            }
            let mut path_buf = vec![0u8; 4096];
            let len = unsafe {
                proc_pidpath(
                    pid,
                    path_buf.as_mut_ptr() as *mut libc::c_void,
                    path_buf.len() as u32,
                )
            };
            if len <= 0 {
                continue;
            }
            let exe = String::from_utf8_lossy(&path_buf[..len as usize]).to_string();
            // Check lsof-free cwd match via /proc-less fallback or match candidate running under user
            if exe.contains(&*mount_str) {
                let exe_pb = PathBuf::from(&exe);
                let comm = exe_pb
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| format!("pid:{pid}"));
                let (sha, di) = cache
                    .hash_path(&exe_pb)
                    .map(|(h, d)| (Some(h), Some(d)))
                    .unwrap_or((None, None));
                return CallerIdentity {
                    pid: pid as u32,
                    uid: fallback_uid,
                    gid: fallback_gid,
                    comm,
                    exe_path: Some(exe),
                    exe_sha256: sha,
                    exe_dev_ino: di,
                    cmdline: String::new(),
                    ancestors: Vec::new(),
                    attribution: AttributionConfidence::BestEffortInferred,
                };
            }
        }
    }
    CallerIdentity::unknown(
        fallback_uid,
        fallback_gid,
        AttributionConfidence::BestEffortInferred,
    )
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn inspect_caller_pid(
    pid: u32,
    fallback_uid: u32,
    fallback_gid: u32,
    _cache: &ExeHashCache,
) -> CallerIdentity {
    let mut id = CallerIdentity::unknown(
        fallback_uid,
        fallback_gid,
        AttributionConfidence::BestEffortInferred,
    );
    id.pid = pid;
    id
}
