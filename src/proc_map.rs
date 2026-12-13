use dashmap::DashMap;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

static RECENT_PIDS: OnceLock<RwLock<VecDeque<u32>>> = OnceLock::new();

fn remember_recent_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    let lock = RECENT_PIDS.get_or_init(|| RwLock::new(VecDeque::with_capacity(24)));
    if let Ok(mut q) = lock.write() {
        q.retain(|&p| p != pid);
        q.push_front(pid);
        if q.len() > 24 {
            q.pop_back();
        }
    }
}

fn snapshot_recent_pids() -> Vec<u32> {
    let lock = RECENT_PIDS.get_or_init(|| RwLock::new(VecDeque::with_capacity(24)));
    lock.read()
        .map(|q| q.iter().copied().collect())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub name: String,
    pub pid: u32,
    pub uid: Option<u32>,
    pub container: Option<String>,
}

impl Default for ProcessInfo {
    fn default() -> Self {
        Self {
            name: "unknown".to_string(),
            pid: 0,
            uid: None,
            container: None,
        }
    }
}

pub struct ProcessMapper {
    cache: DashMap<u16, (Instant, ProcessInfo)>,
    ttl: Duration,
}

impl ProcessMapper {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            cache: DashMap::new(),
            ttl: Duration::from_secs(ttl_secs.max(1)),
        }
    }

    pub fn resolve_peer(&self, peer: SocketAddr) -> ProcessInfo {
        let port = peer.port();
        if port == 0 {
            return ProcessInfo::default();
        }
        let now = Instant::now();
        if let Some(entry) = self.cache.get(&port) {
            if now.duration_since(entry.0) < self.ttl {
                return entry.1.clone();
            }
        }
        let resolved = resolve_port_from_proc(port).unwrap_or_else(|| {
            // If client came from a non-loopback bridge IP (e.g. Docker/Podman container),
            // label it cleanly even when /proc belongs to another namespace.
            if !peer.ip().is_loopback() {
                ProcessInfo {
                    name: format!("net:{}", peer.ip()),
                    pid: 0,
                    uid: None,
                    container: Some(format!("bridge:{}", peer.ip())),
                }
            } else {
                ProcessInfo::default()
            }
        });
        self.cache.insert(port, (now, resolved.clone()));
        if self.cache.len() > 4096 {
            self.cache
                .retain(|_, (ts, _)| now.duration_since(*ts) < self.ttl * 2);
        }
        resolved
    }
}

/// RAII thread-local fsuid/fsgid switcher for reading `/proc/<pid>/fd/*` inside Linux
/// containers where root lacks `CAP_SYS_PTRACE` (Docker's default capability set) but
/// holds `CAP_SETUID`. Kernel `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` checks the
/// calling thread's `fsuid`/`fsgid`, so switching them strictly for the synchronous
/// `read_dir`/`read_link` call (never across `.await`) resolves non-root container
/// processes cleanly with zero helper daemons or extra capabilities.
#[cfg(target_os = "linux")]
struct FsCredGuard {
    switched: bool,
}

#[cfg(target_os = "linux")]
impl FsCredGuard {
    fn enter(target_uid: u32, target_gid: u32) -> Self {
        let euid = unsafe { libc::geteuid() };
        if euid == 0 && target_uid != 0 {
            unsafe {
                libc::setfsgid(target_gid);
                libc::setfsuid(target_uid);
            }
            Self { switched: true }
        } else {
            Self { switched: false }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for FsCredGuard {
    fn drop(&mut self) {
        if self.switched {
            unsafe {
                libc::setfsuid(0);
                libc::setfsgid(0);
            }
        }
    }
}

/// Extracts `(socket_inodes, owner_uids)` matching `local_port` from `/proc/net/tcp{,6}` text.
pub fn parse_proc_net_inodes(content: &str, local_port: u16) -> (HashSet<String>, HashSet<u32>) {
    let hex_suffix = format!(":{local_port:04X}");
    let mut inodes = HashSet::new();
    let mut uids = HashSet::new();
    for line in content.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let _sl = parts.next();
        let Some(local_addr) = parts.next() else {
            continue;
        };
        if !local_addr.ends_with(&hex_suffix) {
            continue;
        }
        // Remaining columns after local_addr (index 1):
        // 0: rem_address, 1: st, 2: tx:rx, 3: tr:tm, 4: retrnsmt, 5: uid, 6: timeout, 7: inode
        let Some(uid_str) = parts.nth(5) else {
            continue;
        };
        let _timeout = parts.next();
        let Some(inode) = parts.next() else {
            continue;
        };
        if inode != "0" {
            inodes.insert(format!("socket:[{inode}]"));
            if let Ok(u) = uid_str.parse::<u32>() {
                uids.insert(u);
            }
        }
    }
    (inodes, uids)
}

fn check_pid_inodes(pid: u32, inodes: &HashSet<String>, uids: &HashSet<u32>) -> Option<ProcessInfo> {
    let proc_dir_buf = std::path::PathBuf::from(format!("/proc/{pid}"));
    let proc_dir = proc_dir_buf.as_path();
    let (p_uid, p_gid) = proc_uid_gid(proc_dir);
    if let Some(u) = p_uid {
        if !uids.is_empty() && !uids.contains(&u) {
            return None;
        }
    }

    let fd_dir = proc_dir.join("fd");
    let matched = {
        #[cfg(target_os = "linux")]
        let _guard = p_uid.map(|u| FsCredGuard::enter(u, p_gid.unwrap_or(u)));
        let fds = fs::read_dir(&fd_dir).ok()?;
        let mut hit = false;
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if let Some(t) = target.to_str() {
                    if inodes.contains(t) {
                        hit = true;
                        break;
                    }
                }
            }
        }
        hit
    };

    if matched {
        remember_recent_pid(pid);
        let comm = fs::read_to_string(proc_dir.join("comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pid-{pid}"));
        let container = detect_container(proc_dir);
        return Some(ProcessInfo {
            name: comm,
            pid,
            uid: p_uid,
            container,
        });
    }
    None
}

fn resolve_port_from_proc(local_port: u16) -> Option<ProcessInfo> {
    let mut inodes: HashSet<String> = HashSet::new();
    let mut uids: HashSet<u32> = HashSet::new();

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = fs::read_to_string(path) {
            let (in_set, uid_set) = parse_proc_net_inodes(&content, local_port);
            inodes.extend(in_set);
            uids.extend(uid_set);
        }
    }

    if inodes.is_empty() {
        return None;
    }

    // Fast path: check recently active PIDs first (avoids scanning 400+ /proc/<pid> dirs on every socket)
    let recent = snapshot_recent_pids();
    for &pid in &recent {
        if let Some(info) = check_pid_inodes(pid, &inodes, &uids) {
            return Some(info);
        }
    }

    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if recent.contains(&pid) {
            continue;
        }
        if let Some(info) = check_pid_inodes(pid, &inodes, &uids) {
            return Some(info);
        }
    }
    None
}

#[cfg(unix)]
fn proc_uid_gid(proc_dir: &Path) -> (Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(proc_dir) {
        Ok(m) => (Some(m.uid()), Some(m.gid())),
        Err(_) => (None, None),
    }
}

#[cfg(not(unix))]
fn proc_uid_gid(_proc_dir: &std::path::Path) -> (Option<u32>, Option<u32>) {
    (None, None)
}

fn detect_container(proc_dir: &Path) -> Option<String> {
    let cg = fs::read_to_string(proc_dir.join("cgroup")).ok()?;
    for line in cg.lines() {
        if let Some(pos) = line.find("docker-") {
            let rest = &line[pos + 7..];
            let id: String = rest.chars().take(12).collect();
            if !id.is_empty() {
                return Some(format!("docker:{id}"));
            }
        }
        if let Some(pos) = line.find("libpod-") {
            let rest = &line[pos + 7..];
            let id: String = rest.chars().take(12).collect();
            if !id.is_empty() {
                return Some(format!("podman:{id}"));
            }
        }
        if let Some(pos) = line.find("/docker/") {
            let rest = &line[pos + 8..];
            let id: String = rest.chars().take(12).collect();
            if !id.is_empty() {
                return Some(format!("docker:{id}"));
            }
        }
    }
    None
}
