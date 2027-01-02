use dashmap::DashMap;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant};

// Recent active PIDs are tracked per ProcessMapper instance.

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
    recent_pids: RwLock<VecDeque<u32>>,
    ttl: Duration,
}

impl ProcessMapper {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            cache: DashMap::new(),
            recent_pids: RwLock::new(VecDeque::with_capacity(24)),
            ttl: Duration::from_secs(ttl_secs.max(1)),
        }
    }

    fn remember_pid(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        if let Ok(mut q) = self.recent_pids.write() {
            q.retain(|&p| p != pid);
            q.push_front(pid);
            if q.len() > 24 {
                q.pop_back();
            }
        }
    }

    fn snapshot_recent(&self) -> Vec<u32> {
        self.recent_pids
            .read()
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn resolve_peer(&self, peer: SocketAddr) -> ProcessInfo {
        let port = peer.port();
        if port == 0 {
            return ProcessInfo::default();
        }
        let now = Instant::now();
        if let Some(entry) = self.cache.get(&port)
            && now.duration_since(entry.0) < self.ttl
        {
            return entry.1.clone();
        }
        let recent = self.snapshot_recent();
        let resolved = resolve_port_from_proc(port, &recent)
            .inspect(|info| self.remember_pid(info.pid))
            .unwrap_or_else(|| {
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
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let (p_uid, p_gid) = proc_uid_gid(proc_dir);
    if let Some(u) = p_uid
        && !uids.is_empty() && !uids.contains(&u) {
            return None;
        }

    let fd_dir = proc_dir.join("fd");
    let matched = {
        #[cfg(target_os = "linux")]
        let _guard = p_uid.map(|u| FsCredGuard::enter(u, p_gid.unwrap_or(u)));
        let fds = fs::read_dir(&fd_dir).ok()?;
        let mut hit = false;
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && let Some(t) = target.to_str()
                    && inodes.contains(t) {
                        hit = true;
                        break;
                    }
        }
        hit
    };

    if matched {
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

#[cfg(target_os = "linux")]
fn query_sock_diag_tcp_port(local_port: u16) -> (HashSet<String>, HashSet<u32>) {
    const NETLINK_SOCK_DIAG: libc::c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct InetDiagSockId {
        idiag_sport: u16,
        idiag_dport: u16,
        idiag_src: [u32; 4],
        idiag_dst: [u32; 4],
        idiag_if: u32,
        idiag_cookie: [u32; 2],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct InetDiagReqV2 {
        sdiag_family: u8,
        sdiag_protocol: u8,
        idiag_ext: u8,
        pad: u8,
        idiag_states: u32,
        id: InetDiagSockId,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct InetDiagMsg {
        idiag_family: u8,
        idiag_state: u8,
        idiag_timer: u8,
        idiag_retrans: u8,
        id: InetDiagSockId,
        idiag_expires: u32,
        idiag_rqueue: u32,
        idiag_wqueue: u32,
        idiag_uid: u32,
        idiag_inode: u32,
    }

    #[repr(C)]
    struct ReqPacket {
        nlh: NlMsgHdr,
        req: InetDiagReqV2,
    }

    let mut inodes = HashSet::new();
    let mut uids = HashSet::new();
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return (inodes, uids);
    }

    let sport_be = local_port.to_be();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let pkt = ReqPacket {
            nlh: NlMsgHdr {
                nlmsg_len: std::mem::size_of::<ReqPacket>() as u32,
                nlmsg_type: SOCK_DIAG_BY_FAMILY,
                nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            },
            req: InetDiagReqV2 {
                sdiag_family: family,
                sdiag_protocol: libc::IPPROTO_TCP as u8,
                idiag_ext: 0,
                pad: 0,
                idiag_states: 0x0FFF,
                id: InetDiagSockId {
                    idiag_sport: sport_be,
                    idiag_dport: 0,
                    idiag_src: [0; 4],
                    idiag_dst: [0; 4],
                    idiag_if: 0,
                    idiag_cookie: [u32::MAX, u32::MAX],
                },
            },
        };
        let sent = unsafe {
            libc::send(
                fd,
                (&pkt as *const ReqPacket).cast(),
                std::mem::size_of::<ReqPacket>(),
                0,
            )
        };
        if sent < 0 {
            continue;
        }
        let mut buf = [0u8; 8192];
        'recv_loop: loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                break;
            }
            let n = n as usize;
            let mut off = 0usize;
            while off + std::mem::size_of::<NlMsgHdr>() <= n {
                let hdr: NlMsgHdr =
                    unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
                let msg_len = hdr.nlmsg_len as usize;
                if msg_len < std::mem::size_of::<NlMsgHdr>() || off + msg_len > n {
                    break 'recv_loop;
                }
                if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
                    break 'recv_loop;
                }
                if hdr.nlmsg_type == SOCK_DIAG_BY_FAMILY
                    && msg_len >= std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<InetDiagMsg>()
                {
                    let msg: InetDiagMsg = unsafe {
                        std::ptr::read_unaligned(
                            buf[off + std::mem::size_of::<NlMsgHdr>()..].as_ptr().cast(),
                        )
                    };
                    if msg.id.idiag_sport == sport_be && msg.idiag_inode != 0 {
                        inodes.insert(format!("socket:[{}]", msg.idiag_inode));
                        uids.insert(msg.idiag_uid);
                    }
                }
                off += (msg_len + 3) & !3;
            }
        }
        if !inodes.is_empty() {
            break;
        }
    }
    unsafe {
        libc::close(fd);
    }
    (inodes, uids)
}

fn resolve_port_from_proc(local_port: u16, recent: &[u32]) -> Option<ProcessInfo> {
    #[cfg(target_os = "linux")]
    let (mut inodes, mut uids) = query_sock_diag_tcp_port(local_port);
    #[cfg(not(target_os = "linux"))]
    let (mut inodes, mut uids): (HashSet<String>, HashSet<u32>) =
        (HashSet::new(), HashSet::new());

    if inodes.is_empty() {
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(content) = fs::read_to_string(path) {
                let (in_set, uid_set) = parse_proc_net_inodes(&content, local_port);
                inodes.extend(in_set);
                uids.extend(uid_set);
            }
        }
    }

    if inodes.is_empty() {
        return None;
    }

    // Fast path: check recently active PIDs first (avoids scanning 400+ /proc/<pid> dirs on every socket)
    for &pid in recent {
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
