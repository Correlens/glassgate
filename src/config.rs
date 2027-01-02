use crate::brand::Brand;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum LoggingMode {
    /// Keep N recent flows in RAM + persist flagged/rewritten/blocked/DLP/pinned flows to disk.
    #[default]
    Flagged,
    /// Zero disk writes — pure in-memory ring buffer of N flows.
    Memory,
    /// Flagged archive + full raw capture (for Wireshark / sharkd deep dive).
    Full,
}


impl std::fmt::Display for LoggingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Flagged => write!(f, "flagged"),
            Self::Memory => write!(f, "memory"),
            Self::Full => write!(f, "full"),
        }
    }
}

impl std::str::FromStr for LoggingMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "flagged" | "selective" => Ok(Self::Flagged),
            "memory" | "off" | "ram" => Ok(Self::Memory),
            "full" | "all" => Ok(Self::Full),
            other => anyhow::bail!("invalid logging mode '{other}' (use flagged, memory, or full)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum DnsProvider {
    #[default]
    Adguard,
    Pihole,
}


impl std::fmt::Display for DnsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Adguard => write!(f, "adguard"),
            Self::Pihole => write!(f, "pihole"),
        }
    }
}

impl std::str::FromStr for DnsProvider {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "adguard" | "adguardhome" | "agh" => Ok(Self::Adguard),
            "pihole" | "pi-hole" => Ok(Self::Pihole),
            other => anyhow::bail!("invalid dns provider '{other}' (use adguard or pihole)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamClientCertConfig {
    /// Hostname or wildcard pattern (e.g. `runner.example.com` or `*.example.com`).
    pub host: String,
    /// PEM certificate chain presented to the upstream server (leaf first).
    pub cert_file: String,
    /// PEM private key matching the leaf certificate.
    pub key_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub brand: Brand,
    pub proxy_bind: String,
    pub http_proxy_port: u16,
    pub socks5_port: u16,
    pub transparent_port: u16,
    /// Target TCP ports redirected into the transparent proxy (default: [80, 443]).
    /// Add custom HTTPS/HTTP/gRPC/WS ports (e.g. 8443, 9443, 8080, 50051) here.
    #[serde(default = "default_transparent_ports")]
    pub transparent_ports: Vec<u16>,
    /// Burp-style catch-all transparent mode: redirect ALL outbound TCP ports
    /// (excluding bypass CIDRs & Glasstap's own listeners) and auto-splice any
    /// non-HTTP/unrecognized protocol untouched.
    #[serde(default)]
    pub transparent_all_ports: bool,
    /// When TLS MITM handshake fails (e.g. cert pinning or mTLS), cache the
    /// host for this session so retries transparently splice without breaking.
    #[serde(default = "default_true")]
    pub auto_passthrough_on_tls_error: bool,
    /// Consecutive TLS MITM accept failures before caching a host into session passthrough (0 disables).
    #[serde(default = "default_tls_fail_threshold")]
    pub tls_fail_threshold: u32,
    pub ui_bind: String,
    pub ui_port: u16,
    #[serde(default = "default_vault_ui_bind")]
    pub vault_ui_bind: String,
    #[serde(default = "default_vault_ui_port")]
    pub vault_ui_port: u16,
    #[serde(default = "default_vault_request_timeout_secs")]
    pub vault_request_timeout_secs: u64,
    pub logging_mode: LoggingMode,
    pub ring_buffer_size: usize,
    pub max_archived_flows: usize,
    pub stream_large_bodies_kb: usize,
    pub redact_secrets_default: bool,
    pub proxy_enabled_on_start: bool,
    pub dns_provider: DnsProvider,
    pub dns_listen_ip: String,
    pub dns_listen_port: u16,
    pub dns_ui_port: u16,
    /// Hosts bypassed from TLS MITM (SNI-only passthrough for cert-pinned apps & CDNs).
    pub ignore_hosts: Vec<String>,
    /// Optional per-host upstream mTLS client identities. When a host matches and both
    /// PEM files exist, Glasstap presents the configured client certificate to the
    /// upstream server while still terminating the downstream leg with its MITM CA.
    /// Missing files are treated as "identity not enrolled yet" and fall back to the
    /// normal no-client-cert connector.
    pub upstream_client_certs: Vec<UpstreamClientCertConfig>,
    /// Accept self-signed upstream TLS certs (netsim/INetSim only).
    pub upstream_insecure: bool,
    /// Optional PEM CA bundle trusted for upstream TLS handshakes (e.g. corporate inspection CA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ca_file: Option<String>,
    /// Optional upstream corporate HTTP proxy URL (e.g. `http://proxy.corp:8080`).
    /// Falls back to host `HTTPS_PROXY`/`HTTP_PROXY` environment variables when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<String>,
    /// Host patterns bypassed when chaining through `upstream_proxy` (supplements `NO_PROXY`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_proxy: Vec<String>,
    /// Extra CIDRs bypassed at kernel firewall level in transparent mode.
    pub bypass_cidrs: Vec<String>,
    /// Linux netfilter socket mark (`SO_MARK`) used on upstream proxy sockets
    /// to bypass kernel transparent redirection without infinite self-redirect loops (default: 0x1337 / 4919).
    #[serde(default = "default_socket_mark")]
    pub socket_mark: u32,
    /// Optional AI Decision & Unified LLM provider backbone (Pi models.json + versioned decision seam).
    #[serde(default)]
    pub ai: crate::ai::AiConfig,
    #[serde(alias = "data_dir")]
    pub cache_dir: Option<String>,
    pub config_dir: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            brand: Brand::default(),
            proxy_bind: "127.0.0.1".to_string(),
            http_proxy_port: 8080,
            socks5_port: 1080,
            transparent_port: 8443,
            transparent_ports: default_transparent_ports(),
            transparent_all_ports: false,
            auto_passthrough_on_tls_error: true,
            tls_fail_threshold: default_tls_fail_threshold(),
            ui_bind: "127.0.0.1".to_string(),
            ui_port: 8090,
            vault_ui_bind: default_vault_ui_bind(),
            vault_ui_port: default_vault_ui_port(),
            vault_request_timeout_secs: default_vault_request_timeout_secs(),
            logging_mode: LoggingMode::Flagged,
            ring_buffer_size: 500,
            max_archived_flows: 500,
            stream_large_bodies_kb: 2048,
            redact_secrets_default: false,
            proxy_enabled_on_start: true,
            dns_provider: DnsProvider::Adguard,
            dns_listen_ip: "127.0.0.55".to_string(),
            dns_listen_port: 5353,
            dns_ui_port: 8091,
            upstream_client_certs: Vec::new(),
            upstream_insecure: false,
            upstream_ca_file: None,
            upstream_proxy: None,
            no_proxy: Vec::new(),
            ignore_hosts: vec![
                "*.docker.io".to_string(),
                "registry-1.docker.io".to_string(),
                "production.cloudflare.docker.com".to_string(),
                "production.cloudfront.docker.com".to_string(),
                "*.gcr.io".to_string(),
                "ghcr.io".to_string(),
                "*.ubuntu.com".to_string(),
                "*.debian.org".to_string(),
                "sync-v2.brave.com".to_string(),
                "main.vscode-cdn.net".to_string(),
                "mobile.events.data.microsoft.com".to_string(),
            ],
            bypass_cidrs: vec![
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
                "169.254.0.0/16".to_string(),
                "100.64.0.0/10".to_string(),
                "127.0.0.0/8".to_string(),
            ],
            socket_mark: default_socket_mark(),
            ai: crate::ai::AiConfig::default(),
            cache_dir: None,
            config_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheBucketStat {
    pub name: String,
    pub path: String,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub cache_dir: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub buckets: Vec<CacheBucketStat>,
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    /// Durable user configuration root (~/.config/<slug>)
    pub config_dir: PathBuf,
    /// Durable credentials & secrets root (~/.config/<slug>/creds, mode 0700)
    pub creds_dir: PathBuf,
    /// Ephemeral host cache & scratch root (~/.cache/<slug>)
    pub cache_dir: PathBuf,
    pub config_file: PathBuf,
    pub policy_file: PathBuf,
    pub rewrites_file: PathBuf,
    pub custom_rules_file: PathBuf,
    /// Pattern detection / fingerprint rules (~/.config/<slug>/fingerprints.json)
    pub fingerprints_file: PathBuf,
    /// Configurable DLP secret detection catalog (~/.config/<slug>/dlp_catalog.yaml)
    pub dlp_catalog_file: PathBuf,
    /// AI Semantic Decision rules (~/.config/<slug>/semantic_rules.yaml)
    pub semantic_rules_file: PathBuf,
    /// User-supplied custom `.proto` schemas for Wireshark/sharkd Tier 2 dissection (~/.config/<slug>/protos)
    pub protos_dir: PathBuf,
    /// Optional & user-created egress policy templates (~/.config/<slug>/templates/egress)
    pub templates_egress_dir: PathBuf,
    /// Dissector folder overrides & custom declarative dissectors (~/.config/<slug>/dissectors)
    pub dissectors_dir: PathBuf,
    /// Install & system-alteration manifest (~/.config/<slug>/manifest.json)
    pub manifest_file: PathBuf,
    pub ca_dir: PathBuf,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    pub token_file: PathBuf,
    /// Ephemeral runtime buckets under cache_dir
    pub logs_dir: PathBuf,
    pub daemon_log: PathBuf,
    pub policy_backups_dir: PathBuf,
    pub violations_log: PathBuf,
    pub rewrite_hits_log: PathBuf,
    pub archive_flows_dir: PathBuf,
    pub captures_dir: PathBuf,
    pub scratch_dir: PathBuf,
    pub dns_dir: PathBuf,
    pub pid_file: PathBuf,
}

/// Lookup `(uid, gid, home)` for the invoking non-root user when running under `sudo` or `pkexec`.
#[cfg(unix)]
fn lookup_passwd_by_name(name: &str) -> Option<(u32, u32, PathBuf)> {
    use std::ffi::{CStr, CString};
    let c_name = CString::new(name).ok()?;
    // Use POSIX getpwnam so macOS OpenDirectory and NSS-backed Linux accounts resolve properly.
    let pw = unsafe { libc::getpwnam(c_name.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    let (uid, gid, dir_ptr) = unsafe { ((*pw).pw_uid, (*pw).pw_gid, (*pw).pw_dir) };
    if dir_ptr.is_null() {
        return None;
    }
    let home = unsafe { CStr::from_ptr(dir_ptr) }.to_string_lossy().into_owned();
    if home.is_empty() {
        return None;
    }
    Some((uid, gid, PathBuf::from(home)))
}

#[cfg(unix)]
fn lookup_passwd_by_uid(target_uid: u32) -> Option<(u32, u32, PathBuf)> {
    use std::ffi::CStr;
    let pw = unsafe { libc::getpwuid(target_uid as libc::uid_t) };
    if pw.is_null() {
        return None;
    }
    let (uid, gid, dir_ptr) = unsafe { ((*pw).pw_uid, (*pw).pw_gid, (*pw).pw_dir) };
    if dir_ptr.is_null() {
        return None;
    }
    let home = unsafe { CStr::from_ptr(dir_ptr) }.to_string_lossy().into_owned();
    if home.is_empty() {
        return None;
    }
    Some((uid, gid, PathBuf::from(home)))
}

pub fn effective_user_passwd() -> Option<(u32, u32, PathBuf)> {
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let su = sudo_user.trim();
        if !su.is_empty() && su != "root" {
            #[cfg(unix)]
            if let Some(entry) = lookup_passwd_by_name(su) {
                return Some(entry);
            }
            if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
                for line in passwd.lines() {
                    let parts: Vec<&str> = line.split(':').collect();
                    if parts.len() >= 6 && parts[0] == su && !parts[5].is_empty()
                        && let (Ok(u), Ok(g)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                            return Some((u, g, PathBuf::from(parts[5])));
                        }
                }
            }
        }
    }
    for env_key in ["PKEXEC_UID", "SUDO_UID"] {
        if let Ok(raw_uid) = std::env::var(env_key)
            && let Ok(target_uid) = raw_uid.trim().parse::<u32>()
            && target_uid > 0 {
                #[cfg(unix)]
                if let Some(entry) = lookup_passwd_by_uid(target_uid) {
                    return Some(entry);
                }
                if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
                    for line in passwd.lines() {
                        let parts: Vec<&str> = line.split(':').collect();
                        if parts.len() >= 6 && !parts[5].is_empty()
                            && let (Ok(u), Ok(g)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>())
                                && u == target_uid {
                                    return Some((u, g, PathBuf::from(parts[5])));
                                }
                    }
                }
            }
    }
    None
}

/// Resolves the invoking user's home directory even when invoked via `sudo` or `pkexec`,
/// so privileged operations (`mode transparent`, `ca install`, `uninstall`) share
/// the exact same config/manifest directory as unprivileged commands.
pub fn effective_user_home() -> PathBuf {
    if let Some((_, _, home)) = effective_user_passwd() {
        return home;
    }
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

#[cfg(unix)]
pub fn open_nofollow_for_meta(path: &Path, expect_dir: bool) -> Option<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if expect_dir {
        flags |= libc::O_DIRECTORY;
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if expect_dir {
        if !meta.file_type().is_dir() {
            return None;
        }
    } else if !meta.file_type().is_file() {
        return None;
    }
    Some(f)
}

/// Change permissions on a regular file or directory without following symlinks.
/// Returns `false` if `path` is a symlink, missing, wrong type, or `fchmod` fails.
#[cfg(unix)]
pub fn chmod_no_follow(path: &Path, mode: u32, expect_dir: bool) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Some(f) = open_nofollow_for_meta(path, expect_dir) else {
        return false;
    };
    f.set_permissions(fs::Permissions::from_mode(mode)).is_ok()
}

/// Change ownership of an already-open file descriptor (never follows symlinks).
#[cfg(unix)]
pub fn fchown_no_follow(file: &fs::File, uid: u32, gid: u32) -> bool {
    use std::os::unix::io::AsRawFd;
    unsafe { libc::fchown(file.as_raw_fd(), uid, gid) == 0 }
}

/// Change ownership of `path` without following symlinks.
/// Regular files and directories are opened with `O_NOFOLLOW` and updated via `fchown`.
#[cfg(unix)]
pub fn chown_no_follow_checked(path: &Path, uid: u32, gid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return false;
    }
    let expect_dir = ft.is_dir();
    if expect_dir || ft.is_file() {
        let Some(f) = open_nofollow_for_meta(path, expect_dir) else {
            return false;
        };
        return fchown_no_follow(&f, uid, gid);
    }
    std::os::unix::fs::lchown(path, Some(uid), Some(gid)).is_ok()
}

#[cfg(unix)]
fn parent_dir_owner_no_follow(path: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent()?;
    let parent_meta = fs::symlink_metadata(parent).ok()?;
    if !parent_meta.file_type().is_dir() {
        return None;
    }
    Some((parent_meta.uid(), parent_meta.gid()))
}

#[cfg(unix)]
fn chown_fd_to_effective_user(file: &fs::File, path: &Path) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some((uid, gid, home)) = effective_user_passwd() else {
        return;
    };
    let parent_uid = parent_dir_owner_no_follow(path).map(|(pu, _)| pu);
    if should_chown_back_to_invoker(path, &home, parent_uid, uid) {
        let _ = fchown_no_follow(file, uid, gid);
    }
}

/// When running as `root` on behalf of a non-root user (`sudo` / `pkexec`), chown newly created
/// files/dirs under the user's XDG config/cache tree back to that user so non-root `start` never
/// hits `Permission denied` on `ca.key`, `ui.token`, or `config.yaml`.
/// Refuses symlinks unconditionally and uses `O_NOFOLLOW` + `fchown` / `lchown`.
pub fn chown_to_effective_user(
    #[cfg_attr(not(unix), allow(unused_variables))]
    path: &Path,
) {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let Some((uid, gid, home)) = effective_user_passwd() else {
            return;
        };
        let parent_uid = parent_dir_owner_no_follow(path).map(|(pu, _)| pu);
        if should_chown_back_to_invoker(path, &home, parent_uid, uid) {
            let _ = chown_no_follow_checked(path, uid, gid);
        }
    }
}

/// Decide whether a file written as root (under `sudo`) belongs to the invoking user: inside their
/// home, under `/tmp` (`/private/tmp` on macOS), or inside a real (non-symlink) directory the invoker
/// already owns (e.g. a custom `--config-dir`). Paths with `..` components and root-owned parents
/// are never handed back.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn should_chown_back_to_invoker(
    path: &Path,
    home: &Path,
    parent_uid: Option<u32>,
    invoker_uid: u32,
) -> bool {
    if invoker_uid == 0 {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    path.starts_with(home)
        || path.starts_with("/tmp")
        || path.starts_with("/private/tmp")
        || parent_uid == Some(invoker_uid)
}

/// When running as `root` and writing an operational log file (`daemon.log`, `egress-violations.log`)
/// inside a non-symlink directory owned by a non-root user (for example a bind-mounted host-owned
/// logs directory), match the file's owner/group to the parent directory while keeping `0600` private
/// permissions so the host/parent-dir owner can read it without exposing it world-readable.
pub fn chown_to_parent_dir_owner_if_root(file_path: &Path) {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let Some((parent_uid, parent_gid)) = parent_dir_owner_no_follow(file_path) else {
            return;
        };
        if parent_uid == 0 {
            return;
        }
        let _ = chown_no_follow_checked(file_path, parent_uid, parent_gid);
    }
    #[cfg(not(unix))]
    {
        let _ = file_path;
    }
}

impl AppPaths {
    pub fn resolve(cfg: &AppConfig) -> Self {
        let home = effective_user_home();
        let slug = &cfg.brand.slug;
        let env_prefix = &cfg.brand.env_prefix;

        let config_dir = cfg
            .config_dir
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| {
                crate::brand::env_var_with_prefix(env_prefix, "CONFIG_DIR")
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| {
                std::env::var("XDG_CONFIG_HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.join(".config"))
                    .join(slug)
            });

        let cache_dir = cfg
            .cache_dir
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| {
                crate::brand::env_var_with_prefix(env_prefix, "CACHE_DIR")
                    .map(PathBuf::from)
            })
            .or_else(|| {
                crate::brand::env_var_with_prefix(env_prefix, "DATA_DIR")
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| {
                std::env::var("XDG_CACHE_HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.join(".cache"))
                    .join(slug)
            });

        let creds_dir = crate::brand::env_var_with_prefix(env_prefix, "CREDS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join("creds"));
        let policy_file = std::env::var(format!("{env_prefix}_POLICY_FILE"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join("egress.yaml"));
        let rewrites_file = std::env::var(format!("{env_prefix}_REWRITES_FILE"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join("rewrites.yaml"));
        let ca_dir = creds_dir.join("ca");
        let logs_dir = cache_dir.join("logs");
        let policy_backups_dir = cache_dir.join("backups");
        let archive_flows_dir = cache_dir.join("archived-flows");
        let captures_dir = cache_dir.join("captures");
        let scratch_dir = cache_dir.join("scratch");
        let dns_dir = cache_dir.join("dns");

        Self {
            config_file: config_dir.join("config.yaml"),
            policy_file,
            rewrites_file,
            custom_rules_file: config_dir.join("dissector_rules.json"),
            fingerprints_file: config_dir.join("fingerprints.json"),
            dlp_catalog_file: config_dir.join("dlp_catalog.yaml"),
            semantic_rules_file: config_dir.join("semantic_rules.yaml"),
            protos_dir: config_dir.join("protos"),
            templates_egress_dir: config_dir.join("templates").join("egress"),
            dissectors_dir: config_dir.join("dissectors"),
            manifest_file: config_dir.join("manifest.json"),
            ca_cert: ca_dir.join("ca.crt"),
            ca_key: ca_dir.join("ca.key"),
            token_file: creds_dir.join("ui.token"),
            daemon_log: logs_dir.join("daemon.log"),
            violations_log: logs_dir.join("egress-violations.log"),
            rewrite_hits_log: logs_dir.join("rewrite-hits.jsonl"),
            pid_file: cache_dir.join("daemon.pid"),
            creds_dir,
            ca_dir,
            logs_dir,
            policy_backups_dir,
            archive_flows_dir,
            captures_dir,
            scratch_dir,
            dns_dir,
            config_dir,
            cache_dir,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [
            &self.config_dir,
            &self.protos_dir,
            &self.templates_egress_dir,
            &self.dissectors_dir,
            &self.creds_dir,
            &self.ca_dir,
            &self.cache_dir,
            &self.logs_dir,
            &self.policy_backups_dir,
            &self.archive_flows_dir,
            &self.captures_dir,
            &self.scratch_dir,
            &self.dns_dir,
        ] {
            fs::create_dir_all(d).with_context(|| format!("create dir {}", d.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let euid = unsafe { libc::geteuid() };
            for priv_dir in [
                &self.config_dir,
                &self.creds_dir,
                &self.ca_dir,
                &self.captures_dir,
                &self.logs_dir,
                &self.archive_flows_dir,
                &self.policy_backups_dir,
                &self.scratch_dir,
            ] {
                if *priv_dir == self.logs_dir
                    && euid == 0
                    && fs::symlink_metadata(priv_dir)
                        .map(|m| m.file_type().is_dir() && m.uid() != 0)
                        .unwrap_or(false)
                {
                    continue;
                }
                let _ = chmod_no_follow(priv_dir, 0o700, true);
            }
            let ai_decisions_log = self.logs_dir.join("ai-decisions.jsonl");
            for priv_file in [
                &self.config_file,
                &self.token_file,
                &self.ca_key,
                &self.daemon_log,
                &self.violations_log,
                &self.rewrite_hits_log,
                &ai_decisions_log,
            ] {
                let _ = chmod_no_follow(priv_file, 0o600, false);
            }
            for op_log in [&self.daemon_log, &self.violations_log] {
                if fs::symlink_metadata(op_log)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                {
                    chown_to_parent_dir_owner_if_root(op_log);
                }
            }
            for d in [
                &self.config_dir,
                &self.protos_dir,
                &self.templates_egress_dir,
                &self.dissectors_dir,
                &self.creds_dir,
                &self.ca_dir,
                &self.cache_dir,
                &self.logs_dir,
                &self.policy_backups_dir,
                &self.archive_flows_dir,
                &self.captures_dir,
                &self.scratch_dir,
                &self.dns_dir,
            ] {
                chown_to_effective_user(d);
            }
        }
        Ok(())
    }

    pub fn cache_stats(&self) -> CacheStats {
        let specs = [
            ("captures", &self.captures_dir),
            ("logs", &self.logs_dir),
            ("archived_flows", &self.archive_flows_dir),
            ("backups", &self.policy_backups_dir),
            ("scratch", &self.scratch_dir),
            ("dns", &self.dns_dir),
        ];
        let mut buckets = Vec::new();
        let mut total_files = 0usize;
        let mut total_bytes = 0u64;
        for (name, dir) in specs {
            let (files, bytes) = dir_usage(dir);
            total_files += files;
            total_bytes += bytes;
            buckets.push(CacheBucketStat {
                name: name.to_string(),
                path: dir.display().to_string(),
                files,
                bytes,
            });
        }
        CacheStats {
            cache_dir: self.cache_dir.display().to_string(),
            total_files,
            total_bytes,
            buckets,
        }
    }

    /// Cleans ephemeral cache artifacts (packets, logs, archived flows, scratch, backups)
    /// without touching durable config or credentials.
    pub fn clean_cache(&self, include_dns: bool) -> Result<u64> {
        let before = self.cache_stats().total_bytes;
        let mut targets: Vec<&PathBuf> = vec![
            &self.captures_dir,
            &self.logs_dir,
            &self.archive_flows_dir,
            &self.policy_backups_dir,
            &self.scratch_dir,
        ];
        if include_dns {
            targets.push(&self.dns_dir);
        }
        for d in targets {
            if d.exists() {
                let _ = fs::remove_dir_all(d);
            }
            fs::create_dir_all(d)?;
        }
        let after = self.cache_stats().total_bytes;
        Ok(before.saturating_sub(after))
    }
}

fn dir_usage(path: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                let (f, b) = dir_usage(&p);
                files += f;
                bytes += b;
            } else if let Ok(m) = e.metadata() {
                files += 1;
                bytes += m.len();
            }
        }
    }
    (files, bytes)
}

fn default_transparent_ports() -> Vec<u16> {
    vec![80, 443]
}

fn default_socket_mark() -> u32 {
    0x1337
}

fn default_vault_ui_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_vault_ui_port() -> u16 {
    8091
}

fn default_vault_request_timeout_secs() -> u64 {
    60
}

fn default_tls_fail_threshold() -> u32 {
    3
}

fn default_true() -> bool {
    true
}

impl AppConfig {
    /// Proxy's own listening ports that must NEVER be redirected back into the
    /// transparent listener (prevents self-redirect loops).
    pub fn own_listen_ports(&self) -> Vec<u16> {
        let mut ports = Vec::new();
        for p in [
            self.ui_port,
            self.vault_ui_port,
            self.http_proxy_port,
            self.socks5_port,
            self.transparent_port,
        ] {
            if p > 0 && !ports.contains(&p) {
                ports.push(p);
            }
        }
        ports.sort_unstable();
        ports
    }

    /// Deduplicated, sorted list of valid transparent target ports (fallback: [80, 443]),
    /// excluding Glasstap's own transparent listener port to prevent redirect loops.
    pub fn effective_transparent_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .transparent_ports
            .iter()
            .copied()
            .filter(|&p| p > 0 && p != self.transparent_port)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            ports = vec![80, 443];
        }
        ports
    }
}

/// Parse a comma/whitespace-separated port list (e.g. "80, 443, 8443, 9443").
pub fn parse_port_list(raw: &str) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace() || c == ';') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let port: u16 = t
            .parse()
            .with_context(|| format!("invalid TCP port '{t}' (must be 1..65535)"))?;
        if port == 0 {
            anyhow::bail!("TCP port 0 is invalid");
        }
        if !out.contains(&port) {
            out.push(port);
        }
    }
    if out.len() > 64 {
        anyhow::bail!(
            "too many custom ports (max 64); enable transparent_all_ports for catch-all mode"
        );
    }
    out.sort_unstable();
    Ok(out)
}

fn normalize_default_brand(cfg: &mut AppConfig) {
    if cfg.brand.slug == crate::brand::DEFAULT_SLUG
        && crate::brand::env_var_with_prefix(&cfg.brand.env_prefix, "REPOSITORY").is_none()
    {
        cfg.brand.repository = crate::brand::DEFAULT_REPOSITORY.to_string();
    }
}

/// Read-only config loader for inspection commands (`status`, `doctor`, `version`, `manifest`,
/// `completions`, `cache status`, `ai status`). Never creates directories or writes config files,
/// so unprivileged users (e.g. non-root container users) can inspect state without crashing.
pub fn load_config_read_only(
    override_path: Option<&Path>,
    config_dir_override: Option<&Path>,
    cache_dir_override: Option<&Path>,
) -> (AppConfig, AppPaths) {
    let mut cfg = AppConfig::default();
    if let Some(d) = config_dir_override {
        cfg.config_dir = Some(d.display().to_string());
    }
    if let Some(d) = cache_dir_override {
        cfg.cache_dir = Some(d.display().to_string());
    }
    let initial_paths = AppPaths::resolve(&cfg);
    let cfg_path = override_path.unwrap_or(&initial_paths.config_file);
    if let Ok(raw) = fs::read_to_string(cfg_path)
        && !raw.trim().is_empty()
        && let Ok(parsed) = serde_saphyr::from_str::<AppConfig>(&raw)
    {
        cfg = parsed;
        if let Some(d) = config_dir_override {
            cfg.config_dir = Some(d.display().to_string());
        }
        if let Some(d) = cache_dir_override {
            cfg.cache_dir = Some(d.display().to_string());
        }
    }
    normalize_default_brand(&mut cfg);
    let paths = AppPaths::resolve(&cfg);
    (cfg, paths)
}

/// Crash-proof config loader for emergency CLI commands (`rollback`, `stop`, `mode off/portal`).
/// Never fails even if config.yaml is corrupted or unreadable.
pub fn load_config_best_effort(
    override_path: Option<&Path>,
    config_dir_override: Option<&Path>,
    cache_dir_override: Option<&Path>,
) -> (AppConfig, AppPaths, Option<String>) {
    match load_or_init_config(override_path, config_dir_override, cache_dir_override) {
        Ok((cfg, paths)) => (cfg, paths, None),
        Err(e) => {
            let mut cfg = AppConfig::default();
            if let Some(d) = config_dir_override {
                cfg.config_dir = Some(d.display().to_string());
            }
            if let Some(d) = cache_dir_override {
                cfg.cache_dir = Some(d.display().to_string());
            }
            normalize_default_brand(&mut cfg);
            let paths = AppPaths::resolve(&cfg);
            (cfg, paths, Some(e.to_string()))
        }
    }
}

pub fn load_or_init_config(
    override_path: Option<&Path>,
    config_dir_override: Option<&Path>,
    cache_dir_override: Option<&Path>,
) -> Result<(AppConfig, AppPaths)> {
    let mut cfg = AppConfig::default();
    if let Some(d) = config_dir_override {
        cfg.config_dir = Some(d.display().to_string());
    }
    if let Some(d) = cache_dir_override {
        cfg.cache_dir = Some(d.display().to_string());
    }
    let initial_paths = AppPaths::resolve(&cfg);
    let cfg_path = override_path.unwrap_or(&initial_paths.config_file);
    if cfg_path.exists() {
        let raw = fs::read_to_string(cfg_path)
            .with_context(|| format!("read config {}", cfg_path.display()))?;
        if !raw.trim().is_empty() {
            cfg = serde_saphyr::from_str(&raw)
                .with_context(|| format!("parse config {}", cfg_path.display()))?;
            if let Some(d) = config_dir_override {
                cfg.config_dir = Some(d.display().to_string());
            }
            if let Some(d) = cache_dir_override {
                cfg.cache_dir = Some(d.display().to_string());
            }
        }
    }
    normalize_default_brand(&mut cfg);
    let paths = AppPaths::resolve(&cfg);
    paths.ensure_dirs()?;
    if !paths.config_file.exists() {
        save_config(&cfg, &paths.config_file)?;
    }
    Ok((cfg, paths))
}

pub fn save_config(cfg: &AppConfig, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = format!(
        "# {} runtime configuration\n{}",
        cfg.brand.app_name,
        serde_saphyr::to_string(cfg)?
    );
    atomic_write_text(path, &body, 0o600)
}

pub fn atomic_write_text(path: &Path, content: &str, mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        uuid::Uuid::new_v4().simple()
    ));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut f = opts.open(&tmp)?;
        if let Err(e) = f.write_all(content.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        let _ = f.set_permissions(fs::Permissions::from_mode(mode));
        chown_fd_to_effective_user(&f, &tmp);
        drop(f);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(&tmp, content)?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
