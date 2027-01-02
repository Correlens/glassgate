use crate::config::{AppConfig, AppPaths};
use crate::host::dns::{revert_host_dns_iface_with_cache, route_host_dns_iface_with_cache};
use crate::host::firewall::{current_uid, disable_transparent, enable_transparent};
use crate::host::installer::{rollback_runtime_alterations, uninstall_privileged_entries};
use crate::host::manifest::{AlterationKind, clear_alteration_kind, record_alteration};
use crate::proxy::ca::{CaAuthority, install_ca_everywhere, uninstall_ca_everywhere};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_SYS_PTRACE: u64 = 1 << 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationStrategy {
    DirectRoot,
    DirectCapabilities,
    PkexecDesktop,
    ContainerDirect,
    ContainerProxyOnly,
    HeadlessManualSudo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeContext {
    pub uid: u32,
    pub is_root: bool,
    pub cap_net_admin: bool,
    pub cap_net_bind_service: bool,
    pub cap_dac_read_search: bool,
    pub cap_sys_ptrace: bool,
    pub is_container: bool,
    pub is_systemd_service: bool,
    pub has_desktop: bool,
    pub desktop_env: Option<String>,
    pub pkexec_path: Option<String>,
    pub polkit_policy_installed: bool,
    pub elevation_strategy: ElevationStrategy,
    pub can_elevate_from_ui: bool,
    pub mode_label: String,
    pub summary: String,
}

impl RuntimeContext {
    pub fn probe(slug: &str) -> Self {
        let uid = current_uid();
        let is_root = uid == 0;
        let cap_eff = read_cap_eff().unwrap_or(0);
        let cap_net_admin = is_root || (cap_eff & CAP_NET_ADMIN) != 0;
        let cap_net_bind_service = is_root || (cap_eff & CAP_NET_BIND_SERVICE) != 0;
        let cap_dac_read_search = is_root || (cap_eff & CAP_DAC_READ_SEARCH) != 0;
        let cap_sys_ptrace = is_root || (cap_eff & CAP_SYS_PTRACE) != 0;

        let is_container = detect_container();
        let env_prefix = env!("BRAND_ENV_PREFIX");
        let daemon_mode = std::env::var(format!("{env_prefix}_DAEMON_MODE")).unwrap_or_default();
        let is_systemd_service = !is_container
            && (daemon_mode.starts_with("systemd") || std::env::var_os("NOTIFY_SOCKET").is_some());

        let has_desktop = !is_container
            && (std::env::var("WAYLAND_DISPLAY")
                .ok()
                .is_some_and(|v| !v.trim().is_empty())
                || std::env::var("DISPLAY")
                    .ok()
                    .is_some_and(|v| !v.trim().is_empty()));
        let desktop_env = std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let pkexec_path = find_pkexec();
        let policy_file = polkit_policy_path(slug);
        let polkit_policy_installed = policy_file.exists();

        let (elevation_strategy, can_elevate_from_ui, mode_label, summary) = if is_container {
            if is_root || cap_net_admin {
                (
                    ElevationStrategy::ContainerDirect,
                    true,
                    "Container (NET_ADMIN)".to_string(),
                    "Container mode with CAP_NET_ADMIN/root: transparent redirection applies directly; host-only desktop/resolvectl controls disabled.".to_string(),
                )
            } else {
                (
                    ElevationStrategy::ContainerProxyOnly,
                    false,
                    "Container (Proxy Mode)".to_string(),
                    "Container mode without CAP_NET_ADMIN: explicit HTTP/SOCKS5 proxy active; kernel firewall & host DNS controls disabled.".to_string(),
                )
            }
        } else if is_root {
            (
                ElevationStrategy::DirectRoot,
                true,
                if is_systemd_service {
                    "Systemd Service (Root)".to_string()
                } else {
                    "Host (Root)".to_string()
                },
                "Running with root privileges: firewall, CA trust, and DNS changes apply directly without prompts.".to_string(),
            )
        } else if cap_net_admin {
            (
                ElevationStrategy::DirectCapabilities,
                true,
                if is_systemd_service {
                    "Systemd Service (CAP_NET_ADMIN)".to_string()
                } else {
                    "Host (CAP_NET_ADMIN)".to_string()
                },
                "Running unprivileged with ambient CAP_NET_ADMIN: firewall rules apply directly without root.".to_string(),
            )
        } else if has_desktop && pkexec_path.is_some() {
            (
                ElevationStrategy::PkexecDesktop,
                true,
                format!(
                    "Desktop (Polkit{})",
                    desktop_env
                        .as_deref()
                        .map(|d| format!(" · {d}"))
                        .unwrap_or_default()
                ),
                "Desktop session detected: privileged Web UI actions trigger a native Polkit (pkexec) authentication dialog with strictly typed parameters.".to_string(),
            )
        } else {
            (
                ElevationStrategy::HeadlessManualSudo,
                false,
                if cfg!(target_os = "macos") {
                    "macOS (Explicit Proxy)".to_string()
                } else {
                    "Headless (Non-Root)".to_string()
                },
                if cfg!(target_os = "macos") {
                    "macOS explicit HTTP/SOCKS5 proxy mode: install as a LaunchAgent (`gtap install --launchd --enable`) or run privileged CA operations with `sudo`.".to_string()
                } else {
                    "No desktop Polkit agent or CAP_NET_ADMIN detected: run privileged actions from terminal with sudo or install as a systemd service.".to_string()
                },
            )
        };

        Self {
            uid,
            is_root,
            cap_net_admin,
            cap_net_bind_service,
            cap_dac_read_search,
            cap_sys_ptrace,
            is_container,
            is_systemd_service,
            has_desktop,
            desktop_env,
            pkexec_path,
            polkit_policy_installed,
            elevation_strategy,
            can_elevate_from_ui,
            mode_label,
            summary,
        }
    }
}

fn read_cap_eff() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(hex_val) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(hex_val.trim(), 16).ok();
        }
    }
    None
}

pub fn detect_container() -> bool {
    if std::env::var(format!("{}_CONTAINER", env!("BRAND_ENV_PREFIX")))
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
    {
        return true;
    }
    if std::env::var("container")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        return true;
    }
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if let Ok(cg) = fs::read_to_string("/proc/1/cgroup") {
        let lower = cg.to_ascii_lowercase();
        if lower.contains("docker")
            || lower.contains("containerd")
            || lower.contains("kubepods")
            || lower.contains("libpod")
            || lower.contains("podman")
            || lower.contains("lxc")
        {
            return true;
        }
    }
    false
}

fn find_pkexec() -> Option<String> {
    for candidate in ["/usr/bin/pkexec", "/bin/pkexec"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(candidate.to_string());
        }
    }
    None
}

pub fn polkit_action_id(slug: &str) -> String {
    let safe: String = slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("io.{safe}.privileged")
}

pub fn polkit_policy_path(slug: &str) -> PathBuf {
    PathBuf::from(format!(
        "/usr/share/polkit-1/actions/{}.policy",
        polkit_action_id(slug)
    ))
}

#[cfg(target_os = "linux")]
pub fn ensure_ambient_capabilities() {
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    const CAP_NET_ADMIN_NUM: libc::c_ulong = 12;
    const CAP_NET_ADMIN_BIT: u32 = 1u32 << 12;

    unsafe {
        let mut hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapUserData::default(); 2];
        if libc::syscall(
            libc::SYS_capget,
            &mut hdr as *mut CapUserHeader,
            data.as_mut_ptr(),
        ) == 0
            && (data[0].permitted & CAP_NET_ADMIN_BIT) != 0
        {
            if (data[0].inheritable & CAP_NET_ADMIN_BIT) == 0
                || (data[0].effective & CAP_NET_ADMIN_BIT) == 0
            {
                data[0].inheritable |= CAP_NET_ADMIN_BIT;
                data[0].effective |= CAP_NET_ADMIN_BIT;
                let _ = libc::syscall(
                    libc::SYS_capset,
                    &hdr as *const CapUserHeader,
                    data.as_ptr(),
                );
            }
            let _ = libc::prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                CAP_NET_ADMIN_NUM,
                0,
                0,
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn ensure_ambient_capabilities() {}

/// Verifies with the kernel whether the current process can apply `SO_MARK` on outbound sockets.
#[cfg(target_os = "linux")]
pub fn can_set_socket_mark(mark: u32) -> bool {
    if mark == 0 {
        return true;
    }
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let m_val = mark as libc::c_int;
        let rc = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &m_val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::close(fd);
        rc == 0
    }
}

#[cfg(not(target_os = "linux"))]
pub fn can_set_socket_mark(_mark: u32) -> bool {
    false
}

/// Probes for CAP_NET_ADMIN on Linux. If missing on a host desktop system,
/// prompts via pkexec / Polkit to execute `setcap cap_net_admin+eip <exe>`
/// and re-executes the process so capabilities become effective.
pub fn probe_and_ensure_cap_net_admin(cfg: &AppConfig) -> Result<()> {
    let prefix = cfg.brand.env_prefix.as_str();
    if std::env::var(format!("{prefix}_NO_CAP_PROBE")).is_ok() {
        return Ok(());
    }
    ensure_ambient_capabilities();
    let rt = RuntimeContext::probe(&cfg.brand.slug);
    // Systemd service units are intentionally non-interactive (no GUI pkexec dialog on boot/start):
    // system units get AmbientCapabilities=CAP_NET_ADMIN, while user units use setcap once per install.
    if rt.is_root || rt.cap_net_admin || rt.is_container || rt.is_systemd_service {
        return Ok(());
    }

    let Ok(exe) = std::env::current_exe() else {
        return Ok(());
    };
    let real_exe = exe.canonicalize().unwrap_or(exe);

    // Check if getcap already shows cap_net_admin on disk
    let already_set = Command::new("getcap")
        .arg(&real_exe)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("cap_net_admin"))
        .unwrap_or(false);

    if already_set {
        return Ok(());
    }

    let can_prompt = std::io::stdin().is_terminal() || rt.has_desktop;
    if !can_prompt {
        return Ok(());
    }

    if let Some(ref pkexec) = rt.pkexec_path {
        eprintln!(
            "[*] Probing kernel capabilities for transparent proxying & SO_MARK loop prevention..."
        );
        eprintln!("[*] CAP_NET_ADMIN is missing on '{}'", real_exe.display());
        eprintln!(
            "[*] Requesting authorization to grant CAP_NET_ADMIN (`setcap cap_net_admin+eip`) ..."
        );

        let mut cmd = Command::new(pkexec);
        cmd.arg("setcap").arg("cap_net_admin+eip").arg(&real_exe);
        match cmd.status() {
            #[cfg(unix)]
            Ok(st) if st.success() => {
                eprintln!(
                    "[✓] Successfully granted CAP_NET_ADMIN. Re-executing process with active capabilities..."
                );
                use std::os::unix::process::CommandExt;
                let err = Command::new(&real_exe)
                    .args(std::env::args().skip(1))
                    .exec();
                anyhow::bail!("Failed to re-execute {}: {err}", real_exe.display());
            }
            Ok(st) => {
                eprintln!(
                    "[warn] Polkit authorization cancelled or failed (exit {}).",
                    st.code().unwrap_or(-1)
                );
                eprintln!(
                    "[warn] Running without CAP_NET_ADMIN. Transparent mode requires: sudo setcap cap_net_admin+eip {}",
                    real_exe.display()
                );
            }
            Err(e) => {
                eprintln!(
                    "[warn] Could not invoke pkexec ({e}). Run manually: sudo setcap cap_net_admin+eip {}",
                    real_exe.display()
                );
            }
        }
    } else {
        eprintln!(
            "[warn] Binary lacks CAP_NET_ADMIN. Run: sudo setcap cap_net_admin+eip {}",
            real_exe.display()
        );
    }
    Ok(())
}

/// Strictly sanitized validators — zero shell interpolation anywhere.
pub fn sanitize_slug(slug: &str) -> Result<String> {
    let s = slug.trim();
    if s.is_empty() || s.len() > 48 || s.starts_with('-') {
        anyhow::bail!("invalid slug '{s}'");
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!("slug contains forbidden characters: '{s}'");
    }
    Ok(s.to_string())
}

pub fn sanitize_nft_table(name: &str) -> Result<String> {
    let s = name.trim();
    if s.is_empty() || s.len() > 32 || s.starts_with('-') {
        anyhow::bail!("invalid nftables table name '{s}'");
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        anyhow::bail!("nftables table name contains forbidden characters: '{s}'");
    }
    Ok(s.to_string())
}

pub fn sanitize_interface(iface: &str) -> Result<String> {
    let s = iface.trim();
    if s.is_empty() || s.len() > 15 || s.starts_with('-') {
        anyhow::bail!("invalid network interface name '{s}'");
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        anyhow::bail!("interface name contains forbidden characters: '{s}'");
    }
    Ok(s.to_string())
}

pub fn sanitize_dir_path(p: &Path) -> Result<PathBuf> {
    let raw = p
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path"))?;
    if raw.is_empty() || raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        anyhow::bail!("path contains control characters");
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            anyhow::bail!("parent directory traversal '..' is not allowed");
        }
    }
    if !p.is_absolute() {
        anyhow::bail!("path must be absolute: {}", p.display());
    }
    Ok(p.to_path_buf())
}

/// Strictly typed, closed set of privileged operations.
/// Web UI API handlers construct these enums from validated JSON fields;
/// no arbitrary command names or shell strings can ever be passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegedOp {
    FirewallEnable {
        proxy_uid: u32,
        include_containers: bool,
        transparent_port: u16,
        intercept_ports: Vec<u16>,
        all_ports: bool,
    },
    FirewallDisable,
    CaInstall {
        provision_tools: bool,
    },
    CaUninstall,
    CaRotate,
    DnsRoute {
        dns_ip: IpAddr,
        dns_port: u16,
        interface: String,
    },
    DnsRevert {
        interface: String,
    },
    Rollback {
        include_ca: bool,
    },
    UninstallPrivileged {
        unprotect_vaults: bool,
    },
    VaultProtect {
        target: PathBuf,
        mode: crate::vault::VaultMode,
        hide_names: bool,
        force_encrypted: bool,
    },
    VaultUnprotect {
        target_or_id: String,
    },
    VaultMintSession,
    VaultListPending,
    VaultDecide {
        request_id: String,
        decision: crate::vault::store::DecisionKind,
        lease_secs: Option<u64>,
        force_interpreter: bool,
    },
    VaultRules,
    VaultRuleRemove {
        rule_id: String,
    },
    VaultStop,
    VaultServiceInstall {
        observe_gid: Option<u32>,
    },
    VaultServiceUninstall,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrivilegedOutcome {
    pub elevated_via: String,
    pub message: String,
}

impl PrivilegedOp {
    pub fn validate(&self, cfg: &AppConfig) -> Result<()> {
        sanitize_slug(&cfg.brand.slug)?;
        sanitize_nft_table(&cfg.brand.nft_table)?;
        match self {
            Self::FirewallEnable {
                transparent_port,
                intercept_ports,
                ..
            } => {
                if *transparent_port == 0 {
                    anyhow::bail!("transparent_port is disabled (0)");
                }
                if intercept_ports.len() > 64 {
                    anyhow::bail!("too many intercept_ports (max 64)");
                }
                if intercept_ports.contains(&0) {
                    anyhow::bail!("intercept_ports cannot contain 0");
                }
            }
            Self::FirewallDisable => {}
            Self::DnsRoute {
                dns_port,
                interface,
                ..
            } => {
                if *dns_port == 0 {
                    anyhow::bail!("dns_port must be > 0");
                }
                sanitize_interface(interface)?;
            }
            Self::DnsRevert { interface } => {
                sanitize_interface(interface)?;
            }
            Self::CaInstall { .. }
            | Self::CaUninstall
            | Self::CaRotate
            | Self::Rollback { .. }
            | Self::UninstallPrivileged { .. }
            | Self::VaultMintSession
            | Self::VaultListPending
            | Self::VaultRules
            | Self::VaultStop
            | Self::VaultServiceInstall { .. }
            | Self::VaultServiceUninstall => {}
            Self::VaultProtect { target, .. } => {
                sanitize_dir_path(target)?;
            }
            Self::VaultUnprotect { target_or_id } => {
                if target_or_id.trim().is_empty() || target_or_id.contains('\0') {
                    anyhow::bail!("invalid vault target or id");
                }
            }
            Self::VaultDecide { request_id, .. } => {
                if request_id.trim().is_empty()
                    || !request_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                {
                    anyhow::bail!("invalid vault request_id '{request_id}'");
                }
            }
            Self::VaultRuleRemove { rule_id } => {
                if rule_id.trim().is_empty()
                    || !rule_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                {
                    anyhow::bail!("invalid vault rule_id '{rule_id}'");
                }
            }
        }
        Ok(())
    }

    pub fn is_vault_op(&self) -> bool {
        matches!(
            self,
            Self::UninstallPrivileged {
                unprotect_vaults: true
            } | Self::VaultProtect { .. }
                | Self::VaultUnprotect { .. }
                | Self::VaultMintSession
                | Self::VaultListPending
                | Self::VaultDecide { .. }
                | Self::VaultRules
                | Self::VaultRuleRemove { .. }
                | Self::VaultStop
                | Self::VaultServiceInstall { .. }
                | Self::VaultServiceUninstall
        )
    }

    fn needs_full_root_only(&self) -> bool {
        !matches!(self, Self::FirewallEnable { .. } | Self::FirewallDisable)
    }

    fn host_only_in_container(&self) -> bool {
        matches!(self, Self::DnsRoute { .. } | Self::DnsRevert { .. })
    }

    #[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
    fn manual_cli_hint(&self, alias: &str) -> String {
        match self {
            Self::FirewallEnable {
                include_containers: true,
                ..
            } => {
                format!("sudo {alias} mode transparent --containers")
            }
            Self::FirewallEnable {
                include_containers: false,
                ..
            } => {
                format!("sudo {alias} mode transparent")
            }
            Self::FirewallDisable => format!("sudo {alias} mode off"),
            Self::CaInstall {
                provision_tools: true,
            } => format!("sudo {alias} ca install --provision-tools"),
            Self::CaInstall {
                provision_tools: false,
            } => format!("sudo {alias} ca install"),
            Self::CaUninstall => format!("sudo {alias} ca uninstall"),
            Self::CaRotate => format!("sudo {alias} ca rotate"),
            Self::DnsRoute { .. } => format!("sudo {alias} dns on"),
            Self::DnsRevert { .. } => format!("sudo {alias} mode portal"),
            Self::Rollback { include_ca: true } => format!("sudo {alias} rollback --include-ca"),
            Self::Rollback { include_ca: false } => format!("sudo {alias} rollback"),
            Self::UninstallPrivileged {
                unprotect_vaults: true,
            } => format!("sudo {alias} uninstall --unprotect-vaults"),
            Self::UninstallPrivileged {
                unprotect_vaults: false,
            } => format!("sudo {alias} uninstall"),
            Self::VaultProtect { target, mode, .. } => {
                format!("sudo {alias} vault protect \"{}\" --mode {mode}", target.display())
            }
            Self::VaultUnprotect { target_or_id } => {
                format!("sudo {alias} vault unprotect \"{target_or_id}\"")
            }
            Self::VaultMintSession => format!("sudo {alias} vault panel"),
            Self::VaultListPending => format!("sudo {alias} vault list"),
            Self::VaultDecide { request_id, .. } => {
                format!("sudo {alias} vault decide {request_id} allow")
            }
            Self::VaultRules => format!("sudo {alias} vault rules"),
            Self::VaultRuleRemove { rule_id } => format!("sudo {alias} vault unrule {rule_id}"),
            Self::VaultStop => format!("sudo {alias} vault stop"),
            Self::VaultServiceInstall { .. } => format!("sudo {alias} vault service install"),
            Self::VaultServiceUninstall => format!("sudo {alias} vault service uninstall"),
        }
    }

    pub fn to_helper_args(&self) -> Vec<String> {
        match self {
            Self::FirewallEnable {
                proxy_uid,
                include_containers,
                transparent_port,
                intercept_ports,
                all_ports,
            } => {
                let mut v = vec![
                    "_privileged".into(),
                    "firewall-enable".into(),
                    "--proxy-uid".into(),
                    proxy_uid.to_string(),
                    "--transparent-port".into(),
                    transparent_port.to_string(),
                ];
                if !intercept_ports.is_empty() {
                    let csv = intercept_ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    v.push("--intercept-ports".into());
                    v.push(csv);
                }
                if *all_ports {
                    v.push("--all-ports".into());
                }
                if *include_containers {
                    v.push("--containers".into());
                }
                v
            }
            Self::FirewallDisable => vec!["_privileged".into(), "firewall-disable".into()],
            Self::CaInstall { provision_tools } => {
                let mut v = vec!["_privileged".into(), "ca-install".into()];
                if *provision_tools {
                    v.push("--provision-tools".into());
                }
                v
            }
            Self::CaUninstall => vec!["_privileged".into(), "ca-uninstall".into()],
            Self::CaRotate => vec!["_privileged".into(), "ca-rotate".into()],
            Self::DnsRoute {
                dns_ip,
                dns_port,
                interface,
            } => vec![
                "_privileged".into(),
                "dns-route".into(),
                "--dns-ip".into(),
                dns_ip.to_string(),
                "--dns-port".into(),
                dns_port.to_string(),
                "--interface".into(),
                interface.clone(),
            ],
            Self::DnsRevert { interface } => vec![
                "_privileged".into(),
                "dns-revert".into(),
                "--interface".into(),
                interface.clone(),
            ],
            Self::Rollback { include_ca } => {
                let mut v = vec!["_privileged".into(), "rollback".into()];
                if *include_ca {
                    v.push("--include-ca".into());
                }
                v
            }
            Self::UninstallPrivileged { unprotect_vaults } => {
                let mut v = vec!["_privileged".into(), "uninstall-privileged".into()];
                if *unprotect_vaults {
                    v.push("--unprotect-vaults".into());
                }
                v
            }
            Self::VaultProtect {
                target,
                mode,
                hide_names,
                force_encrypted,
            } => {
                let mut v = vec![
                    "_privileged".into(),
                    "vault-protect".into(),
                    "--target".into(),
                    target.to_string_lossy().into_owned(),
                    "--mode".into(),
                    mode.to_string(),
                ];
                if *hide_names {
                    v.push("--hide-names".into());
                }
                if *force_encrypted {
                    v.push("--encrypted".into());
                }
                v
            }
            Self::VaultUnprotect { target_or_id } => vec![
                "_privileged".into(),
                "vault-unprotect".into(),
                "--target".into(),
                target_or_id.clone(),
            ],
            Self::VaultMintSession => vec!["_privileged".into(), "vault-mint-session".into()],
            Self::VaultListPending => vec!["_privileged".into(), "vault-list-pending".into()],
            Self::VaultDecide {
                request_id,
                decision,
                lease_secs,
                force_interpreter,
            } => {
                let dec_s = match decision {
                    crate::vault::store::DecisionKind::AllowOnce => "allow",
                    crate::vault::store::DecisionKind::AllowLease => "lease",
                    crate::vault::store::DecisionKind::DenyOnce => "deny",
                    crate::vault::store::DecisionKind::AllowAlways => "always-allow",
                    crate::vault::store::DecisionKind::DenyAlways => "always-deny",
                };
                let mut v = vec![
                    "_privileged".into(),
                    "vault-decide".into(),
                    "--request-id".into(),
                    request_id.clone(),
                    "--decision".into(),
                    dec_s.into(),
                ];
                if let Some(ls) = lease_secs {
                    v.push("--lease-secs".into());
                    v.push(ls.to_string());
                }
                if *force_interpreter {
                    v.push("--force-interpreter".into());
                }
                v
            }
            Self::VaultRules => vec!["_privileged".into(), "vault-rules".into()],
            Self::VaultRuleRemove { rule_id } => vec![
                "_privileged".into(),
                "vault-rule-remove".into(),
                "--rule-id".into(),
                rule_id.clone(),
            ],
            Self::VaultStop => vec!["_privileged".into(), "vault-stop".into()],
            Self::VaultServiceInstall { observe_gid } => {
                let mut v = vec!["_privileged".into(), "vault-service-install".into()];
                if let Some(g) = observe_gid {
                    v.push("--observe-gid".into());
                    v.push(g.to_string());
                }
                v
            }
            Self::VaultServiceUninstall => {
                vec!["_privileged".into(), "vault-service-uninstall".into()]
            }
        }
    }
}

/// Detects whether a non-root Unix caller currently has passwordless `sudo -n` access
/// (common inside devcontainers such as Glasscage). Used to block silent `:8090` web elevation
/// and to warn in `gtap doctor`.
pub fn detect_nopasswd_sudo() -> bool {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0 {
            return false;
        }
        Command::new("sudo")
            .args(["-n", "true"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Verifies that `path` and every ancestor directory up to filesystem root are owned by root
/// (`uid == 0`) and non-writable by group or others (`mode & 0o022 == 0`).
pub fn verify_root_owned_binary(path: &Path) -> Result<PathBuf> {
    let canon = path
        .canonicalize()
        .with_context(|| format!("canonicalize executable {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&canon)
            .with_context(|| format!("stat executable {}", canon.display()))?;
        if !meta.file_type().is_file() {
            anyhow::bail!("executable {} is not a regular file", canon.display());
        }
        if meta.uid() != 0 {
            anyhow::bail!(
                "refusing to elevate non-root-owned binary {} (owner uid={}); install root-owned binary via `sudo glasstap install --system`",
                canon.display(),
                meta.uid()
            );
        }
        if (meta.mode() & 0o022) != 0 {
            anyhow::bail!(
                "refusing to elevate group/world-writable binary {} (mode={:o})",
                canon.display(),
                meta.mode() & 0o7777
            );
        }
        let mut cur = canon.parent();
        while let Some(dir) = cur {
            let dmeta = fs::metadata(dir)
                .with_context(|| format!("stat ancestor dir {}", dir.display()))?;
            if dmeta.uid() != 0 || (dmeta.mode() & 0o022) != 0 {
                anyhow::bail!(
                    "refusing to elevate binary {}: ancestor directory {} is writable by non-root (uid={}, mode={:o})",
                    canon.display(),
                    dir.display(),
                    dmeta.uid(),
                    dmeta.mode() & 0o7777
                );
            }
            cur = dir.parent();
        }
    }
    #[cfg(windows)]
    {
        let up = canon
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_ascii_uppercase();
        let pf = std::env::var("ProgramFiles")
            .unwrap_or_else(|_| r"C:\Program Files".to_string())
            .to_ascii_uppercase();
        if !Path::new(&up).starts_with(Path::new(&pf)) {
            anyhow::bail!(
                "refusing to elevate user-writable binary {}; install into {pf}\\Glasstap\\",
                canon.display()
            );
        }
    }
    Ok(canon)
}

/// Resolves a verified root/admin-owned binary for `PrivilegedOp::Vault*` elevation.
/// Prefers `current_exe()` if root-owned, otherwise falls back to `/usr/local/bin/<slug>` or `/usr/bin/<slug>`.
pub fn resolve_vault_privileged_binary(slug: &str) -> Result<PathBuf> {
    let cur = std::env::current_exe()
        .context("resolve current executable path")?
        .canonicalize()
        .context("canonicalize current executable path")?;
    if verify_root_owned_binary(&cur).is_ok() {
        return Ok(cur);
    }
    for cand in [
        crate::vault::service::system_binary_path(slug),
        PathBuf::from(format!("/usr/bin/{slug}")),
    ] {
        if cand.is_file() && verify_root_owned_binary(&cand).is_ok() {
            return Ok(cand);
        }
    }
    #[cfg(windows)]
    {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        anyhow::bail!(
            "Refusing to elevate user-writable binary {} for File Vault. Install into `{pf}\\Glasstap\\{slug}.exe` (or run `{slug} vault ...` from an elevated Administrator PowerShell).",
            cur.display(),
        )
    }
    #[cfg(not(windows))]
    anyhow::bail!(
        "Refusing to elevate user-writable binary {} for File Vault. Install a root-owned binary first: `sudo {} vault service install` (or `{}`).",
        cur.display(),
        cur.display(),
        root_owned_install_hint(&cur, slug, cfg!(target_os = "macos"))
    )
}

/// Returns a copy-pasteable CLI command to install & start File Vault for the current install layout.
/// When `/usr/local/bin/<cli_alias>` is not yet provisioned on Unix, uses the resolved executable path
/// so `sudo` succeeds even when `gtap` only lives in `~/.local/bin`.
pub fn vault_service_install_cli_hint(slug: &str, cli_alias: &str) -> String {
    #[cfg(windows)]
    {
        let _ = slug;
        format!("{cli_alias} vault start -d")
    }
    #[cfg(not(windows))]
    {
        let sys_bin = crate::vault::service::system_binary_path(slug);
        let sys_alias = crate::vault::service::system_alias_path(cli_alias);
        let alias_ready = if cli_alias == slug {
            sys_bin.is_file() && verify_root_owned_binary(&sys_bin).is_ok()
        } else {
            sys_alias.exists() && verify_root_owned_binary(&sys_alias).is_ok()
        };
        if alias_ready {
            return format!("sudo {cli_alias} vault service install");
        }
        if let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) {
            let exe_s = exe.display().to_string();
            if !exe_s.contains("/target/") {
                return format!("sudo {exe_s} vault service install");
            }
        }
        format!("sudo {cli_alias} vault service install")
    }
}

/// Shell command that installs a root-owned copy of `cur`. macOS has no `root` group (`wheel`)
/// and Apple Silicon ships without `/usr/local/bin`.
#[cfg_attr(windows, allow(dead_code))]
pub fn root_owned_install_hint(cur: &Path, slug: &str, macos: bool) -> String {
    if macos {
        format!(
            "sudo mkdir -p /usr/local/bin && sudo install -o root -g wheel -m 0755 {} /usr/local/bin/{slug}",
            cur.display()
        )
    } else {
        format!(
            "sudo install -o root -g root -m 0755 {} /usr/local/bin/{slug}",
            cur.display()
        )
    }
}

pub fn execute_direct(op: &PrivilegedOp, cfg: &AppConfig, paths: &AppPaths) -> Result<String> {
    op.validate(cfg)?;
    match op {
        PrivilegedOp::FirewallEnable {
            proxy_uid,
            include_containers,
            transparent_port,
            intercept_ports,
            all_ports,
        } => {
            let mut eff_cfg = cfg.clone();
            eff_cfg.transparent_port = *transparent_port;
            if !intercept_ports.is_empty() {
                eff_cfg.transparent_ports = intercept_ports.clone();
            }
            eff_cfg.transparent_all_ports = *all_ports;
            let fw = enable_transparent(
                &eff_cfg,
                *proxy_uid,
                *include_containers,
                Some(&paths.manifest_file),
            )?;
            let scope = if fw.all_ports {
                "ALL TCP".to_string()
            } else {
                fw.intercept_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            Ok(format!(
                "Transparent firewall active (backend={}, table={}, listener=:{}, targets=[{}], containers={}).",
                fw.backend, fw.table_name, eff_cfg.transparent_port, scope, fw.containers_enabled
            ))
        }
        PrivilegedOp::FirewallDisable => {
            let _ = disable_transparent(cfg, Some(&paths.manifest_file))?;
            Ok("Transparent firewall redirection removed.".to_string())
        }
        PrivilegedOp::CaInstall { provision_tools } => {
            let ca = CaAuthority::load_or_generate(paths, &cfg.brand)?;
            Ok(install_ca_everywhere(
                &ca.cert_path,
                &cfg.brand.slug,
                Some(&paths.manifest_file),
                *provision_tools,
            )?
            .summary)
        }
        PrivilegedOp::CaUninstall => {
            Ok(uninstall_ca_everywhere(&cfg.brand.slug, Some(&paths.manifest_file))?.summary)
        }
        PrivilegedOp::CaRotate => {
            let (_, bak) = CaAuthority::rotate(paths, &cfg.brand)?;
            let bak_note = bak.map(|p| format!(" (previous CA backed up to {})", p.display())).unwrap_or_default();
            Ok(format!("Rotated Root CA to {} Root CA{bak_note}. Run `sudo {} ca install` and restart the daemon to trust and serve the new CA.", cfg.brand.app_name, cfg.brand.cli_alias))
        }
        PrivilegedOp::DnsRoute {
            dns_ip,
            dns_port,
            interface,
        } => {
            let iface = sanitize_interface(interface)?;
            let ip_str = dns_ip.to_string();
            let msg = route_host_dns_iface_with_cache(
                &iface,
                &ip_str,
                *dns_port,
                Some(&paths.cache_dir),
            )?;
            record_alteration(
                &paths.manifest_file,
                &cfg.brand.slug,
                format!("dns_route:{iface}"),
                AlterationKind::DnsRoute,
                format!("{iface} -> {ip_str}:{dns_port}"),
                true,
                HashMap::from([
                    ("interface".into(), iface),
                    ("dns_ip".into(), ip_str),
                    ("dns_port".into(), dns_port.to_string()),
                ]),
            );
            Ok(msg)
        }
        PrivilegedOp::DnsRevert { interface } => {
            let iface = sanitize_interface(interface)?;
            let msg = revert_host_dns_iface_with_cache(&iface, Some(&paths.cache_dir))?;
            clear_alteration_kind(
                &paths.manifest_file,
                &cfg.brand.slug,
                &AlterationKind::DnsRoute,
            );
            Ok(msg)
        }
        PrivilegedOp::Rollback { include_ca } => {
            let rep = rollback_runtime_alterations(cfg, paths, *include_ca)?;
            if !rep.pending_privileged.is_empty() {
                anyhow::bail!("Rollback incomplete: {}", rep.pending_privileged.join("; "));
            }
            if rep.reverted.is_empty() {
                Ok("No active runtime alterations to roll back.".to_string())
            } else {
                Ok(rep.reverted.join(" · "))
            }
        }
        PrivilegedOp::UninstallPrivileged { unprotect_vaults } => {
            let rep = uninstall_privileged_entries(cfg, paths, *unprotect_vaults)?;
            if !rep.pending_privileged.is_empty() {
                anyhow::bail!(
                    "Privileged uninstall incomplete: {}",
                    rep.pending_privileged.join("; ")
                );
            }
            if rep.reverted.is_empty() {
                Ok("No privileged manifest entries remained to uninstall.".to_string())
            } else {
                Ok(rep.reverted.join(" · "))
            }
        }
        PrivilegedOp::VaultProtect {
            target,
            mode,
            hide_names,
            force_encrypted,
        } => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let meta = crate::vault::protect_target(
                target,
                &vpaths,
                Some(&paths.manifest_file),
                &cfg.brand.slug,
                *mode,
                *hide_names,
                *force_encrypted,
            )?;
            // Notify running _vault-daemon to mount the newly protected vault immediately.
            let _ = run_vault_admin_sync(&vpaths, crate::vault::auth::AdminRequest::ReloadVaults);
            Ok(format!(
                "Protected {} -> vault {} (kind={}, mode={}, storage={}, fs={})",
                meta.logical_target_path().display(),
                meta.id,
                if meta.is_single_file() { "file" } else { "folder" },
                meta.mode,
                meta.storage_backend,
                meta.fs_type
            ))
        }
        PrivilegedOp::VaultUnprotect { target_or_id } => {
            let vpaths = crate::vault::VaultPaths::system_default();
            // Coordinate with running daemon first so active mounts / Windows Cloud Filter sync roots
            // disconnect cleanly before unregistering and restoring plaintext (avoids cldflt deadlock).
            if let Some(resp) = try_run_vault_admin_sync(
                &vpaths,
                crate::vault::auth::AdminRequest::DetachVault {
                    target_or_id: target_or_id.clone(),
                },
            )? {
                let _ = resp;
            }
            let meta = crate::vault::unprotect_directory(
                target_or_id,
                &vpaths,
                Some(&paths.manifest_file),
                &cfg.brand.slug,
            )?;
            let _ = run_vault_admin_sync(&vpaths, crate::vault::auth::AdminRequest::ReloadVaults);
            Ok(format!(
                "Unprotected vault {} and restored {}",
                meta.id,
                meta.logical_target_path().display()
            ))
        }
        PrivilegedOp::VaultMintSession => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let data =
                run_vault_admin_sync(&vpaths, crate::vault::auth::AdminRequest::MintSession)?;
            Ok(data.to_string())
        }
        PrivilegedOp::VaultListPending => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let data =
                run_vault_admin_sync(&vpaths, crate::vault::auth::AdminRequest::ListPending)?;
            Ok(data.to_string())
        }
        PrivilegedOp::VaultDecide {
            request_id,
            decision,
            lease_secs,
            force_interpreter,
        } => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let data = run_vault_admin_sync(
                &vpaths,
                crate::vault::auth::AdminRequest::Decide {
                    request_id: request_id.clone(),
                    decision: *decision,
                    lease_secs: *lease_secs,
                    force_interpreter: *force_interpreter,
                },
            )?;
            Ok(data.to_string())
        }
        PrivilegedOp::VaultRules => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let data = run_vault_admin_sync(&vpaths, crate::vault::auth::AdminRequest::ListRules)?;
            Ok(data.to_string())
        }
        PrivilegedOp::VaultRuleRemove { rule_id } => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let data = run_vault_admin_sync(
                &vpaths,
                crate::vault::auth::AdminRequest::RemoveRule {
                    rule_id: rule_id.clone(),
                },
            )?;
            Ok(data.to_string())
        }
        PrivilegedOp::VaultStop => {
            let vpaths = crate::vault::VaultPaths::system_default();
            let _ = run_vault_admin_sync(&vpaths, crate::vault::auth::AdminRequest::Shutdown)?;
            Ok("File Vault daemon stopped (mounts detached fail-closed, backing locked).".to_string())
        }
        PrivilegedOp::VaultServiceInstall { observe_gid } => {
            crate::vault::service::install_vault_service(cfg, paths, *observe_gid)
        }
        PrivilegedOp::VaultServiceUninstall => {
            crate::vault::service::uninstall_vault_service(cfg, paths)
        }
    }
}

fn is_admin_ipc_not_running(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
            if matches!(
                ioe.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) {
                return true;
            }
            #[cfg(windows)]
            if ioe.raw_os_error() == Some(2) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn try_run_vault_admin_sync(
    vpaths: &crate::vault::VaultPaths,
    req: crate::vault::auth::AdminRequest,
) -> Result<Option<serde_json::Value>> {
    #[cfg(unix)]
    if !vpaths.admin_sock().exists() {
        return Ok(None);
    }
    match run_vault_admin_sync(vpaths, req) {
        Ok(data) => Ok(Some(data)),
        Err(e) if is_admin_ipc_not_running(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn run_vault_admin_sync(
    vpaths: &crate::vault::VaultPaths,
    req: crate::vault::auth::AdminRequest,
) -> Result<serde_json::Value> {
    let sock = vpaths.admin_sock();
    let run = async move {
        match crate::vault::auth::send_admin_request(&sock, &req).await? {
            crate::vault::auth::AdminResponse::Ok { data } => Ok(data),
            crate::vault::auth::AdminResponse::Err { code, message } => {
                anyhow::bail!("vault admin error ({code}): {message}")
            }
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(run))
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run)
    }
}

pub fn execute_privileged(
    op: &PrivilegedOp,
    cfg: &AppConfig,
    paths: &AppPaths,
) -> Result<PrivilegedOutcome> {
    op.validate(cfg)?;
    let ctx = RuntimeContext::probe(&cfg.brand.slug);

    if ctx.is_container && op.host_only_in_container() {
        anyhow::bail!(
            "Host systemd-resolved DNS routing is unavailable inside container mode; DNS is managed by the container runtime."
        );
    }

    let has_direct_priv = ctx.is_root || (!op.needs_full_root_only() && ctx.cap_net_admin);
    if has_direct_priv {
        ensure_ambient_capabilities();
        match execute_direct(op, cfg, paths) {
            Ok(msg) => {
                let via = if ctx.is_container {
                    "container_direct"
                } else if ctx.is_root {
                    "direct_root"
                } else {
                    "direct_capabilities"
                };
                return Ok(PrivilegedOutcome {
                    elevated_via: via.to_string(),
                    message: msg,
                });
            }
            Err(e) => {
                let err_s = e.to_string();
                let is_perm_err = err_s.contains("Operation not permitted")
                    || err_s.contains("must be root")
                    || err_s.contains("Permission denied");
                if !is_perm_err
                    || ctx.is_root
                    || ctx.is_container
                    || !ctx.has_desktop
                    || ctx.pkexec_path.is_none()
                {
                    return Err(e);
                }
                tracing::warn!(
                    "Direct capability execution failed ({err_s}); falling back to Polkit (pkexec)..."
                );
            }
        }
    }

    if ctx.is_container && !op.is_vault_op() {
        anyhow::bail!(
            "Container mode lacks privileges for this action (add --cap-add=NET_ADMIN or run as root in a dedicated sidecar; explicit proxy mode remains active)."
        );
    }

    let no_elev_var = format!("{}_NO_ELEVATE", cfg.brand.env_prefix);
    if std::env::var(&no_elev_var)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
    {
        anyhow::bail!("Automatic elevation disabled via {no_elev_var}=1");
    }

    let exe = if op.is_vault_op() {
        resolve_vault_privileged_binary(&cfg.brand.slug)?
    } else if matches!(op, PrivilegedOp::UninstallPrivileged { .. }) {
        resolve_vault_privileged_binary(&cfg.brand.slug).unwrap_or_else(|_| {
            std::env::current_exe()
                .and_then(|p| p.canonicalize())
                .unwrap_or_else(|_| PathBuf::from(&cfg.brand.slug))
        })
    } else {
        std::env::current_exe()
            .context("resolve current executable path")?
            .canonicalize()
            .context("canonicalize executable path")?
    };
    let cfg_dir = sanitize_dir_path(&paths.config_dir)?;
    let cache_dir = sanitize_dir_path(&paths.cache_dir)?;

    if let Some(pkexec) = ctx.pkexec_path.as_deref().filter(|_| ctx.has_desktop) {
        let mut cmd = Command::new(pkexec);
        cmd.env_clear();
        for k in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "LANG",
        ] {
            if let Ok(v) = std::env::var(k)
                && !v.contains('\0')
            {
                cmd.env(k, v);
            }
        }
        cmd.arg(&exe)
            .arg("--no-banner")
            .arg("--config-dir")
            .arg(&cfg_dir)
            .arg("--cache-dir")
            .arg(&cache_dir);
        for a in op.to_helper_args() {
            cmd.arg(a);
        }

        let out = cmd.output().context("invoke pkexec Polkit authorization")?;
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(PrivilegedOutcome {
                elevated_via: "pkexec_polkit".to_string(),
                message: if stdout.is_empty() {
                    "Privileged operation completed via Polkit.".to_string()
                } else {
                    stdout
                },
            });
        }
        let code = out.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.contains("dismissed") || stderr.contains("Not authorized") {
            anyhow::bail!("Polkit authorization was dismissed or denied by the user.");
        }
        // If no Polkit auth agent is registered (e.g. tiling WM / WSL2 / SSH with stale DISPLAY),
        // fall through to interactive /dev/tty sudo below rather than failing immediately.
        let no_agent = stderr.contains("No authentication agent")
            || stderr.contains("Cannot open display")
            || code == 127;
        if !no_agent {
            anyhow::bail!(
                "Polkit elevated helper failed (exit {code}): {}",
                if stderr.is_empty() {
                    "unknown error"
                } else {
                    &stderr
                }
            );
        }
    }

    // Cross-platform interactive `/dev/tty` sudo fallback (Linux headless/SSH & macOS terminal).
    #[cfg(unix)]
    if let Ok(tty_in) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")
        && let Ok(tty_err) = tty_in.try_clone()
    {
        let mut cmd = Command::new("sudo");
        cmd.env_clear();
        for k in ["LANG", "TERM", "PATH"] {
            if let Ok(v) = std::env::var(k)
                && !v.contains('\0')
            {
                cmd.env(k, v);
            }
        }
        cmd.arg("--")
            .arg(&exe)
            .arg("--no-banner")
            .arg("--config-dir")
            .arg(&cfg_dir)
            .arg("--cache-dir")
            .arg(&cache_dir);
        for a in op.to_helper_args() {
            cmd.arg(a);
        }
        cmd.stdin(std::process::Stdio::from(tty_in));
        cmd.stderr(std::process::Stdio::from(tty_err));
        cmd.stdout(std::process::Stdio::piped());
        let out = cmd.output().context("invoke interactive /dev/tty sudo")?;
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(PrivilegedOutcome {
                elevated_via: "sudo_tty".to_string(),
                message: if stdout.is_empty() {
                    "Privileged operation completed via /dev/tty sudo.".to_string()
                } else {
                    stdout
                },
            });
        }
        anyhow::bail!(
            "Elevated sudo helper failed (exit {})",
            out.status.code().unwrap_or(-1)
        );
    }

    // macOS GUI / non-TTY Administrator Privileges elevation via osascript.
    #[cfg(target_os = "macos")]
    {
        let sq = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let mut parts = vec![
            sq(&exe.to_string_lossy()),
            sq("--no-banner"),
            sq("--config-dir"),
            sq(&cfg_dir.to_string_lossy()),
            sq("--cache-dir"),
            sq(&cache_dir.to_string_lossy()),
        ];
        for a in op.to_helper_args() {
            parts.push(sq(&a));
        }
        let sh_cmd = parts.join(" ");
        let apple_escaped = sh_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"{apple_escaped}\" with administrator privileges");
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .context("invoke macOS osascript administrator prompt")?;
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(PrivilegedOutcome {
                elevated_via: "macos_osascript".to_string(),
                message: if stdout.is_empty() {
                    "Privileged operation completed via macOS Administrator prompt.".to_string()
                } else {
                    stdout
                },
            });
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!("macOS Administrator authorization cancelled or failed: {stderr}");
    }

    // Windows UAC elevation fallback (`Start-Process -Verb RunAs -Wait`).
    #[cfg(windows)]
    {
        let mut args = vec![
            "--no-banner".to_string(),
            "--config-dir".to_string(),
            cfg_dir.to_string_lossy().into_owned(),
            "--cache-dir".to_string(),
            cache_dir.to_string_lossy().into_owned(),
        ];
        args.extend(op.to_helper_args());
        let ps_args = args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        let ps_script = format!(
            "$p = Start-Process -FilePath '{}' -ArgumentList @({ps_args}) -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
            exe.to_string_lossy().replace('\'', "''")
        );
        let st = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_script])
            .status()
            .context("invoke Windows UAC elevation")?;
        if st.success() {
            return Ok(PrivilegedOutcome {
                elevated_via: "windows_uac".to_string(),
                message: "Privileged operation completed via Windows UAC.".to_string(),
            });
        }
        anyhow::bail!(
            "Windows UAC elevation cancelled or failed (exit {})",
            st.code().unwrap_or(-1)
        );
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    anyhow::bail!(
        "Privileged access required (no desktop Polkit agent, TTY sudo, or CAP_NET_ADMIN). Run from terminal: `{}`",
        op.manual_cli_hint(&cfg.brand.cli_alias)
    )
}

pub fn render_polkit_policy(cfg: &AppConfig, binary_path: &Path) -> Result<String> {
    let slug = sanitize_slug(&cfg.brand.slug)?;
    let action_id = polkit_action_id(&slug);
    let bin = binary_path.display().to_string();
    let xml_escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    };
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>{vendor}</vendor>
  <action id="{action_id}">
    <description>{vendor} privileged network &amp; trust action</description>
    <message>Authentication is required for {vendor} to apply firewall routing, Root CA trust, or DNS changes.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{bin}</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">false</annotate>
  </action>
</policyconfig>
"#,
        vendor = xml_escape(&cfg.brand.app_name),
        action_id = xml_escape(&action_id),
        bin = xml_escape(&bin),
    ))
}
