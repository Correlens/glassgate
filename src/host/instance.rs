use crate::config::{AppConfig, AppPaths, atomic_write_text, effective_user_home};
pub use crate::host::manifest::PortReassignment;
use crate::time_util::now_rfc3339;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceInfo {
    pub pid: u32,
    pub exe: String,
    pub mode: String,
    pub ui_url: String,
    pub ui_port: u16,
    pub http_port: u16,
    #[serde(default)]
    pub socks5_port: Option<u16>,
    #[serde(default)]
    pub transparent_port: Option<u16>,
    #[serde(default)]
    pub port_reassignments: Vec<PortReassignment>,
    pub log_file: String,
    pub started_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub installed: bool,
    pub scope: Option<String>,
    pub unit_name: String,
    pub unit_path: Option<String>,
    pub enabled: bool,
    pub active: bool,
    pub active_state: String,
    pub main_pid: Option<u32>,
    pub summary: String,
}

/// Check whether a PID is currently alive (returns `false` for zombie/dead processes on Linux & macOS).
pub fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != libc::EPERM {
                return false;
            }
        }
        !is_zombie_process(pid)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            ok != 0 && code == (STILL_ACTIVE as u32)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(unix)]
fn is_zombie_process(pid: u32) -> bool {
    // Linux: /proc/<pid>/stat field 3 (after final ')') is 'Z' (zombie) or 'X'/'x' (dead).
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(idx) = stat.rfind(')')
        && let Some(state) = stat[idx + 1..].split_whitespace().next()
    {
        return matches!(state, "Z" | "X" | "x");
    }
    // macOS / BSD fallback: `ps -p <pid> -o stat=` starts with 'Z' for zombies.
    #[cfg(not(target_os = "linux"))]
    if let Ok(out) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "stat="])
        .output()
        && out.status.success()
    {
        let st = String::from_utf8_lossy(&out.stdout);
        let t = st.trim();
        if t.is_empty() || t.starts_with('Z') || t.starts_with('X') {
            return true;
        }
    }
    false
}

/// Verify `/proc/<pid>` looks like our binary (guards against recycled OS PIDs).
fn pid_matches_instance(pid: u32, expected_exe: &str, slug: &str, alias: &str) -> bool {
    #[cfg(windows)]
    {
        let _ = (expected_exe, slug, alias);
        pid_is_alive(pid)
    }
    #[cfg(unix)]
    {
        if let Ok(exe_path) = fs::read_link(format!("/proc/{pid}/exe")) {
            let exe_s = exe_path.display().to_string();
            if !expected_exe.is_empty() && (exe_s == expected_exe || exe_s.starts_with(expected_exe))
            {
                return true;
            }
            let lower = exe_s.to_ascii_lowercase();
            if lower.contains(&slug.to_ascii_lowercase())
                || lower.contains(&alias.to_ascii_lowercase())
            {
                return true;
            }
            return false;
        }
        if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) {
            let text = String::from_utf8_lossy(&cmdline).to_ascii_lowercase();
            if text.contains(&slug.to_ascii_lowercase())
                || text.contains(&alias.to_ascii_lowercase())
            {
                return true;
            }
        }
        // On macOS or when /proc/<pid>/exe isn't readable, fall back to `ps` or pid_is_alive.
        if let Ok(out) = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
            && out.status.success()
        {
            let comm = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if !comm.trim().is_empty() {
                return comm.contains(&slug.to_ascii_lowercase())
                    || comm.contains(&alias.to_ascii_lowercase())
                    || expected_exe.to_ascii_lowercase().contains(comm.trim());
            }
        }
        pid_is_alive(pid)
    }
}

pub fn read_running_instance(paths: &AppPaths, cfg: &AppConfig) -> Option<InstanceInfo> {
    let raw = fs::read_to_string(&paths.pid_file).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut info: InstanceInfo = if let Ok(parsed) = serde_json::from_str::<InstanceInfo>(trimmed) {
        parsed
    } else if let Ok(pid) = trimmed.parse::<u32>() {
        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        InstanceInfo {
            pid,
            exe,
            mode: "running".to_string(),
            ui_url: format!("http://{}:{}", cfg.ui_bind, cfg.ui_port),
            ui_port: cfg.ui_port,
            http_port: cfg.http_proxy_port,
            socks5_port: Some(cfg.socks5_port),
            transparent_port: Some(cfg.transparent_port),
            port_reassignments: Vec::new(),
            log_file: paths.daemon_log.display().to_string(),
            started_at: String::new(),
        }
    } else {
        return None;
    };

    if !pid_is_alive(info.pid)
        || !pid_matches_instance(info.pid, &info.exe, &cfg.brand.slug, &cfg.brand.cli_alias)
    {
        let _ = fs::remove_file(&paths.pid_file);
        return None;
    }
    if let Ok(real_exe) = fs::read_link(format!("/proc/{}/exe", info.pid)) {
        info.exe = real_exe.display().to_string();
    }
    Some(info)
}

pub fn write_instance_lock(paths: &AppPaths, info: &InstanceInfo) -> Result<()> {
    let json = serde_json::to_string_pretty(info)?;
    atomic_write_text(&paths.pid_file, &format!("{json}\n"), 0o644)
}

pub fn remove_instance_lock(paths: &AppPaths, my_pid: u32) {
    if let Ok(raw) = fs::read_to_string(&paths.pid_file) {
        let owner_pid = serde_json::from_str::<InstanceInfo>(raw.trim())
            .map(|i| i.pid)
            .ok()
            .or_else(|| raw.trim().parse::<u32>().ok());
        if owner_pid == Some(my_pid) {
            let _ = fs::remove_file(&paths.pid_file);
        }
    }
}

/// Overlay the currently running instance's live bound ports onto a clone of `cfg`.
/// Falls back to `cfg` (config.yaml) when no daemon is active.
pub fn effective_runtime_config(
    cfg: &AppConfig,
    paths: &AppPaths,
) -> (AppConfig, Option<InstanceInfo>) {
    let inst = read_running_instance(paths, cfg);
    let mut eff = cfg.clone();
    if let Some(ref i) = inst {
        if i.ui_port > 0 {
            eff.ui_port = i.ui_port;
        }
        if i.http_port > 0 {
            eff.http_proxy_port = i.http_port;
        }
        if let Some(sp) = i.socks5_port {
            eff.socks5_port = sp;
        }
        if let Some(tp) = i.transparent_port {
            eff.transparent_port = tp;
        }
    }
    (eff, inst)
}

/// Bind a TCP listener on `(bind, preferred)`. If `preferred` is occupied (`AddrInUse`)
/// and `strict_ports` is false, scans upward (`preferred+1..=preferred+200`) skipping
/// `avoid`, then falls back to an OS-assigned ephemeral port (`:0`).
pub async fn bind_listener_with_fallback(
    service: &str,
    bind: &str,
    preferred: u16,
    strict_ports: bool,
    avoid: &HashSet<u16>,
) -> Result<(TcpListener, u16, Option<PortReassignment>)> {
    if preferred > 0 && !avoid.contains(&preferred) {
        let addr = format!("{bind}:{preferred}");
        match TcpListener::bind(&addr).await {
            Ok(listener) => {
                let actual = listener.local_addr()?.port();
                return Ok((listener, actual, None));
            }
            Err(e) if strict_ports || e.kind() != ErrorKind::AddrInUse => {
                if e.kind() == ErrorKind::AddrInUse {
                    anyhow::bail!(
                        "Port {addr} ({service}) is already in use (--strict-ports enabled). Check with `ss -tlnp 'sport = :{preferred}'`."
                    );
                }
                anyhow::bail!("Failed to bind {service} on {addr}: {e}");
            }
            Err(_) => {}
        }
    } else if strict_ports && preferred > 0 {
        anyhow::bail!(
            "Port {bind}:{preferred} ({service}) conflicts with another listener in this instance (--strict-ports enabled)."
        );
    }

    // Scan upward from preferred+1..=preferred+200 for a predictable adjacent port
    for offset in 1u16..=200 {
        let Some(cand) = preferred.checked_add(offset) else {
            break;
        };
        if cand < 1024 || avoid.contains(&cand) {
            continue;
        }
        let addr = format!("{bind}:{cand}");
        if let Ok(listener) = TcpListener::bind(&addr).await {
            let actual = listener.local_addr()?.port();
            return Ok((
                listener,
                actual,
                Some(PortReassignment {
                    service: service.to_string(),
                    bind: bind.to_string(),
                    requested: preferred,
                    assigned: actual,
                }),
            ));
        }
    }

    // Final fallback: let the OS pick an ephemeral free port
    for _ in 0..8 {
        let listener = TcpListener::bind(format!("{bind}:0"))
            .await
            .with_context(|| format!("bind {service} on {bind}:0"))?;
        let actual = listener.local_addr()?.port();
        if !avoid.contains(&actual) {
            return Ok((
                listener,
                actual,
                Some(PortReassignment {
                    service: service.to_string(),
                    bind: bind.to_string(),
                    requested: preferred,
                    assigned: actual,
                }),
            ));
        }
    }
    anyhow::bail!("Unable to find an available TCP port for {service} on {bind}")
}

pub fn probe_service_status(cfg: &AppConfig) -> ServiceStatus {
    let slug = &cfg.brand.slug;
    let home = effective_user_home();

    // 1) macOS launchd (check io.github.<slug>.plist written by installer + legacy io.<slug>.plist)
    let launch_agent_dir = home.join("Library/LaunchAgents");
    let launch_daemon_dir = PathBuf::from("/Library/LaunchDaemons");
    let mut launchd_match: Option<(String, PathBuf, bool)> = None;
    for plist_label in [format!("io.github.{slug}"), format!("io.{slug}")] {
        let plist_name = format!("{plist_label}.plist");
        let agent_p = launch_agent_dir.join(&plist_name);
        let daemon_p = launch_daemon_dir.join(&plist_name);
        if agent_p.exists() {
            launchd_match = Some((plist_label, agent_p, false));
            break;
        }
        if daemon_p.exists() {
            launchd_match = Some((plist_label, daemon_p, true));
            break;
        }
    }
    if let Some((plist_label, p, is_sys)) = launchd_match {
        let scope = if is_sys { "launchd-system" } else { "launchd-user" };
        let (active, main_pid) = Command::new("launchctl")
            .args(["list", &plist_label])
            .output()
            .ok()
            .map(|o| {
                if !o.status.success() {
                    return (false, None);
                }
                let s = String::from_utf8_lossy(&o.stdout);
                let pid = s.lines().find_map(|l| {
                    if l.contains("\"PID\"") {
                        l.split('=').nth(1)?.trim().trim_end_matches(';').trim().parse::<u32>().ok()
                    } else {
                        None
                    }
                });
                (pid.is_some(), pid)
            })
            .unwrap_or((false, None));
        let active_state = if active { "active" } else { "inactive" }.to_string();
        let pid_part = main_pid.map(|id| format!(" (PID {id})")).unwrap_or_default();
        return ServiceStatus {
            installed: true,
            scope: Some(scope.to_string()),
            unit_name: plist_label,
            unit_path: Some(p.display().to_string()),
            enabled: true,
            active,
            active_state: active_state.clone(),
            main_pid,
            summary: format!("Installed ({scope}), auto-start: enabled, state: {active_state}{pid_part}"),
        };
    }

    // 2) Linux systemd
    let unit_name = format!("{slug}.service");
    let sys_path = PathBuf::from("/etc/systemd/system").join(&unit_name);
    let user_path = home.join(".config/systemd/user").join(&unit_name);
    if sys_path.exists() || user_path.exists() {
        let (scope, unit_path) = if sys_path.exists() {
            (Some("system".to_string()), Some(sys_path))
        } else {
            (Some("user".to_string()), Some(user_path))
        };
        let is_user = scope.as_deref() == Some("user");
        let run_sc = |args: &[&str]| -> Option<String> {
            let mut cmd = Command::new("systemctl");
            if is_user {
                cmd.arg("--user");
            }
            cmd.args(args);
            let out = cmd.output().ok()?;
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if txt.is_empty() { None } else { Some(txt) }
        };
        let enabled_txt = run_sc(&["is-enabled", &unit_name]).unwrap_or_else(|| "disabled".into());
        let enabled = enabled_txt == "enabled" || enabled_txt == "static";
        let active_state = run_sc(&["is-active", &unit_name]).unwrap_or_else(|| "inactive".into());
        let active = active_state == "active" || active_state == "activating";
        let main_pid = run_sc(&["show", "-p", "MainPID", "--value", &unit_name])
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&p| p > 0);
        let scope_s = scope.as_deref().unwrap_or("user");
        let pid_part = main_pid.map(|p| format!(" (PID {p})")).unwrap_or_default();
        let summary = format!(
            "Installed ({scope_s}), auto-start: {}, state: {active_state}{pid_part}",
            if enabled { "enabled" } else { "disabled" }
        );
        return ServiceStatus {
            installed: true,
            scope,
            unit_name,
            unit_path: unit_path.map(|p| p.display().to_string()),
            enabled,
            active,
            active_state,
            main_pid,
            summary,
        };
    }

    // 3) Linux OpenRC
    let openrc_path = PathBuf::from("/etc/init.d").join(slug);
    if openrc_path.exists() {
        let active = Command::new("rc-service")
            .args([slug.as_str(), "status"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let active_state = if active { "active" } else { "inactive" }.to_string();
        let enabled = PathBuf::from("/etc/runlevels/default").join(slug).exists();
        return ServiceStatus {
            installed: true,
            scope: Some("openrc".into()),
            unit_name: slug.clone(),
            unit_path: Some(openrc_path.display().to_string()),
            enabled,
            active,
            active_state: active_state.clone(),
            main_pid: None,
            summary: format!(
                "Installed (openrc), auto-start: {}, state: {active_state}",
                if enabled { "enabled" } else { "disabled" }
            ),
        };
    }

    // 4) Linux runit
    let runit_sv = PathBuf::from("/etc/sv").join(slug);
    if runit_sv.exists() {
        let enabled = PathBuf::from("/var/service").join(slug).exists()
            || PathBuf::from("/etc/service").join(slug).exists();
        let active = Command::new("sv")
            .args(["status", slug.as_str()])
            .output()
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).starts_with("run:"))
            .unwrap_or(false);
        let active_state = if active { "active" } else { "inactive" }.to_string();
        return ServiceStatus {
            installed: true,
            scope: Some("runit".into()),
            unit_name: slug.clone(),
            unit_path: Some(runit_sv.display().to_string()),
            enabled,
            active,
            active_state: active_state.clone(),
            main_pid: None,
            summary: format!(
                "Installed (runit), auto-start: {}, state: {active_state}",
                if enabled { "enabled" } else { "disabled" }
            ),
        };
    }

    ServiceStatus {
        installed: false,
        scope: None,
        unit_name,
        unit_path: None,
        enabled: false,
        active: false,
        active_state: "not-installed".to_string(),
        main_pid: None,
        summary: "Not installed (run `install --autostart` to configure systemd/launchd/OpenRC/runit/cron)".to_string(),
    }
}

/// Guards `start` against duplicate Glasstap instances (PID lock or active systemd service),
/// and optionally fails on an occupied UI port when `strict_ports` is requested.
pub fn check_start_conflict(cfg: &AppConfig, paths: &AppPaths, strict_ports: bool) -> Result<()> {
    let alias = &cfg.brand.cli_alias;
    let my_pid = std::process::id();
    if let Some(inst) = read_running_instance(paths, cfg) {
        anyhow::bail!(
            "Another instance of {} is already running!\n\
  PID    : {}\n\
  Binary : {}\n\
  Mode   : {}\n\
  Web UI : {}\n\
  Logs   : {}\n\
Refusing to start a duplicate instance. Use `{alias} status`, `{alias} logs -f`, or `{alias} stop` first.",
            cfg.brand.app_name,
            inst.pid,
            inst.exe,
            inst.mode,
            inst.ui_url,
            inst.log_file,
        );
    }

    let svc = probe_service_status(cfg);
    if svc.active {
        let pid = svc.main_pid.unwrap_or(0);
        let in_systemd_unit = crate::host::privilege::RuntimeContext::probe(&cfg.brand.slug).is_systemd_service;
        let is_self_service = pid == my_pid || (in_systemd_unit && pid == 0);
        if !is_self_service {
            let exe = if pid > 0 {
                fs::read_link(format!("/proc/{pid}/exe"))
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| svc.unit_path.clone().unwrap_or_else(|| "systemd".into()))
            } else {
                svc.unit_path.clone().unwrap_or_else(|| "systemd".into())
            };
            anyhow::bail!(
                "{} systemd service ({}) is already active!\n\
  PID    : {}\n\
  Binary : {}\n\
  Scope  : {}\n\
Refusing to start a conflicting inline instance. Use `{alias} service status`, `{alias} logs -f`, or `{alias} service stop` first.",
                cfg.brand.app_name,
                svc.unit_name,
                pid,
                exe,
                svc.scope.as_deref().unwrap_or("user"),
            );
        }
    }

    // Only hard-fail on an unrelated service holding ui_port when --strict-ports is set.
    // By default, bind_listener_with_fallback automatically selects a free port.
    if strict_ports {
        let probe_host = if cfg.ui_bind == "0.0.0.0" {
            "127.0.0.1"
        } else {
            &cfg.ui_bind
        };
        if let Ok(addr) = format!("{probe_host}:{}", cfg.ui_port).parse()
            && TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                anyhow::bail!(
                    "Port {}:{} is already in use (--strict-ports enabled).\n\
Check with `ss -tlnp 'sport = :{}'` or omit `--strict-ports` to auto-select an available port.",
                    cfg.ui_bind,
                    cfg.ui_port,
                    cfg.ui_port,
                );
            }
    }
    Ok(())
}

/// Stops whichever instance is currently active (systemd service or PID-locked process).
pub fn stop_running_instance(cfg: &AppConfig, paths: &AppPaths) -> Result<String> {
    let svc = probe_service_status(cfg);
    if svc.active {
        let msg = service_control(cfg, "stop", svc.scope.as_deref() == Some("system"))?;
        if let Some(pid) = svc.main_pid {
            crate::host::manifest::clear_runtime_ports(&paths.manifest_file, &cfg.brand.slug, pid);
        }
        return Ok(msg);
    }

    match stop_pid_instance_if_running(cfg, paths)? {
        Some(msg) => Ok(msg),
        None => Ok(format!("{} is not currently running.", cfg.brand.app_name)),
    }
}

/// Stops only the PID-locked instance tracked under `paths.pid_file` (never touches global OS services).
/// Returns `Ok(None)` when no PID-locked instance is running.
pub fn stop_pid_instance_if_running(cfg: &AppConfig, paths: &AppPaths) -> Result<Option<String>> {
    let Some(inst) = read_running_instance(paths, cfg) else {
        return Ok(None);
    };

    #[cfg(unix)]
    {
        if !pid_is_alive(inst.pid) {
            let _ = fs::remove_file(&paths.pid_file);
            crate::host::manifest::clear_runtime_ports(&paths.manifest_file, &cfg.brand.slug, inst.pid);
            return Ok(Some(format!(
                "Stopped {} (PID {} already exited).",
                cfg.brand.app_name, inst.pid
            )));
        }
        let rc = unsafe { libc::kill(inst.pid as libc::pid_t, libc::SIGTERM) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) || !pid_is_alive(inst.pid) {
                let _ = fs::remove_file(&paths.pid_file);
                crate::host::manifest::clear_runtime_ports(&paths.manifest_file, &cfg.brand.slug, inst.pid);
                return Ok(Some(format!(
                    "Stopped {} (PID {} already exited).",
                    cfg.brand.app_name, inst.pid
                )));
            }
            anyhow::bail!(
                "Failed to stop PID {} ({}): {err} (try with sudo if started as root)",
                inst.pid,
                inst.exe
            );
        }
        for _ in 0..40 {
            if !pid_is_alive(inst.pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if pid_is_alive(inst.pid) {
            // Escalate to SIGKILL so a wedged process can never block recovery
            let _ = unsafe { libc::kill(inst.pid as libc::pid_t, libc::SIGKILL) };
            for _ in 0..20 {
                if !pid_is_alive(inst.pid) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if pid_is_alive(inst.pid) {
                anyhow::bail!("Process {} did not exit after SIGTERM + SIGKILL.", inst.pid);
            }
        }
    }
    #[cfg(windows)]
    {
        if pid_is_alive(inst.pid) {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, inst.pid);
                if handle.is_null() {
                    anyhow::bail!(
                        "Failed to open PID {} ({}) to stop (run as Administrator if started elevated)",
                        inst.pid,
                        inst.exe
                    );
                }
                let ok = TerminateProcess(handle, 0);
                CloseHandle(handle);
                if ok == 0 && pid_is_alive(inst.pid) {
                    anyhow::bail!("TerminateProcess failed for PID {} ({}).", inst.pid, inst.exe);
                }
            }
            for _ in 0..40 {
                if !pid_is_alive(inst.pid) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if pid_is_alive(inst.pid) {
                anyhow::bail!("Process {} did not exit after TerminateProcess.", inst.pid);
            }
        }
    }
    let _ = fs::remove_file(&paths.pid_file);
    crate::host::manifest::clear_runtime_ports(&paths.manifest_file, &cfg.brand.slug, inst.pid);
    Ok(Some(format!(
        "Stopped {} (PID {}, binary: {}, mode: {}).",
        cfg.brand.app_name, inst.pid, inst.exe, inst.mode
    )))
}

/// Runs native OS service actions (`start|stop|restart|enable|disable|status`) across systemd, launchd, OpenRC, and runit.
pub fn service_control(cfg: &AppConfig, action: &str, force_system: bool) -> Result<String> {
    let svc = probe_service_status(cfg);
    if !svc.installed {
        anyhow::bail!(
            "No OS service is installed for {}. Install one via `{} install --autostart` (or `--systemd` / `--launchd` / `--openrc` / `--runit`).",
            cfg.brand.app_name,
            cfg.brand.cli_alias,
        );
    }
    let unit = &svc.unit_name;

    if let Some(scope) = svc.scope.as_deref() {
        if scope.starts_with("launchd") {
            let plist = svc.unit_path.as_deref().unwrap_or("");
            let args: Vec<&str> = match action {
                "start" | "enable" => vec!["load", "-w", plist],
                "stop" | "disable" => vec!["unload", "-w", plist],
                "restart" => {
                    let _ = Command::new("launchctl").args(["unload", plist]).output();
                    vec!["load", "-w", plist]
                }
                "status" => vec!["list", unit],
                other => anyhow::bail!("Unknown service action '{other}'"),
            };
            let out = Command::new("launchctl").args(&args).output().context("run launchctl")?;
            if action == "status" {
                let s = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                return Ok(s.trim().to_string());
            }
            if !out.status.success() {
                anyhow::bail!("launchctl {action} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            let updated = probe_service_status(cfg);
            return Ok(format!("launchd service {unit} {action}: {}", updated.summary));
        }
        if scope == "openrc" {
            let out = match action {
                "enable" => Command::new("rc-update").args(["add", unit, "default"]).output(),
                "disable" => Command::new("rc-update").args(["del", unit, "default"]).output(),
                "start" | "stop" | "restart" | "status" => Command::new("rc-service").args([unit, action]).output(),
                other => anyhow::bail!("Unknown service action '{other}'"),
            }.context("run OpenRC service command")?;
            if action == "status" {
                return Ok(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).trim().to_string());
            }
            if !out.status.success() {
                anyhow::bail!("OpenRC {action} failed (may require sudo): {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            let updated = probe_service_status(cfg);
            return Ok(format!("OpenRC service {unit} {action}: {}", updated.summary));
        }
        if scope == "runit" {
            let sv_action = match action {
                "start" | "enable" => "up",
                "stop" | "disable" => "down",
                "restart" => "restart",
                "status" => "status",
                other => anyhow::bail!("Unknown service action '{other}'"),
            };
            let out = Command::new("sv").args([sv_action, unit]).output().context("run runit sv")?;
            if action == "status" {
                return Ok(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).trim().to_string());
            }
            if !out.status.success() {
                anyhow::bail!("runit sv {sv_action} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            let updated = probe_service_status(cfg);
            return Ok(format!("runit service {unit} {action}: {}", updated.summary));
        }
    }

    let is_system = force_system || svc.scope.as_deref() == Some("system");

    let mut cmd = Command::new("systemctl");
    if !is_system {
        cmd.arg("--user");
    }
    match action {
        "start" => {
            cmd.args(["start", unit]);
        }
        "stop" => {
            cmd.args(["stop", unit]);
        }
        "restart" => {
            cmd.args(["restart", unit]);
        }
        "enable" => {
            cmd.args(["enable", "--now", unit]);
        }
        "disable" => {
            cmd.args(["disable", "--now", unit]);
        }
        "status" => {
            let mut st_cmd = Command::new("systemctl");
            if !is_system {
                st_cmd.arg("--user");
            }
            let out = st_cmd.args(["status", "--no-pager", unit]).output()?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Ok(format!("{stdout}{stderr}").trim().to_string());
        }
        other => anyhow::bail!("Unknown service action '{other}'"),
    }

    let out = cmd.output().context("run systemctl")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!(
            "systemctl {} {unit} failed{}: {err}",
            action,
            if is_system { " (requires sudo)" } else { "" }
        );
    }
    let updated = probe_service_status(cfg);
    Ok(format!("Service {unit} {action}: {}", updated.summary))
}

/// Spawns a detached background daemon process redirecting stdout/stderr to `paths.daemon_log`.
pub fn spawn_background_daemon(
    cfg: &AppConfig,
    paths: &AppPaths,
    extra_start_args: &[String],
    strict_ports: bool,
) -> Result<InstanceInfo> {
    check_start_conflict(cfg, paths, strict_ports)?;
    paths.ensure_dirs()?;
    let exe = std::env::current_exe().context("locate current executable")?;
    let mut log_opts = fs::OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let log_file = log_opts
        .open(&paths.daemon_log)
        .with_context(|| format!("open daemon log {}", paths.daemon_log.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = log_file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    crate::config::chown_to_parent_dir_owner_if_root(&paths.daemon_log);
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(&exe);
    cmd.arg("--no-banner")
        .arg("--config-dir")
        .arg(&paths.config_dir)
        .arg("--cache-dir")
        .arg(&paths.cache_dir)
        .arg("start")
        .env(format!("{}_DAEMON_MODE", cfg.brand.env_prefix), "daemon")
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM")
        .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // Daemon opens paths.daemon_log directly via TeeLogWriter when *_DAEMON_MODE=daemon;
        // null stdio prevents inheriting parent PowerShell capture pipes.
        let _ = (log_file, log_err);
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    #[cfg(not(any(unix, windows)))]
    {
        cmd.stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
    }
    for a in extra_start_args {
        cmd.arg(a);
    }

    let child = cmd.spawn().context("spawn background daemon")?;
    let child_pid = child.id();

    // Wait up to 4s for daemon to write its lockfile and bind UI port
    for _ in 0..40 {
        if let Some(inst) = read_running_instance(paths, cfg)
            && inst.pid == child_pid {
                return Ok(inst);
            }
        if !pid_is_alive(child_pid) {
            let tail = read_tail_lines(&paths.daemon_log, 20).unwrap_or_default();
            anyhow::bail!(
                "Background daemon (PID {child_pid}) exited prematurely. Recent log ({}):\n{}",
                paths.daemon_log.display(),
                tail.join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Ok(InstanceInfo {
        pid: child_pid,
        exe: exe.display().to_string(),
        mode: "daemon".to_string(),
        ui_url: format!("http://{}:{}", cfg.ui_bind, cfg.ui_port),
        ui_port: cfg.ui_port,
        http_port: cfg.http_proxy_port,
        socks5_port: Some(cfg.socks5_port),
        transparent_port: Some(cfg.transparent_port),
        port_reassignments: Vec::new(),
        log_file: paths.daemon_log.display().to_string(),
        started_at: now_rfc3339(),
    })
}

/// Read the last `limit` lines of a log file (pure Rust, no shell/tail).
pub fn read_tail_lines(path: &Path, limit: usize) -> Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("read log file {}", path.display()))?;
    let lines: Vec<String> = content.lines().map(String::from).collect();
    let start = lines.len().saturating_sub(limit);
    Ok(lines[start..].to_vec())
}

/// Stream logs to stdout (`auto` checks active systemd service via journalctl, else tails `daemon.log`).
pub fn show_logs(
    cfg: &AppConfig,
    paths: &AppPaths,
    source: &str,
    lines: usize,
    follow: bool,
) -> Result<()> {
    let svc = probe_service_status(cfg);
    let source_lc = source.to_ascii_lowercase();
    let effective_src = match source_lc.as_str() {
        "auto" => {
            if svc.active {
                "service"
            } else {
                "daemon"
            }
        }
        other => other,
    };

    if effective_src == "service" {
        if !svc.installed {
            anyhow::bail!(
                "No systemd service installed; use `{} logs --source daemon` instead.",
                cfg.brand.cli_alias
            );
        }
        let mut cmd = Command::new("journalctl");
        if svc.scope.as_deref() != Some("system") {
            cmd.arg("--user");
        }
        cmd.args(["-u", &svc.unit_name, "-n", &lines.to_string(), "--no-pager"]);
        if follow {
            cmd.arg("-f");
        }
        let status = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .context("invoke journalctl")?;
        if !status.success() {
            anyhow::bail!("journalctl exited with {status}");
        }
        return Ok(());
    }

    let log_path = match effective_src {
        "daemon" => &paths.daemon_log,
        "violations" => &paths.violations_log,
        "rewrites" => &paths.rewrite_hits_log,
        other => anyhow::bail!(
            "Unknown log source '{other}' (use auto|daemon|service|violations|rewrites)"
        ),
    };

    let inst = read_running_instance(paths, cfg);
    if !log_path.exists() {
        println!("Log file not created yet: {}", log_path.display());
        if let Some(i) = inst {
            println!("Instance is running (PID {}, mode: {}).", i.pid, i.mode);
        } else {
            println!(
                "No instance is currently running. Start with `{} start` or `{} start --daemon`.",
                cfg.brand.cli_alias, cfg.brand.cli_alias
            );
        }
        if !follow {
            return Ok(());
        }
    } else {
        for line in read_tail_lines(log_path, lines)? {
            println!("{line}");
        }
    }

    if !follow {
        return Ok(());
    }

    let mut offset = fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    loop {
        std::thread::sleep(Duration::from_millis(250));
        let Ok(meta) = fs::metadata(log_path) else {
            continue;
        };
        if meta.len() < offset {
            offset = 0;
        }
        if meta.len() > offset
            && let Ok(mut f) = File::open(log_path)
                && f.seek(SeekFrom::Start(offset)).is_ok() {
                    let mut buf = String::new();
                    if let Ok(n) = f.read_to_string(&mut buf)
                        && n > 0 {
                            print!("{buf}");
                            let _ = std::io::stdout().flush();
                            offset += n as u64;
                        }
                }
    }
}

/// Tracing MakeWriter that mirrors log output both to stderr (if foreground) and `daemon.log`.
#[derive(Clone)]
pub struct TeeLogWriter {
    file: Option<Arc<Mutex<File>>>,
    mirror_stderr: bool,
}

#[cfg(unix)]
fn stdio_points_to_same_file(file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(f_meta) = file.metadata() else {
        return false;
    };
    let target = (f_meta.dev(), f_meta.ino());
    for fd_path in ["/proc/self/fd/1", "/proc/self/fd/2"] {
        if let Ok(m) = fs::metadata(fd_path)
            && (m.dev(), m.ino()) == target {
                return true;
            }
    }
    false
}

#[cfg(not(unix))]
fn stdio_points_to_same_file(_file: &File) -> bool {
    false
}

impl TeeLogWriter {
    pub fn new(log_path: &Path, mut mirror_stderr: bool) -> Self {
        if let Some(parent) = log_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        crate::collector::rotate_log_if_needed(log_path, 10 * 1024 * 1024);
        let mut log_opts = fs::OpenOptions::new();
        log_opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            log_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let opened = log_opts.open(log_path).ok();
        #[cfg(unix)]
        if let Some(ref f) = opened {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            crate::config::chown_to_parent_dir_owner_if_root(log_path);
        }
        if let Some(ref f) = opened
            && stdio_points_to_same_file(f) {
                mirror_stderr = false;
            }
        let file = opened.map(|f| Arc::new(Mutex::new(f)));
        Self {
            file,
            mirror_stderr,
        }
    }
}

pub struct TeeWriterGuard {
    file: Option<Arc<Mutex<File>>>,
    mirror_stderr: bool,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TeeLogWriter {
    type Writer = TeeWriterGuard;
    fn make_writer(&'a self) -> Self::Writer {
        TeeWriterGuard {
            file: self.file.clone(),
            mirror_stderr: self.mirror_stderr,
        }
    }
}

impl Write for TeeWriterGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.mirror_stderr {
            let _ = std::io::stderr().write_all(buf);
        }
        if let Some(ref f) = self.file
            && let Ok(mut guard) = f.lock() {
                let _ = guard.write_all(buf);
            }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.mirror_stderr {
            let _ = std::io::stderr().flush();
        }
        if let Some(ref f) = self.file
            && let Ok(mut guard) = f.lock() {
                let _ = guard.flush();
            }
        Ok(())
    }
}
