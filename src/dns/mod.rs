use crate::config::{AppConfig, AppPaths, DnsProvider, atomic_write_text};
use crate::host::dns::{
    HostDnsStatus, detect_default_interface, host_dns_status, revert_host_dns_iface_with_cache,
    route_host_dns_iface_with_cache,
};
use crate::host::manifest::{AlterationKind, clear_alteration_kind, record_alteration};
use anyhow::{Context, Result};
use rand::RngExt;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DNS_PASS_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const DNS_PASS_LEN: usize = 24;

#[derive(Debug, Clone, Serialize)]
pub struct DnsSidecarStatus {
    pub runtime: Option<String>,
    pub provider: DnsProvider,
    pub container_name: String,
    pub running: bool,
    pub dns_port: u16,
    pub dns_endpoint: String,
    pub ui_url: String,
    pub has_password: bool,
    pub host_dns: HostDnsStatus,
    pub detail: String,
}

pub fn provider_ui_url(provider: DnsProvider, ui_port: u16) -> String {
    match provider {
        DnsProvider::Adguard => format!("http://127.0.0.1:{ui_port}"),
        DnsProvider::Pihole => format!("http://127.0.0.1:{ui_port}/admin/login"),
    }
}

pub fn dns_creds_path(paths: &AppPaths) -> PathBuf {
    paths.creds_dir.join("dns-pihole.pass")
}

pub fn generate_random_dns_password() -> String {
    let mut rng = rand::rng();
    (0..DNS_PASS_LEN)
        .map(|_| {
            let idx = rng.random_range(0..DNS_PASS_ALPHABET.len());
            DNS_PASS_ALPHABET[idx] as char
        })
        .collect()
}

pub fn write_dns_password(paths: &AppPaths, password: &str) -> Result<PathBuf> {
    let p = dns_creds_path(paths);
    atomic_write_text(&p, &format!("{password}\n"), 0o600)
        .with_context(|| format!("write DNS credentials to {}", p.display()))?;
    Ok(p)
}

pub fn read_dns_password(paths: &AppPaths) -> Option<String> {
    let p = dns_creds_path(paths);
    fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn clear_dns_password(paths: &AppPaths) {
    let p = dns_creds_path(paths);
    let _ = fs::remove_file(p);
}

fn unprivileged_port_start() -> u16 {
    fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(1024)
}

/// Select a safe host DNS bind port: rootless Podman cannot bind ports < ip_unprivileged_port_start (usually 1024),
/// so automatically elevate privileged port 53 to unprivileged 5353 (supported natively by systemd-resolved `IP:PORT`).
pub fn effective_dns_listen_port(cfg: &AppConfig, runtime: Option<&str>) -> u16 {
    let requested = if cfg.dns_listen_port == 0 {
        5353
    } else {
        cfg.dns_listen_port
    };
    let is_root = crate::host::firewall::current_uid() == 0;
    let is_rootless_podman = runtime == Some("podman") && !is_root;
    if is_rootless_podman && requested < unprivileged_port_start() {
        5353
    } else {
        requested
    }
}

pub fn detect_container_runtime() -> Option<String> {
    // Prefer rootless Podman on Linux desktop hosts, fallback to Docker
    for bin in ["podman", "docker"] {
        if let Ok(out) = Command::new(bin).arg("--version").output()
            && out.status.success() {
                return Some(bin.to_string());
            }
    }
    None
}

fn ui_container_port(provider: DnsProvider) -> u16 {
    match provider {
        DnsProvider::Adguard => 3000,
        DnsProvider::Pihole => 80,
    }
}

/// Pick a free loopback port for the sidecar admin UI: the configured port when available,
/// otherwise the next free port above it, otherwise an OS-assigned ephemeral port.
/// The configured default can collide with our own Web UI after a port fallback.
pub fn pick_free_dns_ui_port(preferred: u16, avoid: &[u16]) -> Result<u16> {
    let start = if preferred == 0 { 8091 } else { preferred };
    for offset in 0u16..=200 {
        let Some(cand) = start.checked_add(offset) else {
            break;
        };
        if cand < 1024 || avoid.contains(&cand) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", cand)).is_ok() {
            return Ok(cand);
        }
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .context("find a free loopback port for the DNS admin UI")?;
    Ok(listener.local_addr()?.port())
}

/// Host port the running container actually publishes its admin UI on.
fn published_ui_port(rt: &str, cname: &str, provider: DnsProvider) -> Option<u16> {
    let out = Command::new(rt)
        .args(["port", cname, &format!("{}/tcp", ui_container_port(provider))])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().rsplit(':').next()?.parse::<u16>().ok())
}

fn container_name(cfg: &AppConfig, provider: DnsProvider) -> String {
    format!("{}-dns-{}", cfg.brand.slug, provider)
}

fn inspect_container_running(rt: &str, cname: &str) -> Option<bool> {
    let out = Command::new(rt)
        .args(["inspect", "-f", "{{.State.Running}}", cname])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim() == "true")
}

pub fn sidecar_status(cfg: &AppConfig, paths: Option<&AppPaths>) -> DnsSidecarStatus {
    let runtime = detect_container_runtime();
    let mut active_provider = cfg.dns_provider;
    let mut cname = container_name(cfg, active_provider);
    let mut running = false;
    let mut detail = "DNS sidecar stopped (host using default DNS).".to_string();

    if let Some(ref rt) = runtime {
        let alt_provider = match cfg.dns_provider {
            DnsProvider::Adguard => DnsProvider::Pihole,
            DnsProvider::Pihole => DnsProvider::Adguard,
        };
        let alt_cname = container_name(cfg, alt_provider);
        match inspect_container_running(rt, &cname) {
            Some(true) => {
                running = true;
                detail = format!("{active_provider} container '{cname}' running via {rt}.");
            }
            primary_state => {
                // If the configured provider isn't running, check if the other provider container is active.
                if inspect_container_running(rt, &alt_cname) == Some(true) {
                    active_provider = alt_provider;
                    cname = alt_cname;
                    running = true;
                    detail = format!("{active_provider} container '{cname}' running via {rt}.");
                } else if primary_state == Some(false) {
                    detail = format!("Container '{cname}' exists but is stopped.");
                }
            }
        }
    } else {
        detail = "Neither podman nor docker detected on host.".to_string();
    }

    let eff_port = effective_dns_listen_port(cfg, runtime.as_deref());
    let ui_port = if running {
        runtime
            .as_deref()
            .and_then(|rt| published_ui_port(rt, &cname, active_provider))
    } else {
        None
    }
    .unwrap_or(cfg.dns_ui_port);
    let has_password = running
        && active_provider == DnsProvider::Pihole
        && paths.and_then(read_dns_password).is_some();

    DnsSidecarStatus {
        runtime,
        provider: active_provider,
        container_name: cname,
        running,
        dns_port: eff_port,
        dns_endpoint: format!("{}:{eff_port}", cfg.dns_listen_ip),
        ui_url: provider_ui_url(active_provider, ui_port),
        has_password,
        host_dns: host_dns_status(&cfg.dns_listen_ip),
        detail,
    }
}

pub fn enable_sidecar(
    cfg: &AppConfig,
    paths: &AppPaths,
    provider: DnsProvider,
    route_host: bool,
) -> Result<DnsSidecarStatus> {
    let rt = detect_container_runtime().ok_or_else(|| {
        anyhow::anyhow!("Neither podman nor docker is installed for the DNS sidecar.")
    })?;
    let cname = container_name(cfg, provider);
    let dns_dir = paths.dns_dir.join(provider.to_string());
    fs::create_dir_all(&dns_dir)?;

    // Remove any existing sidecar container (either provider) so switching providers never collides on ports
    for prov in [DnsProvider::Adguard, DnsProvider::Pihole] {
        let old_name = container_name(cfg, prov);
        let _ = Command::new(&rt).args(["rm", "-f", &old_name]).output();
    }
    clear_alteration_kind(
        &paths.manifest_file,
        &cfg.brand.slug,
        &AlterationKind::DnsContainer,
    );

    let eff_port = effective_dns_listen_port(cfg, Some(rt.as_str()));
    let dns_bind_udp = format!("{}:{eff_port}:53/udp", cfg.dns_listen_ip);
    let dns_bind_tcp = format!("{}:{eff_port}:53/tcp", cfg.dns_listen_ip);
    // Placeholder: the real UI bind is chosen per launch attempt below.
    let ui_bind = String::new();

    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "--name".to_string(),
        cname.clone(),
        "--restart=unless-stopped".to_string(),
        "-p".to_string(),
        dns_bind_udp,
        "-p".to_string(),
        dns_bind_tcp,
        "-p".to_string(),
        ui_bind,
    ];
    let ui_bind_idx = args.len() - 1;

    match provider {
        DnsProvider::Adguard => {
            clear_dns_password(paths);
            let conf_dir = dns_dir.join("conf");
            let work_dir = dns_dir.join("work");
            fs::create_dir_all(&conf_dir)?;
            fs::create_dir_all(&work_dir)?;
            seed_adguard_config(&conf_dir.join("AdGuardHome.yaml"))?;
            args.extend([
                "-v".to_string(),
                format!("{}:/opt/adguardhome/conf", conf_dir.display()),
                "-v".to_string(),
                format!("{}:/opt/adguardhome/work", work_dir.display()),
                "docker.io/adguard/adguardhome:latest".to_string(),
            ]);
        }
        DnsProvider::Pihole => {
            let etc_dir = dns_dir.join("etc-pihole");
            fs::create_dir_all(&etc_dir)?;
            let random_pw = generate_random_dns_password();
            write_dns_password(paths, &random_pw)?;
            args.extend([
                "-e".to_string(),
                "TZ=UTC".to_string(),
                "-e".to_string(),
                format!("FTLCONF_webserver_api_password={random_pw}"),
                "-e".to_string(),
                "FTLCONF_dns_listeningMode=all".to_string(),
                "-v".to_string(),
                format!("{}:/etc/pihole", etc_dir.display()),
                "docker.io/pihole/pihole:latest".to_string(),
            ]);
        }
    }

    let mut avoid: Vec<u16> = if cfg.vault_ui_port > 0 {
        vec![cfg.vault_ui_port]
    } else {
        Vec::new()
    };
    let mut ui_port = 0u16;
    let mut last_err = String::new();
    let mut started = false;
    for _ in 0..4 {
        ui_port = pick_free_dns_ui_port(cfg.dns_ui_port, &avoid)?;
        args[ui_bind_idx] = format!("127.0.0.1:{ui_port}:{}/tcp", ui_container_port(provider));
        let out = Command::new(&rt)
            .args(&args)
            .output()
            .with_context(|| format!("launch {provider} container via {rt}"))?;
        if out.status.success() {
            started = true;
            break;
        }
        last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        // A failed `run` leaves a container in `Created` state; never leave that orphan behind.
        let _ = Command::new(&rt).args(["rm", "-f", &cname]).output();
        let lower = last_err.to_ascii_lowercase();
        let ui_port_conflict = (lower.contains("address already in use")
            || lower.contains("port is already allocated"))
            && last_err.contains(&ui_port.to_string());
        if !ui_port_conflict {
            break;
        }
        // Lost a race for the UI port: try the next free one.
        avoid.push(ui_port);
    }
    if !started {
        if provider == DnsProvider::Pihole {
            clear_dns_password(paths);
        }
        let err = last_err;
        if err.contains("server misbehaving")
            || err.contains("no such host")
            || err.contains("lookup ")
        {
            anyhow::bail!(
                "Failed to pull/start {provider} via {rt} because host DNS could not resolve the container registry. Click 'Revert Host DNS' or 'Captive Portal Safe-Pass' to restore DHCP DNS first, then retry. Details: {err}"
            );
        }
        anyhow::bail!(
            "Failed to start {provider} DNS sidecar via {rt} (endpoint {}:{eff_port}): {err}",
            cfg.dns_listen_ip
        );
    }

    record_alteration(
        &paths.manifest_file,
        &cfg.brand.slug,
        format!("dns_container:{cname}"),
        AlterationKind::DnsContainer,
        cname.clone(),
        false,
        HashMap::from([
            ("runtime".into(), rt.clone()),
            ("provider".into(), provider.to_string()),
            ("ui_port".into(), ui_port.to_string()),
        ]),
    );

    if route_host
        && let Some(dev) = detect_default_interface()
            && route_host_dns_iface_with_cache(
                &dev,
                &cfg.dns_listen_ip,
                eff_port,
                Some(&paths.cache_dir),
            )
            .is_ok()
            {
                record_alteration(
                    &paths.manifest_file,
                    &cfg.brand.slug,
                    format!("dns_route:{dev}"),
                    AlterationKind::DnsRoute,
                    format!("{dev} -> {}:{eff_port}", cfg.dns_listen_ip),
                    true,
                    HashMap::from([
                        ("interface".into(), dev),
                        ("dns_ip".into(), cfg.dns_listen_ip.clone()),
                        ("dns_port".into(), eff_port.to_string()),
                    ]),
                );
            }

    let mut next_cfg = cfg.clone();
    next_cfg.dns_provider = provider;
    Ok(sidecar_status(&next_cfg, Some(paths)))
}

pub fn disable_sidecar(cfg: &AppConfig, paths: Option<&AppPaths>) -> Result<DnsSidecarStatus> {
    let cur_host = host_dns_status(&cfg.dns_listen_ip);
    if (cur_host.sinkhole_routed || cur_host.current_servers.is_empty() || !cur_host.default_route)
        && let Some(dev) = detect_default_interface() {
            let _ = revert_host_dns_iface_with_cache(&dev, paths.map(|p| p.cache_dir.as_path()));
        }
    if let Some(rt) = detect_container_runtime() {
        for prov in [DnsProvider::Adguard, DnsProvider::Pihole] {
            let cname = container_name(cfg, prov);
            let _ = Command::new(&rt).args(["rm", "-f", &cname]).output();
        }
    }
    if let Some(p) = paths {
        clear_dns_password(p);
        clear_alteration_kind(&p.manifest_file, &cfg.brand.slug, &AlterationKind::DnsRoute);
        clear_alteration_kind(
            &p.manifest_file,
            &cfg.brand.slug,
            &AlterationKind::DnsContainer,
        );
    }
    Ok(sidecar_status(cfg, paths))
}

fn seed_adguard_config(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    let yaml = r#"http:
  address: 0.0.0.0:3000
dns:
  bind_hosts:
    - 0.0.0.0
  port: 53
  upstream_dns:
    - https://dns.quad9.net/dns-query
    - https://cloudflare-dns.com/dns-query
  bootstrap_dns:
    - 9.9.9.9
    - 1.1.1.1
  enable_dnssec: true
  cache_size: 4194304
querylog:
  enabled: true
  interval: 24h
filtering:
  protection_enabled: true
filters:
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
schema_version: 29
"#;
    fs::write(path, yaml)?;
    Ok(())
}
