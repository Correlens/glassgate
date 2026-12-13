use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct HostDnsStatus {
    pub default_interface: Option<String>,
    pub resolvectl_available: bool,
    pub current_servers: Vec<String>,
    pub default_route: bool,
    pub sinkhole_routed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceDnsSnapshot {
    pub interface: String,
    pub servers: Vec<String>,
    pub domains: Vec<String>,
    pub default_route: bool,
}

pub fn detect_default_interface() -> Option<String> {
    let out = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for win in tokens.windows(2) {
            if win[0] == "dev" {
                return Some(win[1].to_string());
            }
        }
    }
    None
}

/// Parses `resolvectl dns <dev>` / `resolvectl domain <dev>` output lines like:
/// `Link 3 (wlp0s20f3): 185.196.120.122 185.196.120.121`
pub fn parse_resolvectl_colon_list(stdout: &str) -> Vec<String> {
    let mut items = Vec::new();
    for line in stdout.lines() {
        if let Some((_, rest)) = line.split_once(':') {
            for tok in rest.split_whitespace() {
                let t = tok.trim();
                if !t.is_empty() && t != "--" {
                    items.push(t.to_string());
                }
            }
        }
    }
    items
}

/// Parses `resolvectl default-route <dev>` output like `Link 3 (wlp0s20f3): yes`.
pub fn parse_resolvectl_default_route(stdout: &str) -> bool {
    for line in stdout.lines() {
        if let Some((_, rest)) = line.split_once(':') {
            let v = rest.trim().to_ascii_lowercase();
            if v == "yes" || v == "true" {
                return true;
            }
        }
    }
    false
}

/// Parses `nmcli -t -f IP4.DNS,IP6.DNS,IP4.DOMAIN,IP6.DOMAIN device show <dev>` output.
/// In terse (`-t`) mode, NetworkManager escapes literal colons inside IPv6 addresses as `\:`.
pub fn parse_nmcli_device_dns(stdout: &str) -> (Vec<String>, Vec<String>) {
    let mut servers = Vec::new();
    let mut domains = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let val = raw_val.trim().replace("\\:", ":");
        if val.is_empty() || val == "--" {
            continue;
        }
        if key.starts_with("IP4.DNS") || key.starts_with("IP6.DNS") {
            if !servers.contains(&val) {
                servers.push(val);
            }
        } else if key.starts_with("IP4.DOMAIN") || key.starts_with("IP6.DOMAIN") {
            for tok in val.split_whitespace() {
                let d = tok.trim().to_string();
                if !d.is_empty() && !domains.contains(&d) {
                    domains.push(d);
                }
            }
        }
    }
    (servers, domains)
}

fn is_sinkhole_addr(server: &str, sinkhole_ip: Option<&str>) -> bool {
    let s = server.trim();
    if let Some(ip) = sinkhole_ip {
        if !ip.is_empty() && s.starts_with(ip) {
            return true;
        }
    }
    s.starts_with("127.0.0.55")
}

pub fn read_interface_dns_state(dev: &str) -> InterfaceDnsSnapshot {
    let servers = Command::new("resolvectl")
        .args(["dns", dev])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_resolvectl_colon_list(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let domains = Command::new("resolvectl")
        .args(["domain", dev])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_resolvectl_colon_list(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let default_route = Command::new("resolvectl")
        .args(["default-route", dev])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_resolvectl_default_route(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(false);

    InterfaceDnsSnapshot {
        interface: dev.to_string(),
        servers,
        domains,
        default_route,
    }
}

fn read_nmcli_device_dns(dev: &str) -> Option<(Vec<String>, Vec<String>)> {
    let out = Command::new("nmcli")
        .args([
            "-t",
            "-f",
            "IP4.DNS,IP6.DNS,IP4.DOMAIN,IP6.DOMAIN",
            "device",
            "show",
            dev,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let (servers, domains) = parse_nmcli_device_dns(&String::from_utf8_lossy(&out.stdout));
    let filtered_servers: Vec<String> = servers
        .into_iter()
        .filter(|s| !is_sinkhole_addr(s, None))
        .collect();
    let filtered_domains: Vec<String> = domains.into_iter().filter(|d| d != "~.").collect();
    if filtered_servers.is_empty() {
        None
    } else {
        Some((filtered_servers, filtered_domains))
    }
}

pub fn dns_snapshot_path(cache_dir: &Path, dev: &str) -> PathBuf {
    let safe_dev: String = dev
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cache_dir.join(format!("dns-snapshot-{safe_dev}.json"))
}

pub fn save_dns_snapshot(cache_dir: &Path, snap: &InterfaceDnsSnapshot) -> Result<PathBuf> {
    fs::create_dir_all(cache_dir)?;
    let path = dns_snapshot_path(cache_dir, &snap.interface);
    let text = serde_json::to_string_pretty(snap)?;
    fs::write(&path, text)?;
    crate::config::chown_to_effective_user(&path);
    Ok(path)
}

pub fn load_dns_snapshot(cache_dir: &Path, dev: &str) -> Option<InterfaceDnsSnapshot> {
    let path = dns_snapshot_path(cache_dir, dev);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_dns_snapshot(cache_dir: &Path, dev: &str) {
    let path = dns_snapshot_path(cache_dir, dev);
    let _ = fs::remove_file(path);
}

pub fn host_dns_status(expected_sinkhole_ip: &str) -> HostDnsStatus {
    let iface = detect_default_interface();
    let resolvectl_ok = Command::new("resolvectl").arg("--version").output().is_ok();
    let (servers, default_route) = if resolvectl_ok {
        if let Some(ref dev) = iface {
            let st = read_interface_dns_state(dev);
            (st.servers, st.default_route)
        } else {
            (Vec::new(), false)
        }
    } else {
        (Vec::new(), false)
    };
    let sinkhole_routed = servers.iter().any(|s| s.starts_with(expected_sinkhole_ip));
    HostDnsStatus {
        default_interface: iface,
        resolvectl_available: resolvectl_ok,
        current_servers: servers,
        default_route,
        sinkhole_routed,
    }
}

/// Routes host DNS through the local DNS sidecar cleanly via systemd-resolved (never clobbers /etc/resolv.conf).
pub fn route_host_dns_iface_with_cache(
    dev: &str,
    dns_ip: &str,
    dns_port: u16,
    cache_dir: Option<&Path>,
) -> Result<String> {
    let dev = crate::host::privilege::sanitize_interface(dev)?;
    let parsed_ip: std::net::IpAddr = dns_ip
        .trim()
        .parse()
        .with_context(|| format!("invalid DNS IP '{dns_ip}'"))?;
    let ip_str = parsed_ip.to_string();

    // Snapshot existing non-sinkhole DNS servers & domains before overriding so revert can always recover cleanly.
    if let Some(dir) = cache_dir {
        let cur = read_interface_dns_state(&dev);
        let clean_servers: Vec<String> = cur
            .servers
            .into_iter()
            .filter(|s| !is_sinkhole_addr(s, Some(&ip_str)))
            .collect();
        let clean_domains: Vec<String> = cur.domains.into_iter().filter(|d| d != "~.").collect();
        if !clean_servers.is_empty() {
            let _ = save_dns_snapshot(
                dir,
                &InterfaceDnsSnapshot {
                    interface: dev.clone(),
                    servers: clean_servers,
                    domains: clean_domains,
                    default_route: cur.default_route,
                },
            );
        }
    }

    let endpoint = if dns_port == 0 || dns_port == 53 {
        ip_str.clone()
    } else if parsed_ip.is_ipv6() {
        format!("[{ip_str}]:{dns_port}")
    } else {
        format!("{ip_str}:{dns_port}")
    };
    let out = Command::new("resolvectl")
        .args(["dns", &dev, &endpoint])
        .output()
        .context("run resolvectl dns (may require sudo or polkit auth)")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!("resolvectl dns {dev} {endpoint} failed: {err}");
    }
    let _ = Command::new("resolvectl")
        .args(["domain", &dev, "~."])
        .status();
    let _ = Command::new("resolvectl")
        .args(["default-route", &dev, "yes"])
        .status();
    let _ = Command::new("resolvectl").arg("flush-caches").status();
    Ok(format!(
        "Routed DNS on interface '{dev}' to {endpoint} via systemd-resolved."
    ))
}

fn wait_for_upstream_dns(
    dev: &str,
    attempts: usize,
    sleep_ms: u64,
) -> Option<InterfaceDnsSnapshot> {
    for i in 0..attempts {
        let st = read_interface_dns_state(dev);
        let has_upstream = st.servers.iter().any(|s| !is_sinkhole_addr(s, None));
        if has_upstream && st.default_route {
            return Some(st);
        }
        if i + 1 < attempts {
            thread::sleep(Duration::from_millis(sleep_ms));
        }
    }
    None
}

fn apply_resolvectl_recovery(dev: &str, servers: &[String], domains: &[String]) -> Result<()> {
    if servers.is_empty() {
        anyhow::bail!("no fallback DNS servers available");
    }
    let mut dns_args = vec!["dns".to_string(), dev.to_string()];
    dns_args.extend(servers.iter().cloned());
    let out = Command::new("resolvectl")
        .args(&dns_args)
        .output()
        .context("run resolvectl dns restore")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!("resolvectl dns restore failed: {err}");
    }
    if !domains.is_empty() {
        let mut dom_args = vec!["domain".to_string(), dev.to_string()];
        dom_args.extend(domains.iter().cloned());
        let _ = Command::new("resolvectl").args(&dom_args).status();
    }
    let _ = Command::new("resolvectl")
        .args(["default-route", dev, "yes"])
        .status();
    let _ = Command::new("resolvectl").arg("flush-caches").status();
    Ok(())
}

/// Reverts interface DNS back to DHCP / NetworkManager defaults without dropping Wi-Fi or touching Docker/Podman.
pub fn revert_host_dns() -> Result<String> {
    let dev = detect_default_interface()
        .ok_or_else(|| anyhow::anyhow!("Could not detect active default network interface"))?;
    revert_host_dns_iface_with_cache(&dev, None)
}

pub fn revert_host_dns_iface_with_cache(dev: &str, cache_dir: Option<&Path>) -> Result<String> {
    let dev = crate::host::privilege::sanitize_interface(dev)?;
    let st = Command::new("resolvectl")
        .args(["revert", &dev])
        .status()
        .context("run resolvectl revert")?;
    if !st.success() {
        anyhow::bail!("resolvectl revert {dev} failed (requires root/Polkit)");
    }
    let _ = Command::new("resolvectl").arg("flush-caches").status();

    // On Linux desktops using NetworkManager + systemd-resolved, `resolvectl revert <dev>` wipes
    // NetworkManager's D-Bus-pushed DHCP DNS and sets DefaultRoute=no. Nudge NetworkManager to
    // re-apply the active connection's DNS non-disruptively (never restarts Docker/Podman or Wi-Fi).
    let nmcli_ok = Command::new("nmcli").arg("--version").output().is_ok();
    if nmcli_ok {
        let _ = Command::new("nmcli")
            .args(["device", "reapply", &dev])
            .output();
        if let Some(restored) = wait_for_upstream_dns(&dev, 5, 150) {
            if let Some(dir) = cache_dir {
                clear_dns_snapshot(dir, &dev);
            }
            return Ok(format!(
                "Reverted DNS on '{dev}' and restored upstream DNS ({}) via NetworkManager reapply.",
                restored.servers.join(", ")
            ));
        }

        // Secondary non-disruptive nudge: ask NetworkManager to rewrite DNS state.
        let _ = Command::new("nmcli")
            .args(["general", "reload", "dns-rc"])
            .output();
        if let Some(restored) = wait_for_upstream_dns(&dev, 3, 150) {
            if let Some(dir) = cache_dir {
                clear_dns_snapshot(dir, &dev);
            }
            return Ok(format!(
                "Reverted DNS on '{dev}' and restored upstream DNS ({}) via NetworkManager reload.",
                restored.servers.join(", ")
            ));
        }
    }

    // Check if systemd-networkd / dhcpcd already repopulated DNS on its own.
    if let Some(restored) = wait_for_upstream_dns(&dev, 2, 100) {
        if let Some(dir) = cache_dir {
            clear_dns_snapshot(dir, &dev);
        }
        return Ok(format!(
            "Reverted DNS on '{dev}' back to upstream DNS ({}).",
            restored.servers.join(", ")
        ));
    }

    // Fallback recovery: pull live DHCP DNS from NetworkManager device metadata or our pre-override snapshot.
    if nmcli_ok {
        if let Some((servers, domains)) = read_nmcli_device_dns(&dev) {
            if apply_resolvectl_recovery(&dev, &servers, &domains).is_ok() {
                if let Some(dir) = cache_dir {
                    clear_dns_snapshot(dir, &dev);
                }
                return Ok(format!(
                    "Reverted DNS on '{dev}' and restored NetworkManager DHCP DNS ({}).",
                    servers.join(", ")
                ));
            }
        }
    }

    if let Some(dir) = cache_dir {
        if let Some(snap) = load_dns_snapshot(dir, &dev) {
            let clean_servers: Vec<String> = snap
                .servers
                .into_iter()
                .filter(|s| !is_sinkhole_addr(s, None))
                .collect();
            if !clean_servers.is_empty()
                && apply_resolvectl_recovery(&dev, &clean_servers, &snap.domains).is_ok()
            {
                clear_dns_snapshot(dir, &dev);
                return Ok(format!(
                    "Reverted DNS on '{dev}' and restored snapshotted DNS ({}).",
                    clean_servers.join(", ")
                ));
            }
        }
    }

    Ok(format!(
        "Reverted DNS on interface '{dev}' back to DHCP / NetworkManager defaults."
    ))
}
