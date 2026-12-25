use crate::config::AppConfig;
use crate::host::manifest::{AlterationKind, clear_alteration_kind, record_alteration};
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize)]
pub struct FirewallStatus {
    pub backend: String,
    pub table_name: String,
    pub active: bool,
    pub containers_enabled: bool,
    pub transparent_port: u16,
    pub intercept_ports: Vec<u16>,
    pub all_ports: bool,
    pub detail: String,
}

pub fn detect_backend() -> &'static str {
    if Command::new("nft").arg("--version").output().is_ok() {
        "nftables"
    } else if Command::new("iptables").arg("--version").output().is_ok() {
        "iptables"
    } else {
        "none"
    }
}

pub fn iptables_own_port_return_args(chain: &str, own_port: u16) -> Vec<String> {
    vec![
        "-t".into(),
        "nat".into(),
        "-A".into(),
        chain.into(),
        "-m".into(),
        "addrtype".into(),
        "--dst-type".into(),
        "LOCAL".into(),
        "-p".into(),
        "tcp".into(),
        "--dport".into(),
        own_port.to_string(),
        "-j".into(),
        "RETURN".into(),
    ]
}

pub fn render_nft_ruleset(cfg: &AppConfig, proxy_uid: u32, include_containers: bool) -> String {
    let table = &cfg.brand.nft_table;
    let port = cfg.transparent_port;
    let mut bypass_v4: Vec<String> = cfg
        .bypass_cidrs
        .iter()
        .filter(|c| !c.contains(':'))
        .cloned()
        .collect();
    if bypass_v4.is_empty() {
        bypass_v4 = vec![
            "10.0.0.0/8".into(),
            "172.16.0.0/12".into(),
            "192.168.0.0/16".into(),
            "169.254.0.0/16".into(),
            "127.0.0.0/8".into(),
        ];
    }
    let bypass_set = bypass_v4.join(", ");
    let own_ports = cfg.own_listen_ports();
    let own_ports_rule = if own_ports.is_empty() {
        String::new()
    } else {
        let list = own_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        format!("        fib daddr type local tcp dport {{ {list} }} return\n")
    };
    let (redirect_rule, ipv6_reject_rule) = if cfg.transparent_all_ports {
        (
            format!("        meta nfproto ipv4 tcp dport 1-65535 redirect to :{port}"),
            "        meta nfproto ipv6 tcp dport 1-65535 reject with tcp reset".to_string(),
        )
    } else {
        let ports_str = cfg
            .effective_transparent_ports()
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        (
            format!("        meta nfproto ipv4 tcp dport {{ {ports_str} }} redirect to :{port}"),
            format!("        meta nfproto ipv6 tcp dport {{ {ports_str} }} reject with tcp reset"),
        )
    };
    let quic_reject_rule = if cfg.transparent_all_ports
        || cfg.effective_transparent_ports().contains(&443)
    {
        "        udp dport 443 reject\n"
    } else {
        ""
    };

    // Use SO_MARK loop exemption so that host processes sharing the proxy's UID (e.g. UID 1000)
    // are transparently intercepted without redirecting the proxy's own upstream connections.
    let loop_exemption = if cfg.socket_mark > 0 {
        format!("        meta mark 0x{:x} return\n", cfg.socket_mark)
    } else {
        format!("        meta skuid {proxy_uid} return\n")
    };

    let prerouting_chain = if include_containers {
        format!(
            r#"
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "lo" return
{loop_exemption}        ip daddr {{ {bypass_set} }} return
        ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} return
{own_ports_rule}{redirect_rule}
    }}
    chain filter_forward {{
        type filter hook forward priority 0; policy accept;
{loop_exemption}        ip daddr {{ {bypass_set} }} return
        ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} return
{quic_reject_rule}{ipv6_reject_rule}
    }}"#
        )
    } else {
        String::new()
    };

    format!(
        r#"table inet {table} {{
    chain output {{
        type nat hook output priority -100; policy accept;
        oifname "lo" return
{loop_exemption}        ip daddr {{ {bypass_set} }} return
        ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} return
{own_ports_rule}{redirect_rule}
    }}
    chain filter_output {{
        type filter hook output priority 0; policy accept;
        oifname "lo" return
{loop_exemption}        ip daddr {{ {bypass_set} }} return
        ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} return
{own_ports_rule}{quic_reject_rule}{ipv6_reject_rule}
    }}{prerouting_chain}
}}
"#
    )
}

pub fn status(cfg: &AppConfig) -> FirewallStatus {
    crate::host::privilege::ensure_ambient_capabilities();
    let backend = detect_backend().to_string();
    let table = cfg.brand.nft_table.clone();
    let intercept_ports = cfg.effective_transparent_ports();
    let all_ports = cfg.transparent_all_ports;
    let ports_desc = if all_ports {
        "ALL TCP ports (auto-detect + passthrough)".to_string()
    } else {
        let list = intercept_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        format!("TCP ports [{list}]")
    };

    let manifest_says_active = {
        let paths = crate::config::AppPaths::resolve(cfg);
        let m = crate::host::manifest::SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
        m.entries
            .iter()
            .any(|e| e.kind == AlterationKind::Firewall && e.target.contains(&table))
    };

    if backend == "nftables" {
        let out = Command::new("nft")
            .args(["list", "table", "inet", &table])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let txt = String::from_utf8_lossy(&o.stdout).into_owned();
                return FirewallStatus {
                    backend,
                    table_name: table,
                    active: true,
                    containers_enabled: txt.contains("chain prerouting"),
                    transparent_port: cfg.transparent_port,
                    intercept_ports,
                    all_ports: all_ports || txt.contains("1-65535"),
                    detail: format!(
                        "Isolated nftables table active ({ports_desc}; fail-open on exit/reboot)."
                    ),
                };
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if manifest_says_active {
                    return FirewallStatus {
                        backend,
                        table_name: table,
                        active: true,
                        containers_enabled: true,
                        transparent_port: cfg.transparent_port,
                        intercept_ports,
                        all_ports,
                        detail: format!(
                            "Isolated nftables table active via Polkit ({ports_desc}; unprivileged query restricted)."
                        ),
                    };
                }
                return FirewallStatus {
                    backend,
                    table_name: table,
                    active: false,
                    containers_enabled: false,
                    transparent_port: cfg.transparent_port,
                    intercept_ports,
                    all_ports,
                    detail: if err.is_empty()
                        || err.contains("No such file")
                        || err.contains("does not exist")
                    {
                        "Transparent mode inactive (direct host routing).".to_string()
                    } else if err.contains("Operation not permitted")
                        || err.contains("must be root")
                    {
                        format!(
                            "Direct host routing (run `sudo {} mode transparent` or `sudo setcap cap_net_admin+ep` for kernel redirection).",
                            cfg.brand.cli_alias
                        )
                    } else {
                        format!("Inactive ({err})")
                    },
                };
            }
            Err(e) => {
                return FirewallStatus {
                    backend,
                    table_name: table,
                    active: false,
                    containers_enabled: false,
                    transparent_port: cfg.transparent_port,
                    intercept_ports,
                    all_ports,
                    detail: format!("nft query failed: {e}"),
                };
            }
        }
    }
    if backend == "iptables" {
        let chain = table.to_ascii_uppercase();
        let out = Command::new("iptables")
            .args(["-t", "nat", "-C", "OUTPUT", "-p", "tcp", "-j", &chain])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                return FirewallStatus {
                    backend,
                    table_name: table,
                    active: true,
                    containers_enabled: false,
                    transparent_port: cfg.transparent_port,
                    intercept_ports,
                    all_ports,
                    detail: format!(
                        "Isolated iptables nat/{chain} chain active ({ports_desc}; fail-open on exit/reboot)."
                    ),
                };
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                return FirewallStatus {
                    backend,
                    table_name: table,
                    active: false,
                    containers_enabled: false,
                    transparent_port: cfg.transparent_port,
                    intercept_ports,
                    all_ports,
                    detail: if err.contains("Permission denied") || err.contains("must be root") {
                        format!(
                            "Direct routing (run `sudo {} mode transparent` for iptables redirection).",
                            cfg.brand.cli_alias
                        )
                    } else {
                        "Transparent mode inactive (direct routing).".to_string()
                    },
                };
            }
            Err(e) => {
                return FirewallStatus {
                    backend,
                    table_name: table,
                    active: false,
                    containers_enabled: false,
                    transparent_port: cfg.transparent_port,
                    intercept_ports,
                    all_ports,
                    detail: format!("iptables query failed: {e}"),
                };
            }
        }
    }
    FirewallStatus {
        backend,
        table_name: table,
        active: false,
        containers_enabled: false,
        transparent_port: cfg.transparent_port,
        intercept_ports,
        all_ports,
        detail: "Transparent mode inactive.".to_string(),
    }
}

pub fn enable_transparent(
    cfg: &AppConfig,
    proxy_uid: u32,
    include_containers: bool,
    manifest_path: Option<&Path>,
) -> Result<FirewallStatus> {
    crate::host::privilege::ensure_ambient_capabilities();
    let backend = detect_backend();
    if backend == "nftables" {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", &cfg.brand.nft_table])
            .output();
        let ruleset = render_nft_ruleset(cfg, proxy_uid, include_containers);
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn nft (requires root / CAP_NET_ADMIN)")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(ruleset.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("nftables apply failed (run with sudo): {err}");
        }
        if let Some(mp) = manifest_path {
            record_alteration(
                mp,
                &cfg.brand.slug,
                format!("firewall:nftables:{}", cfg.brand.nft_table),
                AlterationKind::Firewall,
                format!("inet {}", cfg.brand.nft_table),
                true,
                HashMap::from([
                    ("backend".into(), "nftables".into()),
                    ("containers".into(), include_containers.to_string()),
                    ("transparent_port".into(), cfg.transparent_port.to_string()),
                ]),
            );
        }
        return Ok(status(cfg));
    }
    if backend == "iptables" {
        let run_ipt = |args: &[&str], label: &str| -> Result<()> {
            let out = Command::new("iptables")
                .args(args)
                .output()
                .with_context(|| format!("spawn iptables ({label})"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                anyhow::bail!(
                    "iptables {label} failed (exit {:?}): {err}",
                    out.status.code()
                );
            }
            Ok(())
        };
        let chain = cfg.brand.nft_table.to_ascii_uppercase();
        let _ = Command::new("iptables")
            .args(["-t", "nat", "-N", &chain])
            .output();
        run_ipt(&["-t", "nat", "-F", &chain], "flush nat chain")?;
        run_ipt(
            &["-t", "nat", "-A", &chain, "-o", "lo", "-j", "RETURN"],
            "nat loopback return",
        )?;
        let loop_rule: Vec<String> = if cfg.socket_mark > 0 {
            vec![
                "-m".into(),
                "mark".into(),
                "--mark".into(),
                format!("0x{:x}", cfg.socket_mark),
            ]
        } else {
            vec![
                "-m".into(),
                "owner".into(),
                "--uid-owner".into(),
                proxy_uid.to_string(),
            ]
        };
        let mut loop_args = vec!["-t", "nat", "-A", &chain];
        for r in &loop_rule {
            loop_args.push(r.as_str());
        }
        loop_args.push("-j");
        loop_args.push("RETURN");
        run_ipt(&loop_args, "nat loop-exemption return")?;
        for cidr in &cfg.bypass_cidrs {
            if !cidr.contains(':') {
                run_ipt(
                    &["-t", "nat", "-A", &chain, "-d", cidr, "-j", "RETURN"],
                    "nat bypass cidr",
                )?;
            }
        }
        for own_p in cfg.own_listen_ports() {
            let args = iptables_own_port_return_args(&chain, own_p);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_ipt(&arg_refs, &format!("nat own-port {own_p} local return"))?;
        }
        if cfg.transparent_all_ports {
            run_ipt(
                &[
                    "-t",
                    "nat",
                    "-A",
                    &chain,
                    "-p",
                    "tcp",
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &cfg.transparent_port.to_string(),
                ],
                "all-ports redirect (run with sudo)",
            )?;
        } else {
            for p in cfg.effective_transparent_ports() {
                let p_str = p.to_string();
                run_ipt(
                    &[
                        "-t",
                        "nat",
                        "-A",
                        &chain,
                        "-p",
                        "tcp",
                        "--dport",
                        &p_str,
                        "-j",
                        "REDIRECT",
                        "--to-ports",
                        &cfg.transparent_port.to_string(),
                    ],
                    &format!("redirect port {p_str} (run with sudo)"),
                )?;
            }
        }
        let _ = Command::new("iptables")
            .args(["-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", &chain])
            .output();
        run_ipt(
            &["-t", "nat", "-I", "OUTPUT", "1", "-p", "tcp", "-j", &chain],
            "nat OUTPUT jump (run with sudo)",
        )?;
        // Reject outbound UDP:443 (QUIC / HTTP/3) so browsers immediately fall back to TCP:443
        if cfg.transparent_all_ports || cfg.effective_transparent_ports().contains(&443) {
            let quic_chain = format!("{chain}_QUIC");
            let _ = Command::new("iptables")
                .args(["-t", "filter", "-N", &quic_chain])
                .output();
            run_ipt(&["-t", "filter", "-F", &quic_chain], "flush quic chain")?;
            run_ipt(
                &["-t", "filter", "-A", &quic_chain, "-o", "lo", "-j", "RETURN"],
                "quic loopback return",
            )?;
            let mut q_loop = vec!["-t", "filter", "-A", &quic_chain];
            for r in &loop_rule {
                q_loop.push(r.as_str());
            }
            q_loop.push("-j");
            q_loop.push("RETURN");
            run_ipt(&q_loop, "quic loop-exemption return")?;
            for cidr in &cfg.bypass_cidrs {
                if !cidr.contains(':') {
                    run_ipt(
                        &["-t", "filter", "-A", &quic_chain, "-d", cidr, "-j", "RETURN"],
                        "quic bypass cidr",
                    )?;
                }
            }
            run_ipt(
                &[
                    "-t",
                    "filter",
                    "-A",
                    &quic_chain,
                    "-p",
                    "udp",
                    "--dport",
                    "443",
                    "-j",
                    "REJECT",
                ],
                "quic reject rule",
            )?;
            let _ = Command::new("iptables")
                .args([
                    "-t",
                    "filter",
                    "-D",
                    "OUTPUT",
                    "-p",
                    "udp",
                    "--dport",
                    "443",
                    "-j",
                    &quic_chain,
                ])
                .output();
            run_ipt(
                &[
                    "-t",
                    "filter",
                    "-I",
                    "OUTPUT",
                    "1",
                    "-p",
                    "udp",
                    "--dport",
                    "443",
                    "-j",
                    &quic_chain,
                ],
                "quic OUTPUT jump",
            )?;
        }
        if let Some(mp) = manifest_path {
            record_alteration(
                mp,
                &cfg.brand.slug,
                format!("firewall:iptables:{chain}"),
                AlterationKind::Firewall,
                format!("nat/{chain}"),
                true,
                HashMap::from([
                    ("backend".into(), "iptables".into()),
                    ("transparent_port".into(), cfg.transparent_port.to_string()),
                ]),
            );
        }
        return Ok(status(cfg));
    }
    anyhow::bail!("Neither nftables nor iptables was found on this host.")
}

/// Unconditionally tears down BOTH nftables table AND iptables nat chain (if present).
/// Never fails merely because one backend is absent or already clean.
pub fn disable_transparent(
    cfg: &AppConfig,
    manifest_path: Option<&Path>,
) -> Result<FirewallStatus> {
    crate::host::privilege::ensure_ambient_capabilities();
    let mut hard_err: Option<String> = None;

    // 1. Clean nftables table if nft is installed
    if let Ok(out) = Command::new("nft")
        .args(["delete", "table", "inet", &cfg.brand.nft_table])
        .output()
        && !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !err.is_empty() && !err.contains("No such file") && !err.contains("does not exist") {
                hard_err = Some(format!("nft delete table failed (run with sudo): {err}"));
            }
        }

    // 2. Clean iptables nat chain if iptables is installed
    let chain = cfg.brand.nft_table.to_ascii_uppercase();
    if let Ok(check) = Command::new("iptables")
        .args(["-t", "nat", "-L", &chain, "-n"])
        .output()
    {
        if check.status.success() {
            for _ in 0..8 {
                let del = Command::new("iptables")
                    .args(["-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", &chain])
                    .output();
                if del.map(|o| !o.status.success()).unwrap_or(true) {
                    break;
                }
            }
            let _ = Command::new("iptables")
                .args(["-t", "nat", "-F", &chain])
                .output();
            let _ = Command::new("iptables")
                .args(["-t", "nat", "-X", &chain])
                .output();
        } else {
            let err = String::from_utf8_lossy(&check.stderr).trim().to_string();
            if (err.contains("Permission denied") || err.contains("must be root"))
                && hard_err.is_none()
                && detect_backend() == "iptables"
            {
                hard_err = Some(format!("iptables cleanup failed (run with sudo): {err}"));
            }
        }
    }
    let quic_chain = format!("{chain}_QUIC");
    if let Ok(check) = Command::new("iptables")
        .args(["-t", "filter", "-L", &quic_chain, "-n"])
        .output()
        && check.status.success() {
            for _ in 0..8 {
                let del = Command::new("iptables")
                    .args(["-t", "filter", "-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", &quic_chain])
                    .output();
                if del.map(|o| !o.status.success()).unwrap_or(true) {
                    break;
                }
            }
            let _ = Command::new("iptables")
                .args(["-t", "filter", "-F", &quic_chain])
                .output();
            let _ = Command::new("iptables")
                .args(["-t", "filter", "-X", &quic_chain])
                .output();
        }

    if let Some(err) = hard_err {
        anyhow::bail!(err);
    }
    if let Some(mp) = manifest_path {
        clear_alteration_kind(mp, &cfg.brand.slug, &AlterationKind::Firewall);
    }
    Ok(status(cfg))
}

pub fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}
