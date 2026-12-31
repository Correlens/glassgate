use crate::brand::Brand;
use crate::collector::{FlowCollector, FlowRecord, FlowsJsonlWriter, unix_epoch_secs_f64};
use crate::config::{AppConfig, LoggingMode, UpstreamClientCertConfig};
use crate::policy::EgressPolicy;
use crate::proc_map::ProcessMapper;
use crate::proxy::ca::CaAuthority;
use crate::proxy::{ProxyContext, TransparentCaptureMode, serve_transparent_listener};
use crate::time_util::now_rfc3339;
use anyhow::{Context, Result};
use clap::Args;
use dashmap::{DashMap, DashSet};
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, info};
use uuid::Uuid;

const DEFAULT_LISTEN_TRANSPARENT: &str = "0.0.0.0:8080";
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_TCP_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Args, Clone, Debug, PartialEq, Eq)]
pub struct RouterArgs {
    /// Transparent proxy listen address (e.g. 0.0.0.0:8080)
    #[arg(
        long,
        env = "GLASSTAP_LISTEN_TRANSPARENT",
        default_value = DEFAULT_LISTEN_TRANSPARENT
    )]
    pub listen_transparent: String,

    /// Directory holding Root CA cert/key (`mitmproxy-ca-cert.pem`, `ca.crt`, `ca.key`)
    #[arg(long, env = "GLASSTAP_CA_DIR", default_value = "/glasstap-ca")]
    pub ca_dir: PathBuf,

    /// Append-only NDJSON flow output path
    #[arg(
        long,
        env = "GLASSTAP_FLOWS_JSONL",
        default_value = "/captures/flows.jsonl"
    )]
    pub flows_jsonl: PathBuf,

    /// Comma-separated hostnames/patterns to splice without TLS termination (SNI passthrough)
    #[arg(long, env = "GLASSTAP_IGNORE_HOSTS")]
    pub ignore_hosts: Option<String>,

    /// Per-host upstream mTLS client identity: HOST=CERT_PEM:KEY_PEM. Repeatable;
    /// env var accepts `;`-separated specs.
    #[arg(
        long = "upstream-client-cert",
        env = "GLASSTAP_UPSTREAM_CLIENT_CERTS",
        value_delimiter = ';',
        action = clap::ArgAction::Append
    )]
    pub upstream_client_certs: Vec<String>,

    /// Number of TLS interception failures before auto-promoting host to session_passthrough
    #[arg(long, env = "GLASSTAP_TLS_FAIL_THRESHOLD", default_value_t = 3)]
    pub tls_fail_threshold: u32,

    /// Optional UDP+TCP DNS forwarder listen address (e.g. 0.0.0.0:53)
    #[arg(long, env = "GLASSTAP_DNS_LISTEN")]
    pub dns_listen: Option<String>,

    /// Accept self-signed upstream TLS certs (ONLY for netsim/INetSim mode)
    #[arg(
        long,
        env = "GLASSTAP_UPSTREAM_INSECURE",
        action = clap::ArgAction::SetTrue,
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub upstream_insecure: bool,

    /// Splice all TCP/TLS connections raw without MITM
    #[arg(
        long,
        env = "GLASSTAP_RAW_TCP",
        action = clap::ArgAction::SetTrue,
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub raw_tcp: bool,

    /// Inspect plain HTTP and splice TLS with tls_passthrough=true
    #[arg(
        long,
        env = "GLASSTAP_HTTP_ONLY",
        action = clap::ArgAction::SetTrue,
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub http_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterConfig {
    pub listen_transparent: SocketAddr,
    pub ca_dir: PathBuf,
    pub flows_jsonl: PathBuf,
    pub ignore_hosts: Vec<String>,
    pub upstream_client_certs: Vec<UpstreamClientCertConfig>,
    pub tls_fail_threshold: u32,
    pub dns_listen: Option<SocketAddr>,
    pub upstream_insecure: bool,
    pub capture_mode: TransparentCaptureMode,
}

impl RouterConfig {
    pub fn from_args(args: RouterArgs) -> Result<Self> {
        let listen_raw = args.listen_transparent.trim();
        let listen_str = if listen_raw.is_empty() {
            DEFAULT_LISTEN_TRANSPARENT
        } else {
            listen_raw
        };
        let listen_transparent: SocketAddr = listen_str
            .parse()
            .with_context(|| format!("invalid --listen-transparent address '{listen_str}'"))?;

        let dns_listen = args
            .dns_listen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<SocketAddr>()
                    .with_context(|| format!("invalid --dns-listen address '{s}'"))
            })
            .transpose()?;

        let capture_mode = if args.raw_tcp {
            TransparentCaptureMode::RawTcp
        } else if args.http_only {
            TransparentCaptureMode::HttpOnly
        } else {
            TransparentCaptureMode::Auto
        };

        Ok(Self {
            listen_transparent,
            ca_dir: args.ca_dir,
            flows_jsonl: args.flows_jsonl,
            ignore_hosts: parse_ignore_hosts_csv(args.ignore_hosts.as_deref().unwrap_or("")),
            upstream_client_certs: parse_upstream_client_cert_specs(&args.upstream_client_certs)?,
            tls_fail_threshold: args.tls_fail_threshold,
            dns_listen,
            upstream_insecure: args.upstream_insecure,
            capture_mode,
        })
    }
}

/// Parse `HOST=CERT_PEM:KEY_PEM` specs into per-host upstream mTLS client identities.
/// Colons are intentionally only treated as the cert/key separator (paths may contain `/`, `.`, `-`).
pub fn parse_upstream_client_cert_specs(specs: &[String]) -> Result<Vec<UpstreamClientCertConfig>> {
    let mut out: Vec<UpstreamClientCertConfig> = Vec::new();
    for raw in specs {
        let spec = raw.trim();
        if spec.is_empty() {
            continue;
        }
        let (host, rest) = spec
            .split_once('=')
            .with_context(|| format!("invalid --upstream-client-cert '{spec}' (expected HOST=CERT:KEY)"))?;
        let host = host.trim();
        if host.is_empty() {
            anyhow::bail!("invalid --upstream-client-cert '{spec}': empty host pattern");
        }
        let (cert_file, key_file) = rest
            .split_once(':')
            .with_context(|| format!("invalid --upstream-client-cert '{spec}' (expected HOST=CERT:KEY)"))?;
        let cert_file = cert_file.trim();
        let key_file = key_file.trim();
        if cert_file.is_empty() || key_file.is_empty() {
            anyhow::bail!("invalid --upstream-client-cert '{spec}': cert and key paths are required");
        }
        if let Some(existing) = out.iter_mut().find(|e| e.host.eq_ignore_ascii_case(host)) {
            existing.cert_file = cert_file.to_string();
            existing.key_file = key_file.to_string();
        } else {
            out.push(UpstreamClientCertConfig {
                host: host.to_string(),
                cert_file: cert_file.to_string(),
                key_file: key_file.to_string(),
            });
        }
    }
    Ok(out)
}

pub fn parse_ignore_hosts_csv(csv: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn default_dns_fallback() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53))
}

/// Parse upstream nameservers from `/etc/resolv.conf` text, filtering out
/// `127.0.0.0/8`, `::1`, `0.0.0.0`, and `::` self-loops, falling back to `1.1.1.1:53`.
pub fn parse_resolv_conf_str(content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in content.lines() {
        let no_comment = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if no_comment.is_empty() {
            continue;
        }
        let mut parts = no_comment.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("nameserver") {
            continue;
        }
        let Some(addr_tok) = parts.next() else {
            continue;
        };
        let ip_str = addr_tok.split('%').next().unwrap_or(addr_tok);
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        if seen.insert(ip) {
            out.push(SocketAddr::new(ip, 53));
        }
    }
    if out.is_empty() {
        out.push(default_dns_fallback());
    }
    out
}

pub fn load_upstream_nameservers(path: &Path) -> Vec<SocketAddr> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_resolv_conf_str(&raw),
        Err(_) => vec![default_dns_fallback()],
    }
}

/// Bounds-checked, panic-free RFC 1035 DNS question QNAME parser.
pub fn parse_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0u8;
    let mut total_len = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() || jumps >= 8 {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr < 12 || ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        pos = pos.checked_add(1)?;
        let end = pos.checked_add(label_len)?;
        if end > pkt.len() {
            return None;
        }
        total_len = total_len.saturating_add(label_len + 1);
        if total_len > 255 {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..end]).into_owned());
        pos = end;
    }

    if labels.is_empty() {
        Some(".".to_string())
    } else {
        Some(labels.join("."))
    }
}

fn record_dns_flow(
    collector: &FlowCollector,
    qname: Option<String>,
    upstream: SocketAddr,
    client_port: u16,
    bytes_up: usize,
    bytes_down: usize,
) {
    let dest_ip = upstream.ip().to_string();
    let host = qname
        .filter(|q| !q.is_empty())
        .unwrap_or_else(|| dest_ip.clone());
    let timestamp = now_rfc3339();
    collector.record(FlowRecord {
        id: format!("fl-{}", &Uuid::new_v4().simple().to_string()[..12]),
        timestamp,
        ts_epoch: unix_epoch_secs_f64(),
        proto: "DNS".to_string(),
        method: "DNS".to_string(),
        scheme: "dns".to_string(),
        host: host.clone(),
        sni: String::new(),
        path: String::new(),
        dst_ip: dest_ip,
        dst_port: 53,
        src_port: client_port,
        process: "router".to_string(),
        pid: 0,
        uid: None,
        container: None,
        status_code: 0,
        duration_ms: 0,
        req_bytes: bytes_up,
        resp_bytes: bytes_down,
        verdict: "ALLOWED".to_string(),
        rule_name: "dns_forwarder".to_string(),
        reason: "Router DNS forwarder".to_string(),
        req_headers: Vec::new(),
        resp_headers: Vec::new(),
        req_body_preview: String::new(),
        resp_body_preview: String::new(),
        req_body_b64: None,
        resp_body_b64: None,
        dlp_alerts: Vec::new(),
        rewrites: Vec::new(),
        matched_fingerprints: Vec::new(),
        dissection: None,
        pinned: false,
        passthrough: false,
        vault_taint: None,
    });
}

async fn forward_dns_udp_packet(
    pkt: &[u8],
    upstreams: &[SocketAddr],
) -> Option<(Vec<u8>, SocketAddr)> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = [pkt[0], pkt[1]];
    for &upstream in upstreams {
        let bind_addr = if upstream.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if up_sock.connect(upstream).await.is_err() {
            continue;
        }
        if up_sock.send(pkt).await.is_err() {
            continue;
        }
        let mut resp_buf = vec![0u8; 4096];
        match tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, up_sock.recv(&mut resp_buf)).await {
            Ok(Ok(n)) if n >= 2 && resp_buf[0] == tx_id[0] && resp_buf[1] == tx_id[1] => {
                resp_buf.truncate(n);
                return Some((resp_buf, upstream));
            }
            _ => continue,
        }
    }
    None
}

async fn forward_dns_tcp_packet(
    pkt: &[u8],
    upstreams: &[SocketAddr],
) -> Option<(Vec<u8>, SocketAddr)> {
    if pkt.len() < 12 || pkt.len() > u16::MAX as usize {
        return None;
    }
    let len_bytes = (pkt.len() as u16).to_be_bytes();
    for &upstream in upstreams {
        let Ok(Ok(mut stream)) =
            tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, TcpStream::connect(upstream)).await
        else {
            continue;
        };
        if stream.write_all(&len_bytes).await.is_err() || stream.write_all(pkt).await.is_err() {
            continue;
        }
        let mut resp_len_buf = [0u8; 2];
        let Ok(Ok(_)) = tokio::time::timeout(
            DNS_UPSTREAM_TIMEOUT,
            stream.read_exact(&mut resp_len_buf),
        )
        .await
        else {
            continue;
        };
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len < 2 {
            continue;
        }
        let mut resp_buf = vec![0u8; resp_len];
        let Ok(Ok(_)) =
            tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, stream.read_exact(&mut resp_buf)).await
        else {
            continue;
        };
        return Some((resp_buf, upstream));
    }
    None
}

async fn handle_dns_tcp_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    upstreams: Arc<Vec<SocketAddr>>,
    collector: Arc<FlowCollector>,
) {
    loop {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(DNS_TCP_CLIENT_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 {
            break;
        }
        let mut pkt = vec![0u8; msg_len];
        match tokio::time::timeout(DNS_TCP_CLIENT_TIMEOUT, stream.read_exact(&mut pkt)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let qname = parse_dns_qname(&pkt);
        let fallback_upstream = upstreams
            .first()
            .copied()
            .unwrap_or_else(default_dns_fallback);
        match forward_dns_tcp_packet(&pkt, &upstreams).await {
            Some((resp, used_upstream)) => {
                let resp_len = resp.len();
                if let Ok(resp_len_u16) = u16::try_from(resp_len) {
                    let _ = stream.write_all(&resp_len_u16.to_be_bytes()).await;
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.flush().await;
                }
                record_dns_flow(&collector, qname, used_upstream, peer.port(), pkt.len(), resp_len);
            }
            None => {
                record_dns_flow(&collector, qname, fallback_upstream, peer.port(), pkt.len(), 0);
                break;
            }
        }
    }
}

pub async fn spawn_dns_forwarder(
    listen_addr: SocketAddr,
    upstreams: Vec<SocketAddr>,
    collector: Arc<FlowCollector>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let udp_sock = Arc::new(
        UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("bind DNS UDP listener on {listen_addr}"))?,
    );
    let tcp_listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind DNS TCP listener on {listen_addr}"))?;
    let upstreams = Arc::new(if upstreams.is_empty() {
        vec![default_dns_fallback()]
    } else {
        upstreams
    });

    // UDP DNS forwarder loop
    let udp_sock_loop = udp_sock.clone();
    let upstreams_udp = upstreams.clone();
    let collector_udp = collector.clone();
    let mut shutdown_udp = shutdown_rx.clone();
    let dns_sem = Arc::new(tokio::sync::Semaphore::new(256));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown_udp.changed() => {
                    if *shutdown_udp.borrow() {
                        break;
                    }
                }
                res = udp_sock_loop.recv_from(&mut buf) => {
                    match res {
                        Ok((len, peer)) => {
                            let Ok(permit) = dns_sem.clone().try_acquire_owned() else {
                                continue;
                            };
                            let pkt = buf[..len].to_vec();
                            let sock = udp_sock_loop.clone();
                            let ups = upstreams_udp.clone();
                            let col = collector_udp.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let qname = parse_dns_qname(&pkt);
                                let fallback_upstream = ups
                                    .first()
                                    .copied()
                                    .unwrap_or_else(default_dns_fallback);
                                if let Some((resp, used_upstream)) = forward_dns_udp_packet(&pkt, &ups).await {
                                    let _ = sock.send_to(&resp, peer).await;
                                    record_dns_flow(&col, qname, used_upstream, peer.port(), pkt.len(), resp.len());
                                } else if pkt.len() >= 12 {
                                    record_dns_flow(&col, qname, fallback_upstream, peer.port(), pkt.len(), 0);
                                }
                            });
                        }
                        Err(e) => {
                            debug!("DNS UDP recv error: {e}");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }
    });

    // TCP DNS forwarder loop
    let mut shutdown_tcp = shutdown_rx;
    let tcp_dns_sem = Arc::new(tokio::sync::Semaphore::new(128));
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_tcp.changed() => {
                    if *shutdown_tcp.borrow() {
                        break;
                    }
                }
                res = tcp_listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let Ok(permit) = tcp_dns_sem.clone().try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let ups = upstreams.clone();
                            let col = collector.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_dns_tcp_client(stream, peer, ups, col).await;
                            });
                        }
                        Err(e) => {
                            debug!("DNS TCP accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(())
}

/// Entry point for headless container router mode.
/// Skips all host desktop/daemon initialization (no XDG, Polkit, nftables, NetworkManager, or Web UI).
pub async fn run_router(args: RouterArgs) -> Result<()> {
    let rcfg = RouterConfig::from_args(args)?;
    let brand = Brand::default();
    let ca = CaAuthority::load_or_generate_in_dir(&rcfg.ca_dir, &brand)?;
    let flows_writer = FlowsJsonlWriter::new(rcfg.flows_jsonl.clone());
    let collector = FlowCollector::new_router(flows_writer.clone(), 256);

    let cfg = AppConfig {
        brand,
        ignore_hosts: rcfg.ignore_hosts.clone(),
        upstream_client_certs: rcfg.upstream_client_certs.clone(),
        upstream_insecure: rcfg.upstream_insecure,
        auto_passthrough_on_tls_error: rcfg.tls_fail_threshold > 0,
        tls_fail_threshold: rcfg.tls_fail_threshold,
        logging_mode: LoggingMode::Memory,
        socket_mark: 0,
        ..Default::default()
    };

    let pol = EgressPolicy {
        enabled: false,
        ..Default::default()
    };

    let proxy_ctx = Arc::new(ProxyContext {
        config: Arc::new(RwLock::new(cfg)),
        policy: Arc::new(RwLock::new(pol)),
        rewrites: Arc::new(RwLock::new(Vec::new())),
        custom_rules: Arc::new(RwLock::new(Vec::new())),
        collector: collector.clone(),
        ca,
        proc_map: Arc::new(ProcessMapper::new(5)),
        tls_client_h1: ProxyContext::build_tls_connector_h1_insecure(rcfg.upstream_insecure),
        tls_client_h2: ProxyContext::build_tls_connector_h2_insecure(rcfg.upstream_insecure),
        tls_client_raw: ProxyContext::build_tls_connector_raw_insecure(rcfg.upstream_insecure),
        session_passthrough: Arc::new(DashSet::new()),
        tls_fail_counts: Arc::new(DashMap::new()),
        tls_fail_threshold: rcfg.tls_fail_threshold,
        capture_mode: rcfg.capture_mode,
        skip_proc_lookup: true,
        strict_ports: true,
        pools: Arc::new(crate::proxy::ProxyPools::default()),
    });

    let transparent_listener = TcpListener::bind(rcfg.listen_transparent)
        .await
        .with_context(|| {
            format!(
                "bind transparent listener on {}",
                rcfg.listen_transparent
            )
        })?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if let Some(dns_addr) = rcfg.dns_listen {
        let upstreams = load_upstream_nameservers(Path::new("/etc/resolv.conf"));
        spawn_dns_forwarder(dns_addr, upstreams.clone(), collector, shutdown_rx.clone()).await?;
        info!(
            "Router DNS forwarder listening on {} (upstreams={:?})",
            dns_addr, upstreams
        );
    }

    tokio::spawn(serve_transparent_listener(
        transparent_listener,
        proxy_ctx,
        shutdown_rx,
    ));

    info!(
        "glasstap router listening on {} (ca_dir={}, flows_jsonl={}, mode={:?}, tls_fail_threshold={}, upstream_insecure={})",
        rcfg.listen_transparent,
        rcfg.ca_dir.display(),
        flows_writer.path().display(),
        rcfg.capture_mode,
        rcfg.tls_fail_threshold,
        rcfg.upstream_insecure
    );

    crate::shutdown_signal().await;
    info!("Router received shutdown signal; exiting cleanly.");
    let _ = shutdown_tx.send(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}
