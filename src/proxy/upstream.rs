use crate::config::AppConfig;
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rustls::ClientConfig;
use rustls::pki_types::CertificateDer;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Process-wide snapshot of Glassgate's own MITM CA DER bytes (if initialized),
/// used to guarantee upstream TLS connections NEVER trust our own local CA even
/// if `SSL_CERT_FILE` or the OS store contains it.
static OWN_CA_DERS: OnceLock<RwLock<Vec<Vec<u8>>>> = OnceLock::new();

#[derive(Debug, Clone, Default)]
pub struct UpstreamTransportSettings {
    pub insecure: bool,
    pub ca_file: Option<String>,
    pub proxy: Option<String>,
    pub no_proxy: Vec<String>,
    pub self_proxy_ports: Vec<(String, u16)>,
}

static GLOBAL_TRANSPORT: OnceLock<RwLock<UpstreamTransportSettings>> = OnceLock::new();

pub fn register_own_ca_der(der: &[u8]) {
    if der.is_empty() {
        return;
    }
    let lock = OWN_CA_DERS.get_or_init(|| RwLock::new(Vec::new()));
    let mut g = lock.write().unwrap_or_else(|e| e.into_inner());
    if !g.iter().any(|existing| existing.as_slice() == der) {
        g.push(der.to_vec());
    }
}

pub fn is_own_ca_der(der: &[u8]) -> bool {
    let Some(lock) = OWN_CA_DERS.get() else {
        return false;
    };
    lock.read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|existing| existing.as_slice() == der)
}

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn clear_own_ca_ders_for_test() {
    if let Some(lock) = OWN_CA_DERS.get() {
        lock.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

pub fn set_global_transport_settings(settings: UpstreamTransportSettings) {
    let lock = GLOBAL_TRANSPORT.get_or_init(|| RwLock::new(UpstreamTransportSettings::default()));
    *lock.write().unwrap_or_else(|e| e.into_inner()) = settings;
}

pub fn global_transport_settings() -> UpstreamTransportSettings {
    GLOBAL_TRANSPORT
        .get_or_init(|| RwLock::new(UpstreamTransportSettings::default()))
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

pub fn transport_settings_from_config(cfg: &AppConfig) -> UpstreamTransportSettings {
    let mut self_ports = Vec::new();
    for p in [cfg.http_proxy_port, cfg.socks5_port, cfg.transparent_port] {
        if p > 0 {
            self_ports.push((cfg.proxy_bind.clone(), p));
        }
    }
    if cfg.ui_port > 0 {
        self_ports.push((cfg.ui_bind.clone(), cfg.ui_port));
    }
    UpstreamTransportSettings {
        insecure: cfg.upstream_insecure,
        ca_file: cfg.upstream_ca_file.clone(),
        proxy: cfg.upstream_proxy.clone(),
        no_proxy: cfg.no_proxy.clone(),
        self_proxy_ports: self_ports,
    }
}

/// Build an upstream `RootCertStore` combining:
/// 1. Bundled Mozilla WebPKI roots (`webpki_roots`)
/// 2. OS native certificate stores (`rustls-native-certs`: macOS Keychain via Security.framework,
///    Windows cert store, Linux OpenSSL system paths, `SSL_CERT_FILE`, `SSL_CERT_DIR`)
/// 3. Explicit CA bundle env vars (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`,
///    `NODE_EXTRA_CA_CERTS`, `SSL_CERT_DIR`)
/// 4. Optional `extra_ca_file` from `config.yaml` (`upstream_ca_file`)
///
/// Always excludes Glassgate's own MITM CA by DER bytes (never by fragile filename matching).
pub fn build_upstream_root_store(
    extra_ca_file: Option<&Path>,
    exclude_ca_der: Option<&[u8]>,
) -> Arc<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let should_skip = |der: &[u8]| -> bool {
        if let Some(ex) = exclude_ca_der
            && der == ex
        {
            return true;
        }
        is_own_ca_der(der)
    };

    // 1. WebPKI roots baseline
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // 2. Native OS trust store (macOS Keychain, Windows store, Linux distro stores)
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        if !should_skip(cert.as_ref()) {
            let _ = roots.add(cert);
        }
    }

    // 3. Explicit CA env vars & directories
    let mut candidate_files: Vec<PathBuf> = Vec::new();
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    for var in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                candidate_files.push(PathBuf::from(trimmed));
            }
        }
    }
    if let Ok(val) = std::env::var("SSL_CERT_DIR") {
        for part in std::env::split_paths(&val) {
            if !part.as_os_str().is_empty() {
                candidate_dirs.push(part);
            }
        }
    }
    for sys_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/ca-bundle.pem",
        "/opt/homebrew/etc/openssl@3/cert.pem",
        "/usr/local/etc/openssl@3/cert.pem",
    ] {
        candidate_files.push(PathBuf::from(sys_path));
    }
    if let Some(extra) = extra_ca_file {
        candidate_files.push(extra.to_path_buf());
    }

    let mut seen = HashSet::new();
    for path in candidate_files {
        if !seen.insert(path.clone()) {
            continue;
        }
        add_pem_file_to_store(&mut roots, &path, &should_skip);
    }
    for dir in candidate_dirs {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && seen.insert(p.clone()) {
                    add_pem_file_to_store(&mut roots, &p, &should_skip);
                }
            }
        }
    }

    Arc::new(roots)
}

fn add_pem_file_to_store(
    roots: &mut rustls::RootCertStore,
    path: &Path,
    should_skip: &impl Fn(&[u8]) -> bool,
) {
    let Ok(pem) = std::fs::read_to_string(path) else {
        return;
    };
    for (label, der) in super::parse_pem_blocks(&pem) {
        if label.contains("CERTIFICATE") && !should_skip(&der) {
            let _ = roots.add(CertificateDer::from(der));
        }
    }
}

pub fn build_upstream_tls_connector(
    alpn: Vec<Vec<u8>>,
    upstream_insecure: bool,
    extra_ca_file: Option<&Path>,
    exclude_ca_der: Option<&[u8]>,
) -> TlsConnector {
    let provider = super::shared_crypto_provider();
    let mut cfg = if upstream_insecure {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(super::InsecureServerCertVerifier::new()))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_root_certificates(build_upstream_root_store(extra_ca_file, exclude_ca_der))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstreamProxy {
    pub host: String,
    pub port: u16,
    pub auth_header: Option<String>,
    pub raw_redacted: String,
}

pub fn parse_http_proxy_url(raw: &str) -> Result<ParsedUpstreamProxy> {
    let trimmed = raw.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        anyhow::bail!("HTTPS upstream proxy URLs are not yet supported; use http://host:port");
    } else if trimmed.contains("://") {
        anyhow::bail!("unsupported upstream proxy scheme in URL (expected http://host:port)");
    } else {
        trimmed
    };
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    let (auth_part, host_port) = match authority.rsplit_once('@') {
        Some((creds, hp)) => (Some(creds), hp),
        None => (None, authority),
    };
    let (host, port) = super::split_host_port(host_port, 8080);
    if host.trim().is_empty() || port == 0 {
        anyhow::bail!("invalid upstream proxy address");
    }
    let auth_header = auth_part
        .filter(|c| !c.is_empty())
        .map(|c| format!("Basic {}", B64.encode(c.as_bytes())));
    Ok(ParsedUpstreamProxy {
        raw_redacted: format!("http://{host}:{port}"),
        host,
        port,
        auth_header,
    })
}

pub fn host_matches_no_proxy(host: &str, port: u16, no_proxy_list: &[String]) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    for raw in no_proxy_list {
        for entry in raw.split(',') {
            let pat = entry.trim().to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            if pat == "*" {
                return true;
            }
            let (pat_host, pat_port) = match pat.rsplit_once(':') {
                Some((ph, pp)) if pp.parse::<u16>().is_ok() => (ph, pp.parse::<u16>().ok()),
                _ => (pat.as_str(), None),
            };
            if let Some(pp) = pat_port
                && pp != port
            {
                continue;
            }
            let clean_pat = pat_host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_start_matches("*.")
                .trim_start_matches('.');
            if clean_pat.is_empty() {
                continue;
            }
            if h == clean_pat || h.ends_with(&format!(".{clean_pat}")) {
                return true;
            }
        }
    }
    false
}

/// Resolve an upstream HTTP CONNECT proxy for `(target_host, target_port)`.
/// Checks `cfg_proxy` first, then host env `HTTPS_PROXY`/`https_proxy`/`HTTP_PROXY`/`http_proxy`.
/// Returns `None` if bypassed by `NO_PROXY`/`cfg_no_proxy` OR if the proxy URL points back
/// to Glassgate's own listeners (preventing self-proxy loops after `eval "$(ggate env)"`).
pub fn resolve_upstream_proxy(
    target_host: &str,
    target_port: u16,
    settings: &UpstreamTransportSettings,
) -> Option<ParsedUpstreamProxy> {
    let mut no_proxy = settings.no_proxy.clone();
    for var in ["NO_PROXY", "no_proxy"] {
        if let Ok(v) = std::env::var(var)
            && !v.trim().is_empty()
        {
            no_proxy.push(v);
        }
    }
    if host_matches_no_proxy(target_host, target_port, &no_proxy) {
        return None;
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Some(ref cp) = settings.proxy
        && !cp.trim().is_empty()
    {
        candidates.push(cp.trim().to_string());
    }
    for var in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            candidates.push(val.trim().to_string());
        }
    }

    for cand in candidates {
        let Ok(parsed) = parse_http_proxy_url(&cand) else {
            continue;
        };
        if is_self_listener(&parsed.host, parsed.port, &settings.self_proxy_ports) {
            continue;
        }
        return Some(parsed);
    }
    None
}

fn is_self_listener(host: &str, port: u16, self_ports: &[(String, u16)]) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let is_local = clean == "localhost"
        || clean.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            let norm = super::normalize_ip_addr(ip);
            norm.is_loopback() || norm.is_unspecified()
        });
    self_ports.iter().any(|(bind, p)| {
        *p == port && (is_local || (!bind.is_empty() && clean == bind.to_ascii_lowercase()))
    })
}

pub async fn connect_via_http_proxy(
    proxy: &ParsedUpstreamProxy,
    target_host: &str,
    target_port: u16,
    mark: u32,
) -> Result<TcpStream> {
    let self_ports = global_transport_settings().self_proxy_ports;
    let addrs = tokio::net::lookup_host((proxy.host.as_str(), proxy.port))
        .await
        .with_context(|| format!("resolve upstream proxy {}", proxy.raw_redacted))?;
    let mut last_err: Option<anyhow::Error> = None;
    let mut tcp_opt = None;
    for addr in addrs {
        if let Some(reason) =
            super::check_resolved_addr_forbidden_with_ports(&proxy.host, addr, &self_ports)
        {
            last_err = Some(anyhow::anyhow!(reason));
            continue;
        }
        match super::connect_upstream_addr_marked(addr, mark).await {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e.into()),
        }
    }
    let mut tcp = tcp_opt.ok_or_else(|| {
        last_err.unwrap_or_else(|| anyhow::anyhow!("connect upstream proxy {}", proxy.raw_redacted))
    })?;

    let target_authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(ref auth) = proxy.auth_header {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())
        .await
        .with_context(|| format!("write CONNECT to upstream proxy {}", proxy.raw_redacted))?;

    let mut resp = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while resp.len() < 16 * 1024 {
        let n = tcp
            .read(&mut byte)
            .await
            .with_context(|| format!("read CONNECT response from {}", proxy.raw_redacted))?;
        if n == 0 {
            anyhow::bail!("upstream proxy {} closed connection during CONNECT", proxy.raw_redacted);
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&resp);
    let status_line = text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        anyhow::bail!(
            "upstream proxy {} rejected CONNECT {target_authority}: {status_line}",
            proxy.raw_redacted
        );
    }
    Ok(tcp)
}
