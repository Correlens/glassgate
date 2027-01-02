pub(crate) mod listeners;
pub mod pool;
pub mod ca;
pub mod upstream;

use crate::collector::{FlowCollector, FlowRecord, scan_dlp};
use crate::config::AppConfig;
use crate::dissectors::{CustomRule, DissectionInput, DissectorMeta, dissect_flow_with_catalog};
use crate::host::instance::{PortReassignment, bind_listener_with_fallback};
use crate::policy::{EgressPolicy, evaluate_policy, matches_domain};
use crate::proc_map::{ProcessInfo, ProcessMapper};
use crate::proxy::ca::CaAuthority;
use crate::rewrite::{
    RewriteHit, RewriteRule, apply_rule_to_bytes, make_hit, rule_matches_scope,
    try_rewrite_connect_rpc,
};
use crate::time_util::{now_rfc3339, now_rfc3339_and_epoch};
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use futures_util::FutureExt;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rustls::ClientConfig;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName,
};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashSet;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::net::SocketAddrV4;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, watch};

type MtlsCacheKey = (String, String, Vec<Vec<u8>>, bool);
type MtlsCacheVal = (u128, u64, u128, u64, TlsConnector);

#[derive(Clone, Default)]
pub(crate) struct UpstreamIpCertInfo {
    pub sans: Vec<String>,
    pub has_target_ip: bool,
    pub fallback_verify_dns: Option<String>,
}

#[derive(Default)]
pub struct ProxyPools {
    h2: DashMap<H2PoolKey, H2PoolEntry>,
    h1: DashMap<H1PoolKey, H1PoolEntryList>,
    mtls: DashMap<MtlsCacheKey, MtlsCacheVal>,
    dissectors: RwLock<Vec<DissectorMeta>>,
    pub(crate) upstream_ip_sans: DashMap<(std::net::IpAddr, u16), Arc<UpstreamIpCertInfo>>,
}

impl ProxyPools {
    pub fn clear_connections(&self) {
        self.h2.clear();
        self.h1.clear();
        self.mtls.clear();
        self.upstream_ip_sans.clear();
    }
}

fn file_mtime_size(path: &Path) -> Option<(u128, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((mtime_ns, meta.len()))
}

static DISSECTOR_CATALOG_CACHE: OnceLock<RwLock<Vec<DissectorMeta>>> = OnceLock::new();

pub fn reload_dissector_catalog(catalog: Vec<DissectorMeta>) {
    let lock = DISSECTOR_CATALOG_CACHE.get_or_init(|| RwLock::new(Vec::new()));
    *lock.write().unwrap_or_else(|e| e.into_inner()) = catalog;
}

pub fn dissect_with_active_catalog(inp: &DissectionInput<'_>, custom_rules: &[CustomRule]) -> serde_json::Value {
    if let Some(lock) = DISSECTOR_CATALOG_CACHE.get() {
        let cat = lock.read().unwrap_or_else(|e| e.into_inner());
        dissect_flow_with_catalog(inp, custom_rules, &cat)
    } else {
        dissect_flow_with_catalog(inp, custom_rules, &[])
    }
}

/// Shared `ring`-backed `rustls::crypto::CryptoProvider` singleton.
pub fn shared_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            Arc::new(p)
        })
        .clone()
}

#[allow(dead_code)]
pub(crate) fn shared_webpki_roots() -> Arc<rustls::RootCertStore> {
    upstream::build_upstream_root_store(None, None)
}

/// Parse every PEM block into `(label, DER bytes)`.
fn parse_pem_blocks(pem: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("-----BEGIN ") {
            if let Some(l) = rest.strip_suffix("-----") {
                label = Some(l.to_string());
                body.clear();
            }
        } else if let Some(rest) = t.strip_prefix("-----END ") {
            if let Some(l) = rest.strip_suffix("-----") {
                if label.as_deref() == Some(l) {
                    let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                    if let Ok(der) = B64.decode(cleaned.as_bytes()) {
                        out.push((l.to_string(), der));
                    }
                }
                label = None;
                body.clear();
            }
        } else if label.is_some() {
            body.push_str(t);
        }
    }
    out
}

fn load_client_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("read upstream client certificate {}", path.display()))?;
    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(&pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE" || label == "X509 CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        anyhow::bail!(
            "upstream client certificate {} contains no CERTIFICATE PEM blocks",
            path.display()
        );
    }
    Ok(certs)
}

fn load_client_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("read upstream client key {}", path.display()))?;
    for (label, der) in parse_pem_blocks(&pem) {
        match label.as_str() {
            "PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
            }
            "RSA PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
            }
            "EC PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
            }
            _ => {}
        }
    }
    anyhow::bail!(
        "upstream client key {} contains no supported PRIVATE KEY PEM block",
        path.display()
    )
}

/// Maximum HTTP/2 header list size (256 KiB) for both downstream clients and
/// upstream servers. Rust's `h2` crate defaults to 16 KiB, which rejects real-world
/// responses with large CSP headers (e.g. `gemini.google.com` sends ~26.5 KiB of
/// country-TLD directives on US exits) or large browser Cookie headers.
const H2_MAX_HEADER_LIST_SIZE: u32 = 256 * 1024;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// Hard upper bound for in-memory request/response buffering (prevents OOM on huge uploads/downloads).
pub const MAX_BUFFERED_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Timeout waiting for client-speaks-first bytes before treating a connection as server-speaks-first (SSH/SMTP/DB).
const PROTOCOL_PEEK_TIMEOUT: Duration = Duration::from_millis(300);

/// Unified hyper response body supporting:
/// - Buffered bytes + optional HTTP/2 trailers (preserves native gRPC `grpc-status` trailers)
/// - Live real-time streaming chunks + trailers (SSE / LLM token streams / streaming gRPC / large files)
pub enum ProxyBody {
    Buffered {
        data: Option<Bytes>,
        trailers: Option<HeaderMap>,
    },
    Stream(mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>),
}

impl ProxyBody {
    pub fn empty() -> Self {
        Self::Buffered {
            data: None,
            trailers: None,
        }
    }

    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let b = bytes.into();
        Self::Buffered {
            data: if b.is_empty() { None } else { Some(b) },
            trailers: None,
        }
    }

    pub fn with_trailers(bytes: Bytes, trailers: Option<HeaderMap>) -> Self {
        let t = trailers.filter(|h| !h.is_empty());
        Self::Buffered {
            data: if bytes.is_empty() { None } else { Some(bytes) },
            trailers: t,
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            ProxyBody::Buffered { data, trailers } => {
                if let Some(b) = data.take() {
                    return Poll::Ready(Some(Ok(Frame::data(b))));
                }
                if let Some(t) = trailers.take() {
                    return Poll::Ready(Some(Ok(Frame::trailers(t))));
                }
                Poll::Ready(None)
            }
            ProxyBody::Stream(rx) => rx.poll_recv(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ProxyBody::Buffered { data, trailers } => data.is_none() && trailers.is_none(),
            ProxyBody::Stream(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            ProxyBody::Buffered { data, trailers } if trailers.is_none() => {
                let len = data.as_ref().map(|b| b.len() as u64).unwrap_or(0);
                SizeHint::with_exact(len)
            }
            _ => SizeHint::default(),
        }
    }
}

/// Stream wrapper that replays already-read prefix bytes before delegating to the inner stream.
/// Allows lossless protocol sniffing on decrypted TLS streams or raw TCP sockets.
struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Spawns a connection/worker task with panic isolation so malformed traffic can NEVER crash the daemon.
fn spawn_isolated<F>(label: &'static str, fut: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(payload) = AssertUnwindSafe(fut).catch_unwind().await {
            let msg = panic_payload_message(&*payload);
            error!("isolated panic in proxy task [{label}] (daemon unaffected): {msg}");
        }
    });
}

/// Detect a TLS ClientHello record (`0x16 0x03 0x00..=0x04`).
pub fn looks_like_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04
}

/// Detect HTTP/1.x request methods or HTTP/2 connection preface (`PRI * HTTP/2.0`).
pub fn looks_like_http_or_h2(buf: &[u8]) -> bool {
    if buf.len() < 3 {
        return false;
    }
    const PREFIXES: &[&[u8]] = &[
        b"PRI * HTTP/2.0",
        b"PRI ",
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
        b"PROPFIND ",
        b"PROPPATCH ",
        b"MKCOL ",
        b"COPY ",
        b"MOVE ",
        b"LOCK ",
        b"UNLOCK ",
        b"REPORT ",
    ];
    PREFIXES.iter().any(|p| buf.starts_with(p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransparentCaptureMode {
    #[default]
    Auto,
    RawTcp,
    HttpOnly,
}

#[derive(Debug)]
struct InsecureServerCertVerifier {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl InsecureServerCertVerifier {
    fn new() -> Self {
        Self {
            supported: shared_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Read-only verifier used ONLY to peek an upstream server's leaf certificate DER
/// for direct-IP / no-SNI SAN mirroring. Never sends application data.
#[derive(Debug)]
struct CertPeekVerifier {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
    captured: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl CertPeekVerifier {
    fn new(captured: Arc<std::sync::Mutex<Option<Vec<u8>>>>) -> Self {
        Self {
            supported: shared_crypto_provider().signature_verification_algorithms,
            captured,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for CertPeekVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.captured.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported.supported_schemes()
    }
}

pub(crate) fn extract_cert_san_info(
    der: &[u8],
    target_ip: std::net::IpAddr,
) -> UpstreamIpCertInfo {
    use x509_parser::extensions::GeneralName;
    let Ok((_rem, cert)) = x509_parser::parse_x509_certificate(der) else {
        return UpstreamIpCertInfo::default();
    };
    let mut info = UpstreamIpCertInfo::default();
    let mut seen = HashSet::new();
    let mut first_concrete_dns: Option<String> = None;
    let mut first_wildcard_base: Option<String> = None;

    fn push_dns(
        raw: &str,
        info: &mut UpstreamIpCertInfo,
        seen: &mut HashSet<String>,
        first_concrete_dns: &mut Option<String>,
        first_wildcard_base: &mut Option<String>,
    ) {
        let d = raw.trim().to_ascii_lowercase();
        if d.is_empty() || d.len() > 253 {
            return;
        }
        if let Some(base) = d.strip_prefix("*.") {
            if !base.is_empty() && !base.contains('*') && first_wildcard_base.is_none() {
                *first_wildcard_base = Some(base.to_string());
            }
        } else if !d.contains('*')
            && d.parse::<std::net::IpAddr>().is_err()
            && first_concrete_dns.is_none()
        {
            *first_concrete_dns = Some(d.clone());
        }
        if info.sans.len() < 64 && seen.insert(d.clone()) {
            info.sans.push(d);
        }
    }

    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(d) => push_dns(
                    d,
                    &mut info,
                    &mut seen,
                    &mut first_concrete_dns,
                    &mut first_wildcard_base,
                ),
                GeneralName::IPAddress(bytes) => {
                    let parsed = match bytes.len() {
                        4 => Some(std::net::IpAddr::V4(Ipv4Addr::new(
                            bytes[0], bytes[1], bytes[2], bytes[3],
                        ))),
                        16 => {
                            let Ok(arr) = <[u8; 16]>::try_from(*bytes) else {
                                continue;
                            };
                            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(arr)))
                        }
                        _ => None,
                    };
                    if let Some(ip) = parsed {
                        if ip == target_ip {
                            info.has_target_ip = true;
                        }
                        let s = ip.to_string();
                        if info.sans.len() < 64 && seen.insert(s.clone()) {
                            info.sans.push(s);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for cn in cert.subject().iter_common_name() {
        if let Ok(raw) = cn.as_str() {
            let trimmed = raw.trim();
            if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                if ip == target_ip {
                    info.has_target_ip = true;
                }
                let s = ip.to_string();
                if info.sans.len() < 64 && seen.insert(s.clone()) {
                    info.sans.push(s);
                }
            } else if trimmed.contains('.')
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*'))
            {
                push_dns(
                    trimmed,
                    &mut info,
                    &mut seen,
                    &mut first_concrete_dns,
                    &mut first_wildcard_base,
                );
            }
        }
    }

    info.fallback_verify_dns =
        first_concrete_dns.or_else(|| first_wildcard_base.map(|base| format!("probe.{base}")));
    info
}

async fn peek_or_get_upstream_ip_cert_info(
    ctx: &Arc<ProxyContext>,
    target_ip: std::net::IpAddr,
    connect_override: Option<SocketAddr>,
    dst_port: u16,
    proc_name: &str,
) -> Arc<UpstreamIpCertInfo> {
    let cache_key = (target_ip, dst_port);
    if let Some(cached) = ctx.pools.upstream_ip_sans.get(&cache_key) {
        return cached.clone();
    }

    let dial_addr = connect_override.unwrap_or_else(|| SocketAddr::new(target_ip, dst_port));
    let ip_str = target_ip.to_string();
    let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mark = cfg_snap.socket_mark;
    if is_resolved_addr_forbidden(&cfg_snap, &ip_str, dial_addr).is_some() {
        return Arc::new(UpstreamIpCertInfo::default());
    }
    let allowed = {
        let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
        evaluate_policy(&pol, &ip_str, Some(proc_name), None, None).allowed
    };
    if !allowed {
        return Arc::new(UpstreamIpCertInfo::default());
    }

    let captured = Arc::new(std::sync::Mutex::new(None));
    let peek_result = async {
        let tcp = if let Some(addr) = connect_override {
            tokio::time::timeout(
                Duration::from_millis(1500),
                connect_upstream_addr_marked(addr, mark),
            )
            .await
            .ok()?
            .ok()?
        } else {
            tokio::time::timeout(
                Duration::from_millis(1500),
                connect_upstream_marked(&cfg_snap, &ip_str, dst_port, mark),
            )
            .await
            .ok()?
            .ok()?
        };
        let cfg = ClientConfig::builder_with_provider(shared_crypto_provider())
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CertPeekVerifier::new(captured.clone())))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let server_name = ServerName::IpAddress(target_ip.into());
        let tls = tokio::time::timeout(
            Duration::from_millis(1500),
            connector.connect(server_name, tcp),
        )
        .await
        .ok()?
        .ok()?;
        drop(tls);
        let der = captured.lock().ok()?.take()?;
        Some(extract_cert_san_info(&der, target_ip))
    }
    .await;

    let info = Arc::new(peek_result.unwrap_or_default());
    if ctx.pools.upstream_ip_sans.len() > 1024 {
        let drop_keys: Vec<(std::net::IpAddr, u16)> = ctx
            .pools
            .upstream_ip_sans
            .iter()
            .take(128)
            .map(|e| *e.key())
            .collect();
        for k in drop_keys {
            ctx.pools.upstream_ip_sans.remove(&k);
        }
    }
    ctx.pools.upstream_ip_sans.insert(cache_key, info.clone());
    info
}

pub struct ProxyContext {
    pub config: Arc<RwLock<AppConfig>>,
    pub policy: Arc<RwLock<EgressPolicy>>,
    pub rewrites: Arc<RwLock<Vec<RewriteRule>>>,
    pub custom_rules: Arc<RwLock<Vec<CustomRule>>>,
    pub collector: Arc<FlowCollector>,
    pub ca: Arc<CaAuthority>,
    pub proc_map: Arc<ProcessMapper>,
    /// Upstream TLS connector advertising `http/1.1` only (for WebSocket 101 upgrades & H1-only flows).
    pub tls_client_h1: TlsConnector,
    /// Upstream TLS connector advertising `h2` + `http/1.1` (for native gRPC & end-to-end HTTP/2).
    pub tls_client_h2: TlsConnector,
    /// Upstream TLS connector with no ALPN override (for non-HTTP TLS protocols like IMAPS/SMTPS/LDAPS/DB).
    pub tls_client_raw: TlsConnector,
    /// Session-scoped hosts auto-bypassed after TLS handshake failures (cert pinning / mTLS).
    pub session_passthrough: Arc<DashSet<String>>,
    /// Per-host TLS handshake failure counter for `--tls-fail-threshold` transition.
    pub tls_fail_counts: Arc<DashMap<String, u32>>,
    /// Number of TLS accept failures before caching host into `session_passthrough` (0 disables).
    pub tls_fail_threshold: u32,
    /// Transparent capture mode (`Auto`, `RawTcp`, `HttpOnly`).
    pub capture_mode: TransparentCaptureMode,
    /// Skip host `/proc` socket lookups (container router runs in its own net/pid namespace).
    pub skip_proc_lookup: bool,
    pub strict_ports: bool,
    /// Instance-owned upstream H1/H2 keep-alive pools, mTLS connector cache, and dissector catalog.
    pub pools: Arc<ProxyPools>,
}

impl ProxyContext {
    #[cfg(test)]
    pub fn new_for_test(
        config: Arc<RwLock<AppConfig>>,
        policy: Arc<RwLock<EgressPolicy>>,
        rewrites: Arc<RwLock<Vec<RewriteRule>>>,
        custom_rules: Arc<RwLock<Vec<CustomRule>>>,
        collector: Arc<FlowCollector>,
        ca: Arc<CaAuthority>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            policy,
            rewrites,
            custom_rules,
            collector,
            ca,
            proc_map: Arc::new(ProcessMapper::new(5)),
            tls_client_h1: Self::build_tls_connector_h1(),
            tls_client_h2: Self::build_tls_connector_h2(),
            tls_client_raw: Self::build_tls_connector_raw(),
            session_passthrough: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            tls_fail_threshold: 3,
            capture_mode: TransparentCaptureMode::Auto,
            skip_proc_lookup: true,
            strict_ports: false,
            pools: Arc::new(ProxyPools::default()),
        })
    }

    pub fn reload_dissector_catalog(&self, catalog: Vec<DissectorMeta>) {
        *self
            .pools
            .dissectors
            .write()
            .unwrap_or_else(|e| e.into_inner()) = catalog.clone();
        reload_dissector_catalog(catalog);
    }

    pub fn dissect_with_catalog(
        &self,
        inp: &DissectionInput<'_>,
        custom_rules: &[CustomRule],
    ) -> serde_json::Value {
        let cat = self
            .pools
            .dissectors
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if !cat.is_empty() {
            dissect_flow_with_catalog(inp, custom_rules, &cat)
        } else {
            drop(cat);
            dissect_with_active_catalog(inp, custom_rules)
        }
    }

    pub fn clear_pools(&self) {
        self.pools.clear_connections();
    }

    pub fn build_tls_connector_with_alpn_and_insecure(
        alpn: Vec<Vec<u8>>,
        upstream_insecure: bool,
    ) -> TlsConnector {
        upstream::build_upstream_tls_connector(alpn, upstream_insecure, None, None)
    }

    pub fn build_tls_connector_with_alpn_and_insecure_and_client_cert(
        alpn: Vec<Vec<u8>>,
        upstream_insecure: bool,
        cert_file: &Path,
        key_file: &Path,
    ) -> Result<TlsConnector> {
        let certs = load_client_cert_chain(cert_file)?;
        let key = load_client_private_key(key_file)?;
        let provider = shared_crypto_provider();
        let mut cfg = if upstream_insecure {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("TLS protocol versions")?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier::new()))
                .with_client_auth_cert(certs, key)
                .map_err(|e| anyhow::anyhow!("invalid upstream client certificate/key: {e}"))?
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("TLS protocol versions")?
                .with_root_certificates(upstream::build_upstream_root_store(None, None))
                .with_client_auth_cert(certs, key)
                .map_err(|e| anyhow::anyhow!("invalid upstream client certificate/key: {e}"))?
        };
        cfg.alpn_protocols = alpn;
        Ok(TlsConnector::from(Arc::new(cfg)))
    }

    /// Return the effective upstream TLS connector for a host, respecting runtime
    /// `upstream_insecure`, `upstream_ca_file`, and optional per-host mTLS identities.
    pub fn effective_upstream_tls_connector(
        &self,
        host: &str,
        alpn: Vec<Vec<u8>>,
        fallback: &TlsConnector,
    ) -> Result<TlsConnector> {
        if let Some(mtls) = self.upstream_tls_connector_for_host(host, alpn.clone())? {
            return Ok(mtls);
        }
        let (insecure, ca_file) = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            (cfg.upstream_insecure, cfg.upstream_ca_file.clone())
        };
        if insecure || ca_file.is_some() {
            return Ok(upstream::build_upstream_tls_connector(
                alpn,
                insecure,
                ca_file.as_deref().map(Path::new),
                None,
            ));
        }
        Ok(fallback.clone())
    }

    /// Return a cached client-auth TLS connector for `host` when a configured upstream mTLS
    /// identity matches and both PEM files exist. Automatically reloads if either file's
    /// `(mtime, size)` changes (e.g. post-enrolment rotation) without re-parsing PEM on every RPC.
    pub fn upstream_tls_connector_for_host(
        &self,
        host: &str,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Option<TlsConnector>> {
        let (insecure, entry) = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            let entry = cfg
                .upstream_client_certs
                .iter()
                .find(|e| matches_domain(host, &e.host))
                .cloned();
            (cfg.upstream_insecure, entry)
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        let cert_path = Path::new(&entry.cert_file);
        let key_path = Path::new(&entry.key_file);
        let (Some((cert_mt, cert_sz)), Some((key_mt, key_sz))) =
            (file_mtime_size(cert_path), file_mtime_size(key_path))
        else {
            debug!(
                host = %host,
                cert = %entry.cert_file,
                key = %entry.key_file,
                "upstream mTLS identity files not present yet; using standard TLS connector"
            );
            return Ok(None);
        };

        let cache = &self.pools.mtls;
        let cache_key: MtlsCacheKey = (
            entry.cert_file.clone(),
            entry.key_file.clone(),
            alpn.clone(),
            insecure,
        );
        if let Some(cached) = cache.get(&cache_key)
            && cached.0 == cert_mt
            && cached.1 == cert_sz
            && cached.2 == key_mt
            && cached.3 == key_sz
        {
            return Ok(Some(cached.4.clone()));
        }

        let built = Self::build_tls_connector_with_alpn_and_insecure_and_client_cert(
            alpn,
            insecure,
            cert_path,
            key_path,
        )
        .with_context(|| {
            format!(
                "build upstream mTLS connector for host '{host}' using {} and {}",
                entry.cert_file, entry.key_file
            )
        })?;
        if cache.len() > 128 {
            cache.clear();
        }
        cache.insert(cache_key, (cert_mt, cert_sz, key_mt, key_sz, built.clone()));
        Ok(Some(built))
    }

    /// Fingerprint of active upstream TLS identity / insecure setting for `host` so
    /// H1/H2 connection pools never reuse a pre-enrolment unauthenticated connection once
    /// client cert/key files appear on disk or `upstream_insecure` changes.
    pub fn upstream_tls_pool_tag(&self, host: &str) -> String {
        let (insecure, entry) = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            let entry = cfg
                .upstream_client_certs
                .iter()
                .find(|e| matches_domain(host, &e.host))
                .cloned();
            (cfg.upstream_insecure, entry)
        };
        let Some(entry) = entry else {
            return format!("std:{insecure}");
        };
        match (
            file_mtime_size(Path::new(&entry.cert_file)),
            file_mtime_size(Path::new(&entry.key_file)),
        ) {
            (Some((cm, cs)), Some((km, ks))) => {
                format!("mtls:{insecure}:{}:{cm}:{cs}:{km}:{ks}", entry.cert_file)
            }
            _ => format!("mtls-pending:{insecure}"),
        }
    }

    #[cfg(test)]
    pub fn build_tls_connector_with_alpn(alpn: Vec<Vec<u8>>) -> TlsConnector {
        Self::build_tls_connector_with_alpn_and_insecure(alpn, false)
    }

    #[cfg(test)]
    pub fn build_tls_connector_h1() -> TlsConnector {
        Self::build_tls_connector_with_alpn(vec![b"http/1.1".to_vec()])
    }

    #[cfg(test)]
    pub fn build_tls_connector_h2() -> TlsConnector {
        Self::build_tls_connector_with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
    }

    #[cfg(test)]
    pub fn build_tls_connector_raw() -> TlsConnector {
        Self::build_tls_connector_with_alpn(Vec::new())
    }

    pub fn build_tls_connector_h1_insecure(upstream_insecure: bool) -> TlsConnector {
        Self::build_tls_connector_with_alpn_and_insecure(
            vec![b"http/1.1".to_vec()],
            upstream_insecure,
        )
    }

    pub fn build_tls_connector_h2_insecure(upstream_insecure: bool) -> TlsConnector {
        Self::build_tls_connector_with_alpn_and_insecure(
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            upstream_insecure,
        )
    }

    pub fn build_tls_connector_raw_insecure(upstream_insecure: bool) -> TlsConnector {
        Self::build_tls_connector_with_alpn_and_insecure(Vec::new(), upstream_insecure)
    }

    pub fn is_host_l7_protected(&self, host: &str) -> bool {
        let clean = host.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        if let Ok(cfg) = self.config.read()
            && cfg
                .upstream_client_certs
                .iter()
                .any(|e| matches_domain(&clean, &e.host))
        {
            return true;
        }
        if let Ok(rewrites) = self.rewrites.read() {
            for r in rewrites.iter() {
                if r.enabled
                    && !r.host.is_empty()
                    && r.host != "*"
                    && r.host
                        .split(',')
                        .map(str::trim)
                        .filter(|h| !h.is_empty())
                        .any(|h| matches_domain(&clean, h))
                {
                    return true;
                }
            }
        }
        if let Ok(pol) = self.policy.read() {
            let has_global_paths = !pol.blocked_paths.is_empty() || !pol.sinkhole_paths.is_empty();
            if pol.sinkhole_domains.iter().any(|d| matches_domain(&clean, d))
                || pol.blocked_domains.iter().any(|d| matches_domain(&clean, d))
            {
                return true;
            }
            for svc in &pol.services {
                let has_l7_paths =
                    has_global_paths || !svc.blocked_paths.is_empty() || !svc.sinkhole_paths.is_empty();
                if has_l7_paths
                    && (svc.allowed_domains.iter().any(|d| matches_domain(&clean, d))
                        || svc.sinkhole_domains.iter().any(|d| matches_domain(&clean, d)))
                {
                    return true;
                }
            }
        }
        false
    }

    pub(crate) fn resolve_upstream_verify_host(&self, host: &str, port: u16) -> String {
        if let Ok(ip) = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            && let Some(info) = self.pools.upstream_ip_sans.get(&(ip, port))
            && !info.has_target_ip
            && let Some(ref dns_name) = info.fallback_verify_dns
        {
            return dns_name.clone();
        }
        host.to_string()
    }

    fn scoped_tls_key(host: &str, tls_profile: Option<u64>) -> String {
        let key = host.trim().to_ascii_lowercase();
        match tls_profile {
            Some(p) if !key.is_empty() => format!("{key}#tls:{p:016x}"),
            _ => key,
        }
    }

    #[cfg(test)]
    pub fn record_tls_failure(&self, host: &str, err_msg: &str) -> Option<u32> {
        self.record_tls_failure_scoped(host, None, err_msg)
    }

    pub fn record_tls_failure_scoped(
        &self,
        host: &str,
        tls_profile: Option<u64>,
        _err_msg: &str,
    ) -> Option<u32> {
        let host_lc = host.trim().to_ascii_lowercase();
        if host_lc.is_empty() || self.tls_fail_threshold == 0 {
            return None;
        }
        // Never auto-bypass MITM for hosts with explicit L7 rewrite/path rules
        if self.is_host_l7_protected(&host_lc) {
            return None;
        }
        let scoped_key = Self::scoped_tls_key(&host_lc, tls_profile);
        let mut entry = self.tls_fail_counts.entry(scoped_key.clone()).or_insert(0);
        *entry = entry.saturating_add(1);
        let count = *entry;
        if count >= self.tls_fail_threshold {
            let newly_inserted = self.session_passthrough.insert(scoped_key);
            if newly_inserted || count == self.tls_fail_threshold {
                Some(count)
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn is_session_passthrough(&self, host: &str) -> bool {
        let key = host.trim().to_ascii_lowercase();
        (!key.is_empty() && self.session_passthrough.contains(&key))
            || self.session_passthrough.contains(host)
    }

    pub fn is_session_passthrough_scoped(&self, host: &str, tls_profile: Option<u64>) -> bool {
        if self.is_session_passthrough(host) {
            return true;
        }
        if tls_profile.is_some() {
            let scoped_key = Self::scoped_tls_key(host, tls_profile);
            return !scoped_key.is_empty() && self.session_passthrough.contains(&scoped_key);
        }
        false
    }

    pub fn session_passthrough_list(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .session_passthrough
            .iter()
            .map(|e| {
                let s = e.as_str();
                s.split('#').next().unwrap_or(s).to_string()
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyStatus {
    pub running: bool,
    pub started_at: Option<String>,
    pub http_proxy: String,
    pub socks5_proxy: String,
    pub transparent_proxy: String,
    pub active_listeners: Vec<String>,
    pub port_reassignments: Vec<PortReassignment>,
    pub session_passthrough_hosts: Vec<String>,
    pub last_error: Option<String>,
}

struct RunningHandle {
    shutdown_tx: watch::Sender<bool>,
    started_at: String,
    active_listeners: Vec<String>,
    port_reassignments: Vec<PortReassignment>,
}

pub struct ProxySupervisor {
    ctx: Arc<ProxyContext>,
    handle: Mutex<Option<RunningHandle>>,
    last_error: RwLock<Option<String>>,
}

impl ProxySupervisor {
    pub fn new(ctx: Arc<ProxyContext>) -> Arc<Self> {
        Arc::new(Self {
            ctx,
            handle: Mutex::new(None),
            last_error: RwLock::new(None),
        })
    }

    pub fn clear_session_passthrough(&self) {
        self.ctx.session_passthrough.clear();
        self.ctx.tls_fail_counts.clear();
    }

    pub fn session_passthrough_hosts(&self) -> Vec<String> {
        self.ctx.session_passthrough_list()
    }

    pub async fn start(&self) -> Result<ProxyStatus> {
        let mut guard = self.handle.lock().await;
        if guard.is_some() {
            drop(guard);
            return Ok(self.status().await);
        }

        let mut cfg = self
            .ctx
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let strict = self.ctx.strict_ports;
        let (tx, rx) = watch::channel(false);
        let mut active = Vec::new();
        let mut reassignments = Vec::new();
        let mut avoid = HashSet::new();
        if cfg.ui_port > 0 {
            avoid.insert(cfg.ui_port);
        }

        // 1. Explicit HTTP/HTTPS Proxy
        match bind_listener_with_fallback(
            "http_proxy",
            &cfg.proxy_bind,
            cfg.http_proxy_port,
            strict,
            &avoid,
        )
        .await
        {
            Ok((listener, actual_port, reassigned)) => {
                avoid.insert(actual_port);
                cfg.http_proxy_port = actual_port;
                if let Some(ra) = reassigned {
                    warn!(
                        "HTTP proxy port {}:{} in use — auto-selected {}:{}",
                        ra.bind, ra.requested, ra.bind, ra.assigned
                    );
                    reassignments.push(ra);
                }
                active.push(format!("http://{}:{}", cfg.proxy_bind, actual_port));
                let ctx = self.ctx.clone();
                let mut rxc = rx.clone();
                tokio::spawn(async move {
                    let mut last_warn: Option<Instant> = None;
                    let mut suppressed: u64 = 0;
                    loop {
                        tokio::select! {
                            _ = rxc.changed() => break,
                            res = listener.accept() => {
                                match res {
                                    Ok((stream, peer)) => {
                                        let c = ctx.clone();
                                        spawn_isolated("http-proxy", async move {
                                            if let Err(e) = handle_http_proxy_conn(stream, peer, c).await {
                                                debug!("http proxy conn closed ({peer}): {e}");
                                            }
                                        });
                                    }
                                    Err(e) => {
                                        handle_accept_error("http", &e, &mut last_warn, &mut suppressed).await;
                                    }
                                }
                            }
                        }
                    }
                });
            }
            Err(e) => {
                let msg = format!("Failed to bind HTTP proxy: {e}");
                *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                anyhow::bail!(msg);
            }
        }

        // 2. SOCKS5 Proxy
        if cfg.socks5_port > 0 {
            match bind_listener_with_fallback(
                "socks5",
                &cfg.proxy_bind,
                cfg.socks5_port,
                strict,
                &avoid,
            )
            .await
            {
                Ok((listener, actual_port, reassigned)) => {
                    avoid.insert(actual_port);
                    cfg.socks5_port = actual_port;
                    if let Some(ra) = reassigned {
                        warn!(
                            "SOCKS5 port {}:{} in use — auto-selected {}:{}",
                            ra.bind, ra.requested, ra.bind, ra.assigned
                        );
                        reassignments.push(ra);
                    }
                    active.push(format!("socks5://{}:{}", cfg.proxy_bind, actual_port));
                    let ctx = self.ctx.clone();
                    let mut rxc = rx.clone();
                    tokio::spawn(async move {
                        let mut last_warn: Option<Instant> = None;
                        let mut suppressed: u64 = 0;
                        loop {
                            tokio::select! {
                                _ = rxc.changed() => break,
                                res = listener.accept() => {
                                    match res {
                                        Ok((stream, peer)) => {
                                            let c = ctx.clone();
                                            spawn_isolated("socks5-proxy", async move {
                                                if let Err(e) = handle_socks5_conn(stream, peer, c).await {
                                                    debug!("socks5 conn closed ({peer}): {e}");
                                                }
                                            });
                                        }
                                        Err(e) => {
                                            handle_accept_error("socks5", &e, &mut last_warn, &mut suppressed).await;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    if strict {
                        let msg = format!("Failed to bind SOCKS5 proxy: {e}");
                        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) =
                            Some(msg.clone());
                        anyhow::bail!(msg);
                    }
                    warn!("SOCKS5 listener skipped: {e}");
                }
            }
        }

        // 3. Transparent Proxy (SO_ORIGINAL_DST + Burp-style protocol auto-detect & passthrough)
        if cfg.transparent_port > 0 {
            let transparent_bind = if cfg!(target_os = "linux") {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            match bind_listener_with_fallback(
                "transparent",
                transparent_bind,
                cfg.transparent_port,
                strict,
                &avoid,
            )
            .await
            {
                Ok((listener, actual_port, reassigned)) => {
                    avoid.insert(actual_port);
                    cfg.transparent_port = actual_port;
                    if let Some(ra) = reassigned {
                        warn!(
                            "Transparent port {}:{} in use — auto-selected {}:{}",
                            transparent_bind, ra.requested, transparent_bind, ra.assigned
                        );
                        reassignments.push(ra);
                    }
                    active.push(format!("transparent://{transparent_bind}:{actual_port}"));
                    let ctx = self.ctx.clone();
                    let mut rxc = rx.clone();
                    tokio::spawn(async move {
                        let mut last_warn: Option<Instant> = None;
                        let mut suppressed: u64 = 0;
                        loop {
                            tokio::select! {
                                _ = rxc.changed() => break,
                                res = listener.accept() => {
                                    match res {
                                        Ok((stream, peer)) => {
                                            let c = ctx.clone();
                                            spawn_isolated("transparent-proxy", async move {
                                                if let Err(e) = handle_transparent_conn(stream, peer, actual_port, c).await {
                                                    debug!("transparent conn closed ({peer}): {e}");
                                                }
                                            });
                                        }
                                        Err(e) => {
                                            handle_accept_error("transparent", &e, &mut last_warn, &mut suppressed).await;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    if strict {
                        let msg = format!("Failed to bind Transparent proxy: {e}");
                        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) =
                            Some(msg.clone());
                        anyhow::bail!(msg);
                    }
                    warn!("Transparent listener skipped: {e}");
                }
            }
        }

        // Persist actual bound ports back into shared live runtime config
        {
            let mut w = self.ctx.config.write().unwrap_or_else(|e| e.into_inner());
            w.http_proxy_port = cfg.http_proxy_port;
            w.socks5_port = cfg.socks5_port;
            w.transparent_port = cfg.transparent_port;
        }

        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
        info!("Proxy listeners started: {:?}", active);
        *guard = Some(RunningHandle {
            shutdown_tx: tx,
            started_at: now_rfc3339(),
            active_listeners: active,
            port_reassignments: reassignments,
        });
        drop(guard);
        Ok(self.status().await)
    }

    pub async fn stop(&self) -> ProxyStatus {
        let mut guard = self.handle.lock().await;
        if let Some(h) = guard.take() {
            let _ = h.shutdown_tx.send(true);
            info!("Proxy listeners stopped.");
        }
        drop(guard);
        self.ctx.clear_pools();
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.status().await
    }

    pub async fn restart(&self) -> Result<ProxyStatus> {
        self.stop().await;
        self.start().await
    }

    pub async fn status(&self) -> ProxyStatus {
        let cfg = self
            .ctx
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let guard = self.handle.lock().await;
        ProxyStatus {
            running: guard.is_some(),
            started_at: guard.as_ref().map(|h| h.started_at.clone()),
            http_proxy: format!("http://{}:{}", cfg.proxy_bind, cfg.http_proxy_port),
            socks5_proxy: format!("socks5://{}:{}", cfg.proxy_bind, cfg.socks5_port),
            transparent_proxy: format!("0.0.0.0:{}", cfg.transparent_port),
            active_listeners: guard
                .as_ref()
                .map(|h| h.active_listeners.clone())
                .unwrap_or_default(),
            port_reassignments: guard
                .as_ref()
                .map(|h| h.port_reassignments.clone())
                .unwrap_or_default(),
            session_passthrough_hosts: self.ctx.session_passthrough_list(),
            last_error: self
                .last_error
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }
}

pub fn is_ignored_host(cfg: &AppConfig, host: &str) -> bool {
    cfg.ignore_hosts.iter().any(|p| matches_domain(host, p))
}

pub async fn serve_transparent_listener(
    listener: tokio::net::TcpListener,
    ctx: Arc<ProxyContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let listen_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut last_warn: Option<Instant> = None;
    let mut suppressed: u64 = 0;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let c = ctx.clone();
                        spawn_isolated("transparent-proxy", async move {
                            if let Err(e) = handle_transparent_conn(stream, peer, listen_port, c).await {
                                debug!("transparent conn closed ({peer}): {e}");
                            }
                        });
                    }
                    Err(e) => {
                        handle_accept_error("transparent-listener", &e, &mut last_warn, &mut suppressed).await;
                    }
                }
            }
        }
    }
}

async fn handle_accept_error(
    label: &str,
    err: &std::io::Error,
    last_warn: &mut Option<Instant>,
    suppressed: &mut u64,
) {
    let now = Instant::now();
    let should_log = match *last_warn {
        None => true,
        Some(prev) => now.duration_since(prev) >= Duration::from_secs(2),
    };
    if should_log {
        if *suppressed > 0 {
            warn!("{label} accept error: {err} ({suppressed} repeated error(s) suppressed)");
            *suppressed = 0;
        } else {
            warn!("{label} accept error: {err}");
        }
        *last_warn = Some(now);
    } else {
        *suppressed = suppressed.saturating_add(1);
    }
    // Back off on accept failures (especially EMFILE/ENFILE) so the loop cannot
    // busy-spin at 100k+ iterations/sec while FDs drain.
    let delay_ms = match err.raw_os_error() {
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOMEM) | Some(libc::ENOBUFS) => 50,
        _ => 25,
    };
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
}

/// Returns `true` when `(host, port)` points back at one of Glasstap's own active
/// proxy listeners on loopback/self-bind, preventing infinite recursive self-proxy loops
/// (e.g. opening the HTTP proxy port directly in a browser or chaining proxy-to-proxy).
/// Proxying to *other* local ports (e.g. local dev servers or container gateways) remains allowed.
/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their native `IpAddr::V4`
/// so loopback, unspecified, and link-local SSRF checks cannot be bypassed via IPv6 mapping.
pub(crate) fn normalize_ip_addr(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
    }
}

/// Checks whether a target `(host, port)` points to any of Glasstap's own listeners
/// (proxy ports OR the Web UI / MCP control-plane port). Used by proxy, replay & SSRF guards.
pub fn is_self_control_or_proxy_target(cfg: &AppConfig, host: &str, port: u16) -> bool {
    if is_self_proxy_target(cfg, host, port) {
        return true;
    }
    if cfg.ui_port == 0 || port != cfg.ui_port {
        return false;
    }
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean == "localhost" {
        return true;
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        let norm = normalize_ip_addr(ip);
        if norm.is_loopback() || norm.is_unspecified() {
            return true;
        }
    }
    let ui_clean = cfg
        .ui_bind
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    !ui_clean.is_empty() && ui_clean != "0.0.0.0" && ui_clean != "::" && clean == ui_clean
}

pub fn is_self_proxy_target(cfg: &AppConfig, host: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let matches_own_port = (cfg.http_proxy_port != 0 && port == cfg.http_proxy_port)
        || (cfg.socks5_port != 0 && port == cfg.socks5_port)
        || (cfg.transparent_port != 0 && port == cfg.transparent_port);
    if !matches_own_port {
        return false;
    }
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean == "localhost" {
        return true;
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        let norm = normalize_ip_addr(ip);
        if norm.is_loopback() || norm.is_unspecified() {
            return true;
        }
    }
    let bind_clean = cfg
        .proxy_bind
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    !bind_clean.is_empty() && bind_clean != "0.0.0.0" && bind_clean != "::" && clean == bind_clean
}

fn loop_detected_response(cfg: &AppConfig, target_host: &str, target_port: u16) -> Response<ProxyBody> {
    let ui_host = if cfg.ui_bind == "0.0.0.0" || cfg.ui_bind == "::" {
        "127.0.0.1"
    } else {
        cfg.ui_bind.as_str()
    };
    let msg = format!(
        "{}: refused self-proxy loop targeting own proxy listener ({}:{}).\nTo open the Web UI, visit http://{}:{}/\n",
        cfg.brand.app_name, target_host, target_port, ui_host, cfg.ui_port
    );
    Response::builder()
        .status(StatusCode::LOOP_DETECTED)
        .header("content-type", "text/plain; charset=utf-8")
        .header("connection", "close")
        .body(ProxyBody::from_bytes(Bytes::from(msg)))
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

fn is_upgrade_request(req: &Request<Incoming>) -> bool {
    let has_upgrade = req.headers().contains_key(http::header::UPGRADE);
    if !has_upgrade {
        return false;
    }
    let conn_has_upgrade = req
        .headers()
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.to_ascii_lowercase().contains("upgrade"));
    let is_ws = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("websocket"));
    conn_has_upgrade || is_ws
}

async fn handle_http_proxy_conn(
    stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let proc_info = ctx.proc_map.resolve_peer(peer);
    let io = TokioIo::new(stream);
    let ctx_clone = ctx.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let c = ctx_clone.clone();
        let pi = proc_info.clone();
        async move { handle_explicit_request(req, peer, pi, c).await }
    });

    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
        .map_err(|e| anyhow::anyhow!("http1 serve error: {e}"))?;
    Ok(())
}

async fn handle_explicit_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    proc_info: ProcessInfo,
    ctx: Arc<ProxyContext>,
) -> Result<Response<ProxyBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str())
            .unwrap_or("")
            .to_string();
        let (host, port) = split_host_port(&authority, 443);

        // Guard against recursive self-proxy loops & control-plane pivoting
        {
            let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
            if is_self_control_or_proxy_target(&cfg_snap, &host, port) {
                warn!("Refused CONNECT targeting own Glasstap listener {host}:{port} from {peer}");
                return Ok(loop_detected_response(&cfg_snap, &host, port));
            }
        }

        // Direct IP check at CONNECT time so raw IP sockets fail fast if policy demands it
        if is_ip_literal(&host) {
            let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
            let ev =
                evaluate_passthrough_policy(&pol, &host, &host, Some(&proc_info.name), peer.port());
            if !ev.allowed {
                record_simple_flow(
                    &ctx,
                    &proc_info,
                    peer,
                    "TLS",
                    "CONNECT",
                    "https",
                    &host,
                    &host,
                    "/",
                    &host,
                    port,
                    403,
                    &ev.verdict,
                    &ev.rule_name,
                    &ev.reason,
                    false,
                );
                return Ok(blocked_response(&ev.rule_name, &ev.reason));
            }
        }

        let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        let ignored = is_ignored_host(&cfg_snap, &host);
        let session_bypass = ctx.is_session_passthrough(&host);
        if ignored || session_bypass {
            let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
            let ev =
                evaluate_passthrough_policy(&pol, &host, &host, Some(&proc_info.name), peer.port());
            if !ev.allowed {
                record_simple_flow(
                    &ctx,
                    &proc_info,
                    peer,
                    "TLS",
                    "CONNECT",
                    "https",
                    &host,
                    &host,
                    "/",
                    &host,
                    port,
                    403,
                    &ev.verdict,
                    &ev.rule_name,
                    &ev.reason,
                    false,
                );
                return Ok(blocked_response(&ev.rule_name, &ev.reason));
            }
        }

        spawn_isolated("connect-tunnel", async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let mut io = TokioIo::new(upgraded);
                    if ignored {
                        if let Err(e) = splice_passthrough_labeled(
                            io,
                            &host,
                            &host,
                            port,
                            peer,
                            &proc_info,
                            &ctx,
                            "TLS-PASSTHROUGH",
                            "ignore_hosts",
                            "TLS SNI passthrough (ignore_hosts fast-path)",
                        )
                        .await
                        {
                            debug!("passthrough error for {host}:{port}: {e}");
                        }
                        return;
                    }
                    if session_bypass {
                        if let Err(e) = splice_passthrough_labeled(
                            io,
                            &host,
                            &host,
                            port,
                            peer,
                            &proc_info,
                            &ctx,
                            "TLS-PASSTHROUGH",
                            "auto_passthrough",
                            "Auto-passthrough after prior TLS handshake failure (cert pinning / mTLS)",
                        )
                        .await
                        {
                            debug!("session passthrough error for {host}:{port}: {e}");
                        }
                        return;
                    }

                    // Sniff first bytes on CONNECT tunnel: TLS MITM, plain HTTP/H2, or raw TCP passthrough
                    // (4096 B accommodates hybrid post-quantum X25519MLKEM768 TLS 1.3 ClientHellos)
                    let mut sniff = vec![0u8; 4096];
                    let n = match tokio::time::timeout(PROTOCOL_PEEK_TIMEOUT, io.read(&mut sniff))
                        .await
                    {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => {
                            debug!("CONNECT read error for {host}:{port}: {e}");
                            return;
                        }
                        Err(_) => 0,
                    };
                    let prefixed = PrefixedStream::new(Bytes::copy_from_slice(&sniff[..n]), io);
                    if n > 0 && looks_like_tls_client_hello(&sniff[..n]) {
                        if ctx.is_session_passthrough_scoped(
                            &host,
                            parse_tls_client_profile(&sniff[..n]),
                        ) {
                            if let Err(e) = splice_passthrough_labeled(
                                prefixed,
                                &host,
                                &host,
                                port,
                                peer,
                                &proc_info,
                                &ctx,
                                "TLS-PASSTHROUGH",
                                "auto_passthrough",
                                "Auto-passthrough after prior TLS handshake failure (cert pinning / mTLS)",
                            )
                            .await
                            {
                                debug!("session passthrough error for {host}:{port}: {e}");
                            }
                        } else if let Err(e) =
                            mitm_tls_stream(prefixed, &host, None, port, peer, proc_info, ctx).await
                        {
                            debug!("mitm tls error for {host}:{port}: {e}");
                        }
                    } else if n > 0 && looks_like_http_or_h2(&sniff[..n]) {
                        if let Err(e) =
                            serve_plain_http_stream(prefixed, host, port, None, peer, proc_info, ctx)
                                .await
                        {
                            debug!("connect plain http error: {e}");
                        }
                    } else if let Err(e) = splice_passthrough_labeled(
                        prefixed,
                        &host,
                        &host,
                        port,
                        peer,
                        &proc_info,
                        &ctx,
                        "TCP-PASSTHROUGH",
                        "non_http_passthrough",
                        "Non-TLS/non-HTTP CONNECT tunnel passthrough",
                    )
                    .await
                    {
                        debug!("connect raw splice error for {host}:{port}: {e}");
                    }
                }
                Err(e) => debug!("CONNECT upgrade error: {e}"),
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(ProxyBody::empty())
            .unwrap_or_else(|_| Response::new(ProxyBody::empty())));
    }

    // Plain HTTP proxy request (also handles ws:// upgrades!)
    let (host, port, path) = extract_plain_http_target(&req);
    {
        let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        if is_self_control_or_proxy_target(&cfg_snap, &host, port) {
            warn!("Refused HTTP proxy targeting own Glasstap listener {host}:{port}{path} from {peer}");
            return Ok(loop_detected_response(&cfg_snap, &host, port));
        }
    }
    Ok(process_http_exchange(
        req,
        false,
        host,
        port,
        path,
        String::new(),
        None,
        peer,
        proc_info,
        ctx,
    )
    .await)
}

/// Shared resolved-address SSRF & self-loop guard used by both proxy upstream dialing
/// and the AI HTTP client (`connect_ai_socket_marked`).
pub(crate) fn check_resolved_addr_forbidden_with_ports(
    host: &str,
    addr: SocketAddr,
    self_ports: &[(String, u16)],
) -> Option<String> {
    let ip = normalize_ip_addr(addr.ip());
    let ip_str = ip.to_string();
    let is_local_ip = ip.is_loopback() || ip.is_unspecified();
    let hits_self_port = self_ports.iter().any(|(bind, p)| {
        *p > 0
            && *p == addr.port()
            && (is_local_ip
                || (!bind.is_empty()
                    && bind != "0.0.0.0"
                    && bind != "::"
                    && ip_str.eq_ignore_ascii_case(
                        bind.trim().trim_start_matches('[').trim_end_matches(']'),
                    )))
    });
    if hits_self_port {
        return Some(format!(
            "refused upstream connection to own Glasstap listener ({addr})"
        ));
    }
    let clean_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host_is_explicit_local = clean_host == "localhost"
        || clean_host.ends_with(".localhost")
        || clean_host.parse::<std::net::IpAddr>().is_ok_and(|hip| {
            let norm = normalize_ip_addr(hip);
            norm.is_loopback() || norm.is_unspecified()
        });
    if !host_is_explicit_local && is_local_ip {
        return Some(format!(
            "refused DNS rebinding of '{host}' to local address {ip}"
        ));
    }
    match ip {
        std::net::IpAddr::V4(v4) if v4.is_link_local() => {
            return Some(format!(
                "refused connection to IPv4 link-local / metadata address {v4}"
            ));
        }
        std::net::IpAddr::V6(v6) => {
            let aws_imds_v6 = std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if v6.is_unicast_link_local() || v6 == aws_imds_v6 {
                return Some(format!(
                    "refused connection to IPv6 link-local / metadata address {v6}"
                ));
            }
        }
        _ => {}
    }
    None
}

/// Connect to a remote host:port with Linux SO_MARK set on the socket prior to connect().
/// This allows the transparent redirection ruleset to bypass Glasstap's own upstream sockets
/// without infinite self-redirect loops, regardless of which local UID runs the proxy.
fn is_resolved_addr_forbidden(cfg: &AppConfig, host: &str, addr: SocketAddr) -> Option<String> {
    let ip = normalize_ip_addr(addr.ip());
    if (ip.is_loopback() || ip.is_unspecified())
        && is_self_control_or_proxy_target(cfg, &ip.to_string(), addr.port())
    {
        return Some(format!(
            "refused upstream connection to own Glasstap listener ({addr})"
        ));
    }
    let settings = upstream::transport_settings_from_config(cfg);
    check_resolved_addr_forbidden_with_ports(host, addr, &settings.self_proxy_ports)
}

async fn connect_upstream_marked(
    cfg: &AppConfig,
    host: &str,
    port: u16,
    mark: u32,
) -> Result<TcpStream> {
    let settings = upstream::transport_settings_from_config(cfg);
    if let Some(proxy) = upstream::resolve_upstream_proxy(host, port, &settings) {
        return upstream::connect_via_http_proxy(&proxy, host, port, mark).await;
    }
    use tokio::net::lookup_host;
    let addrs = lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?;
    let mut last_err: Option<anyhow::Error> = None;
    for addr in addrs {
        if let Some(reason) = is_resolved_addr_forbidden(cfg, host, addr) {
            last_err = Some(anyhow::anyhow!(reason));
            continue;
        }
        match connect_upstream_addr_marked(addr, mark).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e.into()),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no addresses resolved for {host}:{port}")))
}

pub(crate) async fn connect_upstream_addr_marked(
    addr: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    mark: u32,
) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    if mark > 0 {
        use std::os::fd::AsRawFd;
        static SO_MARK_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let fd = socket.as_raw_fd();
        let m_val = mark as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &m_val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 && !SO_MARK_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let err = std::io::Error::last_os_error();
            warn!("setsockopt(SO_MARK=0x{mark:x}) failed on upstream socket ({err}); CAP_NET_ADMIN is required for transparent loop exemption");
        }
    }
    socket.connect(addr).await
}

struct CountingStream<'a, S> {
    inner: &'a mut S,
    bytes_read: &'a AtomicU64,
    bytes_written: &'a AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.bytes_read.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0 {
                self.bytes_written.fetch_add(*n as u64, Ordering::Relaxed);
            }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Copy bytes bidirectionally between `client` and `upstream`, preserving
/// exact transferred `(bytes_up, bytes_down)` even when either peer resets the
/// connection (TCP RST) after bytes were already written.
pub(crate) async fn copy_bidirectional_counted<C, U>(client: &mut C, upstream: &mut U) -> (u64, u64)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let up_written = AtomicU64::new(0);
    let up_read = AtomicU64::new(0);
    let mut counted_upstream = CountingStream {
        inner: upstream,
        bytes_read: &up_read,
        bytes_written: &up_written,
    };
    match tokio::io::copy_bidirectional(client, &mut counted_upstream).await {
        Ok((up, down)) => (
            up.max(up_written.load(Ordering::Relaxed)),
            down.max(up_read.load(Ordering::Relaxed)),
        ),
        Err(_) => (
            up_written.load(Ordering::Relaxed),
            up_read.load(Ordering::Relaxed),
        ),
    }
}

pub(crate) fn is_ip_literal(host: &str) -> bool {
    let trimmed = host.trim();
    let candidate = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        trimmed
    };
    !candidate.is_empty() && candidate.parse::<std::net::IpAddr>().is_ok()
}

/// Prefers `display_host` (parsed TLS SNI or explicit proxy hostname) when non-empty
/// and not an IP literal; otherwise falls back to `connect_host` (destination IP).
pub(crate) fn passthrough_policy_target<'a>(
    connect_host: &'a str,
    display_host: &'a str,
) -> (&'a str, Option<&'a str>) {
    let disp = display_host.trim();
    if !disp.is_empty() && !is_ip_literal(disp) {
        (disp, Some(disp))
    } else {
        (connect_host.trim(), None)
    }
}

pub(crate) fn evaluate_passthrough_policy(
    policy: &EgressPolicy,
    connect_host: &str,
    display_host: &str,
    process_name: Option<&str>,
    src_port: u16,
) -> crate::policy::EvalResult {
    let (policy_host, policy_sni) = passthrough_policy_target(connect_host, display_host);
    crate::policy::evaluate_policy_with_port(
        policy,
        policy_host,
        process_name,
        policy_sni,
        None,
        (src_port > 0).then_some(src_port),
    )
}

#[allow(clippy::too_many_arguments)]
async fn splice_passthrough_labeled<S>(
    mut client: S,
    connect_host: &str,
    display_host: &str,
    port: u16,
    peer: SocketAddr,
    proc_info: &ProcessInfo,
    ctx: &Arc<ProxyContext>,
    proto: &str,
    rule_name: &str,
    reason: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let is_tls_pass = proto.starts_with("TLS");
    let scheme = if is_tls_pass { "https" } else { "tcp" };

    // Evaluate egress policy before forwarding upstream
    let eval = {
        let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner());
        evaluate_passthrough_policy(
            &pol,
            connect_host,
            display_host,
            Some(&proc_info.name),
            peer.port(),
        )
    };
    if !eval.allowed {
        record_simple_flow(
            ctx,
            proc_info,
            peer,
            proto,
            "TUNNEL",
            scheme,
            display_host,
            display_host,
            "/",
            connect_host,
            port,
            403,
            &eval.verdict,
            &eval.rule_name,
            &eval.reason,
            false,
        );
        return Ok(());
    }
    if eval.sinkhole {
        record_simple_flow(
            ctx,
            proc_info,
            peer,
            proto,
            "TUNNEL",
            scheme,
            display_host,
            display_host,
            "/",
            connect_host,
            port,
            200,
            "SINKHOLED",
            &eval.rule_name,
            &eval.reason,
            false,
        );
        return Ok(());
    }

    let cfg_snap = ctx
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mark = cfg_snap.socket_mark;
    let upstream_res = tokio::time::timeout(
        Duration::from_secs(15),
        connect_upstream_marked(&cfg_snap, connect_host, port, mark),
    )
    .await
    .context("passthrough connect timeout")
    .and_then(|r| r);
    let mut upstream = match upstream_res {
        Ok(s) => s,
        Err(e) => {
            if eval.verdict == "AUDIT_VIOLATION" {
                record_simple_flow(
                    ctx,
                    proc_info,
                    peer,
                    proto,
                    "TUNNEL",
                    scheme,
                    display_host,
                    display_host,
                    "/",
                    connect_host,
                    port,
                    502,
                    "AUDIT_VIOLATION",
                    &eval.rule_name,
                    &format!("{} (upstream connect failed: {e})", eval.reason),
                    true,
                );
            }
            return Err(e);
        }
    };
    let dst_ip = upstream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let (up, down, req_preview, resp_preview, req_b64, resp_b64, dissection) = if is_tls_pass {
        let (u, d) = copy_bidirectional_counted(&mut client, &mut upstream).await;
        (u, d, String::new(), String::new(), None, None, None)
    } else {
        let (u, d, c2s_tap, s2c_tap) = copy_bidirectional_ws_tap(
            client,
            upstream,
            crate::dissectors::ws_frames::MAX_WS_TAP_BYTES,
        )
        .await;
        if !c2s_tap.is_empty() || !s2c_tap.is_empty() {
            let (diss, req_p, resp_p) = crate::dissectors::ws_frames::dissect_stream_tap(
                display_host,
                "/",
                proto,
                None,
                port,
                &c2s_tap,
                &s2c_tap,
                u,
                d,
            );
            let rb64 = (!c2s_tap.is_empty()).then(|| B64.encode(&c2s_tap));
            let sb64 = (!s2c_tap.is_empty()).then(|| B64.encode(&s2c_tap));
            (u, d, req_p, resp_p, rb64, sb64, Some(diss))
        } else {
            (u, d, String::new(), String::new(), None, None, None)
        }
    };
    let is_audit_violation = eval.verdict == "AUDIT_VIOLATION";
    let final_verdict = if is_audit_violation {
        "AUDIT_VIOLATION".to_string()
    } else {
        "PASSTHROUGH".to_string()
    };
    let final_rule_name = if is_audit_violation
        || (!eval.rule_name.is_empty() && !crate::policy::is_synthetic_rule_name(&eval.rule_name))
    {
        eval.rule_name.clone()
    } else {
        rule_name.to_string()
    };
    let final_reason = if is_audit_violation {
        format!("{} ({rule_name}: {reason})", eval.reason)
    } else if eval.reason.is_empty() {
        reason.to_string()
    } else {
        format!(
            "{reason} [policy {}: {} - {}]",
            eval.verdict, eval.rule_name, eval.reason
        )
    };
    let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
    ctx.collector.record(FlowRecord {
        id: format!("fl-{}", &Uuid::new_v4().simple().to_string()[..12]),
        timestamp,
        ts_epoch,
        proto: proto.to_string(),
        method: "TUNNEL".to_string(),
        scheme: scheme.to_string(),
        host: display_host.to_string(),
        sni: display_host.to_string(),
        path: "/".to_string(),
        dst_ip,
        dst_port: port,
        src_port: peer.port(),
        process: proc_info.name.clone(),
        pid: proc_info.pid,
        uid: proc_info.uid,
        container: proc_info.container.clone(),
        status_code: 200,
        duration_ms: start.elapsed().as_millis() as u64,
        req_bytes: up as usize,
        resp_bytes: down as usize,
        verdict: final_verdict,
        rule_name: final_rule_name,
        reason: final_reason,
        req_headers: Vec::new(),
        resp_headers: Vec::new(),
        req_body_preview: req_preview,
        resp_body_preview: resp_preview,
        req_body_b64: req_b64,
        resp_body_b64: resp_b64,
        dlp_alerts: Vec::new(),
        rewrites: Vec::new(),
        matched_fingerprints: Vec::new(),
        dissection,
        pinned: false,
        passthrough: true,
        vault_taint: None,
    });
    Ok(())
}

/// Terminates client TLS, then sniffs decrypted inner bytes:
/// - HTTP/1.x, HTTP/2, gRPC, or WebSocket (`wss://`) -> full L7 MITM inspection + policy + rewrite
/// - Non-HTTP TLS protocol (IMAPS, SMTPS, LDAPS, MQTT-TLS, custom ALPN tunnel) ->
///   transparent upstream TLS tunnel splice with 64 KB stream tap & L7 dissection!
pub(crate) async fn mitm_tls_stream<S>(
    mut client_stream: S,
    sni_host: &str,
    connect_override: Option<SocketAddr>,
    dst_port: u16,
    peer: SocketAddr,
    proc_info: ProcessInfo,
    ctx: Arc<ProxyContext>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Sniff ClientHello bytes before rustls accept so we can mirror custom client ALPNs
    // (4096 B accommodates hybrid post-quantum X25519MLKEM768 TLS 1.3 ClientHellos)
    let mut hello_buf = vec![0u8; 4096];
    let hello_n = match tokio::time::timeout(PROTOCOL_PEEK_TIMEOUT, client_stream.read(&mut hello_buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            debug!("TLS ClientHello read error for {sni_host}:{dst_port}: {e}");
            return Ok(());
        }
        Err(_) => 0,
    };
    if hello_n == 0 {
        return Ok(());
    }
    let client_alpn = parse_tls_alpn(&hello_buf[..hello_n]);
    let tls_profile = parse_tls_client_profile(&hello_buf[..hello_n]);
    let prefixed_client = PrefixedStream::new(
        Bytes::copy_from_slice(&hello_buf[..hello_n]),
        client_stream,
    );

    let direct_ip: Option<std::net::IpAddr> = sni_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
        .or_else(|| {
            if sni_host.is_empty() {
                connect_override.map(|a| a.ip())
            } else {
                None
            }
        });
    let server_cfg = if let Some(ip) = direct_ip {
        let info = peek_or_get_upstream_ip_cert_info(
            &ctx,
            ip,
            connect_override,
            dst_port,
            &proc_info.name,
        )
        .await;
        ctx.ca
            .server_config_for_with_alpn_and_sans(sni_host, &client_alpn, &info.sans)?
    } else {
        ctx.ca.server_config_for_with_alpn(sni_host, &client_alpn)?
    };
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut tls_stream = match tokio::time::timeout(
        Duration::from_secs(15),
        acceptor.accept(prefixed_client),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let e_str = e.to_string();
            let cfg_snap = ctx
                .config
                .read()
                .unwrap_or_else(|er| er.into_inner())
                .clone();
            let proc_label = if proc_info.pid > 0 {
                format!("{} (pid {})", proc_info.name, proc_info.pid)
            } else {
                proc_info.name.clone()
            };
            let mut promoted_to_passthrough = false;
            let note = if cfg_snap.auto_passthrough_on_tls_error && !sni_host.is_empty() {
                if let Some(count) = ctx.record_tls_failure_scoped(sni_host, tls_profile, &e_str) {
                    promoted_to_passthrough = true;
                    format!(
                        "TLS accept failed ({e}) from {proc_label}; reached threshold {count}/{}; cached '{sni_host}' in session auto-passthrough for retries (content inspection disabled for this session)",
                        ctx.tls_fail_threshold
                    )
                } else {
                    let count = ctx
                        .tls_fail_counts
                        .get(&ProxyContext::scoped_tls_key(sni_host, tls_profile))
                        .map(|v| *v)
                        .unwrap_or(0);
                    if count > 0 {
                        format!(
                            "TLS accept failed ({e}) from {proc_label}; failure {count}/{} for '{sni_host}'",
                            ctx.tls_fail_threshold
                        )
                    } else {
                        format!("TLS accept failed ({e}) from {proc_label} for '{sni_host}'")
                    }
                }
            } else {
                format!("TLS accept failed ({e}) from {proc_label}")
            };
            if !promoted_to_passthrough && e_str.to_ascii_lowercase().contains("eof") {
                debug!("{note}");
            } else {
                warn!("{note}");
            }
            record_simple_flow(
                &ctx,
                &proc_info,
                peer,
                "TLS",
                "HANDSHAKE",
                "https",
                sni_host,
                sni_host,
                "/",
                &connect_override
                    .map(|a| a.ip().to_string())
                    .unwrap_or_default(),
                dst_port,
                0,
                "TLS_ERROR",
                "tls_handshake",
                &note,
                false,
            );
            return Ok(());
        }
        Err(_) => {
            debug!("TLS accept timeout for {sni_host}:{dst_port}");
            return Ok(());
        }
    };

    let negotiated_alpn: Option<Vec<u8>> =
        tls_stream.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    let is_custom_non_http_alpn = negotiated_alpn.as_ref().is_some_and(|p| {
        p.as_slice() != b"h2" && p.as_slice() != b"http/1.1" && p.as_slice() != b"http/1.0"
    });

    // Sniff decrypted plaintext inside TLS so non-HTTP TLS protocols splice transparently instead of erroring!
    let mut inner_buf = vec![0u8; 512];
    let n = match tokio::time::timeout(PROTOCOL_PEEK_TIMEOUT, tls_stream.read(&mut inner_buf)).await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            debug!("TLS inner read closed for {sni_host}:{dst_port}: {e}");
            return Ok(());
        }
        Err(_) => 0, // Server-speaks-first over TLS (e.g. SMTPS/IMAPS/FTPS/custom tunnel)
    };

    if is_custom_non_http_alpn || n == 0 || !looks_like_http_or_h2(&inner_buf[..n]) {
        // Non-HTTP TLS protocol -> check domain policy, then splice decrypted TLS to upstream TLS!
        let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
        let ev = crate::policy::evaluate_policy_with_port(
            &pol,
            sni_host,
            Some(&proc_info.name),
            Some(sni_host),
            None,
            (peer.port() > 0).then_some(peer.port()),
        );
        if !ev.allowed {
            record_simple_flow(
                &ctx,
                &proc_info,
                peer,
                "TLS-TUNNEL",
                "TUNNEL",
                "tls",
                sni_host,
                sni_host,
                "/",
                &connect_override
                    .map(|a| a.ip().to_string())
                    .unwrap_or_default(),
                dst_port,
                403,
                &ev.verdict,
                &ev.rule_name,
                &ev.reason,
                false,
            );
            return Ok(());
        }

        let start = Instant::now();
        let cfg_snap = ctx
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mark = cfg_snap.socket_mark;
        let tcp = if let Some(addr) = connect_override {
            tokio::time::timeout(
                Duration::from_secs(15),
                connect_upstream_addr_marked(addr, mark),
            )
            .await
            .context("TLS tunnel connect timeout")??
        } else {
            tokio::time::timeout(
                Duration::from_secs(15),
                connect_upstream_marked(&cfg_snap, sni_host, dst_port, mark),
            )
            .await
            .context("TLS tunnel connect timeout")??
        };
        let dst_ip = tcp
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let verify_host = ctx.resolve_upstream_verify_host(sni_host, dst_port);
        let server_name = ServerName::try_from(verify_host.clone())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name: {verify_host}"))?;
        let alpn = match negotiated_alpn.as_ref() {
            Some(p) => vec![p.clone()],
            None => Vec::new(),
        };
        let connector = ctx.effective_upstream_tls_connector(
            sni_host,
            alpn,
            &ctx.tls_client_raw,
        )?;
        let up_tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
            .await
            .context("TLS tunnel upstream handshake timeout")??;
        let prefixed_tls = PrefixedStream::new(Bytes::copy_from_slice(&inner_buf[..n]), tls_stream);
        let (up, down, c2s_tap, s2c_tap) = copy_bidirectional_ws_tap(
            prefixed_tls,
            up_tls,
            crate::dissectors::ws_frames::MAX_WS_TAP_BYTES,
        )
        .await;
        let alpn_label = negotiated_alpn
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| s.to_string());
        let (dissection, req_preview, resp_preview) =
            crate::dissectors::ws_frames::dissect_stream_tap(
                sni_host,
                "/",
                "TLS-TUNNEL",
                alpn_label.as_deref(),
                dst_port,
                &c2s_tap,
                &s2c_tap,
                up,
                down,
            );
        let dlp_alerts = scan_dlp(&[], &req_preview);
        let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
        ctx.collector.record(FlowRecord {
            id: format!("fl-{}", &Uuid::new_v4().simple().to_string()[..12]),
            timestamp,
            ts_epoch,
            proto: "TLS-TUNNEL".to_string(),
            method: "TUNNEL".to_string(),
            scheme: "tls".to_string(),
            host: sni_host.to_string(),
            sni: sni_host.to_string(),
            path: "/".to_string(),
            dst_ip,
            dst_port,
            src_port: peer.port(),
            process: proc_info.name,
            pid: proc_info.pid,
            uid: proc_info.uid,
            container: proc_info.container,
            status_code: 200,
            duration_ms: start.elapsed().as_millis() as u64,
            req_bytes: up as usize,
            resp_bytes: down as usize,
            verdict: if !dlp_alerts.is_empty() {
                "DLP_ALERT".to_string()
            } else {
                "ALLOWED".to_string()
            },
            rule_name: ev.rule_name,
            reason: if let Some(ref a) = alpn_label {
                format!("Non-HTTP TLS stream inspected (ALPN: {a})")
            } else {
                "Non-HTTP TLS protocol transparently tunneled & dissected".to_string()
            },
            req_headers: if let Some(ref a) = alpn_label {
                vec![("x-tls-alpn".into(), a.clone())]
            } else {
                Vec::new()
            },
            resp_headers: Vec::new(),
            req_body_preview: req_preview,
            resp_body_preview: resp_preview,
            req_body_b64: (!c2s_tap.is_empty()).then(|| B64.encode(&c2s_tap)),
            resp_body_b64: (!s2c_tap.is_empty()).then(|| B64.encode(&s2c_tap)),
            dlp_alerts,
            rewrites: Vec::new(),
            matched_fingerprints: Vec::new(),
            dissection: Some(dissection),
            pinned: false,
            passthrough: false,
            vault_taint: None,
        });
        return Ok(());
    }

    // Plaintext inside TLS is HTTP/1.x or HTTP/2 (including gRPC & WebSocket upgrades)!
    let prefixed = PrefixedStream::new(Bytes::copy_from_slice(&inner_buf[..n]), tls_stream);
    let sni_owned = sni_host.to_string();
    let io = TokioIo::new(prefixed);
    let svc = service_fn(move |req: Request<Incoming>| {
        let c = ctx.clone();
        let pi = proc_info.clone();
        let sni = sni_owned.clone();
        async move {
            let host_hdr = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .or_else(|| req.uri().host())
                .unwrap_or(&sni)
                .to_string();
            let (host_clean, _) = split_host_port(&host_hdr, dst_port);
            let path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            Ok::<_, hyper::Error>(
                process_http_exchange(
                    req,
                    true,
                    host_clean,
                    dst_port,
                    path,
                    sni,
                    connect_override,
                    peer,
                    pi,
                    c,
                )
                .await,
            )
        }
    });

    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .preserve_header_case(true)
        .title_case_headers(false);
    builder
        .http2()
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    builder
        .serve_connection_with_upgrades(io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("inner HTTP/H2 serve error: {e}"))?;
    Ok(())
}

async fn serve_plain_http_stream<S>(
    stream: S,
    fallback_host: String,
    dst_port: u16,
    connect_override: Option<SocketAddr>,
    peer: SocketAddr,
    proc_info: ProcessInfo,
    ctx: Arc<ProxyContext>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let c = ctx.clone();
        let pi = proc_info.clone();
        let fh = fallback_host.clone();
        async move {
            let host_hdr = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .or_else(|| req.uri().host())
                .unwrap_or(&fh)
                .to_string();
            let (host_clean, _) = split_host_port(&host_hdr, dst_port);
            let path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            Ok::<_, hyper::Error>(
                process_http_exchange(
                    req,
                    false,
                    host_clean,
                    dst_port,
                    path,
                    String::new(),
                    connect_override,
                    peer,
                    pi,
                    c,
                )
                .await,
            )
        }
    });
    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .preserve_header_case(true)
        .title_case_headers(false);
    builder
        .http2()
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    builder
        .serve_connection_with_upgrades(io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("plain HTTP/H2 serve error: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_http_exchange(
    req: Request<Incoming>,
    is_tls: bool,
    host: String,
    dst_port: u16,
    path: String,
    sni: String,
    connect_override: Option<SocketAddr>,
    peer: SocketAddr,
    proc_info: ProcessInfo,
    ctx: Arc<ProxyContext>,
) -> Response<ProxyBody> {
    let host_for_log = host.clone();
    let path_for_log = path.clone();
    match AssertUnwindSafe(process_http_exchange_inner(
        req,
        is_tls,
        host,
        dst_port,
        path,
        sni,
        connect_override,
        peer,
        proc_info,
        ctx,
    ))
    .catch_unwind()
    .await
    {
        Ok(resp) => resp,
        Err(payload) => {
            let msg = panic_payload_message(&*payload);
            error!(
                "isolated panic in HTTP stream handler for {host_for_log}{path_for_log} (connection kept alive): {msg}"
            );
            strip_body_for_head(
                "",
                bad_gateway_response("Proxy stream handler error (isolated fail-safe)"),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_http_exchange_inner(
    req: Request<Incoming>,
    is_tls: bool,
    host: String,
    dst_port: u16,
    mut path: String,
    sni: String,
    connect_override: Option<SocketAddr>,
    peer: SocketAddr,
    proc_info: ProcessInfo,
    ctx: Arc<ProxyContext>,
) -> Response<ProxyBody> {
    let start = Instant::now();
    let flow_id = format!("fl-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let raw_uri_str = req.uri().to_string();
    let method = req.method().as_str().to_string();
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let req_version = req.version();
    let is_upgrade = is_upgrade_request(&req);
    let proto = if is_upgrade {
        if is_tls { "WSS" } else { "WS" }
    } else {
        match req_version {
            Version::HTTP_2 => "HTTP/2",
            Version::HTTP_10 => "HTTP/1.0",
            _ => "HTTP/1.1",
        }
    }
    .to_string();
    let scheme = if is_upgrade {
        if is_tls { "wss" } else { "ws" }
    } else if is_tls {
        "https"
    } else {
        "http"
    }
    .to_string();

    let mut req_headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    // WebSocket / HTTP 101 Upgrade path (MUST keep `req` intact for `hyper::upgrade::on(req)`!)
    if is_upgrade {
        return handle_websocket_upgrade(
            req,
            is_tls,
            host,
            dst_port,
            path,
            sni,
            peer,
            proc_info,
            ctx,
            start,
            flow_id,
            method,
            proto,
            scheme,
            req_headers,
        )
        .await;
    }

    // Bounded request body read so giant uploads cannot OOM the proxy
    let req_body_bytes = match Limited::new(req.into_body(), MAX_BUFFERED_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };

    // Evaluate egress policy BEFORE forwarding upstream (zero-clone read guard)
    let eval = {
        let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner());
        crate::policy::evaluate_policy_with_port(
            &pol,
            &host,
            Some(&proc_info.name),
            if sni.is_empty() {
                None
            } else {
                Some(sni.as_str())
            },
            Some(&path),
            (peer.port() > 0).then_some(peer.port()),
        )
    };

    let req_ct = header_val(&req_headers, "content-type");
    let req_ce = header_val(&req_headers, "content-encoding");
    let (req_decoded_for_inspect, req_enc_kind) = decompress_body(&req_body_bytes, &req_ce);

    if eval.sinkhole {
        let rule_name_ret = eval.rule_name.clone();
        let (sink_resp, sink_body, sink_hdrs) = sinkhole_response(&host, &path, &rule_name_ret);
        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let req_preview = preview_bytes(&req_decoded_for_inspect, 65_536);
            let resp_preview = preview_bytes(&sink_body, 4096);
            let dlp = scan_dlp(&req_headers, &req_preview);
            let dissect_slice =
                &req_decoded_for_inspect[..req_decoded_for_inspect.len().min(256 * 1024)];
            let dissection = {
                let custom = ctx.custom_rules.read().unwrap_or_else(|e| e.into_inner());
                ctx.dissect_with_catalog(
                    &DissectionInput {
                        method: &method,
                        host: &host,
                        path: &path,
                        req_headers: &req_headers,
                        req_content_type: &req_ct,
                        req_body: dissect_slice,
                        resp_content_type: &header_val(&sink_hdrs, "content-type"),
                        resp_body: &sink_body,
                    },
                    &custom,
                )
            };
            let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
            ctx.collector.record(FlowRecord {
                id: flow_id,
                timestamp,
                ts_epoch,
                proto,
                method,
                scheme,
                host,
                sni,
                path,
                dst_ip: String::new(),
                dst_port,
                src_port: peer.port(),
                process: proc_info.name,
                pid: proc_info.pid,
                uid: proc_info.uid,
                container: proc_info.container,
                status_code: 200,
                duration_ms: start.elapsed().as_millis() as u64,
                req_bytes: req_body_bytes.len(),
                resp_bytes: sink_body.len(),
                verdict: "SINKHOLED".to_string(),
                rule_name: eval.rule_name,
                reason: eval.reason,
                req_headers,
                resp_headers: sink_hdrs,
                req_body_preview: req_preview,
                resp_body_preview: resp_preview,
                req_body_b64: if req_decoded_for_inspect.len() <= 131_072 {
                    Some(B64.encode(req_decoded_for_inspect.as_ref()))
                } else {
                    None
                },
                resp_body_b64: Some(B64.encode(&sink_body)),
                dlp_alerts: dlp,
                rewrites: Vec::new(),
                matched_fingerprints: Vec::new(),
                dissection: Some(dissection),
                pinned: false,
                passthrough: false,
                vault_taint: None,
            });
        })) {
            error!(
                "isolated panic recording sinkholed flow (verdict still enforced): {}",
                panic_payload_message(&*payload)
            );
        }
        return if is_head {
            strip_body_for_head("HEAD", sink_resp)
        } else {
            sink_resp
        };
    }

    if !eval.allowed {
        let rule_name_ret = eval.rule_name.clone();
        let reason_ret = eval.reason.clone();
        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let req_preview = preview_bytes(&req_decoded_for_inspect, 65_536);
            let dlp = scan_dlp(&req_headers, &req_preview);
            let dissection = {
                let custom = ctx.custom_rules.read().unwrap_or_else(|e| e.into_inner());
                ctx.dissect_with_catalog(
                    &DissectionInput {
                        method: &method,
                        host: &host,
                        path: &path,
                        req_headers: &req_headers,
                        req_content_type: &req_ct,
                        req_body: &req_decoded_for_inspect,
                        resp_content_type: "",
                        resp_body: &[],
                    },
                    &custom,
                )
            };
            let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
            ctx.collector.record(FlowRecord {
                id: flow_id,
                timestamp,
                ts_epoch,
                proto,
                method,
                scheme,
                host,
                sni,
                path,
                dst_ip: String::new(),
                dst_port,
                src_port: peer.port(),
                process: proc_info.name,
                pid: proc_info.pid,
                uid: proc_info.uid,
                container: proc_info.container,
                status_code: 403,
                duration_ms: start.elapsed().as_millis() as u64,
                req_bytes: req_body_bytes.len(),
                resp_bytes: 0,
                verdict: eval.verdict,
                rule_name: eval.rule_name,
                reason: eval.reason,
                req_headers,
                resp_headers: vec![("x-glasstap-verdict".into(), "BLOCKED".into())],
                req_body_preview: req_preview,
                resp_body_preview: String::new(),
                req_body_b64: if req_decoded_for_inspect.len() <= 131_072 {
                    Some(B64.encode(req_decoded_for_inspect.as_ref()))
                } else {
                    None
                },
                resp_body_b64: None,
                dlp_alerts: dlp,
                rewrites: Vec::new(),
                matched_fingerprints: Vec::new(),
                dissection: Some(dissection),
                pinned: false,
                passthrough: false,
                vault_taint: None,
            });
        })) {
            error!(
                "isolated panic recording blocked flow (verdict still enforced): {}",
                panic_payload_message(&*payload)
            );
        }
        return strip_body_for_head(
            if is_head { "HEAD" } else { "" },
            blocked_response(&rule_name_ret, &reason_ret),
        );
    }

    // Filter matching Match & Replace / Block rules without cloning inactive/unrelated rules
    let scoped_rules: Vec<RewriteRule> = {
        let all = ctx.rewrites.read().unwrap_or_else(|e| e.into_inner());
        if all.iter().all(|r| !r.enabled) {
            Vec::new()
        } else {
            all.iter()
                .filter(|r| {
                    r.enabled
                        && (rule_matches_scope(r, "request", "uri", &proc_info.name, &host, &path)
                            || rule_matches_scope(r, "request", "headers", &proc_info.name, &host, &path)
                            || rule_matches_scope(r, "request", "body", &proc_info.name, &host, &path)
                            || rule_matches_scope(r, "response", "headers", &proc_info.name, &host, &path)
                            || rule_matches_scope(r, "response", "body", &proc_info.name, &host, &path))
                })
                .cloned()
                .collect()
        }
    };
    let mut rewrite_hits: Vec<RewriteHit> = Vec::new();

    // 1) URI / URL path rewrites & match-block checks (covers scheme://user:pass@host:port/path?query)
    let path_rules: Vec<&RewriteRule> = scoped_rules
        .iter()
        .filter(|r| rule_matches_scope(r, "request", "uri", &proc_info.name, &host, &path))
        .collect();
    if !path_rules.is_empty() {
        let searchable_uri = crate::rewrite::build_searchable_uri(
            &raw_uri_str,
            &scheme,
            &host,
            dst_port,
            &path,
            &req_headers,
        );
        for r in path_rules {
            if r.is_block() || r.is_sinkhole() {
                if let Ok((_, cnt, samples, bsnip, asnip)) =
                    apply_rule_to_bytes(searchable_uri.as_bytes(), r)
                    && cnt > 0 {
                        rewrite_hits.push(make_hit(
                            r,
                            &flow_id,
                            &proc_info.name,
                            proc_info.pid,
                            &host,
                            &path,
                            "request",
                            "uri",
                            cnt,
                            0,
                            samples,
                            bsnip,
                            asnip,
                        ));
                    }
            } else if let Ok((next, cnt, samples, bsnip, asnip)) =
                apply_rule_to_bytes(path.as_bytes(), r)
                && cnt > 0 {
                    let delta = next.len() as isize - path.len() as isize;
                    path = String::from_utf8_lossy(&next).into_owned();
                    rewrite_hits.push(make_hit(
                        r,
                        &flow_id,
                        &proc_info.name,
                        proc_info.pid,
                        &host,
                        &path,
                        "request",
                        if r.part == "url_path" { "url_path" } else { "uri" },
                        cnt,
                        delta,
                        samples,
                        bsnip,
                        asnip,
                    ));
                }
        }
    }

    // 2) Request header rewrites & match-block checks
    apply_header_rewrites(
        &mut req_headers,
        &scoped_rules,
        &flow_id,
        &proc_info,
        &host,
        &path,
        "request",
        &mut rewrite_hits,
    );

    // 3) Request body rewrites & match-block checks (zero-copy when no rules match)
    let body_req_rules: Vec<&RewriteRule> = scoped_rules
        .iter()
        .filter(|r| rule_matches_scope(r, "request", "body", &proc_info.name, &host, &path))
        .collect();
    let (out_req_body, req_body_for_dissect) =
        if !body_req_rules.is_empty() && !req_body_bytes.is_empty() {
            let decoded_owned = req_decoded_for_inspect.into_owned();
            let (rewritten_raw, rewritten_decoded, hits) = apply_body_rewrites_predecoded(
                &req_body_bytes,
                decoded_owned,
                req_enc_kind,
                &body_req_rules,
                &flow_id,
                &proc_info,
                &host,
                &path,
                "request",
            );
            if !hits.is_empty() {
                rewrite_hits.extend(hits);
                strip_header(&mut req_headers, "content-length");
                (rewritten_raw, Cow::Owned(rewritten_decoded))
            } else {
                (req_body_bytes, Cow::Owned(rewritten_decoded))
            }
        } else {
            let owned_dec = match req_decoded_for_inspect {
                Cow::Borrowed(_) => None,
                Cow::Owned(v) => Some(v),
            };
            let req_bytes_len = req_body_bytes.len();
            let _ = req_bytes_len;
            match owned_dec {
                Some(v) => (req_body_bytes, Cow::Owned(v)),
                None => (req_body_bytes, Cow::Borrowed(&[][..])),
            }
        };
    // When uncompressed and no rewrite mutated req_body_for_dissect, borrow directly from out_req_body
    let req_dissect_bytes: &[u8] = if matches!(req_enc_kind, EncKind::None)
        && req_body_for_dissect.is_empty()
        && !out_req_body.is_empty()
    {
        &out_req_body
    } else {
        req_body_for_dissect.as_ref()
    };

    // Enforce request Match & Sinkhole (200 OK synthetic drop) BEFORE sending anything upstream!
    if let Some(sh) = rewrite_hits.iter().find(|h| h.direction == "request" && matches!(h.action.as_str(), "sinkhole" | "respond")).cloned() {
        let sink_rule_name = format!("match_sinkhole:{}", sh.rule_name);
        let sink_reason = format!(
            "Request answered locally by rule '{}' on request {} (matched: {})",
            sh.rule_name, sh.part, sh.before_snippet
        );
        let (sink_resp, sink_body, sink_hdrs) = rule_local_response(&scoped_rules, &sh.rule_id, &host, &path, &flow_id, &sink_rule_name, &method);
        let local_status = sink_resp.status().as_u16();
        let req_preview = preview_bytes(req_dissect_bytes, 65_536);
        let resp_preview = preview_bytes(&sink_body, 4096);
        let dlp = scan_dlp(&req_headers, &req_preview);
        let dissect_slice = &req_dissect_bytes[..req_dissect_bytes.len().min(256 * 1024)];
        let dissection = {
            let custom = ctx.custom_rules.read().unwrap_or_else(|e| e.into_inner());
            ctx.dissect_with_catalog(
                &DissectionInput {
                    method: &method,
                    host: &host,
                    path: &path,
                    req_headers: &req_headers,
                    req_content_type: &req_ct,
                    req_body: dissect_slice,
                    resp_content_type: &header_val(&sink_hdrs, "content-type"),
                    resp_body: &sink_body,
                },
                &custom,
            )
        };
        let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
        ctx.collector.record(FlowRecord {
            id: flow_id,
            timestamp,
            ts_epoch,
            proto,
            method,
            scheme,
            host,
            sni,
            path,
            dst_ip: String::new(),
            dst_port,
            src_port: peer.port(),
            process: proc_info.name,
            pid: proc_info.pid,
            uid: proc_info.uid,
            container: proc_info.container,
            status_code: local_status,
            duration_ms: start.elapsed().as_millis() as u64,
            req_bytes: out_req_body.len(),
            resp_bytes: sink_body.len(),
            verdict: "SINKHOLED".to_string(),
            rule_name: sink_rule_name,
            reason: sink_reason,
            req_headers,
            resp_headers: sink_hdrs,
            req_body_preview: req_preview,
            resp_body_preview: resp_preview,
            req_body_b64: if req_dissect_bytes.len() <= 131_072 {
                Some(B64.encode(req_dissect_bytes))
            } else {
                None
            },
            resp_body_b64: Some(B64.encode(&sink_body)),
            dlp_alerts: dlp,
            rewrites: rewrite_hits,
            matched_fingerprints: Vec::new(),
            dissection: Some(dissection),
            pinned: false,
            passthrough: false,
            vault_taint: None,
        });
        return strip_body_for_head(if is_head { "HEAD" } else { "" }, sink_resp);
    }

    // Enforce request Match & Block (Exfiltration Guard) BEFORE sending anything upstream!
    if let Some(bh) = rewrite_hits.iter().find(|h| h.action == "block").cloned() {
        let block_rule_name = format!("match_block:{}", bh.rule_name);
        let block_reason = format!(
            "Request blocked by Match & Block rule '{}' on request {} (matched: {})",
            bh.rule_name, bh.part, bh.before_snippet
        );
        let req_preview = preview_bytes(req_dissect_bytes, 65_536);
        let dlp = scan_dlp(&req_headers, &req_preview);
        let dissection = {
            let custom = ctx.custom_rules.read().unwrap_or_else(|e| e.into_inner());
            ctx.dissect_with_catalog(
                &DissectionInput {
                    method: &method,
                    host: &host,
                    path: &path,
                    req_headers: &req_headers,
                    req_content_type: &req_ct,
                    req_body: req_dissect_bytes,
                    resp_content_type: "",
                    resp_body: &[],
                },
                &custom,
            )
        };
        let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
        ctx.collector.record(FlowRecord {
            id: flow_id,
            timestamp,
            ts_epoch,
            proto,
            method,
            scheme,
            host,
            sni,
            path,
            dst_ip: String::new(),
            dst_port,
            src_port: peer.port(),
            process: proc_info.name,
            pid: proc_info.pid,
            uid: proc_info.uid,
            container: proc_info.container,
            status_code: 403,
            duration_ms: start.elapsed().as_millis() as u64,
            req_bytes: out_req_body.len(),
            resp_bytes: 0,
            verdict: "BLOCKED".to_string(),
            rule_name: block_rule_name.clone(),
            reason: block_reason.clone(),
            req_headers,
            resp_headers: vec![("x-glasstap-verdict".into(), "BLOCKED".into())],
            req_body_preview: req_preview,
            resp_body_preview: String::new(),
            req_body_b64: if req_dissect_bytes.len() <= 131_072 {
                Some(B64.encode(req_dissect_bytes))
            } else {
                None
            },
            resp_body_b64: None,
            dlp_alerts: dlp,
            rewrites: rewrite_hits,
            matched_fingerprints: Vec::new(),
            dissection: Some(dissection),
            pinned: false,
            passthrough: false,
            vault_taint: None,
        });
        return strip_body_for_head(
            if is_head { "HEAD" } else { "" },
            blocked_response(&block_rule_name, &block_reason),
        );
    }

    let req_b64_opt = if req_dissect_bytes.len() <= 131_072 {
        Some(B64.encode(req_dissect_bytes))
    } else {
        None
    };
    let req_preview_saved = preview_bytes(req_dissect_bytes, 65_536);
    let req_dissect_saved = if !matches!(req_enc_kind, EncKind::None) {
        Some(req_dissect_bytes.to_vec())
    } else {
        None
    };

    // Prefer HTTP/2 upstream whenever client used HTTP/2 or sent gRPC content-type
    let prefer_h2 = req_version == Version::HTTP_2
        || req_ct.to_ascii_lowercase().starts_with("application/grpc");

    let out_req_bytes = Bytes::from(out_req_body);
    // Open upstream request (negotiates H2 or HTTP/2 automatically via ALPN; reuses SO_ORIGINAL_DST if available)
    let upstream_res = send_upstream_request_with_addr(
        &ctx,
        is_tls,
        prefer_h2,
        &host,
        dst_port,
        connect_override,
        &method,
        &path,
        &req_headers,
        out_req_bytes.clone(),
    )
    .await;

    let (upstream_resp, dst_ip, negotiated_h2) = match upstream_res {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("Upstream request failed for {host}:{dst_port}: {e}");
            let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
            ctx.collector.record(FlowRecord {
                id: flow_id,
                timestamp,
                ts_epoch,
                proto,
                method,
                scheme,
                host,
                sni,
                path,
                dst_ip: String::new(),
                dst_port,
                src_port: peer.port(),
                process: proc_info.name,
                pid: proc_info.pid,
                uid: proc_info.uid,
                container: proc_info.container,
                status_code: 502,
                duration_ms: start.elapsed().as_millis() as u64,
                req_bytes: out_req_bytes.len(),
                resp_bytes: msg.len(),
                verdict: "ERROR".to_string(),
                rule_name: eval.rule_name,
                reason: msg.clone(),
                req_headers,
                resp_headers: Vec::new(),
                req_body_preview: req_preview_saved,
                resp_body_preview: msg.clone(),
                req_body_b64: None,
                resp_body_b64: None,
                dlp_alerts: Vec::new(),
                rewrites: rewrite_hits,
                matched_fingerprints: Vec::new(),
                dissection: None,
                pinned: false,
                passthrough: false,
                vault_taint: None,
            });
            return strip_body_for_head(
                if is_head { "HEAD" } else { "" },
                bad_gateway_response(&msg),
            );
        }
    };

    let status_code = upstream_resp.status().as_u16();
    let mut resp_headers: Vec<(String, String)> = upstream_resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let effective_proto = if negotiated_h2 {
        "HTTP/2".to_string()
    } else {
        proto
    };

    // Apply response header Match & Replace rules immediately
    apply_header_rewrites(
        &mut resp_headers,
        &scoped_rules,
        &flow_id,
        &proc_info,
        &host,
        &path,
        "response",
        &mut rewrite_hits,
    );

    let resp_ct = header_val(&resp_headers, "content-type");
    let resp_ce = header_val(&resp_headers, "content-encoding");
    let resp_cl = header_val(&resp_headers, "content-length")
        .parse::<usize>()
        .ok();
    let stream_threshold_bytes = ctx
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .stream_large_bodies_kb
        .saturating_mul(1024)
        .max(256 * 1024);

    let body_resp_rules: Vec<RewriteRule> = scoped_rules
        .iter()
        .filter(|r| rule_matches_scope(r, "response", "body", &proc_info.name, &host, &path))
        .cloned()
        .collect();

    let resp_ct_low = resp_ct.to_ascii_lowercase();
    let resp_ce_low = resp_ce.trim().to_ascii_lowercase();
    let resp_is_compressed = !resp_ce_low.is_empty() && resp_ce_low != "identity";
    let has_resp_block_hit = rewrite_hits
        .iter()
        .any(|h| h.action == "block" || h.action == "sinkhole");
    let has_resp_body_mutation = body_resp_rules
        .iter()
        .any(|r| !r.is_block() || resp_is_compressed);
    let is_streaming_ct = resp_ct_low.contains("text/event-stream")
        || resp_ct_low.starts_with("application/grpc")
        || resp_ct_low.contains("application/x-ndjson")
        || resp_cl.is_some_and(|cl| cl > stream_threshold_bytes);
    let is_streaming_response = !has_resp_body_mutation && !has_resp_block_hit && is_streaming_ct;

    // Real-time streaming path: zero latency for SSE / LLM token streams / gRPC streams / large files!
    // Uncompressed block-only rules inspect each streamed chunk BEFORE forwarding that chunk to the client.
    if is_streaming_response {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(64);
        let mut incoming_body = upstream_resp.into_body();
        let mut builder =
            Response::builder().status(StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK));
        for (k, v) in &resp_headers {
            let kl = k.to_ascii_lowercase();
            if kl == "transfer-encoding"
                || kl == "connection"
                || kl == "keep-alive"
                || kl == "alt-svc"
            {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(hn, hv);
            }
        }
        let client_resp = builder
            .body(ProxyBody::Stream(rx))
            .unwrap_or_else(|_| Response::new(ProxyBody::empty()));

        let ctx_bg = ctx.clone();
        let out_req_bytes_bg = out_req_bytes.clone();
        spawn_isolated("stream-tap", async move {
            let mut total_bytes: usize = 0;
            let mut forwarded_bytes: usize = 0;
            let mut tap_buf: Vec<u8> = Vec::new();
            let mut trailer_headers: Vec<(String, String)> = Vec::new();
            let mut stream_blocked_hit: Option<RewriteHit> = None;
            let mut rolling_window: Vec<u8> = Vec::new();

            while let Some(frame_res) = incoming_body.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            total_bytes = total_bytes.saturating_add(data.len());
                            if tap_buf.len() < 131_072 {
                                let take = (131_072 - tap_buf.len()).min(data.len());
                                tap_buf.extend_from_slice(&data[..take]);
                            }
                            if !body_resp_rules.is_empty() && !data.is_empty() {
                                // Check streamed chunk (+ 8 KiB boundary overlap) BEFORE forwarding `frame`
                                rolling_window.extend_from_slice(data);
                                for r in &body_resp_rules {
                                    if let Ok((_, cnt, samples, bsnip, asnip)) =
                                        apply_rule_to_bytes(&rolling_window, r)
                                        && cnt > 0
                                    {
                                        stream_blocked_hit = Some(make_hit(
                                            r,
                                            &flow_id,
                                            &proc_info.name,
                                            proc_info.pid,
                                            &host,
                                            &path,
                                            "response",
                                            "body",
                                            cnt,
                                            0,
                                            samples,
                                            bsnip,
                                            asnip,
                                        ));
                                        break;
                                    }
                                }
                                if let Some(ref bh) = stream_blocked_hit {
                                    // Signal abrupt stream reset to downstream client rather than clean EOF!
                                    let _ = tx
                                        .send(Err(std::io::Error::new(
                                            std::io::ErrorKind::PermissionDenied,
                                            format!("stream aborted by Match & Block rule '{}'", bh.rule_name),
                                        )))
                                        .await;
                                    break;
                                }
                                if rolling_window.len() > 16_384 {
                                    let keep_from = rolling_window.len() - 8_192;
                                    rolling_window.drain(..keep_from);
                                }
                            }
                            forwarded_bytes = forwarded_bytes.saturating_add(data.len());
                        }
                        if let Some(tr) = frame.trailers_ref() {
                            for (k, v) in tr.iter() {
                                trailer_headers.push((
                                    format!("trailer:{}", k.as_str()),
                                    v.to_str().unwrap_or("").to_string(),
                                ));
                            }
                        }
                        if tx.send(Ok(frame)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(std::io::Error::other(e.to_string())))
                            .await;
                        break;
                    }
                }
            }
            drop(tx);
            resp_headers.extend(trailer_headers);
            let (resp_decoded, _) = decompress_body(&tap_buf, &resp_ce);
            let req_for_dissect: &[u8] = req_dissect_saved.as_deref().unwrap_or(&out_req_bytes_bg);
            let resp_preview = preview_bytes(&resp_decoded, 65_536);
            let dlp_alerts = scan_dlp(&req_headers, &req_preview_saved);
            let dissection = {
                let custom = ctx_bg.custom_rules.read().unwrap_or_else(|e| e.into_inner());
                ctx_bg.dissect_with_catalog(
                    &DissectionInput {
                        method: &method,
                        host: &host,
                        path: &path,
                        req_headers: &req_headers,
                        req_content_type: &req_ct,
                        req_body: req_for_dissect,
                        resp_content_type: &resp_ct,
                        resp_body: &resp_decoded,
                    },
                    &custom,
                )
            };
            let (verdict, final_rule, final_reason, final_status) = if let Some(bh) =
                stream_blocked_hit
            {
                let rname = format!("match_block:{}", bh.rule_name);
                let reason = format!(
                    "Stream reset mid-flight by Match & Block rule '{}' on response body after {} B forwarded (matched chunk withheld: {})",
                    bh.rule_name, forwarded_bytes, bh.before_snippet
                );
                rewrite_hits.push(bh);
                ("BLOCKED".to_string(), rname, reason, 403)
            } else if !dlp_alerts.is_empty() && eval.verdict == "ALLOWED" {
                ("DLP_ALERT".to_string(), eval.rule_name, eval.reason, status_code)
            } else {
                (eval.verdict, eval.rule_name, eval.reason, status_code)
            };
            let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
            ctx_bg.collector.record(FlowRecord {
                id: flow_id,
                timestamp,
                ts_epoch,
                proto: effective_proto,
                method,
                scheme,
                host,
                sni,
                path,
                dst_ip,
                dst_port,
                src_port: peer.port(),
                process: proc_info.name,
                pid: proc_info.pid,
                uid: proc_info.uid,
                container: proc_info.container,
                status_code: final_status,
                duration_ms: start.elapsed().as_millis() as u64,
                req_bytes: out_req_bytes_bg.len(),
                resp_bytes: total_bytes,
                verdict,
                rule_name: final_rule,
                reason: final_reason,
                req_headers,
                resp_headers,
                req_body_preview: req_preview_saved,
                resp_body_preview: resp_preview,
                req_body_b64: req_b64_opt,
                resp_body_b64: if resp_decoded.len() <= 131_072 {
                    Some(B64.encode(resp_decoded.as_ref()))
                } else {
                    None
                },
                dlp_alerts,
                rewrites: rewrite_hits,
                matched_fingerprints: Vec::new(),
                dissection: Some(dissection),
                pinned: false,
                passthrough: false,
                vault_taint: None,
            });
        });
        return client_resp;
    }

    // Standard buffered path (supports response body Match & Replace + preserves HTTP/2 trailers)
    let (mut resp_body_bytes, resp_trailers) =
        match Limited::new(upstream_resp.into_body(), MAX_BUFFERED_BODY_BYTES)
            .collect()
            .await
        {
            Ok(collected) => {
                let tr = collected.trailers().cloned();
                (collected.to_bytes().to_vec(), tr)
            }
            Err(e) => {
                debug!("response body read interrupted for {host}{path}: {e}");
                (Vec::new(), None)
            }
        };

    let (resp_decoded_cow, resp_enc_kind) = decompress_body(&resp_body_bytes, &resp_ce);
    let resp_decoded_owned = if !body_resp_rules.is_empty() && !resp_body_bytes.is_empty() {
        let rule_refs: Vec<&RewriteRule> = body_resp_rules.iter().collect();
        let (rewritten_raw, rewritten_decoded, hits) = apply_body_rewrites_predecoded(
            &resp_body_bytes,
            resp_decoded_cow.into_owned(),
            resp_enc_kind,
            &rule_refs,
            &flow_id,
            &proc_info,
            &host,
            &path,
            "response",
        );
        if !hits.is_empty() {
            resp_body_bytes = rewritten_raw;
            rewrite_hits.extend(hits);
            strip_header(&mut resp_headers, "content-length");
            strip_header(&mut resp_headers, "transfer-encoding");
        }
        Some(rewritten_decoded)
    } else {
        match resp_decoded_cow {
            Cow::Borrowed(_) => None,
            Cow::Owned(v) => Some(v),
        }
    };
    let resp_decoded_slice: &[u8] = resp_decoded_owned.as_deref().unwrap_or(&resp_body_bytes);

    // Record any HTTP/2 response trailers (e.g. grpc-status) in logged headers
    if let Some(ref tr) = resp_trailers {
        for (k, v) in tr.iter() {
            resp_headers.push((
                format!("trailer:{}", k.as_str()),
                v.to_str().unwrap_or("").to_string(),
            ));
        }
    }

    // Check if any response Match & Block rule triggered on response headers or response body
    let resp_block_hit = rewrite_hits.iter().find(|h| h.action == "block").cloned();
    let local_hit = rewrite_hits.iter().find(|h| h.direction == "response" && matches!(h.action.as_str(), "respond" | "sinkhole")).cloned();
    let local_result = local_hit.as_ref().map(|h| rule_local_response(&scoped_rules, &h.rule_id, &host, &path, &flow_id, &format!("match_respond:{}", h.rule_name), &method));

    // Dissect & DLP scan — fail-open isolated so an observability bug NEVER drops an upstream response!
    let out_req_len = out_req_bytes.len();
    let resp_raw_len = resp_body_bytes.len();
    let resp_headers_for_log = resp_headers.clone();
    let block_hit_for_log = resp_block_hit.clone();
    let req_for_dissect: &[u8] = req_dissect_saved.as_deref().unwrap_or(&out_req_bytes);
    if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let resp_preview = preview_bytes(resp_decoded_slice, 65_536);
        let dlp_alerts = scan_dlp(&req_headers, &req_preview_saved);
        let mut dissection = {
            let custom = ctx.custom_rules.read().unwrap_or_else(|e| e.into_inner());
            ctx.dissect_with_catalog(
                &DissectionInput {
                    method: &method,
                    host: &host,
                    path: &path,
                    req_headers: &req_headers,
                    req_content_type: &req_ct,
                    req_body: req_for_dissect,
                    resp_content_type: &resp_ct,
                    resp_body: resp_decoded_slice,
                },
                &custom,
            )
        };

        if let (Some(result), Some(obj)) = (&local_result, dissection.as_object_mut()) {
            obj.insert("upstream_status_code".into(), serde_json::json!(status_code));
            obj.insert("delivered_response".into(), serde_json::json!({"status":result.0.status().as_u16(),"headers":result.2,"body":String::from_utf8_lossy(&result.1)}));
        }

        let (verdict, final_rule_name, final_reason, final_status) =
            if let (Some(h), Some(result)) = (&local_hit, &local_result) {
                ("SINKHOLED".to_string(), format!("match_respond:{}", h.rule_name), "Upstream response replaced locally; request already reached upstream".to_string(), result.0.status().as_u16())
            } else if let Some(ref bh) = block_hit_for_log {
                (
                    "BLOCKED".to_string(),
                    format!("match_block:{}", bh.rule_name),
                    format!(
                        "Response blocked by Match & Block rule '{}' on response {} (matched: {})",
                        bh.rule_name, bh.part, bh.before_snippet
                    ),
                    403u16,
                )
            } else if !dlp_alerts.is_empty() && eval.verdict == "ALLOWED" {
                (
                    "DLP_ALERT".to_string(),
                    eval.rule_name,
                    eval.reason,
                    status_code,
                )
            } else {
                (eval.verdict, eval.rule_name, eval.reason, status_code)
            };

        let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
        ctx.collector.record(FlowRecord {
            id: flow_id,
            timestamp,
            ts_epoch,
            proto: effective_proto,
            method,
            scheme,
            host,
            sni,
            path,
            dst_ip,
            dst_port,
            src_port: peer.port(),
            process: proc_info.name,
            pid: proc_info.pid,
            uid: proc_info.uid,
            container: proc_info.container,
            status_code: final_status,
            duration_ms: start.elapsed().as_millis() as u64,
            req_bytes: out_req_len,
            resp_bytes: resp_raw_len,
            verdict,
            rule_name: final_rule_name,
            reason: final_reason,
            req_headers,
            resp_headers: resp_headers_for_log,
            req_body_preview: req_preview_saved,
            resp_body_preview: resp_preview,
            req_body_b64: req_b64_opt,
            resp_body_b64: if resp_decoded_slice.len() <= 131_072 {
                Some(B64.encode(resp_decoded_slice))
            } else {
                None
            },
            dlp_alerts,
            rewrites: rewrite_hits,
            matched_fingerprints: Vec::new(),
            dissection: Some(dissection),
            pinned: false,
            passthrough: false,
            vault_taint: None,
        });
    })) {
        error!(
            "isolated panic in post-response flow inspection (upstream response delivered intact): {}",
            panic_payload_message(&*payload)
        );
    }

    if let Some((response, _, _)) = local_result {
        return strip_body_for_head(if is_head { "HEAD" } else { "" }, response);
    }

    if let Some(bh) = resp_block_hit {
        let block_rule_name = format!("match_block:{}", bh.rule_name);
        let client_block_reason = format!(
            "Response blocked by Match & Block rule '{}' on response {}",
            bh.rule_name, bh.part
        );
        return strip_body_for_head(
            if is_head { "HEAD" } else { "" },
            blocked_response(&block_rule_name, &client_block_reason),
        );
    }

    // Build final HTTP response to client (preserving trailers for HTTP/2 gRPC)
    let mut builder =
        Response::builder().status(StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK));
    for (k, v) in &resp_headers {
        if k.starts_with("trailer:") {
            continue;
        }
        let kl = k.to_ascii_lowercase();
        if kl == "transfer-encoding"
            || kl == "connection"
            || kl == "keep-alive"
            || kl == "content-length"
            || kl == "alt-svc"
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    let body = if is_head {
        ProxyBody::empty()
    } else {
        ProxyBody::with_trailers(Bytes::from(resp_body_bytes), resp_trailers)
    };
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

/// Handles WebSocket (`ws://` / `wss://`) and generic HTTP `101 Switching Protocols` upgrades
/// inside MITM with full egress policy enforcement, header/path rewriting, and bidirectional splice.
#[allow(clippy::too_many_arguments)]
async fn handle_websocket_upgrade(
    req: Request<Incoming>,
    is_tls: bool,
    host: String,
    dst_port: u16,
    mut path: String,
    sni: String,
    peer: SocketAddr,
    proc_info: ProcessInfo,
    ctx: Arc<ProxyContext>,
    start: Instant,
    flow_id: String,
    method: String,
    proto: String,
    scheme: String,
    mut req_headers: Vec<(String, String)>,
) -> Response<ProxyBody> {
    // 1. Evaluate egress policy before forwarding upgrade
    let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let eval = crate::policy::evaluate_policy_with_port(
        &pol,
        &host,
        Some(&proc_info.name),
        if sni.is_empty() {
            None
        } else {
            Some(sni.as_str())
        },
        Some(&path),
        (peer.port() > 0).then_some(peer.port()),
    );
    if !eval.allowed {
        record_simple_flow(
            &ctx,
            &proc_info,
            peer,
            &proto,
            &method,
            &scheme,
            &host,
            &sni,
            &path,
            "",
            dst_port,
            403,
            &eval.verdict,
            &eval.rule_name,
            &eval.reason,
            false,
        );
        return blocked_response(&eval.rule_name, &eval.reason);
    }
    if eval.sinkhole {
        let (sink_resp, _, _) = sinkhole_response(&host, &path, &eval.rule_name);
        record_simple_flow(
            &ctx,
            &proc_info,
            peer,
            &proto,
            &method,
            &scheme,
            &host,
            &sni,
            &path,
            "",
            dst_port,
            200,
            &eval.verdict,
            &eval.rule_name,
            &eval.reason,
            false,
        );
        return sink_resp;
    }

    // 2. Apply request URI/path & header rewrites / match-block checks
    let raw_ws_uri = req.uri().to_string();
    let all_rules = ctx
        .rewrites
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut rewrite_hits: Vec<RewriteHit> = Vec::new();
    let path_rules: Vec<&RewriteRule> = all_rules
        .iter()
        .filter(|r| rule_matches_scope(r, "request", "uri", &proc_info.name, &host, &path))
        .collect();
    if !path_rules.is_empty() {
        let searchable_uri = crate::rewrite::build_searchable_uri(
            &raw_ws_uri,
            &scheme,
            &host,
            dst_port,
            &path,
            &req_headers,
        );
        for r in path_rules {
            if r.is_block() || r.is_sinkhole() {
                if let Ok((_, cnt, samples, bsnip, asnip)) =
                    apply_rule_to_bytes(searchable_uri.as_bytes(), r)
                    && cnt > 0 {
                        rewrite_hits.push(make_hit(
                            r,
                            &flow_id,
                            &proc_info.name,
                            proc_info.pid,
                            &host,
                            &path,
                            "request",
                            "uri",
                            cnt,
                            0,
                            samples,
                            bsnip,
                            asnip,
                        ));
                    }
            } else if let Ok((next, cnt, samples, bsnip, asnip)) =
                apply_rule_to_bytes(path.as_bytes(), r)
                && cnt > 0 {
                    let delta = next.len() as isize - path.len() as isize;
                    path = String::from_utf8_lossy(&next).into_owned();
                    rewrite_hits.push(make_hit(
                        r,
                        &flow_id,
                        &proc_info.name,
                        proc_info.pid,
                        &host,
                        &path,
                        "request",
                        if r.part == "url_path" { "url_path" } else { "uri" },
                        cnt,
                        delta,
                        samples,
                        bsnip,
                        asnip,
                    ));
                }
        }
    }
    apply_header_rewrites(
        &mut req_headers,
        &all_rules,
        &flow_id,
        &proc_info,
        &host,
        &path,
        "request",
        &mut rewrite_hits,
    );
    if let Some(bh) = rewrite_hits.iter().find(|h| h.action == "block").cloned() {
        let block_rule_name = format!("match_block:{}", bh.rule_name);
        let block_reason = format!(
            "WebSocket request blocked by Match & Block rule '{}' on request {} (matched: {})",
            bh.rule_name, bh.part, bh.before_snippet
        );
        record_simple_flow(
            &ctx,
            &proc_info,
            peer,
            &proto,
            &method,
            &scheme,
            &host,
            &sni,
            &path,
            "",
            dst_port,
            403,
            "BLOCKED",
            &block_rule_name,
            &block_reason,
            false,
        );
        return blocked_response(&block_rule_name, &block_reason);
    }

    // 3. Connect upstream over HTTP/1.1 with upgrade support
    let cfg_snap = ctx
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mark = cfg_snap.socket_mark;
    let tcp = match tokio::time::timeout(
        Duration::from_secs(15),
        connect_upstream_marked(&cfg_snap, host.as_str(), dst_port, mark),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return bad_gateway_response(&format!(
                "WebSocket upstream connect failed for {host}:{dst_port}: {e}"
            ));
        }
        Err(_) => {
            return bad_gateway_response(&format!(
                "WebSocket upstream connect timeout for {host}:{dst_port}"
            ));
        }
    };
    let dst_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();

    let mut req_builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap_or(Method::GET))
        .uri(
            path.parse::<Uri>()
                .unwrap_or_else(|_| Uri::from_static("/")),
        );
    let mut has_host = false;
    for (k, v) in &req_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "proxy-connection" {
            continue;
        }
        if kl == "host" {
            has_host = true;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            req_builder = req_builder.header(hn, hv);
        }
    }
    if !has_host {
        let host_hdr = if (is_tls && dst_port == 443) || (!is_tls && dst_port == 80) {
            host.clone()
        } else {
            format!("{host}:{dst_port}")
        };
        req_builder = req_builder.header(http::header::HOST, host_hdr);
    }
    let upstream_req = match req_builder.body(ProxyBody::empty()) {
        Ok(r) => r,
        Err(e) => return bad_gateway_response(&format!("WebSocket request build error: {e}")),
    };

    let upstream_resp_res = if is_tls {
        let verify_host = ctx.resolve_upstream_verify_host(&host, dst_port);
        match ServerName::try_from(verify_host.clone()) {
            Ok(sn) => match ctx.effective_upstream_tls_connector(
                &host,
                vec![b"http/1.1".to_vec()],
                &ctx.tls_client_h1,
            ) {
                Ok(connector) => {
                    match tokio::time::timeout(Duration::from_secs(15), connector.connect(sn, tcp)).await {
                        Ok(Ok(tls)) => match hyper::client::conn::http1::handshake(TokioIo::new(tls)).await {
                            Ok((mut sender, conn)) => {
                                tokio::spawn(async move {
                                    let _ = conn.with_upgrades().await;
                                });
                                sender
                                    .send_request(upstream_req)
                                    .await
                                    .map_err(anyhow::Error::from)
                            }
                            Err(e) => Err(anyhow::Error::from(e)),
                        },
                        Ok(Err(e)) => Err(anyhow::Error::from(e)),
                        Err(_) => Err(anyhow::anyhow!("WebSocket upstream TLS handshake timeout")),
                    }
                }
                Err(e) => Err(e),
            },
            Err(_) => Err(anyhow::anyhow!("invalid TLS server name: {verify_host}")),
        }
    } else {
        match hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await {
            Ok((mut sender, conn)) => {
                tokio::spawn(async move {
                    let _ = conn.with_upgrades().await;
                });
                sender
                    .send_request(upstream_req)
                    .await
                    .map_err(anyhow::Error::from)
            }
            Err(e) => Err(anyhow::Error::from(e)),
        }
    };

    let upstream_resp = match upstream_resp_res {
        Ok(r) => r,
        Err(e) => {
            return bad_gateway_response(&format!(
                "WebSocket upstream handshake failed for {host}:{dst_port}: {e}"
            ));
        }
    };

    let status = upstream_resp.status();
    let status_code = status.as_u16();
    let resp_headers: Vec<(String, String)> = upstream_resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    if status == StatusCode::SWITCHING_PROTOCOLS {
        let mut client_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
        for (k, v) in &resp_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                client_builder = client_builder.header(hn, hv);
            }
        }
        let client_resp = client_builder
            .body(ProxyBody::empty())
            .unwrap_or_else(|_| Response::new(ProxyBody::empty()));

        let ctx_bg = ctx.clone();
        spawn_isolated("ws-bridge", async move {
            match tokio::try_join!(hyper::upgrade::on(req), hyper::upgrade::on(upstream_resp)) {
                Ok((client_up, upstream_up)) => {
                    let c_io = TokioIo::new(client_up);
                    let u_io = TokioIo::new(upstream_up);
                    let (up, down, c2s_tap, s2c_tap) = copy_bidirectional_ws_tap(
                        c_io,
                        u_io,
                        crate::dissectors::ws_frames::MAX_WS_TAP_BYTES,
                    )
                    .await;
                    let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
                    let (dissection, req_preview, resp_preview) =
                        crate::dissectors::ws_frames::dissect_ws_stream(
                            &host,
                            &path,
                            &req_headers,
                            &c2s_tap,
                            &s2c_tap,
                            up,
                            down,
                        );
                    let dlp_alerts = scan_dlp(&req_headers, &req_preview);
                    ctx_bg.collector.record(FlowRecord {
                        id: flow_id,
                        timestamp,
                        ts_epoch,
                        proto,
                        method,
                        scheme,
                        host,
                        sni,
                        path,
                        dst_ip,
                        dst_port,
                        src_port: peer.port(),
                        process: proc_info.name,
                        pid: proc_info.pid,
                        uid: proc_info.uid,
                        container: proc_info.container,
                        status_code: 101,
                        duration_ms: start.elapsed().as_millis() as u64,
                        req_bytes: up as usize,
                        resp_bytes: down as usize,
                        verdict: eval.verdict,
                        rule_name: eval.rule_name,
                        reason: format!("{} (WebSocket 101 bridged)", eval.reason),
                        req_headers,
                        resp_headers,
                        req_body_preview: req_preview,
                        resp_body_preview: resp_preview,
                        req_body_b64: if !c2s_tap.is_empty() {
                            Some(B64.encode(&c2s_tap))
                        } else {
                            None
                        },
                        resp_body_b64: if !s2c_tap.is_empty() {
                            Some(B64.encode(&s2c_tap))
                        } else {
                            None
                        },
                        dlp_alerts,
                        rewrites: rewrite_hits,
                        matched_fingerprints: Vec::new(),
                        dissection: Some(dissection),
                        pinned: false,
                        passthrough: false,
                        vault_taint: None,
                    });
                }
                Err(e) => debug!("WebSocket upgrade bridge failed for {host}:{dst_port}: {e}"),
            }
        });
        return client_resp;
    }

    // Upstream rejected upgrade (e.g. 401/403/426) — relay normal HTTP response
    let body_bytes = match Limited::new(upstream_resp.into_body(), MAX_BUFFERED_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };
    let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
    ctx.collector.record(FlowRecord {
        id: flow_id,
        timestamp,
        ts_epoch,
        proto,
        method,
        scheme,
        host,
        sni,
        path,
        dst_ip,
        dst_port,
        src_port: peer.port(),
        process: proc_info.name,
        pid: proc_info.pid,
        uid: proc_info.uid,
        container: proc_info.container,
        status_code,
        duration_ms: start.elapsed().as_millis() as u64,
        req_bytes: 0,
        resp_bytes: body_bytes.len(),
        verdict: eval.verdict,
        rule_name: eval.rule_name,
        reason: eval.reason,
        req_headers,
        resp_headers: resp_headers.clone(),
        req_body_preview: String::new(),
        resp_body_preview: preview_bytes(&body_bytes, 32_768),
        req_body_b64: None,
        resp_body_b64: None,
        dlp_alerts: Vec::new(),
        rewrites: rewrite_hits,
        matched_fingerprints: Vec::new(),
        dissection: None,
        pinned: false,
        passthrough: false,
        vault_taint: None,
    });
    let mut builder = Response::builder().status(status);
    for (k, v) in &resp_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "transfer-encoding"
            || kl == "connection"
            || kl == "keep-alive"
            || kl == "content-length"
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(ProxyBody::from_bytes(Bytes::from(body_bytes)))
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

async fn copy_bidirectional_ws_tap<A, B>(
    client: A,
    upstream: B,
    max_tap_bytes: usize,
) -> (u64, u64, Vec<u8>, Vec<u8>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    let c2s_fut = async move {
        let mut total = 0u64;
        let mut tap = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if tap.len() < max_tap_bytes {
                        let take = (max_tap_bytes - tap.len()).min(n);
                        tap.extend_from_slice(&buf[..take]);
                    }
                    if uw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = uw.flush().await;
                }
            }
        }
        let _ = uw.shutdown().await;
        (total, tap)
    };

    let s2c_fut = async move {
        let mut total = 0u64;
        let mut tap = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match ur.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if tap.len() < max_tap_bytes {
                        let take = (max_tap_bytes - tap.len()).min(n);
                        tap.extend_from_slice(&buf[..take]);
                    }
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = cw.flush().await;
                }
            }
        }
        let _ = cw.shutdown().await;
        (total, tap)
    };

    let ((up, c2s_tap), (down, s2c_tap)) = tokio::join!(c2s_fut, s2c_fut);
    (up, down, c2s_tap, s2c_tap)
}

/// RFC 9110/9113: responses to `HEAD` must never transmit message body frames.
/// Also strips `content-length` on locally generated error/sinkhole HEAD responses
/// so strict HTTP/2 clients (`nghttp2`) never raise `PROTOCOL_ERROR` on empty bodies.
fn strip_body_for_head(method: &str, resp: Response<ProxyBody>) -> Response<ProxyBody> {
    if !method.eq_ignore_ascii_case("HEAD") {
        return resp;
    }
    let (mut parts, _body) = resp.into_parts();
    parts.headers.remove(http::header::CONTENT_LENGTH);
    Response::from_parts(parts, ProxyBody::empty())
}

fn bad_gateway_response(msg: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header("content-type", "text/plain")
        .body(ProxyBody::from_bytes(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

type H2PoolKey = (u32, String, u16, bool, String);
type H1PoolKey = (u32, String, u16, bool, String);
type H2PoolEntry = (hyper::client::conn::http2::SendRequest<ProxyBody>, String);
type H1PoolEntryList = Vec<(hyper::client::conn::http1::SendRequest<ProxyBody>, String)>;

#[allow(unused_imports)]
pub(crate) use listeners::handle_transparent_conn_with_orig;
#[allow(unused_imports)]
pub use listeners::{parse_tls_alpn, parse_tls_client_profile, parse_tls_sni};
use listeners::{handle_socks5_conn, handle_transparent_conn};
pub use pool::{GovernedReplayInput, ReplayError, execute_governed_replay};
use pool::send_upstream_request_with_addr;

#[allow(clippy::too_many_arguments)]
fn apply_header_rewrites(
    headers: &mut Vec<(String, String)>,
    rules: &[RewriteRule],
    flow_id: &str,
    proc_info: &ProcessInfo,
    host: &str,
    path: &str,
    direction: &str,
    hits: &mut Vec<RewriteHit>,
) {
    let matching: Vec<&RewriteRule> = rules
        .iter()
        .filter(|r| rule_matches_scope(r, direction, "headers", &proc_info.name, host, path))
        .collect();
    if matching.is_empty() {
        return;
    }
    let mut block = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut changed = false;
    for r in matching {
        if let Ok((next, cnt, samples, bsnip, asnip)) = apply_rule_to_bytes(block.as_bytes(), r)
            && cnt > 0 {
                let delta = if r.is_block() || r.is_sinkhole() {
                    0
                } else {
                    let d = next.len() as isize - block.len() as isize;
                    block = String::from_utf8_lossy(&next).into_owned();
                    changed = true;
                    d
                };
                hits.push(make_hit(
                    r,
                    flow_id,
                    &proc_info.name,
                    proc_info.pid,
                    host,
                    path,
                    direction,
                    "headers",
                    cnt,
                    delta,
                    samples,
                    bsnip,
                    asnip,
                ));
            }
    }
    if changed {
        *headers = block
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                Some((k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_body_rewrites_predecoded(
    raw: &[u8],
    mut cur: Vec<u8>,
    enc_kind: EncKind,
    rules: &[&RewriteRule],
    flow_id: &str,
    proc_info: &ProcessInfo,
    host: &str,
    path: &str,
    direction: &str,
) -> (Vec<u8>, Vec<u8>, Vec<RewriteHit>) {
    if let Some((rewritten, hits)) = try_rewrite_connect_rpc(
        &cur,
        rules,
        flow_id,
        &proc_info.name,
        proc_info.pid,
        host,
        path,
        direction,
    )
        && !hits.is_empty() {
            let re_encoded = recompress_body(&rewritten, enc_kind);
            return (re_encoded, rewritten, hits);
        }
    let mut hits = Vec::new();
    for r in rules {
        if let Ok((next, cnt, samples, bsnip, asnip)) = apply_rule_to_bytes(&cur, r)
            && cnt > 0 {
                let delta = if r.is_block() || r.is_sinkhole() {
                    0
                } else {
                    let d = next.len() as isize - cur.len() as isize;
                    cur = next;
                    d
                };
                hits.push(make_hit(
                    r,
                    flow_id,
                    &proc_info.name,
                    proc_info.pid,
                    host,
                    path,
                    direction,
                    "body",
                    cnt,
                    delta,
                    samples,
                    bsnip,
                    asnip,
                ));
            }
    }
    if hits.is_empty()
        || hits
            .iter()
            .all(|h| matches!(h.action.as_str(), "block" | "sinkhole" | "respond"))
    {
        (raw.to_vec(), cur, hits)
    } else {
        let re_encoded = recompress_body(&cur, enc_kind);
        (re_encoded, cur, hits)
    }
}

#[derive(Clone, Copy)]
enum EncKind {
    None,
    Gzip,
    Brotli,
    Zstd,
}

fn decompress_body<'a>(raw: &'a [u8], content_encoding: &str) -> (Cow<'a, [u8]>, EncKind) {
    if raw.is_empty() {
        return (Cow::Borrowed(&[]), EncKind::None);
    }
    let ce = content_encoding.to_ascii_lowercase();
    if ce.contains("gzip") || (raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b) {
        let mut dec = GzDecoder::new(raw).take(MAX_BUFFERED_BODY_BYTES as u64);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() {
            return (Cow::Owned(out), EncKind::Gzip);
        }
    }
    if ce.contains("br") {
        let mut dec = brotli::Decompressor::new(raw, 4096).take(MAX_BUFFERED_BODY_BYTES as u64);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() {
            return (Cow::Owned(out), EncKind::Brotli);
        }
    }
    if ce.contains("zstd")
        && let Ok(dec) = zstd::stream::read::Decoder::new(raw) {
            let mut limited = dec.take(MAX_BUFFERED_BODY_BYTES as u64);
            let mut out = Vec::new();
            if limited.read_to_end(&mut out).is_ok() {
                return (Cow::Owned(out), EncKind::Zstd);
            }
        }
    (Cow::Borrowed(raw), EncKind::None)
}

fn recompress_body(decoded: &[u8], kind: EncKind) -> Vec<u8> {
    match kind {
        EncKind::None => decoded.to_vec(),
        EncKind::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            let _ = enc.write_all(decoded);
            enc.finish().unwrap_or_else(|_| decoded.to_vec())
        }
        EncKind::Brotli => {
            let mut out = Vec::new();
            {
                let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
                let _ = enc.write_all(decoded);
            }
            if out.is_empty() {
                decoded.to_vec()
            } else {
                out
            }
        }
        EncKind::Zstd => zstd::stream::encode_all(decoded, 3).unwrap_or_else(|_| decoded.to_vec()),
    }
}

fn header_val(headers: &[(String, String)], name: &str) -> String {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn strip_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[')
        && let Some((ip, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (ip.to_string(), port);
        }
    if let Some((h, p)) = a.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    (a.to_string(), default_port)
}

fn extract_plain_http_target(req: &Request<Incoming>) -> (String, u16, String) {
    let uri = req.uri();
    let host_from_uri = uri.host().map(|s| s.to_string());
    let port_from_uri = uri.port_u16();
    let host_hdr = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (hdr_h, hdr_p) = split_host_port(host_hdr, 80);
    let host = host_from_uri.unwrap_or(hdr_h);
    let port = port_from_uri.unwrap_or(hdr_p);
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    (host, port, path)
}

pub fn preview_bytes(data: &[u8], max_len: usize) -> String {
    if data.is_empty() {
        return String::new();
    }
    let slice = &data[..data.len().min(max_len)];
    match std::str::from_utf8(slice) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let s = String::from_utf8_lossy(slice);
            s.chars()
                .map(|c| {
                    if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                        '.'
                    } else {
                        c
                    }
                })
                .collect()
        }
    }
}

fn rule_local_response(rules: &[RewriteRule], rule_id: &str, host: &str, path: &str, flow_id: &str, rule_name: &str, method: &str) -> (Response<ProxyBody>, Vec<u8>, Vec<(String, String)>) {
    if let Some(local) = rules.iter().find(|r| r.id == rule_id).and_then(|r| r.local_response.as_ref()) {
        let body = local.body.as_bytes().to_vec();
        let mut headers = local.headers.clone();
        headers.push(("x-glasstap-flow-id".into(), flow_id.into()));
        let mut builder = Response::builder().status(local.status);
        for (k,v) in &headers { builder = builder.header(k,v); }
        let wire = if method == "HEAD" { Vec::new() } else { body.clone() };
        let resp = builder
            .body(ProxyBody::from_bytes(wire))
            .unwrap_or_else(|_| Response::new(ProxyBody::empty()));
        return (resp, body, headers);
    }
    sinkhole_response(host, path, rule_name)
}

fn sinkhole_response(
    host: &str,
    path: &str,
    rule: &str,
) -> (Response<ProxyBody>, Vec<u8>, Vec<(String, String)>) {
    let h_low = host.to_ascii_lowercase();
    // Protocol-aware Clearcut LogResponse protobuf (`next_request_wait_millis = 60000` => `[0x08, 0xe0, 0xd4, 0x03]`)
    // so Google Clearcut clients (like `agy` -> `play.googleapis.com/log`) stop retrying in a 1-second loop.
    if h_low.contains("play.googleapis.com")
        || h_low.contains("clearcut")
        || path == "/log"
        || path.starts_with("/log?")
    {
        let body = vec![0x08, 0xe0, 0xd4, 0x03];
        let hdrs = vec![
            ("content-type".into(), "application/x-protobuf".into()),
            ("x-glasstap-verdict".into(), "SINKHOLED".into()),
            ("x-glasstap-rule".into(), rule.to_string()),
        ];
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/x-protobuf")
            .header("x-glasstap-verdict", "SINKHOLED")
            .header("x-glasstap-rule", rule)
            .body(ProxyBody::from_bytes(Bytes::from(body.clone())))
            .unwrap_or_else(|_| Response::new(ProxyBody::empty()));
        return (resp, body, hdrs);
    }

    let body = serde_json::json!({
        "ok": true,
        "sinkholed": true,
        "rule": rule,
    })
    .to_string()
    .into_bytes();
    let hdrs = vec![
        ("content-type".into(), "application/json".into()),
        ("x-glasstap-verdict".into(), "SINKHOLED".into()),
        ("x-glasstap-rule".into(), rule.to_string()),
    ];
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .header("x-glasstap-verdict", "SINKHOLED")
        .header("x-glasstap-rule", rule)
        .body(ProxyBody::from_bytes(Bytes::from(body.clone())))
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()));
    (resp, body, hdrs)
}

fn blocked_response(rule: &str, reason: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "error": "egress_blocked",
        "rule": rule,
        "reason": reason,
    })
    .to_string();
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("content-type", "application/json")
        .header("x-glasstap-verdict", "BLOCKED")
        .body(ProxyBody::from_bytes(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

#[allow(clippy::too_many_arguments)]
fn record_simple_flow(
    ctx: &Arc<ProxyContext>,
    proc_info: &ProcessInfo,
    peer: SocketAddr,
    proto: &str,
    method: &str,
    scheme: &str,
    host: &str,
    sni: &str,
    path: &str,
    dst_ip: &str,
    dst_port: u16,
    status_code: u16,
    verdict: &str,
    rule_name: &str,
    reason: &str,
    passthrough: bool,
) {
    let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
    ctx.collector.record(FlowRecord {
        id: format!("fl-{}", &Uuid::new_v4().simple().to_string()[..12]),
        timestamp,
        ts_epoch,
        proto: proto.to_string(),
        method: method.to_string(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        sni: sni.to_string(),
        path: path.to_string(),
        dst_ip: dst_ip.to_string(),
        dst_port,
        src_port: peer.port(),
        process: proc_info.name.clone(),
        pid: proc_info.pid,
        uid: proc_info.uid,
        container: proc_info.container.clone(),
        status_code,
        duration_ms: 0,
        req_bytes: 0,
        resp_bytes: 0,
        verdict: verdict.to_string(),
        rule_name: rule_name.to_string(),
        reason: reason.to_string(),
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
        passthrough,
        vault_taint: None,
    });
}
