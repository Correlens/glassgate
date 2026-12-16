use super::*;

// Upstream keep-alive pools live per ProxyContext inside ctx.pools.

fn evict_pool_excess<K, V>(map: &DashMap<K, V>, max_entries: usize, batch: usize)
where
    K: Eq + std::hash::Hash + Clone,
{
    if map.len() <= max_entries {
        return;
    }
    let keys: Vec<K> = map.iter().take(batch).map(|e| e.key().clone()).collect();
    for k in keys {
        map.remove(&k);
    }
}

/// Opens (or reuses a pooled keep-alive/multiplexed) upstream connection and sends the
/// HTTP/1.1 or HTTP/2 (including native gRPC) request.
/// Returns `(Response<Incoming>, dst_ip, negotiated_h2)` so the caller can stream or buffer.
#[allow(clippy::too_many_arguments)]
pub struct GovernedReplayInput {
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub prefer_h2: Option<bool>,
    pub source_reason: String,
}

pub struct GovernedReplayOutput {
    pub status_code: u16,
    pub dst_ip: String,
    pub negotiated_h2: bool,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_preview: String,
    pub body_b64: Option<String>,
    pub dissection: serde_json::Value,
}

#[derive(Debug)]
pub enum ReplayError {
    SelfLoop(String),
    PolicyBlocked(String),
    Upstream(String),
}

pub async fn execute_governed_replay(
    ctx: &Arc<ProxyContext>,
    inp: GovernedReplayInput,
) -> std::result::Result<GovernedReplayOutput, ReplayError> {
    let is_tls = inp.scheme.eq_ignore_ascii_case("https")
        || inp.scheme.eq_ignore_ascii_case("wss")
        || inp.port == 443;
    {
        let cfg_snap = ctx
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if is_self_control_or_proxy_target(&cfg_snap, &inp.host, inp.port) {
            return Err(ReplayError::SelfLoop(format!(
                "Refused self-proxy replay loop targeting {}:{}",
                inp.host, inp.port
            )));
        }
    }
    let eval = {
        let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner());
        evaluate_policy(
            &pol,
            &inp.host,
            Some("ggate-replay"),
            is_tls.then_some(inp.host.as_str()),
            Some(&inp.path),
        )
    };
    let req_preview = preview_bytes(&inp.body, 65_536);
    let dlp_alerts = scan_dlp(&inp.headers, &req_preview);
    if !eval.allowed {
        let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
        ctx.collector.record(FlowRecord {
            id: format!("fl-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            timestamp,
            ts_epoch,
            proto: "HTTP/1.1".to_string(),
            method: inp.method,
            scheme: inp.scheme,
            host: inp.host,
            sni: String::new(),
            path: inp.path,
            dst_ip: String::new(),
            dst_port: inp.port,
            src_port: 0,
            process: "ggate-replay".to_string(),
            pid: std::process::id(),
            uid: None,
            container: None,
            status_code: 403,
            duration_ms: 0,
            req_bytes: inp.body.len(),
            resp_bytes: 0,
            verdict: "BLOCKED".to_string(),
            rule_name: eval.rule_name.clone(),
            reason: eval.reason.clone(),
            req_headers: inp.headers,
            resp_headers: Vec::new(),
            req_body_preview: req_preview,
            resp_body_preview: String::new(),
            req_body_b64: None,
            resp_body_b64: None,
            dlp_alerts,
            rewrites: Vec::new(),
            matched_fingerprints: Vec::new(),
            dissection: None,
            pinned: false,
            passthrough: false,
        });
        return Err(ReplayError::PolicyBlocked(format!(
            "Replay blocked by egress policy ({}): {}",
            eval.rule_name, eval.reason
        )));
    }

    let req_ct = inp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let req_ct_l = req_ct.to_ascii_lowercase();
    let prefer_h2 = inp.prefer_h2.unwrap_or_else(|| {
        req_ct_l.contains("application/grpc") || req_ct_l.contains("application/connect+")
    });

    let started = Instant::now();
    let (resp, dst_ip, negotiated_h2) = send_upstream_request(
        ctx,
        is_tls,
        prefer_h2,
        &inp.host,
        inp.port,
        &inp.method,
        &inp.path,
        &inp.headers,
        inp.body.clone(),
    )
    .await
    .map_err(|e| ReplayError::Upstream(e.to_string()))?;

    let status_code = resp.status().as_u16();
    let mut resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let (body_bytes, trailers) = match Limited::new(resp.into_body(), MAX_BUFFERED_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => {
            let tr = c.trailers().cloned();
            (c.to_bytes().to_vec(), tr)
        }
        Err(_) => (Vec::new(), None),
    };
    if let Some(ref tr) = trailers {
        for (k, v) in tr.iter() {
            resp_headers.push((
                format!("trailer:{}", k.as_str()),
                v.to_str().unwrap_or("").to_string(),
            ));
        }
    }
    let body_b64 = (body_bytes.len() <= 1024 * 1024).then(|| B64.encode(&body_bytes));
    let body_preview = preview_bytes(&body_bytes, 65_536);
    let resp_ct = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let dissection = {
        let custom = ctx.custom_rules.read().unwrap_or_else(|e| e.into_inner());
        ctx.dissect_with_catalog(
            &DissectionInput {
                method: &inp.method,
                host: &inp.host,
                path: &inp.path,
                req_headers: &inp.headers,
                req_content_type: &req_ct,
                req_body: &inp.body,
                resp_content_type: &resp_ct,
                resp_body: &body_bytes,
            },
            &custom,
        )
    };

    let (timestamp, ts_epoch) = now_rfc3339_and_epoch();
    ctx.collector.record(FlowRecord {
        id: format!("fl-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        timestamp,
        ts_epoch,
        proto: if negotiated_h2 { "HTTP/2" } else { "HTTP/1.1" }.to_string(),
        method: inp.method,
        scheme: inp.scheme,
        host: inp.host.clone(),
        sni: if is_tls { inp.host } else { String::new() },
        path: inp.path,
        dst_ip: dst_ip.clone(),
        dst_port: inp.port,
        src_port: 0,
        process: "ggate-replay".to_string(),
        pid: std::process::id(),
        uid: None,
        container: None,
        status_code,
        duration_ms: started.elapsed().as_millis() as u64,
        req_bytes: inp.body.len(),
        resp_bytes: body_bytes.len(),
        verdict: if !dlp_alerts.is_empty() && eval.verdict == "ALLOWED" {
            "DLP_ALERT".to_string()
        } else {
            eval.verdict
        },
        rule_name: eval.rule_name,
        reason: inp.source_reason,
        req_headers: inp.headers,
        resp_headers: resp_headers.clone(),
        req_body_preview: req_preview,
        resp_body_preview: body_preview.clone(),
        req_body_b64: (inp.body.len() <= 131_072).then(|| B64.encode(&inp.body)),
        resp_body_b64: (body_bytes.len() <= 131_072).then(|| B64.encode(&body_bytes)),
        dlp_alerts,
        rewrites: Vec::new(),
        matched_fingerprints: Vec::new(),
        dissection: Some(dissection.clone()),
        pinned: false,
        passthrough: false,
    });

    Ok(GovernedReplayOutput {
        status_code,
        dst_ip,
        negotiated_h2,
        headers: resp_headers,
        body: body_bytes,
        body_preview,
        body_b64,
        dissection,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn send_upstream_request(
    ctx: &Arc<ProxyContext>,
    is_tls: bool,
    prefer_h2: bool,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> Result<(Response<Incoming>, String, bool)> {
    send_upstream_request_with_addr(
        ctx,
        is_tls,
        prefer_h2,
        host,
        port,
        None,
        method,
        path,
        headers,
        Bytes::from(body),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn send_upstream_request_with_addr(
    ctx: &Arc<ProxyContext>,
    is_tls: bool,
    prefer_h2: bool,
    host: &str,
    port: u16,
    connect_override: Option<SocketAddr>,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Bytes,
) -> Result<(Response<Incoming>, String, bool)> {
    let cfg_snap = ctx
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mark = cfg_snap.socket_mark;
    let tls_tag = if is_tls {
        ctx.upstream_tls_pool_tag(host)
    } else {
        String::new()
    };
    let pool_key: H2PoolKey = (mark, host.to_ascii_lowercase(), port, is_tls, tls_tag);

    // 1. Fast path: try multiplexed HTTP/2 connection pool when prefer_h2 is true
    if prefer_h2 {
        let pooled = ctx
            .pools
            .h2
            .get(&pool_key)
            .map(|entry| entry.value().clone());
        if let Some((mut sender, dst_ip)) = pooled {
            if sender.is_ready()
                && let Ok(req) =
                    build_upstream_request(is_tls, true, host, port, method, path, headers, body.clone())
                && let Ok(resp) = sender.send_request(req).await
            {
                return Ok((resp, dst_ip, true));
            }
            ctx.pools.h2.remove(&pool_key);
        }
    } else {
        // 2. Fast path: try idle HTTP/1.1 keep-alive connection from pool
        let pooled_h1 = ctx
            .pools
            .h1
            .get_mut(&pool_key)
            .and_then(|mut list| {
                while let Some((sender, ip)) = list.pop() {
                    if sender.is_ready() && !sender.is_closed() {
                        return Some((sender, ip));
                    }
                }
                None
            });
        if let Some((mut sender, dst_ip)) = pooled_h1
            && let Ok(req) =
                build_upstream_request(is_tls, false, host, port, method, path, headers, body.clone())
            && let Ok(resp) = sender.send_request(req).await
        {
            if !sender.is_closed() {
                let mut entry = ctx.pools.h1.entry(pool_key.clone()).or_default();
                if entry.len() < 8 {
                    entry.push((sender, dst_ip.clone()));
                }
            }
            return Ok((resp, dst_ip, false));
        }
    }

    let tcp = if let Some(addr) = connect_override {
        tokio::time::timeout(
            Duration::from_secs(15),
            connect_upstream_addr_marked(addr, mark),
        )
        .await
        .context("connect timeout")??
    } else {
        tokio::time::timeout(
            Duration::from_secs(15),
            connect_upstream_marked(&cfg_snap, host, port, mark),
        )
        .await
        .context("connect timeout")??
    };
    let dst_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();

    if is_tls {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name: {host}"))?;
        let alpn = if prefer_h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let custom_connector = ctx.upstream_tls_connector_for_host(host, alpn)?;
        let connector = match custom_connector.as_ref() {
            Some(c) => c,
            None => {
                if prefer_h2 {
                    &ctx.tls_client_h2
                } else {
                    &ctx.tls_client_h1
                }
            }
        };
        let tls =
            tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
                .await
                .context("upstream TLS handshake timeout")??;
        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        if negotiated_h2 {
            let upstream_req =
                build_upstream_request(true, true, host, port, method, path, headers, body)?;
            let (mut sender, conn) =
                hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
                    .handshake(TokioIo::new(tls))
                    .await?;
            let pool_key_bg = pool_key.clone();
            let pools_bg = ctx.pools.clone();
            tokio::spawn(async move {
                let _ = conn.await;
                pools_bg.h2.remove(&pool_key_bg);
            });
            evict_pool_excess(&ctx.pools.h2, 256, 32);
            ctx.pools.h2.insert(pool_key, (sender.clone(), dst_ip.clone()));
            let resp = sender.send_request(upstream_req).await?;
            return Ok((resp, dst_ip, true));
        }

        let upstream_req =
            build_upstream_request(true, false, host, port, method, path, headers, body)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(upstream_req).await?;
        if !sender.is_closed() {
            evict_pool_excess(&ctx.pools.h1, 256, 32);
            let mut entry = ctx.pools.h1.entry(pool_key).or_default();
            if entry.len() < 8 {
                entry.push((sender, dst_ip.clone()));
            }
        }
        return Ok((resp, dst_ip, false));
    }

    // Plaintext upstream: supports h2c (prior-knowledge HTTP/2) when client used HTTP/2, else HTTP/1.1
    if prefer_h2 {
        let upstream_req =
            build_upstream_request(false, true, host, port, method, path, headers, body)?;
        let (mut sender, conn) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
                .handshake(TokioIo::new(tcp))
                .await?;
        let pool_key_bg = pool_key.clone();
        let pools_bg = ctx.pools.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            pools_bg.h2.remove(&pool_key_bg);
        });
        evict_pool_excess(&ctx.pools.h2, 256, 32);
        ctx.pools.h2.insert(pool_key, (sender.clone(), dst_ip.clone()));
        let resp = sender.send_request(upstream_req).await?;
        return Ok((resp, dst_ip, true));
    }

    let upstream_req =
        build_upstream_request(false, false, host, port, method, path, headers, body)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(upstream_req).await?;
    if !sender.is_closed() {
        evict_pool_excess(&ctx.pools.h1, 256, 32);
        let mut entry = ctx.pools.h1.entry(pool_key).or_default();
        if entry.len() < 8 {
            entry.push((sender, dst_ip.clone()));
        }
    }
    Ok((resp, dst_ip, false))
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_request(
    is_tls: bool,
    is_h2: bool,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Bytes,
) -> Result<Request<ProxyBody>> {
    let norm_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let authority = if (is_tls && port == 443) || (!is_tls && port == 80) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let uri: Uri = if is_h2 {
        let scheme = if is_tls { "https" } else { "http" };
        format!("{scheme}://{authority}{norm_path}")
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/"))
    } else {
        norm_path.parse().unwrap_or_else(|_| Uri::from_static("/"))
    };

    let mut req_builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap_or(Method::GET))
        .uri(uri);
    if is_h2 {
        req_builder = req_builder.version(Version::HTTP_2);
    }

    let mut has_host = false;
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if kl == "proxy-connection"
            || kl == "connection"
            || kl == "keep-alive"
            || kl == "transfer-encoding"
            || kl == "content-length"
            || kl == "upgrade"
        {
            continue;
        }
        // RFC 9113: HTTP/2 forbids `host` when `:authority` is already carried in the URI,
        // and only allows `te: trailers` (essential for gRPC!).
        if is_h2 && kl == "host" {
            continue;
        }
        if is_h2 && kl == "te" && !v.eq_ignore_ascii_case("trailers") {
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
    if !is_h2 && !has_host {
        req_builder = req_builder.header(http::header::HOST, authority);
    }
    if !body.is_empty() {
        req_builder = req_builder.header(http::header::CONTENT_LENGTH, body.len().to_string());
    }
    Ok(req_builder.body(ProxyBody::from_bytes(body))?)
}

