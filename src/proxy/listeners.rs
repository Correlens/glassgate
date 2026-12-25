use super::*;

/// SOCKS5 (RFC 1928) handler — protocol-aware: TLS MITM, plain HTTP/H2 MITM, or raw TCP splice.
pub(super) async fn handle_socks5_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let proc_info = ctx.proc_map.resolve_peer(peer);
    let (host, port) = tokio::time::timeout(Duration::from_secs(10), async {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            anyhow::bail!("unsupported SOCKS version {}", hdr[0]);
        }
        let mut methods = vec![0u8; hdr[1] as usize];
        stream.read_exact(&mut methods).await?;
        stream.write_all(&[0x05, 0x00]).await?;

        let mut req = [0u8; 4];
        stream.read_exact(&mut req).await?;
        if req[1] != 0x01 {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            anyhow::bail!("only SOCKS5 CONNECT supported");
        }
        let host = match req[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                stream.read_exact(&mut ip).await?;
                Ipv4Addr::from(ip).to_string()
            }
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                let mut dom = vec![0u8; l[0] as usize];
                stream.read_exact(&mut dom).await?;
                String::from_utf8_lossy(&dom).into_owned()
            }
            0x04 => {
                let mut ip = [0u8; 16];
                stream.read_exact(&mut ip).await?;
                std::net::Ipv6Addr::from(ip).to_string()
            }
            _ => anyhow::bail!("unsupported SOCKS5 atyp"),
        };
        let mut pbuf = [0u8; 2];
        stream.read_exact(&mut pbuf).await?;
        let port = u16::from_be_bytes(pbuf);
        Ok::<(String, u16), anyhow::Error>((host, port))
    })
    .await
    .context("SOCKS5 handshake timeout")??;

    // Guard against recursive self-proxy loops & control-plane pivoting
    {
        let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        if is_self_control_or_proxy_target(&cfg_snap, &host, port) {
            warn!("Refused SOCKS5 targeting own Glassgate listener {host}:{port} from {peer}");
            stream
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    }

    let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let ev = evaluate_policy(&pol, &host, Some(&proc_info.name), None, None);
    if !ev.allowed {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        record_simple_flow(
            &ctx,
            &proc_info,
            peer,
            "SOCKS5",
            "CONNECT",
            "tcp",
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
        return Ok(());
    }

    // Acknowledge SOCKS5 CONNECT success
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    if is_ignored_host(&cfg_snap, &host) {
        return splice_passthrough_labeled(
            stream,
            &host,
            &host,
            port,
            peer,
            &proc_info,
            &ctx,
            "TLS-PASSTHROUGH",
            "ignore_hosts",
            "SOCKS5 passthrough (ignore_hosts)",
        )
        .await;
    }
    if ctx.is_session_passthrough(&host) {
        return splice_passthrough_labeled(
            stream,
            &host,
            &host,
            port,
            peer,
            &proc_info,
            &ctx,
            "TLS-PASSTHROUGH",
            "auto_passthrough",
            "SOCKS5 auto-passthrough after prior TLS failure",
        )
        .await;
    }

    // Peek initial bytes with server-speaks-first timeout
    // (4096 B accommodates hybrid post-quantum X25519MLKEM768 TLS 1.3 ClientHellos)
    let mut peek = vec![0u8; 4096];
    let n = tokio::time::timeout(PROTOCOL_PEEK_TIMEOUT, stream.peek(&mut peek))
        .await
        .unwrap_or(Ok(0))
        .unwrap_or(0);
    if n > 0 && looks_like_tls_client_hello(&peek[..n]) {
        if ctx.is_session_passthrough_scoped(&host, parse_tls_client_profile(&peek[..n])) {
            return splice_passthrough_labeled(
                stream,
                &host,
                &host,
                port,
                peer,
                &proc_info,
                &ctx,
                "TLS-PASSTHROUGH",
                "auto_passthrough",
                "SOCKS5 auto-passthrough after prior TLS failure",
            )
            .await;
        }
        return mitm_tls_stream(stream, &host, None, port, peer, proc_info, ctx).await;
    }
    if n > 0 && looks_like_http_or_h2(&peek[..n]) {
        return serve_plain_http_stream(stream, host, port, None, peer, proc_info, ctx).await;
    }
    splice_passthrough_labeled(
        stream,
        &host,
        &host,
        port,
        peer,
        &proc_info,
        &ctx,
        "TCP-PASSTHROUGH",
        "non_http_passthrough",
        "Non-HTTP SOCKS5 protocol passthrough",
    )
    .await
}

/// Burp-Suite-style transparent proxy handler using Linux `SO_ORIGINAL_DST` + protocol sniffing:
/// - TLS ClientHello -> SNI peek -> MITM (HTTP/1.1, HTTP/2, gRPC, WSS) or passthrough (`ignore_hosts`/pinned/non-HTTP TLS)
/// - Plain HTTP/1.x / WS / h2c on ANY port -> full L7 inspection
/// - Server-speaks-first (SSH, SMTP, DB) or raw binary TCP -> lossless transparent passthrough
pub(super) async fn handle_transparent_conn(
    stream: TcpStream,
    peer: SocketAddr,
    listen_port: u16,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let orig = get_original_dst(&stream)
        .context("SO_ORIGINAL_DST unavailable (connection not redirected via nftables/iptables)")?;
    // Reject direct (un-redirected) TCP connections to the transparent listener immediately
    // before reading or waiting on PROTOCOL_PEEK_TIMEOUT (prevents LAN/bridge slowloris & loops),
    // while keeping redirected connections to external servers (including external :8443) intact.
    let local_addr = stream.local_addr().ok();
    if Some(orig) == local_addr || (orig.ip().is_loopback() && orig.port() == listen_port) {
        anyhow::bail!("refusing direct un-redirected or self-loop connection to {orig}");
    }
    let proc_info = if ctx.skip_proc_lookup {
        ProcessInfo::default()
    } else {
        ctx.proc_map.resolve_peer(peer)
    };
    let orig_ip = orig.ip().to_string();
    let orig_port = orig.port();

    // Peek up to 4KB with short server-speaks-first timeout (300ms) so SSH/SMTP/MySQL/Postgres never stall,
    // while accommodating hybrid post-quantum TLS 1.3 ClientHello extensions!
    let mut peek_buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(PROTOCOL_PEEK_TIMEOUT, stream.peek(&mut peek_buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            // Client did not speak first -> server-speaks-first protocol (SSH, SMTP, DB, etc.)
            return splice_passthrough_labeled(
                stream,
                &orig_ip,
                &orig_ip,
                orig_port,
                peer,
                &proc_info,
                &ctx,
                "TCP-PASSTHROUGH",
                "server_speaks_first",
                "Server-speaks-first protocol transparent passthrough",
            )
            .await;
        }
    };
    if n == 0 {
        return Ok(());
    }
    let peeked = &peek_buf[..n];

    if ctx.capture_mode == TransparentCaptureMode::RawTcp {
        if looks_like_tls_client_hello(peeked) {
            let sni = parse_tls_sni(peeked).unwrap_or_else(|| orig_ip.clone());
            return splice_passthrough_labeled(
                stream,
                &orig_ip,
                &sni,
                orig_port,
                peer,
                &proc_info,
                &ctx,
                "TLS-PASSTHROUGH",
                "raw_tcp",
                "Raw TCP mode TLS passthrough",
            )
            .await;
        }
        return splice_passthrough_labeled(
            stream,
            &orig_ip,
            &orig_ip,
            orig_port,
            peer,
            &proc_info,
            &ctx,
            "TCP-PASSTHROUGH",
            "raw_tcp",
            "Raw TCP mode passthrough",
        )
        .await;
    }

    if looks_like_tls_client_hello(peeked) {
        let sni = parse_tls_sni(peeked).unwrap_or_else(|| orig_ip.clone());
        if ctx.capture_mode == TransparentCaptureMode::HttpOnly {
            return splice_passthrough_labeled(
                stream,
                &orig_ip,
                &sni,
                orig_port,
                peer,
                &proc_info,
                &ctx,
                "TLS-PASSTHROUGH",
                "http_only",
                "HTTP-only mode TLS passthrough",
            )
            .await;
        }
        let cfg_snap = ctx.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        if is_ignored_host(&cfg_snap, &sni) {
            return splice_passthrough_labeled(
                stream,
                &orig_ip,
                &sni,
                orig_port,
                peer,
                &proc_info,
                &ctx,
                "TLS-PASSTHROUGH",
                "ignore_hosts",
                "TLS SNI passthrough (ignore_hosts fast-path)",
            )
            .await;
        }
        if ctx.is_session_passthrough_scoped(&sni, parse_tls_client_profile(peeked)) {
            let pol = ctx.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
            let ev = evaluate_policy(&pol, &sni, Some(&proc_info.name), Some(&sni), None);
            if !ev.allowed {
                record_simple_flow(
                    &ctx,
                    &proc_info,
                    peer,
                    "TLS",
                    "CONNECT",
                    "https",
                    &sni,
                    &sni,
                    "/",
                    &orig_ip,
                    orig_port,
                    403,
                    &ev.verdict,
                    &ev.rule_name,
                    &ev.reason,
                    false,
                );
                return Ok(());
            }
            return splice_passthrough_labeled(
                stream,
                &orig_ip,
                &sni,
                orig_port,
                peer,
                &proc_info,
                &ctx,
                "TLS-PASSTHROUGH",
                "auto_passthrough",
                "Auto-passthrough after prior TLS handshake failure (cert pinning / mTLS)",
            )
            .await;
        }
        return mitm_tls_stream(stream, &sni, Some(orig), orig_port, peer, proc_info, ctx).await;
    }

    if looks_like_http_or_h2(peeked) {
        return serve_plain_http_stream(stream, orig_ip, orig_port, Some(orig), peer, proc_info, ctx)
            .await;
    }

    // Anything else (raw TCP, binary protocol, custom RPC) -> transparently forward untouched!
    splice_passthrough_labeled(
        stream,
        &orig_ip,
        &orig_ip,
        orig_port,
        peer,
        &proc_info,
        &ctx,
        "TCP-PASSTHROUGH",
        "non_http_passthrough",
        "Non-HTTP protocol transparent passthrough",
    )
    .await
}

#[cfg(target_os = "linux")]
fn get_original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

#[cfg(not(target_os = "linux"))]
fn get_original_dst(_stream: &TcpStream) -> Option<SocketAddr> {
    None
}

/// Minimal pure-Rust TLS ClientHello SNI parser (bounds-checked, panic-free on arbitrary input).
pub fn parse_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // record(5) + hs_hdr(4) + ver(2) + random(32)
    if pos >= buf.len() {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.saturating_add(ext_total).min(buf.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos.saturating_add(elen) > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let mut ep = pos + 2; // list len
            let ext_item_end = pos + elen;
            while ep + 3 <= ext_item_end {
                let name_type = buf[ep];
                let name_len = u16::from_be_bytes([buf[ep + 1], buf[ep + 2]]) as usize;
                ep += 3;
                if name_type == 0x00 && ep.saturating_add(name_len) <= ext_item_end {
                    return std::str::from_utf8(&buf[ep..ep + name_len])
                        .ok()
                        .map(|s| s.to_string());
                }
                ep = ep.saturating_add(name_len);
            }
        }
        pos += elen;
    }
    None
}

/// Computes a deterministic 64-bit FNV-1a fingerprint of a TLS ClientHello's
/// structural profile (version, non-GREASE cipher suites, non-GREASE non-padding
/// extension types, and ALPN protocols), ignoring per-connection randoms and SNI.
pub fn parse_tls_client_profile(buf: &[u8]) -> Option<u64> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x100000001b3);
        }
    };
    // Record(5) + handshake header(4) -> legacy/client_version (2 bytes)
    feed(&mut hash, &buf[9..11]);
    feed(&mut hash, &[0x01]);

    let mut pos = 5 + 4 + 2 + 32;
    if pos >= buf.len() {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2)?;
    let cs_end = pos.saturating_add(cs_len).min(buf.len());
    let mut cp = pos;
    while cp + 2 <= cs_end {
        let cs = u16::from_be_bytes([buf[cp], buf[cp + 1]]);
        if (cs & 0x0f0f) != 0x0a0a {
            feed(&mut hash, &buf[cp..cp + 2]);
        }
        cp += 2;
    }
    feed(&mut hash, &[0x02]);
    pos = pos.checked_add(cs_len)?;
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos + 2 <= buf.len() {
        let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos = pos.checked_add(2)?;
        let ext_end = pos.saturating_add(ext_total).min(buf.len());
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if pos.saturating_add(elen) > ext_end {
                break;
            }
            if (etype & 0x0f0f) != 0x0a0a && etype != 0x0015 {
                feed(&mut hash, &etype.to_be_bytes());
            }
            pos += elen;
        }
    }
    feed(&mut hash, &[0x03]);
    for proto in parse_tls_alpn(buf) {
        feed(&mut hash, &[proto.len() as u8]);
        feed(&mut hash, &proto);
    }
    Some(hash)
}

/// Minimal pure-Rust TLS ClientHello ALPN parser (extension 0x0010, bounds-checked, panic-free).
pub fn parse_tls_alpn(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return out;
    }
    let mut pos = 5 + 4 + 2 + 32;
    if pos >= buf.len() {
        return out;
    }
    let sid_len = buf[pos] as usize;
    let Some(p1) = pos.checked_add(1).and_then(|p| p.checked_add(sid_len)) else {
        return out;
    };
    pos = p1;
    if pos + 2 > buf.len() {
        return out;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let Some(p2) = pos.checked_add(2).and_then(|p| p.checked_add(cs_len)) else {
        return out;
    };
    pos = p2;
    if pos >= buf.len() {
        return out;
    }
    let comp_len = buf[pos] as usize;
    let Some(p3) = pos.checked_add(1).and_then(|p| p.checked_add(comp_len)) else {
        return out;
    };
    pos = p3;
    if pos + 2 > buf.len() {
        return out;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(buf.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos.saturating_add(elen) > ext_end {
            break;
        }
        if etype == 0x0010 && elen >= 3 {
            let list_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            let mut ep = pos + 2;
            let list_end = ep.saturating_add(list_len).min(pos + elen);
            while ep < list_end && out.len() < 8 {
                let plen = buf[ep] as usize;
                ep += 1;
                if plen == 0 || ep.saturating_add(plen) > list_end {
                    break;
                }
                out.push(buf[ep..ep + plen].to_vec());
                ep += plen;
            }
            return out;
        }
        pos += elen;
    }
    out
}

