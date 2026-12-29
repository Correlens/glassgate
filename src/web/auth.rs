use super::*;

pub fn load_or_create_token(path: &Path) -> Result<String> {
    if path.exists() {
        let existing = fs::read_to_string(path)
            .with_context(|| format!("read token file {}", path.display()))?;
        let trimmed = existing.trim();
        if trimmed.len() >= 32 {
            return Ok(trimmed.to_string());
        }
    }
    rotate_token(path)
}

pub fn rotate_token(path: &Path) -> Result<String> {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    atomic_write_text(path, &format!("{token}\n"), 0o600)?;
    Ok(token)
}

pub(super) fn check_auth(state: &AppState, headers: &HeaderMap, query_token: Option<&str>) -> bool {
    let expected = state
        .token
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            && constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
    if let Some(tok) = query_token
        && constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()) {
            return true;
        }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Additional CSRF/Origin guard for state-changing routes:
/// if a browser sends an `Origin` header, its parsed host MUST be strictly loopback
/// (`127.0.0.1`, `localhost`, or `[::1]` / `::1`) — never a prefix match like `localhost.evil.com`.
pub(crate) fn check_same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let trimmed = origin.trim();
    let Ok(uri) = trimmed.parse::<Uri>() else {
        return false;
    };
    let scheme_ok = matches!(uri.scheme_str(), Some("http" | "https"));
    let Some(host) = uri.host() else {
        return false;
    };
    let clean_host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    scheme_ok && matches!(clean_host.as_str(), "127.0.0.1" | "localhost" | "::1")
}

fn is_loopback_bind(ui_bind: &str) -> bool {
    let b = ui_bind
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    matches!(b.as_str(), "127.0.0.1" | "localhost" | "::1")
        || b.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| crate::proxy::normalize_ip_addr(ip).is_loopback())
}

pub(crate) fn check_allowed_ui_host(headers: &HeaderMap, ui_bind: &str) -> bool {
    let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let trimmed = host_val.trim();
    if trimmed.is_empty() {
        return true;
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    let low = host_only.trim_end_matches('.').to_ascii_lowercase();
    let parsed_ip = low
        .parse::<std::net::IpAddr>()
        .ok()
        .map(crate::proxy::normalize_ip_addr);
    let is_loopback_host = matches!(low.as_str(), "127.0.0.1" | "localhost" | "::1")
        || parsed_ip.is_some_and(|ip| ip.is_loopback());
    if is_loopback_host {
        return true;
    }
    if is_loopback_bind(ui_bind) {
        return false;
    }
    let bind_clean = ui_bind
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if bind_clean == "0.0.0.0" || bind_clean == "::" {
        // On wildcard binds (e.g. Docker 127.0.0.1:8090:8090 port publishing), allow literal
        // IPs in addition to loopback while still rejecting arbitrary DNS domain names
        // (DNS rebinding requires a domain Host header).
        return parsed_ip.is_some();
    }
    !bind_clean.is_empty() && low == bind_clean
}

pub(super) async fn enforce_loopback_origin_middleware(
    State(state): State<Arc<AppState>>,
    req: AxumRequest,
    next: Next,
) -> Response {
    let ui_bind = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ui_bind
        .clone();
    if !check_allowed_ui_host(req.headers(), &ui_bind) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden_host",
                "message": "Untrusted Host header rejected (DNS rebinding protection)"
            })),
        )
            .into_response();
    }
    let is_ws_upgrade = req.uri().path() == "/ws/flows"
        || req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    if (matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) || is_ws_upgrade)
        && !check_same_origin(req.headers())
    {
        return forbidden_origin();
    }
    next.run(req).await
}

pub(super) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized", "message": "Valid Bearer token required" })),
    )
        .into_response()
}

pub(super) fn forbidden_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "forbidden_origin", "message": "Cross-origin privileged request rejected" })),
    )
        .into_response()
}

