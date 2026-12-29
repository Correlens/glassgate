use crate::vault::auth::{VaultAuthManager, VaultControlContext};
use crate::vault::store::{DecisionKind, VaultDecisionError};
use crate::web::StaticAssets;
use crate::web::auth::{check_allowed_ui_host, check_same_origin};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tower_http::set_header::SetResponseHeaderLayer;

const VAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

pub struct VaultWebState {
    pub ctrl: Arc<VaultControlContext>,
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
}

fn check_vault_session(auth: &VaultAuthManager, headers: &HeaderMap) -> bool {
    extract_bearer(headers).is_some_and(|tok| auth.validate_session_token(tok))
}

fn unauthorized_vault() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "message": "Valid ephemeral Vault session token required (run `ggate vault panel`)"
        })),
    )
        .into_response()
}

async fn enforce_vault_loopback_middleware(
    State(state): State<Arc<VaultWebState>>,
    req: AxumRequest,
    next: Next,
) -> Response {
    if !check_allowed_ui_host(req.headers(), &state.ctrl.ui_bind) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden_host",
                "message": "Untrusted Host header rejected by Vault Approval Console"
            })),
        )
            .into_response();
    }
    let is_ws = req.uri().path() == "/ws/vault"
        || req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    if (matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) || is_ws)
        && !check_same_origin(req.headers())
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden_origin",
                "message": "Cross-origin Vault request rejected"
            })),
        )
            .into_response();
    }
    next.run(req).await
}

fn serve_embedded(name: &str, content_type: &'static str) -> Response {
    match StaticAssets::get(name) {
        Some(file) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store, max-age=0"),
                ),
            ],
            file.data.into_owned(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "asset not found").into_response(),
    }
}

async fn ui_vault_index() -> Response {
    serve_embedded("vault.html", "text/html; charset=utf-8")
}

async fn ui_vault_css() -> Response {
    serve_embedded("app.css", "text/css; charset=utf-8")
}

async fn ui_vault_js() -> Response {
    serve_embedded("vault.js", "application/javascript; charset=utf-8")
}

#[derive(Deserialize)]
struct ExchangeRequest {
    bootstrap_token: String,
}

async fn api_session_exchange(
    State(state): State<Arc<VaultWebState>>,
    Json(body): Json<ExchangeRequest>,
) -> Response {
    match state
        .ctrl
        .auth
        .exchange_bootstrap_token(&body.bootstrap_token)
    {
        Some(mint) => (StatusCode::OK, Json(mint)).into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "invalid_bootstrap_token",
                "message": "Bootstrap token is invalid, expired, or already used. Run `ggate vault panel` to mint a fresh one."
            })),
        )
            .into_response(),
    }
}

async fn api_ws_ticket(
    State(state): State<Arc<VaultWebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(tok) = extract_bearer(&headers) else {
        return unauthorized_vault();
    };
    match state.ctrl.auth.mint_ws_ticket(tok) {
        Some(ticket) => (
            StatusCode::OK,
            Json(json!({ "ticket": ticket, "ttl_secs": 10 })),
        )
            .into_response(),
        None => unauthorized_vault(),
    }
}

async fn api_vault_state(
    State(state): State<Arc<VaultWebState>>,
    headers: HeaderMap,
) -> Response {
    if !check_vault_session(&state.ctrl.auth, &headers) {
        return unauthorized_vault();
    }
    Json(json!({
        "status": state.ctrl.build_status(),
        "pending": state.ctrl.store.list_pending(),
        "leases": state.ctrl.store.list_leases(),
        "rules": state.ctrl.store.list_rules(),
        "audit": state.ctrl.store.list_audit(200),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DecideBody {
    decision: DecisionKind,
    #[serde(default)]
    lease_secs: Option<u64>,
    #[serde(default)]
    pin: Option<String>,
    #[serde(default)]
    force_interpreter: bool,
}

async fn api_decide_request(
    State(state): State<Arc<VaultWebState>>,
    headers: HeaderMap,
    AxumPath(req_id): AxumPath<String>,
    Json(body): Json<DecideBody>,
) -> Response {
    if !check_vault_session(&state.ctrl.auth, &headers) {
        return unauthorized_vault();
    }
    // Require PIN verification when --confirm-pin is active on any allow decision.
    let is_allow = matches!(
        body.decision,
        DecisionKind::AllowOnce | DecisionKind::AllowLease | DecisionKind::AllowAlways
    );
    if is_allow
        && let Err(pin_err) = state.ctrl.auth.verify_pin(body.pin.as_deref())
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "pin_required",
                "message": pin_err.to_string(),
            })),
        )
            .into_response();
    }

    match state.ctrl.store.decide_request(
        &req_id,
        body.decision,
        body.lease_secs,
        "web_console",
        body.force_interpreter,
    ) {
        Ok(outcome) => Json(json!({
            "ok": true,
            "request_id": req_id,
            "outcome": outcome,
        }))
        .into_response(),
        Err(VaultDecisionError::NotFound(msg)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not_found", "message": msg })),
        )
            .into_response(),
        Err(VaultDecisionError::InterpreterGuard(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "interpreter_guard", "message": msg })),
        )
            .into_response(),
        Err(VaultDecisionError::MissingExecutableIdentity(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing_identity", "message": msg })),
        )
            .into_response(),
        Err(VaultDecisionError::Internal(msg)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal", "message": msg })),
        )
            .into_response(),
    }
}

async fn api_revoke_lease(
    State(state): State<Arc<VaultWebState>>,
    headers: HeaderMap,
    AxumPath(lease_id): AxumPath<String>,
) -> Response {
    if !check_vault_session(&state.ctrl.auth, &headers) {
        return unauthorized_vault();
    }
    let removed = state.ctrl.store.revoke_lease(&lease_id);
    if removed {
        Json(json!({ "ok": true, "lease_id": lease_id })).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not_found", "message": "lease not found" })),
        )
            .into_response()
    }
}

async fn api_remove_rule(
    State(state): State<Arc<VaultWebState>>,
    headers: HeaderMap,
    AxumPath(rule_id): AxumPath<String>,
) -> Response {
    if !check_vault_session(&state.ctrl.auth, &headers) {
        return unauthorized_vault();
    }
    match state.ctrl.store.remove_rule(&rule_id) {
        Ok(true) => Json(json!({ "ok": true, "rule_id": rule_id })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not_found", "message": "rule not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal", "message": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ws_vault(
    State(state): State<Arc<VaultWebState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    if !check_same_origin(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden_origin", "message": "Cross-origin WS rejected" })),
        )
            .into_response();
    }
    let Some(ticket) = params.get("ticket") else {
        return unauthorized_vault();
    };
    if !state.ctrl.auth.consume_ws_ticket(ticket) {
        return unauthorized_vault();
    }
    ws.on_upgrade(move |socket| handle_ws_vault(socket, state))
}

async fn handle_ws_vault(mut socket: WebSocket, state: Arc<VaultWebState>) {
    let snapshot = json!({
        "type": "snapshot",
        "status": state.ctrl.build_status(),
        "pending": state.ctrl.store.list_pending(),
        "leases": state.ctrl.store.list_leases(),
        "rules": state.ctrl.store.list_rules(),
        "audit": state.ctrl.store.list_audit(200),
    });
    if let Ok(txt) = serde_json::to_string(&snapshot)
        && socket.send(Message::Text(txt.into())).await.is_err()
    {
        return;
    }

    let mut rx = state.ctrl.store.subscribe();
    let mut shutdown_rx = state.ctrl.shutdown_tx.subscribe();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if let Ok(txt) = serde_json::to_string(&event)
                            && socket.send(Message::Text(txt.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

pub fn build_vault_router(ctrl: Arc<VaultControlContext>) -> Router {
    let state = Arc::new(VaultWebState { ctrl });
    Router::new()
        .route("/", get(ui_vault_index))
        .route("/app.css", get(ui_vault_css))
        .route("/vault.js", get(ui_vault_js))
        .route("/api/vault/session/exchange", post(api_session_exchange))
        .route("/api/vault/ws-ticket", post(api_ws_ticket))
        .route("/api/vault/state", get(api_vault_state))
        .route("/api/vault/requests/{id}/decide", post(api_decide_request))
        .route("/api/vault/leases/{id}", delete(api_revoke_lease))
        .route("/api/vault/rules/{id}", delete(api_remove_rule))
        .route("/ws/vault", get(ws_vault))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            enforce_vault_loopback_middleware,
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(VAULT_CSP),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        ))
        .with_state(state)
}
