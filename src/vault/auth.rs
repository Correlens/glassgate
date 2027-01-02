use crate::vault::store::{
    DecisionKind, PendingVaultRequest, VaultAuditEntry, VaultEvent, VaultLease, VaultRule,
    VaultStore, VaultTaintEvent, now_unix_secs,
};
use crate::vault::{VaultMeta, atomic_write_root_file};
#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use rand::Rng;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use std::fs;
use std::num::NonZeroU32;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

const BOOTSTRAP_TTL_SECS: u64 = 60;
const SESSION_MAX_TTL_SECS: u64 = 12 * 3600;
const SESSION_IDLE_TTL_SECS: u64 = 2 * 3600;
const WS_TICKET_TTL_SECS: u64 = 10;
const MAX_BOOTSTRAP_TOKENS: usize = 32;
const MAX_ACTIVE_SESSIONS: usize = 16;
const MAX_WS_TICKETS: usize = 64;
const PBKDF2_ITERS: u32 = 100_000;

#[derive(Debug, Clone)]
struct BootstrapRecord {
    token: String,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct SessionRecord {
    token: String,
    expires_at: u64,
    last_seen: u64,
}

#[derive(Debug, Clone)]
struct WsTicketRecord {
    ticket: String,
    expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinStoreDoc {
    salt_hex: String,
    hash_hex: String,
    iterations: u32,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PinFailureState {
    consecutive_failures: u32,
    locked_until_epoch: u64,
}

fn lockout_sidecar_path(pin_path: &Path) -> PathBuf {
    let name = pin_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pin.json");
    pin_path.with_file_name(format!("{name}.lockout"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapMint {
    pub bootstrap_token: String,
    pub expires_at_epoch: u64,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMint {
    pub session_token: String,
    pub expires_at_epoch: u64,
    pub confirm_pin_required: bool,
}

#[derive(Debug, Clone)]
pub enum PinError {
    Missing,
    Invalid { remaining_before_lockout: u32 },
    LockedOut { retry_after_secs: u64 },
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("confirmation PIN is required"),
            Self::Invalid {
                remaining_before_lockout,
            } => write!(
                f,
                "invalid confirmation PIN ({remaining_before_lockout} attempt(s) before temporary lockout)"
            ),
            Self::LockedOut { retry_after_secs } => {
                write!(f, "PIN verification temporarily locked; retry in {retry_after_secs}s")
            }
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex_32() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub struct VaultAuthManager {
    bootstrap: Mutex<Vec<BootstrapRecord>>,
    sessions: Mutex<Vec<SessionRecord>>,
    ws_tickets: Mutex<Vec<WsTicketRecord>>,
    pin_doc: Mutex<Option<PinStoreDoc>>,
    pin_failures: Mutex<PinFailureState>,
    pin_lockout_path: Mutex<Option<PathBuf>>,
}

impl Default for VaultAuthManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultAuthManager {
    pub fn new() -> Self {
        Self {
            bootstrap: Mutex::new(Vec::new()),
            sessions: Mutex::new(Vec::new()),
            ws_tickets: Mutex::new(Vec::new()),
            pin_doc: Mutex::new(None),
            pin_failures: Mutex::new(PinFailureState::default()),
            pin_lockout_path: Mutex::new(None),
        }
    }

    pub fn load_pin_file(&self, path: &Path) -> Result<()> {
        let sidecar = lockout_sidecar_path(path);
        *self.pin_lockout_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(sidecar.clone());
        if sidecar.is_file() {
            let is_symlink = fs::symlink_metadata(&sidecar)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true);
            if !is_symlink {
                match fs::read_to_string(&sidecar)
                    .ok()
                    .and_then(|s| serde_json::from_str::<PinFailureState>(&s).ok())
                {
                    Some(st) => {
                        *self.pin_failures.lock().unwrap_or_else(|e| e.into_inner()) = st;
                    }
                    None => {
                        tracing::warn!("ignoring unreadable vault PIN lockout state {}", sidecar.display());
                    }
                }
            }
        }
        if !path.is_file() {
            return Ok(());
        }
        let raw = fs::read_to_string(path)?;
        let doc: PinStoreDoc = serde_json::from_str(&raw)?;
        *self.pin_doc.lock().unwrap_or_else(|e| e.into_inner()) = Some(doc);
        Ok(())
    }

    fn persist_pin_failures(&self, state: &PinFailureState) {
        let path = self
            .pin_lockout_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(p) = path else {
            return;
        };
        match serde_json::to_vec(state) {
            Ok(bytes) => {
                if let Err(e) = atomic_write_root_file(&p, &bytes, 0o600) {
                    tracing::warn!("failed to persist vault PIN lockout state {}: {e}", p.display());
                }
            }
            Err(e) => {
                tracing::warn!("failed to serialize vault PIN lockout state: {e}");
            }
        }
    }

    pub fn set_pin(&self, pin: &str, persist_path: Option<&Path>) -> Result<()> {
        let trimmed = pin.trim();
        if trimmed.len() < 4 {
            anyhow::bail!("confirmation PIN must be at least 4 characters");
        }
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let mut derived = [0u8; 32];
        let iters = NonZeroU32::new(PBKDF2_ITERS).expect("nonzero pbkdf2 iterations");
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            trimmed.as_bytes(),
            &mut derived,
        );
        let doc = PinStoreDoc {
            salt_hex: hex::encode(salt),
            hash_hex: hex::encode(derived),
            iterations: PBKDF2_ITERS,
        };
        if let Some(p) = persist_path {
            let bytes = serde_json::to_vec(&doc)?;
            atomic_write_root_file(p, &bytes, 0o600)?;
            let sidecar = lockout_sidecar_path(p);
            *self.pin_lockout_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(sidecar);
        }
        let reset = PinFailureState::default();
        *self.pin_failures.lock().unwrap_or_else(|e| e.into_inner()) = reset.clone();
        *self.pin_doc.lock().unwrap_or_else(|e| e.into_inner()) = Some(doc);
        if persist_path.is_some() {
            self.persist_pin_failures(&reset);
        }
        Ok(())
    }

    pub fn requires_pin(&self) -> bool {
        self.pin_doc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn verify_pin(&self, pin: Option<&str>) -> std::result::Result<(), PinError> {
        let doc = {
            let g = self.pin_doc.lock().unwrap_or_else(|e| e.into_inner());
            match g.clone() {
                Some(d) => d,
                None => return Ok(()),
            }
        };
        let now = now_unix_secs();
        {
            let f = self.pin_failures.lock().unwrap_or_else(|e| e.into_inner());
            if f.locked_until_epoch > now {
                return Err(PinError::LockedOut {
                    retry_after_secs: f.locked_until_epoch - now,
                });
            }
        }
        let Some(candidate) = pin.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(PinError::Missing);
        };
        let Ok(salt) = hex::decode(&doc.salt_hex) else {
            return Err(PinError::Missing);
        };
        let Ok(expected) = hex::decode(&doc.hash_hex) else {
            return Err(PinError::Missing);
        };
        let iters = NonZeroU32::new(doc.iterations.max(1)).expect("nonzero iterations");
        if pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            candidate.as_bytes(),
            &expected,
        )
        .is_ok()
        {
            let reset = {
                let mut f = self.pin_failures.lock().unwrap_or_else(|e| e.into_inner());
                let changed = f.consecutive_failures != 0 || f.locked_until_epoch != 0;
                f.consecutive_failures = 0;
                f.locked_until_epoch = 0;
                changed.then(|| f.clone())
            };
            if let Some(st) = reset {
                self.persist_pin_failures(&st);
            }
            return Ok(());
        }
        const PIN_LOCKOUT_THRESHOLD: u32 = 5;
        const PIN_LOCKOUT_BASE_SECS: u64 = 15;
        const PIN_LOCKOUT_MAX_SECS: u64 = 900;
        let (snapshot, err) = {
            let mut f = self.pin_failures.lock().unwrap_or_else(|e| e.into_inner());
            f.consecutive_failures = f.consecutive_failures.saturating_add(1);
            let err = if f.consecutive_failures >= PIN_LOCKOUT_THRESHOLD {
                let exp = (f.consecutive_failures - PIN_LOCKOUT_THRESHOLD).min(6);
                let backoff = PIN_LOCKOUT_BASE_SECS
                    .saturating_mul(1u64 << exp)
                    .min(PIN_LOCKOUT_MAX_SECS);
                f.locked_until_epoch = now.saturating_add(backoff);
                PinError::LockedOut {
                    retry_after_secs: backoff,
                }
            } else {
                PinError::Invalid {
                    remaining_before_lockout: PIN_LOCKOUT_THRESHOLD
                        .saturating_sub(f.consecutive_failures),
                }
            };
            (f.clone(), err)
        };
        self.persist_pin_failures(&snapshot);
        Err(err)
    }

    pub fn mint_bootstrap_token(&self) -> BootstrapMint {
        self.mint_bootstrap_token_with_ttl(BOOTSTRAP_TTL_SECS)
    }

    pub fn mint_bootstrap_token_with_ttl(&self, ttl_secs: u64) -> BootstrapMint {
        let now = now_unix_secs();
        let ttl = ttl_secs.clamp(1, 300);
        let expires_at = now.saturating_add(ttl);
        let token = random_hex_32();
        let mut g = self.bootstrap.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|b| b.expires_at > now);
        while g.len() >= MAX_BOOTSTRAP_TOKENS {
            g.remove(0);
        }
        g.push(BootstrapRecord {
            token: token.clone(),
            expires_at,
        });
        BootstrapMint {
            bootstrap_token: token,
            expires_at_epoch: expires_at,
            ttl_secs: ttl,
        }
    }

    pub fn exchange_bootstrap_token(&self, candidate: &str) -> Option<SessionMint> {
        let trimmed = candidate.trim();
        if trimmed.len() < 32 {
            return None;
        }
        let now = now_unix_secs();
        let matched = {
            let mut g = self.bootstrap.lock().unwrap_or_else(|e| e.into_inner());
            g.retain(|b| b.expires_at > now);
            let mut found_idx = None;
            for (i, rec) in g.iter().enumerate() {
                if constant_time_eq(rec.token.as_bytes(), trimmed.as_bytes()) {
                    found_idx = Some(i);
                }
            }
            if let Some(idx) = found_idx {
                g.remove(idx);
                true
            } else {
                false
            }
        };
        if !matched {
            return None;
        }

        let session_token = random_hex_32();
        let expires_at = now.saturating_add(SESSION_MAX_TTL_SECS);
        {
            let mut sg = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sg.retain(|s| s.expires_at > now && now.saturating_sub(s.last_seen) <= SESSION_IDLE_TTL_SECS);
            while sg.len() >= MAX_ACTIVE_SESSIONS {
                sg.remove(0);
            }
            sg.push(SessionRecord {
                token: session_token.clone(),
                expires_at,
                last_seen: now,
            });
        }
        Some(SessionMint {
            session_token,
            expires_at_epoch: expires_at,
            confirm_pin_required: self.requires_pin(),
        })
    }

    pub fn validate_session_token(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        if trimmed.len() < 32 {
            return false;
        }
        let now = now_unix_secs();
        let mut sg = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sg.retain(|s| s.expires_at > now && now.saturating_sub(s.last_seen) <= SESSION_IDLE_TTL_SECS);
        let mut found = None;
        for (i, rec) in sg.iter().enumerate() {
            if constant_time_eq(rec.token.as_bytes(), trimmed.as_bytes()) {
                found = Some(i);
            }
        }
        if let Some(idx) = found {
            sg[idx].last_seen = now;
            true
        } else {
            false
        }
    }

    pub fn mint_ws_ticket(&self, session_token: &str) -> Option<String> {
        if !self.validate_session_token(session_token) {
            return None;
        }
        let now = now_unix_secs();
        let ticket = random_hex_32();
        let mut wg = self.ws_tickets.lock().unwrap_or_else(|e| e.into_inner());
        wg.retain(|w| w.expires_at > now);
        while wg.len() >= MAX_WS_TICKETS {
            wg.remove(0);
        }
        wg.push(WsTicketRecord {
            ticket: ticket.clone(),
            expires_at: now.saturating_add(WS_TICKET_TTL_SECS),
        });
        Some(ticket)
    }

    pub fn consume_ws_ticket(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        if trimmed.len() < 32 {
            return false;
        }
        let now = now_unix_secs();
        let mut wg = self.ws_tickets.lock().unwrap_or_else(|e| e.into_inner());
        wg.retain(|w| w.expires_at > now);
        let mut found = None;
        for (i, rec) in wg.iter().enumerate() {
            if constant_time_eq(rec.ticket.as_bytes(), trimmed.as_bytes()) {
                found = Some(i);
            }
        }
        if let Some(idx) = found {
            wg.remove(idx);
            true
        } else {
            false
        }
    }
}

/// Strictly typed admin protocol over root-only `admin.sock` (`SO_PEERCRED` uid == 0).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminRequest {
    Status,
    MintSession,
    ListPending,
    Decide {
        request_id: String,
        decision: DecisionKind,
        #[serde(default)]
        lease_secs: Option<u64>,
        #[serde(default)]
        force_interpreter: bool,
    },
    ListRules,
    RemoveRule {
        rule_id: String,
    },
    ListVaults,
    ReloadVaults,
    DetachVault {
        target_or_id: String,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusPayload {
    pub running: bool,
    pub pid: u32,
    pub backend: String,
    pub ui_bind: String,
    pub ui_port: u16,
    pub pending_count: usize,
    pub active_leases: usize,
    pub rule_count: usize,
    pub confirm_pin_required: bool,
    pub vaults: Vec<VaultSummaryItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSummaryItem {
    pub id: String,
    pub name: String,
    pub mount_path: String,
    pub logical_path: String,
    pub target_kind: String,
    pub storage_backend: String,
    pub fs_type: String,
    pub mode: String,
    pub hide_names: bool,
    pub mounted: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdminResponse {
    Ok { data: serde_json::Value },
    Err { code: String, message: String },
}

/// Strictly read-only observation protocol over `observe.sock` (`0660`).
/// Contains ZERO mutating variants by construction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ObserveRequest {
    Status,
    Audit {
        #[serde(default = "default_observe_limit")]
        limit: usize,
    },
    Rules,
    Taints {
        #[serde(default = "default_observe_limit")]
        limit: usize,
    },
    SubscribeEvents,
}

fn default_observe_limit() -> usize {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ObserveStreamEvent {
    Audit { entry: VaultAuditEntry },
    Taint { taint: VaultTaintEvent },
    PendingCount { count: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObserveRulesPayload {
    pub rules: Vec<VaultRule>,
    pub leases: Vec<VaultLease>,
}

pub struct VaultControlContext {
    pub store: Arc<VaultStore>,
    pub auth: Arc<VaultAuthManager>,
    pub vaults: Arc<dashmap::DashMap<String, (VaultMeta, bool)>>,
    pub ui_bind: String,
    pub ui_port: u16,
    pub backend: String,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    pub reload_tx: tokio::sync::mpsc::Sender<()>,
    pub unmount_tx: tokio::sync::mpsc::Sender<(String, tokio::sync::oneshot::Sender<Result<String, String>>)>,
}

impl VaultControlContext {
    pub fn build_status(&self) -> VaultStatusPayload {
        let mut items: Vec<VaultSummaryItem> = self
            .vaults
            .iter()
            .map(|e| {
                let (m, mounted) = e.value();
                VaultSummaryItem {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    mount_path: m.mount_path.to_string_lossy().to_string(),
                    logical_path: m.logical_target_path().to_string_lossy().to_string(),
                    target_kind: if m.is_single_file() {
                        "file".to_string()
                    } else {
                        "folder".to_string()
                    },
                    storage_backend: m.storage_backend.to_string(),
                    fs_type: m.fs_type.clone(),
                    mode: m.mode.to_string(),
                    hide_names: m.hide_names,
                    mounted: *mounted,
                    created_at: m.created_at.clone(),
                }
            })
            .collect();
        items.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        VaultStatusPayload {
            running: true,
            pid: std::process::id(),
            backend: self.backend.clone(),
            ui_bind: self.ui_bind.clone(),
            ui_port: self.ui_port,
            pending_count: self.store.pending_count(),
            active_leases: self.store.list_leases().len(),
            rule_count: self.store.list_rules().len(),
            confirm_pin_required: self.auth.requires_pin(),
            vaults: items,
        }
    }
}

#[cfg(unix)]
fn prepare_unix_socket_path(sock_path: &Path) -> Result<()> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            anyhow::bail!(
                "refusing to replace non-socket path {}",
                sock_path.display()
            );
        }
        fs::remove_file(sock_path)?;
    }
    Ok(())
}

#[cfg(unix)]
pub fn bind_admin_socket(sock_path: &Path) -> Result<UnixListener> {
    prepare_unix_socket_path(sock_path)?;
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("bind admin socket {}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", sock_path.display()))?;
    Ok(listener)
}

#[cfg(unix)]
pub fn bind_observe_socket(sock_path: &Path, observe_gid: Option<u32>) -> Result<UnixListener> {
    prepare_unix_socket_path(sock_path)?;
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("bind observe socket {}", sock_path.display()))?;
    if let Some(gid) = observe_gid {
        let euid = unsafe { libc::geteuid() };
        let _ = std::os::unix::fs::lchown(sock_path, Some(euid), Some(gid));
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660))
            .with_context(|| format!("chmod 0660 {}", sock_path.display()))?;
    } else {
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", sock_path.display()))?;
    }
    Ok(listener)
}

#[cfg(unix)]
pub async fn serve_admin_socket(
    listener: UnixListener,
    ctx: Arc<VaultControlContext>,
    expected_admin_uid: u32,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let ctx_c = Arc::clone(&ctx);
        tokio::spawn(async move {
            let _ = handle_admin_conn(stream, ctx_c, expected_admin_uid).await;
        });
    }
}

#[cfg(unix)]
async fn handle_admin_conn(
    mut stream: UnixStream,
    ctx: Arc<VaultControlContext>,
    expected_admin_uid: u32,
) -> Result<()> {
    let cred = stream.peer_cred().context("read peer_cred on admin.sock")?;
    if cred.uid() != expected_admin_uid {
        tracing::warn!(
            peer_uid = cred.uid(),
            expected_uid = expected_admin_uid,
            "Rejected unauthorized peer on admin.sock"
        );
        let resp = AdminResponse::Err {
            code: "forbidden_peer_uid".to_string(),
            message: format!(
                "admin.sock requires uid=={expected_admin_uid} (got uid={})",
                cred.uid()
            ),
        };
        let mut line = serde_json::to_string(&resp)?;
        line.push('\n');
        let _ = stream.write_all(line.as_bytes()).await;
        return Ok(());
    }

    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    if let Ok(Some(line)) = lines.next_line().await {
        let resp = match serde_json::from_str::<AdminRequest>(line.trim()) {
            Ok(req) => dispatch_admin_request(req, &ctx).await,
            Err(e) => AdminResponse::Err {
                code: "bad_request".to_string(),
                message: format!("invalid admin request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        let _ = writer.write_all(out.as_bytes()).await;
    }
    Ok(())
}

pub(crate) async fn dispatch_admin_request(
    req: AdminRequest,
    ctx: &VaultControlContext,
) -> AdminResponse {
    match req {
        AdminRequest::Status => AdminResponse::Ok {
            data: serde_json::to_value(ctx.build_status()).unwrap_or_default(),
        },
        AdminRequest::MintSession => {
            let mint = ctx.auth.mint_bootstrap_token();
            let url = format!(
                "http://{}:{}/#vault_token={}",
                ctx.ui_bind, ctx.ui_port, mint.bootstrap_token
            );
            AdminResponse::Ok {
                data: serde_json::json!({
                    "url": url,
                    "bootstrap_token": mint.bootstrap_token,
                    "expires_at_epoch": mint.expires_at_epoch,
                    "ttl_secs": mint.ttl_secs,
                    "ui_bind": ctx.ui_bind,
                    "ui_port": ctx.ui_port,
                }),
            }
        }
        AdminRequest::ListPending => {
            let pending: Vec<PendingVaultRequest> = ctx.store.list_pending();
            AdminResponse::Ok {
                data: serde_json::to_value(pending).unwrap_or_default(),
            }
        }
        AdminRequest::Decide {
            request_id,
            decision,
            lease_secs,
            force_interpreter,
        } => match ctx.store.decide_request(
            &request_id,
            decision,
            lease_secs,
            "elevated_cli",
            force_interpreter,
        ) {
            Ok(outcome) => AdminResponse::Ok {
                data: serde_json::json!({
                    "request_id": request_id,
                    "outcome": outcome,
                }),
            },
            Err(e) => AdminResponse::Err {
                code: match e {
                    crate::vault::store::VaultDecisionError::NotFound(_) => "not_found",
                    crate::vault::store::VaultDecisionError::InterpreterGuard(_) => {
                        "interpreter_guard"
                    }
                    crate::vault::store::VaultDecisionError::MissingExecutableIdentity(_) => {
                        "missing_identity"
                    }
                    crate::vault::store::VaultDecisionError::Internal(_) => "internal",
                }
                .to_string(),
                message: e.to_string(),
            },
        },
        AdminRequest::ListRules => AdminResponse::Ok {
            data: serde_json::to_value(ctx.store.list_rules()).unwrap_or_default(),
        },
        AdminRequest::RemoveRule { rule_id } => match ctx.store.remove_rule(&rule_id) {
            Ok(true) => AdminResponse::Ok {
                data: serde_json::json!({ "removed": true, "rule_id": rule_id }),
            },
            Ok(false) => AdminResponse::Err {
                code: "not_found".to_string(),
                message: format!("rule '{rule_id}' not found"),
            },
            Err(e) => AdminResponse::Err {
                code: "internal".to_string(),
                message: e.to_string(),
            },
        },
        AdminRequest::ListVaults => AdminResponse::Ok {
            data: serde_json::to_value(ctx.build_status().vaults).unwrap_or_default(),
        },
        AdminRequest::ReloadVaults => {
            let _ = ctx.reload_tx.try_send(());
            AdminResponse::Ok {
                data: serde_json::json!({ "reloading": true }),
            }
        }
        AdminRequest::DetachVault { target_or_id } => {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if ctx.unmount_tx.send((target_or_id, tx)).await.is_err() {
                return AdminResponse::Err {
                    code: "daemon_unavailable".to_string(),
                    message: "Vault daemon unmount channel is closed".to_string(),
                };
            }
            match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
                Ok(Ok(Ok(id))) => AdminResponse::Ok {
                    data: serde_json::json!({ "detached": true, "id": id }),
                },
                Ok(Ok(Err(message))) => AdminResponse::Err {
                    code: "detach_failed".to_string(),
                    message,
                },
                Ok(Err(_)) => AdminResponse::Err {
                    code: "detach_failed".to_string(),
                    message: "Vault daemon dropped detach response".to_string(),
                },
                Err(_) => AdminResponse::Err {
                    code: "timeout".to_string(),
                    message: "Timed out waiting for Vault daemon to detach mount (10s)".to_string(),
                },
            }
        }
        AdminRequest::Shutdown => {
            let _ = ctx.shutdown_tx.send(true);
            AdminResponse::Ok {
                data: serde_json::json!({ "shutting_down": true }),
            }
        }
    }
}

#[cfg(unix)]
pub async fn serve_observe_socket(listener: UnixListener, ctx: Arc<VaultControlContext>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let ctx_c = Arc::clone(&ctx);
        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            if let Ok(Some(line)) = lines.next_line().await {
                let _ = handle_observe_request_line(&line, &mut writer, &ctx_c).await;
            }
        });
    }
}

pub(crate) async fn handle_observe_request_line<W: AsyncWrite + Unpin>(
    line: &str,
    writer: &mut W,
    ctx: &Arc<VaultControlContext>,
) -> Result<()> {
    let req = match serde_json::from_str::<ObserveRequest>(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            // Strictly read-only: reject unknown/mutating requests with zero side effects.
            let resp = AdminResponse::Err {
                code: "read_only_rejected".to_string(),
                message: format!("observe.sock accepts only read-only queries: {e}"),
            };
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            let _ = writer.write_all(out.as_bytes()).await;
            return Ok(());
        }
    };

    match req {
        ObserveRequest::Status => {
            let payload = ctx.build_status();
            let resp = AdminResponse::Ok {
                data: serde_json::to_value(payload)?,
            };
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
        }
        ObserveRequest::Audit { limit } => {
            let entries: Vec<VaultAuditEntry> = ctx
                .store
                .list_audit(limit)
                .into_iter()
                .map(|e| e.to_observe_sanitized())
                .collect();
            let resp = AdminResponse::Ok {
                data: serde_json::to_value(entries)?,
            };
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
        }
        ObserveRequest::Rules => {
            let payload = ObserveRulesPayload {
                rules: ctx
                    .store
                    .list_rules()
                    .into_iter()
                    .map(|r| r.to_observe_sanitized())
                    .collect(),
                leases: ctx
                    .store
                    .list_leases()
                    .into_iter()
                    .map(|l| l.to_observe_sanitized())
                    .collect(),
            };
            let resp = AdminResponse::Ok {
                data: serde_json::to_value(payload)?,
            };
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
        }
        ObserveRequest::Taints { limit } => {
            let taints = ctx.store.list_taints(limit);
            let resp = AdminResponse::Ok {
                data: serde_json::to_value(taints)?,
            };
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
        }
        ObserveRequest::SubscribeEvents => {
            let mut rx = ctx.store.subscribe();
            let mut shutdown_rx = ctx.shutdown_tx.subscribe();
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    ev = rx.recv() => {
                        let ev = match ev {
                            Ok(e) => e,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        };
                        let mapped = match ev {
                            VaultEvent::AuditRecorded { entry } => Some(ObserveStreamEvent::Audit {
                                entry: entry.to_observe_sanitized(),
                            }),
                            VaultEvent::TaintEmitted { taint } => Some(ObserveStreamEvent::Taint { taint }),
                            VaultEvent::PendingAdded { .. } | VaultEvent::PendingResolved { .. } => {
                                Some(ObserveStreamEvent::PendingCount {
                                    count: ctx.store.pending_count(),
                                })
                            }
                            _ => None,
                        };
                        if let Some(msg) = mapped {
                            let mut out = serde_json::to_string(&msg)?;
                            out.push('\n');
                            if writer.write_all(out.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn send_admin_request(sock_path: &Path, req: &AdminRequest) -> Result<AdminResponse> {
    #[cfg(unix)]
    {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            UnixStream::connect(sock_path),
        )
        .await
        .context("timeout connecting to vault admin socket")?
        .with_context(|| format!("connect to vault admin socket {}", sock_path.display()))?;
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.write_all(line.as_bytes()))
            .await
            .context("timeout writing to vault admin socket")??;
        let _ = stream.shutdown().await;
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(12),
            reader.read_line(&mut resp_line),
        )
        .await
        .context("timeout reading response from vault admin socket")??;
        if resp_line.trim().is_empty() {
            anyhow::bail!("empty response from vault admin socket");
        }
        let resp: AdminResponse = serde_json::from_str(resp_line.trim())?;
        Ok(resp)
    }
    #[cfg(windows)]
    {
        let _ = sock_path;
        crate::vault::win_ipc::send_admin_pipe_request(req).await
    }
}
