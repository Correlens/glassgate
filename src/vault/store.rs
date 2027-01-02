use crate::time_util::now_rfc3339;
use crate::vault::proc_tree::{AttributionConfidence, CallerIdentity};
use crate::vault::{VaultMeta, VaultOp, VaultPaths, atomic_write_root_file};
use anyhow::{Context, Result};
use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_AUDIT_RING: usize = 1000;
const MAX_TAINT_RING: usize = 500;
const DEFAULT_LEASE_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    AllowOnce,
    AllowLease,
    DenyOnce,
    AllowAlways,
    DenyAlways,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Granted,
    Denied,
    Timeout,
    Lease,
    RuleAllow,
    RuleDeny,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingVaultRequest {
    pub id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub rel_path: String,
    pub hide_names: bool,
    pub op: VaultOp,
    pub caller: CallerIdentity,
    pub caller_chain: String,
    #[serde(default)]
    pub dlp_tags: Vec<String>,
    pub created_at: String,
    pub expires_at_epoch: u64,
    pub is_interpreter: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultLease {
    pub id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub rel_path: String,
    pub hide_names: bool,
    pub op: VaultOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    pub session_root_pid: u32,
    pub caller_chain: String,
    pub created_at: String,
    pub expires_at_epoch: u64,
    pub actor: String,
}

impl VaultLease {
    pub fn to_observe_sanitized(&self) -> Self {
        let mut c = self.clone();
        if c.hide_names {
            c.rel_path = mask_hidden_path(&c.rel_path);
        }
        c
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRule {
    pub id: String,
    pub vault_id: String,
    pub rel_path: String,
    #[serde(default)]
    pub hide_names: bool,
    pub op: VaultOp,
    pub decision: RuleDecision,
    pub exe_path: String,
    pub exe_sha256: String,
    pub created_at: String,
    pub actor: String,
    #[serde(default)]
    pub forced_interpreter: bool,
}

impl VaultRule {
    pub fn to_observe_sanitized(&self) -> Self {
        let mut c = self.clone();
        if c.hide_names {
            c.rel_path = mask_hidden_path(&c.rel_path);
        }
        c
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RulesFileDoc {
    #[serde(default = "default_rules_version")]
    version: u32,
    #[serde(default)]
    rules: Vec<VaultRule>,
}

fn default_rules_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAuditEntry {
    pub id: String,
    pub timestamp: String,
    pub ts_epoch: u64,
    pub vault_id: String,
    pub vault_name: String,
    pub rel_path: String,
    #[serde(default)]
    pub hide_names: bool,
    pub op: VaultOp,
    pub outcome: AuditOutcome,
    pub actor: String,
    pub caller_pid: u32,
    pub caller_chain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    pub attribution: AttributionConfidence,
    #[serde(default)]
    pub dlp_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

impl VaultAuditEntry {
    pub fn to_observe_sanitized(&self) -> Self {
        let mut c = self.clone();
        if c.hide_names {
            c.rel_path = mask_hidden_path(&c.rel_path);
        }
        c
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultTaintEvent {
    pub audit_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub path_hint: String,
    pub pid: u32,
    pub ancestor_pids: Vec<u32>,
    pub process_chain: String,
    #[serde(default)]
    pub dlp_tags: Vec<String>,
    pub granted_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VaultEvent {
    PendingAdded { request: PendingVaultRequest },
    PendingResolved { id: String, outcome: AuditOutcome },
    LeaseAdded { lease: VaultLease },
    LeaseRemoved { id: String },
    RuleAdded { rule: VaultRule },
    RuleRemoved { id: String },
    AuditRecorded { entry: VaultAuditEntry },
    TaintEmitted { taint: VaultTaintEvent },
    VaultsUpdated { count: usize },
}

#[derive(Debug, Clone)]
pub enum VaultDecisionError {
    NotFound(String),
    InterpreterGuard(String),
    MissingExecutableIdentity(String),
    Internal(String),
}

impl std::fmt::Display for VaultDecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m)
            | Self::InterpreterGuard(m)
            | Self::MissingExecutableIdentity(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for VaultDecisionError {}

struct PendingResolution {
    allowed: bool,
    outcome: AuditOutcome,
    actor: String,
    rule_id: Option<String>,
}

struct PendingSlot {
    request: PendingVaultRequest,
    tx: oneshot::Sender<PendingResolution>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn mask_hidden_path(rel_path: &str) -> String {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(rel_path.as_bytes());
    let digest = ctx.finish();
    let hex_str = hex::encode(digest.as_ref());
    format!("[hidden:{}]", &hex_str[..12])
}

/// Identifies general-purpose shells, script runtimes, and generic file utilities
/// that MUST NOT be given persistent `allow` rules unless explicitly forced by the human.
pub fn is_general_purpose_interpreter(exe_path: &str) -> bool {
    let base = Path::new(exe_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if base.is_empty() {
        return true;
    }
    const EXACT: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "fish",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "cp",
        "mv",
        "rm",
        "dd",
        "tee",
        "awk",
        "gawk",
        "mawk",
        "sed",
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "node",
        "nodejs",
        "deno",
        "bun",
        "perl",
        "ruby",
        "php",
        "lua",
        "luajit",
        "vim",
        "nvim",
        "vi",
        "nano",
        "emacs",
        "env",
        "xargs",
        "find",
        "tar",
        "zip",
        "unzip",
        "gzip",
        "base64",
        "openssl",
        "xxd",
        "strings",
        "grep",
        "rg",
        "jq",
        "yq",
        "busybox",
        "coreutils",
    ];
    if EXACT.contains(&base.as_str()) {
        return true;
    }
    if base.starts_with("python")
        || base.starts_with("perl5")
        || base.starts_with("ruby")
        || base.starts_with("php")
        || base.starts_with("node")
    {
        return true;
    }
    false
}

pub struct VaultStore {
    rules_file: PathBuf,
    audit_file: PathBuf,
    request_timeout: Duration,
    pending: Mutex<HashMap<String, PendingSlot>>,
    leases: RwLock<Vec<VaultLease>>,
    rules: RwLock<Vec<VaultRule>>,
    audit_ring: RwLock<VecDeque<VaultAuditEntry>>,
    taint_ring: RwLock<VecDeque<VaultTaintEvent>>,
    audit_write_lock: Mutex<()>,
    tx: broadcast::Sender<VaultEvent>,
}

impl VaultStore {
    pub fn open(paths: &VaultPaths, request_timeout: Duration) -> Result<Self> {
        let rules_file = paths.rules_file();
        let audit_file = paths.audit_file();
        let rules = load_rules_file(&rules_file).unwrap_or_default();
        let audit_ring = load_recent_audit(&audit_file, MAX_AUDIT_RING);
        let (tx, _) = broadcast::channel(512);
        Ok(Self {
            rules_file,
            audit_file,
            request_timeout,
            pending: Mutex::new(HashMap::new()),
            leases: RwLock::new(Vec::new()),
            rules: RwLock::new(rules),
            audit_ring: RwLock::new(audit_ring),
            taint_ring: RwLock::new(VecDeque::new()),
            audit_write_lock: Mutex::new(()),
            tx,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<VaultEvent> {
        self.tx.subscribe()
    }

    // Public accessor for vault timeout config / tests (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    pub fn list_pending(&self) -> Vec<PendingVaultRequest> {
        let g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PendingVaultRequest> = g.values().map(|s| s.request.clone()).collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        out
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn list_leases(&self) -> Vec<VaultLease> {
        self.prune_expired_leases();
        self.leases.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn list_rules(&self) -> Vec<VaultRule> {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn list_audit(&self, limit: usize) -> Vec<VaultAuditEntry> {
        let cap = limit.clamp(1, MAX_AUDIT_RING);
        let g = self.audit_ring.read().unwrap_or_else(|e| e.into_inner());
        g.iter().rev().take(cap).cloned().collect()
    }

    pub fn list_taints(&self, limit: usize) -> Vec<VaultTaintEvent> {
        let cap = limit.clamp(1, MAX_TAINT_RING);
        let g = self.taint_ring.read().unwrap_or_else(|e| e.into_inner());
        g.iter().rev().take(cap).cloned().collect()
    }

    pub fn prune_expired_leases(&self) {
        let now = now_unix_secs();
        let mut g = self.leases.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|l| l.expires_at_epoch > now);
    }

    pub fn revoke_lease(&self, id: &str) -> bool {
        let mut g = self.leases.write().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|l| l.id != id);
        let removed = g.len() != before;
        drop(g);
        if removed {
            let _ = self.tx.send(VaultEvent::LeaseRemoved { id: id.to_string() });
        }
        removed
    }

    pub fn remove_rule(&self, id: &str) -> Result<bool> {
        let mut g = self.rules.write().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|r| r.id != id);
        let removed = g.len() != before;
        let snapshot = g.clone();
        drop(g);
        if removed {
            save_rules_file(&self.rules_file, &snapshot)?;
            let _ = self.tx.send(VaultEvent::RuleRemoved { id: id.to_string() });
        }
        Ok(removed)
    }

    // Direct rule creation helper for tests and administrative callers (openspec/specs/file-vault/spec.md)
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn add_rule_direct(
        &self,
        vault: &VaultMeta,
        rel_path: &str,
        op: VaultOp,
        decision: RuleDecision,
        exe_path: &str,
        exe_sha256: &str,
        actor: &str,
        force_interpreter: bool,
    ) -> std::result::Result<VaultRule, VaultDecisionError> {
        if exe_path.trim().is_empty() || exe_sha256.trim().len() != 64 {
            return Err(VaultDecisionError::MissingExecutableIdentity(
                "persistent rule requires a verified executable path and 64-hex SHA-256 hash"
                    .to_string(),
            ));
        }
        if decision == RuleDecision::Allow
            && is_general_purpose_interpreter(exe_path)
            && !force_interpreter
        {
            return Err(VaultDecisionError::InterpreterGuard(format!(
                "refusing persistent allow rule for general-purpose interpreter '{exe_path}'; pass force_interpreter=true only if you understand the risk"
            )));
        }
        let rule = VaultRule {
            id: format!("rule_{}", &Uuid::new_v4().simple().to_string()[..10]),
            vault_id: vault.id.clone(),
            rel_path: rel_path.to_string(),
            hide_names: vault.hide_names,
            op,
            decision,
            exe_path: exe_path.to_string(),
            exe_sha256: exe_sha256.to_ascii_lowercase(),
            created_at: now_rfc3339(),
            actor: actor.to_string(),
            forced_interpreter: force_interpreter && is_general_purpose_interpreter(exe_path),
        };
        let mut g = self.rules.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|r| {
            !(r.vault_id == rule.vault_id
                && r.rel_path == rule.rel_path
                && r.op == rule.op
                && r.exe_path == rule.exe_path)
        });
        g.push(rule.clone());
        let snapshot = g.clone();
        drop(g);
        if let Err(e) = save_rules_file(&self.rules_file, &snapshot) {
            return Err(VaultDecisionError::Internal(format!(
                "failed to persist rules.yaml: {e}"
            )));
        }
        let _ = self.tx.send(VaultEvent::RuleAdded { rule: rule.clone() });
        Ok(rule)
    }

    fn match_active_lease(
        &self,
        vault_id: &str,
        rel_path: &str,
        op: VaultOp,
        caller: &CallerIdentity,
    ) -> Option<VaultLease> {
        self.prune_expired_leases();
        let now = now_unix_secs();
        let root_pid = caller.session_root_pid();
        let g = self.leases.read().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .find(|l| {
                l.expires_at_epoch > now
                    && l.vault_id == vault_id
                    && l.rel_path == rel_path
                    && l.op == op
                    && l.exe_path == caller.exe_path
                    && l.exe_sha256 == caller.exe_sha256
                    && (l.session_root_pid == 0 || l.session_root_pid == root_pid)
            })
            .cloned()
    }

    fn match_persistent_rule(
        &self,
        vault_id: &str,
        rel_path: &str,
        op: VaultOp,
        caller: &CallerIdentity,
    ) -> Option<VaultRule> {
        let exe = caller.exe_path.as_deref()?;
        let sha = caller.exe_sha256.as_deref()?;
        let g = self.rules.read().unwrap_or_else(|e| e.into_inner());
        for r in g.iter() {
            if r.vault_id == vault_id && r.rel_path == rel_path && r.op == op && r.exe_path == exe {
                if r.exe_sha256.eq_ignore_ascii_case(sha) {
                    return Some(r.clone());
                }
                tracing::warn!(
                    rule_id = %r.id,
                    exe = %exe,
                    expected_sha = %r.exe_sha256,
                    actual_sha = %sha,
                    "Vault rule rejected due to executable SHA-256 mismatch"
                );
            }
        }
        None
    }

    pub async fn authorize_access(
        &self,
        vault: &VaultMeta,
        rel_path: &str,
        op: VaultOp,
        caller: CallerIdentity,
        dlp_tags: Vec<String>,
    ) -> bool {
        // 1. Check active ephemeral lease first.
        if let Some(lease) = self.match_active_lease(&vault.id, rel_path, op, &caller) {
            let entry = self.record_audit(
                vault,
                rel_path,
                op,
                AuditOutcome::Lease,
                &format!("lease:{}", lease.id),
                &caller,
                &dlp_tags,
                None,
            );
            if op == VaultOp::Read {
                self.emit_taint(vault, &entry, &caller);
            }
            return true;
        }

        // 2. Check persistent SHA-256 rule.
        if let Some(rule) = self.match_persistent_rule(&vault.id, rel_path, op, &caller) {
            let (allowed, outcome) = match rule.decision {
                RuleDecision::Allow => (true, AuditOutcome::RuleAllow),
                RuleDecision::Deny => (false, AuditOutcome::RuleDeny),
            };
            let entry = self.record_audit(
                vault,
                rel_path,
                op,
                outcome,
                &format!("rule:{}", rule.id),
                &caller,
                &dlp_tags,
                Some(rule.id.clone()),
            );
            if allowed && op == VaultOp::Read {
                self.emit_taint(vault, &entry, &caller);
            }
            return allowed;
        }

        // 3. Queue pending approval and block caller until decision or timeout (fail closed).
        let req_id = format!("vreq_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let now = now_unix_secs();
        let expires_at_epoch = now.saturating_add(self.request_timeout.as_secs().max(1));
        let is_interp = caller
            .exe_path
            .as_deref()
            .map(is_general_purpose_interpreter)
            .unwrap_or(true);

        let pending_req = PendingVaultRequest {
            id: req_id.clone(),
            vault_id: vault.id.clone(),
            vault_name: vault.name.clone(),
            rel_path: rel_path.to_string(),
            hide_names: vault.hide_names,
            op,
            caller_chain: caller.breadcrumb(),
            caller: caller.clone(),
            dlp_tags: dlp_tags.clone(),
            created_at: now_rfc3339(),
            expires_at_epoch,
            is_interpreter: is_interp,
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(
                req_id.clone(),
                PendingSlot {
                    request: pending_req.clone(),
                    tx,
                },
            );
        }
        let _ = self.tx.send(VaultEvent::PendingAdded {
            request: pending_req,
        });

        // If the caller aborts mid-wait (e.g. Ctrl-C -> FUSE_INTERRUPT drops this future),
        // immediately remove the pending slot, broadcast PendingResolved, and record audit.
        struct PendingCancelGuard<'a> {
            store: &'a VaultStore,
            vault: &'a VaultMeta,
            rel_path: &'a str,
            op: VaultOp,
            caller: &'a CallerIdentity,
            dlp_tags: &'a [String],
            req_id: String,
            armed: bool,
        }
        impl Drop for PendingCancelGuard<'_> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let removed = {
                    let mut g = self.store.pending.lock().unwrap_or_else(|e| e.into_inner());
                    g.remove(&self.req_id).is_some()
                };
                if removed {
                    let _ = self.store.tx.send(VaultEvent::PendingResolved {
                        id: self.req_id.clone(),
                        outcome: AuditOutcome::Denied,
                    });
                    let _ = self.store.record_audit(
                        self.vault,
                        self.rel_path,
                        self.op,
                        AuditOutcome::Denied,
                        "caller_interrupted",
                        self.caller,
                        self.dlp_tags,
                        None,
                    );
                }
            }
        }
        let mut cancel_guard = PendingCancelGuard {
            store: self,
            vault,
            rel_path,
            op,
            caller: &caller,
            dlp_tags: &dlp_tags,
            req_id: req_id.clone(),
            armed: true,
        };

        let wait_res = tokio::time::timeout(self.request_timeout, rx).await;
        cancel_guard.armed = false;
        drop(cancel_guard);
        match wait_res {
            Ok(Ok(res)) => {
                let entry = self.record_audit(
                    vault,
                    rel_path,
                    op,
                    res.outcome,
                    &res.actor,
                    &caller,
                    &dlp_tags,
                    res.rule_id,
                );
                if res.allowed && op == VaultOp::Read {
                    self.emit_taint(vault, &entry, &caller);
                }
                res.allowed
            }
            Ok(Err(_)) | Err(_) => {
                // Timeout or shutdown: remove pending slot cleanly and fail closed.
                {
                    let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                    g.remove(&req_id);
                }
                let _ = self.tx.send(VaultEvent::PendingResolved {
                    id: req_id,
                    outcome: AuditOutcome::Timeout,
                });
                let _ = self.record_audit(
                    vault,
                    rel_path,
                    op,
                    AuditOutcome::Timeout,
                    "timeout",
                    &caller,
                    &dlp_tags,
                    None,
                );
                false
            }
        }
    }

    pub fn decide_request(
        &self,
        req_id: &str,
        decision: DecisionKind,
        lease_secs: Option<u64>,
        actor: &str,
        force_interpreter: bool,
    ) -> std::result::Result<AuditOutcome, VaultDecisionError> {
        // Peek first so validation failures (interpreter guard / missing sha) don't drop the pending prompt!
        let req = {
            let g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            g.get(req_id)
                .map(|s| s.request.clone())
                .ok_or_else(|| VaultDecisionError::NotFound(format!("pending request '{req_id}' not found")))?
        };

        let mut created_rule_id: Option<String> = None;

        if matches!(decision, DecisionKind::AllowAlways | DecisionKind::DenyAlways) {
            let exe_path = req.caller.exe_path.clone().ok_or_else(|| {
                VaultDecisionError::MissingExecutableIdentity(
                    "cannot create persistent rule without verified executable path".to_string(),
                )
            })?;
            let exe_sha = req.caller.exe_sha256.clone().ok_or_else(|| {
                VaultDecisionError::MissingExecutableIdentity(
                    "cannot create persistent rule without verified executable SHA-256".to_string(),
                )
            })?;
            let rdec = if decision == DecisionKind::AllowAlways {
                RuleDecision::Allow
            } else {
                RuleDecision::Deny
            };
            if rdec == RuleDecision::Allow
                && is_general_purpose_interpreter(&exe_path)
                && !force_interpreter
            {
                return Err(VaultDecisionError::InterpreterGuard(format!(
                    "refusing persistent allow rule for general-purpose interpreter '{exe_path}'; confirm force_interpreter to override"
                )));
            }
            let rule = VaultRule {
                id: format!("rule_{}", &Uuid::new_v4().simple().to_string()[..10]),
                vault_id: req.vault_id.clone(),
                rel_path: req.rel_path.clone(),
                hide_names: req.hide_names,
                op: req.op,
                decision: rdec,
                exe_path,
                exe_sha256: exe_sha.to_ascii_lowercase(),
                created_at: now_rfc3339(),
                actor: actor.to_string(),
                forced_interpreter: force_interpreter && req.is_interpreter,
            };
            let mut rg = self.rules.write().unwrap_or_else(|e| e.into_inner());
            rg.retain(|r| {
                !(r.vault_id == rule.vault_id
                    && r.rel_path == rule.rel_path
                    && r.op == rule.op
                    && r.exe_path == rule.exe_path)
            });
            rg.push(rule.clone());
            let snapshot = rg.clone();
            drop(rg);
            save_rules_file(&self.rules_file, &snapshot)
                .map_err(|e| VaultDecisionError::Internal(format!("save rules.yaml: {e}")))?;
            created_rule_id = Some(rule.id.clone());
            let _ = self.tx.send(VaultEvent::RuleAdded { rule });
        }

        if decision == DecisionKind::AllowLease {
            let ttl = lease_secs.unwrap_or(DEFAULT_LEASE_SECS).clamp(15, 3600);
            let lease = VaultLease {
                id: format!("lease_{}", &Uuid::new_v4().simple().to_string()[..10]),
                vault_id: req.vault_id.clone(),
                vault_name: req.vault_name.clone(),
                rel_path: req.rel_path.clone(),
                hide_names: req.hide_names,
                op: req.op,
                exe_path: req.caller.exe_path.clone(),
                exe_sha256: req.caller.exe_sha256.clone(),
                session_root_pid: req.caller.session_root_pid(),
                caller_chain: req.caller_chain.clone(),
                created_at: now_rfc3339(),
                expires_at_epoch: now_unix_secs().saturating_add(ttl),
                actor: actor.to_string(),
            };
            {
                let mut lg = self.leases.write().unwrap_or_else(|e| e.into_inner());
                lg.push(lease.clone());
            }
            let _ = self.tx.send(VaultEvent::LeaseAdded { lease });
        }

        let (allowed, outcome) = match decision {
            DecisionKind::AllowOnce => (true, AuditOutcome::Granted),
            DecisionKind::AllowLease => (true, AuditOutcome::Lease),
            DecisionKind::DenyOnce => (false, AuditOutcome::Denied),
            DecisionKind::AllowAlways => (true, AuditOutcome::RuleAllow),
            DecisionKind::DenyAlways => (false, AuditOutcome::RuleDeny),
        };

        let slot = {
            let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            g.remove(req_id).ok_or_else(|| {
                VaultDecisionError::NotFound(format!("pending request '{req_id}' already resolved"))
            })?
        };
        let _ = slot.tx.send(PendingResolution {
            allowed,
            outcome,
            actor: actor.to_string(),
            rule_id: created_rule_id,
        });
        let _ = self.tx.send(VaultEvent::PendingResolved {
            id: req_id.to_string(),
            outcome,
        });
        Ok(outcome)
    }

    pub fn deny_all_pending(&self) {
        let slots: Vec<(String, PendingSlot)> = {
            let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            g.drain().collect()
        };
        for (id, slot) in slots {
            let _ = slot.tx.send(PendingResolution {
                allowed: false,
                outcome: AuditOutcome::Denied,
                actor: "daemon_shutdown".to_string(),
                rule_id: None,
            });
            let _ = self.tx.send(VaultEvent::PendingResolved {
                id,
                outcome: AuditOutcome::Denied,
            });
        }
    }

    // Audit entry construction takes explicit typed fields to avoid untyped maps
    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        vault: &VaultMeta,
        rel_path: &str,
        op: VaultOp,
        outcome: AuditOutcome,
        actor: &str,
        caller: &CallerIdentity,
        dlp_tags: &[String],
        rule_id: Option<String>,
    ) -> VaultAuditEntry {
        let entry = VaultAuditEntry {
            id: format!("vaud_{}", &Uuid::new_v4().simple().to_string()[..12]),
            timestamp: now_rfc3339(),
            ts_epoch: now_unix_secs(),
            vault_id: vault.id.clone(),
            vault_name: vault.name.clone(),
            rel_path: rel_path.to_string(),
            hide_names: vault.hide_names,
            op,
            outcome,
            actor: actor.to_string(),
            caller_pid: caller.pid,
            caller_chain: caller.breadcrumb(),
            exe_path: caller.exe_path.clone(),
            exe_sha256: caller.exe_sha256.clone(),
            attribution: caller.attribution,
            dlp_tags: dlp_tags.to_vec(),
            rule_id,
        };

        {
            let mut ring = self.audit_ring.write().unwrap_or_else(|e| e.into_inner());
            ring.push_back(entry.clone());
            while ring.len() > MAX_AUDIT_RING {
                ring.pop_front();
            }
        }

        if let Ok(line) = serde_json::to_string(&entry) {
            let _lock = self.audit_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(parent) = self.audit_file.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            match opts.open(&self.audit_file) {
                Ok(mut f) => {
                    if let Err(e) = writeln!(f, "{line}") {
                        tracing::error!(
                            path = %self.audit_file.display(),
                            "Failed to append File Vault audit entry: {e}"
                        );
                    }
                    #[cfg(unix)]
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                }
                Err(e) => {
                    tracing::error!(
                        path = %self.audit_file.display(),
                        "Failed to open File Vault audit log for append: {e}"
                    );
                }
            }
        }

        let _ = self.tx.send(VaultEvent::AuditRecorded {
            entry: entry.clone(),
        });
        entry
    }

    fn emit_taint(&self, vault: &VaultMeta, entry: &VaultAuditEntry, caller: &CallerIdentity) {
        if caller.pid == 0 && caller.ancestors.is_empty() {
            return;
        }
        let path_hint = if vault.hide_names {
            mask_hidden_path(&entry.rel_path)
        } else {
            entry.rel_path.clone()
        };
        let taint = VaultTaintEvent {
            audit_id: entry.id.clone(),
            vault_id: vault.id.clone(),
            vault_name: vault.name.clone(),
            path_hint,
            pid: caller.pid,
            ancestor_pids: caller.ancestor_pids(),
            process_chain: caller.breadcrumb(),
            dlp_tags: entry.dlp_tags.clone(),
            granted_at_epoch: entry.ts_epoch,
        };
        {
            let mut tg = self.taint_ring.write().unwrap_or_else(|e| e.into_inner());
            tg.push_back(taint.clone());
            while tg.len() > MAX_TAINT_RING {
                tg.pop_front();
            }
        }
        let _ = self.tx.send(VaultEvent::TaintEmitted { taint });
    }
}

fn load_rules_file(path: &Path) -> Result<Vec<VaultRule>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let doc: RulesFileDoc =
        serde_saphyr::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
    Ok(doc.rules)
}

fn save_rules_file(path: &Path, rules: &[VaultRule]) -> Result<()> {
    let doc = RulesFileDoc {
        version: 1,
        rules: rules.to_vec(),
    };
    let yaml = serde_saphyr::to_string(&doc).context("serialize vault rules yaml")?;
    atomic_write_root_file(path, yaml.as_bytes(), 0o600)
}

fn load_recent_audit(path: &Path, max_entries: usize) -> VecDeque<VaultAuditEntry> {
    let mut ring = VecDeque::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return ring;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<VaultAuditEntry>(trimmed) {
            ring.push_back(entry);
            if ring.len() > max_entries {
                ring.pop_front();
            }
        }
    }
    ring
}
