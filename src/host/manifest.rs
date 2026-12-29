use crate::brand::APP_VERSION;
use crate::config::atomic_write_text;
use crate::time_util::now_rfc3339;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlterationKind {
    Binary,
    Symlink,
    Completion,
    ShellBlock,
    EnvProfile,
    SystemdUnit,
    LaunchdPlist,
    OpenrcService,
    RunitService,
    CronJob,
    PolkitPolicy,
    SystemCa,
    BrowserCa,
    Firewall,
    DnsContainer,
    DnsRoute,
    VaultBacking,
    VaultSystemdUnit,
    VaultLaunchdPlist,
}

impl std::fmt::Display for AlterationKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Binary => "binary",
            Self::Symlink => "symlink",
            Self::Completion => "completion",
            Self::ShellBlock => "shell_block",
            Self::EnvProfile => "env_profile",
            Self::SystemdUnit => "systemd_unit",
            Self::LaunchdPlist => "launchd_plist",
            Self::OpenrcService => "openrc_service",
            Self::RunitService => "runit_service",
            Self::CronJob => "cron_job",
            Self::PolkitPolicy => "polkit_policy",
            Self::SystemCa => "system_ca",
            Self::BrowserCa => "browser_ca",
            Self::Firewall => "firewall",
            Self::DnsContainer => "dns_container",
            Self::DnsRoute => "dns_route",
            Self::VaultBacking => "vault_backing",
            Self::VaultSystemdUnit => "vault_systemd_unit",
            Self::VaultLaunchdPlist => "vault_launchd_plist",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub kind: AlterationKind,
    pub target: String,
    pub requires_root: bool,
    #[serde(default)]
    pub meta: HashMap<String, String>,
    pub recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortReassignment {
    pub service: String,
    pub bind: String,
    pub requested: u16,
    pub assigned: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimePortsSnapshot {
    pub pid: u32,
    pub ui_bind: String,
    pub ui_port: u16,
    pub proxy_bind: String,
    pub http_proxy_port: u16,
    pub socks5_port: u16,
    pub transparent_port: u16,
    #[serde(default)]
    pub reassignments: Vec<PortReassignment>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemManifest {
    pub schema_version: u32,
    pub app_slug: String,
    pub app_version: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_ports: Option<RuntimePortsSnapshot>,
    #[serde(default)]
    pub entries: Vec<ManifestEntry>,
}

impl SystemManifest {
    pub fn empty(slug: &str) -> Self {
        Self {
            schema_version: 1,
            app_slug: slug.to_string(),
            app_version: APP_VERSION.to_string(),
            updated_at: now_rfc3339(),
            runtime_ports: None,
            entries: Vec::new(),
        }
    }

    pub fn load(path: &Path, slug: &str) -> Self {
        if !path.exists() {
            return Self::empty(slug);
        }
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or_else(|| Self::empty(slug))
    }

    pub fn save(&mut self, path: &Path) -> Result<()> {
        self.app_version = APP_VERSION.to_string();
        self.updated_at = now_rfc3339();
        let raw = serde_json::to_string_pretty(self).context("serialize manifest")?;
        atomic_write_text(path, &format!("{raw}\n"), 0o644)
    }

    pub fn upsert(
        &mut self,
        id: impl Into<String>,
        kind: AlterationKind,
        target: impl Into<String>,
        requires_root: bool,
        meta: HashMap<String, String>,
    ) {
        let id = id.into();
        let entry = ManifestEntry {
            id: id.clone(),
            kind,
            target: target.into(),
            requires_root,
            meta,
            recorded_at: now_rfc3339(),
        };
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            self.entries[pos] = entry;
        } else {
            self.entries.push(entry);
        }
    }

    pub fn remove_by_kind(&mut self, kind: &AlterationKind) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| &e.kind != kind);
        before - self.entries.len()
    }

    pub fn remove_by_id(&mut self, id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        before - self.entries.len()
    }
}

pub fn record_alteration(
    manifest_path: &Path,
    slug: &str,
    id: impl Into<String>,
    kind: AlterationKind,
    target: impl Into<String>,
    requires_root: bool,
    meta: HashMap<String, String>,
) {
    let mut m = SystemManifest::load(manifest_path, slug);
    m.upsert(id, kind, target, requires_root, meta);
    let _ = m.save(manifest_path);
}

pub fn clear_alteration_kind(manifest_path: &Path, slug: &str, kind: &AlterationKind) {
    if !manifest_path.exists() {
        return;
    }
    let mut m = SystemManifest::load(manifest_path, slug);
    if m.remove_by_kind(kind) > 0 {
        let _ = m.save(manifest_path);
    }
}

pub fn record_runtime_ports(manifest_path: &Path, slug: &str, snapshot: RuntimePortsSnapshot) {
    let mut m = SystemManifest::load(manifest_path, slug);
    m.runtime_ports = Some(snapshot);
    let _ = m.save(manifest_path);
}

pub fn clear_runtime_ports(manifest_path: &Path, slug: &str, pid: u32) {
    if !manifest_path.exists() {
        return;
    }
    let mut m = SystemManifest::load(manifest_path, slug);
    if m.runtime_ports.as_ref().is_some_and(|rp| rp.pid == pid) {
        m.runtime_ports = None;
        let _ = m.save(manifest_path);
    }
}
