//! In-memory opaque-UUID file & folder picker for the `:8090` File Vault tab.
//!
//! Files and folders are NEVER submitted as arbitrary raw filesystem paths in `POST /api/vault/protect`.
//! Instead, `:8090` issues short-lived opaque `node_<uuid>` handles held strictly in process RAM
//! (never written to disk, never exposed to MCP) and resolves them server-side before invoking
//! Glasstap's OS root/admin privilege elevation seam.

use crate::vault::volume::{is_forbidden_system_path, is_non_posix_fs_type, probe_fs_info};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

const HANDLE_TTL: Duration = Duration::from_secs(300);
const MAX_HANDLES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PickerKind {
    Folder,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PickerItem {
    pub uid: String,
    pub label: String,
    pub kind: PickerKind,
    pub size: u64,
    pub fs_type: String,
    pub will_encrypt_on_volume: bool,
    pub protected_vault_id: Option<String>,
    pub can_protect: bool,
}

#[derive(Debug, Clone)]
struct HandleEntry {
    canonical_path: PathBuf,
    kind: PickerKind,
    expires_at: Instant,
}

pub struct VaultNodePickerCache {
    handles: Mutex<HashMap<String, HandleEntry>>,
    reverse: Mutex<HashMap<PathBuf, String>>,
}

impl Default for VaultNodePickerCache {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultNodePickerCache {
    pub fn new() -> Self {
        Self {
            handles: Mutex::new(HashMap::new()),
            reverse: Mutex::new(HashMap::new()),
        }
    }

    fn prune_locked(handles: &mut HashMap<String, HandleEntry>, reverse: &mut HashMap<PathBuf, String>) {
        let now = Instant::now();
        handles.retain(|_, v| v.expires_at > now);
        reverse.retain(|_, id| handles.contains_key(id));
        if handles.len() >= MAX_HANDLES {
            handles.clear();
            reverse.clear();
        }
    }

    pub fn register_path(&self, canonical_path: PathBuf, kind: PickerKind) -> String {
        let mut h = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        let mut r = self.reverse.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_locked(&mut h, &mut r);

        let now = Instant::now();
        if let Some(existing_uid) = r.get(&canonical_path).cloned()
            && let Some(entry) = h.get_mut(&existing_uid)
        {
            entry.expires_at = now + HANDLE_TTL;
            return existing_uid;
        }
        let uid = format!("node_{}", &Uuid::new_v4().simple().to_string()[..16]);
        h.insert(
            uid.clone(),
            HandleEntry {
                canonical_path: canonical_path.clone(),
                kind,
                expires_at: now + HANDLE_TTL,
            },
        );
        r.insert(canonical_path, uid.clone());
        uid
    }

    /// Resolves an opaque `node_<uuid>` handle into its canonical filesystem path.
    /// Returns `None` for any unknown, expired, or non-`node_` input (rejecting raw paths).
    pub fn resolve_uid(&self, uid: &str) -> Option<(PathBuf, PickerKind)> {
        if !uid.starts_with("node_") {
            return None;
        }
        let mut h = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        let mut r = self.reverse.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_locked(&mut h, &mut r);
        h.get(uid).map(|e| (e.canonical_path.clone(), e.kind))
    }

    pub fn list_roots(&self, protected_map: &HashMap<PathBuf, String>) -> Vec<PickerItem> {
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        let home = crate::config::effective_user_home();
        if home.is_dir() {
            candidates.push(("Home".to_string(), home.clone()));
            for sub in ["Documents", "Desktop", "Downloads", "workspace", "projects", ".ssh"] {
                let p = home.join(sub);
                if p.is_dir() {
                    candidates.push((format!("Home / {sub}"), p));
                }
            }
        }

        // Discover mounted user removable media / external volumes safely.
        #[cfg(target_os = "linux")]
        {
            if let Ok(user) = std::env::var("USER") {
                for base in [format!("/media/{user}"), format!("/run/media/{user}")] {
                    if let Ok(rd) = fs::read_dir(&base) {
                        for entry in rd.flatten() {
                            if entry.path().is_dir() {
                                let name = entry.file_name().to_string_lossy().to_string();
                                candidates.push((format!("Volume: {name}"), entry.path()));
                            }
                        }
                    }
                }
            }
            if Path::new("/scratchpad").is_dir() {
                candidates.push(("Scratchpad".to_string(), PathBuf::from("/scratchpad")));
            }
            if Path::new("/links").is_dir() {
                candidates.push(("Linked Repos".to_string(), PathBuf::from("/links")));
            }
        }

        #[cfg(target_os = "macos")]
        {
            if let Ok(rd) = fs::read_dir("/Volumes") {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && fs::symlink_metadata(&p).map(|m| !m.file_type().is_symlink()).unwrap_or(false) {
                        let name = entry.file_name().to_string_lossy().to_string();
                        candidates.push((format!("Volume: {name}"), p));
                    }
                }
            }
        }

        #[cfg(windows)]
        {
            for letter in b'D'..=b'Z' {
                let root = PathBuf::from(format!("{}:\\", letter as char));
                if root.is_dir() {
                    candidates.push((format!("Drive {}:", letter as char), root));
                }
            }
        }

        let mut seen = std::collections::HashSet::new();
        let mut items = Vec::new();
        for (label, path) in candidates {
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            if !seen.insert(canon.clone()) {
                continue;
            }
            let (fs_type, is_mount_root, _) = probe_fs_info(&canon);
            let uid = self.register_path(canon.clone(), PickerKind::Folder);
            items.push(PickerItem {
                uid,
                label,
                kind: PickerKind::Folder,
                size: 0,
                will_encrypt_on_volume: is_non_posix_fs_type(&fs_type),
                fs_type,
                protected_vault_id: protected_map.get(&canon).cloned(),
                can_protect: !is_mount_root && !is_forbidden_system_path(&canon),
            });
        }
        items
    }

    pub fn list_children(
        &self,
        parent_uid: &str,
        protected_map: &HashMap<PathBuf, String>,
    ) -> anyhow::Result<Vec<PickerItem>> {
        let (parent_path, kind) = self
            .resolve_uid(parent_uid)
            .ok_or_else(|| anyhow::anyhow!("unknown or expired picker node '{parent_uid}'"))?;
        if kind != PickerKind::Folder {
            anyhow::bail!("picker node '{parent_uid}' is not a folder");
        }
        let mut items = Vec::new();
        let rd = fs::read_dir(&parent_path)?;
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            // Never expose internal encrypted backing blobs in the picker.
            if name.starts_with(".glasstap-vault-") && name.ends_with(".enc") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let item_kind = if meta.file_type().is_dir() {
                PickerKind::Folder
            } else if meta.file_type().is_file() {
                PickerKind::File
            } else {
                continue;
            };
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            if is_forbidden_system_path(&canon) {
                continue;
            }
            let (fs_type, is_mount_root, _) = probe_fs_info(&canon);
            let uid = self.register_path(canon.clone(), item_kind);
            items.push(PickerItem {
                uid,
                label: name,
                kind: item_kind,
                size: if item_kind == PickerKind::File {
                    meta.len()
                } else {
                    0
                },
                will_encrypt_on_volume: is_non_posix_fs_type(&fs_type),
                fs_type,
                protected_vault_id: protected_map.get(&canon).cloned(),
                can_protect: !is_mount_root && !is_forbidden_system_path(&canon),
            });
        }
        items.sort_by(|a, b| {
            let ak = if a.kind == PickerKind::Folder { 0 } else { 1 };
            let bk = if b.kind == PickerKind::Folder { 0 } else { 1 };
            ak.cmp(&bk).then_with(|| a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()))
        });
        Ok(items)
    }
}
