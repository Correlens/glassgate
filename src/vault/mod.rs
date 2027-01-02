pub mod auth;
pub mod crypto;
pub mod daemon;
pub mod fs_core;
pub mod observe_client;
pub mod picker;
pub mod proc_tree;
pub mod service;
pub mod store;
pub mod volume;
pub mod watch_tui;
pub mod web;

#[cfg(target_os = "linux")]
pub mod linux_dbus_notify;
#[cfg(target_os = "linux")]
pub mod linux_fuse;
#[cfg(any(target_os = "macos", all(unix, test)))]
pub mod macos_nfs;
#[cfg(windows)]
pub mod win_ipc;
#[cfg(windows)]
pub mod windows_cfapi;

use crate::host::manifest::{AlterationKind, SystemManifest};
use crate::time_util::now_rfc3339;
use crate::vault::crypto::{VaultMasterKey, decrypt_blob_to_file, encrypt_file_to_blob};
use crate::vault::volume::inspect_target_volume;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultMode {
    ReadWrite,
    ReadOnly,
}

impl std::fmt::Display for VaultMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadWrite => f.write_str("rw"),
            Self::ReadOnly => f.write_str("ro"),
        }
    }
}

impl std::str::FromStr for VaultMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rw" | "read_write" | "read-write" => Ok(Self::ReadWrite),
            "ro" | "read_only" | "read-only" => Ok(Self::ReadOnly),
            other => anyhow::bail!("invalid vault mode '{other}' (expected 'rw' or 'ro')"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultOp {
    Read,
    Write,
    Delete,
    Rename,
}

impl std::fmt::Display for VaultOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read => f.write_str("READ"),
            Self::Write => f.write_str("WRITE"),
            Self::Delete => f.write_str("DELETE"),
            Self::Rename => f.write_str("RENAME"),
        }
    }
}

impl std::str::FromStr for VaultOp {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" | "r" => Ok(Self::Read),
            "write" | "w" | "create" | "truncate" => Ok(Self::Write),
            "delete" | "del" | "unlink" | "rm" => Ok(Self::Delete),
            "rename" | "mv" => Ok(Self::Rename),
            other => anyhow::bail!("invalid vault op '{other}' (expected read|write|delete|rename)"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VaultTargetKind {
    #[default]
    Directory,
    SingleFile {
        file_name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VaultStorageBackend {
    #[default]
    HostPlain0700,
    OnVolumeEncrypted,
}

impl std::fmt::Display for VaultStorageBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostPlain0700 => f.write_str("host_0700"),
            Self::OnVolumeEncrypted => f.write_str("on_volume_aead"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMeta {
    pub id: String,
    pub name: String,
    /// Directory where the VFS is mounted (equals `original_path` for folders; `<run_dir>/mounts/<id>` for single files).
    pub mount_path: PathBuf,
    /// Original user-facing file or directory path before protection.
    #[serde(default)]
    pub original_path: Option<PathBuf>,
    /// Directory containing the backing files (either `<state_dir>/backing/<id>/data` or `<target_parent>/.glasstap-vault-<id>.enc`).
    pub backing_data_dir: PathBuf,
    #[serde(default)]
    pub target_kind: VaultTargetKind,
    #[serde(default)]
    pub storage_backend: VaultStorageBackend,
    #[serde(default = "default_fs_type")]
    pub fs_type: String,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub dir_mode: u32,
    pub mode: VaultMode,
    #[serde(default)]
    pub hide_names: bool,
    pub created_at: String,
}

fn default_fs_type() -> String {
    "unknown".to_string()
}

impl VaultMeta {
    pub fn logical_target_path(&self) -> PathBuf {
        self.original_path
            .clone()
            .unwrap_or_else(|| self.mount_path.clone())
    }

    pub fn is_single_file(&self) -> bool {
        matches!(self.target_kind, VaultTargetKind::SingleFile { .. })
    }
}

#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
}

impl VaultPaths {
    pub fn system_default() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                state_dir: PathBuf::from("/Library/Application Support/glasstap-vault"),
                run_dir: PathBuf::from("/var/run/glasstap-vault"),
            }
        }
        #[cfg(windows)]
        {
            let prog_data =
                std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
            let base = PathBuf::from(prog_data).join("Glasstap").join("vault");
            Self {
                state_dir: base.clone(),
                run_dir: base.join("run"),
            }
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Self {
                state_dir: PathBuf::from("/var/lib/glasstap-vault"),
                run_dir: PathBuf::from("/run/glasstap-vault"),
            }
        }
    }

    // Used by integration tests for isolated VaultPaths construction (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub fn from_dirs(state_dir: PathBuf, run_dir: PathBuf) -> Self {
        Self { state_dir, run_dir }
    }

    pub fn backing_root(&self) -> PathBuf {
        self.state_dir.join("backing")
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.state_dir.join("keys")
    }

    pub fn key_file(&self, id: &str) -> PathBuf {
        self.keys_dir().join(format!("{id}.key"))
    }

    pub fn single_file_mounts_dir(&self) -> PathBuf {
        self.run_dir.join("mounts")
    }

    pub fn single_file_mount_dir(&self, id: &str) -> PathBuf {
        self.single_file_mounts_dir().join(id)
    }

    pub fn vault_dir(&self, id: &str) -> PathBuf {
        self.backing_root().join(id)
    }

    pub fn vault_meta_file(&self, id: &str) -> PathBuf {
        self.vault_dir(id).join("meta.json")
    }

    pub fn vault_data_dir(&self, id: &str) -> PathBuf {
        self.vault_dir(id).join("data")
    }

    pub fn rules_file(&self) -> PathBuf {
        self.state_dir.join("rules.yaml")
    }

    pub fn audit_file(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn pin_file(&self) -> PathBuf {
        self.state_dir.join("confirm.pin")
    }

    pub fn admin_sock(&self) -> PathBuf {
        self.run_dir.join("admin.sock")
    }

    pub fn observe_sock(&self) -> PathBuf {
        self.run_dir.join("observe.sock")
    }

    pub fn pid_file(&self) -> PathBuf {
        self.run_dir.join("vault-daemon.pid")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.state_dir)
            .with_context(|| format!("create vault state dir {}", self.state_dir.display()))?;
        let backing = self.backing_root();
        fs::create_dir_all(&backing)
            .with_context(|| format!("create vault backing root {}", backing.display()))?;
        let keys = self.keys_dir();
        fs::create_dir_all(&keys)
            .with_context(|| format!("create vault keys dir {}", keys.display()))?;
        fs::create_dir_all(&self.run_dir)
            .with_context(|| format!("create vault run dir {}", self.run_dir.display()))?;
        fs::create_dir_all(self.single_file_mounts_dir())?;

        #[cfg(unix)]
        {
            for (dir, mode) in [
                (&self.state_dir, 0o700),
                (&backing, 0o700),
                (&keys, 0o700),
                (&self.run_dir, 0o755),
            ] {
                if !crate::config::chmod_no_follow(dir, mode, true) {
                    anyhow::bail!("refusing to chmod symlink or non-directory {}", dir.display());
                }
            }
            let sf_mounts = self.single_file_mounts_dir();
            if !crate::config::chmod_no_follow(&sf_mounts, 0o755, true) {
                anyhow::bail!("refusing to chmod symlink or non-directory {}", sf_mounts.display());
            }
        }
        #[cfg(windows)]
        {
            crate::vault::win_ipc::lock_windows_dir_dacl(&self.state_dir)
                .with_context(|| format!("lock NTFS DACL on {}", self.state_dir.display()))?;
            crate::vault::win_ipc::lock_windows_dir_dacl(&backing)
                .with_context(|| format!("lock NTFS DACL on {}", backing.display()))?;
            crate::vault::win_ipc::lock_windows_dir_dacl(&keys)
                .with_context(|| format!("lock NTFS DACL on {}", keys.display()))?;
        }
        Ok(())
    }
}

pub fn atomic_write_root_file(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.tmp");
    let tmp = path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("create temp file {}", tmp.display()))?;
    if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    drop(f);
    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("atomically replace {}", path.display()));
    }
    Ok(())
}

pub fn load_all_vaults(paths: &VaultPaths) -> Result<Vec<VaultMeta>> {
    let backing = paths.backing_root();
    if !backing.exists() {
        return Ok(Vec::new());
    }
    let mut vaults = Vec::new();
    for entry in
        fs::read_dir(&backing).with_context(|| format!("read backing root {}", backing.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let meta_path = entry.path().join("meta.json");
        if !meta_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&meta_path)
            .with_context(|| format!("read {}", meta_path.display()))?;
        let meta: VaultMeta = serde_json::from_str(&raw)
            .with_context(|| format!("parse {}", meta_path.display()))?;
        vaults.push(meta);
    }
    vaults.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
    Ok(vaults)
}

pub fn vault_meta_matches_target(v: &VaultMeta, target: &str, canon_target: Option<&Path>) -> bool {
    let logical = v.logical_target_path();
    let single_file_mount = match &v.target_kind {
        VaultTargetKind::SingleFile { file_name } => Some(v.mount_path.join(file_name)),
        VaultTargetKind::Directory => None,
    };
    if v.id == target
        || v.name == target
        || v.mount_path == Path::new(target)
        || logical == Path::new(target)
        || single_file_mount
            .as_deref()
            .is_some_and(|p| p == Path::new(target))
    {
        return true;
    }
    let tn = crate::vault::volume::normalize_windows_path(target);
    let mn = crate::vault::volume::normalize_windows_path(&v.mount_path.to_string_lossy());
    let ln = crate::vault::volume::normalize_windows_path(&logical.to_string_lossy());
    let sn = single_file_mount
        .as_ref()
        .map(|p| crate::vault::volume::normalize_windows_path(&p.to_string_lossy()))
        .unwrap_or_default();
    if !tn.is_empty() && (tn == mn || tn == ln || (!sn.is_empty() && tn == sn)) {
        return true;
    }
    if let Some(ct) = canon_target {
        if v.mount_path == *ct
            || logical == *ct
            || single_file_mount.as_deref() == Some(ct)
            || fs::canonicalize(&v.mount_path).ok().as_deref() == Some(ct)
            || fs::canonicalize(&logical).ok().as_deref() == Some(ct)
            || single_file_mount
                .as_deref()
                .and_then(|p| fs::canonicalize(p).ok())
                .as_deref()
                == Some(ct)
        {
            return true;
        }
        let ctn = crate::vault::volume::normalize_windows_path(&ct.to_string_lossy());
        if !ctn.is_empty() && (ctn == mn || ctn == ln || (!sn.is_empty() && ctn == sn)) {
            return true;
        }
    }
    false
}

pub fn find_vault_by_mount_or_id(paths: &VaultPaths, target: &str) -> Result<Option<VaultMeta>> {
    let vaults = load_all_vaults(paths)?;
    let canon_target = fs::canonicalize(target).ok();
    for v in vaults {
        if vault_meta_matches_target(&v, target, canon_target.as_deref()) {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn chown_path_best_effort(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("path contains interior NUL"))?;
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            return Err(err).with_context(|| format!("lchown {}", path.display()));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn chown_path_best_effort(_path: &Path, _uid: u32, _gid: u32) -> Result<()> {
    Ok(())
}

fn set_mode_best_effort(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn current_uid_gid() -> (u32, u32) {
    #[cfg(unix)]
    {
        (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

fn meta_owner_and_mode(meta: &fs::Metadata) -> (u32, u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.gid(), meta.mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0, 0o700)
    }
}

/// Copies a regular file into a brand-new inode (`O_CREAT | O_EXCL`) with `O_NOFOLLOW` on source,
/// breaking any pre-existing external hardlinks (`st_nlink > 1`).
fn copy_regular_fresh_inode(
    src: &Path,
    dst: &Path,
    mode: u32,
    dst_uid: u32,
    dst_gid: u32,
) -> Result<u64> {
    let mut ropts = OpenOptions::new();
    ropts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        ropts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut reader = ropts
        .open(src)
        .with_context(|| format!("open source file {}", src.display()))?;
    let src_meta = reader.metadata()?;
    if !src_meta.file_type().is_file() {
        anyhow::bail!("refusing non-regular file {}", src.display());
    }
    let expected_len = src_meta.len();

    let mut wopts = OpenOptions::new();
    wopts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        wopts.mode(mode & 0o777);
        wopts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut writer = wopts
        .open(dst)
        .with_context(|| format!("create fresh backing inode {}", dst.display()))?;
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        copied += n as u64;
    }
    writer.sync_all()?;
    drop(writer);
    set_mode_best_effort(dst, mode);
    chown_path_best_effort(dst, dst_uid, dst_gid)?;
    if copied != expected_len {
        anyhow::bail!(
            "copy size mismatch for {} (expected {expected_len}, copied {copied})",
            src.display()
        );
    }
    Ok(copied)
}

#[derive(Debug, Default)]
struct TreeStats {
    files: u64,
    bytes: u64,
}

// Recursive ingestion carries explicit owner/encryption context without heap-allocating a wrapper per directory
#[allow(clippy::too_many_arguments)]
fn ingest_tree_fresh(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &str,
    dst_uid: u32,
    dst_gid: u32,
    enc: Option<(&VaultMasterKey, &str)>,
    stats: &mut TreeStats,
) -> Result<()> {
    for entry in fs::read_dir(src_dir)
        .with_context(|| format!("read source directory {}", src_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("lstat {}", src_path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            anyhow::bail!(
                "refusing to protect directory containing symlink '{}'; remove or resolve symlinks first",
                src_path.display()
            );
        }
        if ft.is_dir() {
            let (_, _, mode) = meta_owner_and_mode(&meta);
            fs::create_dir(&dst_path)
                .with_context(|| format!("create backing subdir {}", dst_path.display()))?;
            set_mode_best_effort(&dst_path, mode | 0o700);
            chown_path_best_effort(&dst_path, dst_uid, dst_gid)?;
            ingest_tree_fresh(&src_path, &dst_path, &rel, dst_uid, dst_gid, enc, stats)?;
            fs::remove_dir(&src_path)
                .with_context(|| format!("remove empty source subdir {}", src_path.display()))?;
        } else if ft.is_file() {
            let (_, _, mode) = meta_owner_and_mode(&meta);
            let n = if let Some((key, vid)) = enc {
                let sz = encrypt_file_to_blob(&src_path, &dst_path, key, vid, &rel)?;
                set_mode_best_effort(&dst_path, mode);
                chown_path_best_effort(&dst_path, dst_uid, dst_gid)?;
                sz
            } else {
                copy_regular_fresh_inode(&src_path, &dst_path, mode, dst_uid, dst_gid)?
            };
            stats.files += 1;
            stats.bytes += n;
            fs::remove_file(&src_path)
                .with_context(|| format!("unlink migrated source {}", src_path.display()))?;
        } else {
            anyhow::bail!(
                "refusing to protect special file '{}' (only regular files and directories are supported)",
                src_path.display()
            );
        }
    }
    Ok(())
}

fn measure_backing_tree(
    dir: &Path,
    encrypted: bool,
    stats: &mut TreeStats,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            measure_backing_tree(&path, encrypted, stats)?;
        } else if meta.file_type().is_file() {
            stats.files += 1;
            if encrypted {
                let hdr = crypto::read_encrypted_header(&path)?;
                stats.bytes += hdr.orig_size;
            } else {
                stats.bytes += meta.len();
            }
        }
    }
    Ok(())
}

// Recursive restoration mirrors ingest_tree_fresh explicit owner/encryption context
#[allow(clippy::too_many_arguments)]
fn restore_tree(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &str,
    owner_uid: u32,
    owner_gid: u32,
    enc: Option<(&VaultMasterKey, &str)>,
    stats: &mut TreeStats,
) -> Result<()> {
    for entry in fs::read_dir(src_dir)
        .with_context(|| format!("read backing dir {}", src_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_dir() {
            let (_, _, mode) = meta_owner_and_mode(&meta);
            fs::create_dir_all(&dst_path)?;
            set_mode_best_effort(&dst_path, mode);
            chown_path_best_effort(&dst_path, owner_uid, owner_gid)?;
            restore_tree(&src_path, &dst_path, &rel, owner_uid, owner_gid, enc, stats)?;
        } else if meta.file_type().is_file() {
            let (_, _, mode) = meta_owner_and_mode(&meta);
            let n = if let Some((key, vid)) = enc {
                let sz = decrypt_blob_to_file(&src_path, &dst_path, key, vid, &rel)?;
                set_mode_best_effort(&dst_path, mode);
                chown_path_best_effort(&dst_path, owner_uid, owner_gid)?;
                sz
            } else {
                copy_regular_fresh_inode(&src_path, &dst_path, mode, owner_uid, owner_gid)?
            };
            stats.files += 1;
            stats.bytes += n;
        }
    }
    Ok(())
}

/// Backward-compatible wrapper around `protect_target` (default `force_encrypted = false`).
// Backward-compatible wrapper used by tests (openspec/specs/file-vault/spec.md)
#[allow(dead_code)]
pub fn protect_directory(
    target: &Path,
    paths: &VaultPaths,
    manifest_path: Option<&Path>,
    slug: &str,
    mode: VaultMode,
    hide_names: bool,
) -> Result<VaultMeta> {
    protect_target(target, paths, manifest_path, slug, mode, hide_names, false)
}

/// Protects either a recursive **folder** OR a **single regular file**.
/// Runs pre-flight volume/filesystem inspection (`inspect_target_volume`) to refuse unsafe OS roots
/// and whole-disk mountpoint roots, and auto-selects on-volume `ChaCha20-Poly1305` encryption when
/// targeting external USB drives, permissionless `FAT32`/`exFAT`, or large trees.
pub fn protect_target(
    target: &Path,
    paths: &VaultPaths,
    manifest_path: Option<&Path>,
    slug: &str,
    mode: VaultMode,
    hide_names: bool,
    force_encrypted: bool,
) -> Result<VaultMeta> {
    paths.ensure_dirs()?;
    let existing = load_all_vaults(paths)?;
    let inspection = inspect_target_volume(target, &paths.state_dir, &existing, force_encrypted)?;
    let canonical = inspection.canonical_path.clone();

    let src_meta = fs::metadata(&canonical)?;
    let (owner_uid, owner_gid, orig_mode) = meta_owner_and_mode(&src_meta);
    let (daemon_uid, daemon_gid) = current_uid_gid();

    let id = format!("vlt_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let name = canonical
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| id.clone());

    let vault_dir = paths.vault_dir(&id);
    fs::create_dir_all(&vault_dir)?;
    set_mode_best_effort(&vault_dir, 0o700);
    chown_path_best_effort(&vault_dir, daemon_uid, daemon_gid)?;

    // Determine backing directory location and optional AEAD master key.
    let (data_dir, maybe_key) = match inspection.recommended_backend {
        VaultStorageBackend::HostPlain0700 => {
            let d = paths.vault_data_dir(&id);
            fs::create_dir_all(&d)?;
            set_mode_best_effort(&d, 0o700);
            chown_path_best_effort(&d, daemon_uid, daemon_gid)?;
            (d, None)
        }
        VaultStorageBackend::OnVolumeEncrypted => {
            let parent = canonical
                .parent()
                .ok_or_else(|| anyhow::anyhow!("target {} has no parent directory", canonical.display()))?;
            let enc_dir = parent.join(format!(".glasstap-vault-{id}.enc"));
            fs::create_dir_all(&enc_dir)
                .with_context(|| format!("create on-volume encrypted dir {}", enc_dir.display()))?;
            set_mode_best_effort(&enc_dir, 0o700);
            chown_path_best_effort(&enc_dir, daemon_uid, daemon_gid)?;
            let key = VaultMasterKey::generate();
            key.save_to_file(&paths.key_file(&id))?;
            (enc_dir, Some(key))
        }
    };

    let enc_pair = maybe_key.as_ref().map(|k| (k, id.as_str()));

    let mount_path = match &inspection.target_kind {
        VaultTargetKind::Directory => {
            let mut stats = TreeStats::default();
            if let Err(e) = ingest_tree_fresh(
                &canonical,
                &data_dir,
                "",
                daemon_uid,
                daemon_gid,
                enc_pair,
                &mut stats,
            ) {
                let mut rb = TreeStats::default();
                let _ = restore_tree(
                    &data_dir,
                    &canonical,
                    "",
                    owner_uid,
                    owner_gid,
                    enc_pair,
                    &mut rb,
                );
                let _ = fs::remove_dir_all(&data_dir);
                let _ = fs::remove_dir_all(&vault_dir);
                let _ = fs::remove_file(paths.key_file(&id));
                return Err(e);
            }
            set_mode_best_effort(&canonical, orig_mode);
            chown_path_best_effort(&canonical, owner_uid, owner_gid)?;
            canonical.clone()
        }
        VaultTargetKind::SingleFile { file_name } => {
            let dst_file = data_dir.join(file_name);
            let res: Result<u64> = if let Some((key, vid)) = enc_pair {
                let sz = encrypt_file_to_blob(&canonical, &dst_file, key, vid, file_name)?;
                set_mode_best_effort(&dst_file, orig_mode);
                chown_path_best_effort(&dst_file, daemon_uid, daemon_gid)?;
                Ok(sz)
            } else {
                copy_regular_fresh_inode(&canonical, &dst_file, orig_mode, daemon_uid, daemon_gid)
            };
            if let Err(e) = res {
                let _ = fs::remove_dir_all(&data_dir);
                let _ = fs::remove_dir_all(&vault_dir);
                let _ = fs::remove_file(paths.key_file(&id));
                return Err(e);
            }

            let mnt_dir = paths.single_file_mount_dir(&id);
            fs::create_dir_all(&mnt_dir)?;
            set_mode_best_effort(&mnt_dir, 0o755);
            chown_path_best_effort(&mnt_dir, owner_uid, owner_gid)?;

            // Atomically replace original regular file with a managed link into the vault mount dir.
            let link_target = mnt_dir.join(file_name);
            fs::remove_file(&canonical)
                .with_context(|| format!("remove migrated source file {}", canonical.display()))?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &canonical).with_context(|| {
                    format!(
                        "create managed vault link {} -> {}",
                        canonical.display(),
                        link_target.display()
                    )
                })?;
                let _ = chown_path_best_effort(&canonical, owner_uid, owner_gid);
            }
            #[cfg(windows)]
            {
                if let Err(sym_err) = std::os::windows::fs::symlink_file(&link_target, &canonical) {
                    // Fail closed: restore the original file before aborting so data is never orphaned.
                    if let Some((key, vid)) = enc_pair {
                        let _ = decrypt_blob_to_file(&dst_file, &canonical, key, vid, file_name);
                    } else {
                        let _ = fs::copy(&dst_file, &canonical);
                    }
                    let _ = fs::remove_dir_all(&data_dir);
                    let _ = fs::remove_dir_all(&vault_dir);
                    let _ = fs::remove_file(paths.key_file(&id));
                    return Err(sym_err).with_context(|| {
                        format!(
                            "create Windows symlink {} -> {} (enable Developer Mode or protect the containing folder)",
                            canonical.display(),
                            link_target.display()
                        )
                    });
                }
            }
            mnt_dir
        }
    };

    let meta = VaultMeta {
        id: id.clone(),
        name,
        mount_path,
        original_path: Some(canonical.clone()),
        backing_data_dir: data_dir.clone(),
        target_kind: inspection.target_kind,
        storage_backend: inspection.recommended_backend,
        fs_type: inspection.fs_type,
        owner_uid,
        owner_gid,
        dir_mode: orig_mode,
        mode,
        hide_names,
        created_at: now_rfc3339(),
    };
    let meta_json = serde_json::to_vec_pretty(&meta)?;
    atomic_write_root_file(&paths.vault_meta_file(&id), &meta_json, 0o600)?;

    if let Some(mp) = manifest_path {
        let mut manifest = SystemManifest::load(mp, slug);
        let mut extra = HashMap::new();
        extra.insert("vault_id".to_string(), id.clone());
        extra.insert(
            "mount_path".to_string(),
            canonical.to_string_lossy().to_string(),
        );
        extra.insert("mode".to_string(), mode.to_string());
        extra.insert(
            "storage_backend".to_string(),
            meta.storage_backend.to_string(),
        );
        manifest.upsert(
            format!("vault_backing:{id}"),
            AlterationKind::VaultBacking,
            data_dir.to_string_lossy().to_string(),
            true,
            extra,
        );
        manifest.save(mp)?;
    }

    Ok(meta)
}

pub fn detach_mount_best_effort(mount_path: &Path) {
    #[cfg(target_os = "linux")]
    {
        let _ = linux_fuse::detach_stale_mount(mount_path);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = macos_nfs::unmount_nfs_force(mount_path);
    }
    #[cfg(windows)]
    {
        let _ = windows_cfapi::unregister_sync_root_best_effort(mount_path);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = mount_path;
    }
}

pub fn unprotect_directory(
    target_or_id: &str,
    paths: &VaultPaths,
    manifest_path: Option<&Path>,
    slug: &str,
) -> Result<VaultMeta> {
    let meta = find_vault_by_mount_or_id(paths, target_or_id)?
        .ok_or_else(|| anyhow::anyhow!("no protected vault matching '{target_or_id}'"))?;

    detach_mount_best_effort(&meta.mount_path);

    let maybe_key = if meta.storage_backend == VaultStorageBackend::OnVolumeEncrypted {
        Some(VaultMasterKey::load_from_file(&paths.key_file(&meta.id))?)
    } else {
        None
    };
    let enc_pair = maybe_key.as_ref().map(|k| (k, meta.id.as_str()));

    match &meta.target_kind {
        VaultTargetKind::Directory => {
            if !meta.mount_path.exists() {
                fs::create_dir_all(&meta.mount_path).with_context(|| {
                    format!("recreate mountpoint {}", meta.mount_path.display())
                })?;
            }
            if fs::read_dir(&meta.mount_path)?.next().is_some() {
                anyhow::bail!(
                    "refusing to restore into non-empty directory '{}' (unmount active vault first)",
                    meta.mount_path.display()
                );
            }

            let mut expected = TreeStats::default();
            measure_backing_tree(
                &meta.backing_data_dir,
                meta.storage_backend == VaultStorageBackend::OnVolumeEncrypted,
                &mut expected,
            )?;

            let mut restored = TreeStats::default();
            restore_tree(
                &meta.backing_data_dir,
                &meta.mount_path,
                "",
                meta.owner_uid,
                meta.owner_gid,
                enc_pair,
                &mut restored,
            )?;

            if restored.files != expected.files || restored.bytes != expected.bytes {
                anyhow::bail!(
                    "integrity check failed while restoring {} (expected {} files / {} bytes, restored {} files / {} bytes); backing preserved at {}",
                    meta.mount_path.display(),
                    expected.files,
                    expected.bytes,
                    restored.files,
                    restored.bytes,
                    meta.backing_data_dir.display()
                );
            }
            set_mode_best_effort(&meta.mount_path, meta.dir_mode);
            chown_path_best_effort(&meta.mount_path, meta.owner_uid, meta.owner_gid)?;
        }
        VaultTargetKind::SingleFile { file_name } => {
            let orig = meta.logical_target_path();
            let src_backing = meta.backing_data_dir.join(file_name);
            if !src_backing.is_file() {
                anyhow::bail!(
                    "backing file {} missing; aborting unprotect",
                    src_backing.display()
                );
            }
            // Remove managed symlink if still present (do not overwrite an unrelated regular file).
            if let Ok(m) = fs::symlink_metadata(&orig) {
                if m.file_type().is_symlink() {
                    fs::remove_file(&orig)?;
                } else {
                    anyhow::bail!(
                        "refusing to overwrite non-symlink file at '{}'; move it aside before unprotecting",
                        orig.display()
                    );
                }
            }
            let expected_len = if meta.storage_backend == VaultStorageBackend::OnVolumeEncrypted {
                crypto::read_encrypted_header(&src_backing)?.orig_size
            } else {
                fs::metadata(&src_backing)?.len()
            };
            let restored_len = if let Some((key, vid)) = enc_pair {
                let n = decrypt_blob_to_file(&src_backing, &orig, key, vid, file_name)?;
                set_mode_best_effort(&orig, meta.dir_mode);
                chown_path_best_effort(&orig, meta.owner_uid, meta.owner_gid)?;
                n
            } else {
                copy_regular_fresh_inode(
                    &src_backing,
                    &orig,
                    meta.dir_mode,
                    meta.owner_uid,
                    meta.owner_gid,
                )?
            };
            if restored_len != expected_len {
                anyhow::bail!(
                    "integrity check failed while restoring single file {} (expected {expected_len}, restored {restored_len})",
                    orig.display()
                );
            }
            let _ = fs::remove_dir_all(&meta.mount_path);
        }
    }

    // Remove backing data dir (may be on-volume outside vault_dir), vault_dir, and key file.
    if meta.backing_data_dir.exists() {
        let _ = fs::remove_dir_all(&meta.backing_data_dir);
    }
    let vault_dir = paths.vault_dir(&meta.id);
    if vault_dir.exists() {
        fs::remove_dir_all(&vault_dir)
            .with_context(|| format!("remove backing dir {}", vault_dir.display()))?;
    }
    let key_path = paths.key_file(&meta.id);
    if key_path.exists() {
        let _ = fs::remove_file(&key_path);
    }

    if let Some(mp) = manifest_path {
        let mut manifest = SystemManifest::load(mp, slug);
        let entry_id = format!("vault_backing:{}", meta.id);
        manifest.remove_by_id(&entry_id);
        manifest.save(mp)?;
    }

    Ok(meta)
}
