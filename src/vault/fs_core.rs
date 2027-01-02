use crate::vault::crypto::{
    VaultMasterKey, read_encrypted_header, read_encrypted_range, rekey_encrypted_blob_for_rename,
    truncate_encrypted_blob, write_encrypted_blob, write_encrypted_range,
};
use crate::vault::proc_tree::{CallerIdentity, ExeHashCache};
use crate::vault::store::VaultStore;
use crate::vault::{VaultMeta, VaultMode, VaultOp, VaultPaths, VaultStorageBackend};
use dashmap::DashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const DLP_PREVIEW_MAX_BYTES: usize = 32 * 1024;

// Portable POSIX-compatible errno constants for cross-platform VaultFsCore callers.
pub const ERR_EPERM: i32 = 1;
pub const ERR_ENOENT: i32 = 2;
pub const ERR_EIO: i32 = 5;
pub const ERR_EBADF: i32 = 9;
pub const ERR_EACCES: i32 = 13;
pub const ERR_EEXIST: i32 = 17;
// Cross-platform errno constant for VFS backends (openspec/specs/file-vault/spec.md)
#[allow(dead_code)]
pub const ERR_ENOTDIR: i32 = 20;
pub const ERR_EISDIR: i32 = 21;
pub const ERR_EINVAL: i32 = 22;
pub const ERR_EROFS: i32 = 30;
pub const ERR_EBUSY: i32 = 16;

#[derive(Debug, Clone)]
// Fields read by platform-specific VFS backends (macOS NFSv3 / Linux FUSE)
#[allow(dead_code)]
pub struct VaultDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mode: u32,
    pub ino: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}

#[derive(Debug, Clone)]
#[cfg_attr(windows, allow(dead_code))]
pub struct VaultStat {
    pub is_dir: bool,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    pub nlink: u32,
    pub atime: i64,
    pub atime_nsec: i64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

enum OpenBacking {
    Plain(File),
    Encrypted {
        blob_path: PathBuf,
        key: VaultMasterKey,
        pinned: std::sync::Mutex<((u64, u64), [u8; 12])>,
    },
}

pub struct OpenVaultFile {
    pub vault_id: String,
    pub rel_path: String,
    pub writable: bool,
    backing: OpenBacking,
}

/// Component-based canonical relative path normalization.
/// Rejects `..` (`Component::ParentDir`), NUL bytes, and Windows/drive prefixes,
/// while correctly allowing filenames containing double dots such as `report..v2.txt`.
pub fn normalize_vault_rel_path(raw: &str) -> Result<String, i32> {
    if raw.contains('\0') {
        return Err(ERR_EINVAL);
    }
    let stripped = raw.trim_start_matches(['/', '\\']);
    if stripped.is_empty() {
        return Ok(String::new());
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or(ERR_EINVAL)?;
                if s.is_empty() || s.contains('\0') {
                    return Err(ERR_EINVAL);
                }
                parts.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ERR_EACCES);
            }
        }
    }
    Ok(parts.join("/"))
}

pub fn io_err_to_errno(err: &std::io::Error) -> i32 {
    #[cfg(unix)]
    {
        err.raw_os_error().unwrap_or(ERR_EIO)
    }
    #[cfg(not(unix))]
    {
        match err.kind() {
            std::io::ErrorKind::NotFound => ERR_ENOENT,
            std::io::ErrorKind::PermissionDenied => ERR_EACCES,
            std::io::ErrorKind::AlreadyExists => ERR_EEXIST,
            std::io::ErrorKind::InvalidInput => ERR_EINVAL,
            _ => ERR_EIO,
        }
    }
}

/// Scans up to 32 KiB of a plaintext regular file using Glasstap's compiled DLP catalog.
/// Returns ONLY detector IDs (never raw secret substrings).
pub fn scan_dlp_file_preview(path: &Path) -> Vec<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let Ok(mut f) = opts.open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let mut buf = vec![0u8; DLP_PREVIEW_MAX_BYTES.min(meta.len() as usize)];
    if buf.is_empty() {
        return Vec::new();
    }
    let Ok(n) = f.read(&mut buf) else {
        return Vec::new();
    };
    buf.truncate(n);
    let preview = String::from_utf8_lossy(&buf);
    crate::collector::scan_dlp(&[], &preview)
}

fn scan_dlp_bytes_preview(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let slice = &bytes[..bytes.len().min(DLP_PREVIEW_MAX_BYTES)];
    let preview = String::from_utf8_lossy(slice);
    crate::collector::scan_dlp(&[], &preview)
}

fn read_at_portable(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
}

fn write_at_portable(file: &File, data: &[u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_at(data, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_write(data, offset)
    }
}

fn dev_ino_portable(meta: &fs::Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0)
    }
}

fn is_write_open_flags(open_flags: i32) -> bool {
    #[cfg(unix)]
    {
        let accmode = open_flags & libc::O_ACCMODE;
        accmode == libc::O_WRONLY
            || accmode == libc::O_RDWR
            || (open_flags & (libc::O_TRUNC | libc::O_APPEND | libc::O_CREAT)) != 0
    }
    #[cfg(not(unix))]
    {
        (open_flags & 0x3) != 0
    }
}

pub struct VaultFsCore {
    vaults: Arc<DashMap<String, VaultMeta>>,
    store: Arc<VaultStore>,
    hash_cache: Arc<ExeHashCache>,
    keys: DashMap<String, VaultMasterKey>,
    paths: Option<VaultPaths>,
    open_handles: DashMap<u64, Arc<OpenVaultFile>>,
    next_fh: AtomicU64,
}

#[cfg_attr(windows, allow(dead_code))]
impl VaultFsCore {
    pub fn new(
        vaults: Arc<DashMap<String, VaultMeta>>,
        store: Arc<VaultStore>,
        hash_cache: Arc<ExeHashCache>,
    ) -> Self {
        Self {
            vaults,
            store,
            hash_cache,
            keys: DashMap::new(),
            paths: None,
            open_handles: DashMap::new(),
            next_fh: AtomicU64::new(100),
        }
    }

    pub fn with_paths(mut self, paths: VaultPaths) -> Self {
        self.paths = Some(paths);
        self
    }

    pub fn load_vault_key(&self, vault_id: &str) -> Result<VaultMasterKey, i32> {
        if let Some(k) = self.keys.get(vault_id) {
            return Ok(k.value().clone());
        }
        let paths = self
            .paths
            .clone()
            .unwrap_or_else(VaultPaths::system_default);
        let key = VaultMasterKey::load_from_file(&paths.key_file(vault_id)).map_err(|_| ERR_EACCES)?;
        self.keys.insert(vault_id.to_string(), key.clone());
        Ok(key)
    }

    // Used by macOS NFSv3 / test harness (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub fn store(&self) -> &Arc<VaultStore> {
        &self.store
    }

    pub fn hash_cache(&self) -> &Arc<ExeHashCache> {
        &self.hash_cache
    }

    pub fn get_vault(&self, vault_id: &str) -> Result<VaultMeta, i32> {
        self.vaults
            .get(vault_id)
            .map(|r| r.value().clone())
            .ok_or(ERR_ENOENT)
    }

    pub fn resolve_backing_path(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
    ) -> Result<(VaultMeta, String, PathBuf), i32> {
        let vault = self.get_vault(vault_id)?;
        let rel = normalize_vault_rel_path(raw_rel_path)?;
        let full = if rel.is_empty() {
            vault.backing_data_dir.clone()
        } else {
            vault.backing_data_dir.join(&rel)
        };
        self.verify_no_symlink_components(&vault.backing_data_dir, &rel)?;
        Ok((vault, rel, full))
    }

    fn verify_no_symlink_components(&self, root: &Path, rel: &str) -> Result<(), i32> {
        if rel.is_empty() {
            return Ok(());
        }
        let mut cur = root.to_path_buf();
        for seg in rel.split('/') {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return Err(ERR_EPERM);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(io_err_to_errno(&e)),
            }
        }
        Ok(())
    }

    fn metadata_to_stat(vault: &VaultMeta, meta: &fs::Metadata, override_size: Option<u64>) -> VaultStat {
        let size = override_size.unwrap_or(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            VaultStat {
                is_dir: meta.file_type().is_dir(),
                size,
                mode: meta.mode(),
                uid: vault.owner_uid,
                gid: vault.owner_gid,
                ino: meta.ino(),
                nlink: meta.nlink().min(u32::MAX as u64) as u32,
                atime: meta.atime(),
                atime_nsec: meta.atime_nsec(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            VaultStat {
                is_dir: meta.file_type().is_dir(),
                size,
                mode: if meta.file_type().is_dir() {
                    0o040700
                } else {
                    0o100600
                },
                uid: vault.owner_uid,
                gid: vault.owner_gid,
                ino: 0,
                nlink: 1,
                atime: mtime,
                atime_nsec: 0,
                mtime,
                mtime_nsec: 0,
                ctime: mtime,
                ctime_nsec: 0,
            }
        }
    }

    pub fn stat_path(&self, vault_id: &str, raw_rel_path: &str) -> Result<VaultStat, i32> {
        let (vault, _rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        let meta = fs::symlink_metadata(&full).map_err(|e| io_err_to_errno(&e))?;
        if meta.file_type().is_symlink() {
            return Err(ERR_EPERM);
        }
        let logical_size = if meta.file_type().is_file()
            && vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted
        {
            read_encrypted_header(&full).map(|h| h.orig_size).ok()
        } else {
            None
        };
        Ok(Self::metadata_to_stat(&vault, &meta, logical_size))
    }

    pub fn list_dir(&self, vault_id: &str, raw_rel_path: &str) -> Result<Vec<VaultDirEntry>, i32> {
        let (vault, _rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        if vault.hide_names {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        let rd = fs::read_dir(&full).map_err(|e| io_err_to_errno(&e))?;
        for item in rd {
            let Ok(item) = item else { continue };
            let Ok(meta) = fs::symlink_metadata(item.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = item.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let logical_size = if meta.file_type().is_file()
                && vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted
            {
                read_encrypted_header(&item.path())
                    .map(|h| h.orig_size)
                    .unwrap_or(0)
            } else {
                meta.len()
            };
            let st = Self::metadata_to_stat(&vault, &meta, Some(logical_size));
            entries.push(VaultDirEntry {
                name,
                is_dir: st.is_dir,
                size: st.size,
                mode: st.mode,
                ino: st.ino,
                mtime: st.mtime,
                mtime_nsec: st.mtime_nsec,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn preview_dlp_for_backing(&self, vault: &VaultMeta, rel: &str, full: &Path) -> Vec<String> {
        if vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted {
            let Ok(key) = self.load_vault_key(&vault.id) else {
                return Vec::new();
            };
            let Ok(bytes) =
                read_encrypted_range(full, &key, &vault.id, rel, 0, DLP_PREVIEW_MAX_BYTES)
            else {
                return Vec::new();
            };
            scan_dlp_bytes_preview(&bytes)
        } else {
            scan_dlp_file_preview(full)
        }
    }

    pub async fn open_file(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        open_flags: i32,
        caller: CallerIdentity,
    ) -> Result<u64, i32> {
        let (vault, rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        if rel.is_empty() {
            return Err(ERR_EISDIR);
        }

        let is_write = is_write_open_flags(open_flags);
        if is_write && vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }

        let pre_meta = fs::symlink_metadata(&full).map_err(|e| io_err_to_errno(&e))?;
        if pre_meta.file_type().is_symlink() {
            return Err(ERR_EPERM);
        }
        if pre_meta.file_type().is_dir() {
            return Err(ERR_EISDIR);
        }
        if !pre_meta.file_type().is_file() {
            return Err(ERR_EPERM);
        }
        let pre_dev_ino = dev_ino_portable(&pre_meta);

        let op = if is_write {
            VaultOp::Write
        } else {
            VaultOp::Read
        };
        let dlp_tags = self.preview_dlp_for_backing(&vault, &rel, &full);

        let allowed = self
            .store
            .authorize_access(&vault, &rel, op, caller, dlp_tags)
            .await;
        if !allowed {
            return Err(ERR_EACCES);
        }

        if vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted {
            let key = self.load_vault_key(&vault.id)?;
            let post_meta = fs::symlink_metadata(&full).map_err(|e| io_err_to_errno(&e))?;
            if !post_meta.file_type().is_file() || dev_ino_portable(&post_meta) != pre_dev_ino {
                return Err(ERR_EACCES);
            }
            #[cfg(unix)]
            if is_write && (open_flags & libc::O_TRUNC) != 0 {
                truncate_encrypted_blob(&full, &key, &vault.id, &rel, 0).map_err(|_| ERR_EIO)?;
            }
            let pin_meta = fs::symlink_metadata(&full).map_err(|e| io_err_to_errno(&e))?;
            let pin_hdr = read_encrypted_header(&full).map_err(|_| ERR_EIO)?;
            let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            self.open_handles.insert(
                fh,
                Arc::new(OpenVaultFile {
                    vault_id: vault.id,
                    rel_path: rel,
                    writable: is_write,
                    backing: OpenBacking::Encrypted {
                        blob_path: full,
                        key,
                        pinned: std::sync::Mutex::new((
                            dev_ino_portable(&pin_meta),
                            pin_hdr.base_nonce,
                        )),
                    },
                }),
            );
            return Ok(fh);
        }

        // Plain 0700 host-backed open with O_NOFOLLOW | O_CLOEXEC + pre/post fstat TOCTOU check.
        let mut opts = OpenOptions::new();
        opts.read(true);
        if is_write {
            opts.write(true);
            #[cfg(unix)]
            {
                if (open_flags & libc::O_TRUNC) != 0 {
                    opts.truncate(true);
                }
                if (open_flags & libc::O_APPEND) != 0 {
                    opts.append(true);
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts.open(&full).map_err(|e| io_err_to_errno(&e))?;
        let post_meta = file.metadata().map_err(|e| io_err_to_errno(&e))?;
        if !post_meta.file_type().is_file() {
            return Err(ERR_EPERM);
        }
        if dev_ino_portable(&post_meta) != pre_dev_ino {
            tracing::warn!(
                vault = %vault.id,
                path = %rel,
                "Blocked TOCTOU inode swap during vault approval"
            );
            return Err(ERR_EACCES);
        }

        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_handles.insert(
            fh,
            Arc::new(OpenVaultFile {
                vault_id: vault.id,
                rel_path: rel,
                writable: is_write,
                backing: OpenBacking::Plain(file),
            }),
        );
        Ok(fh)
    }

    pub async fn create_file(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        mode: u32,
        exclusive: bool,
        caller: CallerIdentity,
    ) -> Result<(u64, VaultStat), i32> {
        let (vault, rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        if rel.is_empty() {
            return Err(ERR_EISDIR);
        }
        if vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }
        let dlp_tags = if full.is_file() {
            self.preview_dlp_for_backing(&vault, &rel, &full)
        } else {
            Vec::new()
        };
        let allowed = self
            .store
            .authorize_access(&vault, &rel, VaultOp::Write, caller, dlp_tags)
            .await;
        if !allowed {
            return Err(ERR_EACCES);
        }

        if vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted {
            if exclusive && full.exists() {
                return Err(ERR_EEXIST);
            }
            let key = self.load_vault_key(&vault.id)?;
            if !full.exists() {
                write_encrypted_blob(&full, &key, &vault.id, &rel, &[]).map_err(|_| ERR_EIO)?;
            }
            let meta = fs::symlink_metadata(&full).map_err(|e| io_err_to_errno(&e))?;
            let hdr = read_encrypted_header(&full).map_err(|_| ERR_EIO)?;
            let stat = Self::metadata_to_stat(&vault, &meta, Some(hdr.orig_size));
            let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            self.open_handles.insert(
                fh,
                Arc::new(OpenVaultFile {
                    vault_id: vault.id,
                    rel_path: rel,
                    writable: true,
                    backing: OpenBacking::Encrypted {
                        blob_path: full,
                        key,
                        pinned: std::sync::Mutex::new((dev_ino_portable(&meta), hdr.base_nonce)),
                    },
                }),
            );
            return Ok((fh, stat));
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if exclusive {
            opts.create_new(true);
        } else {
            opts.create(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let clean_mode = if mode == 0 { 0o600 } else { mode & 0o777 };
            opts.mode(clean_mode);
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let file = opts.open(&full).map_err(|e| io_err_to_errno(&e))?;
        let meta = file.metadata().map_err(|e| io_err_to_errno(&e))?;
        if !meta.file_type().is_file() {
            return Err(ERR_EPERM);
        }
        let stat = Self::metadata_to_stat(&vault, &meta, None);
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_handles.insert(
            fh,
            Arc::new(OpenVaultFile {
                vault_id: vault.id,
                rel_path: rel,
                writable: true,
                backing: OpenBacking::Plain(file),
            }),
        );
        Ok((fh, stat))
    }

    pub fn read_fh(&self, fh: u64, offset: u64, size: u32) -> Result<Vec<u8>, i32> {
        let handle = self
            .open_handles
            .get(&fh)
            .map(|r| Arc::clone(r.value()))
            .ok_or(ERR_EBADF)?;
        let capped = (size as usize).min(4 * 1024 * 1024);
        match &handle.backing {
            OpenBacking::Plain(f) => {
                let mut buf = vec![0u8; capped];
                let n = read_at_portable(f, &mut buf, offset).map_err(|e| io_err_to_errno(&e))?;
                buf.truncate(n);
                Ok(buf)
            }
            OpenBacking::Encrypted {
                blob_path,
                key,
                pinned,
            } => {
                let (exp_dev_ino, exp_nonce) = *pinned.lock().unwrap_or_else(|e| e.into_inner());
                let cur_meta =
                    fs::symlink_metadata(blob_path).map_err(|e| io_err_to_errno(&e))?;
                let cur_hdr = read_encrypted_header(blob_path).map_err(|_| ERR_EIO)?;
                if !cur_meta.file_type().is_file()
                    || dev_ino_portable(&cur_meta) != exp_dev_ino
                    || cur_hdr.base_nonce != exp_nonce
                {
                    tracing::error!(
                        vault = %handle.vault_id,
                        path = %handle.rel_path,
                        "Encrypted backing blob changed unexpectedly during open handle (TOCTOU/rollback defense)"
                    );
                    return Err(ERR_EIO);
                }
                read_encrypted_range(
                    blob_path,
                    key,
                    &handle.vault_id,
                    &handle.rel_path,
                    offset,
                    capped,
                )
                .map_err(|e| {
                    tracing::error!(
                        vault = %handle.vault_id,
                        path = %handle.rel_path,
                        "AEAD decryption failed (tamper or key error): {e}"
                    );
                    ERR_EIO
                })
            }
        }
    }

    pub fn write_fh(&self, fh: u64, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let handle = self
            .open_handles
            .get(&fh)
            .map(|r| Arc::clone(r.value()))
            .ok_or(ERR_EBADF)?;
        if !handle.writable {
            return Err(ERR_EBADF);
        }
        let vault = self.get_vault(&handle.vault_id)?;
        if vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }
        match &handle.backing {
            OpenBacking::Plain(f) => {
                write_at_portable(f, data, offset).map_err(|e| io_err_to_errno(&e))
            }
            OpenBacking::Encrypted {
                blob_path,
                key,
                pinned,
            } => {
                let mut pin_guard = pinned.lock().unwrap_or_else(|e| e.into_inner());
                let (exp_dev_ino, exp_nonce) = *pin_guard;
                let cur_meta =
                    fs::symlink_metadata(blob_path).map_err(|e| io_err_to_errno(&e))?;
                let cur_hdr = read_encrypted_header(blob_path).map_err(|_| ERR_EIO)?;
                if !cur_meta.file_type().is_file()
                    || dev_ino_portable(&cur_meta) != exp_dev_ino
                    || cur_hdr.base_nonce != exp_nonce
                {
                    return Err(ERR_EIO);
                }
                let written = write_encrypted_range(
                    blob_path,
                    key,
                    &handle.vault_id,
                    &handle.rel_path,
                    offset,
                    data,
                )
                .map_err(|_| ERR_EIO)?;
                if let (Ok(new_meta), Ok(new_hdr)) = (
                    fs::symlink_metadata(blob_path),
                    read_encrypted_header(blob_path),
                ) {
                    *pin_guard = (dev_ino_portable(&new_meta), new_hdr.base_nonce);
                }
                Ok(written)
            }
        }
    }

    pub fn flush_fh(&self, fh: u64) -> Result<(), i32> {
        let handle = self
            .open_handles
            .get(&fh)
            .map(|r| Arc::clone(r.value()))
            .ok_or(ERR_EBADF)?;
        if handle.writable
            && let OpenBacking::Plain(f) = &handle.backing
        {
            f.sync_data().map_err(|e| io_err_to_errno(&e))?;
        }
        Ok(())
    }

    pub fn stat_fh(&self, fh: u64) -> Result<VaultStat, i32> {
        let handle = self
            .open_handles
            .get(&fh)
            .map(|r| Arc::clone(r.value()))
            .ok_or(ERR_EBADF)?;
        let vault = self.get_vault(&handle.vault_id)?;
        match &handle.backing {
            OpenBacking::Plain(f) => {
                let meta = f.metadata().map_err(|e| io_err_to_errno(&e))?;
                Ok(Self::metadata_to_stat(&vault, &meta, None))
            }
            OpenBacking::Encrypted { blob_path, .. } => {
                let meta = fs::symlink_metadata(blob_path).map_err(|e| io_err_to_errno(&e))?;
                let sz = read_encrypted_header(blob_path)
                    .map(|h| h.orig_size)
                    .map_err(|_| ERR_EIO)?;
                Ok(Self::metadata_to_stat(&vault, &meta, Some(sz)))
            }
        }
    }

    pub fn release_fh(&self, fh: u64) {
        self.open_handles.remove(&fh);
    }

    // Used by Windows CFAPI / macOS NFSv3 / integration tests (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub async fn read_path_direct(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        offset: u64,
        size: u32,
        caller: CallerIdentity,
    ) -> Result<(Vec<u8>, bool), i32> {
        let fh = self.open_file(vault_id, raw_rel_path, 0, caller).await?;
        let res = (|| {
            let stat = self.stat_fh(fh)?;
            let data = self.read_fh(fh, offset, size)?;
            let eof = offset.saturating_add(data.len() as u64) >= stat.size;
            Ok((data, eof))
        })();
        self.release_fh(fh);
        res
    }

    // Used by Windows CFAPI / macOS NFSv3 / integration tests (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub async fn write_path_direct(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        offset: u64,
        data: &[u8],
        caller: CallerIdentity,
    ) -> Result<VaultStat, i32> {
        #[cfg(unix)]
        let wflag = libc::O_RDWR;
        #[cfg(not(unix))]
        let wflag = 2;
        let fh = self.open_file(vault_id, raw_rel_path, wflag, caller).await?;
        let res = (|| {
            let mut written = 0usize;
            while written < data.len() {
                let n = self.write_fh(fh, offset + written as u64, &data[written..])?;
                if n == 0 {
                    return Err(ERR_EIO);
                }
                written += n;
            }
            self.flush_fh(fh)?;
            self.stat_fh(fh)
        })();
        self.release_fh(fh);
        res
    }

    pub async fn setattr_path(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        fh: Option<u64>,
        new_size: Option<u64>,
        new_mode: Option<u32>,
        caller: CallerIdentity,
    ) -> Result<VaultStat, i32> {
        let (vault, rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        let mutating = new_size.is_some() || new_mode.is_some();
        if mutating && vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }

        if mutating {
            let already_authorized_fh = fh
                .and_then(|h| self.open_handles.get(&h))
                .is_some_and(|h| h.writable);
            if !already_authorized_fh {
                let dlp_tags = if full.is_file() {
                    self.preview_dlp_for_backing(&vault, &rel, &full)
                } else {
                    Vec::new()
                };
                let allowed = self
                    .store
                    .authorize_access(&vault, &rel, VaultOp::Write, caller, dlp_tags)
                    .await;
                if !allowed {
                    return Err(ERR_EACCES);
                }
            }
        }

        if let Some(sz) = new_size {
            if vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted {
                let key = self.load_vault_key(&vault.id)?;
                truncate_encrypted_blob(&full, &key, &vault.id, &rel, sz).map_err(|_| ERR_EIO)?;
            } else if let Some(h) = fh
                && let Some(open) = self.open_handles.get(&h)
                && let OpenBacking::Plain(f) = &open.backing
            {
                f.set_len(sz).map_err(|e| io_err_to_errno(&e))?;
            } else {
                let mut opts = OpenOptions::new();
                opts.write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                }
                let f = opts.open(&full).map_err(|e| io_err_to_errno(&e))?;
                f.set_len(sz).map_err(|e| io_err_to_errno(&e))?;
            }
        }
        #[cfg(unix)]
        if let Some(mode) = new_mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&full, fs::Permissions::from_mode(mode & 0o777))
                .map_err(|e| io_err_to_errno(&e))?;
        }
        #[cfg(not(unix))]
        let _ = new_mode;

        self.stat_path(vault_id, &rel)
    }

    pub async fn mkdir_path(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        mode: u32,
        caller: CallerIdentity,
    ) -> Result<VaultStat, i32> {
        let (vault, rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        if rel.is_empty() {
            return Err(ERR_EEXIST);
        }
        if vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }
        let allowed = self
            .store
            .authorize_access(&vault, &rel, VaultOp::Write, caller, Vec::new())
            .await;
        if !allowed {
            return Err(ERR_EACCES);
        }
        fs::create_dir(&full).map_err(|e| io_err_to_errno(&e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let clean = ((mode & 0o777) | 0o700) & 0o777;
            let _ = fs::set_permissions(&full, fs::Permissions::from_mode(clean));
        }
        #[cfg(not(unix))]
        let _ = mode;
        self.stat_path(vault_id, &rel)
    }

    pub async fn unlink_file(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        caller: CallerIdentity,
    ) -> Result<(), i32> {
        let (vault, rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        if rel.is_empty() {
            return Err(ERR_EPERM);
        }
        if vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }
        let meta = fs::symlink_metadata(&full).map_err(|e| io_err_to_errno(&e))?;
        if meta.file_type().is_dir() {
            return Err(ERR_EISDIR);
        }
        let dlp_tags = self.preview_dlp_for_backing(&vault, &rel, &full);
        let allowed = self
            .store
            .authorize_access(&vault, &rel, VaultOp::Delete, caller, dlp_tags)
            .await;
        if !allowed {
            return Err(ERR_EACCES);
        }
        fs::remove_file(&full).map_err(|e| io_err_to_errno(&e))
    }

    pub async fn rmdir_path(
        &self,
        vault_id: &str,
        raw_rel_path: &str,
        caller: CallerIdentity,
    ) -> Result<(), i32> {
        let (vault, rel, full) = self.resolve_backing_path(vault_id, raw_rel_path)?;
        if rel.is_empty() {
            return Err(ERR_EBUSY);
        }
        if vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }
        let allowed = self
            .store
            .authorize_access(&vault, &rel, VaultOp::Delete, caller, Vec::new())
            .await;
        if !allowed {
            return Err(ERR_EACCES);
        }
        fs::remove_dir(&full).map_err(|e| io_err_to_errno(&e))
    }

    pub async fn rename_path(
        &self,
        vault_id: &str,
        raw_from: &str,
        raw_to: &str,
        caller: CallerIdentity,
    ) -> Result<(), i32> {
        let (vault, from_rel, from_full) = self.resolve_backing_path(vault_id, raw_from)?;
        let (_v2, to_rel, to_full) = self.resolve_backing_path(vault_id, raw_to)?;
        if from_rel.is_empty() || to_rel.is_empty() {
            return Err(ERR_EPERM);
        }
        if vault.mode == VaultMode::ReadOnly {
            return Err(ERR_EROFS);
        }
        if !from_full.exists() {
            return Err(ERR_ENOENT);
        }

        if to_full.exists() {
            let dst_dlp = if to_full.is_file() {
                self.preview_dlp_for_backing(&vault, &to_rel, &to_full)
            } else {
                Vec::new()
            };
            let allowed_del = self
                .store
                .authorize_access(&vault, &to_rel, VaultOp::Delete, caller.clone(), dst_dlp)
                .await;
            if !allowed_del {
                return Err(ERR_EACCES);
            }
        }

        let src_dlp = if from_full.is_file() {
            self.preview_dlp_for_backing(&vault, &from_rel, &from_full)
        } else {
            Vec::new()
        };
        let label = format!("{from_rel} -> {to_rel}");
        let allowed = self
            .store
            .authorize_access(&vault, &label, VaultOp::Rename, caller, src_dlp)
            .await;
        if !allowed {
            return Err(ERR_EACCES);
        }

        if vault.storage_backend == VaultStorageBackend::OnVolumeEncrypted && from_full.is_file() {
            let key = self.load_vault_key(&vault.id)?;
            rekey_encrypted_blob_for_rename(&from_full, &to_full, &key, &vault.id, &from_rel, &to_rel)
                .map_err(|_| ERR_EIO)?;
            return Ok(());
        }
        fs::rename(&from_full, &to_full).map_err(|e| io_err_to_errno(&e))
    }

    pub fn reject_symlink(&self) -> Result<(), i32> {
        Err(ERR_EPERM)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn reject_hardlink(&self) -> Result<(), i32> {
        Err(ERR_EPERM)
    }
}
