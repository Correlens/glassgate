use crate::vault::fs_core::{VaultFsCore, VaultStat};
use crate::vault::proc_tree::inspect_caller_pid;
use crate::vault::VaultMeta;
use anyhow::{Context, Result};
use bytes::Bytes;
use fuse3::path::prelude::*;
use fuse3::{FileType, MountOptions, SetAttr};
use futures_util::stream::{self, Stream};
use std::ffi::{CString, OsStr, OsString};
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ATTR_TTL: Duration = Duration::from_secs(1);

fn join_fuse_path(parent: &OsStr, name: &OsStr) -> String {
    let p = parent.to_string_lossy();
    let n = name.to_string_lossy();
    let p_trim = p.trim_matches('/');
    let n_trim = n.trim_matches('/');
    if p_trim.is_empty() {
        n_trim.to_string()
    } else if n_trim.is_empty() {
        p_trim.to_string()
    } else {
        format!("{p_trim}/{n_trim}")
    }
}

fn unix_ts_to_system_time(secs: i64, nsecs: i64) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nsecs.clamp(0, 999_999_999) as u32)
    } else {
        UNIX_EPOCH
    }
}

fn stat_to_file_attr(stat: &VaultStat) -> FileAttr {
    let kind = if stat.is_dir {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    FileAttr {
        size: stat.size,
        blocks: stat.size.div_ceil(512),
        atime: unix_ts_to_system_time(stat.atime, stat.atime_nsec),
        mtime: unix_ts_to_system_time(stat.mtime, stat.mtime_nsec),
        ctime: unix_ts_to_system_time(stat.ctime, stat.ctime_nsec),
        kind,
        perm: (stat.mode & 0o7777) as u16,
        nlink: stat.nlink.max(1),
        uid: stat.uid,
        gid: stat.gid,
        rdev: 0,
        blksize: 4096,
    }
}

pub struct LinuxVaultFuse {
    vault_id: String,
    core: Arc<VaultFsCore>,
    inflight: Arc<dashmap::DashMap<u64, tokio::sync::oneshot::Sender<()>>>,
}

struct InflightGuard {
    inflight: Arc<dashmap::DashMap<u64, tokio::sync::oneshot::Sender<()>>>,
    unique: u64,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.inflight.remove(&self.unique);
    }
}

impl LinuxVaultFuse {
    pub fn new(vault_id: String, core: Arc<VaultFsCore>) -> Self {
        Self {
            vault_id,
            core,
            inflight: Arc::new(dashmap::DashMap::new()),
        }
    }

    fn caller(&self, req: Request) -> crate::vault::proc_tree::CallerIdentity {
        inspect_caller_pid(req.pid, req.uid, req.gid, self.core.hash_cache())
    }

    async fn run_interruptible<F, T>(&self, unique: u64, fut: F) -> fuse3::Result<T>
    where
        F: std::future::Future<Output = fuse3::Result<T>>,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inflight.insert(unique, tx);
        let _guard = InflightGuard {
            inflight: Arc::clone(&self.inflight),
            unique,
        };
        tokio::select! {
            biased;
            _ = rx => Err(libc::EINTR.into()),
            res = fut => res,
        }
    }
}

impl PathFilesystem for LinuxVaultFuse {
    async fn init(&self, _req: Request) -> fuse3::Result<ReplyInit> {
        Ok(ReplyInit::new(
            NonZeroU32::new(1024 * 1024).expect("nonzero max_write"),
        ))
    }

    async fn destroy(&self, _req: Request) {}

    async fn lookup(
        &self,
        _req: Request,
        parent: &OsStr,
        name: &OsStr,
    ) -> fuse3::Result<ReplyEntry> {
        let rel = join_fuse_path(parent, name);
        let st = self
            .core
            .stat_path(&self.vault_id, &rel)
            .map_err(fuse3::Errno::from)?;
        Ok(ReplyEntry {
            ttl: ATTR_TTL,
            attr: stat_to_file_attr(&st),
        })
    }

    async fn getattr(
        &self,
        _req: Request,
        path: Option<&OsStr>,
        fh: Option<u64>,
        _flags: u32,
    ) -> fuse3::Result<ReplyAttr> {
        let st = if let Some(h) = fh {
            self.core.stat_fh(h).map_err(fuse3::Errno::from)?
        } else {
            let p = path.map(|s| s.to_string_lossy()).unwrap_or_default();
            self.core
                .stat_path(&self.vault_id, &p)
                .map_err(fuse3::Errno::from)?
        };
        Ok(ReplyAttr {
            ttl: ATTR_TTL,
            attr: stat_to_file_attr(&st),
        })
    }

    async fn setattr(
        &self,
        req: Request,
        path: Option<&OsStr>,
        fh: Option<u64>,
        set_attr: SetAttr,
    ) -> fuse3::Result<ReplyAttr> {
        let rel = path.map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let caller = self.caller(req);
        let st = self
            .run_interruptible(req.unique, async {
                self.core
                    .setattr_path(&self.vault_id, &rel, fh, set_attr.size, set_attr.mode, caller)
                    .await
                    .map_err(fuse3::Errno::from)
            })
            .await?;
        Ok(ReplyAttr {
            ttl: ATTR_TTL,
            attr: stat_to_file_attr(&st),
        })
    }

    async fn symlink(
        &self,
        _req: Request,
        _parent: &OsStr,
        _name: &OsStr,
        _link_path: &OsStr,
    ) -> fuse3::Result<ReplyEntry> {
        let _ = self.core.reject_symlink();
        Err(libc::EPERM.into())
    }

    async fn link(
        &self,
        _req: Request,
        _path: &OsStr,
        _new_parent: &OsStr,
        _new_name: &OsStr,
    ) -> fuse3::Result<ReplyEntry> {
        let _ = self.core.reject_hardlink();
        Err(libc::EPERM.into())
    }

    async fn readlink(&self, _req: Request, _path: &OsStr) -> fuse3::Result<ReplyData> {
        Err(libc::EINVAL.into())
    }

    async fn mkdir(
        &self,
        req: Request,
        parent: &OsStr,
        name: &OsStr,
        mode: u32,
        _umask: u32,
    ) -> fuse3::Result<ReplyEntry> {
        let rel = join_fuse_path(parent, name);
        let caller = self.caller(req);
        let st = self
            .run_interruptible(req.unique, async {
                self.core
                    .mkdir_path(&self.vault_id, &rel, mode, caller)
                    .await
                    .map_err(fuse3::Errno::from)
            })
            .await?;
        Ok(ReplyEntry {
            ttl: ATTR_TTL,
            attr: stat_to_file_attr(&st),
        })
    }

    async fn unlink(&self, req: Request, parent: &OsStr, name: &OsStr) -> fuse3::Result<()> {
        let rel = join_fuse_path(parent, name);
        let caller = self.caller(req);
        self.run_interruptible(req.unique, async {
            self.core
                .unlink_file(&self.vault_id, &rel, caller)
                .await
                .map_err(fuse3::Errno::from)
        })
        .await
    }

    async fn rmdir(&self, req: Request, parent: &OsStr, name: &OsStr) -> fuse3::Result<()> {
        let rel = join_fuse_path(parent, name);
        let caller = self.caller(req);
        self.run_interruptible(req.unique, async {
            self.core
                .rmdir_path(&self.vault_id, &rel, caller)
                .await
                .map_err(fuse3::Errno::from)
        })
        .await
    }

    async fn rename(
        &self,
        req: Request,
        origin_parent: &OsStr,
        origin_name: &OsStr,
        parent: &OsStr,
        name: &OsStr,
    ) -> fuse3::Result<()> {
        let from_rel = join_fuse_path(origin_parent, origin_name);
        let to_rel = join_fuse_path(parent, name);
        let caller = self.caller(req);
        self.run_interruptible(req.unique, async {
            self.core
                .rename_path(&self.vault_id, &from_rel, &to_rel, caller)
                .await
                .map_err(fuse3::Errno::from)
        })
        .await
    }

    async fn rename2(
        &self,
        req: Request,
        origin_parent: &OsStr,
        origin_name: &OsStr,
        parent: &OsStr,
        name: &OsStr,
        flags: u32,
    ) -> fuse3::Result<()> {
        if flags != 0 {
            return Err(libc::EINVAL.into());
        }
        self.rename(req, origin_parent, origin_name, parent, name).await
    }

    async fn getxattr(
        &self,
        _req: Request,
        _path: &OsStr,
        _name: &OsStr,
        _size: u32,
    ) -> fuse3::Result<ReplyXAttr> {
        Err(libc::ENODATA.into())
    }

    async fn listxattr(
        &self,
        _req: Request,
        _path: &OsStr,
        size: u32,
    ) -> fuse3::Result<ReplyXAttr> {
        if size == 0 {
            Ok(ReplyXAttr::Size(0))
        } else {
            Ok(ReplyXAttr::Data(Bytes::new()))
        }
    }

    async fn open(&self, req: Request, path: &OsStr, flags: u32) -> fuse3::Result<ReplyOpen> {
        let rel = path.to_string_lossy().into_owned();
        let caller = self.caller(req);
        let fh = self
            .run_interruptible(req.unique, async {
                self.core
                    .open_file(&self.vault_id, &rel, flags as i32, caller)
                    .await
                    .map_err(fuse3::Errno::from)
            })
            .await?;
        // Set FOPEN_DIRECT_IO so every open/read goes through VaultFsCore rather than stale page cache.
        Ok(ReplyOpen {
            fh,
            flags: 1, // FOPEN_DIRECT_IO
        })
    }

    async fn create(
        &self,
        req: Request,
        parent: &OsStr,
        name: &OsStr,
        mode: u32,
        flags: u32,
    ) -> fuse3::Result<ReplyCreated> {
        let rel = join_fuse_path(parent, name);
        let caller = self.caller(req);
        let exclusive = (flags as i32 & libc::O_EXCL) != 0;
        let (fh, st) = self
            .run_interruptible(req.unique, async {
                self.core
                    .create_file(&self.vault_id, &rel, mode, exclusive, caller)
                    .await
                    .map_err(fuse3::Errno::from)
            })
            .await?;
        Ok(ReplyCreated {
            ttl: ATTR_TTL,
            attr: stat_to_file_attr(&st),
            generation: 0,
            fh,
            flags: 1, // FOPEN_DIRECT_IO
        })
    }

    async fn interrupt(&self, _req: Request, unique: u64) -> fuse3::Result<()> {
        if let Some((_, cancel_tx)) = self.inflight.remove(&unique) {
            let _ = cancel_tx.send(());
            Ok(())
        } else {
            // Return EAGAIN (never ENOSYS) so the Linux FUSE kernel keeps delivering
            // future Ctrl-C / SIGINT interrupts on this mount.
            Err(libc::EAGAIN.into())
        }
    }

    async fn read(
        &self,
        _req: Request,
        _path: Option<&OsStr>,
        fh: u64,
        offset: u64,
        size: u32,
    ) -> fuse3::Result<ReplyData> {
        let data = self
            .core
            .read_fh(fh, offset, size)
            .map_err(fuse3::Errno::from)?;
        Ok(ReplyData {
            data: Bytes::from(data),
        })
    }

    async fn write(
        &self,
        _req: Request,
        _path: Option<&OsStr>,
        fh: u64,
        offset: u64,
        data: &[u8],
        _write_flags: u32,
        _flags: u32,
    ) -> fuse3::Result<ReplyWrite> {
        let written = self
            .core
            .write_fh(fh, offset, data)
            .map_err(fuse3::Errno::from)?;
        Ok(ReplyWrite {
            written: written as u32,
        })
    }

    async fn flush(
        &self,
        _req: Request,
        _path: Option<&OsStr>,
        fh: u64,
        _lock_owner: u64,
    ) -> fuse3::Result<()> {
        self.core.flush_fh(fh).map_err(fuse3::Errno::from)
    }

    async fn fsync(
        &self,
        _req: Request,
        _path: Option<&OsStr>,
        fh: u64,
        _datasync: bool,
    ) -> fuse3::Result<()> {
        self.core.flush_fh(fh).map_err(fuse3::Errno::from)
    }

    async fn release(
        &self,
        _req: Request,
        _path: Option<&OsStr>,
        fh: u64,
        _flags: u32,
        _lock_owner: u64,
        _flush: bool,
    ) -> fuse3::Result<()> {
        self.core.release_fh(fh);
        Ok(())
    }

    async fn opendir(&self, _req: Request, path: &OsStr, _flags: u32) -> fuse3::Result<ReplyOpen> {
        let rel = path.to_string_lossy();
        let st = self
            .core
            .stat_path(&self.vault_id, &rel)
            .map_err(fuse3::Errno::from)?;
        if !st.is_dir {
            return Err(libc::ENOTDIR.into());
        }
        Ok(ReplyOpen { fh: 0, flags: 0 })
    }

    async fn readdir<'a>(
        &'a self,
        _req: Request,
        path: &'a OsStr,
        _fh: u64,
        offset: i64,
    ) -> fuse3::Result<ReplyDirectory<impl Stream<Item = fuse3::Result<DirectoryEntry>> + Send + 'a>>
    {
        let rel = path.to_string_lossy();
        let listed = self
            .core
            .list_dir(&self.vault_id, &rel)
            .map_err(fuse3::Errno::from)?;

        let mut all: Vec<fuse3::Result<DirectoryEntry>> = Vec::with_capacity(listed.len() + 2);
        all.push(Ok(DirectoryEntry {
            kind: FileType::Directory,
            name: OsString::from("."),
            offset: 1,
        }));
        all.push(Ok(DirectoryEntry {
            kind: FileType::Directory,
            name: OsString::from(".."),
            offset: 2,
        }));
        for (idx, item) in listed.into_iter().enumerate() {
            all.push(Ok(DirectoryEntry {
                kind: if item.is_dir {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
                name: OsString::from(item.name),
                offset: (idx + 3) as i64,
            }));
        }
        let start = offset.max(0) as usize;
        let slice = if start >= all.len() {
            Vec::new()
        } else {
            all.into_iter().skip(start).collect()
        };
        Ok(ReplyDirectory {
            entries: stream::iter(slice),
        })
    }

    async fn readdirplus<'a>(
        &'a self,
        _req: Request,
        parent: &'a OsStr,
        _fh: u64,
        offset: u64,
        _lock_owner: u64,
    ) -> fuse3::Result<
        ReplyDirectoryPlus<impl Stream<Item = fuse3::Result<DirectoryEntryPlus>> + Send + 'a>,
    > {
        let rel = parent.to_string_lossy();
        let dir_stat = self
            .core
            .stat_path(&self.vault_id, &rel)
            .map_err(fuse3::Errno::from)?;
        let dir_attr = stat_to_file_attr(&dir_stat);
        let listed = self
            .core
            .list_dir(&self.vault_id, &rel)
            .map_err(fuse3::Errno::from)?;

        let mut all: Vec<fuse3::Result<DirectoryEntryPlus>> = Vec::with_capacity(listed.len() + 2);
        all.push(Ok(DirectoryEntryPlus {
            kind: FileType::Directory,
            name: OsString::from("."),
            offset: 1,
            attr: dir_attr,
            entry_ttl: ATTR_TTL,
            attr_ttl: ATTR_TTL,
        }));
        all.push(Ok(DirectoryEntryPlus {
            kind: FileType::Directory,
            name: OsString::from(".."),
            offset: 2,
            attr: dir_attr,
            entry_ttl: ATTR_TTL,
            attr_ttl: ATTR_TTL,
        }));
        for (idx, item) in listed.into_iter().enumerate() {
            let child_rel = if rel.trim_matches('/').is_empty() {
                item.name.clone()
            } else {
                format!("{}/{}", rel.trim_matches('/'), item.name)
            };
            let child_attr = match self.core.stat_path(&self.vault_id, &child_rel) {
                Ok(st) => stat_to_file_attr(&st),
                Err(_) => FileAttr {
                    size: item.size,
                    blocks: item.size.div_ceil(512),
                    atime: unix_ts_to_system_time(item.mtime, item.mtime_nsec),
                    mtime: unix_ts_to_system_time(item.mtime, item.mtime_nsec),
                    ctime: unix_ts_to_system_time(item.mtime, item.mtime_nsec),
                    kind: if item.is_dir {
                        FileType::Directory
                    } else {
                        FileType::RegularFile
                    },
                    perm: (item.mode & 0o7777) as u16,
                    nlink: if item.is_dir { 2 } else { 1 },
                    uid: dir_stat.uid,
                    gid: dir_stat.gid,
                    rdev: 0,
                    blksize: 4096,
                },
            };
            all.push(Ok(DirectoryEntryPlus {
                kind: child_attr.kind,
                name: OsString::from(item.name),
                offset: (idx + 3) as i64,
                attr: child_attr,
                entry_ttl: ATTR_TTL,
                attr_ttl: ATTR_TTL,
            }));
        }
        let start = offset as usize;
        let slice = if start >= all.len() {
            Vec::new()
        } else {
            all.into_iter().skip(start).collect()
        };
        Ok(ReplyDirectoryPlus {
            entries: stream::iter(slice),
        })
    }

    async fn fsyncdir(
        &self,
        _req: Request,
        _path: &OsStr,
        _fh: u64,
        _datasync: bool,
    ) -> fuse3::Result<()> {
        Ok(())
    }

    async fn statfs(&self, _req: Request, _path: &OsStr) -> fuse3::Result<ReplyStatFs> {
        Ok(ReplyStatFs {
            blocks: 1_000_000,
            bfree: 500_000,
            bavail: 500_000,
            files: 1_000_000,
            ffree: 500_000,
            bsize: 4096,
            namelen: 255,
            frsize: 4096,
        })
    }
}

pub async fn mount_linux_vault(
    vault: &VaultMeta,
    core: Arc<VaultFsCore>,
) -> Result<fuse3::raw::MountHandle> {
    // Detach any stale dead FUSE mount from an earlier crash before mounting cleanly.
    let _ = detach_stale_mount(&vault.mount_path);
    if !vault.mount_path.exists() {
        std::fs::create_dir_all(&vault.mount_path)?;
    }

    let mut opts = MountOptions::default();
    opts.fs_name(format!("glasstap-vault-{}", vault.id))
        .allow_other(true)
        .default_permissions(true)
        .uid(vault.owner_uid)
        .gid(vault.owner_gid);
    if vault.mode == crate::vault::VaultMode::ReadOnly {
        opts.read_only(true);
    }

    let fs = LinuxVaultFuse::new(vault.id.clone(), core);
    let session = fuse3::path::Session::new(opts);
    let handle = session
        .mount(fs, &vault.mount_path)
        .await
        .with_context(|| {
            format!(
                "mount pure-Rust FUSE vault '{}' at {} (requires root + /dev/fuse)",
                vault.id,
                vault.mount_path.display()
            )
        })?;
    if let Ok(c_mnt) = CString::new(vault.mount_path.as_os_str().as_bytes()) {
        let mut remount_flags =
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_NOSUID | libc::MS_NODEV;
        if vault.mode == crate::vault::VaultMode::ReadOnly {
            remount_flags |= libc::MS_RDONLY;
        }
        unsafe {
            let _ = libc::mount(
                std::ptr::null(),
                c_mnt.as_ptr(),
                std::ptr::null(),
                remount_flags,
                std::ptr::null(),
            );
        }
    }
    Ok(handle)
}

/// Detaches a stale or active FUSE mount via `umount2(MNT_DETACH)` without touching backing files.
pub fn detach_stale_mount(mount_path: &Path) -> Result<bool> {
    let c_path = CString::new(mount_path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("mount path contains interior NUL"))?;
    let rc = unsafe { libc::umount2(c_path.as_ptr(), libc::MNT_DETACH) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOENT | libc::ENOTCONN)
    ) {
        return Ok(false);
    }
    Err(err).with_context(|| format!("umount2(MNT_DETACH) {}", mount_path.display()))
}

/// Detects dead/stale glasstap-vault FUSE mounts in `/proc/mounts` (e.g. after `SIGKILL`).
pub fn find_stale_vault_mounts() -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut stale = Vec::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mnt) = parts.next() else { continue };
        if dev.starts_with("glasstap-vault-") {
            // Attempting metadata() on a dead FUSE mount returns ENOTCONN (107).
            if let Err(e) = std::fs::metadata(mnt)
                && e.raw_os_error() == Some(libc::ENOTCONN)
            {
                stale.push(mnt.to_string());
            }
        }
    }
    stale
}
