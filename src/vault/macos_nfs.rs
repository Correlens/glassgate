use crate::vault::fs_core::{VaultFsCore, VaultStat};
#[cfg(not(target_os = "macos"))]
use crate::vault::proc_tree::AttributionConfidence;
use crate::vault::proc_tree::CallerIdentity;
use crate::vault::VaultMeta;
use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use nfs3_server::nfs3_types::nfs3::{
    createverf3, fattr3, fileid3, filename3, ftype3, nfspath3, nfsstat3, nfstime3, sattr3,
    set_mode3, set_size3, specdata3, stable_how,
};
use nfs3_server::test_reexports::{RPCContext, process_socket};
use nfs3_server::vfs::{
    DirEntryPlus, FileHandleU64, NextResult, NfsFileSystem, NfsReadFileSystem,
    ReadDirPlusIterator, VFSCapabilities,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;

const ROOT_FID: u64 = 1;

fn errno_to_nfsstat(errno: i32) -> nfsstat3 {
    match errno {
        libc::ENOENT => nfsstat3::NFS3ERR_NOENT,
        libc::EACCES => nfsstat3::NFS3ERR_ACCES,
        libc::EPERM => nfsstat3::NFS3ERR_PERM,
        libc::EROFS => nfsstat3::NFS3ERR_ROFS,
        libc::EEXIST => nfsstat3::NFS3ERR_EXIST,
        libc::EISDIR => nfsstat3::NFS3ERR_ISDIR,
        libc::ENOTDIR => nfsstat3::NFS3ERR_NOTDIR,
        libc::ENOTEMPTY => nfsstat3::NFS3ERR_NOTEMPTY,
        libc::EINVAL => nfsstat3::NFS3ERR_INVAL,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

fn stat_to_fattr(fid: u64, st: &VaultStat) -> fattr3 {
    fattr3 {
        type_: if st.is_dir {
            ftype3::NF3DIR
        } else {
            ftype3::NF3REG
        },
        mode: st.mode & 0o7777,
        nlink: st.nlink.max(1),
        uid: st.uid,
        gid: st.gid,
        size: st.size,
        used: st.size,
        rdev: specdata3 {
            specdata1: 0,
            specdata2: 0,
        },
        fsid: 1,
        fileid: fid,
        atime: nfstime3 {
            seconds: st.atime.max(0) as u32,
            nseconds: st.atime_nsec.clamp(0, 999_999_999) as u32,
        },
        mtime: nfstime3 {
            seconds: st.mtime.max(0) as u32,
            nseconds: st.mtime_nsec.clamp(0, 999_999_999) as u32,
        },
        ctime: nfstime3 {
            seconds: st.ctime.max(0) as u32,
            nseconds: st.ctime_nsec.clamp(0, 999_999_999) as u32,
        },
    }
}

fn join_rel(parent: &str, child: &str) -> String {
    let p = parent.trim_matches('/');
    let c = child.trim_matches('/');
    if p.is_empty() {
        c.to_string()
    } else if c.is_empty() {
        p.to_string()
    } else {
        format!("{p}/{c}")
    }
}

pub struct VaultNfsAdapter {
    vault: VaultMeta,
    core: Arc<VaultFsCore>,
    id_to_path: DashMap<u64, String>,
    path_to_id: DashMap<String, u64>,
    next_id: AtomicU64,
}

impl VaultNfsAdapter {
    pub fn new(vault: VaultMeta, core: Arc<VaultFsCore>) -> Self {
        let id_to_path = DashMap::new();
        let path_to_id = DashMap::new();
        id_to_path.insert(ROOT_FID, String::new());
        path_to_id.insert(String::new(), ROOT_FID);
        Self {
            vault,
            core,
            id_to_path,
            path_to_id,
            next_id: AtomicU64::new(ROOT_FID + 1),
        }
    }

    fn path_for(&self, id: &FileHandleU64) -> Result<String, nfsstat3> {
        self.id_to_path
            .get(&id.as_u64())
            .map(|r| r.value().clone())
            .ok_or(nfsstat3::NFS3ERR_STALE)
    }

    fn intern_path(&self, rel: &str) -> FileHandleU64 {
        if let Some(existing) = self.path_to_id.get(rel) {
            return FileHandleU64::new(*existing.value());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.id_to_path.insert(id, rel.to_string());
        self.path_to_id.insert(rel.to_string(), id);
        FileHandleU64::new(id)
    }

    fn caller(&self) -> CallerIdentity {
        #[cfg(target_os = "macos")]
        {
            crate::vault::proc_tree::inspect_caller_macos_inferred(
                &self.vault.mount_path,
                self.vault.owner_uid,
                self.vault.owner_gid,
                self.core.hash_cache(),
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            CallerIdentity::unknown(
                self.vault.owner_uid,
                self.vault.owner_gid,
                AttributionConfidence::BestEffortInferred,
            )
        }
    }
}

pub struct VecDirPlusIter {
    items: std::vec::IntoIter<DirEntryPlus<FileHandleU64>>,
}

impl ReadDirPlusIterator<FileHandleU64> for VecDirPlusIter {
    async fn next(&mut self) -> NextResult<DirEntryPlus<FileHandleU64>> {
        match self.items.next() {
            Some(item) => NextResult::Ok(item),
            None => NextResult::Eof,
        }
    }
}

impl NfsReadFileSystem for VaultNfsAdapter {
    type Handle = FileHandleU64;

    fn root_dir(&self) -> Self::Handle {
        FileHandleU64::new(ROOT_FID)
    }

    async fn lookup(
        &self,
        dirid: &Self::Handle,
        filename: &filename3<'_>,
    ) -> Result<Self::Handle, nfsstat3> {
        let dir_rel = self.path_for(dirid)?;
        let name = std::str::from_utf8(filename.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        if name == "." {
            return Ok(*dirid);
        }
        if name == ".." {
            if dir_rel.is_empty() {
                return Ok(*dirid);
            }
            let parent = Path::new(&dir_rel)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            return Ok(self.intern_path(&parent));
        }
        let rel = join_rel(&dir_rel, name);
        let _st = self
            .core
            .stat_path(&self.vault.id, &rel)
            .map_err(errno_to_nfsstat)?;
        Ok(self.intern_path(&rel))
    }

    async fn getattr(&self, id: &Self::Handle) -> Result<fattr3, nfsstat3> {
        let rel = self.path_for(id)?;
        let st = self
            .core
            .stat_path(&self.vault.id, &rel)
            .map_err(errno_to_nfsstat)?;
        Ok(stat_to_fattr(id.as_u64(), &st))
    }

    async fn read(
        &self,
        id: &Self::Handle,
        offset: u64,
        count: u32,
    ) -> Result<(Bytes, bool), nfsstat3> {
        let rel = self.path_for(id)?;
        let caller = self.caller();
        let (bytes, eof) = self
            .core
            .read_path_direct(&self.vault.id, &rel, offset, count, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        Ok((Bytes::from(bytes), eof))
    }

    async fn readdirplus(
        &self,
        dirid: &Self::Handle,
        cookie: u64,
    ) -> Result<impl ReadDirPlusIterator<Self::Handle>, nfsstat3> {
        let dir_rel = self.path_for(dirid)?;
        let listed = self
            .core
            .list_dir(&self.vault.id, &dir_rel)
            .map_err(errno_to_nfsstat)?;

        let mut entries = Vec::with_capacity(listed.len());
        for (idx, item) in listed.into_iter().enumerate() {
            let entry_cookie = (idx + 1) as u64;
            if entry_cookie <= cookie {
                continue;
            }
            let child_rel = join_rel(&dir_rel, &item.name);
            let child_fh = self.intern_path(&child_rel);
            let child_attr = self
                .core
                .stat_path(&self.vault.id, &child_rel)
                .ok()
                .map(|s| stat_to_fattr(child_fh.as_u64(), &s));
            entries.push(DirEntryPlus {
                fileid: child_fh.as_u64() as fileid3,
                name: filename3::from(item.name.into_bytes()),
                cookie: entry_cookie,
                name_attributes: child_attr,
                name_handle: Some(child_fh),
            });
        }
        Ok(VecDirPlusIter {
            items: entries.into_iter(),
        })
    }

    async fn readlink(&self, _id: &Self::Handle) -> Result<nfspath3<'_>, nfsstat3> {
        Err(nfsstat3::NFS3ERR_INVAL)
    }
}

impl NfsFileSystem for VaultNfsAdapter {
    fn capabilities(&self) -> VFSCapabilities {
        match self.vault.mode {
            crate::vault::VaultMode::ReadOnly => VFSCapabilities::ReadOnly,
            crate::vault::VaultMode::ReadWrite => VFSCapabilities::ReadWrite,
        }
    }

    async fn setattr(&self, id: &Self::Handle, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        let rel = self.path_for(id)?;
        let new_size = match setattr.size {
            set_size3::Some(sz) => Some(sz),
            set_size3::None => None,
        };
        let new_mode = match setattr.mode {
            set_mode3::Some(m) => Some(m),
            set_mode3::None => None,
        };
        let caller = self.caller();
        let st = self
            .core
            .setattr_path(&self.vault.id, &rel, None, new_size, new_mode, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        Ok(stat_to_fattr(id.as_u64(), &st))
    }

    async fn write(
        &self,
        id: &Self::Handle,
        offset: u64,
        data: Bytes,
        _stable: stable_how,
    ) -> Result<(fattr3, stable_how), nfsstat3> {
        let rel = self.path_for(id)?;
        let caller = self.caller();
        let st = self
            .core
            .write_path_direct(&self.vault.id, &rel, offset, &data, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        Ok((stat_to_fattr(id.as_u64(), &st), stable_how::FILE_SYNC))
    }

    async fn create(
        &self,
        dirid: &Self::Handle,
        filename: &filename3<'_>,
        attr: sattr3,
    ) -> Result<(Self::Handle, fattr3), nfsstat3> {
        let dir_rel = self.path_for(dirid)?;
        let name = std::str::from_utf8(filename.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let rel = join_rel(&dir_rel, name);
        let mode = match attr.mode {
            set_mode3::Some(m) => m,
            set_mode3::None => 0o600,
        };
        let caller = self.caller();
        let (fh, st) = self
            .core
            .create_file(&self.vault.id, &rel, mode, false, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        self.core.release_fh(fh);
        let handle = self.intern_path(&rel);
        Ok((handle, stat_to_fattr(handle.as_u64(), &st)))
    }

    async fn create_exclusive(
        &self,
        dirid: &Self::Handle,
        filename: &filename3<'_>,
        _createverf: createverf3,
    ) -> Result<Self::Handle, nfsstat3> {
        let dir_rel = self.path_for(dirid)?;
        let name = std::str::from_utf8(filename.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let rel = join_rel(&dir_rel, name);
        let caller = self.caller();
        let (fh, _st) = self
            .core
            .create_file(&self.vault.id, &rel, 0o600, true, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        self.core.release_fh(fh);
        Ok(self.intern_path(&rel))
    }

    async fn mkdir(
        &self,
        dirid: &Self::Handle,
        dirname: &filename3<'_>,
        attr: sattr3,
    ) -> Result<(Self::Handle, fattr3), nfsstat3> {
        let dir_rel = self.path_for(dirid)?;
        let name = std::str::from_utf8(dirname.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let rel = join_rel(&dir_rel, name);
        let mode = match attr.mode {
            set_mode3::Some(m) => m,
            set_mode3::None => 0o700,
        };
        let caller = self.caller();
        let st = self
            .core
            .mkdir_path(&self.vault.id, &rel, mode, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        let handle = self.intern_path(&rel);
        Ok((handle, stat_to_fattr(handle.as_u64(), &st)))
    }

    async fn remove(
        &self,
        dirid: &Self::Handle,
        filename: &filename3<'_>,
    ) -> Result<(), nfsstat3> {
        let dir_rel = self.path_for(dirid)?;
        let name = std::str::from_utf8(filename.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let rel = join_rel(&dir_rel, name);
        let caller = self.caller();
        // NFSv3 REMOVE deletes files; RMDIR deletes directories (nfs3_server dispatches both through remove).
        let is_dir = self
            .core
            .stat_path(&self.vault.id, &rel)
            .map(|s| s.is_dir)
            .unwrap_or(false);
        if is_dir {
            self.core
                .rmdir_path(&self.vault.id, &rel, caller)
                .await
                .map_err(errno_to_nfsstat)?;
        } else {
            self.core
                .unlink_file(&self.vault.id, &rel, caller)
                .await
                .map_err(errno_to_nfsstat)?;
        }
        if let Some((_, fid)) = self.path_to_id.remove(&rel) {
            self.id_to_path.remove(&fid);
        }
        Ok(())
    }

    async fn rename<'a>(
        &self,
        from_dirid: &Self::Handle,
        from_filename: &filename3<'a>,
        to_dirid: &Self::Handle,
        to_filename: &filename3<'a>,
    ) -> Result<(), nfsstat3> {
        let from_dir = self.path_for(from_dirid)?;
        let to_dir = self.path_for(to_dirid)?;
        let from_name =
            std::str::from_utf8(from_filename.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let to_name =
            std::str::from_utf8(to_filename.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let from_rel = join_rel(&from_dir, from_name);
        let to_rel = join_rel(&to_dir, to_name);
        let caller = self.caller();
        self.core
            .rename_path(&self.vault.id, &from_rel, &to_rel, caller)
            .await
            .map_err(errno_to_nfsstat)?;
        if let Some((_, fid)) = self.path_to_id.remove(&from_rel) {
            self.id_to_path.insert(fid, to_rel.clone());
            self.path_to_id.insert(to_rel, fid);
        }
        Ok(())
    }

    async fn symlink<'a>(
        &self,
        _dirid: &Self::Handle,
        _linkname: &filename3<'a>,
        _symlink: &nfspath3<'a>,
        _attr: &sattr3,
    ) -> Result<(Self::Handle, fattr3), nfsstat3> {
        let _ = self.core.reject_symlink();
        Err(nfsstat3::NFS3ERR_PERM)
    }

    async fn commit(
        &self,
        _id: &Self::Handle,
        _offset: u64,
        _count: u32,
    ) -> Result<(), nfsstat3> {
        Ok(())
    }
}

/// Pure-Rust single-listener loopback NFSv3 server enforcing `resvport` (`peer_port < 1024`).
/// Because sockets are passed directly into `nfs3_server::test_reexports::process_socket`,
/// there is ZERO secondary inner TCP port that an unprivileged `$USER` agent could scan.
pub struct LoopbackResvportNfsServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    vfs: Arc<VaultNfsAdapter>,
    require_resvport: bool,
}

pub fn peer_allowed_resvport(peer: SocketAddr) -> bool {
    peer.ip().is_loopback() && peer.port() > 0 && peer.port() < 1024
}

impl LoopbackResvportNfsServer {
    pub async fn bind(vfs: Arc<VaultNfsAdapter>) -> Result<Self> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = TcpListener::bind(addr)
            .await
            .context("bind loopback NFSv3 listener on 127.0.0.1:0")?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            vfs,
            require_resvport: true,
        })
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub async fn serve_until(self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        // Initialize ONE RPCContext per mount so all MNT and NFSv3 TCP connections share
        // the exact same FileHandleConverter generation salt and TransactionTracker.
        let mut base_ctx = match RPCContext::test_ctx("/", Arc::clone(&self.vfs)).await {
            Ok(mut ctx) => {
                ctx.local_port = self.local_addr.port();
                ctx
            }
            Err(e) => {
                tracing::error!("Failed to initialize base NFSv3 RPCContext: {e}");
                return;
            }
        };
        base_ctx.local_port = self.local_addr.port();

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        break;
                    };
                    if self.require_resvport && !peer_allowed_resvport(peer) {
                        tracing::warn!(
                            peer = %peer,
                            "Rejected non-resvport loopback NFSv3 connection (peer port >= 1024)"
                        );
                        drop(stream);
                        continue;
                    }
                    let mut ctx = base_ctx.clone();
                    ctx.client_addr = peer.to_string();
                    tokio::spawn(async move {
                        let _ = stream.set_nodelay(true);
                        let _ = process_socket(stream, ctx).await;
                    });
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub async fn mount_macos_vault(
    vault: &VaultMeta,
    core: Arc<VaultFsCore>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    let _ = unmount_nfs_force(&vault.mount_path);
    if !vault.mount_path.exists() {
        std::fs::create_dir_all(&vault.mount_path)?;
    }

    let adapter = Arc::new(VaultNfsAdapter::new(vault.clone(), core));
    let server = LoopbackResvportNfsServer::bind(adapter).await?;
    let port = server.port();
    let handle = tokio::spawn(async move {
        server.serve_until(shutdown).await;
    });

    let opts = format!(
        "intr,nolocks,vers=3,tcp,actimeo=0,acregmin=0,acregmax=0,acdirmin=0,acdirmax=0,resvport,port={port},mountport={port}"
    );
    let out = std::process::Command::new("/sbin/mount_nfs")
        .args(["-o", &opts, "127.0.0.1:/"])
        .arg(&vault.mount_path)
        .output()
        .context("invoke /sbin/mount_nfs for Glasstap File Vault")?;
    if !out.status.success() {
        handle.abort();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!(
            "mount_nfs failed for vault '{}' ({}): {}",
            vault.id,
            vault.mount_path.display(),
            stderr
        );
    }
    Ok(handle)
}

#[cfg(target_os = "macos")]
pub fn unmount_nfs_force(mount_path: &Path) -> Result<bool> {
    let out = std::process::Command::new("/sbin/umount")
        .args(["-f"])
        .arg(mount_path)
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(true),
        _ => Ok(false),
    }
}
