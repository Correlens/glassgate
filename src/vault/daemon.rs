use crate::vault::auth::{VaultAuthManager, VaultControlContext};
#[cfg(unix)]
use crate::vault::auth::{
    bind_admin_socket, bind_observe_socket, serve_admin_socket, serve_observe_socket,
};
use crate::vault::fs_core::VaultFsCore;
use crate::vault::proc_tree::ExeHashCache;
use crate::vault::store::VaultStore;
use crate::vault::web::build_vault_router;
use crate::vault::{
    VaultMeta, VaultPaths, detach_mount_best_effort, load_all_vaults,
};
use anyhow::{Context, Result};
use dashmap::DashMap;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct VaultDaemonConfig {
    pub paths: VaultPaths,
    pub ui_bind: String,
    pub ui_port: u16,
    pub request_timeout_secs: u64,
    pub observe_gid: Option<u32>,
    pub confirm_pin: Option<String>,
    pub expected_admin_uid: u32,
}

struct MountedVaultGuard {
    mount_path: PathBuf,
    #[cfg(target_os = "linux")]
    fuse_handle: Option<fuse3::raw::MountHandle>,
    #[cfg(target_os = "macos")]
    nfs_task: Option<tokio::task::JoinHandle<()>>,
    #[cfg(windows)]
    cfapi_mount: Option<crate::vault::windows_cfapi::WindowsCfapiMount>,
}

impl MountedVaultGuard {
    async fn unmount(mut self) {
        #[cfg(target_os = "linux")]
        {
            if let Some(h) = self.fuse_handle.take() {
                let _ = h.unmount().await;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(t) = self.nfs_task.take() {
                t.abort();
            }
        }
        #[cfg(windows)]
        {
            if let Some(m) = self.cfapi_mount.take() {
                m.disconnect();
            }
            return;
        }
        #[cfg(not(windows))]
        detach_mount_best_effort(&self.mount_path);
    }
}

impl Drop for MountedVaultGuard {
    fn drop(&mut self) {
        // Fail-closed guarantee: detach mountpoint while preserving locked backing store untouched.
        #[cfg(not(windows))]
        detach_mount_best_effort(&self.mount_path);
        #[cfg(windows)]
        if let Some(m) = self.cfapi_mount.take() {
            m.disconnect();
        }
    }
}

pub async fn run_vault_daemon(cfg: VaultDaemonConfig) -> Result<()> {
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        if cfg.expected_admin_uid == 0 && euid != 0 {
            anyhow::bail!(
                "_vault-daemon must run as root (euid=0, got euid={euid}) to isolate 0700 backing stores and mount VFS"
            );
        }
    }
    #[cfg(windows)]
    {
        if cfg.expected_admin_uid == 0 && !crate::vault::win_ipc::is_elevated_admin() {
            anyhow::bail!(
                "_vault-daemon must run elevated (Administrator / NT AUTHORITY\\SYSTEM) on Windows"
            );
        }
    }

    cfg.paths.ensure_dirs()?;

    let store = Arc::new(VaultStore::open(
        &cfg.paths,
        Duration::from_secs(cfg.request_timeout_secs.max(5)),
    )?);
    let auth = Arc::new(VaultAuthManager::new());
    auth.load_pin_file(&cfg.paths.pin_file())
        .with_context(|| format!("load Vault confirmation PIN file {} fail-closed", cfg.paths.pin_file().display()))?;
    if let Some(ref pin) = cfg.confirm_pin {
        auth.set_pin(pin, Some(&cfg.paths.pin_file()))?;
    }

    let hash_cache = Arc::new(ExeHashCache::new());
    let core_vaults: Arc<DashMap<String, VaultMeta>> = Arc::new(DashMap::new());
    let ctrl_vaults: Arc<DashMap<String, (VaultMeta, bool)>> = Arc::new(DashMap::new());
    let core = Arc::new(
        VaultFsCore::new(Arc::clone(&core_vaults), Arc::clone(&store), hash_cache)
            .with_paths(cfg.paths.clone()),
    );

    // Bind strictly loopback for Plane 2 (:8091 default, with fallback only on loopback).
    let bind_ip = if cfg.ui_bind.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        cfg.ui_bind.clone()
    };
    let listener = bind_loopback_vault_listener(&bind_ip, cfg.ui_port).await?;
    let actual_addr = listener.local_addr()?;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel::<()>(16);
    let (unmount_tx, mut unmount_rx) =
        tokio::sync::mpsc::channel::<(String, tokio::sync::oneshot::Sender<Result<String, String>>)>(16);

    let backend_name = if cfg!(target_os = "linux") {
        "linux-fuse3"
    } else if cfg!(target_os = "macos") {
        "macos-nfsv3-resvport"
    } else if cfg!(windows) {
        "windows-cldapi"
    } else {
        "unsupported"
    };

    let ctrl = Arc::new(VaultControlContext {
        store: Arc::clone(&store),
        auth: Arc::clone(&auth),
        vaults: Arc::clone(&ctrl_vaults),
        ui_bind: actual_addr.ip().to_string(),
        ui_port: actual_addr.port(),
        backend: backend_name.to_string(),
        shutdown_tx: shutdown_tx.clone(),
        reload_tx: reload_tx.clone(),
        unmount_tx: unmount_tx.clone(),
    });

    // Write PID file
    let pid_str = format!("{}\n", std::process::id());
    let _ = fs::write(cfg.paths.pid_file(), pid_str);

    // Bind IPC servers before mounting so CLI / observe plane can connect immediately.
    #[cfg(unix)]
    let (admin_task, observe_task) = {
        let admin_listener = bind_admin_socket(&cfg.paths.admin_sock())?;
        let observe_listener = bind_observe_socket(&cfg.paths.observe_sock(), cfg.observe_gid)?;
        (
            tokio::spawn(serve_admin_socket(
                admin_listener,
                Arc::clone(&ctrl),
                cfg.expected_admin_uid,
            )),
            tokio::spawn(serve_observe_socket(observe_listener, Arc::clone(&ctrl))),
        )
    };
    #[cfg(windows)]
    let (admin_task, observe_task) = (
        tokio::spawn(crate::vault::win_ipc::serve_admin_named_pipe(Arc::clone(&ctrl))),
        tokio::spawn(crate::vault::win_ipc::serve_observe_named_pipe(Arc::clone(&ctrl))),
    );

    let router = build_vault_router(Arc::clone(&ctrl));
    let mut web_shutdown = shutdown_tx.subscribe();
    let web_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                while !*web_shutdown.borrow() {
                    if web_shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let notify_task = spawn_pending_notifier(Arc::clone(&store), Arc::clone(&ctrl));

    let mut mounted: HashMap<String, MountedVaultGuard> = HashMap::new();
    reconcile_mounts(
        &cfg.paths,
        &core_vaults,
        &ctrl_vaults,
        &core,
        &mut mounted,
        &shutdown_tx,
    )
    .await;

    tracing::info!(
        "Glasstap File Vault daemon started (backend={}, ui=http://{}:{}, vaults={})",
        backend_name,
        actual_addr.ip(),
        actual_addr.port(),
        mounted.len()
    );

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("Vault daemon received SIGINT; shutting down fail-closed...");
                let _ = shutdown_tx.send(true);
                break;
            }
            _ = async {
                #[cfg(unix)]
                {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::info!("Vault daemon received SIGTERM; shutting down fail-closed...");
                let _ = shutdown_tx.send(true);
                break;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Vault daemon received shutdown command; tearing down...");
                    break;
                }
            }
            Some(()) = reload_rx.recv() => {
                reconcile_mounts(
                    &cfg.paths,
                    &core_vaults,
                    &ctrl_vaults,
                    &core,
                    &mut mounted,
                    &shutdown_tx,
                ).await;
            }
            Some((target, reply)) = unmount_rx.recv() => {
                let res = detach_single_vault(
                    &target,
                    &core_vaults,
                    &ctrl_vaults,
                    &mut mounted,
                ).await;
                let _ = reply.send(res);
            }
        }
    }

    // Fail-closed teardown: deny all pending requests, unmount all active mounts, preserve 0700 backing.
    store.deny_all_pending();
    for (_id, guard) in mounted.drain() {
        guard.unmount().await;
    }
    admin_task.abort();
    observe_task.abort();
    notify_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), web_task).await;

    let _ = fs::remove_file(cfg.paths.admin_sock());
    let _ = fs::remove_file(cfg.paths.observe_sock());
    let _ = fs::remove_file(cfg.paths.pid_file());
    Ok(())
}

fn spawn_pending_notifier(
    store: Arc<VaultStore>,
    ctrl: Arc<VaultControlContext>,
) -> tokio::task::JoinHandle<()> {
    let mut rx = store.subscribe();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(crate::vault::store::VaultEvent::PendingAdded { request }) => {
                    let (owner_uid, owner_gid) = ctrl
                        .vaults
                        .get(&request.vault_id)
                        .map(|entry| (entry.0.owner_uid, entry.0.owner_gid))
                        .unwrap_or((0, 0));
                    let ui_port = ctrl.ui_port;
                    let _ = tokio::task::spawn_blocking(move || {
                        send_vault_pending_notification(&request, owner_uid, owner_gid, ui_port);
                    })
                    .await;
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

fn send_vault_pending_notification(
    req: &crate::vault::store::PendingVaultRequest,
    owner_uid: u32,
    owner_gid: u32,
    ui_port: u16,
) {
    let caller = req
        .caller
        .exe_path
        .as_deref()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&req.caller_chain);
    let title = "Glasstap File Vault — Approval Required";
    let body = format!(
        "{caller} (pid {}) wants to {} {}/{}\nOpen Approval Console (:{ui_port}) or run: gtap vault watch",
        req.caller.pid,
        req.op.to_string().to_uppercase(),
        req.vault_name,
        req.rel_path,
    );

    #[cfg(target_os = "linux")]
    {
        let notify_bin = ["/usr/bin/notify-send", "/bin/notify-send"]
            .iter()
            .find(|p| std::path::Path::new(p).is_file())
            .copied();
        let Some(bin) = notify_bin else {
            return;
        };
        let mut cmd = std::process::Command::new(bin);
        cmd.args([
            "--urgency=critical",
            "--expire-time=20000",
            "--app-name=Glasstap File Vault",
            title,
            &body,
        ]);
        if owner_uid > 0 {
            let runtime_dir = format!("/run/user/{owner_uid}");
            let bus_sock = format!("{runtime_dir}/bus");
            if std::path::Path::new(&bus_sock).exists() {
                cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
                cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus_sock}"));
            }
            if std::path::Path::new("/tmp/.X11-unix/X0").exists() {
                cmd.env("DISPLAY", ":0");
            }
            if unsafe { libc::geteuid() } == 0 {
                use std::os::unix::process::CommandExt;
                cmd.uid(owner_uid);
                if owner_gid > 0 {
                    cmd.gid(owner_gid);
                }
            }
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let _ = cmd.status();
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (owner_uid, owner_gid);
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display notification \"{}\" with title \"{}\" sound name \"Basso\"",
            esc(&body.replace('\n', " — ")),
            esc(title)
        );
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    #[cfg(windows)]
    {
        let _ = (owner_uid, owner_gid);
        let esc = |s: &str| s.replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Shield; $n.Visible = $true; $n.ShowBalloonTip(15000, '{}', '{}', [System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Milliseconds 500; $n.Dispose()",
            esc(title),
            esc(&body.replace('\n', " - "))
        );
        let _ = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

async fn bind_loopback_vault_listener(bind_ip: &str, preferred_port: u16) -> Result<TcpListener> {
    let ip: std::net::IpAddr = bind_ip
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !ip.is_loopback() {
        anyhow::bail!("Vault Approval Console must bind strictly to a loopback address (got {ip})");
    }
    let start = if preferred_port == 0 {
        8091
    } else {
        preferred_port
    };
    for offset in 0u16..=50 {
        let port = start.saturating_add(offset);
        let addr = SocketAddr::new(ip, port);
        if let Ok(l) = TcpListener::bind(addr).await {
            return Ok(l);
        }
    }
    let fallback = SocketAddr::new(ip, 0);
    TcpListener::bind(fallback)
        .await
        .with_context(|| format!("bind vault UI listener on {ip}"))
}

async fn reconcile_mounts(
    paths: &VaultPaths,
    core_vaults: &Arc<DashMap<String, VaultMeta>>,
    ctrl_vaults: &Arc<DashMap<String, (VaultMeta, bool)>>,
    core: &Arc<VaultFsCore>,
    mounted: &mut HashMap<String, MountedVaultGuard>,
    shutdown_tx: &tokio::sync::watch::Sender<bool>,
) {
    let Ok(disk_vaults) = load_all_vaults(paths) else {
        return;
    };
    let disk_ids: std::collections::HashSet<String> =
        disk_vaults.iter().map(|v| v.id.clone()).collect();

    // Unmount vaults removed from disk (e.g. unprotected).
    let stale_ids: Vec<String> = mounted
        .keys()
        .filter(|id| !disk_ids.contains(*id))
        .cloned()
        .collect();
    for id in stale_ids {
        if let Some(guard) = mounted.remove(&id) {
            guard.unmount().await;
        }
        core_vaults.remove(&id);
        ctrl_vaults.remove(&id);
    }

    // Mount newly added vaults.
    for v in disk_vaults {
        core_vaults.insert(v.id.clone(), v.clone());
        if mounted.contains_key(&v.id) {
            ctrl_vaults.insert(v.id.clone(), (v, true));
            continue;
        }
        let mount_result = mount_single_vault(&v, Arc::clone(core), shutdown_tx.subscribe()).await;
        match mount_result {
            Ok(guard) => {
                tracing::info!(
                    vault_id = %v.id,
                    mount = %v.mount_path.display(),
                    mode = %v.mode,
                    "Mounted protected vault"
                );
                mounted.insert(v.id.clone(), guard);
                ctrl_vaults.insert(v.id.clone(), (v, true));
            }
            Err(e) => {
                tracing::error!(
                    vault_id = %v.id,
                    mount = %v.mount_path.display(),
                    "Failed to mount vault (keeping 0700 backing locked fail-closed): {e:#}"
                );
                ctrl_vaults.insert(v.id.clone(), (v, false));
            }
        }
    }
}

/// Preflight checks before spawning a background File Vault daemon.
/// Returns an error immediately if the caller lacks elevation or if the target binary
/// fails root-ownership validation (when `check_root_owned` is enabled on Unix).
// Preserved for unit tests alongside vault_start_preflight_with_hint (fix-vault-newbie-journey-and-picker)
#[cfg_attr(not(test), allow(dead_code))]
pub fn vault_start_preflight(
    is_elevated: bool,
    exe_path: &std::path::Path,
    check_root_owned: bool,
) -> Result<()> {
    let sys_ok = crate::host::privilege::resolve_vault_privileged_binary(crate::brand::DEFAULT_SLUG)
        .is_ok();
    vault_start_preflight_with_hint(
        is_elevated,
        exe_path,
        check_root_owned,
        sys_ok,
        crate::brand::DEFAULT_SLUG,
        crate::brand::DEFAULT_CLI_ALIAS,
    )
}

pub fn vault_start_preflight_with_hint(
    is_elevated: bool,
    exe_path: &std::path::Path,
    check_root_owned: bool,
    system_bin_ok: bool,
    slug: &str,
    cli_alias: &str,
) -> Result<()> {
    if !is_elevated {
        #[cfg(windows)]
        {
            let _ = (exe_path, check_root_owned, system_bin_ok, slug);
            anyhow::bail!(
                "File Vault daemon must run elevated (Administrator / NT AUTHORITY\\SYSTEM) on Windows; open an Administrator PowerShell and run `{cli_alias} vault start -d`"
            );
        }
        #[cfg(not(windows))]
        {
            if system_bin_ok {
                let alias_path = crate::vault::service::system_alias_path(cli_alias);
                let cmd_name = if alias_path.exists() {
                    cli_alias.to_string()
                } else {
                    crate::vault::service::system_binary_path(slug)
                        .display()
                        .to_string()
                };
                anyhow::bail!(
                    "File Vault daemon must run as root (euid=0) to isolate 0700 backing stores and mount VFS; re-run with `sudo {cmd_name} vault start -d`"
                );
            }
            anyhow::bail!(
                "File Vault daemon must run as root (euid=0) and requires a root-owned binary at /usr/local/bin/{slug} (user-space {} cannot be elevated as root). Install & start the persistent service first: `sudo {} vault service install`",
                exe_path.display(),
                exe_path.display()
            );
        }
    }
    if check_root_owned
        && let Err(e) = crate::host::privilege::verify_root_owned_binary(exe_path)
    {
        if system_bin_ok {
            let alias_path = crate::vault::service::system_alias_path(cli_alias);
            let cmd_name = if alias_path.exists() {
                cli_alias.to_string()
            } else {
                crate::vault::service::system_binary_path(slug)
                    .display()
                    .to_string()
            };
            anyhow::bail!(
                "{e}. Use the root-owned system binary instead: `sudo {cmd_name} vault start -d`"
            );
        }
        anyhow::bail!(
            "{e}. Install a root-owned File Vault binary & service via: `sudo {} vault service install`",
            exe_path.display()
        );
    }
    Ok(())
}

pub(crate) fn target_matches_vault(target: &str, meta: &VaultMeta) -> bool {
    let target_trim = target.trim();
    let single_file_mount_path = match &meta.target_kind {
        crate::vault::VaultTargetKind::SingleFile { file_name } => Some(meta.mount_path.join(file_name)),
        crate::vault::VaultTargetKind::Directory => None,
    };
    if meta.id == target_trim
        || meta.name == target_trim
        || meta.mount_path == std::path::Path::new(target_trim)
        || meta.logical_target_path() == std::path::Path::new(target_trim)
        || single_file_mount_path
            .as_deref()
            .is_some_and(|p| p == std::path::Path::new(target_trim))
    {
        return true;
    }
    let tn = crate::vault::volume::normalize_windows_path(target_trim);
    let mn = crate::vault::volume::normalize_windows_path(&meta.mount_path.to_string_lossy());
    let ln = crate::vault::volume::normalize_windows_path(&meta.logical_target_path().to_string_lossy());
    let sn = single_file_mount_path
        .as_ref()
        .map(|p| crate::vault::volume::normalize_windows_path(&p.to_string_lossy()))
        .unwrap_or_default();
    !tn.is_empty() && (tn == mn || tn == ln || (!sn.is_empty() && tn == sn))
}

async fn detach_single_vault(
    target: &str,
    core_vaults: &Arc<DashMap<String, VaultMeta>>,
    ctrl_vaults: &Arc<DashMap<String, (VaultMeta, bool)>>,
    mounted: &mut HashMap<String, MountedVaultGuard>,
) -> Result<String, String> {
    let found: Option<(String, PathBuf)> = ctrl_vaults
        .iter()
        .find(|entry| target_matches_vault(target, &entry.value().0))
        .map(|entry| (entry.key().clone(), entry.value().0.mount_path.clone()))
        .or_else(|| {
            core_vaults
                .iter()
                .find(|entry| target_matches_vault(target, entry.value()))
                .map(|entry| (entry.key().clone(), entry.value().mount_path.clone()))
        });
    let Some((id, mount_path)) = found else {
        return Err(format!("vault '{target}' is not currently loaded in daemon"));
    };
    if let Some(guard) = mounted.remove(&id) {
        guard.unmount().await;
    }
    #[cfg(windows)]
    {
        if let Err(e) = crate::vault::windows_cfapi::unregister_sync_root_strict(&mount_path) {
            ctrl_vaults.remove(&id);
            core_vaults.remove(&id);
            return Err(format!("failed to unregister Cloud Filter sync root: {e:#}"));
        }
    }
    let _ = &mount_path;
    core_vaults.remove(&id);
    ctrl_vaults.remove(&id);
    tracing::info!(vault_id = %id, mount = %mount_path.display(), "Detached vault mount for unprotect");
    Ok(id)
}

async fn mount_single_vault(
    vault: &VaultMeta,
    core: Arc<VaultFsCore>,
    #[allow(unused_variables)] shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<MountedVaultGuard> {
    #[cfg(target_os = "linux")]
    {
        let fuse_handle = crate::vault::linux_fuse::mount_linux_vault(vault, core).await?;
        Ok(MountedVaultGuard {
            mount_path: vault.mount_path.clone(),
            fuse_handle: Some(fuse_handle),
        })
    }
    #[cfg(target_os = "macos")]
    {
        let nfs_task =
            crate::vault::macos_nfs::mount_macos_vault(vault, core, shutdown_rx).await?;
        Ok(MountedVaultGuard {
            mount_path: vault.mount_path.clone(),
            nfs_task: Some(nfs_task),
        })
    }
    #[cfg(windows)]
    {
        let cfapi_mount = crate::vault::windows_cfapi::mount_windows_vault(vault, core)?;
        Ok(MountedVaultGuard {
            mount_path: vault.mount_path.clone(),
            cfapi_mount: Some(cfapi_mount),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (vault, core);
        anyhow::bail!("File Vault mounting is supported on Linux, macOS, and Windows only")
    }
}
