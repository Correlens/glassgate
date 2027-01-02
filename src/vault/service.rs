use crate::config::{AppConfig, AppPaths};
#[cfg(unix)]
use crate::host::manifest::AlterationKind;
use crate::host::manifest::SystemManifest;
use anyhow::{Context, Result};
#[cfg(unix)]
use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn system_binary_path(slug: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        PathBuf::from(pf).join("Glasstap").join(format!("{slug}.exe"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!("/usr/local/bin/{slug}"))
    }
}

pub fn system_alias_path(cli_alias: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        PathBuf::from(pf).join("Glasstap").join(format!("{cli_alias}.exe"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!("/usr/local/bin/{cli_alias}"))
    }
}

/// Atomically creates or updates `alias_path -> target` on Unix without following or clobbering
/// an independent non-symlink file. Returns `Ok(true)` if the symlink was created/updated.
pub fn ensure_alias_symlink_safe(target: &Path, alias_path: &Path) -> Result<bool> {
    if target == alias_path {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(alias_path) {
            if !meta.file_type().is_symlink() {
                return Ok(false);
            }
            if fs::read_link(alias_path).ok().as_deref() == Some(target) {
                return Ok(true);
            }
        }
        if let Some(parent) = alias_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = alias_path.with_extension(format!("alias-tmp-{}", uuid::Uuid::new_v4().simple()));
        std::os::unix::fs::symlink(target, &tmp)
            .with_context(|| format!("create temp alias symlink {} -> {}", tmp.display(), target.display()))?;
        if let Err(e) = fs::rename(&tmp, alias_path) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| {
                format!("atomically install alias symlink {} -> {}", alias_path.display(), target.display())
            });
        }
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, alias_path);
        Ok(false)
    }
}

/// Removes `alias_path` on Unix only if it is a symlink pointing directly to `target`.
/// Never deletes regular files or symlinks pointing elsewhere.
#[cfg_attr(windows, allow(dead_code))]
pub fn remove_alias_symlink_if_pointing_to(target: &Path, alias_path: &Path) -> Result<bool> {
    if target == alias_path {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(alias_path)
            && meta.file_type().is_symlink()
            && fs::read_link(alias_path).ok().as_deref() == Some(target)
        {
            fs::remove_file(alias_path).with_context(|| {
                format!("remove alias symlink {}", alias_path.display())
            })?;
            return Ok(true);
        }
        Ok(false)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, alias_path);
        Ok(false)
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn vault_systemd_unit_path(slug: &str) -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{slug}-vault.service"))
}

// Used on macOS LaunchDaemon installation path (openspec/specs/file-vault/spec.md)
#[allow(dead_code)]
pub fn vault_launchd_plist_path(slug: &str) -> PathBuf {
    PathBuf::from(format!("/Library/LaunchDaemons/io.{slug}.vault.plist"))
}

/// Installs the current binary into `/usr/local/bin/<slug>` as `0755 root:root` so
/// `PrivilegedOp::Vault*` never elevates a user-writable `$HOME` binary.
// Kept as a single-arg wrapper alongside ensure_root_system_binary_with_alias (fix-vault-newbie-journey-and-picker)
#[allow(dead_code)]
pub fn ensure_root_system_binary(slug: &str) -> Result<PathBuf> {
    ensure_root_system_binary_with_alias(slug, slug).map(|(p, _)| p)
}

/// Installs `/usr/local/bin/<slug>` (`0755 root:root`) and, when `cli_alias != slug` on Unix,
/// atomically links `/usr/local/bin/<cli_alias> -> /usr/local/bin/<slug>` so `sudo <cli_alias>` works.
pub fn ensure_root_system_binary_with_alias(slug: &str, cli_alias: &str) -> Result<(PathBuf, Option<PathBuf>)> {
    let dst = system_binary_path(slug);
    let src = std::env::current_exe()
        .context("resolve current executable")?
        .canonicalize()
        .context("canonicalize current executable")?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if src != dst {
        let tmp = dst.with_extension(format!("install-tmp-{}", uuid::Uuid::new_v4().simple()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut src_f = fs::File::open(&src)
                .with_context(|| format!("open {}", src.display()))?;
            let mut dst_f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)
                .with_context(|| format!("create {}", tmp.display()))?;
            if let Err(e) = std::io::copy(&mut src_f, &mut dst_f) {
                drop(dst_f);
                let _ = fs::remove_file(&tmp);
                return Err(e).with_context(|| format!("copy {} -> {}", src.display(), tmp.display()));
            }
            dst_f.set_permissions(fs::Permissions::from_mode(0o755))?;
            let _ = crate::config::fchown_no_follow(&dst_f, 0, 0);
            drop(dst_f);
        }
        #[cfg(not(unix))]
        {
            fs::copy(&src, &tmp)
                .with_context(|| format!("copy {} -> {}", src.display(), tmp.display()))?;
        }
        #[cfg(windows)]
        if dst.exists() {
            let _ = fs::remove_file(&dst);
        }
        if let Err(e) = fs::rename(&tmp, &dst) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("atomically install {}", dst.display()));
        }
    } else {
        #[cfg(unix)]
        if !crate::config::chmod_no_follow(&dst, 0o755, false) {
            anyhow::bail!("refusing to chmod symlink or non-file {}", dst.display());
        }
    }
    let alias_dst = system_alias_path(cli_alias);
    let alias_linked = if cli_alias != slug && ensure_alias_symlink_safe(&dst, &alias_dst)? {
        Some(alias_dst)
    } else {
        None
    };
    Ok((dst, alias_linked))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn render_vault_systemd_unit(cfg: &AppConfig, bin_path: &Path, observe_gid: Option<u32>) -> String {
    let gid_flag = observe_gid
        .map(|g| format!(" --observe-gid {g}"))
        .unwrap_or_default();
    format!(
        r#"[Unit]
Description={app_name} File Vault Daemon (isolated human-approval plane)
After=local-fs.target network.target

[Service]
Type=simple
ExecStart={bin} --no-banner _vault-daemon --ui-bind {bind} --ui-port {port}{gid_flag}
Restart=on-failure
RestartSec=2
KillMode=process
TimeoutStopSec=15
UMask=0077

[Install]
WantedBy=multi-user.target
"#,
        app_name = cfg.brand.app_name,
        bin = bin_path.display(),
        bind = cfg.vault_ui_bind,
        port = cfg.vault_ui_port,
        gid_flag = gid_flag,
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg_attr(windows, allow(dead_code))]
fn run_service_cmd(cmd: &mut Command, desc: &str) -> Result<()> {
    let out = cmd.output().with_context(|| format!("spawn {desc}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        anyhow::bail!("{desc} failed ({}): {detail}", out.status);
    }
    Ok(())
}

// Used on macOS LaunchDaemon installation path (openspec/specs/file-vault/spec.md)
#[allow(dead_code)]
pub fn render_vault_launchd_plist(cfg: &AppConfig, bin_path: &Path, observe_gid: Option<u32>) -> String {
    let label = format!("io.{}.vault", cfg.brand.slug);
    let mut args = vec![
        bin_path.display().to_string(),
        "--no-banner".to_string(),
        "_vault-daemon".to_string(),
        "--ui-bind".to_string(),
        cfg.vault_ui_bind.clone(),
        "--ui-port".to_string(),
        cfg.vault_ui_port.to_string(),
    ];
    if let Some(g) = observe_gid {
        args.push("--observe-gid".to_string());
        args.push(g.to_string());
    }
    let args_xml = args
        .iter()
        .map(|a| format!("        <string>{}</string>", xml_escape(a)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/{slug}-vault.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/{slug}-vault.err.log</string>
</dict>
</plist>
"#,
        label = xml_escape(&label),
        args_xml = args_xml,
        slug = xml_escape(&cfg.brand.slug),
    )
}

pub fn install_vault_service(
    cfg: &AppConfig,
    paths: &AppPaths,
    observe_gid: Option<u32>,
) -> Result<String> {
    #[cfg_attr(windows, allow(unused_variables))]
    let (bin, alias_bin) =
        ensure_root_system_binary_with_alias(&cfg.brand.slug, &cfg.brand.cli_alias)?;
    let alias_note = alias_bin
        .as_ref()
        .map(|p| format!(" (alias {})", p.display()))
        .unwrap_or_default();
    #[cfg_attr(windows, allow(unused_mut))]
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);

    #[cfg(target_os = "linux")]
    {
        let unit_path = vault_systemd_unit_path(&cfg.brand.slug);
        let unit_name = format!("{}-vault.service", cfg.brand.slug);
        let content = render_vault_systemd_unit(cfg, &bin, observe_gid);
        crate::vault::atomic_write_root_file(&unit_path, content.as_bytes(), 0o644)
            .with_context(|| format!("write {}", unit_path.display()))?;

        if let Err(e) = run_service_cmd(
            Command::new("systemctl").arg("daemon-reload"),
            "systemctl daemon-reload",
        ) {
            let _ = fs::remove_file(&unit_path);
            return Err(e);
        }
        if let Err(e) = run_service_cmd(
            Command::new("systemctl").args(["enable", &unit_name]),
            &format!("systemctl enable {unit_name}"),
        ) {
            let _ = fs::remove_file(&unit_path);
            let _ = Command::new("systemctl").arg("daemon-reload").output();
            return Err(e);
        }
        if let Err(e) = run_service_cmd(
            Command::new("systemctl").args(["restart", &unit_name]),
            &format!("systemctl restart {unit_name}"),
        ) {
            let _ = fs::remove_file(&unit_path);
            let _ = Command::new("systemctl").arg("daemon-reload").output();
            return Err(e);
        }

        let mut meta = HashMap::new();
        meta.insert("unit".to_string(), unit_name.clone());
        meta.insert("scope".to_string(), "system".to_string());
        manifest.upsert(
            format!("vault_systemd:{unit_name}"),
            AlterationKind::VaultSystemdUnit,
            unit_path.to_string_lossy().to_string(),
            true,
            meta,
        );
        record_vault_system_binaries(&mut manifest, &bin, alias_bin.as_deref());
        manifest.save(&paths.manifest_file)?;
        Ok(format!(
            "Installed root binary {}{} and systemd service {}",
            bin.display(),
            alias_note,
            unit_path.display()
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let label = format!("io.{}.vault", cfg.brand.slug);
        let plist_path = vault_launchd_plist_path(&cfg.brand.slug);
        let content = render_vault_launchd_plist(cfg, &bin, observe_gid);
        crate::vault::atomic_write_root_file(&plist_path, content.as_bytes(), 0o644)
            .with_context(|| format!("write {}", plist_path.display()),)
            ?;

        // Ensure idempotent reinstall if already loaded.
        let _ = Command::new("launchctl")
            .args(["bootout", &format!("system/{label}")])
            .output();
        if let Err(boot_err) = run_service_cmd(
            Command::new("launchctl").args(["bootstrap", "system"]).arg(&plist_path),
            &format!("launchctl bootstrap system {}", plist_path.display()),
        ) {
            // Fall back to legacy load -w only if bootstrap fails on older launchd.
            if let Err(load_err) = run_service_cmd(
                Command::new("launchctl").args(["load", "-w"]).arg(&plist_path),
                &format!("launchctl load -w {}", plist_path.display()),
            ) {
                let _ = fs::remove_file(&plist_path);
                anyhow::bail!("{boot_err}; fallback {load_err}");
            }
        }
        let _ = Command::new("launchctl")
            .args(["enable", &format!("system/{label}")])
            .output();

        let mut meta = HashMap::new();
        meta.insert("label".to_string(), label);
        manifest.upsert(
            format!("vault_launchd:{}", cfg.brand.slug),
            AlterationKind::VaultLaunchdPlist,
            plist_path.to_string_lossy().to_string(),
            true,
            meta,
        );
        record_vault_system_binaries(&mut manifest, &bin, alias_bin.as_deref());
        manifest.save(&paths.manifest_file)?;
        Ok(format!(
            "Installed root binary {}{} and LaunchDaemon {}",
            bin.display(),
            alias_note,
            plist_path.display()
        ))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (observe_gid, manifest, alias_note);
        anyhow::bail!("vault service installation is supported on Linux and macOS only")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn record_vault_system_binaries(
    manifest: &mut SystemManifest,
    bin: &Path,
    alias_bin: Option<&Path>,
) {
    let bin_str = bin.to_string_lossy().to_string();
    let has_direct_bin = manifest
        .entries
        .iter()
        .any(|e| e.kind == AlterationKind::Binary && e.target == bin_str && e.id == format!("binary:{bin_str}"));
    if !has_direct_bin {
        let mut bm = HashMap::new();
        bm.insert("source".to_string(), "vault_service".to_string());
        manifest.upsert(
            format!("vault_binary:{bin_str}"),
            AlterationKind::Binary,
            bin_str.clone(),
            true,
            bm,
        );
    }
    if let Some(alias) = alias_bin {
        let alias_str = alias.to_string_lossy().to_string();
        let has_direct_alias = manifest
            .entries
            .iter()
            .any(|e| e.kind == AlterationKind::Symlink && e.target == alias_str && e.id == format!("symlink:{alias_str}"));
        if !has_direct_alias {
            let mut am = HashMap::new();
            am.insert("source".to_string(), "vault_service".to_string());
            am.insert("target".to_string(), bin_str);
            manifest.upsert(
                format!("vault_alias:{alias_str}"),
                AlterationKind::Symlink,
                alias_str,
                true,
                am,
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn cleanup_vault_service_alias(manifest: &mut SystemManifest, cfg: &AppConfig) {
    let bin = system_binary_path(&cfg.brand.slug);
    let alias = system_alias_path(&cfg.brand.cli_alias);
    let alias_str = alias.to_string_lossy().to_string();
    let owned_by_install_system = manifest
        .entries
        .iter()
        .any(|e| e.kind == AlterationKind::Symlink && e.id == format!("symlink:{alias_str}"));
    if !owned_by_install_system {
        let _ = remove_alias_symlink_if_pointing_to(&bin, &alias);
    }
    manifest.remove_by_id(&format!("vault_alias:{alias_str}"));
}

pub fn uninstall_vault_service(cfg: &AppConfig, paths: &AppPaths) -> Result<String> {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);

    #[cfg(target_os = "linux")]
    {
        let unit_name = format!("{}-vault.service", cfg.brand.slug);
        let unit_path = vault_systemd_unit_path(&cfg.brand.slug);
        let _ = Command::new("systemctl")
            .args(["disable", "--now", &unit_name])
            .output();
        if unit_path.exists() {
            fs::remove_file(&unit_path)?;
        }
        let _ = Command::new("systemctl").arg("daemon-reload").output();
        manifest.remove_by_id(&format!("vault_systemd:{unit_name}"));
        cleanup_vault_service_alias(&mut manifest, cfg);
        manifest.save(&paths.manifest_file)?;
        Ok(format!("Removed systemd service {}", unit_path.display()))
    }

    #[cfg(target_os = "macos")]
    {
        let label = format!("io.{}.vault", cfg.brand.slug);
        let plist_path = vault_launchd_plist_path(&cfg.brand.slug);
        let bootout_ok = Command::new("launchctl")
            .args(["bootout", &format!("system/{label}")])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !bootout_ok && plist_path.exists() {
            let _ = Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&plist_path)
                .output();
        }
        if plist_path.exists() {
            fs::remove_file(&plist_path)?;
        }
        manifest.remove_by_id(&format!("vault_launchd:{}", cfg.brand.slug));
        cleanup_vault_service_alias(&mut manifest, cfg);
        manifest.save(&paths.manifest_file)?;
        Ok(format!("Removed LaunchDaemon {}", plist_path.display()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = manifest;
        anyhow::bail!("vault service removal is supported on Linux and macOS only")
    }
}

#[derive(Debug, Clone)]
pub struct VaultServiceStatus {
    pub installed: bool,
    #[allow(dead_code)]
    pub active: bool,
    pub unit_name: String,
    #[allow(dead_code)]
    pub unit_path: Option<String>,
    pub summary: String,
}

pub fn probe_vault_service_status(slug: &str) -> VaultServiceStatus {
    #[cfg(target_os = "linux")]
    {
        let unit_name = format!("{slug}-vault.service");
        let unit_path = vault_systemd_unit_path(slug);
        if !unit_path.exists() {
            return VaultServiceStatus {
                installed: false,
                active: false,
                unit_name,
                unit_path: None,
                summary: "not installed".to_string(),
            };
        }
        let active = Command::new("systemctl")
            .args(["is-active", &unit_name])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let state = if active { "active" } else { "inactive" };
        VaultServiceStatus {
            installed: true,
            active,
            unit_name: unit_name.clone(),
            unit_path: Some(unit_path.display().to_string()),
            summary: format!("system ({unit_name}): {state}"),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let label = format!("io.{slug}.vault");
        let plist_path = vault_launchd_plist_path(slug);
        if !plist_path.exists() {
            return VaultServiceStatus {
                installed: false,
                active: false,
                unit_name: label,
                unit_path: None,
                summary: "not installed".to_string(),
            };
        }
        let active = Command::new("launchctl")
            .args(["list", &label])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let state = if active { "loaded" } else { "inactive" };
        VaultServiceStatus {
            installed: true,
            active,
            unit_name: label.clone(),
            unit_path: Some(plist_path.display().to_string()),
            summary: format!("LaunchDaemon ({label}): {state}"),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = slug;
        VaultServiceStatus {
            installed: false,
            active: false,
            unit_name: String::new(),
            unit_path: None,
            summary: "not supported on this OS (run interactively or elevated)".to_string(),
        }
    }
}
