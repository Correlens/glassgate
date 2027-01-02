use crate::config::{AppConfig, AppPaths, chown_to_effective_user, effective_user_home};
use crate::host::dns::revert_host_dns;
use crate::host::firewall::disable_transparent;
use crate::host::manifest::{AlterationKind, ManifestEntry, SystemManifest};
use crate::proxy::ca::{
    CaAuthority, certutil_install_hint, detect_certutil, detect_installed_browsers,
    install_ca_everywhere, provision_certutil_package, remove_ca_rc_block,
    uninstall_single_browser_ca_entry, uninstall_system_ca,
};
use anyhow::{Context, Result};
use clap::CommandFactory;
use clap_complete::{Shell, generate_to};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const ALIAS_START: &str = concat!("# >>> ", env!("BRAND_SLUG"), " >>>");
const ALIAS_END: &str = concat!("# <<< ", env!("BRAND_SLUG"), " <<<");

pub struct InstallOptions {
    pub system: bool,
    pub bin_dir: Option<PathBuf>,
    pub no_copy: bool,
    pub install_aliases: bool,
    pub install_systemd: bool,
    pub install_systemd_system: bool,
    pub install_launchd: bool,
    pub install_openrc: bool,
    pub install_runit: bool,
    pub install_cron: bool,
    pub autostart: bool,
    pub enable_service: bool,
    pub install_polkit: bool,
    pub trust_ca: bool,
    pub provision_tools: bool,
}

#[derive(Debug)]
pub struct RollbackReport {
    pub reverted: Vec<String>,
    pub pending_privileged: Vec<String>,
}

pub fn install_binary<C: CommandFactory>(
    cfg: &AppConfig,
    paths: &AppPaths,
    opts: InstallOptions,
) -> Result<Vec<String>> {
    let mut actions = Vec::new();
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let exe = std::env::current_exe().context("locate current executable")?;
    let home = effective_user_home();
    let bin_dir = if let Some(custom) = opts.bin_dir {
        custom
    } else if opts.system {
        PathBuf::from("/usr/local/bin")
    } else {
        home.join(".local/bin")
    };
    fs::create_dir_all(&bin_dir).with_context(|| format!("create {}", bin_dir.display()))?;

    let primary = bin_dir.join(&cfg.brand.slug);
    if opts.no_copy && primary.exists() {
        actions.push(format!("Kept existing binary: {}", primary.display()));
    } else if exe != primary {
        let tmp_primary = bin_dir.join(format!(
            ".{}.install-tmp.{}",
            cfg.brand.slug,
            uuid::Uuid::new_v4().simple()
        ));
        {
            let mut src_f = fs::File::open(&exe)
                .with_context(|| format!("open {}", exe.display()))?;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o755)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            let mut dst_f = opts
                .open(&tmp_primary)
                .with_context(|| format!("create {}", tmp_primary.display()))?;
            if let Err(e) = std::io::copy(&mut src_f, &mut dst_f) {
                drop(dst_f);
                let _ = fs::remove_file(&tmp_primary);
                return Err(e)
                    .with_context(|| format!("copy {} -> {}", exe.display(), tmp_primary.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = dst_f.set_permissions(fs::Permissions::from_mode(0o755));
            }
        }
        if let Err(e) = fs::rename(&tmp_primary, &primary) {
            let _ = fs::remove_file(&tmp_primary);
            return Err(e).with_context(|| {
                format!("atomic rename {} -> {}", tmp_primary.display(), primary.display())
            });
        }
        actions.push(format!("Installed binary: {}", primary.display()));
    } else {
        actions.push(format!("Binary already at {}", primary.display()));
    }
    manifest.upsert(
        format!("binary:{}", primary.display()),
        AlterationKind::Binary,
        primary.display().to_string(),
        opts.system,
        HashMap::new(),
    );

    let alias_path = bin_dir.join(&cfg.brand.cli_alias);
    if cfg.brand.cli_alias != cfg.brand.slug {
        let _ = fs::remove_file(&alias_path);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&primary, &alias_path)
            .with_context(|| format!("symlink {}", alias_path.display()))?;
        actions.push(format!(
            "Created CLI alias symlink: {} -> {}",
            alias_path.display(),
            primary.display()
        ));
        manifest.upsert(
            format!("symlink:{}", alias_path.display()),
            AlterationKind::Symlink,
            alias_path.display().to_string(),
            opts.system,
            HashMap::from([("points_to".into(), primary.display().to_string())]),
        );
    }

    // Generate Bash & Zsh shell completions and track each file in manifest.json
    let bash_dir = home.join(".local/share/bash-completion/completions");
    let zsh_dir = home.join(".local/share/zsh/site-functions");
    let _ = fs::create_dir_all(&bash_dir);
    let _ = fs::create_dir_all(&zsh_dir);
    chown_to_effective_user(&bash_dir);
    chown_to_effective_user(&zsh_dir);

    let mut cmd = C::command();
    if let Ok(p) = generate_to(Shell::Bash, &mut cmd, &cfg.brand.slug, &bash_dir) {
        chown_to_effective_user(&p);
        actions.push(format!("Installed Bash completion: {}", p.display()));
        manifest.upsert(
            format!("completion:{}", p.display()),
            AlterationKind::Completion,
            p.display().to_string(),
            false,
            HashMap::from([("shell".into(), "bash".into())]),
        );
    }
    if cfg.brand.cli_alias != cfg.brand.slug {
        let mut cmd2 = C::command();
        if let Ok(p) = generate_to(Shell::Bash, &mut cmd2, &cfg.brand.cli_alias, &bash_dir) {
            chown_to_effective_user(&p);
            actions.push(format!("Installed Bash alias completion: {}", p.display()));
            manifest.upsert(
                format!("completion:{}", p.display()),
                AlterationKind::Completion,
                p.display().to_string(),
                false,
                HashMap::from([("shell".into(), "bash".into())]),
            );
        }
    }
    let mut cmd_zsh = C::command();
    if let Ok(p) = generate_to(Shell::Zsh, &mut cmd_zsh, &cfg.brand.slug, &zsh_dir) {
        chown_to_effective_user(&p);
        actions.push(format!("Installed Zsh completion: {}", p.display()));
        manifest.upsert(
            format!("completion:{}", p.display()),
            AlterationKind::Completion,
            p.display().to_string(),
            false,
            HashMap::from([("shell".into(), "zsh".into())]),
        );
    }

    if cfg.brand.cli_alias != cfg.brand.slug {
        let mut cmd_zsh_alias = C::command();
        if let Ok(p) = generate_to(Shell::Zsh, &mut cmd_zsh_alias, &cfg.brand.cli_alias, &zsh_dir) {
            chown_to_effective_user(&p);
            actions.push(format!("Installed Zsh alias completion: {}", p.display()));
            manifest.upsert(
                format!("completion:{}", p.display()),
                AlterationKind::Completion,
                p.display().to_string(),
                false,
                HashMap::from([("shell".into(), "zsh".into())]),
            );
        }
    }

    if opts.install_aliases {
        let shell_env = std::env::var("SHELL").unwrap_or_default();
        let use_zsh_rc = cfg!(target_os = "macos") || shell_env.ends_with("/zsh");
        let aliases_file = if use_zsh_rc {
            home.join(".zshrc")
        } else {
            home.join(".bash_aliases")
        };
        let path_line = format!(
            "case \":$PATH:\" in *\":{0}\":*) ;; *) export PATH=\"{0}:$PATH\" ;; esac\n",
            bin_dir.display()
        );
        let block = format!(
            "{ALIAS_START}\n\
# {} shell helpers (managed by `{} install --aliases`)\n\
{path_line}\
alias {}-env='eval \"$({} env)\"'\n\
alias {}-off='eval \"$({} env --unset)\"'\n\
{}-run() {{ {} run -- \"$@\"; }}\n\
{ALIAS_END}\n",
            cfg.brand.app_name,
            cfg.brand.cli_alias,
            cfg.brand.cli_alias,
            cfg.brand.cli_alias,
            cfg.brand.cli_alias,
            cfg.brand.cli_alias,
            cfg.brand.cli_alias,
            cfg.brand.cli_alias,
        );
        upsert_guarded_block(&aliases_file, &block)?;
        chown_to_effective_user(&aliases_file);
        actions.push(format!(
            "Updated shell helpers in {}",
            aliases_file.display()
        ));
        manifest.upsert(
            format!("shell_block:{}", aliases_file.display()),
            AlterationKind::ShellBlock,
            aliases_file.display().to_string(),
            false,
            HashMap::from([
                ("marker_start".into(), ALIAS_START.into()),
                ("marker_end".into(), ALIAS_END.into()),
            ]),
        );
    }

    if opts.install_systemd {
        let unit_dir = home.join(".config/systemd/user");
        fs::create_dir_all(&unit_dir)?;
        let unit_name = format!("{}.service", cfg.brand.slug);
        let unit_path = unit_dir.join(&unit_name);
        let unit = format!(
            "[Unit]\n\
Description={} Egress Inspector & Proxy\n\
After=network-online.target\n\
\n\
[Service]\n\
Environment={}_DAEMON_MODE=systemd-user\n\
ExecStart={} --no-banner start\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=default.target\n",
            cfg.brand.app_name,
            cfg.brand.env_prefix,
            primary.display()
        );
        chown_to_effective_user(&unit_dir);
        fs::write(&unit_path, unit)?;
        chown_to_effective_user(&unit_path);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        if opts.enable_service {
            let en = Command::new("systemctl")
                .args(["--user", "enable", "--now", &unit_name])
                .output();
            match en {
                Ok(o) if o.status.success() => actions.push(format!(
                    "Installed & ENABLED systemd user service (auto-start ON, running now): {}",
                    unit_path.display()
                )),
                _ => actions.push(format!(
                    "Installed systemd user service: {} (auto-start enable failed; run `{} service enable`)",
                    unit_path.display(),
                    cfg.brand.cli_alias
                )),
            }
        } else {
            actions.push(format!(
                "Installed systemd user service: {} (auto-start: OFF — run `{} service enable` or pass `--enable` to auto-start)",
                unit_path.display(),
                cfg.brand.cli_alias
            ));
        }
        manifest.upsert(
            format!("systemd_unit:{}", unit_path.display()),
            AlterationKind::SystemdUnit,
            unit_path.display().to_string(),
            false,
            HashMap::from([("unit".into(), unit_name), ("scope".into(), "user".into())]),
        );
    }

    if opts.install_systemd_system {
        let unit_dir = PathBuf::from("/etc/systemd/system");
        fs::create_dir_all(&unit_dir).context("create /etc/systemd/system (requires sudo)")?;
        let unit_name = format!("{}.service", cfg.brand.slug);
        let unit_path = unit_dir.join(&unit_name);
        let run_user = std::env::var("SUDO_USER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "root".to_string());
        let unit = format!(
            "[Unit]\n\
Description={} Egress Inspector & Proxy (System Service)\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
User={run_user}\n\
Environment={}_DAEMON_MODE=systemd-system\n\
ExecStart={} --no-banner --config-dir {} --cache-dir {} start\n\
AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH\n\
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_NET_BIND_SERVICE\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
            cfg.brand.app_name,
            cfg.brand.env_prefix,
            primary.display(),
            paths.config_dir.display(),
            paths.cache_dir.display(),
        );
        fs::write(&unit_path, unit).context("write system systemd unit (requires sudo)")?;
        let _ = Command::new("systemctl").arg("daemon-reload").output();
        if opts.enable_service {
            let en = Command::new("systemctl")
                .args(["enable", "--now", &unit_name])
                .output();
            match en {
                Ok(o) if o.status.success() => actions.push(format!(
                    "Installed & ENABLED hardened systemd system service (CAP_NET_ADMIN, auto-start ON, running now): {}",
                    unit_path.display()
                )),
                _ => actions.push(format!(
                    "Installed hardened systemd system service: {} (enable failed; run `sudo {} service enable`)",
                    unit_path.display(),
                    cfg.brand.cli_alias
                )),
            }
        } else {
            actions.push(format!(
                "Installed hardened systemd system service (CAP_NET_ADMIN): {} (auto-start: OFF — run `sudo {} service enable` or pass `--enable`)",
                unit_path.display(),
                cfg.brand.cli_alias
            ));
        }
        manifest.upsert(
            format!("systemd_unit:{}", unit_path.display()),
            AlterationKind::SystemdUnit,
            unit_path.display().to_string(),
            true,
            HashMap::from([
                ("unit".into(), unit_name),
                ("scope".into(), "system".into()),
            ]),
        );
    }

    if opts.install_polkit {
        let policy_path = crate::host::privilege::polkit_policy_path(&cfg.brand.slug);
        if let Some(parent) = policy_path.parent() {
            fs::create_dir_all(parent).context("create polkit actions dir (requires sudo)")?;
        }
        let xml = crate::host::privilege::render_polkit_policy(cfg, &primary)?;
        fs::write(&policy_path, xml)
            .with_context(|| format!("write {} (requires sudo)", policy_path.display()))?;
        actions.push(format!(
            "Installed Polkit desktop policy: {}",
            policy_path.display()
        ));
        manifest.upsert(
            format!("polkit_policy:{}", policy_path.display()),
            AlterationKind::PolkitPolicy,
            policy_path.display().to_string(),
            true,
            HashMap::from([("binary".into(), primary.display().to_string())]),
        );
    }

    let mut use_systemd_user = opts.install_systemd;
    let mut use_launchd = opts.install_launchd;
    let mut use_openrc = opts.install_openrc;
    let mut use_runit = opts.install_runit;
    let mut use_cron = opts.install_cron;
    if opts.autostart
        && !opts.install_systemd
        && !opts.install_systemd_system
        && !opts.install_launchd
        && !opts.install_openrc
        && !opts.install_runit
        && !opts.install_cron
    {
        match detect_best_init_system() {
            "launchd" => use_launchd = true,
            "systemd" => use_systemd_user = true,
            "openrc" => use_openrc = true,
            "runit" => use_runit = true,
            _ => use_cron = true,
        }
    }

    if use_systemd_user && !opts.install_systemd {
        let unit_dir = home.join(".config/systemd/user");
        fs::create_dir_all(&unit_dir)?;
        let unit_name = format!("{}.service", cfg.brand.slug);
        let unit_path = unit_dir.join(&unit_name);
        let unit = format!(
            "[Unit]\n\
Description={} Egress Inspector & Proxy\n\
After=network-online.target\n\
\n\
[Service]\n\
Environment={}_DAEMON_MODE=systemd-user\n\
ExecStart={} --no-banner start\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=default.target\n",
            cfg.brand.app_name,
            cfg.brand.env_prefix,
            primary.display()
        );
        chown_to_effective_user(&unit_dir);
        fs::write(&unit_path, unit)?;
        chown_to_effective_user(&unit_path);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        if opts.enable_service {
            let _ = Command::new("systemctl")
                .args(["--user", "enable", "--now", &unit_name])
                .output();
        }
        actions.push(format!("Installed systemd user service (autostart): {}", unit_path.display()));
        manifest.upsert(
            format!("systemd_unit:{}", unit_path.display()),
            AlterationKind::SystemdUnit,
            unit_path.display().to_string(),
            false,
            HashMap::from([("unit".into(), unit_name), ("scope".into(), "user".into())]),
        );
    }

    if use_launchd {
        let msg = install_launchd_service(cfg, paths, &primary, &home, opts.system, opts.enable_service, &mut manifest)?;
        actions.push(msg);
    }
    if use_openrc {
        let msg = install_openrc_service(cfg, paths, &primary, opts.enable_service, &mut manifest)?;
        actions.push(msg);
    }
    if use_runit {
        let msg = install_runit_service(cfg, paths, &primary, opts.enable_service, &mut manifest)?;
        actions.push(msg);
    }
    if use_cron {
        let msg = install_cron_reboot(cfg, paths, &primary, &mut manifest)?;
        actions.push(msg);
    }

    if !use_systemd_user
        && !opts.install_systemd_system
        && !use_launchd
        && !use_openrc
        && !use_runit
        && !use_cron
    {
        actions.push(
            "Service auto-start: NOT installed (binary-only install; pass `--autostart` / `--systemd --enable` / `--launchd` / `--cron`; add `--vault-service` for the separate File Vault daemon)".to_string()
        );
    }

    // Check browser NSS tool (`certutil`) availability and optionally provision / trust CA
    if opts.provision_tools && detect_certutil().is_none() {
        match provision_certutil_package() {
            Ok(msg) => actions.push(msg),
            Err(e) => actions.push(format!("[WARN] Could not auto-provision certutil: {e}")),
        }
    }
    if let Some(cu) = detect_certutil() {
        actions.push(format!(
            "Browser CA tool ready: {} (run `{} ca install` or click 'Trust System & Browsers CA' in Web UI to populate OS + browser stores)",
            cu.display(),
            cfg.brand.cli_alias
        ));
    } else {
        let browsers = detect_installed_browsers(&home);
        let b_str = if browsers.is_empty() {
            "Chrome/Brave/Chromium/Firefox".to_string()
        } else {
            browsers.join(", ")
        };
        actions.push(format!(
            "[WARN] Missing 'certutil' — cannot populate browser CA trust stores ({b_str}). Provision via `{}` (or `sudo {} ca install --provision-tools`).",
            certutil_install_hint(),
            cfg.brand.cli_alias
        ));
    }

    manifest.save(&paths.manifest_file)?;
    chown_to_effective_user(&paths.manifest_file);

    if opts.trust_ca {
        let ca = CaAuthority::load_or_generate(paths, &cfg.brand)?;
        match install_ca_everywhere(
            &ca.cert_path,
            &cfg.brand.slug,
            Some(&paths.manifest_file),
            opts.provision_tools,
        ) {
            Ok(rep) => {
                if let Some(os_msg) = rep.os_store_action {
                    actions.push(os_msg);
                }
                for b in rep.browser_actions {
                    actions.push(b);
                }
                for w in rep.warnings {
                    actions.push(format!("[WARN] {w}"));
                }
                manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
            }
            Err(e) => actions.push(format!(
                "[WARN] Root CA trust installation skipped ({e}); run `sudo {} ca install`.",
                cfg.brand.cli_alias
            )),
        }
    }

    if paths.ca_cert.exists() {
        let env_actions = crate::proxy::ca::ensure_user_ca_env_profile(
            &paths.ca_cert,
            &cfg.brand.slug,
            Some(&paths.manifest_file),
        );
        for ea in env_actions {
            actions.push(ea);
        }
        manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    }

    actions.push(format!(
        "Recorded {} tracked item(s) in manifest: {}",
        manifest.entries.len(),
        paths.manifest_file.display()
    ));

    Ok(actions)
}

/// Reverts active runtime system alterations (firewall, DNS route/sidecar, and optionally system CA)
/// BOTH from `manifest.json` AND via unconditional live-state emergency rescue so that even if the
/// daemon crashed mid-run or `manifest.json` was missing/corrupted, networking is ALWAYS restored.
pub fn rollback_runtime_alterations(
    cfg: &AppConfig,
    paths: &AppPaths,
    include_ca: bool,
) -> Result<RollbackReport> {
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let mut reverted = Vec::new();
    let mut pending_privileged = Vec::new();
    let mut remaining = Vec::new();
    let mut handled_fw = false;
    let mut handled_dns_route = false;

    // Sort rollback order: firewall -> dns_route -> dns_container -> system_ca
    let mut entries = std::mem::take(&mut manifest.entries);
    entries.sort_by_key(rollback_priority);

    for entry in entries {
        let is_runtime = matches!(
            entry.kind,
            AlterationKind::Firewall | AlterationKind::DnsRoute | AlterationKind::DnsContainer
        ) || (include_ca
            && matches!(
                entry.kind,
                AlterationKind::SystemCa | AlterationKind::BrowserCa | AlterationKind::EnvProfile
            ));

        if !is_runtime {
            remaining.push(entry);
            continue;
        }
        match revert_entry(cfg, &entry) {
            Ok(msg) => {
                if entry.kind == AlterationKind::Firewall {
                    handled_fw = true;
                }
                if entry.kind == AlterationKind::DnsRoute {
                    handled_dns_route = true;
                }
                reverted.push(msg);
            }
            Err(e) => {
                pending_privileged.push(format!("{} ({}): {e}", entry.kind, entry.target));
                remaining.push(entry);
            }
        }
    }

    // Emergency live-state rescue 1: Always verify firewall is clean even if manifest had no entry.
    if !handled_fw {
        let fw_before = crate::host::firewall::status(cfg);
        if fw_before.active {
            match disable_transparent(cfg, None) {
                Ok(_) => reverted.push(format!(
                    "Emergency rescue: removed untracked {} redirection ({})",
                    fw_before.backend, fw_before.table_name
                )),
                Err(e) => {
                    pending_privileged.push(format!("firewall ({}): {e}", fw_before.table_name))
                }
            }
        }
    }

    // Emergency live-state rescue 2: Always check host DNS & saved snapshots if not in a container.
    let runtime = crate::host::privilege::RuntimeContext::probe(&cfg.brand.slug);
    if !handled_dns_route && !runtime.is_container {
        let hdns = crate::host::dns::host_dns_status(&cfg.dns_listen_ip);
        let has_snap = hdns
            .default_interface
            .as_deref()
            .and_then(|d| crate::host::dns::load_dns_snapshot(&paths.cache_dir, d))
            .is_some();
        let needs_dns_rescue = hdns.sinkhole_routed
            || has_snap
            || (hdns.default_interface.is_some() && !hdns.default_route);
        if needs_dns_rescue
            && let Some(iface) = hdns.default_interface {
                match crate::host::dns::revert_host_dns_iface_with_cache(
                    &iface,
                    Some(&paths.cache_dir),
                ) {
                    Ok(msg) => reverted.push(format!("Emergency DNS rescue ({iface}): {msg}")),
                    Err(e) => pending_privileged.push(format!("dns_route ({iface}): {e}")),
                }
            }
    }

    // Emergency live-state rescue 3: Stop untracked DNS sidecar containers if still running.
    for suffix in ["adguard", "pihole"] {
        let cname = format!("{}-{suffix}", cfg.brand.slug);
        for rt in ["podman", "docker"] {
            if let Ok(out) = Command::new(rt)
                .args(["ps", "-q", "--filter", &format!("name=^{cname}$")])
                .output()
                && out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
                    && let Ok(rm) = Command::new(rt).args(["rm", "-f", &cname]).output()
                        && rm.status.success() {
                            reverted.push(format!(
                                "Emergency rescue: stopped untracked DNS container {cname} ({rt})"
                            ));
                        }
        }
    }

    // Emergency live-state rescue 4: Clean stale PID lock if daemon died mid-crash.
    if paths.pid_file.exists() && crate::host::instance::read_running_instance(paths, cfg).is_none()
    {
        let _ = fs::remove_file(&paths.pid_file);
        reverted.push(format!(
            "Cleaned stale daemon PID lock ({})",
            paths.pid_file.display()
        ));
    }

    manifest.entries = remaining;
    manifest.runtime_ports = None;
    let _ = manifest.save(&paths.manifest_file);
    Ok(RollbackReport {
        reverted,
        pending_privileged,
    })
}

/// Returns true when a manifest entry modifies a root/admin-owned system location or service.
pub fn entry_requires_root(entry: &ManifestEntry) -> bool {
    if entry.requires_root {
        return true;
    }
    if matches!(
        entry.kind,
        AlterationKind::SystemCa
            | AlterationKind::PolkitPolicy
            | AlterationKind::Firewall
            | AlterationKind::DnsRoute
            | AlterationKind::VaultSystemdUnit
            | AlterationKind::VaultLaunchdPlist
            | AlterationKind::OpenrcService
            | AlterationKind::RunitService
            | AlterationKind::VaultBacking
    ) {
        return true;
    }
    match entry.kind {
        AlterationKind::EnvProfile => entry.target.starts_with("/etc/"),
        AlterationKind::SystemdUnit => {
            entry.meta.get("scope").map(String::as_str) == Some("system")
                || entry.target.starts_with("/etc/")
        }
        AlterationKind::LaunchdPlist => entry.target.starts_with("/Library/"),
        AlterationKind::Binary | AlterationKind::Symlink => {
            entry.target.starts_with("/usr/")
                || entry.target.starts_with("/etc/")
                || entry.target.starts_with("/Library/")
        }
        _ => false,
    }
}

/// Fail-closed check ensuring protected File Vault backings are never orphaned during uninstall
/// unless `--unprotect-vaults` is explicitly supplied.
pub fn check_uninstall_vault_guard(
    cfg: &AppConfig,
    paths: &AppPaths,
    unprotect_vaults: bool,
) -> Result<(Vec<ManifestEntry>, Vec<String>)> {
    let manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let vault_backings: Vec<ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| e.kind == AlterationKind::VaultBacking)
        .cloned()
        .collect();
    // Fail closed even when vaults were protected under a different user's HOME/manifest.json:
    // inspect the authoritative system vault state dir as well.
    let system_vaults = crate::vault::load_all_vaults(&crate::vault::VaultPaths::system_default())
        .unwrap_or_default();
    let mut target_labels: Vec<String> = vault_backings
        .iter()
        .map(|e| {
            e.meta
                .get("mount_path")
                .cloned()
                .unwrap_or_else(|| e.target.clone())
        })
        .collect();
    let mut system_only_ids: Vec<String> = Vec::new();
    for v in &system_vaults {
        let already = vault_backings.iter().any(|e| {
            e.meta.get("vault_id").map(String::as_str) == Some(v.id.as_str())
                || e.target == v.id
        });
        if !already {
            let label = v.logical_target_path().to_string_lossy().to_string();
            if !target_labels.contains(&label) {
                target_labels.push(label);
            }
            system_only_ids.push(v.id.clone());
        }
    }
    if (!vault_backings.is_empty() || !system_only_ids.is_empty()) && !unprotect_vaults {
        anyhow::bail!(
            "Refusing uninstall: {} protected File Vault backing(s) present ({}). Run `{} vault unprotect <dir>` first, or re-run with `--unprotect-vaults`.",
            vault_backings.len() + system_only_ids.len(),
            target_labels.join(", "),
            cfg.brand.cli_alias
        );
    }
    Ok((vault_backings, system_only_ids))
}

/// Returns true if the manifest (or active vault backings when `unprotect_vaults` is set)
/// contains any entries requiring root/admin elevation to uninstall cleanly.
pub fn manifest_has_privileged_entries(
    cfg: &AppConfig,
    paths: &AppPaths,
    unprotect_vaults: bool,
) -> bool {
    let manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    if manifest.entries.iter().any(entry_requires_root) {
        return true;
    }
    if unprotect_vaults {
        let system_vaults =
            crate::vault::load_all_vaults(&crate::vault::VaultPaths::system_default())
                .unwrap_or_default();
        if !system_vaults.is_empty() {
            return true;
        }
    }
    false
}

/// Builds an exact, copy-pasteable elevated uninstall command that works even when the binary
/// is only installed in user space (`~/.local/bin`) outside `sudo`'s `secure_path`.
pub fn uninstall_elevation_cli_hint(
    cfg: &AppConfig,
    paths: &AppPaths,
    keep_cache: bool,
    purge: bool,
    unprotect_vaults: bool,
) -> String {
    let bin = resolve_preserved_uninstall_binary(cfg, paths);
    let mut parts = Vec::new();
    #[cfg(not(windows))]
    {
        parts.push("sudo".to_string());
    }
    parts.push(bin);

    let default_paths = AppPaths::resolve(&AppConfig::default());
    if paths.config_dir != default_paths.config_dir {
        parts.push("--config-dir".to_string());
        parts.push(paths.config_dir.display().to_string());
    }
    if paths.cache_dir != default_paths.cache_dir {
        parts.push("--cache-dir".to_string());
        parts.push(paths.cache_dir.display().to_string());
    }
    parts.push("uninstall".to_string());
    if keep_cache {
        parts.push("--keep-cache".to_string());
    }
    if purge {
        parts.push("--purge".to_string());
    }
    if unprotect_vaults {
        parts.push("--unprotect-vaults".to_string());
    }
    parts.join(" ")
}

fn resolve_preserved_uninstall_binary(cfg: &AppConfig, paths: &AppPaths) -> String {
    #[cfg(not(windows))]
    {
        let sys_alias = crate::vault::service::system_alias_path(&cfg.brand.cli_alias);
        if sys_alias.exists() && crate::host::privilege::verify_root_owned_binary(&sys_alias).is_ok()
        {
            return cfg.brand.cli_alias.clone();
        }
    }
    let manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    for entry in &manifest.entries {
        if entry.kind == AlterationKind::Binary && Path::new(&entry.target).is_file() {
            return entry.target.clone();
        }
    }
    if let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) {
        let exe_s = exe.display().to_string();
        if !exe_s.contains("/target/") && !exe_s.contains("\\target\\") {
            return exe_s;
        }
    }
    cfg.brand.cli_alias.clone()
}

/// Reverts ONLY the root/admin-required entries in `manifest.json` (plus vault backings when
/// `unprotect_vaults` is true), preserving all user-space entries so the unprivileged caller
/// can finish cleanup after elevation succeeds.
pub fn uninstall_privileged_entries(
    cfg: &AppConfig,
    paths: &AppPaths,
    unprotect_vaults: bool,
) -> Result<RollbackReport> {
    let (vault_backings, system_only_ids) =
        check_uninstall_vault_guard(cfg, paths, unprotect_vaults)?;
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);

    let mut reverted = Vec::new();
    let mut pending_privileged = Vec::new();
    let mut remaining = Vec::new();

    if (!vault_backings.is_empty() || !system_only_ids.is_empty()) && unprotect_vaults {
        let vpaths = crate::vault::VaultPaths::system_default();
        let mut targets: Vec<(String, Option<ManifestEntry>)> = vault_backings
            .iter()
            .map(|e| {
                let key = e
                    .meta
                    .get("vault_id")
                    .map(String::as_str)
                    .unwrap_or(e.target.as_str())
                    .to_string();
                (key, Some(e.clone()))
            })
            .collect();
        for id in system_only_ids {
            targets.push((id, None));
        }
        for (key, maybe_entry) in &targets {
            let _ = crate::host::privilege::try_run_vault_admin_sync(
                &vpaths,
                crate::vault::auth::AdminRequest::DetachVault {
                    target_or_id: key.clone(),
                },
            );
            match crate::vault::unprotect_directory(
                key,
                &vpaths,
                Some(&paths.manifest_file),
                &cfg.brand.slug,
            ) {
                Ok(meta) => reverted.push(format!(
                    "Unprotected and restored vault '{}' -> {}",
                    meta.id,
                    meta.mount_path.display()
                )),
                Err(e) => {
                    let label = maybe_entry
                        .as_ref()
                        .map(|en| en.target.as_str())
                        .unwrap_or(key.as_str());
                    pending_privileged.push(format!("vault_backing ({label}): {e}"));
                    if let Some(en) = maybe_entry {
                        remaining.push(en.clone());
                    }
                }
            }
        }
        manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    }

    let entries = std::mem::take(&mut manifest.entries);
    let mut priv_entries = Vec::new();
    for entry in entries {
        if entry.kind == AlterationKind::VaultBacking {
            continue;
        }
        if entry_requires_root(&entry) {
            priv_entries.push(entry);
        } else {
            remaining.push(entry);
        }
    }
    priv_entries.sort_by_key(rollback_priority);

    for entry in priv_entries {
        match revert_entry(cfg, &entry) {
            Ok(msg) => reverted.push(msg),
            Err(e) => {
                pending_privileged.push(format!("{} ({}): {e}", entry.kind, entry.target));
                remaining.push(entry);
            }
        }
    }

    manifest.entries = remaining;
    if manifest.entries.is_empty() {
        if paths.manifest_file.exists() {
            let _ = fs::remove_file(&paths.manifest_file);
        }
    } else {
        manifest.save(&paths.manifest_file)?;
        chown_to_effective_user(&paths.manifest_file);
    }

    Ok(RollbackReport {
        reverted,
        pending_privileged,
    })
}

/// Manifest-driven deterministic uninstall & rollback.
/// Fails closed if protected `VaultBacking` entries exist unless `unprotect_vaults` is true.
// Backward-compatible wrapper preserving fail-closed uninstall default (unprotect_vaults=false)
#[allow(dead_code)]
pub fn uninstall_from_manifest(
    cfg: &AppConfig,
    paths: &AppPaths,
    keep_cache: bool,
    purge_config: bool,
) -> Result<RollbackReport> {
    uninstall_from_manifest_with_options(cfg, paths, keep_cache, purge_config, false)
}

pub fn uninstall_from_manifest_with_options(
    cfg: &AppConfig,
    paths: &AppPaths,
    keep_cache: bool,
    purge_config: bool,
    unprotect_vaults: bool,
) -> Result<RollbackReport> {
    let (vault_backings, system_only_ids) =
        check_uninstall_vault_guard(cfg, paths, unprotect_vaults)?;
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);

    let mut reverted = Vec::new();
    let mut pending_privileged = Vec::new();
    let mut remaining = Vec::new();

    // Stop any running PID-locked proxy daemon tracked in this cache dir so the Web UI
    // and proxy ports never stay bound after uninstall.
    if paths.pid_file.exists() {
        match crate::host::instance::stop_pid_instance_if_running(cfg, paths) {
            Ok(Some(msg)) => reverted.push(msg),
            Ok(None) => {}
            Err(e) => pending_privileged.push(format!(
                "daemon ({}): {e}",
                paths.pid_file.display()
            )),
        }
    }

    if (!vault_backings.is_empty() || !system_only_ids.is_empty()) && unprotect_vaults {
        let vpaths = crate::vault::VaultPaths::system_default();
        let mut targets: Vec<(String, Option<ManifestEntry>)> = vault_backings
            .iter()
            .map(|e| {
                let key = e
                    .meta
                    .get("vault_id")
                    .map(String::as_str)
                    .unwrap_or(e.target.as_str())
                    .to_string();
                (key, Some(e.clone()))
            })
            .collect();
        for id in system_only_ids {
            targets.push((id, None));
        }
        for (key, maybe_entry) in &targets {
            let _ = crate::host::privilege::try_run_vault_admin_sync(
                &vpaths,
                crate::vault::auth::AdminRequest::DetachVault {
                    target_or_id: key.clone(),
                },
            );
            match crate::vault::unprotect_directory(
                key,
                &vpaths,
                Some(&paths.manifest_file),
                &cfg.brand.slug,
            ) {
                Ok(meta) => reverted.push(format!(
                    "Unprotected and restored vault '{}' -> {}",
                    meta.id,
                    meta.mount_path.display()
                )),
                Err(e) => {
                    let label = maybe_entry
                        .as_ref()
                        .map(|en| en.target.as_str())
                        .unwrap_or(key.as_str());
                    pending_privileged.push(format!("vault_backing ({label}): {e}"));
                    if let Some(en) = maybe_entry {
                        remaining.push(en.clone());
                    }
                }
            }
        }
        // Reload manifest in case unprotect_directory already removed entries.
        manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    }

    let entries = std::mem::take(&mut manifest.entries);
    let mut non_binary_entries = Vec::new();
    let mut binary_entries = Vec::new();
    for entry in entries {
        if entry.kind == AlterationKind::VaultBacking {
            continue;
        }
        if matches!(entry.kind, AlterationKind::Binary | AlterationKind::Symlink) {
            binary_entries.push(entry);
        } else {
            non_binary_entries.push(entry);
        }
    }
    non_binary_entries.sort_by_key(rollback_priority);
    // Process root-owned binaries/symlinks before user-owned ones so that if removing a
    // root-owned `/usr/local/bin/*` entry fails, user-owned `~/.local/bin/*` stays intact.
    binary_entries.sort_by_key(|e| (!entry_requires_root(e), rollback_priority(e)));

    for entry in non_binary_entries {
        match revert_entry(cfg, &entry) {
            Ok(msg) => reverted.push(msg),
            Err(e) => {
                pending_privileged.push(format!("{} ({}): {e}", entry.kind, entry.target));
                remaining.push(entry);
            }
        }
    }

    // Never delete user binaries or symlinks while any privileged entry remains un-reverted:
    // otherwise the user cannot re-run the binary with `sudo` to finish cleanup.
    for entry in binary_entries {
        if !pending_privileged.is_empty() {
            if entry_requires_root(&entry) {
                pending_privileged.push(format!(
                    "{} ({}): deferred until elevated uninstall",
                    entry.kind, entry.target
                ));
            }
            remaining.push(entry);
            continue;
        }
        match revert_entry(cfg, &entry) {
            Ok(msg) => reverted.push(msg),
            Err(e) => {
                pending_privileged.push(format!("{} ({}): {e}", entry.kind, entry.target));
                remaining.push(entry);
            }
        }
    }

    // Fallback safety: if no shell block was tracked in an older install, still check rc files
    let home = effective_user_home();
    for rc_name in [".bash_aliases", ".zshrc"] {
        let aliases_file = home.join(rc_name);
        if remove_guarded_block(&aliases_file).unwrap_or(false) {
            reverted.push(format!(
                "Cleaned guarded helper block from {}",
                aliases_file.display()
            ));
        }
    }

    manifest.entries = remaining;
    if manifest.entries.is_empty() && pending_privileged.is_empty() {
        if paths.manifest_file.exists() {
            let _ = fs::remove_file(&paths.manifest_file);
        }
    } else {
        let _ = manifest.save(&paths.manifest_file);
        chown_to_effective_user(&paths.manifest_file);
    }

    if !keep_cache && pending_privileged.is_empty() && paths.cache_dir.exists() {
        let _ = fs::remove_dir_all(&paths.cache_dir);
        reverted.push(format!(
            "Removed cache directory: {}",
            paths.cache_dir.display()
        ));
    }

    if purge_config {
        if !manifest.entries.is_empty() || !pending_privileged.is_empty() {
            pending_privileged.push(format!(
                "Kept {} until remaining privileged entries are rolled back with elevated privileges",
                paths.manifest_file.display()
            ));
        } else if paths.config_dir.exists() {
            let _ = fs::remove_dir_all(&paths.config_dir);
            reverted.push(format!(
                "Purged config & creds directory: {}",
                paths.config_dir.display()
            ));
        }
    }

    Ok(RollbackReport {
        reverted,
        pending_privileged,
    })
}

fn rollback_priority(e: &ManifestEntry) -> u8 {
    match e.kind {
        AlterationKind::Firewall => 1,
        AlterationKind::DnsRoute => 2,
        AlterationKind::DnsContainer => 3,
        AlterationKind::EnvProfile => 4,
        AlterationKind::BrowserCa => 5,
        AlterationKind::SystemCa => 6,
        AlterationKind::PolkitPolicy => 7,
        AlterationKind::SystemdUnit
        | AlterationKind::LaunchdPlist
        | AlterationKind::VaultSystemdUnit
        | AlterationKind::VaultLaunchdPlist
        | AlterationKind::OpenrcService
        | AlterationKind::RunitService
        | AlterationKind::CronJob => 8,
        AlterationKind::VaultBacking => 0,
        AlterationKind::ShellBlock => 9,
        AlterationKind::Completion => 10,
        AlterationKind::Symlink => 11,
        AlterationKind::Binary => 12,
    }
}

fn revert_entry(cfg: &AppConfig, entry: &ManifestEntry) -> Result<String> {
    match entry.kind {
        AlterationKind::Firewall => {
            disable_transparent(cfg, None)?;
            Ok(format!("Removed firewall redirection ({})", entry.target))
        }
        AlterationKind::DnsRoute => {
            let paths = AppPaths::resolve(cfg);
            let msg = if let Some(iface) = entry.meta.get("interface") {
                crate::host::dns::revert_host_dns_iface_with_cache(iface, Some(&paths.cache_dir))?
            } else if let Some(iface) = crate::host::dns::detect_default_interface() {
                crate::host::dns::revert_host_dns_iface_with_cache(&iface, Some(&paths.cache_dir))?
            } else {
                revert_host_dns()?
            };
            Ok(format!("Reverted host DNS route: {msg}"))
        }
        AlterationKind::DnsContainer => {
            let rt = entry
                .meta
                .get("runtime")
                .map(String::as_str)
                .unwrap_or("podman");
            let out = Command::new(rt)
                .args(["rm", "-f", &entry.target])
                .output()?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                if !err.contains("no such container") && !err.contains("No such container") {
                    anyhow::bail!("{rt} rm -f {} failed: {err}", entry.target);
                }
            }
            crate::dns::clear_dns_password(&AppPaths::resolve(cfg));
            Ok(format!("Removed DNS sidecar container: {}", entry.target))
        }
        AlterationKind::BrowserCa => uninstall_single_browser_ca_entry(
            &cfg.brand.slug,
            Path::new(&entry.target),
            entry.meta.get("nickname").map(String::as_str),
        ),
        AlterationKind::SystemCa => {
            let msg = uninstall_system_ca(&cfg.brand.slug, None)?;
            Ok(msg)
        }
        AlterationKind::SystemdUnit | AlterationKind::VaultSystemdUnit => {
            let is_system = entry.meta.get("scope").map(String::as_str) == Some("system")
                || entry.requires_root
                || entry.kind == AlterationKind::VaultSystemdUnit;
            if let Some(unit) = entry.meta.get("unit") {
                let mut cmd = Command::new("systemctl");
                if !is_system {
                    cmd.arg("--user");
                }
                let _ = cmd.args(["disable", "--now", unit]).output();
            }
            let p = Path::new(&entry.target);
            if p.exists() {
                fs::remove_file(p)
                    .with_context(|| format!("remove {} (may require sudo)", entry.target))?;
            }
            let mut reload = Command::new("systemctl");
            if !is_system {
                reload.arg("--user");
            }
            let _ = reload.arg("daemon-reload").output();
            Ok(format!("Removed systemd unit: {}", entry.target))
        }
        AlterationKind::LaunchdPlist | AlterationKind::VaultLaunchdPlist => {
            let _ = Command::new("launchctl")
                .args(["unload", "-w", &entry.target])
                .output();
            let p = Path::new(&entry.target);
            if p.exists() {
                fs::remove_file(p)
                    .with_context(|| format!("remove {} (may require sudo)", entry.target))?;
            }
            Ok(format!("Removed launchd plist: {}", entry.target))
        }
        AlterationKind::VaultBacking => {
            anyhow::bail!(
                "protected vault backing {} cannot be deleted automatically; run `{} vault unprotect` first or pass `--unprotect-vaults`",
                entry.target,
                cfg.brand.cli_alias
            );
        }
        AlterationKind::OpenrcService => {
            let svc = entry
                .meta
                .get("service")
                .map(String::as_str)
                .unwrap_or(&cfg.brand.slug);
            let _ = Command::new("rc-service").args([svc, "stop"]).output();
            let _ = Command::new("rc-update")
                .args(["del", svc, "default"])
                .output();
            let p = Path::new(&entry.target);
            if p.exists() {
                fs::remove_file(p)
                    .with_context(|| format!("remove {} (requires sudo)", entry.target))?;
            }
            Ok(format!("Removed OpenRC service: {}", entry.target))
        }
        AlterationKind::RunitService => {
            let svc = entry
                .meta
                .get("service")
                .map(String::as_str)
                .unwrap_or(&cfg.brand.slug);
            let link = format!("/var/service/{svc}");
            let _ = Command::new("sv").args(["stop", svc]).output();
            if Path::new(&link).symlink_metadata().is_ok() {
                let _ = fs::remove_file(&link);
            }
            let p = Path::new(&entry.target);
            if p.is_dir() {
                fs::remove_dir_all(p)
                    .with_context(|| format!("remove {} (requires sudo)", entry.target))?;
            }
            Ok(format!("Removed runit service: {}", entry.target))
        }
        AlterationKind::CronJob => {
            let _ = remove_cron_reboot_block(&cfg.brand.slug);
            Ok("Removed @reboot cron autostart entry".to_string())
        }
        AlterationKind::EnvProfile => {
            let p = Path::new(&entry.target);
            if entry.meta.get("type").map(String::as_str) == Some("rc_block") {
                let _ = remove_ca_rc_block(p, &cfg.brand.slug)?;
                Ok(format!("Removed CA environment block from {}", entry.target))
            } else {
                if p.exists() {
                    fs::remove_file(p)
                        .with_context(|| format!("remove {} (may require sudo)", entry.target))?;
                }
                Ok(format!("Removed CA environment profile: {}", entry.target))
            }
        }
        AlterationKind::ShellBlock => {
            let p = Path::new(&entry.target);
            let _ = remove_guarded_block(p)?;
            Ok(format!("Removed guarded shell block from {}", entry.target))
        }
        AlterationKind::PolkitPolicy
        | AlterationKind::Completion
        | AlterationKind::Symlink
        | AlterationKind::Binary => {
            let p = Path::new(&entry.target);
            if p.exists() || p.symlink_metadata().is_ok() {
                fs::remove_file(p)
                    .with_context(|| format!("remove {} (may require sudo)", entry.target))?;
            }
            Ok(format!("Removed {}: {}", entry.kind, entry.target))
        }
    }
}

fn upsert_guarded_block(path: &Path, block: &str) -> Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let cleaned = strip_guarded(&existing);
    let mut next = cleaned.trim_end().to_string();
    if !next.is_empty() {
        next.push_str("\n\n");
    }
    next.push_str(block);
    fs::write(path, next)?;
    Ok(())
}

fn remove_guarded_block(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path)?;
    if !existing.contains(ALIAS_START) {
        return Ok(false);
    }
    let cleaned = strip_guarded(&existing);
    fs::write(path, cleaned)?;
    Ok(true)
}

fn strip_guarded(src: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for line in src.lines() {
        if line.trim() == ALIAS_START {
            inside = true;
            continue;
        }
        if line.trim() == ALIAS_END {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    let mut joined = out.join("\n");
    if !joined.is_empty() && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

pub fn detect_best_init_system() -> &'static str {
    if cfg!(target_os = "macos") {
        return "launchd";
    }
    if Path::new("/run/systemd/system").is_dir() || command_exists("systemctl") {
        return "systemd";
    }
    if Path::new("/run/openrc").is_dir() || command_exists("rc-service") {
        return "openrc";
    }
    if Path::new("/etc/sv").is_dir() && command_exists("sv") {
        return "runit";
    }
    "cron"
}

fn command_exists(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|dir| dir.join(bin).is_file()))
        .unwrap_or(false)
}

fn install_launchd_service(
    cfg: &AppConfig,
    paths: &AppPaths,
    primary: &Path,
    home: &Path,
    system: bool,
    enable_service: bool,
    manifest: &mut SystemManifest,
) -> Result<String> {
    let label = format!("io.github.{}", cfg.brand.slug);
    let plist_dir = if system {
        PathBuf::from("/Library/LaunchDaemons")
    } else {
        home.join("Library/LaunchAgents")
    };
    fs::create_dir_all(&plist_dir).with_context(|| format!("create {}", plist_dir.display()))?;
    if !system {
        chown_to_effective_user(&plist_dir);
    }
    let plist_path = plist_dir.join(format!("{label}.plist"));
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key><string>{label}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{}</string>\n\
    <string>--no-banner</string>\n\
    <string>--config-dir</string><string>{}</string>\n\
    <string>--cache-dir</string><string>{}</string>\n\
    <string>start</string>\n\
  </array>\n\
  <key>RunAtLoad</key><true/>\n\
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n\
  <key>StandardOutPath</key><string>{}</string>\n\
  <key>StandardErrorPath</key><string>{}</string>\n\
</dict>\n\
</plist>\n",
        primary.display(),
        paths.config_dir.display(),
        paths.cache_dir.display(),
        paths.daemon_log.display(),
        paths.daemon_log.display(),
    );
    fs::write(&plist_path, plist)?;
    if !system {
        chown_to_effective_user(&plist_path);
    }
    if enable_service {
        let _ = Command::new("launchctl")
            .args(["load", "-w", &plist_path.display().to_string()])
            .output();
    }
    manifest.upsert(
        format!("launchd_plist:{}", plist_path.display()),
        AlterationKind::LaunchdPlist,
        plist_path.display().to_string(),
        system,
        HashMap::from([
            ("label".into(), label),
            ("scope".into(), if system { "system" } else { "user" }.into()),
        ]),
    );
    Ok(format!(
        "Installed launchd {}: {}",
        if system { "LaunchDaemon" } else { "LaunchAgent" },
        plist_path.display()
    ))
}

fn install_openrc_service(
    cfg: &AppConfig,
    paths: &AppPaths,
    primary: &Path,
    enable_service: bool,
    manifest: &mut SystemManifest,
) -> Result<String> {
    let script_path = PathBuf::from("/etc/init.d").join(&cfg.brand.slug);
    let script = format!(
        "#!/sbin/openrc-run\n\
description=\"{} Egress Inspector & Proxy\"\n\
command=\"{}\"\n\
command_args=\"--no-banner --config-dir '{}' --cache-dir '{}' start\"\n\
command_background=true\n\
pidfile=\"/run/{}.pid\"\n\
\n\
depend() {{\n\
  need net\n\
}}\n",
        cfg.brand.app_name,
        primary.display(),
        paths.config_dir.display(),
        paths.cache_dir.display(),
        cfg.brand.slug
    );
    fs::write(&script_path, script).context("write OpenRC service (requires sudo)")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;
    }
    if enable_service {
        let _ = Command::new("rc-update")
            .args(["add", &cfg.brand.slug, "default"])
            .output();
        let _ = Command::new("rc-service")
            .args([&cfg.brand.slug, "start"])
            .output();
    }
    manifest.upsert(
        format!("openrc_service:{}", script_path.display()),
        AlterationKind::OpenrcService,
        script_path.display().to_string(),
        true,
        HashMap::from([("service".into(), cfg.brand.slug.clone())]),
    );
    Ok(format!("Installed OpenRC service: {}", script_path.display()))
}

fn install_runit_service(
    cfg: &AppConfig,
    paths: &AppPaths,
    primary: &Path,
    enable_service: bool,
    manifest: &mut SystemManifest,
) -> Result<String> {
    let sv_dir = PathBuf::from("/etc/sv").join(&cfg.brand.slug);
    fs::create_dir_all(&sv_dir).context("create runit service dir (requires sudo)")?;
    let run_path = sv_dir.join("run");
    let run_script = format!(
        "#!/bin/sh\n\
exec {} --no-banner --config-dir '{}' --cache-dir '{}' start\n",
        primary.display(),
        paths.config_dir.display(),
        paths.cache_dir.display(),
    );
    fs::write(&run_path, run_script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&run_path, fs::Permissions::from_mode(0o755))?;
    }
    if enable_service && Path::new("/var/service").is_dir() {
        #[cfg(unix)]
        {
            let link = PathBuf::from("/var/service").join(&cfg.brand.slug);
            let _ = std::os::unix::fs::symlink(&sv_dir, &link);
        }
    }
    manifest.upsert(
        format!("runit_service:{}", sv_dir.display()),
        AlterationKind::RunitService,
        sv_dir.display().to_string(),
        true,
        HashMap::from([("service".into(), cfg.brand.slug.clone())]),
    );
    Ok(format!("Installed runit service: {}", sv_dir.display()))
}

fn install_cron_reboot(
    cfg: &AppConfig,
    paths: &AppPaths,
    primary: &Path,
    manifest: &mut SystemManifest,
) -> Result<String> {
    let current = Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let cleaned = strip_guarded(&current);
    let mut next = cleaned.trim_end().to_string();
    if !next.is_empty() {
        next.push('\n');
    }
    let line = format!(
        "{ALIAS_START}\n@reboot {} --no-banner --config-dir '{}' --cache-dir '{}' start --daemon\n{ALIAS_END}\n",
        primary.display(),
        paths.config_dir.display(),
        paths.cache_dir.display(),
    );
    next.push_str(&line);
    use std::io::Write as _;
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("invoke crontab -")?;
    if let Some(ref mut stdin) = child.stdin {
        stdin.write_all(next.as_bytes())?;
    }
    let st = child.wait()?;
    if !st.success() {
        anyhow::bail!("crontab update exited with {st}");
    }
    manifest.upsert(
        format!("cron_job:{}", cfg.brand.slug),
        AlterationKind::CronJob,
        "user-crontab".to_string(),
        false,
        HashMap::new(),
    );
    Ok("Installed @reboot cron autostart entry".to_string())
}

fn remove_cron_reboot_block(_slug: &str) -> Result<()> {
    let current = Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    if !current.contains(ALIAS_START) {
        return Ok(());
    }
    let cleaned = strip_guarded(&current);
    use std::io::Write as _;
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("invoke crontab -")?;
    if let Some(ref mut stdin) = child.stdin {
        stdin.write_all(cleaned.as_bytes())?;
    }
    let _ = child.wait()?;
    Ok(())
}
