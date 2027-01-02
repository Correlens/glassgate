use crate::ai::{
    AuthMode, build_ai_config_view,
    decisions::probe_decision_eval,
    llm::{ping_llm_model, probe_llm_connection},
};
use crate::brand::APP_VERSION;
use crate::config::{AppConfig, AppPaths};
use crate::dns::sidecar_status;
use crate::host::firewall::status as fw_status;
use crate::host::instance::{effective_runtime_config, probe_service_status};
use crate::host::manifest::{AlterationKind, ManifestEntry, SystemManifest};
use crate::host::privilege::RuntimeContext;
use crate::policy::{load_or_seed_policy, validate_policy};
use crate::rewrite::load_or_seed_rules;
use crate::sharkd::SharkdBridge;
use serde::Serialize;
use std::fs;
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub category: String,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub info: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub app_name: String,
    pub version: String,
    pub runtime: RuntimeContext,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
    pub manifest_entries: Vec<ManifestEntry>,
    pub what_was_done: Vec<String>,
}

pub(crate) fn evaluate_os_ca_doctor_check(
    ca_cert: &Path,
    ca_exists: bool,
    sys_ca_installed: Option<&str>,
    is_container: bool,
    has_os_trust_store: bool,
    cli_alias: &str,
) -> DoctorCheck {
    if ca_exists && let Some(installed_path) = sys_ca_installed {
        return DoctorCheck {
            category: "tls".into(),
            name: "Root CA Certificate (OS Store)".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "Present at {} (OS system trust store: {installed_path})",
                ca_cert.display()
            ),
            remediation: None,
        };
    }
    if is_container {
        let detail = if ca_exists {
            if has_os_trust_store {
                format!(
                    "Present at {} (OS system trust store: not installed; container routers do not need to trust their own CA - install ca.crt in client containers)",
                    ca_cert.display()
                )
            } else {
                format!(
                    "Present at {} (container without an OS trust store: router does not need to trust its own CA - install ca.crt in client containers)",
                    ca_cert.display()
                )
            }
        } else {
            format!(
                "Not generated yet (expected at {}; container routers do not need OS self-trust)",
                ca_cert.display()
            )
        };
        return DoctorCheck {
            category: "tls".into(),
            name: "Root CA Certificate (OS Store)".into(),
            status: CheckStatus::Info,
            detail,
            remediation: None,
        };
    }
    DoctorCheck {
        category: "tls".into(),
        name: "Root CA Certificate (OS Store)".into(),
        status: CheckStatus::Warn,
        detail: if ca_exists {
            format!(
                "Present at {} (OS system trust store: not installed)",
                ca_cert.display()
            )
        } else {
            format!("Not generated yet (expected at {})", ca_cert.display())
        },
        remediation: Some(format!(
            "Trust CA in OS + browsers via `{cli_alias} ca install` (or click 'Trust System & Browsers CA' in Control Center)."
        )),
    }
}

#[derive(Debug, Clone)]
pub struct VaultReadinessInput {
    pub is_windows: bool,
    pub is_macos: bool,
    pub is_container: bool,
    pub slug: String,
    pub cli_alias: String,
    pub app_version: String,
    pub current_exe: String,
    pub root_bin_path: String,
    pub root_bin_ok: bool,
    pub root_bin_version: Option<String>,
    pub alias_ok: bool,
    pub service_installed: bool,
    pub service_active: bool,
    pub service_unit_name: String,
    pub daemon_running: bool,
    pub windows_cldapi_exists: bool,
}

pub fn evaluate_vault_readiness_check(input: &VaultReadinessInput) -> Option<DoctorCheck> {
    if input.is_container {
        return None;
    }
    if input.is_windows {
        if !input.windows_cldapi_exists {
            return Some(DoctorCheck {
                category: "vault".into(),
                name: "File Vault (Windows Cloud Filters)".into(),
                status: CheckStatus::Warn,
                detail: "C:\\Windows\\System32\\cldapi.dll was not found; native Cloud Filter File Vault requires Windows 10/11 or Server 2019+.".into(),
                remediation: None,
            });
        }
        if input.daemon_running && input.root_bin_ok {
            return Some(DoctorCheck {
                category: "vault".into(),
                name: "File Vault (Windows Cloud Filters)".into(),
                status: CheckStatus::Pass,
                detail: format!(
                    "cldapi.dll ready, File Vault daemon running, and {} present for :8090 UAC elevation.",
                    input.root_bin_path
                ),
                remediation: None,
            });
        }
        if input.daemon_running {
            return Some(DoctorCheck {
                category: "vault".into(),
                name: "File Vault (Windows Cloud Filters)".into(),
                status: CheckStatus::Warn,
                detail: format!(
                    "File Vault daemon is running, but {} is absent (non-admin :8090 UAC Protect is blocked).",
                    input.root_bin_path
                ),
                remediation: Some(format!(
                    "Run File Vault commands from an Administrator PowerShell, or copy `{}` to `{}` for :8090 UAC elevation.",
                    input.current_exe, input.root_bin_path
                )),
            });
        }
        if !input.root_bin_ok {
            return Some(DoctorCheck {
                category: "vault".into(),
                name: "File Vault (Windows Cloud Filters)".into(),
                status: CheckStatus::Warn,
                detail: format!(
                    "File Vault daemon is stopped and {} is absent (non-admin :8090 UAC Protect is blocked).",
                    input.root_bin_path
                ),
                remediation: Some(format!(
                    "Start File Vault in an Administrator PowerShell: `{} vault start -d` (and copy `{}` to `{}` for :8090 UAC prompts).",
                    input.cli_alias, input.current_exe, input.root_bin_path
                )),
            });
        }
        return Some(DoctorCheck {
            category: "vault".into(),
            name: "File Vault (Windows Cloud Filters)".into(),
            status: CheckStatus::Warn,
            detail: "cldapi.dll ready, but File Vault daemon is stopped.".into(),
            remediation: Some(format!(
                "Start File Vault in an Administrator PowerShell: `{} vault start -d`",
                input.cli_alias
            )),
        });
    }

    // Unix (Linux / macOS host)
    if !input.root_bin_ok {
        return Some(DoctorCheck {
            category: "vault".into(),
            name: "File Vault (Root Privilege Plane)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Not ready: no root-owned binary at {} (required by REQ-07; `sudo {}` fails on user-space installs).",
                input.root_bin_path, input.cli_alias
            ),
            remediation: Some(format!(
                "Install root-owned File Vault service + `sudo {}` link: `sudo {} vault service install`",
                input.cli_alias, input.current_exe
            )),
        });
    }
    if !input.alias_ok && input.cli_alias != input.slug {
        return Some(DoctorCheck {
            category: "vault".into(),
            name: "File Vault (Root Privilege Plane)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Root binary {} exists, but /usr/local/bin/{} symlink is missing (`sudo {}` will fail with command not found).",
                input.root_bin_path, input.cli_alias, input.cli_alias
            ),
            remediation: Some(format!(
                "Create alias link and refresh File Vault service: `sudo {} vault service install`",
                input.current_exe
            )),
        });
    }
    if let Some(ref sys_ver) = input.root_bin_version
        && sys_ver != &input.app_version
    {
        return Some(DoctorCheck {
            category: "vault".into(),
            name: "File Vault (Root Privilege Plane)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Version drift: {} is v{} while running binary is v{}.",
                input.root_bin_path, sys_ver, input.app_version
            ),
            remediation: Some(format!(
                "Sync root-owned binary & restart File Vault service: `sudo {} vault service install`",
                input.current_exe
            )),
        });
    }
    if input.daemon_running {
        return Some(DoctorCheck {
            category: "vault".into(),
            name: "File Vault (Root Privilege Plane)".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "Root-owned {} (v{}) ready; File Vault daemon running.",
                input.root_bin_path, input.app_version
            ),
            remediation: None,
        });
    }
    if input.service_installed && !input.service_active {
        let start_cmd = if input.is_macos {
            format!("sudo launchctl kickstart -k system/{}", input.service_unit_name)
        } else {
            format!("sudo systemctl start {}", input.service_unit_name)
        };
        return Some(DoctorCheck {
            category: "vault".into(),
            name: "File Vault (Root Privilege Plane)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Root binary {} ready, but persistent service {} is stopped.",
                input.root_bin_path, input.service_unit_name
            ),
            remediation: Some(format!(
                "Start service: `{start_cmd}` (or ephemeral: `sudo {} vault start -d`)",
                input.cli_alias
            )),
        });
    }
    Some(DoctorCheck {
        category: "vault".into(),
        name: "File Vault (Root Privilege Plane)".into(),
        status: CheckStatus::Warn,
        detail: format!(
            "Root binary {} ready, but File Vault service is not installed and daemon is stopped.",
            input.root_bin_path
        ),
        remediation: Some(format!(
            "Install & start persistent File Vault service: `sudo {} vault service install` (or ephemeral: `sudo {} vault start -d`)",
            input.cli_alias, input.cli_alias
        )),
    })
}

pub fn run_doctor(cfg: &AppConfig, paths: &AppPaths) -> DoctorReport {
    let runtime = RuntimeContext::probe(&cfg.brand.slug);
    let mut checks = Vec::new();

    checks.push(DoctorCheck {
        category: "runtime".into(),
        name: "Execution Context".into(),
        status: CheckStatus::Info,
        detail: format!(
            "{} (uid={}) — {}",
            runtime.mode_label, runtime.uid, runtime.summary
        ),
        remediation: None,
    });

    checks.push(DoctorCheck {
        category: "runtime".into(),
        name: "Privilege / Elevation".into(),
        status: if runtime.can_elevate_from_ui {
            CheckStatus::Pass
        } else if cfg!(target_os = "macos") {
            CheckStatus::Info
        } else {
            CheckStatus::Warn
        },
        detail: if cfg!(target_os = "macos") {
            format!(
                "macOS (uid={}) — explicit HTTP/SOCKS5 proxy mode active; Linux CAP_NET_ADMIN/Polkit not applicable.",
                runtime.uid
            )
        } else {
            format!(
                "strategy={:?}, CAP_NET_ADMIN={}, CAP_DAC_READ_SEARCH={}, desktop={}, pkexec={}, polkit_policy={}",
                runtime.elevation_strategy,
                runtime.cap_net_admin,
                runtime.cap_dac_read_search,
                runtime.has_desktop,
                runtime.pkexec_path.as_deref().unwrap_or("missing"),
                runtime.polkit_policy_installed
            )
        },
        remediation: if runtime.can_elevate_from_ui {
            None
        } else if cfg!(target_os = "macos") {
            Some(format!(
                "Optional: install auto-start LaunchAgent via `{} install --launchd --enable`.",
                cfg.brand.cli_alias
            ))
        } else if runtime.is_container {
            Some("Add --cap-add=NET_ADMIN for transparent mode, or continue using explicit HTTP/SOCKS5 proxy.".into())
        } else {
            Some(format!(
                "Install Polkit policy (`sudo {} install --polkit`) or a systemd service (`sudo {} install --systemd-system`).",
                cfg.brand.cli_alias, cfg.brand.cli_alias
            ))
        },
    });

    if cfg!(target_os = "linux") && cfg.socket_mark > 0 && !runtime.is_container {
        let exe_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok().or(Some(p)))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| format!("~/.local/bin/{}", cfg.brand.slug));
        let mark_ok = crate::host::privilege::can_set_socket_mark(cfg.socket_mark);
        checks.push(DoctorCheck {
            category: "runtime".into(),
            name: "Transparent SO_MARK Capability (CAP_NET_ADMIN)".into(),
            status: if mark_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail: if mark_ok {
                format!(
                    "Active process can set SO_MARK=0x{:x} on upstream sockets (loop-free host transparent redirection ready).",
                    cfg.socket_mark
                )
            } else {
                format!(
                    "Process cannot set SO_MARK=0x{:x} (missing CAP_NET_ADMIN on {exe_path}); Transparent Host mode requires CAP_NET_ADMIN to prevent self-redirect loops.",
                    cfg.socket_mark
                )
            },
            remediation: if mark_ok {
                None
            } else {
                Some(format!("sudo setcap cap_net_admin+eip {exe_path}"))
            },
        });
    }

    checks.push(check_mode(
        "security",
        "Credentials Directory (0700)",
        &paths.creds_dir,
        0o700,
        format!("chmod 700 {}", paths.creds_dir.display()),
    ));
    if paths.token_file.exists() {
        checks.push(check_mode(
            "security",
            "Web UI Token Permissions (0600)",
            &paths.token_file,
            0o600,
            format!("chmod 600 {}", paths.token_file.display()),
        ));
    } else {
        checks.push(DoctorCheck {
            category: "security".into(),
            name: "Web UI Token".into(),
            status: CheckStatus::Info,
            detail: format!(
                "Will be generated on first start at {}",
                paths.token_file.display()
            ),
            remediation: None,
        });
    }
    if paths.ca_key.exists() {
        checks.push(check_mode(
            "security",
            "Root CA Private Key (0600)",
            &paths.ca_key,
            0o600,
            format!("chmod 600 {}", paths.ca_key.display()),
        ));
        if let Err(e) = fs::File::open(&paths.ca_key) {
            checks.push(DoctorCheck {
                category: "security".into(),
                name: "Root CA Key Readability".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "Cannot read {} ({e}) — likely owned by root from an earlier sudo run",
                    paths.ca_key.display()
                ),
                remediation: Some(format!(
                    "Run `sudo chown -R $USER:$USER {} {}` to restore ownership.",
                    paths.config_dir.display(),
                    paths.cache_dir.display()
                )),
            });
        }
    }

    let ca_exists = paths.ca_cert.exists() && paths.ca_key.exists();
    let ca_trust = crate::proxy::ca::probe_ca_trust_status(paths, &cfg.brand.slug);
    let has_os_store = crate::proxy::ca::has_supported_os_trust_store();
    checks.push(evaluate_os_ca_doctor_check(
        &paths.ca_cert,
        ca_exists,
        ca_trust.system_ca_path.as_deref(),
        runtime.is_container,
        has_os_store,
        &cfg.brand.cli_alias,
    ));

    if !runtime.is_container {
        let browsers_desc = if ca_trust.detected_browsers.is_empty() {
            "none detected".to_string()
        } else {
            ca_trust.detected_browsers.join(", ")
        };
        checks.push(DoctorCheck {
            category: "tls".into(),
            name: "Browser CA Tool (certutil)".into(),
            status: if ca_trust.certutil_available {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail: if let Some(ref cu) = ca_trust.certutil_path {
                format!("Available at {cu} (detected browsers: {browsers_desc})")
            } else {
                format!(
                    "Missing 'certutil' — cannot automatically populate browser NSS trust stores (detected browsers: {browsers_desc})"
                )
            },
            remediation: if ca_trust.certutil_available {
                None
            } else {
                Some(format!(
                    "{} (or run `sudo {} ca install --provision-tools`)",
                    ca_trust.certutil_install_cmd, cfg.brand.cli_alias
                ))
            },
        });

        let total_nss = ca_trust.trusted_nss_stores.len() + ca_trust.untrusted_nss_stores.len();
        let all_browsers_trusted =
            ca_exists && ca_trust.certutil_available && ca_trust.untrusted_nss_stores.is_empty();
        checks.push(DoctorCheck {
            category: "tls".into(),
            name: "Browser HTTPS Root CA Trust".into(),
            status: if all_browsers_trusted {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail: if !ca_trust.certutil_available {
                format!(
                    "Browser NSS stores cannot be inspected or populated without 'certutil' ({total_nss} target store(s) discovered)."
                )
            } else if all_browsers_trusted {
                format!(
                    "Trusted across all {} browser NSS store(s): {}",
                    ca_trust.trusted_nss_stores.len(),
                    ca_trust.trusted_nss_stores.join(", ")
                )
            } else {
                format!(
                    "Trusted in {}/{} browser NSS store(s); untrusted: {}",
                    ca_trust.trusted_nss_stores.len(),
                    total_nss,
                    ca_trust.untrusted_nss_stores.join(", ")
                )
            },
            remediation: if all_browsers_trusted {
                None
            } else if ca_trust.certutil_available {
                Some(format!(
                    "Click 'Trust System & Browsers CA' in Control Center or run `{} ca install` to populate all browser stores.",
                    cfg.brand.cli_alias
                ))
            } else {
                Some(format!(
                    "{} && sudo {} ca install",
                    ca_trust.certutil_install_cmd, cfg.brand.cli_alias
                ))
            },
        });
    }

    if !cfg.upstream_client_certs.is_empty() {
        for entry in &cfg.upstream_client_certs {
            let cert_p = Path::new(&entry.cert_file);
            let key_p = Path::new(&entry.key_file);
            if !cert_p.is_file() || !key_p.is_file() {
                checks.push(DoctorCheck {
                    category: "tls".into(),
                    name: format!("Upstream mTLS Identity ({})", entry.host),
                    status: CheckStatus::Info,
                    detail: format!(
                        "Pending enrolment (cert={}, key={}); using standard TLS until both files exist.",
                        entry.cert_file, entry.key_file
                    ),
                    remediation: None,
                });
            } else {
                let valid = crate::proxy::ProxyContext::build_tls_connector_with_alpn_and_insecure_and_client_cert(
                    Vec::new(),
                    cfg.upstream_insecure,
                    cert_p,
                    key_p,
                );
                match valid {
                    Ok(_) => {
                        checks.push(DoctorCheck {
                            category: "tls".into(),
                            name: format!("Upstream mTLS Identity ({})", entry.host),
                            status: CheckStatus::Pass,
                            detail: format!(
                                "Valid client certificate chain & private key ({}, {}).",
                                entry.cert_file, entry.key_file
                            ),
                            remediation: None,
                        });
                        checks.push(check_mode(
                            "security",
                            &format!("Upstream mTLS Key Permissions ({})", entry.host),
                            key_p,
                            0o600,
                            format!("chmod 600 {}", key_p.display()),
                        ));
                    }
                    Err(e) => checks.push(DoctorCheck {
                        category: "tls".into(),
                        name: format!("Upstream mTLS Identity ({})", entry.host),
                        status: CheckStatus::Fail,
                        detail: format!("Malformed client cert/key: {e}"),
                        remediation: Some(format!(
                            "Check PEM certificate/key pair at {} and {}",
                            entry.cert_file, entry.key_file
                        )),
                    }),
                }
            }
        }
    }

    match load_or_seed_policy(&paths.policy_file) {
        Ok((pol, _)) => {
            let errs = validate_policy(&pol);
            checks.push(DoctorCheck {
                category: "policy".into(),
                name: "Egress Policy (egress.yaml)".into(),
                status: if errs.is_empty() {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                detail: if errs.is_empty() {
                    format!(
                        "Valid (mode={}, {} service rules, block_direct_ip={}, sni_mismatch={})",
                        pol.mode,
                        pol.services.len(),
                        pol.mitigations.block_direct_ip,
                        pol.mitigations.enforce_sni_host_match
                    )
                } else {
                    format!("Validation errors: {}", errs.join("; "))
                },
                remediation: if errs.is_empty() {
                    None
                } else {
                    Some(format!(
                        "Fix policy syntax in {}",
                        paths.policy_file.display()
                    ))
                },
            });
        }
        Err(e) => checks.push(DoctorCheck {
            category: "policy".into(),
            name: "Egress Policy (egress.yaml)".into(),
            status: CheckStatus::Fail,
            detail: format!("Failed to load: {e}"),
            remediation: Some(format!(
                "Check YAML syntax in {}",
                paths.policy_file.display()
            )),
        }),
    }

    match load_or_seed_rules(&paths.rewrites_file) {
        Ok(rules) => {
            let enabled = rules.iter().filter(|r| r.enabled).count();
            checks.push(DoctorCheck {
                category: "rewrites".into(),
                name: "Match & Replace (rewrites.yaml)".into(),
                status: CheckStatus::Pass,
                detail: format!("{} total rules ({} enabled)", rules.len(), enabled),
                remediation: None,
            });
        }
        Err(e) => checks.push(DoctorCheck {
            category: "rewrites".into(),
            name: "Match & Replace (rewrites.yaml)".into(),
            status: CheckStatus::Fail,
            detail: format!("Failed to load: {e}"),
            remediation: Some(format!(
                "Check YAML syntax in {}",
                paths.rewrites_file.display()
            )),
        }),
    }

    let cache = paths.cache_stats();
    checks.push(DoctorCheck {
        category: "storage".into(),
        name: "XDG Cache Directory".into(),
        status: CheckStatus::Pass,
        detail: format!(
            "{} ({} files, {} bytes)",
            cache.cache_dir, cache.total_files, cache.total_bytes
        ),
        remediation: if cache.total_bytes > 500 * 1024 * 1024 {
            Some(format!(
                "Large cache (>500 MB); run `{} cache clean` to reclaim disk space.",
                cfg.brand.cli_alias
            ))
        } else {
            None
        },
    });

    let (eff, inst) = effective_runtime_config(cfg, paths);
    checks.push(DoctorCheck {
        category: "runtime".into(),
        name: "Running Instance (PID Lock)".into(),
        status: if inst.is_some() {
            CheckStatus::Pass
        } else {
            CheckStatus::Info
        },
        detail: match &inst {
            Some(i) => format!(
                "Running (PID {}, mode={}, binary={}, log={})",
                i.pid, i.mode, i.exe, i.log_file
            ),
            None => "No active PID-locked instance".into(),
        },
        remediation: None,
    });
    if let Some(ref i) = inst
        && !i.port_reassignments.is_empty() {
            let summary = i
                .port_reassignments
                .iter()
                .map(|r| format!("{}: {}->{}", r.service, r.requested, r.assigned))
                .collect::<Vec<_>>()
                .join(", ");
            checks.push(DoctorCheck {
                category: "network".into(),
                name: "Auto-Selected Ports".into(),
                status: CheckStatus::Info,
                detail: format!("Preferred port(s) were busy on host; active mapping: {summary}"),
                remediation: None,
            });
        }

    if !runtime.is_container {
        let svc = probe_service_status(cfg);
        let svc_label = if cfg!(target_os = "macos") {
            "launchd Service"
        } else {
            "Systemd Service"
        };
        let svc_remediation = if !svc.installed {
            if cfg!(target_os = "macos") {
                Some(format!(
                    "Optional: install auto-start LaunchAgent via `{} install --launchd --enable`.",
                    cfg.brand.cli_alias
                ))
            } else {
                Some(format!(
                    "Optional: install auto-start service via `{} install --systemd --enable` or `sudo {} install --systemd-system --enable`.",
                    cfg.brand.cli_alias, cfg.brand.cli_alias
                ))
            }
        } else if !svc.enabled {
            Some(format!("Enable auto-start via `{} service enable`.", cfg.brand.cli_alias))
        } else {
            None
        };
        checks.push(DoctorCheck {
            category: "runtime".into(),
            name: svc_label.into(),
            status: if svc.installed && svc.active {
                CheckStatus::Pass
            } else {
                CheckStatus::Info
            },
            detail: svc.summary,
            remediation: svc_remediation,
        });
    }

    let ui_up = tcp_open(&eff.ui_bind, eff.ui_port);
    let proxy_up = tcp_open(&eff.proxy_bind, eff.http_proxy_port);
    checks.push(DoctorCheck {
        category: "network".into(),
        name: "Daemon Listeners".into(),
        status: if ui_up && proxy_up {
            CheckStatus::Pass
        } else {
            CheckStatus::Info
        },
        detail: format!(
            "Web UI {}:{} ({}), HTTP Proxy {}:{} ({}), SOCKS5 :{}, Transparent :{}",
            eff.ui_bind,
            eff.ui_port,
            if ui_up { "listening" } else { "stopped" },
            eff.proxy_bind,
            eff.http_proxy_port,
            if proxy_up { "listening" } else { "stopped" },
            eff.socks5_port,
            eff.transparent_port
        ),
        remediation: if !ui_up {
            Some(format!("Start daemon via `{} start`.", eff.brand.cli_alias))
        } else {
            None
        },
    });

    let fw = fw_status(cfg);
    checks.push(DoctorCheck {
        category: "network".into(),
        name: "Kernel Firewall Backend".into(),
        status: if fw.backend == "none" {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        detail: format!(
            "{} (table={}, active={}) — {}",
            fw.backend, fw.table_name, fw.active, fw.detail
        ),
        remediation: None,
    });

    if !runtime.is_container && !cfg!(target_os = "macos") {
        let dns = sidecar_status(cfg, Some(paths));
        checks.push(DoctorCheck {
            category: "network".into(),
            name: "DNS Sidecar & systemd-resolved".into(),
            status: CheckStatus::Info,
            detail: format!(
                "runtime={}, sidecar_running={}, resolvectl={}, host_routed={}",
                dns.runtime.as_deref().unwrap_or("none"),
                dns.running,
                dns.host_dns.resolvectl_available,
                dns.host_dns.sinkhole_routed
            ),
            remediation: None,
        });
    }

    let sharkd_ok = SharkdBridge::is_available();
    let proto_bridge =
        SharkdBridge::new_with_protos(paths.captures_dir.clone(), Some(paths.protos_dir.clone()));
    let proto_files = proto_bridge.list_proto_files();
    checks.push(DoctorCheck {
        category: "tools".into(),
        name: "Wireshark sharkd (PCAP Tab & Tier 2 Deep Dissector)".into(),
        status: if sharkd_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        detail: if sharkd_ok {
            format!(
                "sharkd detected on host — PCAP tab and on-demand Tier 2 deep dissection (3,000+ protocols) active ({} custom .proto schema(s) in {})",
                proto_files.len(),
                paths.protos_dir.display()
            )
        } else {
            "sharkd not found — Glasstap remains 100% functional via fast Tier 1 Rust dissectors; Tier 2 Wireshark deep dissection & PCAP tree viewer are disabled until wireshark-common/tshark is installed.".into()
        },
        remediation: if sharkd_ok {
            None
        } else if cfg!(target_os = "macos") {
            Some("Install via `brew install wireshark` (provides sharkd) to enable on-demand Tier 2 Wireshark deep dissection.".into())
        } else {
            Some("Install via `sudo apt install tshark` (provides /usr/bin/sharkd) to enable on-demand Tier 2 Wireshark deep dissection.".into())
        },
    });
    checks.push(DoctorCheck {
        category: "tools".into(),
        name: "Custom Protobuf Schemas (Tier 2 sharkd)".into(),
        status: CheckStatus::Info,
        detail: if proto_files.is_empty() {
            format!(
                "0 custom .proto files in {} (drop .proto files here for automatic gRPC/Protobuf decoding in Tier 2 Wireshark deep dissection)",
                paths.protos_dir.display()
            )
        } else {
            format!(
                "{} custom .proto file(s) ready in {}: {}",
                proto_files.len(),
                paths.protos_dir.display(),
                proto_files.join(", ")
            )
        },
        remediation: None,
    });

    let ai_view = build_ai_config_view(&cfg.ai);
    if ai_view.decision.enabled {
        let key_ok = ai_view.decision.api_key_resolution.resolved;
        let acc_ok = ai_view.decision.provider != "cloudflare"
            || ai_view
                .decision
                .account_id
                .as_deref()
                .map(|a| a.trim().len() == 32 && a.trim().chars().all(|c| c.is_ascii_hexdigit()))
                .unwrap_or(false);
        let status = if key_ok && acc_ok && !ai_view.decision.model.trim().is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        };
        let mut detail = format!(
            "enabled (provider={}, model={}, {}, key={})",
            ai_view.decision.provider,
            if ai_view.decision.model.trim().is_empty() {
                "<unset>"
            } else {
                &ai_view.decision.model
            },
            if ai_view.decision.calibrated {
                "calibrated"
            } else {
                "uncalibrated"
            },
            ai_view.decision.api_key_resolution.source_label
        );
        if !acc_ok {
            detail.push_str(" · missing/invalid 32-hex Cloudflare account_id");
        }
        checks.push(DoctorCheck {
            category: "ai".into(),
            name: "AI Decision Engine".into(),
            status,
            detail,
            remediation: if status == CheckStatus::Pass {
                Some(format!("Run `{} doctor --probe` or `{} ai decision probe` to validate live provider connectivity.", cfg.brand.cli_alias, cfg.brand.cli_alias))
            } else {
                Some(format!("Configure provider/model/key in Web UI Control Center or config.yaml, or disable via `{} ai decision off`.", cfg.brand.cli_alias))
            },
        });
    } else {
        checks.push(DoctorCheck {
            category: "ai".into(),
            name: "AI Decision Engine".into(),
            status: CheckStatus::Info,
            detail: format!(
                "disabled (configured provider={}, model={}, key={})",
                ai_view.decision.provider,
                ai_view.decision.model,
                ai_view.decision.api_key_resolution.source_label
            ),
            remediation: Some(format!(
                "Enable via `{} ai decision on` or in Web UI Control Center.",
                cfg.brand.cli_alias
            )),
        });
    }

    if ai_view.llm.enabled {
        let auth_ok = match ai_view.llm.auth_mode {
            AuthMode::ApiKey => ai_view.llm.api_key_resolution.resolved,
            AuthMode::GoogleCredentials => {
                ai_view.llm.credentials_info.exists && ai_view.llm.credentials_info.error.is_none()
            }
        };
        let auth_desc = match ai_view.llm.auth_mode {
            AuthMode::ApiKey => format!("api_key={}", ai_view.llm.api_key_resolution.source_label),
            AuthMode::GoogleCredentials => {
                if let Some(ref err) = ai_view.llm.credentials_info.error {
                    format!("google_credentials error: {err}")
                } else {
                    format!(
                        "google_credentials={} ({}, project={})",
                        ai_view.llm.credentials_info.path,
                        ai_view
                            .llm
                            .credentials_info
                            .cred_type
                            .as_deref()
                            .unwrap_or("unknown"),
                        ai_view
                            .llm
                            .gcp_project_resolved
                            .as_deref()
                            .unwrap_or("<unset>")
                    )
                }
            }
        };
        let status = if auth_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        };
        checks.push(DoctorCheck {
            category: "ai".into(),
            name: "AI LLM Engine".into(),
            status,
            detail: format!(
                "enabled (api={}, model={}, endpoint={}, {})",
                ai_view.llm.api,
                if ai_view.llm.default_model.trim().is_empty() { "<unset>" } else { &ai_view.llm.default_model },
                ai_view.llm.base_url,
                auth_desc
            ),
            remediation: if status == CheckStatus::Pass {
                Some(format!("Run `{} doctor --probe` or `{} ai llm probe` to validate live model response.", cfg.brand.cli_alias, cfg.brand.cli_alias))
            } else {
                Some(format!("Set API key / Google credentials.json in Web UI Control Center or config.yaml, or disable via `{} ai llm off`.", cfg.brand.cli_alias))
            },
        });
    } else {
        checks.push(DoctorCheck {
            category: "ai".into(),
            name: "AI LLM Engine".into(),
            status: CheckStatus::Info,
            detail: format!(
                "disabled (api={}, auth={}, model={})",
                ai_view.llm.api,
                ai_view.llm.auth_mode,
                if ai_view.llm.default_model.trim().is_empty() {
                    "<unset>"
                } else {
                    &ai_view.llm.default_model
                }
            ),
            remediation: Some(format!(
                "Enable via `{} ai llm on` or in Web UI Control Center.",
                cfg.brand.cli_alias
            )),
        });
    }

    let manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let mut what_was_done = Vec::new();
    let mut drift_count = 0usize;
    for entry in &manifest.entries {
        let present = verify_manifest_entry(entry);
        let state_lbl = if present {
            "active"
        } else {
            "missing/reverted externally"
        };
        if !present {
            drift_count += 1;
        }
        what_was_done.push(format!(
            "[{}] {} ({}{})",
            entry.kind,
            entry.target,
            state_lbl,
            if entry.requires_root {
                ", privileged"
            } else {
                ""
            }
        ));
    }
    checks.push(DoctorCheck {
        category: "manifest".into(),
        name: "Tracked System Alterations (manifest.json)".into(),
        status: if drift_count == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        detail: if manifest.entries.is_empty() {
            "Clean host state — 0 tracked installations or system alterations.".into()
        } else {
            format!(
                "{} tracked item(s) recorded ({} drifted/missing externally)",
                manifest.entries.len(),
                drift_count
            )
        },
        remediation: if drift_count > 0 {
            Some(format!(
                "Run `{} doctor --fix` to drop stale records of items removed externally (or `{} install --aliases` to restore a removed shell helper block).",
                cfg.brand.cli_alias, cfg.brand.cli_alias
            ))
        } else {
            None
        },
    });

    // File Vault readiness across Linux, macOS, and Windows (outside container mode).
    {
        let root_bin = crate::vault::service::system_binary_path(&cfg.brand.slug);
        let alias_bin = crate::vault::service::system_alias_path(&cfg.brand.cli_alias);
        let root_bin_ok = root_bin.is_file()
            && crate::host::privilege::verify_root_owned_binary(&root_bin).is_ok();
        let alias_ok = if cfg.brand.cli_alias == cfg.brand.slug {
            root_bin_ok
        } else {
            alias_bin.exists()
                && crate::host::privilege::verify_root_owned_binary(&alias_bin).is_ok()
        };
        let root_bin_version = if root_bin_ok {
            crate::host::updater::detect_binary_version(&root_bin)
        } else {
            None
        };
        let cur_exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok().or(Some(p)))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| cfg.brand.cli_alias.clone());
        let vsvc = crate::vault::service::probe_vault_service_status(&cfg.brand.slug);
        let daemon_running = {
            #[cfg(unix)]
            {
                let obs = crate::vault::VaultPaths::system_default().observe_sock();
                obs.exists()
                    && match std::os::unix::net::UnixStream::connect(&obs) {
                        Ok(_) => true,
                        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
                    }
            }
            #[cfg(windows)]
            {
                use std::fs::OpenOptions;
                const ERROR_PIPE_BUSY: i32 = 231;
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(crate::vault::win_ipc::OBSERVE_PIPE_NAME)
                {
                    Ok(_) => true,
                    Err(e) => e.raw_os_error() == Some(ERROR_PIPE_BUSY),
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        };
        let windows_cldapi_exists = {
            #[cfg(windows)]
            {
                let sys_root =
                    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                Path::new(&sys_root).join(r"System32\cldapi.dll").is_file()
            }
            #[cfg(not(windows))]
            {
                false
            }
        };
        if let Some(vault_chk) = evaluate_vault_readiness_check(&VaultReadinessInput {
            is_windows: cfg!(windows),
            is_macos: cfg!(target_os = "macos"),
            is_container: runtime.is_container,
            slug: cfg.brand.slug.clone(),
            cli_alias: cfg.brand.cli_alias.clone(),
            app_version: APP_VERSION.to_string(),
            current_exe: cur_exe,
            root_bin_path: root_bin.display().to_string(),
            root_bin_ok,
            root_bin_version,
            alias_ok,
            service_installed: vsvc.installed,
            service_active: vsvc.active,
            service_unit_name: vsvc.unit_name,
            daemon_running,
            windows_cldapi_exists,
        }) {
            checks.push(vault_chk);
        }
    }

    // File Vault diagnostics: stale mounts, container /dev/fuse + NOPASSWD sudo boundary check.
    #[cfg(target_os = "linux")]
    {
        let stale = crate::vault::linux_fuse::find_stale_vault_mounts();
        if !stale.is_empty() {
            checks.push(DoctorCheck {
                category: "vault".into(),
                name: "File Vault Stale Mounts".into(),
                status: CheckStatus::Warn,
                detail: format!(
                    "{} stale FUSE vault mount(s) detected: {}",
                    stale.len(),
                    stale.join(", ")
                ),
                remediation: Some(format!(
                    "Run `sudo {} doctor --fix` to detach stale mounts while preserving 0700 backing stores.",
                    cfg.brand.cli_alias
                )),
            });
        }
        if runtime.is_container {
            let has_fuse = Path::new("/dev/fuse").exists();
            let nopasswd = crate::host::privilege::detect_nopasswd_sudo();
            if !has_fuse {
                checks.push(DoctorCheck {
                    category: "vault".into(),
                    name: "Container File Vault FUSE".into(),
                    status: CheckStatus::Info,
                    detail: "No /dev/fuse inside this container; in-container VFS mounting requires --device=/dev/fuse --cap-add=SYS_ADMIN (or use Host/Sidecar Vault mode).".into(),
                    remediation: Some("Run File Vault on the host or dedicated sidecar container with rslave mount propagation.".into()),
                });
            }
            if nopasswd {
                checks.push(DoctorCheck {
                    category: "vault".into(),
                    name: "Container NOPASSWD Sudo Boundary".into(),
                    status: CheckStatus::Warn,
                    detail: "Non-root user has passwordless sudo inside this container; same-container root does not isolate File Vault from local agents.".into(),
                    remediation: Some("Use Host/Sidecar File Vault mode for hard isolation, or start `_vault-daemon --confirm-pin`.".into()),
                });
            }
        }
    }

    let mut summary = DoctorSummary {
        pass: 0,
        warn: 0,
        fail: 0,
        info: 0,
    };
    for c in &checks {
        match c.status {
            CheckStatus::Pass => summary.pass += 1,
            CheckStatus::Warn => summary.warn += 1,
            CheckStatus::Fail => summary.fail += 1,
            CheckStatus::Info => summary.info += 1,
        }
    }

    DoctorReport {
        app_name: cfg.brand.app_name.clone(),
        version: APP_VERSION.to_string(),
        runtime,
        summary,
        checks,
        manifest_entries: manifest.entries,
        what_was_done,
    }
}

/// Execute live network probes against enabled AI Decision and/or AI LLM providers
/// when credentials are present, appending readable diagnostics + verbose provider errors.
pub async fn append_ai_live_probes(report: &mut DoctorReport, cfg: &AppConfig) {
    let ai_view = build_ai_config_view(&cfg.ai);

    if cfg.ai.decision.enabled && ai_view.decision.api_key_resolution.resolved {
        let probe = probe_decision_eval(&cfg.ai.decision, None, None).await;
        if probe.ok {
            report.checks.push(DoctorCheck {
                category: "ai".into(),
                name: "AI Decision Live Probe".into(),
                status: CheckStatus::Pass,
                detail: format!("{} [{} -> {}]", probe.summary, probe.provider, probe.model),
                remediation: None,
            });
        } else {
            let mut detail = format!(
                "{} [{} -> {} @ {}]",
                probe.error.as_deref().unwrap_or(&probe.summary),
                probe.provider,
                probe.model,
                probe.request_url
            );
            if let Some(ref raw) = probe.raw_response
                && !raw.is_empty() {
                    let clip: String = raw.chars().take(600).collect();
                    detail.push_str(&format!(" | provider_body: {clip}"));
                }
            report.checks.push(DoctorCheck {
                category: "ai".into(),
                name: "AI Decision Live Probe".into(),
                status: CheckStatus::Fail,
                detail,
                remediation: Some(format!(
                    "Verify decision provider/model/key via `{} ai decision probe --verbose` or Web UI Control Center.",
                    cfg.brand.cli_alias
                )),
            });
        }
    }

    let llm_creds_ok = match cfg.ai.llm.auth_mode {
        AuthMode::ApiKey => ai_view.llm.api_key_resolution.resolved,
        AuthMode::GoogleCredentials => {
            ai_view.llm.credentials_info.exists && ai_view.llm.credentials_info.error.is_none()
        }
    };
    if cfg.ai.llm.enabled && llm_creds_ok {
        let probe = if !cfg.ai.llm.default_model.trim().is_empty() {
            ping_llm_model(&cfg.ai.llm, None).await
        } else {
            probe_llm_connection(&cfg.ai.llm).await
        };
        if probe.ok {
            report.checks.push(DoctorCheck {
                category: "ai".into(),
                name: "AI LLM Live Probe".into(),
                status: CheckStatus::Pass,
                detail: format!("{} [{} · {}]", probe.summary, probe.api, probe.request_url),
                remediation: None,
            });
        } else {
            let mut detail = format!(
                "{} [{} @ {}]",
                probe.error.as_deref().unwrap_or(&probe.summary),
                probe.api,
                probe.request_url
            );
            if let Some(ref raw) = probe.raw_response
                && !raw.is_empty() {
                    let clip: String = raw.chars().take(600).collect();
                    detail.push_str(&format!(" | provider_body: {clip}"));
                }
            report.checks.push(DoctorCheck {
                category: "ai".into(),
                name: "AI LLM Live Probe".into(),
                status: CheckStatus::Fail,
                detail,
                remediation: Some(format!(
                    "Verify LLM endpoint/model/credentials via `{} ai llm probe --verbose` or Web UI Control Center.",
                    cfg.brand.cli_alias
                )),
            });
        }
    }

    recompute_summary(report);
}

fn recompute_summary(report: &mut DoctorReport) {
    let mut summary = DoctorSummary {
        pass: 0,
        warn: 0,
        fail: 0,
        info: 0,
    };
    for c in &report.checks {
        match c.status {
            CheckStatus::Pass => summary.pass += 1,
            CheckStatus::Warn => summary.warn += 1,
            CheckStatus::Fail => summary.fail += 1,
            CheckStatus::Info => summary.info += 1,
        }
    }
    report.summary = summary;
}

fn check_mode(
    category: &str,
    name: &str,
    path: &Path,
    #[cfg_attr(not(unix), allow(unused_variables))]
    expected_mode: u32,
    #[cfg_attr(not(unix), allow(unused_variables))]
    remediation: String,
) -> DoctorCheck {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                if mode == expected_mode {
                    DoctorCheck {
                        category: category.into(),
                        name: name.into(),
                        status: CheckStatus::Pass,
                        detail: format!("{} (mode {:04o})", path.display(), mode),
                        remediation: None,
                    }
                } else {
                    DoctorCheck {
                        category: category.into(),
                        name: name.into(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "{} has mode {:04o}, expected {:04o}",
                            path.display(),
                            mode,
                            expected_mode
                        ),
                        remediation: Some(remediation),
                    }
                }
            }
            Err(e) => DoctorCheck {
                category: category.into(),
                name: name.into(),
                status: CheckStatus::Fail,
                detail: format!("Cannot stat {}: {e}", path.display()),
                remediation: Some(remediation),
            },
        }
    }
    #[cfg(not(unix))]
    {
        DoctorCheck {
            category: category.into(),
            name: name.into(),
            status: CheckStatus::Info,
            detail: path.display().to_string(),
            remediation: None,
        }
    }
}

fn tcp_open(host: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let probe_host = if host == "0.0.0.0" { "127.0.0.1" } else { host };
    let Ok(addr) = format!("{probe_host}:{port}").parse() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

/// Drops manifest entries whose target was removed or reverted outside of us, so the manifest
/// matches the host again. Nothing on the host is touched: only stale records are forgotten.
pub fn prune_drifted_manifest_entries(
    cfg: &crate::config::AppConfig,
    paths: &crate::config::AppPaths,
) -> anyhow::Result<Vec<String>> {
    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let mut pruned = Vec::new();
    manifest.entries.retain(|e| {
        if verify_manifest_entry(e) {
            true
        } else {
            pruned.push(format!("[{}] {}", e.kind, e.target));
            false
        }
    });
    if !pruned.is_empty() {
        manifest.save(&paths.manifest_file)?;
    }
    Ok(pruned)
}

pub(crate) fn verify_manifest_entry(entry: &ManifestEntry) -> bool {
    match entry.kind {
        AlterationKind::Binary
        | AlterationKind::Symlink
        | AlterationKind::Completion
        | AlterationKind::SystemdUnit
        | AlterationKind::LaunchdPlist
        | AlterationKind::OpenrcService
        | AlterationKind::RunitService
        | AlterationKind::PolkitPolicy
        | AlterationKind::SystemCa
        | AlterationKind::VaultBacking
        | AlterationKind::VaultSystemdUnit
        | AlterationKind::VaultLaunchdPlist => {
            let p = Path::new(&entry.target);
            p.exists() || p.symlink_metadata().is_ok()
        }
        AlterationKind::BrowserCa => Path::new(&entry.target).join("cert9.db").is_file(),
        AlterationKind::ShellBlock => {
            let marker = entry
                .meta
                .get("marker_start")
                .map(String::as_str)
                .unwrap_or(concat!("# >>> ", env!("BRAND_SLUG"), " >>>"));
            fs::read_to_string(&entry.target)
                .map(|s| s.contains(marker))
                .unwrap_or(false)
        }
        AlterationKind::EnvProfile => {
            if entry.meta.get("type").map(String::as_str) == Some("rc_block") {
                let marker = entry
                    .meta
                    .get("marker_start")
                    .map(String::as_str)
                    .unwrap_or(concat!("# BEGIN ", env!("BRAND_ENV_PREFIX"), " CA"));
                fs::read_to_string(&entry.target)
                    .map(|s| s.contains(marker))
                    .unwrap_or(false)
            } else {
                Path::new(&entry.target).is_file()
            }
        }
        AlterationKind::CronJob => Command::new("crontab")
            .arg("-l")
            .output()
            .map(|o| {
                let txt = String::from_utf8_lossy(&o.stdout);
                o.status.success()
                    && txt.contains(concat!("# >>> ", env!("BRAND_SLUG"), " >>>"))
            })
            .unwrap_or(false),
        AlterationKind::Firewall => {
            if entry.meta.get("backend").map(String::as_str) == Some("nftables") {
                let tbl = entry.target.trim_start_matches("inet ");
                Command::new("nft")
                    .args(["list", "table", "inet", tbl])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(true)
            } else if entry.meta.get("backend").map(String::as_str) == Some("iptables") {
                let chain = entry.target.trim_start_matches("nat/");
                Command::new("iptables")
                    .args(["-t", "nat", "-C", "OUTPUT", "-p", "tcp", "-j", chain])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(true)
            } else {
                true
            }
        }
        AlterationKind::DnsContainer => match entry.meta.get("runtime") {
            // A tracked sidecar container that no longer exists or is stuck in an orphan
            // non-runnable state is drift (e.g. removed by hand or aborted create).
            Some(rt) => Command::new(rt)
                .args(["inspect", "-f", "{{.State.Status}}", &entry.target])
                .output()
                .map(|o| {
                    o.status.success()
                        && !matches!(
                            String::from_utf8_lossy(&o.stdout).trim(),
                            "created" | "dead" | "removing"
                        )
                })
                .unwrap_or(true),
            None => true,
        },
        AlterationKind::DnsRoute => true,
    }
}
