mod ai;
mod brand;
mod collector;
mod config;
mod dissectors;
mod dns;
mod fingerprints;
mod host;
mod policy;
mod proc_map;
mod proxy;
mod rewrite;
mod router;
mod sharkd;
mod time_util;
mod vault;
mod web;

#[cfg(test)]
mod tests;

use crate::ai::semantic::{
    SemanticEvalContext, load_or_seed_semantic_rules, spawn_semantic_decision_worker,
};
use crate::brand::{BuildInfo, CHANGELOG_MD, render_banner};
use crate::collector::FlowCollector;
use crate::config::{
    AppConfig, AppPaths, DnsProvider, LoggingMode, load_config_best_effort, load_or_init_config,
    parse_port_list, save_config,
};
use crate::dissectors::load_or_seed_custom_rules;
use crate::fingerprints::load_or_seed_fingerprints;
use crate::dns::{
    disable_sidecar, dns_creds_path, enable_sidecar, read_dns_password, sidecar_status,
};
use crate::host::dns::detect_default_interface;
use crate::host::doctor::{CheckStatus, append_ai_live_probes, run_doctor};
use crate::host::firewall::{current_uid, disable_transparent, status as fw_status};
use crate::host::installer::{
    InstallOptions, check_uninstall_vault_guard, install_binary, manifest_has_privileged_entries,
    rollback_runtime_alterations, uninstall_elevation_cli_hint,
    uninstall_from_manifest_with_options,
};
use crate::host::instance::{
    InstanceInfo, TeeLogWriter, bind_listener_with_fallback, check_start_conflict,
    effective_runtime_config, probe_service_status, remove_instance_lock, service_control,
    show_logs, spawn_background_daemon, stop_running_instance, write_instance_lock,
};
use crate::host::manifest::{
    RuntimePortsSnapshot, SystemManifest, clear_runtime_ports, record_runtime_ports,
};
use crate::host::privilege::{PrivilegedOp, RuntimeContext, execute_direct, execute_privileged};
use crate::host::updater::{
    check_for_update, detect_binary_version, is_newer_semver, resolve_update_target_path,
    update_from_local_binary, upgrade_from_github_release,
};
use crate::policy::load_or_seed_policy;
use crate::proc_map::ProcessMapper;
use crate::proxy::ca::CaAuthority;
use crate::proxy::{ProxyContext, ProxySupervisor};
use crate::rewrite::{
    RewriteRule, atomic_save_rules, dry_run_test as rewrite_dry_run_test, load_or_seed_rules,
    normalize_rule,
};
use crate::sharkd::SharkdBridge;
use crate::web::{AppState, build_router, load_or_create_token, rotate_token};
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};
use std::collections::HashSet;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = env!("BRAND_SLUG"),
    version = env!("APP_VERSION"),
    about = env!("BRAND_TAGLINE"),
    long_about = None
)]
struct Cli {
    /// Optional path to config.yaml
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Override durable config directory (~/.config/<slug>)
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,

    /// Override ephemeral cache directory (~/.cache/<slug>)
    #[arg(long, global = true)]
    cache_dir: Option<PathBuf>,

    /// Suppress ASCII startup banner
    #[arg(long, global = true)]
    no_banner: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start Web UI & L7 Proxy (Plane 1; foreground by default, -d for background, --service for systemd; File Vault uses `vault service` / `vault start`)
    Start {
        /// Run detached in the background (logs written to ~/.cache/<slug>/logs/daemon.log)
        #[arg(short = 'd', long)]
        daemon: bool,
        /// Start via the installed systemd service instead of running inline
        #[arg(long)]
        service: bool,
        /// Start Web UI without activating proxy listeners immediately
        #[arg(long)]
        no_proxy: bool,
        /// Enable kernel transparent redirection while running (cleaned up on Ctrl-C)
        #[arg(long)]
        transparent: bool,
        /// Include bridged Docker/Podman containers when --transparent is set
        #[arg(long)]
        containers: bool,
        /// Override Web UI bind address (e.g. 127.0.0.1 or 0.0.0.0 inside containers)
        #[arg(long)]
        ui_bind: Option<String>,
        /// Override Web UI listen port
        #[arg(long)]
        ui_port: Option<u16>,
        /// Override HTTP/HTTPS proxy port
        #[arg(long)]
        http_port: Option<u16>,
        /// Override SOCKS5 proxy port (0 disables)
        #[arg(long)]
        socks_port: Option<u16>,
        /// Override transparent proxy port (0 disables)
        #[arg(long)]
        transparent_port: Option<u16>,
        /// Comma-separated TCP destination ports to intercept in transparent mode (e.g. 80,443,8443,9443)
        #[arg(long)]
        intercept_ports: Option<String>,
        /// Catch-all mode: intercept ALL outbound TCP ports and auto-passthrough non-HTTP traffic
        #[arg(long)]
        all_ports: bool,
        /// Override logging mode (flagged | memory | full)
        #[arg(long)]
        logging: Option<String>,
        /// Override consecutive TLS accept failures before auto-passthrough (0 disables)
        #[arg(long)]
        tls_fail_threshold: Option<u32>,
        /// Fail immediately if any requested port is occupied instead of auto-selecting an available port
        #[arg(long)]
        strict_ports: bool,
    },
    /// Stop the running proxy/Web UI daemon or OS service (File Vault is managed separately via `vault stop`)
    Stop,
    /// Restart the running proxy/Web UI daemon or OS service (reports File Vault service state if installed)
    Restart {
        /// Start detached in background if no systemd service is installed
        #[arg(short = 'd', long, default_value_t = true)]
        daemon: bool,
    },
    /// Show proxy/Web UI instance, OS service, File Vault daemon & service, routing, DNS, and CA status
    Status,
    /// Print or open the authenticated Web Inspector URL (:8090; File Vault approval console uses `vault panel`)
    #[command(visible_alias = "ui")]
    Panel {
        /// Print the authenticated URL without opening a browser window
        #[arg(long)]
        no_open: bool,
        /// Print only the raw authenticated URL (for scripts)
        #[arg(long)]
        url_only: bool,
    },
    /// Show or follow proxy daemon / OS service / violation / rewrite logs (File Vault audit uses `vault audit`)
    #[command(alias = "log")]
    Logs {
        /// Follow log output continuously (like tail -f / journalctl -f)
        #[arg(short = 'f', long)]
        follow: bool,
        /// Number of recent lines to display
        #[arg(short = 'n', long, default_value_t = 80)]
        lines: usize,
        /// Log source: auto (service if active else daemon) | daemon | service | violations | rewrites
        #[arg(long, default_value = "auto")]
        source: String,
    },
    /// Manage installed proxy/Web UI OS service lifecycle (also reports File Vault Plane 2 service state)
    Service {
        #[arg(value_enum)]
        action: ServiceAction,
        /// Target system-wide unit (/etc/systemd/system) instead of user unit
        #[arg(long)]
        system: bool,
    },
    /// Switch host routing mode instantaneously
    Mode {
        #[arg(value_enum)]
        target: RoutingTarget,
        /// Also intercept bridged Docker/Podman containers (transparent mode)
        #[arg(long)]
        containers: bool,
        /// Comma-separated TCP destination ports to intercept (e.g. 80,443,8443,9443)
        #[arg(long)]
        intercept_ports: Option<String>,
        /// Catch-all mode: intercept ALL outbound TCP ports with automatic non-HTTP passthrough
        #[arg(long)]
        all_ports: bool,
    },
    /// Manage optional Layer-2 DNS sinkhole sidecar (AdGuard Home or Pi-hole v6)
    Dns {
        #[command(subcommand)]
        action: DnsCmd,
    },
    /// Manage Root CA certificate & host trust store
    Ca {
        #[command(subcommand)]
        action: CaCmd,
    },
    /// Print shell export/unset statements for explicit proxy mode
    Env {
        /// Unset proxy environment variables instead of exporting them
        #[arg(long)]
        unset: bool,
    },
    /// Run a single command routed through the local proxy with CA trust injected
    Run {
        /// Proceed even if no Glasstap daemon appears active
        #[arg(long)]
        allow_stopped: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Show or rotate the persistent 0600 Web UI bearer token
    Token {
        #[command(subcommand)]
        action: TokenCmd,
    },
    /// Install binary, CLI alias, completions, optional proxy service, and optional root-owned File Vault service
    Install {
        /// Install into /usr/local/bin instead of ~/.local/bin
        #[arg(long)]
        system: bool,
        /// Install into a custom binary directory (e.g. ~/.local/bin or /opt/bin)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Register integrations & manifest without re-copying the binary if already present
        #[arg(long)]
        no_copy: bool,
        /// Add guarded shell helper aliases to ~/.bash_aliases
        #[arg(long)]
        aliases: bool,
        /// Install a systemd user service (~/.config/systemd/user)
        #[arg(long)]
        systemd: bool,
        /// Install a hardened systemd system service with CAP_NET_ADMIN (/etc/systemd/system, requires sudo)
        #[arg(long)]
        systemd_system: bool,
        /// Install a macOS launchd LaunchAgent (or LaunchDaemon with --system)
        #[arg(long)]
        launchd: bool,
        /// Install an OpenRC init service (/etc/init.d/<slug>)
        #[arg(long)]
        openrc: bool,
        /// Install a runit service (/etc/sv/<slug>)
        #[arg(long)]
        runit: bool,
        /// Install an @reboot cron autostart entry
        #[arg(long)]
        cron: bool,
        /// Auto-detect and configure the host's native autostart backend (systemd/launchd/openrc/runit/cron)
        #[arg(long)]
        autostart: bool,
        /// Immediately enable & start the configured autostart service
        #[arg(long)]
        enable: bool,
        /// Install a Polkit desktop policy for seamless GUI prompts (requires sudo)
        #[arg(long)]
        polkit: bool,
        /// Also install and trust Root CA across OS + browser NSS stores + tool env profiles
        #[arg(long)]
        trust_ca: bool,
        /// Auto-install missing browser CA dependency ('certutil' / libnss3-tools) if needed
        #[arg(long)]
        provision_tools: bool,
        /// Also install & start the separate root-owned File Vault daemon service (Linux systemd / macOS launchd; requires sudo)
        #[arg(long)]
        vault_service: bool,
        /// Skip interactive update/reinstall confirmation prompts
        #[arg(short = 'y', long = "yes")]
        yes: bool,
    },
    /// Uninstall using ~/.config/<slug>/manifest.json to cleanly roll back every alteration
    Uninstall {
        /// Keep ephemeral cache directory (~/.cache/<slug>)
        #[arg(long)]
        keep_cache: bool,
        /// Also purge durable config, creds, and manifest (~/.config/<slug>)
        #[arg(long)]
        purge: bool,
        /// Explicitly unprotect and restore all active File Vaults before uninstalling
        #[arg(long)]
        unprotect_vaults: bool,
    },
    /// Roll back active runtime system alterations (firewall, DNS route/sidecar) from manifest
    Rollback {
        /// Also remove the installed system Root CA trust store entry
        #[arg(long)]
        include_ca: bool,
    },
    /// Inspect tracked host installations and system alterations in manifest.json
    Manifest {
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect or clean host cache (packets, logs, archived flows, scratch)
    Cache {
        #[command(subcommand)]
        action: CacheCmd,
    },
    /// Emit shell completion script to stdout
    Completions {
        #[arg(value_enum)]
        shell: ShellArg,
    },
    /// Run comprehensive diagnostics on environment, permissions, rules, ports, manifest, and AI engines
    Doctor {
        /// Emit structured JSON report
        #[arg(long)]
        json: bool,
        /// Run live network probes against enabled AI Decision and/or AI LLM providers
        #[arg(long, alias = "ai-probe")]
        probe: bool,
        /// Drop manifest records of items that were removed or reverted externally
        #[arg(long)]
        fix: bool,
    },
    /// Manage Match & Replace and Find & Block rules in rewrites.yaml
    #[command(
        visible_alias = "rewrite",
        visible_alias = "rules",
        visible_alias = "rule"
    )]
    Rewrites {
        #[command(subcommand)]
        action: RewritesCmd,
    },
    /// List, apply, unapply, add, or remove egress telemetry templates in egress.yaml
    #[command(visible_alias = "fixture", visible_alias = "templates", visible_alias = "template")]
    Fixtures {
        #[command(subcommand)]
        action: FixturesCmd,
    },
    /// List, enable, disable, or add/remove modular L7 protocol dissectors
    #[command(visible_alias = "dissector")]
    Dissectors {
        #[command(subcommand)]
        action: DissectorsCmd,
    },
    /// Manage and live-probe the AI Decision and Unified LLM backbone
    Ai {
        #[command(subcommand)]
        action: AiCmd,
    },
    /// Print version, build hash, runtime context, and target metadata
    Version {
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Check for updates or atomically upgrade from GitHub Releases (or a local binary)
    Update {
        /// Check GitHub Releases API without modifying the installed binary
        #[arg(long)]
        check: bool,
        /// Atomically replace installed binary from a local ELF/Mach-O binary path
        #[arg(long)]
        from_local: Option<PathBuf>,
        /// Skip interactive confirmation prompts when upgrading
        #[arg(short = 'y', long = "yes")]
        yes: bool,
    },
    /// Export captured HTTP/HTTPS flows (supports HAR 1.2)
    Export {
        /// Export format: har
        #[arg(long, default_value = "har")]
        format: String,
        /// Write output to a file path instead of stdout
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Maximum number of flows to export
        #[arg(short = 'n', long, default_value_t = 300)]
        limit: usize,
        /// Optional host filter
        #[arg(long)]
        host: Option<String>,
        /// Optional process filter
        #[arg(long)]
        process: Option<String>,
        /// Optional verdict filter (ALLOWED, BLOCKED, SINKHOLED, REWRITTEN, DLP_ALERT)
        #[arg(long)]
        verdict: Option<String>,
        /// Include unmasked secrets (default masks secrets for safe sharing)
        #[arg(long)]
        unmasked: bool,
    },
    /// Display brand identity, version, build metadata, and changelog
    About,
    /// Run headless container router mode (transparent proxy + optional DNS forwarder + flows.jsonl)
    #[command(visible_alias = "router-mode")]
    Router(crate::router::RouterArgs),
    /// Manage the fail-closed Read+Write File Vault (protect/unprotect files & folders, panel, watch, rules, audit)
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },
    /// Internal strictly-typed helper invoked via Polkit (pkexec) — never accepts shell strings
    #[command(hide = true, name = "_privileged")]
    InternalPrivileged {
        #[command(subcommand)]
        op: PrivilegedCliOp,
    },
    /// Internal elevated File Vault daemon owning :8091, admin.sock, observe.sock, and VFS mounts
    #[command(hide = true, name = "_vault-daemon")]
    InternalVaultDaemon {
        #[arg(long)]
        ui_bind: Option<String>,
        #[arg(long)]
        ui_port: Option<u16>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        run_dir: Option<PathBuf>,
        #[arg(long)]
        observe_gid: Option<u32>,
        #[arg(long)]
        timeout_secs: Option<u64>,
        #[arg(long)]
        confirm_pin: Option<String>,
        #[arg(long)]
        expected_admin_uid: Option<u32>,
    },
    /// Internal unprivileged Linux D-Bus notification helper (runs in desktop user session)
    #[command(hide = true, name = "_vault-notify")]
    InternalVaultNotify {
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: String,
        #[arg(long, default_value_t = 65)]
        timeout_secs: u64,
    },
}

#[derive(Subcommand, Debug)]
enum VaultCmd {
    /// Protect a folder or single file in the fail-closed File Vault
    Protect {
        /// Target folder or single regular file to protect
        path: PathBuf,
        /// Vault access mode: rw (read+write) or ro (read-only)
        #[arg(long, default_value = "rw")]
        mode: String,
        /// Hide directory filenames and mask paths in :8090 observe telemetry
        #[arg(long)]
        hide_names: bool,
        /// Force on-volume ChaCha20-Poly1305 AEAD encrypted backing (auto-enabled for USB/FAT32/exFAT)
        #[arg(long)]
        encrypted: bool,
    },
    /// Unmount and losslessly restore a protected vault back to plain files
    Unprotect {
        /// Vault ID (vlt_...) or original path
        target: String,
    },
    /// Alias for `vault start` in the foreground (Ctrl+C unmounts fail-closed; prefer `vault service install` for persistent use)
    Up {
        #[arg(long)]
        ui_bind: Option<String>,
        #[arg(long)]
        ui_port: Option<u16>,
        #[arg(long)]
        confirm_pin: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        run_dir: Option<PathBuf>,
    },
    /// Start an ephemeral File Vault daemon session (foreground or -d; prefer `vault service install` for persistent boot-time service)
    Start {
        #[arg(short = 'd', long)]
        daemon: bool,
        #[arg(long)]
        ui_bind: Option<String>,
        #[arg(long)]
        ui_port: Option<u16>,
        #[arg(long)]
        confirm_pin: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        run_dir: Option<PathBuf>,
    },
    /// Stop the File Vault daemon fail-closed (detaches mounts, keeps backing locked)
    Stop,
    /// Show File Vault daemon status, mounted vaults, and pending count
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Elevate and mint a one-time 60s #vault_token URL for the isolated :8091 Approval Console
    Panel {
        /// Open the minted URL in the default browser
        #[arg(long)]
        open: bool,
    },
    /// Headless interactive terminal approval stream (zero browser or desktop required)
    Watch {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        run_dir: Option<PathBuf>,
    },
    /// List currently pending file access approval requests (elevated)
    List,
    /// Approve or deny a pending file access request from the CLI (elevated)
    Decide {
        /// Request ID (vreq_...)
        id: String,
        /// Decision: allow | deny
        decision: String,
        /// Grant an ephemeral lease (e.g. 5m, 300s)
        #[arg(long)]
        lease: Option<String>,
        /// Persist a SHA-256 bound rule in rules.yaml
        #[arg(long)]
        remember: bool,
        /// Explicitly override general-purpose interpreter guard for persistent allow rules
        #[arg(long)]
        force_interpreter: bool,
    },
    /// List persistent SHA-256 vault rules (elevated)
    Rules,
    /// Remove a persistent vault rule by ID (elevated)
    Unrule {
        /// Rule ID (rule_...)
        id: String,
    },
    /// Show recent File Vault audit entries (read-only observe.sock)
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Install or remove the persistent OS File Vault daemon service (systemd / launchd)
    Service {
        #[command(subcommand)]
        action: VaultServiceCmd,
    },
}

#[derive(Subcommand, Debug)]
enum VaultServiceCmd {
    Install,
    Uninstall,
}

#[derive(Subcommand, Debug)]
enum PrivilegedCliOp {
    FirewallEnable {
        #[arg(long)]
        proxy_uid: u32,
        #[arg(long)]
        containers: bool,
        #[arg(long)]
        transparent_port: u16,
        #[arg(long)]
        intercept_ports: Option<String>,
        #[arg(long)]
        all_ports: bool,
    },
    FirewallDisable,
    CaInstall {
        #[arg(long)]
        provision_tools: bool,
    },
    CaUninstall,
    CaRotate,
    DnsRoute {
        #[arg(long)]
        dns_ip: IpAddr,
        #[arg(long, default_value_t = 53)]
        dns_port: u16,
        #[arg(long)]
        interface: String,
    },
    DnsRevert {
        #[arg(long)]
        interface: String,
    },
    Rollback {
        #[arg(long)]
        include_ca: bool,
    },
    UninstallPrivileged {
        #[arg(long)]
        unprotect_vaults: bool,
    },
    VaultProtect {
        #[arg(long)]
        target: PathBuf,
        #[arg(long, default_value = "rw")]
        mode: String,
        #[arg(long)]
        hide_names: bool,
        #[arg(long)]
        encrypted: bool,
    },
    VaultUnprotect {
        #[arg(long)]
        target: String,
    },
    VaultMintSession,
    VaultListPending,
    VaultDecide {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        lease_secs: Option<u64>,
        #[arg(long)]
        force_interpreter: bool,
    },
    VaultRules,
    VaultRuleRemove {
        #[arg(long)]
        rule_id: String,
    },
    VaultStop,
    VaultServiceInstall {
        #[arg(long)]
        observe_gid: Option<u32>,
    },
    VaultServiceUninstall,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum RoutingTarget {
    Off,
    Proxy,
    Transparent,
    Portal,
}

#[derive(Subcommand, Debug)]
enum DnsCmd {
    /// Start DNS sidecar and optionally route host DNS via systemd-resolved
    On {
        /// Provider: adguard (default) or pihole
        #[arg(long, default_value = "adguard")]
        provider: String,
        /// Start container without altering host systemd-resolved
        #[arg(long)]
        no_route: bool,
    },
    /// Stop DNS sidecar and revert host DNS to DHCP defaults
    Off,
    /// Show DNS sidecar and host resolver status
    Status,
    /// Show DNS sidecar Admin UI URL and provisioned password (Pi-hole)
    #[command(visible_alias = "password")]
    Creds,
}

#[derive(Subcommand, Debug)]
enum CaCmd {
    /// Print path to Root CA certificate (generating it if missing)
    Path,
    /// Show OS & browser Root CA trust status and certutil availability
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Install Root CA into OS system store and all detected browser NSS stores
    Install {
        /// Auto-install 'certutil' (libnss3-tools / nss-tools) if missing on this system
        #[arg(long)]
        provision_tools: bool,
    },
    /// Remove Root CA from OS system store and all browser NSS stores
    Uninstall,
    /// Generate a fresh Root CA with the current brand identity (backing up existing CA)
    Rotate,
}

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand, Debug)]
pub(crate) enum RewritesCmd {
    /// List all Match & Replace / Block rules in rewrites.yaml
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add a Match & Replace or Find & Block rule (live-reloads running daemon)
    Add {
        /// Rule name (auto-generated from pattern if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Optional description
        #[arg(long, default_value = "")]
        description: String,
        /// Rule action: 'replace' | 'block' | 'sinkhole' | 'respond'
        #[arg(long, default_value = "replace")]
        action: String,
        /// Shorthand for --action block
        #[arg(long)]
        block: bool,
        /// Shorthand for --action sinkhole (local 200 OK synthetic reply)
        #[arg(long)]
        sinkhole: bool,
        /// HTTP status code when --action respond (default: 200)
        #[arg(long)]
        status: Option<u16>,
        /// Response header 'Key: Value' when --action respond (repeatable)
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Inline response body when --action respond
        #[arg(long)]
        body: Option<String>,
        /// Read response body from a file when --action respond
        #[arg(long)]
        body_file: Option<PathBuf>,
        /// Pattern to match (substring, regex, hex bytes, or base64)
        #[arg(long)]
        pattern: String,
        /// Replacement string/hex/base64 (used when action=replace)
        #[arg(long, default_value = "")]
        replacement: String,
        /// Direction: request | response | both (defaults to 'both' for --block, 'request' for replace)
        #[arg(long)]
        direction: Option<String>,
        /// Selectable input(s) to scan: any | uri | url_path | headers | body | comma-separated e.g. 'uri,body' (defaults to 'any' for --block, 'body' for replace)
        #[arg(long)]
        part: Option<String>,
        /// Match type: plain | regex | hex | base64
        #[arg(long, default_value = "plain")]
        match_type: String,
        /// Case-insensitive matching
        #[arg(long)]
        ignore_case: bool,
        /// Max replacements per payload (0 = all)
        #[arg(long, default_value_t = 0)]
        max_replacements: usize,
        /// Optional process scope filter (e.g. 'qa' or 'node')
        #[arg(long, default_value = "")]
        process: String,
        /// Optional host/domain scope filter (e.g. '*.example.com')
        #[arg(long, default_value = "")]
        host: String,
        /// Optional URI path scope filter
        #[arg(long, default_value = "")]
        path: String,
        /// Save rule in staged (disabled) state instead of active
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove a rule by its ID (e.g. rw-1234abcd) or exact name
    #[command(visible_alias = "delete", visible_alias = "rm")]
    Remove {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Enable a staged/disabled rule by ID or exact name
    Enable {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Disable (stage) an active rule by ID or exact name
    Disable {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Dry-run test a pattern against sample text without saving
    Test {
        #[arg(long)]
        pattern: String,
        #[arg(long, default_value = "replace")]
        action: String,
        #[arg(long)]
        block: bool,
        #[arg(long, default_value = "")]
        replacement: String,
        #[arg(long, default_value = "plain")]
        match_type: String,
        #[arg(long)]
        ignore_case: bool,
        #[arg(long)]
        sample: String,
        #[arg(long, default_value = "text")]
        input_format: String,
        #[arg(long)]
        json: bool,
    },
    /// Show recent Match & Replace / Block hits
    Hits {
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AiCmd {
    /// Show AI Decision & LLM configuration and credential resolution status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Toggle, configure, or probe the Unified LLM provider
    Llm {
        #[command(subcommand)]
        action: AiLlmCmd,
    },
    /// Toggle, configure, or probe the Versioned AI Decision engine
    Decision {
        #[command(subcommand)]
        action: AiDecisionCmd,
    },
    /// Run live probes against enabled AI engines (or target one explicitly)
    Probe {
        /// Probe the configured LLM provider
        #[arg(long)]
        llm: bool,
        /// Probe the configured Decision provider
        #[arg(long)]
        decision: bool,
        /// Print full verbose wire response from provider
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AiLlmCmd {
    /// Enable this AI module in config.yaml
    On,
    /// Disable this AI module in config.yaml
    Off,
    /// Update LLM provider settings in config.yaml
    #[command(visible_alias = "config")]
    Set {
        /// API protocol: openai-completions | anthropic-messages
        #[arg(long)]
        api: Option<String>,
        /// Display name/label for this provider
        #[arg(long)]
        name: Option<String>,
        /// Base URL (e.g. https://api.openai.com/v1)
        #[arg(long)]
        base_url: Option<String>,
        /// Default model ID
        #[arg(long)]
        model: Option<String>,
        /// API key or $ENV_VAR reference (e.g. $OPENAI_API_KEY)
        #[arg(long)]
        api_key: Option<String>,
        /// Auth mode: api_key | google_credentials
        #[arg(long)]
        auth_mode: Option<String>,
        /// Max output tokens
        #[arg(long)]
        max_tokens: Option<u32>,
        /// Request timeout in seconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Enable or disable thinking/reasoning
        #[arg(long)]
        thinking: Option<bool>,
        /// Thinking effort: none | minimal | low | medium | high | max
        #[arg(long)]
        thinking_effort: Option<String>,
        /// Also enable the LLM engine
        #[arg(long)]
        enable: bool,
    },
    /// Show current settings & credential status
    Status,
    /// Fetch available models from the configured provider
    Models {
        /// Save discovered models into config.yaml
        #[arg(long)]
        save: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run a live connectivity / model call probe
    Probe {
        /// Test connection/models only instead of sending a completion/decision call
        #[arg(long)]
        connection_only: bool,
        /// Print full verbose response body from provider
        #[arg(short = 'v', long)]
        verbose: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AiDecisionCmd {
    /// Enable this AI module in config.yaml
    On,
    /// Disable this AI module in config.yaml
    Off,
    /// Update Decision provider settings in config.yaml
    #[command(visible_alias = "config")]
    Set {
        /// Provider: onesystem | google | openai | cloudflare
        #[arg(long)]
        provider: Option<String>,
        /// Provider endpoint base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Decision model ID
        #[arg(long)]
        model: Option<String>,
        /// API key or $ENV_VAR reference (e.g. $GEMINI_API_KEY)
        #[arg(long)]
        api_key: Option<String>,
        /// Cloudflare Workers AI 32-hex account ID
        #[arg(long)]
        account_id: Option<String>,
        /// Request timeout in seconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Also enable the Decision engine
        #[arg(long)]
        enable: bool,
    },
    /// Show current settings & credential status
    Status,
    /// Fetch available models from the configured provider
    Models {
        /// Save discovered models into config.yaml
        #[arg(long)]
        save: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run a live connectivity / model call probe
    Probe {
        /// Test connection/models only instead of sending a completion/decision call
        #[arg(long)]
        connection_only: bool,
        /// Print full verbose response body from provider
        #[arg(short = 'v', long)]
        verbose: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum FixturesCmd {
    /// List built-in and custom/imported egress telemetry templates
    List {
        #[arg(long)]
        json: bool,
    },
    /// List optional loadable egress template plugins (`plugins/templates/egress/`)
    Plugins {
        #[arg(long)]
        json: bool,
    },
    /// Import an optional egress template plugin by ID or `.yaml` path into `~/.config/glasstap/templates/egress/`
    #[command(visible_alias = "install", visible_alias = "load")]
    Import {
        /// Plugin ID (e.g. `qoder-ide-telemetry`) or path to a `.yaml` template file
        source: String,
        #[arg(long)]
        json: bool,
    },
    /// Merge an egress telemetry template into egress.yaml (with deduplication & live reload)
    Apply {
        /// Template ID (e.g. ai-coding-clis | ide-crash-analytics | all-learned-telemetry | imported plugin)
        fixture_id: String,
        /// Override mode: default (recommended block/sinkhole split) | sinkhole (200 OK) | block (403)
        #[arg(long, default_value = "default")]
        mode: String,
        #[arg(long)]
        json: bool,
    },
    /// Remove domains/paths contributed by a telemetry template from egress.yaml
    Unapply {
        fixture_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Add or update a custom egress template under ~/.config/glasstap/templates/egress/
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "ai_agents")]
        category: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long = "block-domain")]
        blocked_domains: Vec<String>,
        #[arg(long = "block-path")]
        blocked_paths: Vec<String>,
        #[arg(long = "sinkhole-domain")]
        sinkhole_domains: Vec<String>,
        #[arg(long = "sinkhole-path")]
        sinkhole_paths: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a custom user template from ~/.config/glasstap/templates/egress/
    #[command(visible_alias = "delete", visible_alias = "rm")]
    Remove {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum DissectorsCmd {
    /// List all active modular L7 dissectors (core built-ins and installed plugins)
    List {
        #[arg(long)]
        json: bool,
    },
    /// List optional loadable dissector plugins (`plugins/dissectors/`)
    Plugins {
        #[arg(long)]
        json: bool,
    },
    /// Install (load) an optional dissector plugin by ID or directory path into `~/.config/glasstap/dissectors/`
    #[command(visible_alias = "load", visible_alias = "import")]
    Install {
        /// Plugin ID (e.g. `qoder_cosy`, `anticells_runner`) or directory containing `manifest.json`
        source: String,
        #[arg(long)]
        json: bool,
    },
    /// Enable a dissector at runtime (and sync to running daemon if active)
    Enable {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Disable a dissector at runtime (and sync to running daemon if active)
    Disable {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Add or update a custom declarative dissector folder (~/.config/glasstap/dissectors/<id>/)
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "custom")]
        category: String,
        #[arg(long, default_value_t = 25)]
        priority: u32,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long = "host")]
        hosts: Vec<String>,
        #[arg(long = "path")]
        paths: Vec<String>,
        #[arg(long, default_value = "generic")]
        plugin: String,
        #[arg(long)]
        json: bool,
    },
    /// Remove a custom dissector folder or user override
    #[command(visible_alias = "delete", visible_alias = "rm")]
    Remove {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum TokenCmd {
    /// Print the current Web UI bearer token, authenticated URL, or MCP client snippet
    Show {
        /// Print only the raw bearer token (for subshells like `$(gtap token show --raw)`)
        #[arg(long)]
        raw: bool,
        /// Print a ready-to-paste `.mcp.json` snippet for the local `/mcp` Streamable HTTP server
        #[arg(long)]
        mcp: bool,
        /// Output format when printing MCP snippet: mcp-json | opencode
        #[arg(long, default_value = "mcp-json")]
        format: String,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Print a ready-to-paste MCP configuration snippet for external coding agents
    Mcp {
        /// Output format: mcp-json (Claude/Cursor `.mcp.json`) | opencode (`opencode.json`)
        #[arg(long, default_value = "mcp-json")]
        format: String,
    },
    /// Generate a fresh random bearer token (0600)
    Rotate,
}

#[derive(Subcommand, Debug)]
enum CacheCmd {
    /// Show disk usage breakdown of ~/.cache/<slug>
    Status,
    /// Purge ephemeral packets, logs, archived flows, backups, and scratch
    Clean {
        /// Also wipe DNS sidecar cache volumes
        #[arg(long)]
        include_dns: bool,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ServiceAction {
    Status,
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
}

#[cfg(unix)]
fn raise_nofile_limit() {
    // Raise soft RLIMIT_NOFILE toward min(hard, 65536) without touching rlim_max.
    // Works unprivileged on hosts and inside containers; silently no-ops if restricted.
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return;
        }
        let target = rl.rlim_max.min(65_536);
        if rl.rlim_cur < target {
            rl.rlim_cur = target;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}

fn main() -> Result<()> {
    // Raise CAP_NET_ADMIN into Inheritable + Ambient BEFORE Tokio spawns worker threads
    // so every worker and blocking child (`nft`, `iptables`) inherits CAP_NET_ADMIN cleanly.
    crate::host::privilege::ensure_ambient_capabilities();
    #[cfg(unix)]
    raise_nofile_limit();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

fn normalize_router_mode_args<I, T>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let mut out: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let mut has_router_subcmd = false;
    for a in out.iter().skip(1) {
        if a == "--" {
            break;
        }
        if a == "router" || a == "router-mode" {
            has_router_subcmd = true;
            break;
        }
    }
    if !has_router_subcmd {
        for a in out.iter_mut().skip(1) {
            if a == "--" {
                break;
            }
            if a == "--router-mode" {
                *a = std::ffi::OsString::from("router");
                break;
            }
        }
    }
    out
}

fn parse_cli_from<I, T>(args: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    Cli::try_parse_from(normalize_router_mode_args(args))
}

#[cfg(test)]
pub(crate) fn parse_router_cli_from<I, T>(args: I) -> Result<crate::router::RouterArgs>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let cli = parse_cli_from(args).map_err(|e| anyhow::anyhow!("{e}"))?;
    match cli.command {
        Commands::Router(r) => Ok(r),
        _ => anyhow::bail!("expected router subcommand"),
    }
}

async fn async_main() -> Result<()> {
    let cli = parse_cli_from(std::env::args_os()).unwrap_or_else(|e| e.exit());
    if let Commands::Router(router_args) = cli.command {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,hyper=warn")),
            )
            .with_target(false)
            .init();
        return crate::router::run_router(router_args).await;
    }
    // Fast-path unprivileged Linux desktop D-Bus notification helper: skips config/logging init
    // so stdout emits pure JSON and completes with minimal latency inside the user session.
    if let Commands::InternalVaultNotify {
        title,
        body,
        timeout_secs,
    } = cli.command
    {
        #[cfg(target_os = "linux")]
        {
            let res = crate::vault::linux_dbus_notify::send_interactive_dbus_notification(
                "Glasstap File Vault",
                "dialog-password",
                &title,
                &body,
                &[
                    ("default", "Open Approval Console"),
                    ("open", "Open Approval Console"),
                ],
                timeout_secs,
            )?;
            println!("{}", serde_json::to_string(&res)?);
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (title, body, timeout_secs);
            anyhow::bail!("_vault-notify is only used on Linux desktop sessions");
        }
    }

    // Emergency recovery commands (`rollback`, `stop`, `mode off/portal`, `_privileged`) MUST work
    // even if config.yaml is corrupted or missing so the user can never be locked out.
    let is_recovery_cmd = matches!(
        cli.command,
        Commands::Rollback { .. }
            | Commands::Stop
            | Commands::Mode {
                target: RoutingTarget::Off | RoutingTarget::Portal,
                ..
            }
            | Commands::InternalPrivileged { .. }
            | Commands::InternalVaultDaemon { .. }
    );
    let is_readonly_cmd = matches!(
        cli.command,
        Commands::Status
            | Commands::Version { .. }
            | Commands::Export { .. }
            | Commands::Completions { .. }
            | Commands::Manifest { .. }
            | Commands::Cache {
                action: CacheCmd::Status
            }
            | Commands::Ai {
                action: AiCmd::Status { .. }
            }
            | Commands::Doctor { fix: false, .. }
            | Commands::Vault {
                action:
                    VaultCmd::Status { .. }
                    | VaultCmd::Audit { .. }
                    | VaultCmd::List
                    | VaultCmd::Rules,
            }
    );
    let (mut cfg, paths) = if is_readonly_cmd {
        crate::config::load_config_read_only(
            cli.config.as_deref(),
            cli.config_dir.as_deref(),
            cli.cache_dir.as_deref(),
        )
    } else if is_recovery_cmd {
        let (c, p, warn_msg) = load_config_best_effort(
            cli.config.as_deref(),
            cli.config_dir.as_deref(),
            cli.cache_dir.as_deref(),
        );
        if let Some(err) = warn_msg {
            eprintln!(
                "[warn] config.yaml unreadable ({err}); proceeding with safe defaults for recovery."
            );
        }
        (c, p)
    } else {
        load_or_init_config(
            cli.config.as_deref(),
            cli.config_dir.as_deref(),
            cli.cache_dir.as_deref(),
        )?
    };
    let is_tty = std::io::stdout().is_terminal();
    let runtime = RuntimeContext::probe(&cfg.brand.slug);
    crate::proxy::upstream::set_global_transport_settings(
        crate::proxy::upstream::transport_settings_from_config(&cfg),
    );

    let is_start_cmd = matches!(
        cli.command,
        Commands::Start {
            daemon: false,
            service: false,
            ..
        }
    );
    let spawned_as_daemon = std::env::var(format!("{}_DAEMON_MODE", cfg.brand.env_prefix))
        .ok()
        .as_deref()
        == Some("daemon");
    if is_start_cmd {
        let writer = TeeLogWriter::new(&paths.daemon_log, !spawned_as_daemon);
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,hyper=warn")),
            )
            .with_ansi(!spawned_as_daemon && is_tty)
            .with_target(false)
            .with_writer(writer)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,hyper=warn")),
            )
            .with_target(false)
            .with_writer(std::io::stderr)
            .init();
    }

    match cli.command {
        Commands::Router(_) => unreachable!("handled prior to host initialization"),
        Commands::Start {
            daemon,
            service,
            no_proxy,
            transparent,
            containers,
            ui_bind,
            ui_port,
            http_port,
            socks_port,
            transparent_port,
            intercept_ports,
            all_ports,
            logging,
            tls_fail_threshold,
            strict_ports,
        } => {
            if service {
                let msg = service_control(&cfg, "start", false)?;
                println!("{msg}");
                return Ok(());
            }

            crate::ai::set_ai_socket_mark(cfg.socket_mark);
            // Probe and ensure CAP_NET_ADMIN before launching proxy listeners
            let _ = crate::host::privilege::probe_and_ensure_cap_net_admin(&cfg);

            if let Some(ref b) = ui_bind {
                cfg.ui_bind = b.clone();
            }
            if let Some(p) = ui_port {
                cfg.ui_port = p;
            }
            if let Some(p) = http_port {
                cfg.http_proxy_port = p;
            }
            if let Some(p) = socks_port {
                cfg.socks5_port = p;
            }
            if let Some(p) = transparent_port {
                cfg.transparent_port = p;
            }
            if let Some(ref ip_csv) = intercept_ports {
                let parsed = parse_port_list(ip_csv)?;
                if !parsed.is_empty() {
                    cfg.transparent_ports = parsed;
                }
            }
            if all_ports {
                cfg.transparent_all_ports = true;
            }
            if let Some(ref lm) = logging {
                cfg.logging_mode = lm.parse::<LoggingMode>().map_err(|e| anyhow::anyhow!(e))?;
            }
            if let Some(th) = tls_fail_threshold {
                cfg.tls_fail_threshold = th;
                if th == 0 {
                    cfg.auto_passthrough_on_tls_error = false;
                }
            }

            if daemon {
                let mut extra = Vec::new();
                if no_proxy {
                    extra.push("--no-proxy".into());
                }
                if transparent {
                    extra.push("--transparent".into());
                }
                if containers {
                    extra.push("--containers".into());
                }
                if all_ports {
                    extra.push("--all-ports".into());
                }
                if strict_ports {
                    extra.push("--strict-ports".into());
                }
                if let Some(ref b) = ui_bind {
                    extra.extend(["--ui-bind".into(), b.clone()]);
                }
                if let Some(p) = ui_port {
                    extra.extend(["--ui-port".into(), p.to_string()]);
                }
                if let Some(p) = http_port {
                    extra.extend(["--http-port".into(), p.to_string()]);
                }
                if let Some(p) = socks_port {
                    extra.extend(["--socks-port".into(), p.to_string()]);
                }
                if let Some(p) = transparent_port {
                    extra.extend(["--transparent-port".into(), p.to_string()]);
                }
                if let Some(ref ip_csv) = intercept_ports {
                    extra.extend(["--intercept-ports".into(), ip_csv.clone()]);
                }
                if let Some(lm) = logging {
                    extra.extend(["--logging".into(), lm]);
                }
                if let Some(th) = tls_fail_threshold {
                    extra.extend(["--tls-fail-threshold".into(), th.to_string()]);
                }
                let inst = spawn_background_daemon(&cfg, &paths, &extra, strict_ports)?;
                if !cli.no_banner {
                    print!(
                        "{}",
                        render_banner(&cfg.brand, Some(&runtime.mode_label), is_tty)
                    );
                }
                println!(
                    "{} started in background (daemon mode).",
                    cfg.brand.app_name
                );
                println!("  PID    : {}", inst.pid);
                println!("  Binary : {}", inst.exe);
                println!("  Web UI : {}", inst.ui_url);
                println!("  HTTP   : http://{}:{}", cfg.proxy_bind, inst.http_port);
                if let Some(sp) = inst.socks5_port.filter(|&p| p > 0) {
                    println!("  SOCKS5 : socks5://{}:{}", cfg.proxy_bind, sp);
                }
                if let Some(tp) = inst.transparent_port.filter(|&p| p > 0) {
                    println!("  Transp : 0.0.0.0:{}", tp);
                }
                for ra in &inst.port_reassignments {
                    println!(
                        "  Auto   : {} port {}:{} was busy -> bound {}:{}",
                        ra.service, ra.bind, ra.requested, ra.bind, ra.assigned
                    );
                }
                println!(
                    "  Logs   : {} (follow via `{} logs -f`)",
                    inst.log_file, cfg.brand.cli_alias
                );
                println!("  Stop   : `{} stop`", cfg.brand.cli_alias);
                return Ok(());
            }

            check_start_conflict(&cfg, &paths, strict_ports)?;

            // Bind Web UI listener first with automatic port fallback (unless --strict-ports)
            let (listener, actual_ui_port, ui_reassigned) = bind_listener_with_fallback(
                "web_ui",
                &cfg.ui_bind,
                cfg.ui_port,
                strict_ports,
                &HashSet::new(),
            )
            .await?;
            cfg.ui_port = actual_ui_port;
            let mut all_reassignments = Vec::new();
            if let Some(ra) = ui_reassigned {
                warn!(
                    "Web UI port {}:{} in use — auto-selected {}:{}",
                    ra.bind, ra.requested, ra.bind, ra.assigned
                );
                all_reassignments.push(ra);
            }

            let ca = CaAuthority::load_or_generate(&paths, &cfg.brand)?;
            let _ = crate::proxy::ca::ensure_user_ca_env_profile(
                &ca.cert_path,
                &cfg.brand.slug,
                Some(&paths.manifest_file),
            );
            let (pol, pol_raw) = load_or_seed_policy(&paths.policy_file)?;
            let rewrites = load_or_seed_rules(&paths.rewrites_file)?;
            let (custom_file, custom_raw) = load_or_seed_custom_rules(&paths.custom_rules_file)?;
            let initial_dissectors =
                crate::dissectors::load_dissector_catalog(&paths.dissectors_dir);
            crate::proxy::reload_dissector_catalog(initial_dissectors.clone());
            let fingerprints = load_or_seed_fingerprints(&paths.fingerprints_file)?;
            let dlp_catalog =
                crate::fingerprints::load_or_seed_dlp_catalog(&paths.dlp_catalog_file);
            crate::collector::reload_dlp_engine(Some(&dlp_catalog));
            let semantic_rules = load_or_seed_semantic_rules(&paths.semantic_rules_file)?;
            let token = load_or_create_token(&paths.token_file)?;

            let collector = FlowCollector::new(
                paths.clone(),
                cfg.ring_buffer_size,
                cfg.max_archived_flows,
                cfg.logging_mode,
            );
            collector.set_fingerprint_rules(fingerprints.clone());
            let config_lock = Arc::new(RwLock::new(cfg.clone()));
            let policy_lock = Arc::new(RwLock::new(pol));
            let policy_raw_lock = Arc::new(RwLock::new(pol_raw));
            let rewrites_lock = Arc::new(RwLock::new(rewrites));
            let custom_lock = Arc::new(RwLock::new(custom_file.rules));
            let fingerprints_lock = Arc::new(RwLock::new(fingerprints));
            let semantic_rules_lock = Arc::new(RwLock::new(semantic_rules));

            let bg_eval_tx = spawn_semantic_decision_worker(SemanticEvalContext {
                config: config_lock.clone(),
                paths: paths.clone(),
                policy: policy_lock.clone(),
                policy_raw: policy_raw_lock.clone(),
                rewrites: rewrites_lock.clone(),
                fingerprints: fingerprints_lock.clone(),
                semantic_rules: semantic_rules_lock.clone(),
                collector: collector.clone(),
            });
            collector.set_background_eval_sender(bg_eval_tx);

            let proxy_ctx = Arc::new(ProxyContext {
                config: config_lock.clone(),
                policy: policy_lock.clone(),
                rewrites: rewrites_lock.clone(),
                custom_rules: custom_lock.clone(),
                collector: collector.clone(),
                ca: ca.clone(),
                proc_map: Arc::new(ProcessMapper::new(5)),
                tls_client_h1: ProxyContext::build_tls_connector_h1_insecure(cfg.upstream_insecure),
                tls_client_h2: ProxyContext::build_tls_connector_h2_insecure(cfg.upstream_insecure),
                tls_client_raw: ProxyContext::build_tls_connector_raw_insecure(cfg.upstream_insecure),
                session_passthrough: Arc::new(dashmap::DashSet::new()),
                tls_fail_counts: Arc::new(dashmap::DashMap::new()),
                tls_fail_threshold: if cfg.auto_passthrough_on_tls_error { cfg.tls_fail_threshold } else { 0 },
                capture_mode: crate::proxy::TransparentCaptureMode::Auto,
                skip_proc_lookup: false,
                strict_ports,
                pools: Arc::new(crate::proxy::ProxyPools::default()),
            });
            proxy_ctx.reload_dissector_catalog(initial_dissectors);
            let supervisor = ProxySupervisor::new(proxy_ctx.clone());

            if !no_proxy && cfg.proxy_enabled_on_start {
                let st = supervisor.start().await?;
                all_reassignments.extend(st.port_reassignments);
                cfg = config_lock
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
            }

            let my_pid = std::process::id();
            // RAII fail-open safety guard: guarantees firewall redirection & PID lock are cleaned up
            // on normal exit, error return, OR unexpected main-thread unwind so traffic is never blackholed.
            let fail_open_guard = EmergencyFailOpenGuard::new(cfg.clone(), paths.clone(), my_pid);
            if transparent {
                if cfg.socket_mark > 0
                    && !crate::host::privilege::can_set_socket_mark(cfg.socket_mark)
                {
                    let exe_disp = std::env::current_exe()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| cfg.brand.slug.clone());
                    anyhow::bail!(
                        "Cannot enable Transparent Mode without CAP_NET_ADMIN (needed for SO_MARK=0x{:x} loop prevention).\nRun: sudo setcap cap_net_admin+eip {exe_disp}",
                        cfg.socket_mark
                    );
                }
                let op = PrivilegedOp::FirewallEnable {
                    proxy_uid: current_uid(),
                    include_containers: containers,
                    transparent_port: cfg.transparent_port,
                    intercept_ports: cfg.effective_transparent_ports(),
                    all_ports: cfg.transparent_all_ports,
                };
                execute_privileged(&op, &cfg, &paths)?;
            }

            let app_state = Arc::new(AppState {
                config: config_lock,
                paths: paths.clone(),
                policy: policy_lock,
                policy_raw: policy_raw_lock,
                rewrites: rewrites_lock,
                custom_rules: custom_lock,
                custom_rules_raw: Arc::new(RwLock::new(custom_raw)),
                fingerprints: fingerprints_lock,
                semantic_rules: semantic_rules_lock,
                collector: collector.clone(),
                ca,
                supervisor: supervisor.clone(),
                proxy_ctx: proxy_ctx.clone(),
                sharkd: Arc::new(SharkdBridge::new_with_protos(
                    paths.captures_dir.clone(),
                    Some(paths.protos_dir.clone()),
                )),
                token: Arc::new(RwLock::new(token.clone())),
                mask_secrets: AtomicBool::new(cfg.redact_secrets_default),
            });

            let ui_addr = format!("{}:{}", cfg.ui_bind, cfg.ui_port);
            let env_mode = std::env::var(format!("{}_DAEMON_MODE", cfg.brand.env_prefix))
                .unwrap_or_default();
            let run_mode = if env_mode == "systemd-system" {
                "systemd-system"
            } else if env_mode == "systemd-user" {
                "systemd-user"
            } else if spawned_as_daemon {
                "daemon"
            } else if runtime.is_systemd_service && !is_tty {
                if runtime.is_root {
                    "systemd-system"
                } else {
                    "systemd-user"
                }
            } else {
                "foreground"
            };
            let exe_str = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| cfg.brand.slug.clone());
            let now_rfc3339 = crate::time_util::now_rfc3339();
            let _ = write_instance_lock(
                &paths,
                &InstanceInfo {
                    pid: my_pid,
                    exe: exe_str,
                    mode: run_mode.to_string(),
                    ui_url: format!("http://{ui_addr}"),
                    ui_port: cfg.ui_port,
                    http_port: cfg.http_proxy_port,
                    socks5_port: Some(cfg.socks5_port),
                    transparent_port: Some(cfg.transparent_port),
                    port_reassignments: all_reassignments.clone(),
                    log_file: paths.daemon_log.display().to_string(),
                    started_at: now_rfc3339.clone(),
                },
            );
            record_runtime_ports(
                &paths.manifest_file,
                &cfg.brand.slug,
                RuntimePortsSnapshot {
                    pid: my_pid,
                    ui_bind: cfg.ui_bind.clone(),
                    ui_port: cfg.ui_port,
                    proxy_bind: cfg.proxy_bind.clone(),
                    http_proxy_port: cfg.http_proxy_port,
                    socks5_port: cfg.socks5_port,
                    transparent_port: cfg.transparent_port,
                    reassignments: all_reassignments.clone(),
                    updated_at: now_rfc3339,
                },
            );
            if !cli.no_banner {
                print!(
                    "{}",
                    render_banner(&cfg.brand, Some(&runtime.mode_label), is_tty)
                );
            }

            info!(
                "{} v{} ready ({})",
                cfg.brand.app_name,
                crate::brand::APP_VERSION,
                runtime.mode_label
            );
            if !all_reassignments.is_empty() {
                for ra in &all_reassignments {
                    warn!(
                        "  Auto-Port  : {} {}:{} was busy -> bound {}:{}",
                        ra.service, ra.bind, ra.requested, ra.bind, ra.assigned
                    );
                }
            }
            info!(
                "  Web UI     : http://{ui_addr} (retrieve token via `{} token`)",
                cfg.brand.cli_alias
            );
            if is_tty && !spawned_as_daemon {
                println!("  Auth URL   : http://{ui_addr}/?token={token}");
            }
            info!(
                "  HTTP Proxy : http://{}:{}",
                cfg.proxy_bind, cfg.http_proxy_port
            );
            if cfg.socks5_port > 0 {
                info!(
                    "  SOCKS5     : socks5://{}:{}",
                    cfg.proxy_bind, cfg.socks5_port
                );
            }
            if cfg.transparent_port > 0 {
                info!("  Transparent: 0.0.0.0:{}", cfg.transparent_port);
            }
            info!("  Root CA    : {}", paths.ca_cert.display());
            info!("  Token File : {} (0600)", paths.token_file.display());

            // Subscribe to read-only File Vault observe.sock so outbound flows from vaulted
            // readers are automatically tagged `vault-tainted` in FlowCollector.
            let observe_sock = crate::brand::env_var("VAULT_OBSERVE_SOCK")
                .map(PathBuf::from)
                .unwrap_or_else(|| crate::vault::VaultPaths::system_default().observe_sock());
            let _vault_taint_task = crate::vault::observe_client::spawn_taint_subscriber(
                observe_sock,
                collector.clone(),
            );

            let router = build_router(app_state);
            let cfg_shutdown = cfg.clone();
            let sup_shutdown = supervisor.clone();
            let paths_shutdown = paths.clone();
            let manifest_shutdown = paths.manifest_file.clone();
            let guard_armed = fail_open_guard.armed_handle();

            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown_signal().await;
                    info!("Shutting down cleanly...");
                    // Remove transparent firewall redirection BEFORE stopping proxy listeners
                    // so outbound traffic is NEVER directed to a closed listener port!
                    if fw_status(&cfg_shutdown).active {
                        let cfg_fw = cfg_shutdown.clone();
                        let paths_fw = paths_shutdown.clone();
                        match tokio::task::spawn_blocking(move || {
                            execute_privileged(&PrivilegedOp::FirewallDisable, &cfg_fw, &paths_fw)
                        })
                        .await
                        {
                            Ok(Ok(out)) => {
                                info!(
                                    "Firewall redirection removed ({} via {}).",
                                    out.message, out.elevated_via
                                );
                            }
                            Ok(Err(e)) => {
                                warn!(
                                    "Firewall cleanup notice: {e} — run `{} rollback` if needed",
                                    cfg_shutdown.brand.cli_alias
                                );
                            }
                            Err(e) => warn!("Firewall cleanup task error: {e}"),
                        }
                    }
                    sup_shutdown.stop().await;
                    clear_runtime_ports(&manifest_shutdown, &cfg_shutdown.brand.slug, my_pid);
                    remove_instance_lock(&paths_shutdown, my_pid);
                    guard_armed.store(false, std::sync::atomic::Ordering::SeqCst);
                })
                .await?;
            drop(fail_open_guard);
        }

        Commands::Stop => {
            let msg = stop_running_instance(&cfg, &paths)?;
            println!("{msg}");
            // Fail-open guarantee: even if the daemon was killed via SIGKILL or crashed earlier,
            // `gtap stop` always checks and clears active transparent firewall redirection.
            if fw_status(&cfg).active {
                match execute_privileged(&PrivilegedOp::FirewallDisable, &cfg, &paths) {
                    Ok(out) => println!("  Firewall : {} (via {})", out.message, out.elevated_via),
                    Err(e) => eprintln!(
                        "  [warn] Transparent firewall still active ({e}); run `sudo {} rollback`",
                        cfg.brand.cli_alias
                    ),
                }
            }
        }

        Commands::Restart { daemon } => {
            let svc = probe_service_status(&cfg);
            if svc.installed && svc.active {
                let msg = service_control(&cfg, "restart", svc.scope.as_deref() == Some("system"))?;
                println!("{msg}");
            } else {
                let stop_msg = stop_running_instance(&cfg, &paths)?;
                println!("{stop_msg}");
                if daemon {
                    let inst = spawn_background_daemon(&cfg, &paths, &[], false)?;
                    println!(
                        "Restarted {} in background (PID {}, Web UI: {}, HTTP Proxy: http://{}:{}, logs: {}).",
                        cfg.brand.app_name,
                        inst.pid,
                        inst.ui_url,
                        cfg.proxy_bind,
                        inst.http_port,
                        inst.log_file
                    );
                    for ra in &inst.port_reassignments {
                        println!(
                            "  Auto-Port : {} {}:{} was busy -> bound {}:{}",
                            ra.service, ra.bind, ra.requested, ra.bind, ra.assigned
                        );
                    }
                }
            }
            let vsvc = crate::vault::service::probe_vault_service_status(&cfg.brand.slug);
            if vsvc.installed {
                println!(
                    "  File Vault  : {} (separate root/admin plane; restart via `sudo {} vault service install` or OS service manager if needed)",
                    vsvc.summary, cfg.brand.cli_alias
                );
            }
        }

        Commands::Status => {
            let (eff, inst) = effective_runtime_config(&cfg, &paths);
            let fw = fw_status(&eff);
            let dns = sidecar_status(&eff, Some(&paths));
            let svc = probe_service_status(&eff);
            let manifest = SystemManifest::load(&paths.manifest_file, &eff.brand.slug);
            let cache = paths.cache_stats();
            if !cli.no_banner {
                print!(
                    "{}",
                    render_banner(&eff.brand, Some(&runtime.mode_label), is_tty)
                );
            } else {
                println!(
                    "{} v{} ({})",
                    eff.brand.app_name,
                    crate::brand::APP_VERSION,
                    runtime.mode_label
                );
            }
            match &inst {
                Some(i) => println!(
                    "  Instance    : RUNNING (PID {}, mode: {}, binary: {})",
                    i.pid, i.mode, i.exe
                ),
                None if svc.active => println!(
                    "  Instance    : RUNNING via systemd (PID {})",
                    svc.main_pid.unwrap_or(0)
                ),
                None => println!(
                    "  Instance    : STOPPED (start inline with `{} start` or background with `{} start -d`)",
                    eff.brand.cli_alias, eff.brand.cli_alias
                ),
            }
            if let Some(ref i) = inst
                && !i.port_reassignments.is_empty() {
                    let summary = i
                        .port_reassignments
                        .iter()
                        .map(|r| format!("{}: {}->{}", r.service, r.requested, r.assigned))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("  Auto-Ports  : {summary}");
                }
            if !runtime.is_container {
                let svc_lbl = if cfg!(target_os = "macos") {
                    "launchd Svc "
                } else {
                    "Systemd Svc "
                };
                println!("  {svc_lbl}: {}", svc.summary);
                if let Some(ref up) = svc.unit_path {
                    println!("  Unit File   : {up}");
                }
            }
            println!(
                "  Daemon Log  : {} (view via `{} logs -f`)",
                paths.daemon_log.display(),
                eff.brand.cli_alias
            );
            println!("  Config Dir  : {}", paths.config_dir.display());
            println!("  Creds Dir   : {} (0700)", paths.creds_dir.display());
            println!(
                "  Manifest    : {} ({} tracked)",
                paths.manifest_file.display(),
                manifest.entries.len()
            );
            println!(
                "  Cache Dir   : {} ({} files, {} B)",
                paths.cache_dir.display(),
                cache.total_files,
                cache.total_bytes
            );
            println!(
                "  Root CA     : {} (exists: {})",
                paths.ca_cert.display(),
                paths.ca_cert.exists()
            );
            println!("  Web UI      : http://{}:{}", eff.ui_bind, eff.ui_port);
            println!(
                "  HTTP Proxy  : http://{}:{}",
                eff.proxy_bind, eff.http_proxy_port
            );
            println!(
                "  SOCKS5      : socks5://{}:{}",
                eff.proxy_bind, eff.socks5_port
            );
            println!(
                "  Transparent : 0.0.0.0:{} (firewall active: {}, backend: {})",
                eff.transparent_port, fw.active, fw.backend
            );
            println!(
                "  Logging     : {} (ring: {})",
                eff.logging_mode, eff.ring_buffer_size
            );
            println!(
                "  DNS Sidecar : {} (provider: {}, endpoint: {}, host routed: {})",
                if dns.running { "running" } else { "stopped" },
                dns.provider,
                dns.dns_endpoint,
                dns.host_dns.sinkhole_routed
            );
            if dns.running {
                println!("  DNS Admin UI: {}", dns.ui_url);
                if dns.has_password {
                    println!(
                        "  DNS Creds   : provisioned (view via `{} dns creds`)",
                        eff.brand.cli_alias
                    );
                }
            }
            let vsvc = crate::vault::service::probe_vault_service_status(&eff.brand.slug);
            let vsock = crate::vault::VaultPaths::system_default().observe_sock();
            match crate::vault::observe_client::fetch_observe_status(&vsock).await {
                Ok(vst) => {
                    println!(
                        "  File Vault  : RUNNING (pid={}, backend={}, vaults={}, pending={}, console=http://{}:{})",
                        vst.pid,
                        vst.backend,
                        vst.vaults.len(),
                        vst.pending_count,
                        vst.ui_bind,
                        vst.ui_port
                    );
                }
                Err(_) => {
                    let hint = if vsvc.installed {
                        if cfg!(target_os = "linux") {
                            format!("sudo systemctl start {}", vsvc.unit_name)
                        } else if cfg!(target_os = "macos") {
                            format!("sudo launchctl kickstart -k system/{}", vsvc.unit_name)
                        } else {
                            format!("{} vault start -d", eff.brand.cli_alias)
                        }
                    } else {
                        crate::host::privilege::vault_service_install_cli_hint(
                            &eff.brand.slug,
                            &eff.brand.cli_alias,
                        )
                    };
                    println!("  File Vault  : STOPPED (start via `{hint}`)");
                }
            }
            if !runtime.is_container {
                println!("  Vault Svc   : {}", vsvc.summary);
            }
        }

        Commands::Panel { no_open, url_only } => {
            let (eff, inst) = effective_runtime_config(&cfg, &paths);
            let svc = probe_service_status(&eff);
            let running = inst.is_some() || svc.active;
            let tok = load_or_create_token(&paths.token_file)?;
            let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
                "127.0.0.1"
            } else {
                eff.ui_bind.as_str()
            };
            let url = format!("http://{ui_host}:{}/?token={tok}", eff.ui_port);
            if url_only {
                println!("{url}");
            } else {
                if !running {
                    eprintln!(
                        "[warn] {} is not currently running — start it with `{} start -d`.",
                        eff.brand.app_name, eff.brand.cli_alias
                    );
                }
                println!("Web Inspector : {url}");
                println!("Token File    : {} (0600)", paths.token_file.display());
            }
            if running && !no_open && !url_only {
                let opener = if cfg!(target_os = "macos") {
                    "open"
                } else {
                    "xdg-open"
                };
                let _ = Command::new(opener)
                    .arg(&url)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
        }

        Commands::Logs {
            follow,
            lines,
            source,
        } => {
            show_logs(&cfg, &paths, &source, lines, follow)?;
        }

        Commands::Service { action, system } => {
            let act = match action {
                ServiceAction::Status => "status",
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                ServiceAction::Restart => "restart",
                ServiceAction::Enable => "enable",
                ServiceAction::Disable => "disable",
            };
            let out = service_control(&cfg, act, system)?;
            println!("{out}");
            let vsvc = crate::vault::service::probe_vault_service_status(&cfg.brand.slug);
            if act == "status" {
                let hint = if vsvc.installed {
                    String::new()
                } else if cfg!(windows) {
                    format!(" (start via `{}`)", crate::host::privilege::vault_service_install_cli_hint(&cfg.brand.slug, &cfg.brand.cli_alias))
                } else {
                    format!(" (install via `{}`)", crate::host::privilege::vault_service_install_cli_hint(&cfg.brand.slug, &cfg.brand.cli_alias))
                };
                println!("
File Vault service (Plane 2, root/admin): {}{hint}", vsvc.summary);
            } else if vsvc.installed {
                println!(
                    "Note: File Vault service ({}) is managed separately in the root/admin plane.",
                    vsvc.summary
                );
            }
        }

        Commands::Mode {
            target,
            containers,
            intercept_ports,
            all_ports,
        } => match target {
            RoutingTarget::Off => {
                let res = execute_privileged(&PrivilegedOp::FirewallDisable, &cfg, &paths)?;
                println!(
                    "Routing mode: OFF ({} via {}).",
                    res.message, res.elevated_via
                );
            }
            RoutingTarget::Proxy => {
                let _ = execute_privileged(&PrivilegedOp::FirewallDisable, &cfg, &paths);
                println!("Routing mode: EXPLICIT PROXY");
                println!(
                    "Run `eval \"$({} env)\"` in any shell or `{} run -- <cmd>`.",
                    cfg.brand.cli_alias, cfg.brand.cli_alias
                );
            }
            RoutingTarget::Transparent => {
                let (mut eff, _) = effective_runtime_config(&cfg, &paths);
                if let Some(ref csv) = intercept_ports {
                    let parsed = parse_port_list(csv)?;
                    if !parsed.is_empty() {
                        eff.transparent_ports = parsed;
                    }
                }
                if all_ports {
                    eff.transparent_all_ports = true;
                }
                let op = PrivilegedOp::FirewallEnable {
                    proxy_uid: current_uid(),
                    include_containers: containers,
                    transparent_port: eff.transparent_port,
                    intercept_ports: eff.effective_transparent_ports(),
                    all_ports: eff.transparent_all_ports,
                };
                let res = execute_privileged(&op, &eff, &paths)?;
                println!(
                    "Routing mode: TRANSPARENT ({} via {}).",
                    res.message, res.elevated_via
                );
            }
            RoutingTarget::Portal => {
                let _ = execute_privileged(&PrivilegedOp::FirewallDisable, &cfg, &paths);
                let msg = if let Some(iface) = detect_default_interface() {
                    match execute_privileged(
                        &PrivilegedOp::DnsRevert { interface: iface },
                        &cfg,
                        &paths,
                    ) {
                        Ok(r) => r.message,
                        Err(e) => format!("DNS revert skipped: {e}"),
                    }
                } else {
                    "No default host interface detected.".to_string()
                };
                println!("Captive portal safe-pass active.");
                println!("  Firewall : transparent redirect removed (direct host traffic)");
                println!("  DNS      : {msg}");
            }
        },

        Commands::Dns { action } => match action {
            DnsCmd::On { provider, no_route } => {
                let prov = provider
                    .parse::<DnsProvider>()
                    .map_err(|e| anyhow::anyhow!(e))?;
                cfg.dns_provider = prov;
                let _ = save_config(&cfg, &paths.config_file);
                let st = enable_sidecar(&cfg, &paths, prov, false)?;
                let mut route_note = None;
                if !no_route && !runtime.is_container
                    && let (Ok(ip), Some(iface)) =
                        (cfg.dns_listen_ip.parse(), detect_default_interface())
                    {
                        match execute_privileged(
                            &PrivilegedOp::DnsRoute {
                                dns_ip: ip,
                                dns_port: st.dns_port,
                                interface: iface,
                            },
                            &cfg,
                            &paths,
                        ) {
                            Ok(out) => {
                                route_note =
                                    Some(format!("{} (via {})", out.message, out.elevated_via))
                            }
                            Err(e) => route_note = Some(format!("Host DNS route skipped: {e}")),
                        }
                    }
                let st = sidecar_status(&cfg, Some(&paths));
                println!("DNS sidecar started: {} ({})", st.container_name, st.detail);
                println!("  DNS Endpoint   : {}", st.dns_endpoint);
                println!("  Admin UI       : {}", st.ui_url);
                if let Some(pw) = read_dns_password(&paths).filter(|_| st.has_password) {
                    println!("  Admin Password : {pw}");
                    println!(
                        "  Creds File     : {} (mode 0600, rotated on every start)",
                        dns_creds_path(&paths).display()
                    );
                } else {
                    println!("  Admin Auth     : none required ({})", st.provider);
                }
                println!("  Host Routed    : {}", st.host_dns.sinkhole_routed);
                if let Some(note) = route_note {
                    println!("  Host DNS       : {note}");
                }
            }
            DnsCmd::Off => {
                let cur = sidecar_status(&cfg, Some(&paths)).host_dns;
                let needs_revert =
                    cur.sinkhole_routed || cur.current_servers.is_empty() || !cur.default_route;
                let mut revert_note = None;
                if needs_revert && !runtime.is_container
                    && let Some(iface) = detect_default_interface() {
                        match execute_privileged(
                            &PrivilegedOp::DnsRevert { interface: iface },
                            &cfg,
                            &paths,
                        ) {
                            Ok(out) => {
                                revert_note =
                                    Some(format!("{} (via {})", out.message, out.elevated_via))
                            }
                            Err(e) if cur.sinkhole_routed => {
                                anyhow::bail!(
                                    "Could not revert host DNS before stopping sidecar (keeping container running so internet stays up): {e}"
                                );
                            }
                            Err(e) => revert_note = Some(format!("Host DNS revert skipped: {e}")),
                        }
                    }
                let st = disable_sidecar(&cfg, Some(&paths))?;
                println!("DNS sidecar stopped ({}).", st.detail);
                if let Some(note) = revert_note {
                    println!("  Host DNS       : {note}");
                }
            }
            DnsCmd::Status => {
                let st = sidecar_status(&cfg, Some(&paths));
                println!("{}", serde_json::to_string_pretty(&st)?);
            }
            DnsCmd::Creds => {
                let st = sidecar_status(&cfg, Some(&paths));
                if !st.running {
                    println!("DNS sidecar is currently stopped.");
                } else {
                    println!("  Provider       : {}", st.provider);
                    println!("  Admin UI       : {}", st.ui_url);
                    if let Some(pw) = read_dns_password(&paths).filter(|_| st.has_password) {
                        println!("  Admin Password : {pw}");
                        println!(
                            "  Creds File     : {} (mode 0600)",
                            dns_creds_path(&paths).display()
                        );
                    } else {
                        println!("  Admin Password : not required for {}", st.provider);
                    }
                }
            }
        },

        Commands::Ca { action } => match action {
            CaCmd::Path => {
                let ca = CaAuthority::load_or_generate(&paths, &cfg.brand)?;
                println!("{}", ca.cert_path.display());
            }
            CaCmd::Status { json } => {
                let _ = CaAuthority::load_or_generate(&paths, &cfg.brand)?;
                let st = crate::proxy::ca::probe_ca_trust_status(&paths, &cfg.brand.slug);
                if json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "Root CA       : {} (exists: {})",
                        st.ca_cert_path, st.ca_exists
                    );
                    println!(
                        "OS Store      : {}",
                        st.system_ca_path.as_deref().unwrap_or("not installed")
                    );
                    println!(
                        "certutil      : {}",
                        st.certutil_path.as_deref().unwrap_or("MISSING")
                    );
                    if !st.certutil_available {
                        println!("  Provision   : {}", st.certutil_install_cmd);
                    }
                    println!(
                        "Browsers      : {}",
                        if st.detected_browsers.is_empty() {
                            "none detected".to_string()
                        } else {
                            st.detected_browsers.join(", ")
                        }
                    );
                    println!(
                        "Trusted NSS   : {}",
                        if st.trusted_nss_stores.is_empty() {
                            "none".to_string()
                        } else {
                            st.trusted_nss_stores.join("; ")
                        }
                    );
                    if !st.untrusted_nss_stores.is_empty() {
                        println!("Untrusted NSS : {}", st.untrusted_nss_stores.join("; "));
                    }
                }
            }
            CaCmd::Install { provision_tools } => {
                let res =
                    execute_privileged(&PrivilegedOp::CaInstall { provision_tools }, &cfg, &paths)?;
                let ca = CaAuthority::load_or_generate(&paths, &cfg.brand)?;
                let _ = crate::proxy::ca::ensure_user_ca_env_profile(
                    &ca.cert_path,
                    &cfg.brand.slug,
                    Some(&paths.manifest_file),
                );
                println!("{} (via {})", res.message, res.elevated_via);
            }
            CaCmd::Uninstall => {
                let res = execute_privileged(&PrivilegedOp::CaUninstall, &cfg, &paths)?;
                println!("{} (via {})", res.message, res.elevated_via);
            }
            CaCmd::Rotate => {
                let res = execute_privileged(&PrivilegedOp::CaRotate, &cfg, &paths)?;
                println!("{} (via {})", res.message, res.elevated_via);
            }
        },

        Commands::Env { unset } => {
            if unset {
                println!(
                    "unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS CURL_CA_BUNDLE GIT_SSL_CAINFO AWS_CA_BUNDLE"
                );
            } else {
                let (eff, _) = effective_runtime_config(&cfg, &paths);
                let _ = CaAuthority::load_or_generate(&paths, &eff.brand)?;
                let proxy_url = format!("http://{}:{}", eff.proxy_bind, eff.http_proxy_port);
                let ca = paths.ca_cert.display();
                println!("export HTTP_PROXY='{proxy_url}'");
                println!("export HTTPS_PROXY='{proxy_url}'");
                println!("export ALL_PROXY='{proxy_url}'");
                println!("export http_proxy='{proxy_url}'");
                println!("export https_proxy='{proxy_url}'");
                println!("export all_proxy='{proxy_url}'");
                println!("export NO_PROXY='localhost,127.0.0.1,::1'");
                println!("export no_proxy='localhost,127.0.0.1,::1'");
                println!("export SSL_CERT_FILE='{ca}'");
                println!("export REQUESTS_CA_BUNDLE='{ca}'");
                println!("export NODE_EXTRA_CA_CERTS='{ca}'");
                println!("export CURL_CA_BUNDLE='{ca}'");
                println!("export GIT_SSL_CAINFO='{ca}'");
                println!("export AWS_CA_BUNDLE='{ca}'");
            }
        }

        Commands::Run { allow_stopped, cmd } => {
            let (eff, inst) = effective_runtime_config(&cfg, &paths);
            let svc = probe_service_status(&eff);
            if !allow_stopped && inst.is_none() && !svc.active {
                anyhow::bail!(
                    "{} is not running — start it first with `{} start -d` (or pass `--allow-stopped` to force).",
                    eff.brand.app_name,
                    eff.brand.cli_alias
                );
            }
            let _ = CaAuthority::load_or_generate(&paths, &eff.brand)?;
            let proxy_url = format!("http://{}:{}", eff.proxy_bind, eff.http_proxy_port);
            let ca = paths.ca_cert.display().to_string();
            let status = Command::new(&cmd[0])
                .args(&cmd[1..])
                .env("HTTP_PROXY", &proxy_url)
                .env("HTTPS_PROXY", &proxy_url)
                .env("ALL_PROXY", &proxy_url)
                .env("http_proxy", &proxy_url)
                .env("https_proxy", &proxy_url)
                .env("all_proxy", &proxy_url)
                .env("NO_PROXY", "localhost,127.0.0.1,::1")
                .env("SSL_CERT_FILE", &ca)
                .env("REQUESTS_CA_BUNDLE", &ca)
                .env("NODE_EXTRA_CA_CERTS", &ca)
                .env("CURL_CA_BUNDLE", &ca)
                .env("GIT_SSL_CAINFO", &ca)
                .env("AWS_CA_BUNDLE", &ca)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .with_context(|| format!("execute {}", cmd[0]))?;
            std::process::exit(status.code().unwrap_or(1));
        }

        Commands::Token { action } => {
            let (eff, _) = effective_runtime_config(&cfg, &paths);
            let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
                "127.0.0.1"
            } else {
                eff.ui_bind.as_str()
            };
            match action {
                TokenCmd::Show {
                    raw,
                    mcp,
                    format,
                    json,
                } => {
                    let tok = load_or_create_token(&paths.token_file)?;
                    let mcp_url = format!("http://{ui_host}:{}/mcp", eff.ui_port);
                    let mcp_cfg = build_mcp_snippet(&cfg.brand.slug, &mcp_url, &tok, &format)?;
                    if raw {
                        println!("{tok}");
                    } else if mcp {
                        println!("{}", serde_json::to_string_pretty(&mcp_cfg)?);
                    } else if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "token": tok,
                                "file": paths.token_file.display().to_string(),
                                "ui_url": format!("http://{ui_host}:{}/?token={tok}", eff.ui_port),
                                "mcp_url": mcp_url,
                                "mcp_config": mcp_cfg,
                            }))?
                        );
                    } else {
                        println!("Token   : {tok}");
                        println!("File    : {}", paths.token_file.display());
                        println!("Web UI  : http://{ui_host}:{}/?token={tok}", eff.ui_port);
                        println!("MCP URL : {mcp_url} (Header: Authorization: Bearer <token>)");
                        println!(
                            "Docs    : http://{ui_host}:{}/llms.txt | http://{ui_host}:{}/skill.md",
                            eff.ui_port, eff.ui_port
                        );
                    }
                }
                TokenCmd::Mcp { format } => {
                    let tok = load_or_create_token(&paths.token_file)?;
                    let mcp_url = format!("http://{ui_host}:{}/mcp", eff.ui_port);
                    let mcp_cfg = build_mcp_snippet(&cfg.brand.slug, &mcp_url, &tok, &format)?;
                    println!("{}", serde_json::to_string_pretty(&mcp_cfg)?);
                }
                TokenCmd::Rotate => {
                    let tok = rotate_token(&paths.token_file)?;
                    println!("Rotated persistent bearer token (0600):");
                    println!("Token : {tok}");
                    println!(
                        "URL   : http://{}:{}/?token={tok}",
                        eff.ui_bind, eff.ui_port
                    );
                    println!(
                        "Note: Restart the daemon if already running to pick up the new token."
                    );
                }
            }
        }

        Commands::Install {
            system,
            bin_dir,
            no_copy,
            aliases,
            systemd,
            systemd_system,
            launchd,
            openrc,
            runit,
            cron,
            autostart,
            enable,
            polkit,
            trust_ca,
            provision_tools,
            vault_service,
            yes,
        } => {
            let mut updated_from_release = false;
            if !no_copy {
                let dest_dir = if let Some(ref custom) = bin_dir {
                    custom.clone()
                } else if system {
                    PathBuf::from("/usr/local/bin")
                } else {
                    crate::config::effective_user_home().join(".local/bin")
                };
                let primary = dest_dir.join(&cfg.brand.slug);
                let cur_exe = std::env::current_exe().ok();
                if primary.is_file() {
                    if cur_exe.as_deref() != Some(primary.as_path()) {
                        if let Some(old_ver) = detect_binary_version(&primary) {
                            let cur_ver = crate::brand::APP_VERSION;
                            if is_newer_semver(cur_ver, &old_ver) {
                                println!(
                                    "Detected installed {} v{old_ver} at {} (this binary: v{cur_ver}).",
                                    cfg.brand.app_name,
                                    primary.display()
                                );
                                if is_tty
                                    && !yes
                                    && !prompt_yes_no(
                                        &format!(
                                            "Update {} from v{old_ver} to v{cur_ver}? [Y/n] ",
                                            cfg.brand.app_name
                                        ),
                                        true,
                                    )
                                {
                                    println!("Update cancelled (keeping v{old_ver}).");
                                    return Ok(());
                                }
                            } else if old_ver == cur_ver {
                                println!(
                                    "Detected {} v{old_ver} already installed at {}.",
                                    cfg.brand.app_name,
                                    primary.display()
                                );
                                if is_tty
                                    && !yes
                                    && !prompt_yes_no(
                                        &format!(
                                            "Reinstall {} v{cur_ver} and refresh integrations? [y/N] ",
                                            cfg.brand.app_name
                                        ),
                                        false,
                                    )
                                {
                                    println!("Keeping existing v{old_ver}.");
                                    return Ok(());
                                }
                            } else {
                                println!(
                                    "Detected newer {} v{old_ver} at {} (this binary: v{cur_ver}).",
                                    cfg.brand.app_name,
                                    primary.display()
                                );
                                if is_tty
                                    && !yes
                                    && !prompt_yes_no(
                                        &format!(
                                            "Downgrade {} from v{old_ver} to v{cur_ver}? [y/N] ",
                                            cfg.brand.app_name
                                        ),
                                        false,
                                    )
                                {
                                    println!("Downgrade cancelled (keeping v{old_ver}).");
                                    return Ok(());
                                }
                            }
                        }
                    } else if !runtime.is_container {
                        let upd = check_for_update(&cfg).await;
                        if upd.update_available
                            && let Some(ref latest) = upd.latest_version
                        {
                            println!(
                                "Detected installed {} v{} at {}; newer release v{latest} is available.",
                                cfg.brand.app_name,
                                upd.current_version,
                                primary.display()
                            );
                            if yes
                                || (is_tty
                                    && prompt_yes_no(
                                        &format!(
                                            "Download and update {} to v{latest} now? [Y/n] ",
                                            cfg.brand.app_name
                                        ),
                                        true,
                                    ))
                            {
                                let outcome = upgrade_from_github_release(&cfg, &paths).await?;
                                println!("{}", outcome.message);
                                updated_from_release = true;
                            }
                        }
                    }
                }
            }

            let actions = install_binary::<Cli>(
                &cfg,
                &paths,
                InstallOptions {
                    system,
                    bin_dir,
                    no_copy: no_copy || updated_from_release,
                    install_aliases: aliases,
                    install_systemd: systemd,
                    install_systemd_system: systemd_system,
                    install_launchd: launchd,
                    install_openrc: openrc,
                    install_runit: runit,
                    install_cron: cron,
                    autostart,
                    enable_service: enable,
                    install_polkit: polkit,
                    trust_ca,
                    provision_tools,
                },
            )?;
            for a in actions {
                println!("  + {a}");
            }
            if vault_service {
                let op = PrivilegedOp::VaultServiceInstall {
                    observe_gid: detect_invoking_observe_gid(),
                };
                let out = execute_privileged(&op, &cfg, &paths)?;
                println!("  + {} (via {})", out.message, out.elevated_via);
            } else if !cfg!(windows) && !runtime.is_container {
                let vsvc = crate::vault::service::probe_vault_service_status(&cfg.brand.slug);
                if !vsvc.installed {
                    println!(
                        "  + File Vault service: NOT installed (separate root/admin plane; run `{}` to enable persistent File Vault)",
                        crate::host::privilege::vault_service_install_cli_hint(&cfg.brand.slug, &cfg.brand.cli_alias)
                    );
                }
            }
        }

        Commands::Uninstall {
            keep_cache,
            purge,
            unprotect_vaults,
        } => {
            // Fail closed on protected File Vault backings before prompting for elevation.
            check_uninstall_vault_guard(&cfg, &paths, unprotect_vaults)?;

            let mut elevated_reverted = false;
            if !runtime.is_root
                && !runtime.is_container
                && manifest_has_privileged_entries(&cfg, &paths, unprotect_vaults)
            {
                match execute_privileged(
                    &PrivilegedOp::UninstallPrivileged { unprotect_vaults },
                    &cfg,
                    &paths,
                ) {
                    Ok(out) => {
                        elevated_reverted = true;
                        println!("  - {} (via {})", out.message, out.elevated_via);
                    }
                    Err(e) => {
                        eprintln!("[warn] Automatic privilege elevation did not complete: {e}");
                    }
                }
            }

            let rep = uninstall_from_manifest_with_options(
                &cfg,
                &paths,
                keep_cache,
                purge,
                unprotect_vaults,
            )?;
            if !elevated_reverted && rep.reverted.is_empty() && rep.pending_privileged.is_empty() {
                println!("Nothing tracked in manifest to uninstall.");
            } else {
                for a in rep.reverted {
                    println!("  - {a}");
                }
                if !rep.pending_privileged.is_empty() {
                    let hint = uninstall_elevation_cli_hint(
                        &cfg,
                        &paths,
                        keep_cache,
                        purge,
                        unprotect_vaults,
                    );
                    println!(
                        "\nRemaining privileged rollback items (binary & manifest preserved so you can finish cleanup):"
                    );
                    for p in &rep.pending_privileged {
                        println!("  ! {p}");
                    }
                    println!("\nRun with elevated privileges:\n  {hint}");
                    anyhow::bail!(
                        "Uninstall incomplete: {} privileged item(s) still require root/admin cleanup.",
                        rep.pending_privileged.len()
                    );
                }
            }
        }

        Commands::Rollback { include_ca } => {
            let rep = rollback_runtime_alterations(&cfg, &paths, include_ca)?;
            for a in &rep.reverted {
                println!("  - {a}");
            }
            if !rep.pending_privileged.is_empty() && !runtime.is_root && !runtime.is_container {
                match execute_privileged(&PrivilegedOp::Rollback { include_ca }, &cfg, &paths) {
                    Ok(out) => {
                        println!("  - {} (via {})", out.message, out.elevated_via);
                    }
                    Err(e) => {
                        let exe_hint = std::env::current_exe()
                            .and_then(|p| p.canonicalize())
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|_| cfg.brand.cli_alias.clone());
                        println!(
                            "\nRemaining privileged rollback items (re-run with `sudo {exe_hint} rollback{}`):",
                            if include_ca { " --include-ca" } else { "" }
                        );
                        for p in &rep.pending_privileged {
                            println!("  ! {p}");
                        }
                        println!("  ! Elevation note: {e}");
                    }
                }
            } else if !rep.pending_privileged.is_empty() {
                let exe_hint = std::env::current_exe()
                    .and_then(|p| p.canonicalize())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| cfg.brand.cli_alias.clone());
                println!(
                    "\nRemaining privileged rollback items (re-run with `sudo {exe_hint} rollback{}`):",
                    if include_ca { " --include-ca" } else { "" }
                );
                for p in &rep.pending_privileged {
                    println!("  ! {p}");
                }
            } else if rep.reverted.is_empty() {
                println!(
                    "System is clean — no active firewall rules, DNS overrides, or runtime alterations found."
                );
            }
        }

        Commands::Manifest { json } => {
            let manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Manifest: {} ({} entries)",
                    paths.manifest_file.display(),
                    manifest.entries.len()
                );
                if let Some(ref rp) = manifest.runtime_ports {
                    println!(
                        "  Runtime Ports (PID {}): UI {}:{}, HTTP {}:{}, SOCKS5 :{}, Transparent :{}",
                        rp.pid,
                        rp.ui_bind,
                        rp.ui_port,
                        rp.proxy_bind,
                        rp.http_proxy_port,
                        rp.socks5_port,
                        rp.transparent_port
                    );
                    for ra in &rp.reassignments {
                        println!(
                            "    auto-reassigned {}: {}:{} -> {}:{}",
                            ra.service, ra.bind, ra.requested, ra.bind, ra.assigned
                        );
                    }
                }
                for e in &manifest.entries {
                    println!(
                        "  - [{}] {} (root: {}, recorded: {})",
                        e.kind,
                        e.target,
                        if e.requires_root { "yes" } else { "no" },
                        e.recorded_at
                    );
                }
            }
        }

        Commands::Cache { action } => match action {
            CacheCmd::Status => {
                let st = paths.cache_stats();
                println!(
                    "Cache Dir: {} ({} files, {} bytes)",
                    st.cache_dir, st.total_files, st.total_bytes
                );
                for b in &st.buckets {
                    println!(
                        "  - {:<15} {:>6} files  {:>10} B  ({})",
                        b.name, b.files, b.bytes, b.path
                    );
                }
            }
            CacheCmd::Clean { include_dns } => {
                let freed = paths.clean_cache(include_dns)?;
                println!(
                    "Cleaned {} (freed {} bytes). Config & creds untouched.",
                    paths.cache_dir.display(),
                    freed
                );
            }
        },

        Commands::Completions { shell } => {
            let sh = match shell {
                ShellArg::Bash => Shell::Bash,
                ShellArg::Zsh => Shell::Zsh,
                ShellArg::Fish => Shell::Fish,
            };
            let mut cmd = Cli::command();
            generate(sh, &mut cmd, &cfg.brand.slug, &mut std::io::stdout());
        }

        Commands::Doctor { json, probe, fix } => {
            if fix {
                #[cfg(target_os = "linux")]
                {
                    let stale_mounts = crate::vault::linux_fuse::find_stale_vault_mounts();
                    for mnt in &stale_mounts {
                        match crate::vault::linux_fuse::detach_stale_mount(std::path::Path::new(mnt)) {
                            Ok(true) => eprintln!("Detached stale File Vault mount: {mnt} (0700 backing preserved)"),
                            Ok(false) => {}
                            Err(e) => eprintln!("[warn] Could not detach stale vault mount {mnt}: {e}"),
                        }
                    }
                }
                let pruned = crate::host::doctor::prune_drifted_manifest_entries(&cfg, &paths)?;
                if pruned.is_empty() {
                    eprintln!("Manifest already matches the host: nothing to fix.");
                } else {
                    eprintln!("Dropped {} stale manifest record(s):", pruned.len());
                    for p in &pruned {
                        eprintln!("  {p}");
                    }
                }
            }
            let mut rep = run_doctor(&cfg, &paths);
            if probe {
                append_ai_live_probes(&mut rep, &cfg).await;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                if !cli.no_banner {
                    print!(
                        "{}",
                        render_banner(&cfg.brand, Some(&rep.runtime.mode_label), is_tty)
                    );
                }
                println!(
                    "Doctor Summary: {} pass · {} warn · {} fail · {} info\n",
                    rep.summary.pass, rep.summary.warn, rep.summary.fail, rep.summary.info
                );
                for c in &rep.checks {
                    let tag = match c.status {
                        CheckStatus::Pass => {
                            if is_tty {
                                "\x1b[32m[PASS]\x1b[0m"
                            } else {
                                "[PASS]"
                            }
                        }
                        CheckStatus::Warn => {
                            if is_tty {
                                "\x1b[33m[WARN]\x1b[0m"
                            } else {
                                "[WARN]"
                            }
                        }
                        CheckStatus::Fail => {
                            if is_tty {
                                "\x1b[31m[FAIL]\x1b[0m"
                            } else {
                                "[FAIL]"
                            }
                        }
                        CheckStatus::Info => {
                            if is_tty {
                                "\x1b[36m[INFO]\x1b[0m"
                            } else {
                                "[INFO]"
                            }
                        }
                    };
                    println!("  {tag} {:<38} {}", c.name, c.detail);
                    if let Some(ref rem) = c.remediation {
                        println!("         -> {rem}");
                    }
                }
                if !rep.what_was_done.is_empty() {
                    println!("\nTracked Alterations (what was done):");
                    for item in &rep.what_was_done {
                        println!("  * {item}");
                    }
                }
            }
        }

        Commands::Ai { action } => match action {
            AiCmd::Status { json } => {
                let view = crate::ai::build_ai_config_view(&cfg.ai);
                if json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    println!("AI Decision Engine:");
                    println!("  Enabled    : {}", view.decision.enabled);
                    println!(
                        "  Provider   : {} (schema v{}, {})",
                        view.decision.provider,
                        view.decision.schema_version,
                        if view.decision.calibrated {
                            "calibrated"
                        } else {
                            "uncalibrated"
                        }
                    );
                    println!("  Model      : {}", view.decision.model);
                    println!("  Endpoint   : {}", view.decision.endpoint);
                    println!(
                        "  API Key    : {}",
                        view.decision.api_key_resolution.source_label
                    );
                    if let Some(ref acc) = view.decision.account_id {
                        println!("  Account ID : {acc}");
                    }
                    println!("\nAI LLM Engine:");
                    println!("  Enabled    : {}", view.llm.enabled);
                    println!("  Protocol   : {} ({})", view.llm.api, view.llm.name);
                    println!("  Base URL   : {}", view.llm.base_url);
                    println!("  Auth Mode  : {}", view.llm.auth_mode);
                    match view.llm.auth_mode {
                        crate::ai::AuthMode::ApiKey => {
                            println!(
                                "  API Key    : {}",
                                view.llm.api_key_resolution.source_label
                            );
                        }
                        crate::ai::AuthMode::GoogleCredentials => {
                            println!(
                                "  Creds JSON : {} ({})",
                                view.llm.credentials_info.path,
                                view.llm
                                    .credentials_info
                                    .cred_type
                                    .as_deref()
                                    .unwrap_or("unverified")
                            );
                            println!(
                                "  GCP Target : project={}, location={}",
                                view.llm
                                    .gcp_project_resolved
                                    .as_deref()
                                    .unwrap_or("<unset>"),
                                view.llm
                                    .gcp_location_resolved
                                    .as_deref()
                                    .unwrap_or("<unset>")
                            );
                            if let Some(ref err) = view.llm.credentials_info.error {
                                println!("  Cred Error : {err}");
                            }
                        }
                    }
                    println!(
                        "  Model      : {}",
                        if view.llm.default_model.is_empty() {
                            "<unset>"
                        } else {
                            &view.llm.default_model
                        }
                    );
                    println!(
                        "  Thinking   : enabled={}, effort={}",
                        view.llm.thinking_enabled,
                        view.llm.thinking_effort.as_str()
                    );
                    println!("  Models     : {} cached", view.llm.models.len());
                }
            }
            AiCmd::Llm { action } => match action {
                AiLlmCmd::On => {
                    cfg.ai.llm.enabled = true;
                    save_config(&cfg, &paths.config_file)?;
                    println!("AI LLM engine enabled in {}.", paths.config_file.display());
                }
                AiLlmCmd::Off => {
                    cfg.ai.llm.enabled = false;
                    save_config(&cfg, &paths.config_file)?;
                    println!("AI LLM engine disabled in {}.", paths.config_file.display());
                }
                AiLlmCmd::Set {
                    api,
                    name,
                    base_url,
                    model,
                    api_key,
                    auth_mode,
                    max_tokens,
                    timeout,
                    thinking,
                    thinking_effort,
                    enable,
                } => {
                    if let Some(a) = api {
                        cfg.ai.llm.api = match a.trim().to_ascii_lowercase().as_str() {
                            "openai" | "openai-completions" => crate::ai::LlmApiKind::OpenaiCompletions,
                            "anthropic" | "anthropic-messages" => crate::ai::LlmApiKind::AnthropicMessages,
                            other => anyhow::bail!("Invalid --api '{other}' (use openai-completions or anthropic-messages)"),
                        };
                    }
                    if let Some(n) = name {
                        cfg.ai.llm.name = n;
                    }
                    if let Some(u) = base_url {
                        cfg.ai.llm.base_url = u.trim().trim_end_matches('/').to_string();
                    }
                    if let Some(m) = model {
                        cfg.ai.llm.default_model = m.trim().to_string();
                    }
                    if let Some(k) = api_key {
                        cfg.ai.llm.api_key = k.trim().to_string();
                    }
                    if let Some(am) = auth_mode {
                        cfg.ai.llm.auth_mode = match am.trim().to_ascii_lowercase().as_str() {
                            "api_key" | "api-key" => crate::ai::AuthMode::ApiKey,
                            "google_credentials" | "google-credentials" | "adc" => crate::ai::AuthMode::GoogleCredentials,
                            other => anyhow::bail!("Invalid --auth-mode '{other}' (use api_key or google_credentials)"),
                        };
                    }
                    if let Some(mt) = max_tokens {
                        cfg.ai.llm.max_tokens = mt.clamp(64, 131_072);
                    }
                    if let Some(t) = timeout {
                        cfg.ai.llm.timeout_secs = t.clamp(5, 600);
                    }
                    if let Some(th) = thinking {
                        cfg.ai.llm.thinking_enabled = th;
                    }
                    if let Some(eff_s) = thinking_effort {
                        cfg.ai.llm.thinking_effort = match eff_s.trim().to_ascii_lowercase().as_str() {
                            "none" => crate::ai::ThinkingEffort::None,
                            "minimal" => crate::ai::ThinkingEffort::Minimal,
                            "low" => crate::ai::ThinkingEffort::Low,
                            "medium" => crate::ai::ThinkingEffort::Medium,
                            "high" => crate::ai::ThinkingEffort::High,
                            "max" => crate::ai::ThinkingEffort::Max,
                            other => anyhow::bail!("Invalid --thinking-effort '{other}'"),
                        };
                    }
                    if enable {
                        cfg.ai.llm.enabled = true;
                    }
                    save_config(&cfg, &paths.config_file)?;
                    println!(
                        "Updated AI LLM config in {} (enabled={}, api={}, base_url={}, model={}).",
                        paths.config_file.display(),
                        cfg.ai.llm.enabled,
                        cfg.ai.llm.api,
                        cfg.ai.llm.base_url,
                        if cfg.ai.llm.default_model.is_empty() { "<unset>" } else { &cfg.ai.llm.default_model }
                    );
                }
                AiLlmCmd::Status => {
                    let view = crate::ai::build_ai_config_view(&cfg.ai);
                    println!("{}", serde_json::to_string_pretty(&view.llm)?);
                }
                AiLlmCmd::Models { save, json } => {
                    let res = crate::ai::llm::refresh_llm_models(&cfg.ai.llm).await;
                    if save && res.ok && !res.models.is_empty() {
                        cfg.ai.llm.models = res.models.clone();
                        save_config(&cfg, &paths.config_file)?;
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.ok {
                        println!(
                            "Discovered {} model(s) from {} ({}ms):",
                            res.models.len(),
                            res.request_url,
                            res.latency_ms
                        );
                        for m in &res.models {
                            let ctx = m
                                .context_window
                                .map(|n| format!(" ctx={n}"))
                                .unwrap_or_default();
                            let th = if m.supports_thinking {
                                " [thinking]"
                            } else {
                                ""
                            };
                            println!("  - {}{ctx}{th}", m.id);
                        }
                        if let Some(ref note) = res.note {
                            println!("Note: {note}");
                        }
                    } else {
                        eprintln!(
                            "Model discovery failed: {}",
                            res.error.as_deref().unwrap_or("unknown error")
                        );
                        if let Some(ref raw) = res.raw_response {
                            eprintln!("Provider response:\n{raw}");
                        }
                        std::process::exit(1);
                    }
                }
                AiLlmCmd::Probe {
                    connection_only,
                    verbose,
                    json,
                } => {
                    let res = if connection_only || cfg.ai.llm.default_model.trim().is_empty() {
                        crate::ai::llm::probe_llm_connection(&cfg.ai.llm).await
                    } else {
                        crate::ai::llm::ping_llm_model(&cfg.ai.llm, None).await
                    };
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("LLM Probe ({}): {}", res.mode, res.summary);
                        println!("  Endpoint : {}", res.request_url);
                        if let Some(code) = res.http_status {
                            println!("  HTTP     : {code} ({}ms)", res.latency_ms);
                        }
                        if let Some(ref err) = res.error {
                            println!("  Error    : {err}");
                        }
                        if (verbose || !res.ok)
                            && let Some(ref raw) = res.raw_response {
                                println!("\n--- Provider Response ---\n{raw}");
                            }
                    }
                    if !res.ok {
                        std::process::exit(1);
                    }
                }
            },
            AiCmd::Decision { action } => match action {
                AiDecisionCmd::On => {
                    cfg.ai.decision.enabled = true;
                    save_config(&cfg, &paths.config_file)?;
                    println!(
                        "AI Decision engine enabled in {}.",
                        paths.config_file.display()
                    );
                }
                AiDecisionCmd::Off => {
                    cfg.ai.decision.enabled = false;
                    save_config(&cfg, &paths.config_file)?;
                    println!(
                        "AI Decision engine disabled in {}.",
                        paths.config_file.display()
                    );
                }
                AiDecisionCmd::Set {
                    provider,
                    endpoint,
                    model,
                    api_key,
                    account_id,
                    timeout,
                    enable,
                } => {
                    if let Some(p) = provider {
                        let pl = p.trim().to_ascii_lowercase();
                        if !crate::ai::decisions::PROVIDER_IDS.contains(&pl.as_str()) {
                            anyhow::bail!(
                                "Invalid --provider '{p}' (expected one of: {})",
                                crate::ai::decisions::PROVIDER_IDS.join(", ")
                            );
                        }
                        cfg.ai.decision.provider = pl;
                    }
                    if let Some(ep) = endpoint {
                        cfg.ai.decision.endpoint = ep.trim().trim_end_matches('/').to_string();
                    }
                    if let Some(m) = model {
                        cfg.ai.decision.model = m.trim().to_string();
                    }
                    if let Some(k) = api_key {
                        cfg.ai.decision.api_key = k.trim().to_string();
                    }
                    if let Some(acc) = account_id {
                        let t = acc.trim();
                        cfg.ai.decision.account_id = if t.is_empty() { None } else { Some(t.to_string()) };
                    }
                    if let Some(t) = timeout {
                        cfg.ai.decision.timeout_secs = t.clamp(3, 120);
                    }
                    if enable {
                        cfg.ai.decision.enabled = true;
                    }
                    save_config(&cfg, &paths.config_file)?;
                    println!(
                        "Updated AI Decision config in {} (enabled={}, provider={}, endpoint={}, model={}, timeout={}s).",
                        paths.config_file.display(),
                        cfg.ai.decision.enabled,
                        cfg.ai.decision.provider,
                        cfg.ai.decision.endpoint,
                        cfg.ai.decision.model,
                        cfg.ai.decision.timeout_secs
                    );
                }
                AiDecisionCmd::Status => {
                    let view = crate::ai::build_ai_config_view(&cfg.ai);
                    println!("{}", serde_json::to_string_pretty(&view.decision)?);
                }
                AiDecisionCmd::Models { save, json } => {
                    let res = crate::ai::decisions::list_decision_models(&cfg.ai.decision).await;
                    if save && res.ok && !res.models.is_empty() {
                        cfg.ai.decision.models = res.models.clone();
                        save_config(&cfg, &paths.config_file)?;
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.ok {
                        println!(
                            "Discovered {} decision model(s) from {} ({}ms):",
                            res.models.len(),
                            res.request_url,
                            res.latency_ms
                        );
                        for m in &res.models {
                            println!("  - {} ({})", m.id, m.name);
                        }
                        if let Some(ref note) = res.note {
                            println!("Note: {note}");
                        }
                    } else {
                        eprintln!(
                            "Decision model discovery failed: {}",
                            res.error.as_deref().unwrap_or("unknown error")
                        );
                        if let Some(ref raw) = res.raw_response {
                            eprintln!("Provider response:\n{raw}");
                        }
                        std::process::exit(1);
                    }
                }
                AiDecisionCmd::Probe {
                    connection_only,
                    verbose,
                    json,
                } => {
                    if connection_only {
                        let res =
                            crate::ai::decisions::list_decision_models(&cfg.ai.decision).await;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else if res.ok {
                            println!(
                                "Decision Connection Probe: OK ({} models, {}ms)",
                                res.models.len(),
                                res.latency_ms
                            );
                        } else {
                            eprintln!(
                                "Decision Connection Probe FAILED: {}",
                                res.error.as_deref().unwrap_or("unknown")
                            );
                            if let Some(ref raw) = res.raw_response {
                                eprintln!("Provider response:\n{raw}");
                            }
                        }
                        if !res.ok {
                            std::process::exit(1);
                        }
                    } else {
                        let res =
                            crate::ai::decisions::probe_decision_eval(&cfg.ai.decision, None, None)
                                .await;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!(
                                "Decision Probe ({} -> {}): {}",
                                res.provider, res.model, res.summary
                            );
                            println!("  Endpoint : {}", res.request_url);
                            if let Some(code) = res.http_status {
                                println!("  HTTP     : {code} ({}ms)", res.latency_ms);
                            }
                            if let Some(ref err) = res.error {
                                println!("  Error    : {err}");
                            }
                            if (verbose || !res.ok)
                                && let Some(ref raw) = res.raw_response {
                                    println!("\n--- Provider Response ---\n{raw}");
                                }
                        }
                        if !res.ok {
                            std::process::exit(1);
                        }
                    }
                }
            },
            AiCmd::Probe {
                llm,
                decision,
                verbose,
                json,
            } => {
                let run_dec = decision || (!llm && cfg.ai.decision.enabled);
                let run_llm = llm || (!decision && cfg.ai.llm.enabled);
                if !run_dec && !run_llm {
                    println!(
                        "Neither AI Decision nor AI LLM is enabled. Enable one via `{} ai decision on` / `{} ai llm on` or pass --decision / --llm.",
                        cfg.brand.cli_alias, cfg.brand.cli_alias
                    );
                    return Ok(());
                }
                let dec_res = if run_dec {
                    Some(
                        crate::ai::decisions::probe_decision_eval(&cfg.ai.decision, None, None)
                            .await,
                    )
                } else {
                    None
                };
                let llm_res = if run_llm {
                    let r = if !cfg.ai.llm.default_model.trim().is_empty() {
                        crate::ai::llm::ping_llm_model(&cfg.ai.llm, None).await
                    } else {
                        crate::ai::llm::probe_llm_connection(&cfg.ai.llm).await
                    };
                    Some(r)
                } else {
                    None
                };
                let any_fail = dec_res.as_ref().map(|r| !r.ok).unwrap_or(false)
                    || llm_res.as_ref().map(|r| !r.ok).unwrap_or(false);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": !any_fail,
                            "decision": dec_res,
                            "llm": llm_res,
                        }))?
                    );
                } else {
                    if let Some(ref r) = dec_res {
                        println!("[Decision {} -> {}] {}", r.provider, r.model, r.summary);
                        if let Some(ref err) = r.error {
                            println!("  Error: {err}");
                        }
                        if (verbose || !r.ok)
                            && let Some(ref raw) = r.raw_response {
                                println!("  Raw:\n{raw}");
                            }
                    }
                    if let Some(ref r) = llm_res {
                        println!(
                            "[LLM {} -> {}] {}",
                            r.api,
                            if r.model.is_empty() {
                                "<connection>"
                            } else {
                                &r.model
                            },
                            r.summary
                        );
                        if let Some(ref err) = r.error {
                            println!("  Error: {err}");
                        }
                        if (verbose || !r.ok)
                            && let Some(ref raw) = r.raw_response {
                                println!("  Raw:\n{raw}");
                            }
                    }
                }
                if any_fail {
                    std::process::exit(1);
                }
            }
        },

        Commands::Rewrites { action } => {
            handle_rewrites_cli(&cfg, &paths, action).await?;
        }

        Commands::Fixtures { action } => {
            handle_fixtures_cli(&cfg, &paths, action).await?;
        }

        Commands::Dissectors { action } => {
            handle_dissectors_cli(&cfg, &paths, action).await?;
        }

        Commands::Version { json } => {
            let info = BuildInfo::current(cfg.brand.clone());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "build": info,
                        "runtime": runtime,
                    }))?
                );
            } else {
                if !cli.no_banner {
                    print!(
                        "{}",
                        render_banner(&cfg.brand, Some(&runtime.mode_label), is_tty)
                    );
                }
                println!("Version    : {} ({})", info.version, info.git_hash);
                println!("Built      : {}", info.build_date);
                println!("Target     : {}", info.rust_target);
                println!("Context    : {}", runtime.mode_label);
                println!("Repository : {}", info.brand.repository);
            }
        }

        Commands::Update {
            check,
            from_local,
            yes,
        } => {
            if let Some(src) = from_local {
                let msg = update_from_local_binary(&cfg, &paths, &src)?;
                println!("{msg}");
            } else if check {
                let res = check_for_update(&cfg).await;
                println!("Current : v{}", res.current_version);
                if let Some(ref latest) = res.latest_version {
                    println!("Latest  : v{latest}");
                }
                println!("Status  : {}", res.status);
                println!("Detail  : {}", res.detail);
                if let Some(ref url) = res.release_url {
                    println!("Release : {url}");
                }
                if res.update_available {
                    println!("Upgrade : {} update", cfg.brand.cli_alias);
                }
            } else {
                let res = check_for_update(&cfg).await;
                println!("Current : v{}", res.current_version);
                if let Some(ref latest) = res.latest_version {
                    println!("Latest  : v{latest}");
                }
                if res.status == "up_to_date" {
                    println!("{}", res.detail);
                    return Ok(());
                }
                if !res.update_available {
                    anyhow::bail!("{}", res.detail);
                }
                if runtime.is_container {
                    let latest = res.latest_version.as_deref().unwrap_or("latest");
                    anyhow::bail!(
                        "Running inside a container: rebuild or redeploy the container image with {} v{latest} (or pass `--from-local <binary>`).",
                        cfg.brand.app_name
                    );
                }
                let latest = res.latest_version.as_deref().unwrap_or("latest");
                let target = resolve_update_target_path(&cfg, &paths);
                if is_tty
                    && !yes
                    && !prompt_yes_no(
                        &format!(
                            "Update {} from v{} to v{latest} at {}? [Y/n] ",
                            cfg.brand.app_name,
                            res.current_version,
                            target.display()
                        ),
                        true,
                    )
                {
                    println!("Update cancelled (keeping v{}).", res.current_version);
                    return Ok(());
                }
                let outcome = upgrade_from_github_release(&cfg, &paths).await?;
                println!("{}", outcome.message);

                let svc = probe_service_status(&cfg);
                let running_inst = crate::host::instance::read_running_instance(&paths, &cfg);
                if (svc.installed && svc.active) || running_inst.is_some() {
                    if is_tty
                        && !yes
                        && prompt_yes_no(
                            &format!(
                                "Restart running {} daemon now to load v{}? [Y/n] ",
                                cfg.brand.app_name, outcome.version
                            ),
                            true,
                        )
                    {
                        if svc.installed && svc.active {
                            let msg = service_control(
                                &cfg,
                                "restart",
                                svc.scope.as_deref() == Some("system"),
                            )?;
                            println!("{msg}");
                        } else {
                            let stop_msg = stop_running_instance(&cfg, &paths)?;
                            println!("{stop_msg}");
                            let inst = spawn_background_daemon(&cfg, &paths, &[], false)?;
                            println!(
                                "Restarted {} in background (PID {}, Web UI: {}).",
                                cfg.brand.app_name, inst.pid, inst.ui_url
                            );
                        }
                    } else {
                        println!(
                            "Notice: An existing {} daemon is running. Restart it to load v{}: {} restart",
                            cfg.brand.app_name, outcome.version, cfg.brand.cli_alias
                        );
                    }
                }
            }
        }

        Commands::Export {
            format,
            output,
            limit,
            host,
            process,
            verdict,
            unmasked,
        } => {
            if !format.eq_ignore_ascii_case("har") {
                anyhow::bail!("Unsupported export format '{format}' (supported: har)");
            }
            let mask = !unmasked;
            let (eff, inst) = effective_runtime_config(&cfg, &paths);
            let svc = probe_service_status(&eff);
            let running = inst.is_some() || svc.active;
            let har_bytes: Vec<u8> = if running && paths.token_file.is_file() {
                let tok = std::fs::read_to_string(&paths.token_file)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
                    "127.0.0.1"
                } else {
                    eff.ui_bind.as_str()
                };
                let enc_q = |s: &str| -> String {
                    s.bytes()
                        .map(|b| {
                            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                                (b as char).to_string()
                            } else {
                                format!("%{b:02X}")
                            }
                        })
                        .collect()
                };
                let mut qs = vec![
                    "format=har".to_string(),
                    format!("limit={}", limit.clamp(1, 2000)),
                    format!("mask={}", if mask { "true" } else { "false" }),
                ];
                if let Some(ref h) = host {
                    qs.push(format!("host={}", enc_q(h)));
                }
                if let Some(ref p) = process {
                    qs.push(format!("process={}", enc_q(p)));
                }
                if let Some(ref v) = verdict {
                    qs.push(format!("verdict={}", enc_q(v)));
                }
                let url = format!("http://{ui_host}:{}/api/flows?{}", eff.ui_port, qs.join("&"));
                let auth_hdr = vec![("Authorization".into(), format!("Bearer {tok}"))];
                let resp = crate::ai::http_request(
                    http::Method::GET,
                    &url,
                    &auth_hdr,
                    None,
                    std::time::Duration::from_secs(10),
                )
                .await
                .context("query local Glasstap daemon for HAR export")?;
                if resp.status != 200 {
                    anyhow::bail!(
                        "daemon returned HTTP {} exporting HAR: {}",
                        resp.status,
                        String::from_utf8_lossy(&resp.body)
                    );
                }
                resp.body
            } else {
                let mut archived: Vec<crate::collector::FlowRecord> = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&paths.archive_flows_dir) {
                    let mut files: Vec<PathBuf> = rd
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                        .collect();
                    files.sort();
                    for fpath in files.into_iter().rev().take(limit.clamp(1, 2000)) {
                        if let Ok(raw) = std::fs::read_to_string(&fpath)
                            && let Ok(rec) = serde_json::from_str::<crate::collector::FlowRecord>(&raw)
                        {
                            if let Some(ref h) = host
                                && !rec.host.to_ascii_lowercase().contains(&h.to_ascii_lowercase())
                            {
                                continue;
                            }
                            if let Some(ref p) = process
                                && !rec.process.to_ascii_lowercase().contains(&p.to_ascii_lowercase())
                            {
                                continue;
                            }
                            if let Some(ref v) = verdict
                                && !rec.verdict.eq_ignore_ascii_case(v)
                            {
                                continue;
                            }
                            archived.push(rec);
                        }
                    }
                }
                let har = crate::collector::to_har(
                    &archived,
                    &cfg.brand.app_name,
                    crate::brand::APP_VERSION,
                    mask,
                );
                serde_json::to_vec_pretty(&har)?
            };
            if let Some(out_path) = output {
                std::fs::write(&out_path, &har_bytes)
                    .with_context(|| format!("write HAR export {}", out_path.display()))?;
                println!("Exported HAR 1.2 archive -> {}", out_path.display());
            } else {
                println!("{}", String::from_utf8_lossy(&har_bytes));
            }
        }

        Commands::About => {
            let info = BuildInfo::current(cfg.brand.clone());
            if !cli.no_banner {
                print!(
                    "{}",
                    render_banner(&cfg.brand, Some(&runtime.mode_label), is_tty)
                );
            }
            println!("Build date : {}", info.build_date);
            println!(
                "CLI alias  : {} (slug: {})",
                info.brand.cli_alias, info.brand.slug
            );
            println!("nft table  : {}", info.brand.nft_table);
            println!("Context    : {}", runtime.mode_label);
            println!("\n{CHANGELOG_MD}");
        }

        Commands::Vault { action } => {
            handle_vault_cli(action, &cfg, &paths).await?;
        }

        Commands::InternalVaultNotify { .. } => unreachable!("handled above"),

        Commands::InternalVaultDaemon {
            ui_bind,
            ui_port,
            state_dir,
            run_dir,
            observe_gid,
            timeout_secs,
            confirm_pin,
            expected_admin_uid,
        } => {
            let mut vpaths = crate::vault::VaultPaths::system_default();
            if let Some(sd) = state_dir {
                vpaths.state_dir = sd;
            }
            if let Some(rd) = run_dir {
                vpaths.run_dir = rd;
            }
            let eff_gid = observe_gid.or_else(detect_invoking_observe_gid);
            let dcfg = crate::vault::daemon::VaultDaemonConfig {
                paths: vpaths,
                ui_bind: ui_bind.unwrap_or_else(|| cfg.vault_ui_bind.clone()),
                ui_port: ui_port.unwrap_or(cfg.vault_ui_port),
                request_timeout_secs: timeout_secs.unwrap_or(cfg.vault_request_timeout_secs),
                observe_gid: eff_gid,
                confirm_pin,
                expected_admin_uid: expected_admin_uid.unwrap_or(0),
            };
            crate::vault::daemon::run_vault_daemon(dcfg).await?;
        }

        Commands::InternalPrivileged { op } => {
            let typed = match op {
                PrivilegedCliOp::FirewallEnable {
                    proxy_uid,
                    containers,
                    transparent_port,
                    intercept_ports,
                    all_ports,
                } => {
                    let parsed_ports = match intercept_ports {
                        Some(ref csv) if !csv.trim().is_empty() => parse_port_list(csv)?,
                        _ => Vec::new(),
                    };
                    PrivilegedOp::FirewallEnable {
                        proxy_uid,
                        include_containers: containers,
                        transparent_port,
                        intercept_ports: parsed_ports,
                        all_ports,
                    }
                }
                PrivilegedCliOp::FirewallDisable => PrivilegedOp::FirewallDisable,
                PrivilegedCliOp::CaInstall { provision_tools } => {
                    PrivilegedOp::CaInstall { provision_tools }
                }
                PrivilegedCliOp::CaUninstall => PrivilegedOp::CaUninstall,
                PrivilegedCliOp::CaRotate => PrivilegedOp::CaRotate,
                PrivilegedCliOp::DnsRoute {
                    dns_ip,
                    dns_port,
                    interface,
                } => PrivilegedOp::DnsRoute {
                    dns_ip,
                    dns_port,
                    interface,
                },
                PrivilegedCliOp::DnsRevert { interface } => PrivilegedOp::DnsRevert { interface },
                PrivilegedCliOp::Rollback { include_ca } => PrivilegedOp::Rollback { include_ca },
                PrivilegedCliOp::UninstallPrivileged { unprotect_vaults } => {
                    PrivilegedOp::UninstallPrivileged { unprotect_vaults }
                }
                PrivilegedCliOp::VaultProtect {
                    target,
                    mode,
                    hide_names,
                    encrypted,
                } => PrivilegedOp::VaultProtect {
                    target,
                    mode: mode.parse()?,
                    hide_names,
                    force_encrypted: encrypted,
                },
                PrivilegedCliOp::VaultUnprotect { target } => PrivilegedOp::VaultUnprotect {
                    target_or_id: target,
                },
                PrivilegedCliOp::VaultMintSession => PrivilegedOp::VaultMintSession,
                PrivilegedCliOp::VaultListPending => PrivilegedOp::VaultListPending,
                PrivilegedCliOp::VaultDecide {
                    request_id,
                    decision,
                    lease_secs,
                    force_interpreter,
                } => {
                    let dec = match decision.as_str() {
                        "allow" => crate::vault::store::DecisionKind::AllowOnce,
                        "lease" => crate::vault::store::DecisionKind::AllowLease,
                        "deny" => crate::vault::store::DecisionKind::DenyOnce,
                        "always-allow" => crate::vault::store::DecisionKind::AllowAlways,
                        "always-deny" => crate::vault::store::DecisionKind::DenyAlways,
                        other => anyhow::bail!("invalid vault decision '{other}'"),
                    };
                    PrivilegedOp::VaultDecide {
                        request_id,
                        decision: dec,
                        lease_secs,
                        force_interpreter,
                    }
                }
                PrivilegedCliOp::VaultRules => PrivilegedOp::VaultRules,
                PrivilegedCliOp::VaultRuleRemove { rule_id } => {
                    PrivilegedOp::VaultRuleRemove { rule_id }
                }
                PrivilegedCliOp::VaultStop => PrivilegedOp::VaultStop,
                PrivilegedCliOp::VaultServiceInstall { observe_gid } => {
                    PrivilegedOp::VaultServiceInstall { observe_gid }
                }
                PrivilegedCliOp::VaultServiceUninstall => PrivilegedOp::VaultServiceUninstall,
            };
            let msg = execute_direct(&typed, &cfg, &paths)?;
            println!("{msg}");
        }
    }

    Ok(())
}

fn detect_invoking_observe_gid() -> Option<u32> {
    if let Ok(raw) = std::env::var("SUDO_GID")
        && let Ok(g) = raw.trim().parse::<u32>()
    {
        return Some(g);
    }
    #[cfg(unix)]
    {
        let egid = unsafe { libc::getegid() };
        if egid != 0 {
            return Some(egid);
        }
    }
    None
}

fn parse_duration_secs(s: &str) -> Result<u64> {
    let t = s.trim().to_ascii_lowercase();
    if let Some(m) = t.strip_suffix('m') {
        return Ok(m.parse::<u64>()?.saturating_mul(60));
    }
    if let Some(h) = t.strip_suffix('h') {
        return Ok(h.parse::<u64>()?.saturating_mul(3600));
    }
    let secs = t.strip_suffix('s').unwrap_or(&t);
    Ok(secs.parse::<u64>()?)
}

async fn handle_vault_cli(action: VaultCmd, cfg: &AppConfig, paths: &AppPaths) -> Result<()> {
    match action {
        VaultCmd::Protect {
            path,
            mode,
            hide_names,
            encrypted,
        } => {
            let abs = std::fs::canonicalize(&path)
                .with_context(|| format!("resolve target path {}", path.display()))?;
            let parsed_mode: crate::vault::VaultMode = mode.parse()?;
            let op = PrivilegedOp::VaultProtect {
                target: abs,
                mode: parsed_mode,
                hide_names,
                force_encrypted: encrypted,
            };
            let out = execute_privileged(&op, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Unprotect { target } => {
            let target_path = std::path::Path::new(&target);
            let is_symlink = std::fs::symlink_metadata(target_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            let resolved = if is_symlink {
                if target_path.is_absolute() {
                    target
                } else if let (Some(parent), Some(name)) = (
                    target_path.parent(),
                    target_path.file_name(),
                ) {
                    let abs_parent = if parent.as_os_str().is_empty() {
                        std::env::current_dir().ok()
                    } else {
                        std::fs::canonicalize(parent).ok()
                    };
                    abs_parent
                        .map(|p| p.join(name).to_string_lossy().into_owned())
                        .unwrap_or(target)
                } else {
                    target
                }
            } else {
                std::fs::canonicalize(&target)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or(target)
            };
            let op = PrivilegedOp::VaultUnprotect {
                target_or_id: resolved,
            };
            let out = execute_privileged(&op, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Up {
            ui_bind,
            ui_port,
            confirm_pin,
            state_dir,
            run_dir,
        } => {
            let exe = std::env::current_exe()?.canonicalize()?;
            #[cfg(unix)]
            let is_elevated = unsafe { libc::geteuid() } == 0;
            #[cfg(windows)]
            let is_elevated = crate::vault::win_ipc::is_elevated_admin();
            #[cfg(not(any(unix, windows)))]
            let is_elevated = false;
            let sys_bin_ok = crate::host::privilege::resolve_vault_privileged_binary(&cfg.brand.slug)
                .is_ok();
            crate::vault::daemon::vault_start_preflight_with_hint(
                is_elevated,
                &exe,
                cfg!(unix),
                sys_bin_ok,
                &cfg.brand.slug,
                &cfg.brand.cli_alias,
            )?;
            let mut vpaths = crate::vault::VaultPaths::system_default();
            if let Some(sd) = state_dir {
                vpaths.state_dir = sd;
            }
            if let Some(rd) = run_dir {
                vpaths.run_dir = rd;
            }
            let dcfg = crate::vault::daemon::VaultDaemonConfig {
                paths: vpaths,
                ui_bind: ui_bind.unwrap_or_else(|| cfg.vault_ui_bind.clone()),
                ui_port: ui_port.unwrap_or(cfg.vault_ui_port),
                request_timeout_secs: cfg.vault_request_timeout_secs,
                observe_gid: detect_invoking_observe_gid(),
                confirm_pin,
                expected_admin_uid: 0,
            };
            crate::vault::daemon::run_vault_daemon(dcfg).await?;
        }
        VaultCmd::Start {
            daemon,
            ui_bind,
            ui_port,
            confirm_pin,
            state_dir,
            run_dir,
        } => {
            if !daemon {
                let mut vpaths = crate::vault::VaultPaths::system_default();
                if let Some(sd) = state_dir {
                    vpaths.state_dir = sd;
                }
                if let Some(rd) = run_dir {
                    vpaths.run_dir = rd;
                }
                let dcfg = crate::vault::daemon::VaultDaemonConfig {
                    paths: vpaths,
                    ui_bind: ui_bind.unwrap_or_else(|| cfg.vault_ui_bind.clone()),
                    ui_port: ui_port.unwrap_or(cfg.vault_ui_port),
                    request_timeout_secs: cfg.vault_request_timeout_secs,
                    observe_gid: detect_invoking_observe_gid(),
                    confirm_pin,
                    expected_admin_uid: 0,
                };
                crate::vault::daemon::run_vault_daemon(dcfg).await?;
                return Ok(());
            }
            let mut vpaths = crate::vault::VaultPaths::system_default();
            if let Some(ref sd) = state_dir {
                vpaths.state_dir = sd.clone();
            }
            if let Some(ref rd) = run_dir {
                vpaths.run_dir = rd.clone();
            }
            let exe = std::env::current_exe()?.canonicalize()?;
            #[cfg(unix)]
            let is_elevated = unsafe { libc::geteuid() } == 0;
            #[cfg(windows)]
            let is_elevated = crate::vault::win_ipc::is_elevated_admin();
            #[cfg(not(any(unix, windows)))]
            let is_elevated = false;
            let sys_bin_ok = crate::host::privilege::resolve_vault_privileged_binary(&cfg.brand.slug)
                .is_ok();
            crate::vault::daemon::vault_start_preflight_with_hint(
                is_elevated,
                &exe,
                cfg!(unix),
                sys_bin_ok,
                &cfg.brand.slug,
                &cfg.brand.cli_alias,
            )?;
            let mut cmd = std::process::Command::new(&exe);
            cmd.arg("--no-banner").arg("_vault-daemon");
            if let Some(b) = ui_bind {
                cmd.args(["--ui-bind", &b]);
            }
            if let Some(p) = ui_port {
                cmd.args(["--ui-port", &p.to_string()]);
            }
            if let Some(sd) = state_dir {
                cmd.arg("--state-dir").arg(sd);
            }
            if let Some(rd) = run_dir {
                cmd.arg("--run-dir").arg(rd);
            }
            if let Some(pin) = confirm_pin {
                cmd.args(["--confirm-pin", &pin]);
            }
            if let Some(g) = detect_invoking_observe_gid() {
                cmd.args(["--observe-gid", &g.to_string()]);
            }
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let mut child = cmd.spawn().context("spawn background _vault-daemon")?;
            let child_pid = child.id();
            let observe_sock = vpaths.observe_sock();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut ready = false;
            while std::time::Instant::now() < deadline {
                if let Some(status) = child.try_wait().context("check _vault-daemon status")? {
                    anyhow::bail!(
                        "File Vault daemon (pid={child_pid}) exited immediately with status {status}"
                    );
                }
                if let Ok(st) = crate::vault::observe_client::fetch_observe_status(&observe_sock).await
                    && st.pid == child_pid
                {
                    ready = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if !ready {
                if let Some(status) = child.try_wait().ok().flatten() {
                    anyhow::bail!(
                        "File Vault daemon (pid={child_pid}) exited before becoming ready (status {status})"
                    );
                }
                anyhow::bail!(
                    "File Vault daemon (pid={child_pid}) did not become ready within 3s (expected {})",
                    observe_sock.display()
                );
            }
            println!(
                "Started Glasstap File Vault daemon in background (pid={child_pid}). Run `{} vault status` or `{} vault panel`.",
                cfg.brand.cli_alias,
                cfg.brand.cli_alias
            );
        }
        VaultCmd::Stop => {
            let out = execute_privileged(&PrivilegedOp::VaultStop, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Status { json } => {
            let sock = crate::vault::VaultPaths::system_default().observe_sock();
            match crate::vault::observe_client::fetch_observe_status(&sock).await {
                Ok(st) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!(
                            "File Vault Daemon: RUNNING (pid={}, backend={}, console=http://{}:{})",
                            st.pid, st.backend, st.ui_bind, st.ui_port
                        );
                        println!(
                            "  Pending: {} | Active Leases: {} | Persistent Rules: {} | PIN Required: {}",
                            st.pending_count, st.active_leases, st.rule_count, st.confirm_pin_required
                        );
                        for v in &st.vaults {
                            println!(
                                "  - {} [{}] ({}, mode={}, storage={}, fs={}, mounted={}) -> {}",
                                v.id,
                                v.name,
                                v.target_kind,
                                v.mode,
                                v.storage_backend,
                                v.fs_type,
                                v.mounted,
                                v.logical_path
                            );
                        }
                    }
                }
                Err(e) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({ "running": false, "error": e.to_string() })
                        );
                    } else {
                        println!("File Vault Daemon: STOPPED ({e})");
                    }
                }
            }
        }
        VaultCmd::Panel { open } => {
            let out = execute_privileged(&PrivilegedOp::VaultMintSession, cfg, paths)?;
            let parsed: serde_json::Value = serde_json::from_str(&out.message)
                .with_context(|| format!("parse vault mint response: {}", out.message))?;
            let url = parsed["url"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing url in mint response"))?;
            let ttl = parsed["ttl_secs"].as_u64().unwrap_or(60);
            println!("Vault Approval Console (one-time bootstrap URL, valid {ttl}s, closure-memory only):");
            println!("{url}");
            println!("Note: Open this in your normal browser profile, NOT an agent-controlled CDP/Playwright browser.");
            if open {
                #[cfg(target_os = "macos")]
                let _ = std::process::Command::new("open").arg(url).spawn();
                #[cfg(target_os = "linux")]
                let _ = std::process::Command::new("xdg-open").arg(url).spawn();
                #[cfg(windows)]
                let _ = std::process::Command::new("cmd")
                    .args(["/C", "start", "", url])
                    .spawn();
            }
        }
        VaultCmd::Watch { state_dir, run_dir } => {
            #[cfg(windows)]
            if !crate::vault::win_ipc::is_elevated_admin() {
                anyhow::bail!(
                    "File Vault watch requires Administrator privileges on Windows; open an Administrator PowerShell and run `{} vault watch`",
                    cfg.brand.cli_alias
                );
            }
            #[cfg(unix)]
            if unsafe { libc::geteuid() } != 0 {
                let root_bin =
                    crate::host::privilege::resolve_vault_privileged_binary(&cfg.brand.slug)?;
                let has_tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
                    || std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open("/dev/tty")
                        .is_ok();
                if !has_tty {
                    anyhow::bail!(
                        "File Vault watch requires root access to admin.sock; run in a terminal: sudo {} vault watch",
                        root_bin.display()
                    );
                }
                eprintln!(
                    "File Vault watch requires root/admin access — elevating via sudo ({})...",
                    root_bin.display()
                );
                let mut cmd = std::process::Command::new("sudo");
                cmd.arg("--")
                    .arg(&root_bin)
                    .args(["--no-banner", "vault", "watch"]);
                if let Some(ref sd) = state_dir {
                    cmd.arg("--state-dir").arg(sd);
                }
                if let Some(ref rd) = run_dir {
                    cmd.arg("--run-dir").arg(rd);
                }
                let status = cmd
                    .status()
                    .with_context(|| format!("elevate `{} vault watch` via sudo", root_bin.display()))?;
                if !status.success() {
                    std::process::exit(status.code().unwrap_or(1));
                }
                return Ok(());
            }
            let mut vpaths = crate::vault::VaultPaths::system_default();
            if let Some(sd) = state_dir {
                vpaths.state_dir = sd;
            }
            if let Some(rd) = run_dir {
                vpaths.run_dir = rd;
            }
            crate::vault::watch_tui::run_vault_watch(&vpaths).await?;
        }
        VaultCmd::List => {
            let out = execute_privileged(&PrivilegedOp::VaultListPending, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Decide {
            id,
            decision,
            lease,
            remember,
            force_interpreter,
        } => {
            let low = decision.trim().to_ascii_lowercase();
            let (kind, lease_secs) = match (low.as_str(), lease.as_deref(), remember) {
                ("allow", Some(dur), false) => (
                    crate::vault::store::DecisionKind::AllowLease,
                    Some(parse_duration_secs(dur)?),
                ),
                ("allow", None, true) => (crate::vault::store::DecisionKind::AllowAlways, None),
                ("allow", None, false) => (crate::vault::store::DecisionKind::AllowOnce, None),
                ("deny", _, true) => (crate::vault::store::DecisionKind::DenyAlways, None),
                ("deny", _, false) => (crate::vault::store::DecisionKind::DenyOnce, None),
                _ => anyhow::bail!("invalid decision '{decision}' (use 'allow' or 'deny')"),
            };
            let op = PrivilegedOp::VaultDecide {
                request_id: id,
                decision: kind,
                lease_secs,
                force_interpreter,
            };
            let out = execute_privileged(&op, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Rules => {
            let out = execute_privileged(&PrivilegedOp::VaultRules, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Unrule { id } => {
            let out =
                execute_privileged(&PrivilegedOp::VaultRuleRemove { rule_id: id }, cfg, paths)?;
            println!("{}", out.message);
        }
        VaultCmd::Audit { limit, json } => {
            let sock = crate::vault::VaultPaths::system_default().observe_sock();
            let entries = crate::vault::observe_client::fetch_observe_audit(&sock, limit).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else if entries.is_empty() {
                println!("No File Vault audit entries yet.");
            } else {
                for e in entries {
                    let dlp = if e.dlp_tags.is_empty() {
                        String::new()
                    } else {
                        format!(" [DLP: {}]", e.dlp_tags.join(","))
                    };
                    println!(
                        "{} | {:?} | {} | {} | {} | {} (pid={}){}",
                        e.timestamp,
                        e.outcome,
                        e.op,
                        e.vault_name,
                        e.rel_path,
                        e.caller_chain,
                        e.caller_pid,
                        dlp
                    );
                }
            }
        }
        VaultCmd::Service { action } => match action {
            VaultServiceCmd::Install => {
                let op = PrivilegedOp::VaultServiceInstall {
                    observe_gid: detect_invoking_observe_gid(),
                };
                let out = execute_privileged(&op, cfg, paths)?;
                println!("{}", out.message);
            }
            VaultServiceCmd::Uninstall => {
                let out =
                    execute_privileged(&PrivilegedOp::VaultServiceUninstall, cfg, paths)?;
                println!("{}", out.message);
            }
        },
    }
    Ok(())
}

fn prompt_yes_no(prompt: &str, default_yes: bool) -> bool {
    use std::io::Write as _;
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return default_yes;
    }
    let ans = line.trim().to_ascii_lowercase();
    if ans.is_empty() {
        default_yes
    } else if default_yes {
        !ans.starts_with('n')
    } else {
        ans.starts_with('y')
    }
}

/// RAII fail-open guard: ensures transparent firewall rules and instance locks are always
/// cleaned up if the daemon exits unexpectedly (error return or main-thread panic).
struct EmergencyFailOpenGuard {
    cfg: AppConfig,
    paths: AppPaths,
    pid: u32,
    armed: Arc<AtomicBool>,
}

impl EmergencyFailOpenGuard {
    fn new(cfg: AppConfig, paths: AppPaths, pid: u32) -> Self {
        Self {
            cfg,
            paths,
            pid,
            armed: Arc::new(AtomicBool::new(true)),
        }
    }

    fn armed_handle(&self) -> Arc<AtomicBool> {
        self.armed.clone()
    }
}

impl Drop for EmergencyFailOpenGuard {
    fn drop(&mut self) {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            if fw_status(&self.cfg).active
                && execute_privileged(&PrivilegedOp::FirewallDisable, &self.cfg, &self.paths)
                    .is_err()
            {
                let _ = disable_transparent(&self.cfg, Some(&self.paths.manifest_file));
            }
            clear_runtime_ports(&self.paths.manifest_file, &self.cfg.brand.slug, self.pid);
            remove_instance_lock(&self.paths, self.pid);
        }
    }
}

pub(crate) async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(unix)]
    let hangup = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    #[cfg(not(unix))]
    let hangup = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
        _ = hangup => {},
    }
}

fn build_mcp_snippet(
    slug: &str,
    mcp_url: &str,
    token: &str,
    format: &str,
) -> Result<serde_json::Value> {
    match format.trim().to_ascii_lowercase().as_str() {
        "mcp-json" | "mcp" | "claude" | "cursor" | "default" => Ok(serde_json::json!({
            "mcpServers": {
                slug: {
                    "type": "http",
                    "url": mcp_url,
                    "headers": {
                        "Authorization": format!("Bearer {token}")
                    }
                }
            }
        })),
        "opencode" => Ok(serde_json::json!({
            "mcp": {
                slug: {
                    "type": "remote",
                    "url": mcp_url,
                    "headers": {
                        "Authorization": format!("Bearer {token}")
                    }
                }
            }
        })),
        other => anyhow::bail!(
            "Unsupported MCP snippet format '{other}' (expected 'mcp-json' or 'opencode')"
        ),
    }
}

async fn sync_policy_to_running_daemon(
    cfg: &AppConfig,
    paths: &AppPaths,
    yaml: &str,
) -> bool {
    let Ok(raw_tok) = std::fs::read_to_string(&paths.token_file) else {
        return false;
    };
    let tok = raw_tok.trim();
    if tok.is_empty() {
        return false;
    }
    let (eff, _) = effective_runtime_config(cfg, paths);
    let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
        "127.0.0.1"
    } else {
        eff.ui_bind.as_str()
    };
    let url = format!("http://{ui_host}:{}/api/policy", eff.ui_port);
    let origin = format!("http://{ui_host}:{}", eff.ui_port);
    let payload = serde_json::json!({ "yaml": yaml });
    let Ok(body_bytes) = serde_json::to_vec(&payload) else {
        return false;
    };
    let headers = vec![
        ("Authorization".to_string(), format!("Bearer {tok}")),
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Origin".to_string(), origin),
    ];
    crate::ai::http_request(
        http::Method::PUT,
        &url,
        &headers,
        Some(body_bytes),
        std::time::Duration::from_secs(3),
    )
    .await
    .map(|r| (200..300).contains(&r.status))
    .unwrap_or(false)
}

async fn handle_fixtures_cli(
    cfg: &AppConfig,
    paths: &AppPaths,
    action: FixturesCmd,
) -> Result<()> {
    match action {
        FixturesCmd::List { json } => {
            let fixtures = crate::policy::load_egress_templates(&paths.templates_egress_dir);
            let optional_plugins =
                crate::policy::list_optional_egress_template_plugins(&paths.templates_egress_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "count": fixtures.len(),
                        "templates_dir": paths.templates_egress_dir.display().to_string(),
                        "fixtures": fixtures,
                        "optional_plugins": optional_plugins,
                    }))?
                );
            } else {
                println!(
                    "Egress Telemetry Templates ({}, custom dir: {}):",
                    fixtures.len(),
                    paths.templates_egress_dir.display()
                );
                for f in &fixtures {
                    let origin = if f.builtin { "builtin" } else { "plugin/custom" };
                    println!(
                        "  - {:<24} [{}, {}] ({} blocked domains, {} sinkhole domains, {} services)\n      {}\n      {}",
                        f.id,
                        origin,
                        f.recommended_action,
                        f.blocked_domains.len(),
                        f.sinkhole_domains.len(),
                        f.services.len(),
                        f.name,
                        f.description
                    );
                }
                if !optional_plugins.is_empty() {
                    println!("\nOptional Loadable Template Plugins (`gtap templates import <id>`):");
                    for p in &optional_plugins {
                        let installed = fixtures.iter().any(|f| f.id == p.id);
                        println!(
                            "  - {:<24} [{}] {}",
                            p.id,
                            if installed { "installed" } else { "available" },
                            p.name
                        );
                    }
                }
            }
        }
        FixturesCmd::Plugins { json } => {
            let optional_plugins =
                crate::policy::list_optional_egress_template_plugins(&paths.templates_egress_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "count": optional_plugins.len(),
                        "plugins": optional_plugins,
                    }))?
                );
            } else {
                println!("Optional Egress Template Plugins ({}):", optional_plugins.len());
                for p in &optional_plugins {
                    println!("  - {:<24} {}\n      {}", p.id, p.name, p.description);
                }
            }
        }
        FixturesCmd::Import { source, json } => {
            let (saved, _) =
                crate::policy::import_egress_template_plugin(&paths.templates_egress_dir, &source)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&saved)?);
            } else {
                println!(
                    "Imported egress template plugin '{}' -> {}",
                    saved.id,
                    saved.source_path.as_deref().unwrap_or("")
                );
            }
        }
        FixturesCmd::Apply {
            fixture_id,
            mode,
            json,
        } => {
            let templates = crate::policy::load_egress_templates(&paths.templates_egress_dir);
            let (_, raw_yaml) = load_or_seed_policy(&paths.policy_file)?;
            let mode_ov = {
                let m = mode.trim();
                if m.is_empty() || m.eq_ignore_ascii_case("default") {
                    None
                } else {
                    Some(m)
                }
            };
            let (preview, fixture, added_count) =
                crate::policy::apply_telemetry_fixture_from(&templates, &raw_yaml, &fixture_id, mode_ov)?;
            let (_, backup) = crate::policy::atomic_save_policy(
                &preview.new_yaml,
                &paths.policy_file,
                &paths.policy_backups_dir,
            )?;
            let daemon_running = effective_runtime_config(cfg, paths).1.is_some();
            let live_synced =
                sync_policy_to_running_daemon(cfg, paths, &preview.new_yaml).await;
            if daemon_running && !live_synced {
                anyhow::bail!(
                    "Applied template '{}' to {}, but failed to live-reload running daemon",
                    fixture.id,
                    paths.policy_file.display()
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "fixture_id": fixture.id,
                        "fixture_name": fixture.name,
                        "added_entries": added_count,
                        "backup": backup,
                        "live_reloaded": live_synced,
                        "file": paths.policy_file.display().to_string(),
                    }))?
                );
            } else {
                println!(
                    "Applied template '{}' ({}) - merged {added_count} new entry/entries into {}{}",
                    fixture.name,
                    fixture.id,
                    paths.policy_file.display(),
                    if live_synced {
                        " (live-reloaded in running daemon)"
                    } else {
                        ""
                    }
                );
            }
        }
        FixturesCmd::Unapply { fixture_id, json } => {
            let templates = crate::policy::load_egress_templates(&paths.templates_egress_dir);
            let (_, raw_yaml) = load_or_seed_policy(&paths.policy_file)?;
            let (preview, fixture, removed_count) =
                crate::policy::unapply_telemetry_fixture_from(&templates, &raw_yaml, &fixture_id)?;
            let (_, backup) = crate::policy::atomic_save_policy(
                &preview.new_yaml,
                &paths.policy_file,
                &paths.policy_backups_dir,
            )?;
            let daemon_running = effective_runtime_config(cfg, paths).1.is_some();
            let live_synced =
                sync_policy_to_running_daemon(cfg, paths, &preview.new_yaml).await;
            if daemon_running && !live_synced {
                anyhow::bail!(
                    "Unapplied template '{}' from {}, but failed to live-reload running daemon",
                    fixture.id,
                    paths.policy_file.display()
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "fixture_id": fixture.id,
                        "removed_entries": removed_count,
                        "backup": backup,
                        "live_reloaded": live_synced,
                    }))?
                );
            } else {
                println!(
                    "Unapplied template '{}' ({}) - removed {removed_count} entry/entries{}",
                    fixture.name,
                    fixture.id,
                    if live_synced { " (live-reloaded)" } else { "" }
                );
            }
        }
        FixturesCmd::Add {
            id,
            name,
            category,
            description,
            blocked_domains,
            blocked_paths,
            sinkhole_domains,
            sinkhole_paths,
            json,
        } => {
            let tpl = crate::policy::TelemetryFixture {
                id: id.clone(),
                name: name.unwrap_or_else(|| id.clone()),
                category,
                recommended_action: "sinkhole_and_block".to_string(),
                description,
                blocked_domains,
                blocked_paths,
                sinkhole_domains,
                sinkhole_paths,
                services: Vec::new(),
                builtin: false,
                source_path: None,
            };
            let (saved, _) =
                crate::policy::save_user_egress_template(&paths.templates_egress_dir, tpl)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&saved)?);
            } else {
                println!(
                    "Saved egress template '{}' -> {}",
                    saved.id,
                    saved.source_path.as_deref().unwrap_or("")
                );
            }
        }
        FixturesCmd::Remove { id, json } => {
            let all = crate::policy::delete_user_egress_template(&paths.templates_egress_dir, &id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "deleted": id,
                        "remaining": all.len(),
                    }))?
                );
            } else {
                println!("Removed custom template '{id}'.");
            }
        }
    }
    Ok(())
}

async fn refresh_daemon_dissector_catalog(cfg: &AppConfig, paths: &AppPaths) -> bool {
    let Ok(raw_tok) = std::fs::read_to_string(&paths.token_file) else {
        return false;
    };
    let tok = raw_tok.trim();
    if tok.is_empty() {
        return false;
    }
    let (eff, _) = effective_runtime_config(cfg, paths);
    let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
        "127.0.0.1"
    } else {
        eff.ui_bind.as_str()
    };
    let url = format!("http://{ui_host}:{}/api/dissectors", eff.ui_port);
    let headers = vec![("Authorization".to_string(), format!("Bearer {tok}"))];
    crate::ai::http_request(
        http::Method::GET,
        &url,
        &headers,
        None,
        std::time::Duration::from_secs(3),
    )
    .await
    .map(|r| (200..300).contains(&r.status))
    .unwrap_or(false)
}

async fn sync_dissector_toggle_to_daemon(
    cfg: &AppConfig,
    paths: &AppPaths,
    id: &str,
    enabled: bool,
) -> bool {
    let Ok(raw_tok) = std::fs::read_to_string(&paths.token_file) else {
        return false;
    };
    let tok = raw_tok.trim();
    if tok.is_empty() {
        return false;
    }
    let (eff, _) = effective_runtime_config(cfg, paths);
    let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
        "127.0.0.1"
    } else {
        eff.ui_bind.as_str()
    };
    let url = format!("http://{ui_host}:{}/api/dissectors/{id}/toggle", eff.ui_port);
    let origin = format!("http://{ui_host}:{}", eff.ui_port);
    let Ok(body_bytes) = serde_json::to_vec(&serde_json::json!({ "enabled": enabled })) else {
        return false;
    };
    let headers = vec![
        ("Authorization".to_string(), format!("Bearer {tok}")),
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Origin".to_string(), origin),
    ];
    crate::ai::http_request(
        http::Method::POST,
        &url,
        &headers,
        Some(body_bytes),
        std::time::Duration::from_secs(3),
    )
    .await
    .map(|r| (200..300).contains(&r.status))
    .unwrap_or(false)
}

async fn handle_dissectors_cli(
    cfg: &AppConfig,
    paths: &AppPaths,
    action: DissectorsCmd,
) -> Result<()> {
    match action {
        DissectorsCmd::List { json } => {
            let catalog = crate::dissectors::load_dissector_catalog(&paths.dissectors_dir);
            let optional_plugins =
                crate::dissectors::list_optional_dissector_plugins(&paths.dissectors_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "count": catalog.len(),
                        "dissectors_dir": paths.dissectors_dir.display().to_string(),
                        "dissectors": catalog,
                        "optional_plugins": optional_plugins,
                    }))?
                );
            } else {
                println!(
                    "Modular L7 Dissectors ({}, overrides/plugins dir: {}):",
                    catalog.len(),
                    paths.dissectors_dir.display()
                );
                for d in &catalog {
                    println!(
                        "  - {:<18} [{}] priority={:<3} {:<13} {}\n      {}",
                        d.id,
                        if d.enabled { "ON " } else { "OFF" },
                        d.priority,
                        d.category,
                        d.name,
                        d.description
                    );
                }
                if !optional_plugins.is_empty() {
                    println!("\nOptional Loadable Dissector Plugins (`gtap dissectors install <id>`):");
                    for p in &optional_plugins {
                        println!(
                            "  - {:<18} [{}] priority={:<3} {:<13} {}",
                            p.id,
                            if p.installed { "INSTALLED" } else { "AVAILABLE" },
                            p.priority,
                            p.category,
                            p.name
                        );
                    }
                }
            }
        }
        DissectorsCmd::Plugins { json } => {
            let plugins = crate::dissectors::list_optional_dissector_plugins(&paths.dissectors_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "count": plugins.len(),
                        "plugins": plugins,
                    }))?
                );
            } else {
                println!("Optional L7 Dissector Plugins ({}):", plugins.len());
                for p in &plugins {
                    println!(
                        "  - {:<18} [{}] priority={:<3} {}\n      {}",
                        p.id,
                        if p.installed { "INSTALLED" } else { "AVAILABLE" },
                        p.priority,
                        p.name,
                        p.description
                    );
                }
            }
        }
        DissectorsCmd::Install { source, json } => {
            let (installed, _) =
                crate::dissectors::install_dissector_plugin(&paths.dissectors_dir, &source)?;
            let live = refresh_daemon_dissector_catalog(cfg, paths).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "plugin": installed,
                        "live_reloaded": live,
                    }))?
                );
            } else {
                println!(
                    "Installed dissector plugin '{}' -> {}{}",
                    installed.id,
                    installed.folder.as_deref().unwrap_or(""),
                    if live { " (live-reloaded)" } else { "" }
                );
            }
        }
        DissectorsCmd::Enable { id, json } => {
            let (entry, _) =
                crate::dissectors::set_dissector_enabled(&paths.dissectors_dir, &id, true)?;
            let live = sync_dissector_toggle_to_daemon(cfg, paths, &entry.id, true).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "dissector": entry,
                        "live_reloaded": live,
                    }))?
                );
            } else {
                println!(
                    "Enabled dissector '{}'{}",
                    entry.id,
                    if live { " (live-reloaded)" } else { "" }
                );
            }
        }
        DissectorsCmd::Disable { id, json } => {
            let (entry, _) =
                crate::dissectors::set_dissector_enabled(&paths.dissectors_dir, &id, false)?;
            let live = sync_dissector_toggle_to_daemon(cfg, paths, &entry.id, false).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "dissector": entry,
                        "live_reloaded": live,
                    }))?
                );
            } else {
                println!(
                    "Disabled dissector '{}'{}",
                    entry.id,
                    if live { " (live-reloaded)" } else { "" }
                );
            }
        }
        DissectorsCmd::Add {
            id,
            name,
            category,
            priority,
            description,
            hosts,
            paths: match_paths,
            plugin,
            json,
        } => {
            let entry = crate::dissectors::DissectorMeta {
                id: id.clone(),
                name: name.unwrap_or_else(|| id.clone()),
                priority,
                category,
                enabled: true,
                builtin: false,
                description,
                hosts,
                paths: match_paths,
                delegate_plugin: Some(plugin),
                ..Default::default()
            };
            let (saved, _) =
                crate::dissectors::upsert_dissector_folder(&paths.dissectors_dir, entry)?;
            let live = refresh_daemon_dissector_catalog(cfg, paths).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&saved)?);
            } else {
                println!(
                    "Saved custom dissector '{}' -> {}{}",
                    saved.id,
                    saved.folder.as_deref().unwrap_or(""),
                    if live { " (live-reloaded)" } else { "" }
                );
            }
        }
        DissectorsCmd::Remove { id, json } => {
            let remaining =
                crate::dissectors::delete_dissector_folder(&paths.dissectors_dir, &id)?;
            let live = refresh_daemon_dissector_catalog(cfg, paths).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "deleted": id,
                        "count": remaining.len(),
                        "live_reloaded": live,
                    }))?
                );
            } else {
                println!(
                    "Removed user dissector folder '{id}'{}.",
                    if live { " (live-reloaded)" } else { "" }
                );
            }
        }
    }
    Ok(())
}

async fn sync_rewrites_to_running_daemon(
    cfg: &AppConfig,
    paths: &AppPaths,
    rules: &[RewriteRule],
) -> bool {
    let Ok(raw_tok) = std::fs::read_to_string(&paths.token_file) else {
        return false;
    };
    let tok = raw_tok.trim();
    if tok.is_empty() {
        return false;
    }
    let (eff, _) = effective_runtime_config(cfg, paths);
    let ui_host = if eff.ui_bind == "0.0.0.0" || eff.ui_bind == "::" {
        "127.0.0.1"
    } else {
        eff.ui_bind.as_str()
    };
    let url = format!("http://{ui_host}:{}/api/rewrites", eff.ui_port);
    let origin = format!("http://{ui_host}:{}", eff.ui_port);
    let payload = serde_json::json!({ "rules": rules });
    let Ok(body_bytes) = serde_json::to_vec(&payload) else {
        return false;
    };
    let headers = vec![
        ("Authorization".to_string(), format!("Bearer {tok}")),
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Origin".to_string(), origin),
    ];
    crate::ai::http_request(
        http::Method::PUT,
        &url,
        &headers,
        Some(body_bytes),
        std::time::Duration::from_secs(3),
    )
    .await
    .map(|r| (200..300).contains(&r.status))
    .unwrap_or(false)
}

pub(crate) fn format_rewrite_rule_target(r: &RewriteRule) -> String {
    match r.parsed_action() {
        crate::rewrite::RuleAction::Respond => {
            let st = r.local_response.as_ref().map(|l| l.status).unwrap_or(200);
            format!("{:?} -> [LOCAL HTTP {st}]", r.pattern)
        }
        crate::rewrite::RuleAction::Sinkhole => {
            format!("{:?} -> [SINKHOLE 200]", r.pattern)
        }
        crate::rewrite::RuleAction::Block => {
            format!("{:?} -> [BLOCKED]", r.pattern)
        }
        crate::rewrite::RuleAction::Replace => {
            format!("{:?} -> {:?}", r.pattern, r.replacement)
        }
    }
}

pub(crate) async fn handle_rewrites_cli(
    cfg: &AppConfig,
    paths: &AppPaths,
    action: RewritesCmd,
) -> Result<()> {
    match action {
        RewritesCmd::List { json } => {
            let rules = load_or_seed_rules(&paths.rewrites_file)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "file": paths.rewrites_file.display().to_string(),
                        "count": rules.len(),
                        "rules": rules,
                    }))?
                );
            } else {
                println!(
                    "Match & Replace / Block Rules ({}) — {}:",
                    rules.len(),
                    paths.rewrites_file.display()
                );
                if rules.is_empty() {
                    println!("  (no rules configured)");
                }
                for r in &rules {
                    let state = if r.enabled { "ACTIVE" } else { "STAGED" };
                    let act = r.action.to_ascii_uppercase();
                    let target = format_rewrite_rule_target(r);
                    let scope = format!(
                        "proc={} host={} path={}",
                        if r.process.is_empty() { "*" } else { &r.process },
                        if r.host.is_empty() { "*" } else { &r.host },
                        if r.path.is_empty() { "*" } else { &r.path }
                    );
                    println!(
                        "  [{}] {:<12} {:<7} {:<8}/{:<12} ({}) {} | {} ({})",
                        state,
                        r.id,
                        act,
                        r.direction,
                        r.part,
                        r.match_type,
                        r.name,
                        target,
                        scope
                    );
                }
            }
        }
        RewritesCmd::Add {
            name,
            description,
            action,
            block,
            sinkhole,
            status,
            headers,
            body,
            body_file,
            pattern,
            replacement,
            direction,
            part,
            match_type,
            ignore_case,
            max_replacements,
            process,
            host,
            path,
            staged,
            json,
        } => {
            let eff_action = if block {
                "block".to_string()
            } else if sinkhole {
                "sinkhole".to_string()
            } else {
                action
            };
            let is_blk = eff_action.eq_ignore_ascii_case("block");
            let is_resp = eff_action.eq_ignore_ascii_case("respond");
            let is_sink = eff_action.eq_ignore_ascii_case("sinkhole");
            let local_response = if is_resp {
                let mut parsed_hdrs = Vec::new();
                for h in &headers {
                    let (k, v) = h.split_once(':').ok_or_else(|| {
                        anyhow::anyhow!("Invalid --header '{h}' (expected 'Name: value')")
                    })?;
                    parsed_hdrs.push((k.trim().to_string(), v.trim().to_string()));
                }
                let body_str = if let Some(ref bf) = body_file {
                    std::fs::read_to_string(bf)
                        .with_context(|| format!("read --body-file {}", bf.display()))?
                } else {
                    body.unwrap_or_default()
                };
                let lr = crate::rewrite::LocalResponse {
                    status: status.unwrap_or(200),
                    headers: parsed_hdrs,
                    body: body_str,
                };
                lr.validate()?;
                Some(lr)
            } else {
                None
            };
            let eff_dir = direction.unwrap_or_else(|| {
                if is_blk {
                    "both".to_string()
                } else {
                    "request".to_string()
                }
            });
            let eff_part = part.unwrap_or_else(|| {
                if is_blk || is_resp || is_sink {
                    "any".to_string()
                } else {
                    "body".to_string()
                }
            });
            let eff_name = name.unwrap_or_else(|| {
                let short_pat: String = pattern.chars().take(28).collect();
                if is_blk {
                    format!("Block: {short_pat}")
                } else if is_resp {
                    format!("Respond: {short_pat}")
                } else if is_sink {
                    format!("Sinkhole: {short_pat}")
                } else {
                    format!("Rewrite: {short_pat}")
                }
            });
            let candidate = RewriteRule {
                id: String::new(),
                name: eff_name,
                description,
                enabled: !staged,
                is_template: false,
                action: eff_action,
                direction: eff_dir,
                part: eff_part,
                match_type,
                pattern,
                replacement,
                case_sensitive: !ignore_case,
                max_replacements,
                process,
                host,
                path,
                ai_generated: false,
                ai_batch_id: String::new(),
                local_response,
                ai_topic: String::new(),
                created_at: crate::time_util::now_rfc3339(),
            };
            let norm = normalize_rule(candidate)?;
            let mut rules = load_or_seed_rules(&paths.rewrites_file)?;
            rules.insert(0, norm.clone());
            let saved = atomic_save_rules(&rules, &paths.rewrites_file)?;
            let daemon_running = effective_runtime_config(cfg, paths).1.is_some();
            let live_synced = sync_rewrites_to_running_daemon(cfg, paths, &saved).await;
            if daemon_running && !live_synced {
                anyhow::bail!(
                    "Saved rule '{}' to {}, but failed to live-reload running daemon",
                    norm.id,
                    paths.rewrites_file.display()
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "live_reloaded": live_synced,
                        "file": paths.rewrites_file.display().to_string(),
                        "rule": norm,
                    }))?
                );
            } else {
                println!(
                    "Saved {} rule '{}' ({}) [action={}, direction={}, part={}] to {}{}",
                    if norm.enabled { "ACTIVE" } else { "STAGED" },
                    norm.name,
                    norm.id,
                    norm.action.to_ascii_uppercase(),
                    norm.direction,
                    norm.part,
                    paths.rewrites_file.display(),
                    if live_synced {
                        " (live-reloaded in running daemon)"
                    } else {
                        ""
                    }
                );
            }
        }
        RewritesCmd::Remove { target, json } => {
            let mut rules = load_or_seed_rules(&paths.rewrites_file)?;
            let before = rules.len();
            rules.retain(|r| r.id != target && !r.name.eq_ignore_ascii_case(&target));
            let removed = before.saturating_sub(rules.len());
            if removed == 0 {
                anyhow::bail!("No rule found matching ID or name '{target}'");
            }
            let saved = atomic_save_rules(&rules, &paths.rewrites_file)?;
            let daemon_running = effective_runtime_config(cfg, paths).1.is_some();
            let live_synced = sync_rewrites_to_running_daemon(cfg, paths, &saved).await;
            if daemon_running && !live_synced {
                anyhow::bail!(
                    "Removed rule(s) matching '{target}' from {}, but failed to live-reload running daemon",
                    paths.rewrites_file.display()
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "removed": removed,
                        "live_reloaded": live_synced,
                    }))?
                );
            } else {
                println!(
                    "Removed {removed} rule(s) matching '{target}' from {}{}",
                    paths.rewrites_file.display(),
                    if live_synced {
                        " (live-reloaded in running daemon)"
                    } else {
                        ""
                    }
                );
            }
        }
        RewritesCmd::Enable { ref target, json } | RewritesCmd::Disable { ref target, json } => {
            let want_enabled = matches!(action, RewritesCmd::Enable { .. });
            let mut rules = load_or_seed_rules(&paths.rewrites_file)?;
            let mut updated = 0usize;
            for r in &mut rules {
                if r.id == *target || r.name.eq_ignore_ascii_case(target) {
                    r.enabled = want_enabled;
                    updated += 1;
                }
            }
            if updated == 0 {
                anyhow::bail!("No rule found matching ID or name '{target}'");
            }
            let saved = atomic_save_rules(&rules, &paths.rewrites_file)?;
            let daemon_running = effective_runtime_config(cfg, paths).1.is_some();
            let live_synced = sync_rewrites_to_running_daemon(cfg, paths, &saved).await;
            if daemon_running && !live_synced {
                anyhow::bail!(
                    "Updated rule(s) matching '{target}', but failed to live-reload running daemon"
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "updated": updated,
                        "enabled": want_enabled,
                        "live_reloaded": live_synced,
                    }))?
                );
            } else {
                println!(
                    "{} {updated} rule(s) matching '{target}'{}",
                    if want_enabled { "Enabled" } else { "Disabled" },
                    if live_synced {
                        " (live-reloaded in running daemon)"
                    } else {
                        ""
                    }
                );
            }
        }
        RewritesCmd::Test {
            pattern,
            action,
            block,
            replacement,
            match_type,
            ignore_case,
            sample,
            input_format,
            json,
        } => {
            let eff_action = if block {
                "block".to_string()
            } else {
                action
            };
            let rule = RewriteRule {
                id: "dry-run".into(),
                name: "Dry-Run Rule".into(),
                enabled: true,
                action: eff_action,
                direction: "both".into(),
                part: "any".into(),
                match_type,
                pattern,
                replacement,
                case_sensitive: !ignore_case,
                ..RewriteRule::default()
            };
            let res = rewrite_dry_run_test(rule, &sample, &input_format)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Matched: {} (count={}, action={}, delta={} B)",
                    res.matched,
                    res.count,
                    res.action.to_ascii_uppercase(),
                    res.bytes_delta
                );
                println!("Output : {}", res.output);
            }
        }
        RewritesCmd::Hits { limit, json } => {
            let mut hits = Vec::new();
            if paths.rewrite_hits_log.is_file()
                && let Ok(raw) = std::fs::read_to_string(&paths.rewrite_hits_log) {
                    for line in raw.lines().rev().take(limit.max(1)) {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                            hits.push(v);
                        }
                    }
                }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "count": hits.len(),
                        "hits": hits,
                    }))?
                );
            } else if hits.is_empty() {
                println!("No rewrite/block hits recorded in {}.", paths.rewrite_hits_log.display());
            } else {
                println!("Recent Rewrite / Block Hits ({}):", hits.len());
                for h in &hits {
                    println!(
                        "  {} [{}] rule={} proc={} {}{} ({}/{}) matches={} | {} -> {}",
                        h["timestamp"].as_str().unwrap_or("-"),
                        h["action"].as_str().unwrap_or("replace").to_ascii_uppercase(),
                        h["rule_name"].as_str().unwrap_or("-"),
                        h["process"].as_str().unwrap_or("-"),
                        h["host"].as_str().unwrap_or("-"),
                        h["path"].as_str().unwrap_or("-"),
                        h["direction"].as_str().unwrap_or("-"),
                        h["part"].as_str().unwrap_or("-"),
                        h["count"].as_u64().unwrap_or(0),
                        h["before_snippet"].as_str().unwrap_or(""),
                        h["after_snippet"].as_str().unwrap_or(""),
                    );
                }
            }
        }
    }
    Ok(())
}
