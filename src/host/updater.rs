use crate::brand::APP_VERSION;
use crate::config::{AppConfig, AppPaths, effective_user_home};
use crate::host::manifest::{AlterationKind, SystemManifest};
use anyhow::{Context, Result};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use ring::digest;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use tokio::net::TcpStream;

const MAX_API_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUM_BODY_BYTES: usize = 16 * 1024;
const MAX_ARCHIVE_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_TAR_BYTES: usize = 96 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub repository: String,
    pub release_url: Option<String>,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseUpgradeOutcome {
    pub previous_version: String,
    pub version: String,
    pub asset_name: String,
    pub sha256: String,
    pub target: String,
    pub signature_status: String,
    pub provenance_hint: String,
    pub message: String,
}

fn github_token_from_env() -> Option<String> {
    std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("GH_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

pub fn current_release_os_arch() -> Result<(&'static str, &'static str)> {
    let os = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        anyhow::bail!("Direct release upgrades are only supported on Linux and macOS.");
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        anyhow::bail!(
            "Unsupported CPU architecture '{}' for prebuilt release assets.",
            std::env::consts::ARCH
        );
    };
    Ok((os, arch))
}

pub fn resolve_update_target_path(cfg: &AppConfig, paths: &AppPaths) -> PathBuf {
    let manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    if let Some(entry) = manifest
        .entries
        .iter()
        .find(|e| e.kind == AlterationKind::Binary)
    {
        return PathBuf::from(&entry.target);
    }
    let default_target = effective_user_home()
        .join(".local/bin")
        .join(&cfg.brand.slug);
    if default_target.exists() {
        return default_target;
    }
    if let Ok(exe) = std::env::current_exe()
        && exe.file_name().and_then(|n| n.to_str()) == Some(cfg.brand.slug.as_str())
        && !exe.to_string_lossy().contains("/target/")
    {
        return exe;
    }
    default_target
}

pub fn detect_binary_version(bin: &Path) -> Option<String> {
    if !bin.is_file() {
        return None;
    }
    let out = Command::new(bin)
        .args(["--no-banner", "--version"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .or_else(|| {
            Command::new(bin)
                .arg("--version")
                .output()
                .ok()
                .filter(|o| o.status.success())
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    for tok in stdout.split_whitespace() {
        let clean = tok.trim_start_matches('v');
        if parse_semver_tuple(clean).is_some() {
            return Some(clean.to_string());
        }
    }
    None
}

pub async fn check_for_update(cfg: &AppConfig) -> UpdateCheckResult {
    let token = github_token_from_env();
    check_for_update_with_base(cfg, "https://api.github.com", token.as_deref()).await
}

pub(crate) async fn check_for_update_with_base(
    cfg: &AppConfig,
    api_base: &str,
    token: Option<&str>,
) -> UpdateCheckResult {
    let repo = cfg.brand.repository.trim_end_matches('/').to_string();
    let Some(slug_path) = repo.strip_prefix("https://github.com/") else {
        return UpdateCheckResult {
            current_version: APP_VERSION.to_string(),
            latest_version: None,
            update_available: false,
            repository: repo,
            release_url: None,
            status: "unconfigured".into(),
            detail: "Repository URL is not a github.com URL; use `--from-local <binary>` for offline upgrades.".into(),
        };
    };

    let api_url = format!(
        "{}/repos/{slug_path}/releases/latest",
        api_base.trim_end_matches('/')
    );
    match fetch_url_bytes(
        &api_url,
        token,
        "application/vnd.github+json",
        cfg.socket_mark,
        MAX_API_BODY_BYTES,
    )
    .await
    {
        Ok((200, body)) => {
            let body_str = String::from_utf8_lossy(&body);
            let parsed: serde_json::Value = serde_json::from_str(&body_str).unwrap_or_default();
            let tag = parsed["tag_name"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches('v')
                .to_string();
            let html_url = parsed["html_url"].as_str().map(String::from);
            let newer = is_newer_semver(&tag, APP_VERSION);
            UpdateCheckResult {
                current_version: APP_VERSION.to_string(),
                latest_version: if tag.is_empty() {
                    None
                } else {
                    Some(tag.clone())
                },
                update_available: newer,
                repository: repo,
                release_url: html_url,
                status: if newer {
                    "update_available"
                } else {
                    "up_to_date"
                }
                .into(),
                detail: if newer {
                    format!("New release v{tag} is available (current: v{APP_VERSION}).")
                } else {
                    format!("Already running latest release v{APP_VERSION}.")
                },
            }
        }
        Ok((401 | 403 | 404, _)) => UpdateCheckResult {
            current_version: APP_VERSION.to_string(),
            latest_version: None,
            update_available: false,
            repository: repo,
            release_url: None,
            status: "private_or_no_release".into(),
            detail: format!(
                "Repository is private or has no published GitHub Release yet. Export GITHUB_TOKEN to check private releases, or upgrade locally via `{} update --from-local ./target/release/{}`.",
                cfg.brand.cli_alias, cfg.brand.slug
            ),
        },
        Ok((code, _)) => UpdateCheckResult {
            current_version: APP_VERSION.to_string(),
            latest_version: None,
            update_available: false,
            repository: repo,
            release_url: None,
            status: "error".into(),
            detail: format!("GitHub API returned HTTP {code}."),
        },
        Err(e) => UpdateCheckResult {
            current_version: APP_VERSION.to_string(),
            latest_version: None,
            update_available: false,
            repository: repo,
            release_url: None,
            status: "offline".into(),
            detail: format!(
                "Could not reach api.github.com ({e}). Use `--from-local <binary>` for local upgrades."
            ),
        },
    }
}

pub async fn upgrade_from_github_release(
    cfg: &AppConfig,
    paths: &AppPaths,
) -> Result<ReleaseUpgradeOutcome> {
    let token = github_token_from_env();
    upgrade_from_release_with_base(cfg, paths, "https://api.github.com", token.as_deref()).await
}

pub(crate) async fn upgrade_from_release_with_base(
    cfg: &AppConfig,
    paths: &AppPaths,
    api_base: &str,
    token: Option<&str>,
) -> Result<ReleaseUpgradeOutcome> {
    let (os, arch) = current_release_os_arch()?;
    let repo = cfg.brand.repository.trim_end_matches('/');
    let slug_path = repo.strip_prefix("https://github.com/").ok_or_else(|| {
        anyhow::anyhow!(
            "Repository URL '{}' is not a github.com URL; use `--from-local <binary>`.",
            cfg.brand.repository
        )
    })?;

    let api_url = format!(
        "{}/repos/{slug_path}/releases/latest",
        api_base.trim_end_matches('/')
    );
    let (status, body) = fetch_url_bytes(
        &api_url,
        token,
        "application/vnd.github+json",
        cfg.socket_mark,
        MAX_API_BODY_BYTES,
    )
    .await
    .context("fetch latest GitHub release metadata")?;
    if status != 200 {
        anyhow::bail!("GitHub Releases API returned HTTP {status} for {slug_path}");
    }

    let parsed: serde_json::Value =
        serde_json::from_slice(&body).context("parse GitHub release metadata JSON")?;
    let raw_tag = parsed["tag_name"].as_str().unwrap_or("").trim();
    if !is_valid_release_tag(raw_tag) {
        anyhow::bail!("Invalid release tag '{raw_tag}' returned by GitHub Releases API.");
    }
    let version = raw_tag.trim_start_matches('v').to_string();
    if !is_newer_semver(&version, APP_VERSION) {
        anyhow::bail!("Refusing upgrade/downgrade: running v{APP_VERSION}, latest release is v{version}.");
    }

    let asset_name = format!("{}-{raw_tag}-{os}-{arch}.tar.gz", cfg.brand.slug);
    let sha_asset_name = format!("{asset_name}.sha256");

    let find_asset_url = |name: &str| -> Option<String> {
        parsed["assets"].as_array().and_then(|arr| {
            arr.iter().find_map(|item| {
                if item["name"].as_str() == Some(name) {
                    item["browser_download_url"].as_str().map(String::from)
                } else {
                    None
                }
            })
        })
    };

    if find_asset_url(&asset_name).is_none()
        && find_asset_url(&sha_asset_name).is_none()
        && let Some(assets) = parsed["assets"].as_array()
        && let Some(other_slug) =
            detect_renamed_release_prefix(assets, raw_tag, os, arch, &cfg.brand.slug)
    {
        let release_repo = parsed["html_url"]
            .as_str()
            .and_then(|u| u.strip_prefix("https://github.com/"))
            .and_then(|rest| rest.split("/releases/").next())
            .unwrap_or(slug_path);
        anyhow::bail!(
            "Release {raw_tag} publishes '{other_slug}-{raw_tag}-{os}-{arch}.tar.gz' instead of '{asset_name}' (this project appears to have been renamed from '{}' to '{other_slug}'). Install the new binary with:\n  curl -fsSL https://raw.githubusercontent.com/{release_repo}/main/install.sh | sh\nThen remove the old '{}' installation with:\n  {} uninstall",
            cfg.brand.slug,
            cfg.brand.slug,
            cfg.brand.cli_alias,
        );
    }

    let archive_url = find_asset_url(&asset_name).unwrap_or_else(|| {
        format!("https://github.com/{slug_path}/releases/download/{raw_tag}/{asset_name}")
    });
    let sha_url = find_asset_url(&sha_asset_name).unwrap_or_else(|| {
        format!("https://github.com/{slug_path}/releases/download/{raw_tag}/{sha_asset_name}")
    });

    let mut checksum_manifest_bytes: Option<Vec<u8>> = None;
    let mut expected_sha: Option<String> = None;
    if let Some(sums_url) = find_asset_url("SHA256SUMS")
        && let Ok((200, sums_bytes)) = fetch_url_bytes(&sums_url, token, "application/octet-stream", cfg.socket_mark, MAX_CHECKSUM_BODY_BYTES).await
    {
        let sums_text = String::from_utf8_lossy(&sums_bytes);
        if let Ok(h) = parse_sha256_checksum(&sums_text, &asset_name) {
            expected_sha = Some(h);
            checksum_manifest_bytes = Some(sums_bytes);
        }
    }
    let expected_sha = match expected_sha {
        Some(h) => h,
        None => {
            let (sha_status, sha_bytes) = fetch_url_bytes(
                &sha_url,
                token,
                "application/octet-stream",
                cfg.socket_mark,
                MAX_CHECKSUM_BODY_BYTES,
            )
            .await
            .with_context(|| format!("download required checksum {sha_asset_name}"))?;
            if sha_status != 200 {
                anyhow::bail!(
                    "Required checksum asset {sha_asset_name} unavailable (HTTP {sha_status}); nothing installed."
                );
            }
            let sha_text = String::from_utf8_lossy(&sha_bytes);
            parse_sha256_checksum(&sha_text, &asset_name)?
        }
    };

    let (arc_status, archive_bytes) = fetch_url_bytes(
        &archive_url,
        token,
        "application/octet-stream",
        cfg.socket_mark,
        MAX_ARCHIVE_BODY_BYTES,
    )
    .await
    .with_context(|| format!("download release archive {asset_name}"))?;
    if arc_status != 200 {
        anyhow::bail!(
            "Release asset {asset_name} unavailable (HTTP {arc_status}); nothing installed."
        );
    }

    let actual_sha = hex::encode(digest::digest(&digest::SHA256, &archive_bytes).as_ref());
    if actual_sha != expected_sha {
        anyhow::bail!(
            "SHA-256 checksum mismatch for {asset_name} (expected {expected_sha}, got {actual_sha}); nothing installed."
        );
    }

    let provenance_hint = format!(
        "gh attestation verify {asset_name} --repo {slug_path}"
    );
    let signature_status = verify_cosign_if_available(
        slug_path,
        raw_tag,
        checksum_manifest_bytes.as_deref(),
        find_asset_url("SHA256SUMS.sigstore.json"),
        token,
        cfg.socket_mark,
    ).await?;
    let bin_bytes = extract_binary_from_tar_gz(&archive_bytes, &cfg.brand.slug)?;
    let (target, install_msg) = install_verified_binary_bytes(cfg, paths, &bin_bytes)?;
    let message = format!(
        "Verified SHA-256 ({expected_sha}) [signature: {signature_status}] for {asset_name} and upgraded v{APP_VERSION} -> v{version}.\n{install_msg}\nProvenance: {provenance_hint}"
    );
    Ok(ReleaseUpgradeOutcome {
        previous_version: APP_VERSION.to_string(),
        version,
        asset_name,
        sha256: expected_sha,
        target: target.display().to_string(),
        signature_status,
        provenance_hint,
        message,
    })
}

pub fn update_from_local_binary(
    cfg: &AppConfig,
    paths: &AppPaths,
    source_bin: &Path,
) -> Result<String> {
    if !source_bin.is_file() {
        anyhow::bail!("Source binary does not exist: {}", source_bin.display());
    }
    let bytes = fs::read(source_bin).with_context(|| format!("read {}", source_bin.display()))?;
    let (_, msg) = install_verified_binary_bytes(cfg, paths, &bytes)?;
    Ok(msg)
}

fn install_verified_binary_bytes(
    cfg: &AppConfig,
    paths: &AppPaths,
    bytes: &[u8],
) -> Result<(PathBuf, String)> {
    if !is_supported_native_binary(bytes) {
        anyhow::bail!(
            "Refusing to install: payload is not a valid Linux ELF or macOS Mach-O binary."
        );
    }

    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let target = resolve_update_target_path(cfg, paths);

    let had_cap_net_admin = binary_has_cap_net_admin(&target);

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension(format!("upgrade.tmp.{}", uuid::Uuid::new_v4().simple()));
    {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("create staging binary {}", tmp.display()))?;
        if let Err(e) = f.write_all(bytes) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("write staging binary {}", tmp.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o755)) {
                drop(f);
                let _ = fs::remove_file(&tmp);
                return Err(e).with_context(|| format!("chmod staging binary {}", tmp.display()));
            }
        }
    }
    let mut pre_applied_cap = false;
    if had_cap_net_admin {
        pre_applied_cap = apply_cap_net_admin(&tmp);
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("atomically replace {}", target.display()));
    }
    manifest.upsert(
        format!("binary:{}", target.display()),
        AlterationKind::Binary,
        target.display().to_string(),
        target.starts_with("/usr"),
        HashMap::new(),
    );
    manifest.save(&paths.manifest_file)?;
    let mut msg = format!("Atomically upgraded {} ({} bytes) and updated manifest.", target.display(), bytes.len());
    if had_cap_net_admin {
        if pre_applied_cap {
            msg.push_str("\nAtomically preserved cap_net_admin+eip on upgraded binary.");
        } else if let Some(cap_note) = restore_cap_net_admin_or_hint(&target) {
            msg.push('\n');
            msg.push_str(&cap_note);
        }
    }
    Ok((target, msg))
}

#[cfg(target_os = "linux")]
fn find_cap_tool(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let cand = Path::new(dir).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn binary_has_cap_net_admin(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Some(getcap) = find_cap_tool("getcap") else {
        return false;
    };
    Command::new(getcap)
        .arg(path)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("cap_net_admin"))
}

#[cfg(not(target_os = "linux"))]
fn binary_has_cap_net_admin(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn restore_cap_net_admin_or_hint(target: &Path) -> Option<String> {
    let setcap = find_cap_tool("setcap");
    if unsafe { libc::geteuid() } == 0
        && let Some(ref sc) = setcap
        && Command::new(sc)
            .args(["cap_net_admin+eip", &target.display().to_string()])
            .status()
            .ok()
            .is_some_and(|s| s.success())
    {
        return Some(format!(
            "Restored cap_net_admin+eip on {} for Transparent Host mode.",
            target.display()
        ));
    }
    let sc_name = setcap
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "setcap".to_string());
    Some(format!(
        "Note: Previous binary had cap_net_admin; restore it for Transparent Host mode via: sudo {sc_name} cap_net_admin+eip {}",
        target.display()
    ))
}

#[cfg(not(target_os = "linux"))]
fn restore_cap_net_admin_or_hint(_target: &Path) -> Option<String> {
    None
}

pub fn is_supported_native_binary(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    matches!(
        &magic,
        b"\x7fELF"
            | [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    )
}

pub(crate) fn detect_renamed_release_prefix(
    assets: &[serde_json::Value],
    raw_tag: &str,
    os: &str,
    arch: &str,
    expected_slug: &str,
) -> Option<String> {
    let suffix = format!("-{raw_tag}-{os}-{arch}.tar.gz");
    for item in assets {
        let Some(name) = item["name"].as_str() else {
            continue;
        };
        if let Some(prefix) = name.strip_suffix(&suffix)
            && !prefix.is_empty()
            && prefix != expected_slug
            && prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Some(prefix.to_string());
        }
    }
    None
}

fn is_valid_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !rest.contains("..")
}

pub(crate) fn parse_sha256_checksum(raw: &str, asset_name: &str) -> Result<String> {
    let mut fallback: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let hash = hash_raw.to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if let Some(name_raw) = parts.next() {
            let clean = name_raw
                .trim_start_matches('*')
                .rsplit('/')
                .next()
                .unwrap_or(name_raw);
            if clean == asset_name {
                return Ok(hash);
            }
        }
        if fallback.is_none() {
            fallback = Some(hash);
        }
    }
    fallback.ok_or_else(|| {
        anyhow::anyhow!("Invalid SHA-256 checksum file for {asset_name}; nothing installed.")
    })
}

pub(crate) fn extract_binary_from_tar_gz(tar_gz: &[u8], bin_name: &str) -> Result<Vec<u8>> {
    let mut decoder = GzDecoder::new(tar_gz).take((MAX_DECOMPRESSED_TAR_BYTES + 1) as u64);
    let mut tar_bytes = Vec::new();
    decoder
        .read_to_end(&mut tar_bytes)
        .context("decompress release tar.gz archive")?;
    if tar_bytes.len() > MAX_DECOMPRESSED_TAR_BYTES {
        anyhow::bail!("Release archive exceeds maximum decompressed size limit.");
    }

    let nul_str = |slice: &[u8]| -> String {
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).trim().to_string()
    };

    let mut pos = 0usize;
    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let size_raw = nul_str(&hdr[124..136]);
        let size = if size_raw.is_empty() {
            0usize
        } else {
            usize::from_str_radix(&size_raw, 8)
                .with_context(|| format!("invalid tar entry size '{size_raw}'"))?
        };
        let padded = size.div_ceil(512).saturating_mul(512);
        let data_end = pos
            .checked_add(size)
            .filter(|&e| e <= tar_bytes.len())
            .ok_or_else(|| anyhow::anyhow!("truncated release tar archive"))?;
        let next_pos = pos
            .checked_add(padded)
            .filter(|&e| e <= tar_bytes.len())
            .ok_or_else(|| anyhow::anyhow!("truncated release tar block alignment"))?;

        let typeflag = hdr[156];
        if matches!(typeflag, b'x' | b'g' | b'L') {
            pos = next_pos;
            continue;
        }
        let name = nul_str(&hdr[0..100]);
        let prefix = if &hdr[257..262] == b"ustar" {
            nul_str(&hdr[345..500])
        } else {
            String::new()
        };
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let clean = full.trim_start_matches("./");
        if (typeflag == b'0' || typeflag == b'\0') && clean == bin_name {
            if size == 0 {
                anyhow::bail!("Release archive contains empty '{bin_name}' binary.");
            }
            return Ok(tar_bytes[pos..data_end].to_vec());
        }
        pos = next_pos;
    }

    anyhow::bail!("Missing '{bin_name}' binary in release archive; nothing installed.")
}

struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_updater_url(raw: &str) -> Result<ParsedUrl> {
    let trimmed = raw.trim();
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r, 443u16)
    } else if cfg!(test)
        && let Some(r) = trimmed.strip_prefix("http://")
    {
        ("http", r, 80u16)
    } else {
        anyhow::bail!("unsupported URL scheme (expected https://)");
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        anyhow::bail!("credentials in URL authority are not allowed");
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (ip, tail) = r
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 URL host"))?;
        let p = tail
            .strip_prefix(':')
            .map(|ps| ps.parse::<u16>())
            .transpose()
            .context("invalid URL port")?
            .unwrap_or(default_port);
        (ip.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        anyhow::bail!("invalid URL host/port");
    }
    if scheme == "http" && host != "127.0.0.1" && host != "localhost" {
        anyhow::bail!("plain HTTP is only allowed for local test hosts");
    }
    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host,
        port,
        path_and_query: path_and_query.to_string(),
    })
}

async fn connect_updater_tcp(host: &str, port: u16, mark: u32) -> Result<TcpStream> {
    let settings = crate::proxy::upstream::global_transport_settings();
    if let Some(proxy) = crate::proxy::upstream::resolve_upstream_proxy(host, port, &settings) {
        return tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::proxy::upstream::connect_via_http_proxy(&proxy, host, port, mark),
        )
        .await
        .context("proxy connect timeout")?;
    }

    let addrs = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .context("DNS lookup timeout")?
    .with_context(|| format!("DNS lookup failed for {host}:{port}"))?;

    let mut last_err: Option<anyhow::Error> = None;
    for addr in addrs {
        if let Some(reason) = crate::proxy::check_resolved_addr_forbidden_with_ports(
            host,
            addr,
            &settings.self_proxy_ports,
        ) {
            last_err = Some(anyhow::anyhow!(reason));
            continue;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::proxy::connect_upstream_addr_marked(addr, mark),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(e.into()),
            Err(_) => last_err = Some(anyhow::anyhow!("connect timeout")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no addresses resolved for {host}:{port}")))
}

async fn fetch_url_bytes(
    initial_url: &str,
    token: Option<&str>,
    accept: &str,
    mark: u32,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>)> {
    let initial_parsed = parse_updater_url(initial_url)?;
    let initial_host = initial_parsed.host.clone();
    let mut current_url = initial_url.to_string();

    for hop in 0..=MAX_REDIRECT_HOPS {
        let parsed = parse_updater_url(&current_url)?;
        let tcp = connect_updater_tcp(&parsed.host, parsed.port, mark).await?;

        let host_header = if (parsed.scheme == "https" && parsed.port == 443)
            || (parsed.scheme == "http" && parsed.port == 80)
        {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let mut req_builder = Request::builder()
            .method("GET")
            .uri(&parsed.path_and_query)
            .header("Host", &host_header)
            .header(
                "User-Agent",
                format!("{}/{APP_VERSION}", env!("BRAND_SLUG")),
            )
            .header("Accept", accept)
            .header("Connection", "close");
        if parsed.host.eq_ignore_ascii_case(&initial_host)
            && let Some(tok) = token
        {
            req_builder = req_builder.header("Authorization", format!("Bearer {tok}"));
        }
        let req = req_builder.body(Empty::<Bytes>::new())?;

        let resp = if parsed.scheme == "https" {
            let settings = crate::proxy::upstream::global_transport_settings();
            let connector = crate::proxy::upstream::build_upstream_tls_connector(
                vec![b"http/1.1".to_vec()],
                settings.insecure,
                settings.ca_file.as_deref().map(Path::new),
                None,
            );
            let server_name = parsed
                .host
                .clone()
                .try_into()
                .context("invalid TLS server name")?;
            let tls = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                connector.connect(server_name, tcp),
            )
            .await
            .context("tls handshake timeout")?
            .context("tls handshake")?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(req).await?
        } else {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(req).await?
        };

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECT_HOPS {
                anyhow::bail!("too many redirects fetching {initial_url}");
            }
            let loc = resp
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("redirect HTTP {status} missing Location header"))?
                .trim();
            current_url = if loc.starts_with('/') {
                format!("{}://{host_header}{loc}", parsed.scheme)
            } else {
                loc.to_string()
            };
            continue;
        }

        let body = Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("read response body: {e}"))?
            .to_bytes()
            .to_vec();
        return Ok((status, body));
    }

    anyhow::bail!("too many redirects fetching {initial_url}")
}

fn parse_semver_tuple(v: &str) -> Option<(u64, u64, u64, bool)> {
    let clean = v.trim().trim_start_matches('v');
    if clean.is_empty() {
        return None;
    }
    let (core, prerelease) = match clean.split_once('-') {
        Some((c, pre)) => (c, !pre.is_empty()),
        None => (clean.split('+').next().unwrap_or(clean), false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch, !prerelease))
}

/// Returns true strictly when candidate is a higher semantic version than current.
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    match (parse_semver_tuple(candidate), parse_semver_tuple(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn apply_cap_net_admin(path: &Path) -> bool {
    let Some(sc) = find_cap_tool("setcap") else {
        return false;
    };
    Command::new(sc)
        .args(["cap_net_admin+eip", &path.display().to_string()])
        .status()
        .ok()
        .is_some_and(|s| s.success())
}

#[cfg(not(target_os = "linux"))]
fn apply_cap_net_admin(_path: &Path) -> bool {
    false
}

fn find_cosign_bin() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(if cfg!(windows) { "cosign.exe" } else { "cosign" });
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

async fn verify_cosign_if_available(
    slug_path: &str,
    raw_tag: &str,
    sums_bytes: Option<&[u8]>,
    bundle_url: Option<String>,
    token: Option<&str>,
    socket_mark: u32,
) -> Result<String> {
    let (Some(sums), Some(bu)) = (sums_bytes, bundle_url) else {
        return Ok("unsigned_no_bundle".into());
    };
    let Some(cosign) = find_cosign_bin() else {
        return Ok("unverified_cosign_not_installed".into());
    };
    let (bundle_code, bundle_bytes) = fetch_url_bytes(&bu, token, "application/octet-stream", socket_mark, MAX_CHECKSUM_BODY_BYTES).await?;
    if bundle_code != 200 {
        anyhow::bail!("Release signature bundle unavailable (HTTP {bundle_code}); nothing installed.");
    }
    let tmp_dir = std::env::temp_dir().join(format!("glasstap-verify-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&tmp_dir)?;
    let sums_path = tmp_dir.join("SHA256SUMS");
    let bundle_path = tmp_dir.join("SHA256SUMS.sigstore.json");
    fs::write(&sums_path, sums)?;
    fs::write(&bundle_path, &bundle_bytes)?;
    let identity_re = format!("^https://github\\.com/{}/\\.github/workflows/release\\.yml@refs/tags/{}$", regex::escape(slug_path), regex::escape(raw_tag));
    let out = Command::new(cosign)
        .args([
            "verify-blob",
            "--bundle",
            &bundle_path.display().to_string(),
            "--certificate-oidc-issuer",
            "https://token.actions.githubusercontent.com",
            "--certificate-identity-regexp",
            &identity_re,
            &sums_path.display().to_string(),
        ])
        .output();
    let _ = fs::remove_dir_all(&tmp_dir);
    match out {
        Ok(o) if o.status.success() => Ok("cosign_verified".into()),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            anyhow::bail!("cosign signature verification FAILED for {raw_tag}; refusing to install: {err}");
        }
        Err(e) => anyhow::bail!("failed to invoke cosign for verification: {e}"),
    }
}
