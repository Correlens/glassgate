use crate::brand::APP_VERSION;
use crate::config::{AppConfig, AppPaths, effective_user_home};
use crate::host::manifest::{AlterationKind, SystemManifest};
use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::net::TcpStream;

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

pub async fn check_for_update(cfg: &AppConfig) -> UpdateCheckResult {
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

    let api_path = format!("/repos/{slug_path}/releases/latest");
    let token = std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("GH_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    match fetch_github_json(&api_path, token.as_deref()).await {
        Ok((200, body)) => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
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

pub fn update_from_local_binary(
    cfg: &AppConfig,
    paths: &AppPaths,
    source_bin: &Path,
) -> Result<String> {
    if !source_bin.is_file() {
        anyhow::bail!("Source binary does not exist: {}", source_bin.display());
    }
    let bytes = fs::read(source_bin).with_context(|| format!("read {}", source_bin.display()))?;
    if !is_supported_native_binary(&bytes) {
        anyhow::bail!(
            "Refusing to install: {} is not a valid Linux ELF or macOS Mach-O binary.",
            source_bin.display()
        );
    }

    let mut manifest = SystemManifest::load(&paths.manifest_file, &cfg.brand.slug);
    let target = manifest
        .entries
        .iter()
        .find(|e| e.kind == AlterationKind::Binary)
        .map(|e| PathBuf::from(&e.target))
        .unwrap_or_else(|| {
            effective_user_home()
                .join(".local/bin")
                .join(&cfg.brand.slug)
        });

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension("upgrade.tmp");
    fs::write(&tmp, &bytes).with_context(|| format!("write staging binary {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    }
    fs::rename(&tmp, &target)
        .with_context(|| format!("atomically replace {}", target.display()))?;

    manifest.upsert(
        format!("binary:{}", target.display()),
        AlterationKind::Binary,
        target.display().to_string(),
        target.starts_with("/usr"),
        HashMap::new(),
    );
    manifest.save(&paths.manifest_file)?;

    Ok(format!(
        "Atomically upgraded {} ({} bytes) and updated manifest.",
        target.display(),
        bytes.len()
    ))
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

async fn fetch_github_json(path: &str, token: Option<&str>) -> Result<(u16, String)> {
    let settings = crate::proxy::upstream::global_transport_settings();
    let connector = crate::proxy::upstream::build_upstream_tls_connector(
        vec![b"http/1.1".to_vec()],
        settings.insecure,
        settings.ca_file.as_deref().map(Path::new),
        None,
    );

    let tcp = if let Some(proxy) =
        crate::proxy::upstream::resolve_upstream_proxy("api.github.com", 443, &settings)
    {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::proxy::upstream::connect_via_http_proxy(&proxy, "api.github.com", 443, 0),
        )
        .await
        .context("proxy connect timeout")??
    } else {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            TcpStream::connect("api.github.com:443"),
        )
        .await
        .context("connect timeout")??
    };
    let server_name = "api.github.com".try_into().context("server name")?;
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        connector.connect(server_name, tcp),
    )
    .await
    .context("tls handshake timeout")?
    .context("tls handshake")?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", "api.github.com")
        .header("User-Agent", format!("{}/{APP_VERSION}", env!("BRAND_SLUG")))
        .header("Accept", "application/vnd.github+json");
    if let Some(tok) = token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = sender
        .send_request(req.body(Empty::<Bytes>::new())?)
        .await?;
    let status = resp.status().as_u16();
    let body = Limited::new(resp.into_body(), 2 * 1024 * 1024)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("read GitHub release body: {e}"))?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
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
