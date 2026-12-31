use crate::brand::Brand;
use crate::config::{AppPaths, atomic_write_text, chown_to_effective_user, effective_user_home};
use crate::host::manifest::{
    AlterationKind, SystemManifest, clear_alteration_kind, record_alteration,
};
use crate::time_util::validity_ymd_window;
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use dashmap::DashMap;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, SerialNumber, date_time_ymd,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub struct CaAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    ca_der: CertificateDer<'static>,
    /// Shared leaf key pair makes per-host certificate minting sub-millisecond.
    leaf_key: KeyPair,
    leaf_key_der: Vec<u8>,
    cache: DashMap<String, Arc<ServerConfig>>,
    pub cert_path: PathBuf,
}

impl CaAuthority {
    pub fn load_or_generate(paths: &AppPaths, brand: &Brand) -> Result<Arc<Self>> {
        fs::create_dir_all(&paths.ca_dir)?;
        chown_to_effective_user(&paths.ca_dir);
        let (ca_cert, ca_key, ca_cert_pem) = if paths.ca_cert.exists() && paths.ca_key.exists() {
            load_existing_ca(&paths.ca_cert, &paths.ca_key)?
        } else {
            let (ca_cert, ca_key, cert_pem, key_pem) = generate_ca_pair(brand)?;
            atomic_write_text(&paths.ca_cert, &cert_pem, 0o644)?;
            atomic_write_text(&paths.ca_key, &key_pem, 0o600)?;
            (ca_cert, ca_key, cert_pem)
        };

        Self::finish_init(ca_cert, ca_key, ca_cert_pem, paths.ca_cert.clone())
    }

    /// Explicitly rotates the local Root CA, backing up any existing cert/key with a timestamp
    /// and generating a fresh CA with the current brand identity (e.g. "Glasstap Root CA").
    pub fn rotate(paths: &AppPaths, brand: &Brand) -> Result<(Arc<Self>, Option<PathBuf>)> {
        fs::create_dir_all(&paths.ca_dir)?;
        chown_to_effective_user(&paths.ca_dir);
        let ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut backup_cert = None;
        if paths.ca_cert.exists() {
            let bak = paths.ca_dir.join(format!("ca.crt.bak-{ts}"));
            fs::rename(&paths.ca_cert, &bak).with_context(|| format!("backup existing CA cert to {}", bak.display()))?;
            backup_cert = Some(bak);
        }
        if paths.ca_key.exists() {
            let bak = paths.ca_dir.join(format!("ca.key.bak-{ts}"));
            fs::rename(&paths.ca_key, &bak).with_context(|| format!("backup existing CA key to {}", bak.display()))?;
            #[cfg(unix)]
            {
                let _ = crate::config::chmod_no_follow(&bak, 0o600, false);
            }
        }
        let (ca_cert, ca_key, cert_pem, key_pem) = generate_ca_pair(brand)?;
        atomic_write_text(&paths.ca_cert, &cert_pem, 0o644)?;
        atomic_write_text(&paths.ca_key, &key_pem, 0o600)?;
        chown_to_effective_user(&paths.ca_cert);
        chown_to_effective_user(&paths.ca_key);
        let ca = Self::finish_init(ca_cert, ca_key, cert_pem, paths.ca_cert.clone())?;
        Ok((ca, backup_cert))
    }

    /// Load or generate a Root CA directly inside `ca_dir` (headless container router mode).
    /// Writes BOTH `ca.crt` (0644) and `mitmproxy-ca-cert.pem` (0644) with identical PEM cert
    /// content, plus `ca.key` (0600), without touching host XDG paths or `/etc/passwd`.
    pub fn load_or_generate_in_dir(ca_dir: &Path, brand: &Brand) -> Result<Arc<Self>> {
        fs::create_dir_all(ca_dir)
            .with_context(|| format!("create CA dir {}", ca_dir.display()))?;
        #[cfg(unix)]
        {
            let _ = crate::config::chmod_no_follow(ca_dir, 0o755, true);
        }

        let ca_crt_path = ca_dir.join("ca.crt");
        let mitm_cert_path = ca_dir.join("mitmproxy-ca-cert.pem");
        let ca_key_path = ca_dir.join("ca.key");

        let existing_cert_path = if ca_crt_path.exists() {
            Some(&ca_crt_path)
        } else if mitm_cert_path.exists() {
            Some(&mitm_cert_path)
        } else {
            None
        };

        let (ca_cert, ca_key, ca_cert_pem) =
            if let (Some(cert_src), true) = (existing_cert_path, ca_key_path.exists()) {
                let (ca_cert, ca_key, cert_pem) = load_existing_ca(cert_src, &ca_key_path)?;
                write_ca_file_with_mode(&ca_crt_path, &cert_pem, 0o644)?;
                write_ca_file_with_mode(&mitm_cert_path, &cert_pem, 0o644)?;
                #[cfg(unix)]
                {
                    let _ = crate::config::chmod_no_follow(&ca_key_path, 0o600, false);
                }
                (ca_cert, ca_key, cert_pem)
            } else {
                let (ca_cert, ca_key, cert_pem, key_pem) = generate_ca_pair(brand)?;
                write_ca_file_with_mode(&ca_crt_path, &cert_pem, 0o644)?;
                write_ca_file_with_mode(&mitm_cert_path, &cert_pem, 0o644)?;
                write_ca_file_with_mode(&ca_key_path, &key_pem, 0o600)?;
                (ca_cert, ca_key, cert_pem)
            };

        Self::finish_init(ca_cert, ca_key, ca_cert_pem, ca_crt_path)
    }

    fn finish_init(
        ca_cert: Certificate,
        ca_key: KeyPair,
        ca_cert_pem: String,
        cert_path: PathBuf,
    ) -> Result<Arc<Self>> {
        // Decode the persisted PEM bytes so `ca_der` is byte-for-byte identical
        // to `ca.crt` on disk even after `load_existing_ca()` re-constructs
        // `ca_cert` via `self_signed()`. Sending a re-signed CA cert in the
        // TLS chain with the same (Issuer, Serial) as the trusted `ca.crt`
        // causes Firefox/NSS to reject with SEC_ERROR_REUSED_ISSUER_AND_SERIAL.
        let ca_der = pem_to_der(&ca_cert_pem)
            .map(CertificateDer::from)
            .unwrap_or_else(|| ca_cert.der().clone());
        crate::proxy::upstream::register_own_ca_der(ca_der.as_ref());
        let leaf_key = KeyPair::generate().context("generate leaf keypair")?;
        let leaf_key_der = leaf_key.serialize_der();

        Ok(Arc::new(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_der,
            leaf_key,
            leaf_key_der,
            cache: DashMap::new(),
            cert_path,
        }))
    }

    #[cfg(test)]
    pub fn ca_cert_der(&self) -> &[u8] {
        self.ca_der.as_ref()
    }

    #[cfg(test)]
    pub fn mint_leaf_serial_bytes(&self, host: &str) -> Result<Vec<u8>> {
        let params = build_leaf_params(host);
        Ok(params
            .serial_number
            .as_ref()
            .map(SerialNumber::to_bytes)
            .unwrap_or_default())
    }

    #[cfg(test)]
    pub fn mint_leaf_pem(&self, host: &str) -> Result<String> {
        let params = build_leaf_params(host);
        let leaf_cert = params
            .signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("sign leaf cert for {host}"))?;
        Ok(leaf_cert.pem())
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    #[allow(dead_code)]
    pub fn server_config_for(&self, host: &str) -> Result<Arc<ServerConfig>> {
        self.server_config_for_with_alpn(host, &[])
    }

    pub fn server_config_for_with_alpn(
        &self,
        host: &str,
        client_alpn: &[Vec<u8>],
    ) -> Result<Arc<ServerConfig>> {
        self.server_config_for_with_alpn_and_sans(host, client_alpn, &[])
    }

    pub fn server_config_for_with_alpn_and_sans(
        &self,
        host: &str,
        client_alpn: &[Vec<u8>],
        extra_sans: &[String],
    ) -> Result<Arc<ServerConfig>> {
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let key = if clean.is_empty() {
            "localhost".to_string()
        } else {
            clean
        };

        // Determine whether the client only offered custom ALPN protocols (e.g. edge tunnel, MQTT)
        // without offering standard `h2` or `http/1.1`.
        let offers_standard_http = client_alpn.is_empty()
            || client_alpn
                .iter()
                .any(|p| p == b"h2" || p == b"http/1.1" || p == b"http/1.0");
        let custom_alpn: Vec<Vec<u8>> = if offers_standard_http {
            Vec::new()
        } else {
            client_alpn
                .iter()
                .filter(|p| !p.is_empty() && p.len() <= 64)
                .take(4)
                .cloned()
                .collect()
        };

        let mut cache_key = if custom_alpn.is_empty() {
            key.clone()
        } else {
            let tag = custom_alpn
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join(",");
            format!("{key}#alpn:{tag}")
        };
        if !extra_sans.is_empty() {
            let mut sorted: Vec<String> = extra_sans
                .iter()
                .map(|s| s.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            sorted.sort();
            sorted.dedup();
            sorted.truncate(64);
            if !sorted.is_empty() {
                let mut h: u64 = 0xcbf29ce484222325;
                for item in &sorted {
                    for b in item.as_bytes() {
                        h ^= u64::from(*b);
                        h = h.wrapping_mul(0x100000001b3);
                    }
                    h ^= 0xff;
                    h = h.wrapping_mul(0x100000001b3);
                }
                cache_key.push_str(&format!("#sans:{h:016x}"));
            }
        }

        if let Some(cfg) = self.cache.get(&cache_key) {
            return Ok(cfg.clone());
        }

        let params = build_leaf_params_with_sans(&key, extra_sans);

        let leaf_cert = params
            .signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("sign leaf cert for {key}"))?;

        let chain = vec![leaf_cert.der().clone(), self.ca_der.clone()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone()));

        let mut server_cfg =
            ServerConfig::builder_with_provider(crate::proxy::shared_crypto_provider())
                .with_safe_default_protocol_versions()
                .context("TLS protocol versions")?
                .with_no_client_auth()
                .with_single_cert(chain, key_der)
                .with_context(|| format!("build rustls ServerConfig for {key}"))?;
        let mut alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        for p in custom_alpn {
            if !alpn.contains(&p) {
                alpn.push(p);
            }
        }
        server_cfg.alpn_protocols = alpn;

        let arc = Arc::new(server_cfg);
        if self.cache.len() > 2048 {
            let drop_keys: Vec<String> =
                self.cache.iter().take(128).map(|e| e.key().clone()).collect();
            for k in drop_keys {
                self.cache.remove(&k);
            }
        }
        self.cache.insert(cache_key, arc.clone());
        Ok(arc)
    }
}

fn random_positive_serial() -> SerialNumber {
    let mut bytes = *uuid::Uuid::new_v4().as_bytes();
    // Keep MSB positive (bit 7 = 0) and non-zero (bit 0 = 1) for strict ASN.1 DER.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    SerialNumber::from_slice(&bytes)
}

#[cfg(test)]
fn build_leaf_params(key: &str) -> CertificateParams {
    build_leaf_params_with_sans(key, &[])
}

fn build_leaf_params_with_sans(key: &str, extra_sans: &[String]) -> CertificateParams {
    let mut params = CertificateParams::default();
    let ((nb_y, nb_m, nb_d), (na_y, na_m, na_d)) = validity_ymd_window(1, 365);
    params.not_before = date_time_ymd(nb_y, nb_m, nb_d);
    params.not_after = date_time_ymd(na_y, na_m, na_d);
    // Explicit per-leaf random serial is mandatory because CaAuthority reuses
    // a shared leaf keypair; leaving serial_number=None lets rcgen derive the
    // serial from SHA-256(leaf_key), causing every domain to share one serial
    // and triggering SEC_ERROR_REUSED_ISSUER_AND_SERIAL in Firefox/Camoufox NSS.
    params.serial_number = Some(random_positive_serial());
    params.distinguished_name.push(DnType::CommonName, key);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    // ServerAuth-only is intentional for downstream MITM leaf certificates;
    // upstream mTLS identities are configured separately via upstream_client_certs.
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // Always include AuthorityKeyIdentifier (AKI) matching the signing CA's SKI so
    // OpenSSL / Node / curl / wget can disambiguate when multiple Glasstap
    // Root CAs (e.g. host CA + container CA) share the same Subject DN in one bundle.
    params.use_authority_key_identifier_extension = true;
    let mut seen = HashSet::new();
    let mut sans = Vec::new();
    let push_san = |raw: &str, seen: &mut HashSet<String>, sans: &mut Vec<SanType>| {
        if sans.len() >= 65 {
            return;
        }
        let cleaned = raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if cleaned.is_empty() || !seen.insert(cleaned.clone()) {
            return;
        }
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            sans.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = cleaned.try_into() {
            sans.push(SanType::DnsName(dns));
        }
    };
    push_san(key, &mut seen, &mut sans);
    for extra in extra_sans {
        if sans.len() >= 65 {
            break;
        }
        push_san(extra, &mut seen, &mut sans);
    }
    params.subject_alt_names = sans;
    params
}

fn load_existing_ca(cert_path: &Path, key_path: &Path) -> Result<(Certificate, KeyPair, String)> {
    let cert_pem = fs::read_to_string(cert_path)
        .with_context(|| format!("read CA cert {}", cert_path.display()))?;
    let key_pem = fs::read_to_string(key_path)
        .with_context(|| format!("read CA key {}", key_path.display()))?;
    let ca_key = KeyPair::from_pem(&key_pem).context("parse CA private key")?;
    let ca_params = CertificateParams::from_ca_cert_pem(&cert_pem).context("parse CA cert params")?;
    let ca_cert = ca_params.self_signed(&ca_key).context("rebuild CA cert")?;
    Ok((ca_cert, ca_key, cert_pem))
}

fn generate_ca_pair(brand: &Brand) -> Result<(Certificate, KeyPair, String, String)> {
    let mut params = CertificateParams::default();
    let ((nb_y, nb_m, nb_d), (na_y, na_m, na_d)) = validity_ymd_window(1, 3650);
    params.not_before = date_time_ymd(nb_y, nb_m, nb_d);
    params.not_after = date_time_ymd(na_y, na_m, na_d);
    params.serial_number = Some(random_positive_serial());
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(DnType::OrganizationName, &brand.ca_org);
    params
        .distinguished_name
        .push(DnType::CommonName, format!("{} Root CA", brand.app_name));
    let ca_key = KeyPair::generate().context("generate CA keypair")?;
    let ca_cert = params.self_signed(&ca_key).context("self-sign CA")?;
    let cert_pem = ca_cert.pem();
    let key_pem = ca_key.serialize_pem();
    Ok((ca_cert, ca_key, cert_pem, key_pem))
}

fn write_ca_file_with_mode(path: &Path, content: &str, mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("ca"),
        uuid::Uuid::new_v4().simple()
    ));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .with_context(|| format!("create temp CA file {}", tmp.display()))?;
        if let Err(e) = f.write_all(content.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("write temp CA file {}", tmp.display()));
        }
        let _ = f.set_permissions(fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(&tmp, content).with_context(|| format!("write temp CA file {}", tmp.display()))?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename CA file to {}", path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserNssTarget {
    pub kind: String,
    pub label: String,
    pub db_dir: PathBuf,
    pub create_if_missing: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaTrustReport {
    pub os_store_action: Option<String>,
    pub browser_actions: Vec<String>,
    pub warnings: Vec<String>,
    pub certutil_path: Option<String>,
    pub certutil_install_cmd: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaTrustStatus {
    pub ca_cert_path: String,
    pub ca_exists: bool,
    pub system_ca_installed: bool,
    pub system_ca_path: Option<String>,
    pub certutil_available: bool,
    pub certutil_path: Option<String>,
    pub certutil_install_cmd: String,
    pub detected_browsers: Vec<String>,
    pub trusted_nss_stores: Vec<String>,
    pub untrusted_nss_stores: Vec<String>,
}

pub fn ca_nss_nickname(slug: &str) -> String {
    format!("{slug} Local Root CA")
}

pub fn detect_certutil() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("certutil");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for fixed in [
        "/usr/bin/certutil",
        "/bin/certutil",
        "/usr/local/bin/certutil",
    ] {
        let p = Path::new(fixed);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn bin_exists(name: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    for prefix in ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/snap/bin"] {
        if Path::new(prefix).join(name).is_file() {
            return true;
        }
    }
    false
}

/// Returns `(optional_pkg_manager_plan, human_cli_command)` to install `certutil` on this Linux host.
pub fn certutil_install_hint() -> String {
    if cfg!(target_os = "macos") {
        "brew install nss".to_string()
    } else if bin_exists("apt-get") || Path::new("/etc/debian_version").exists() {
        "sudo apt update && sudo apt install -y libnss3-tools".to_string()
    } else if bin_exists("dnf") {
        "sudo dnf install -y nss-tools".to_string()
    } else if bin_exists("pacman") {
        "sudo pacman -S --needed nss".to_string()
    } else if bin_exists("zypper") {
        "sudo zypper install -y mozilla-nss-tools".to_string()
    } else if bin_exists("apk") {
        "sudo apk add nss-tools".to_string()
    } else {
        "Install 'certutil' (package: libnss3-tools / nss-tools / nss)".to_string()
    }
}

/// Explicitly provisions `certutil` using the host's native package manager (requires root/Polkit).
/// Zero shell interpolation is used anywhere.
pub fn provision_certutil_package() -> Result<String> {
    if let Some(existing) = detect_certutil() {
        return Ok(format!(
            "certutil already present at {}",
            existing.display()
        ));
    }
    if bin_exists("apt-get") {
        let _ = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .arg("update")
            .status();
        let st = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "libnss3-tools"])
            .status()
            .context("run apt-get install -y libnss3-tools")?;
        if !st.success() {
            anyhow::bail!("apt-get install -y libnss3-tools exited with {st}");
        }
    } else if bin_exists("dnf") {
        let st = Command::new("dnf")
            .args(["install", "-y", "nss-tools"])
            .status()
            .context("run dnf install -y nss-tools")?;
        if !st.success() {
            anyhow::bail!("dnf install -y nss-tools exited with {st}");
        }
    } else if bin_exists("pacman") {
        let st = Command::new("pacman")
            .args(["-S", "--noconfirm", "--needed", "nss"])
            .status()
            .context("run pacman -S --noconfirm --needed nss")?;
        if !st.success() {
            anyhow::bail!("pacman -S --noconfirm --needed nss exited with {st}");
        }
    } else if bin_exists("zypper") {
        let st = Command::new("zypper")
            .args(["--non-interactive", "install", "mozilla-nss-tools"])
            .status()
            .context("run zypper install mozilla-nss-tools")?;
        if !st.success() {
            anyhow::bail!("zypper install mozilla-nss-tools exited with {st}");
        }
    } else if bin_exists("apk") {
        let st = Command::new("apk")
            .args(["add", "nss-tools"])
            .status()
            .context("run apk add nss-tools")?;
        if !st.success() {
            anyhow::bail!("apk add nss-tools exited with {st}");
        }
    } else {
        anyhow::bail!(
            "Unsupported package manager for automatic provisioning; {}",
            certutil_install_hint()
        );
    }

    let installed = detect_certutil().ok_or_else(|| {
        anyhow::anyhow!(
            "Package installation finished, but 'certutil' binary was still not found on PATH."
        )
    })?;
    Ok(format!("Provisioned certutil ({})", installed.display()))
}

pub fn detect_installed_browsers(user_home: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let bin_candidates = [
        ("brave-browser", "Brave"),
        ("brave", "Brave"),
        ("google-chrome", "Google Chrome"),
        ("google-chrome-stable", "Google Chrome"),
        ("chromium", "Chromium"),
        ("chromium-browser", "Chromium"),
        ("microsoft-edge", "Microsoft Edge"),
        ("vivaldi", "Vivaldi"),
        ("firefox", "Firefox"),
        ("librewolf", "LibreWolf"),
    ];
    for (bin, label) in bin_candidates {
        if bin_exists(bin) && !found.iter().any(|x| x == label) {
            found.push(label.to_string());
        }
    }
    if user_home
        .join("snap/firefox/common/.mozilla/firefox")
        .is_dir()
        && !found.iter().any(|x| x == "Firefox")
    {
        found.push("Firefox (Snap)".to_string());
    }
    if user_home.join("snap/brave/current").is_dir() && !found.iter().any(|x| x == "Brave") {
        found.push("Brave (Snap)".to_string());
    }
    if user_home.join("snap/chromium/current").is_dir() && !found.iter().any(|x| x == "Chromium") {
        found.push("Chromium (Snap)".to_string());
    }
    for (app_id, label) in [
        ("com.brave.Browser", "Brave (Flatpak)"),
        ("com.google.Chrome", "Chrome (Flatpak)"),
        ("org.chromium.Chromium", "Chromium (Flatpak)"),
        ("org.mozilla.firefox", "Firefox (Flatpak)"),
    ] {
        if user_home.join(".var/app").join(app_id).is_dir() && !found.iter().any(|x| x == label) {
            found.push(label.to_string());
        }
    }
    found
}

fn collect_firefox_profile_dirs(ff_root: &Path) -> Vec<PathBuf> {
    if !ff_root.is_dir() {
        return Vec::new();
    }
    let mut ini_paths = HashSet::new();
    if let Ok(ini) = fs::read_to_string(ff_root.join("profiles.ini")) {
        for line in ini.lines() {
            if let Some(rel) = line.trim().strip_prefix("Path=") {
                let p = Path::new(rel.trim());
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    ff_root.join(p)
                };
                if resolved.is_dir() {
                    ini_paths.insert(resolved);
                }
            }
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(ff_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let is_profile = ini_paths.contains(&p)
                || p.join("cert9.db").is_file()
                || p.join("prefs.js").is_file()
                || p.join("times.json").is_file();
            if is_profile {
                out.push(p);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Discovers all user-level NSS trust databases across Chromium/Brave/Chrome, Snap, Flatpak, and Firefox/Gecko profiles.
pub fn discover_browser_nss_targets(user_home: &Path) -> Vec<BrowserNssTarget> {
    let mut targets = vec![BrowserNssTarget {
        kind: "shared_nssdb".to_string(),
        label: "Chromium/Brave/Chrome shared NSS (~/.pki/nssdb)".to_string(),
        db_dir: user_home.join(".pki/nssdb"),
        create_if_missing: true,
    }];

    for (snap_name, title) in [("brave", "Brave Snap"), ("chromium", "Chromium Snap")] {
        let snap_cur = user_home.join("snap").join(snap_name).join("current");
        if snap_cur.is_dir() {
            targets.push(BrowserNssTarget {
                kind: "snap_nssdb".to_string(),
                label: format!("{title} (~/snap/{snap_name}/current/.pki/nssdb)"),
                db_dir: snap_cur.join(".pki/nssdb"),
                create_if_missing: true,
            });
        }
    }

    for (app_id, title) in [
        ("com.brave.Browser", "Brave Flatpak"),
        ("com.google.Chrome", "Chrome Flatpak"),
        ("org.chromium.Chromium", "Chromium Flatpak"),
        ("com.microsoft.Edge", "Edge Flatpak"),
    ] {
        let fp_root = user_home.join(".var/app").join(app_id);
        if fp_root.is_dir() {
            targets.push(BrowserNssTarget {
                kind: "flatpak_nssdb".to_string(),
                label: format!("{title} (~/.var/app/{app_id}/.pki/nssdb)"),
                db_dir: fp_root.join(".pki/nssdb"),
                create_if_missing: true,
            });
        }
    }

    let ff_roots = [
        (user_home.join(".mozilla/firefox"), "Firefox"),
        (
            user_home.join("snap/firefox/common/.mozilla/firefox"),
            "Firefox Snap",
        ),
        (
            user_home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
            "Firefox Flatpak",
        ),
        (user_home.join(".librewolf"), "LibreWolf"),
        (user_home.join(".zen"), "Zen Browser"),
    ];
    for (root, family) in ff_roots {
        for prof in collect_firefox_profile_dirs(&root) {
            let prof_name = prof
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("profile");
            targets.push(BrowserNssTarget {
                kind: "firefox_profile".to_string(),
                label: format!("{family} profile ({prof_name})"),
                db_dir: prof,
                create_if_missing: false,
            });
        }
    }

    targets
}

fn configure_cmd_for_effective_user(cmd: &mut Command, user_home: &Path) {
    cmd.env("HOME", user_home);
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0
            && let Some((uid, gid, _)) = crate::config::effective_user_passwd()
        {
            use std::os::unix::process::CommandExt;
            cmd.gid(gid).uid(uid);
        }
    }
}

fn ensure_user_dir_0700(dir: &Path, stop_at_home: &Path) -> Result<()> {
    let mut to_fix = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p == stop_at_home || p.symlink_metadata().is_ok() {
            break;
        }
        to_fix.push(p.to_path_buf());
        cur = p.parent();
    }
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        for created in to_fix.iter().rev() {
            let _ = crate::config::chmod_no_follow(created, 0o700, true);
            chown_to_effective_user(created);
        }
    }
    chown_to_effective_user(dir);
    Ok(())
}

fn chown_nss_files(db_dir: &Path) {
    chown_to_effective_user(db_dir);
    for name in [
        "cert9.db",
        "key4.db",
        "pkcs11.txt",
        "cert9.db-journal",
        "key4.db-journal",
        "cert9.db-wal",
        "cert9.db-shm",
    ] {
        let p = db_dir.join(name);
        if p.symlink_metadata().is_ok_and(|m| !m.file_type().is_symlink()) {
            chown_to_effective_user(&p);
        }
    }
}

fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN CERTIFICATE-----") {
            inside = true;
            continue;
        }
        if t.starts_with("-----END CERTIFICATE-----") {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        None
    } else {
        B64.decode(b64).ok()
    }
}

pub fn system_ca_installed_path(slug: &str) -> Option<String> {
    if cfg!(target_os = "macos") {
        let nickname = ca_nss_nickname(slug);
        if let Ok(out) = Command::new("security")
            .args([
                "find-certificate",
                "-c",
                &nickname,
                "/Library/Keychains/System.keychain",
            ])
            .output()
            && out.status.success()
        {
            return Some(format!("/Library/Keychains/System.keychain ({nickname})"));
        }
        return None;
    }
    [
        format!("/usr/local/share/ca-certificates/{slug}-ca.crt"),
        format!("/etc/pki/ca-trust/source/anchors/{slug}-ca.crt"),
        format!("/etc/ca-certificates/trust-source/anchors/{slug}-ca.crt"),
    ]
    .into_iter()
    .find(|p| Path::new(p).exists())
}

pub fn is_nss_db_trusted(
    certutil_bin: &Path,
    db_dir: &Path,
    nickname: &str,
    expected_der: Option<&[u8]>,
    user_home: &Path,
) -> bool {
    if !db_dir.join("cert9.db").is_file() {
        return false;
    }
    let mut cmd = Command::new(certutil_bin);
    configure_cmd_for_effective_user(&mut cmd, user_home);
    let Ok(out) = cmd
        .args([
            "-d",
            &format!("sql:{}", db_dir.display()),
            "-L",
            "-n",
            nickname,
            "-r",
        ])
        .output()
    else {
        return false;
    };
    if !out.status.success() || out.stdout.is_empty() {
        return false;
    }
    match expected_der {
        Some(der) => out.stdout == der,
        None => true,
    }
}

pub fn probe_ca_trust_status(paths: &AppPaths, slug: &str) -> CaTrustStatus {
    let home = effective_user_home();
    let certutil = detect_certutil();
    probe_ca_trust_status_in_home(paths, slug, &home, certutil.as_deref())
}

pub fn probe_ca_trust_status_in_home(
    paths: &AppPaths,
    slug: &str,
    user_home: &Path,
    certutil_bin: Option<&Path>,
) -> CaTrustStatus {
    let ca_exists = paths.ca_cert.is_file();
    let expected_der = if ca_exists {
        fs::read_to_string(&paths.ca_cert)
            .ok()
            .and_then(|pem| pem_to_der(&pem))
    } else {
        None
    };
    let sys_path = system_ca_installed_path(slug);
    let nickname = ca_nss_nickname(slug);
    let targets = discover_browser_nss_targets(user_home);
    let mut trusted = Vec::new();
    let mut untrusted = Vec::new();

    if let Some(cu) = certutil_bin {
        for t in &targets {
            if is_nss_db_trusted(cu, &t.db_dir, &nickname, expected_der.as_deref(), user_home) {
                trusted.push(t.label.clone());
            } else {
                untrusted.push(t.label.clone());
            }
        }
    } else {
        for t in &targets {
            untrusted.push(t.label.clone());
        }
    }

    CaTrustStatus {
        ca_cert_path: paths.ca_cert.display().to_string(),
        ca_exists,
        system_ca_installed: sys_path.is_some(),
        system_ca_path: sys_path,
        certutil_available: certutil_bin.is_some(),
        certutil_path: certutil_bin.map(|p| p.display().to_string()),
        certutil_install_cmd: certutil_install_hint(),
        detected_browsers: detect_installed_browsers(user_home),
        trusted_nss_stores: trusted,
        untrusted_nss_stores: untrusted,
    }
}

/// Populates all discovered browser NSS databases under `user_home` using `certutil_bin`
/// and records each entry in `manifest_path` for clean `Untrust CA` / `uninstall`.
pub fn install_browser_nss_ca_in_home(
    cert_path: &Path,
    slug: &str,
    user_home: &Path,
    certutil_bin: &Path,
    manifest_path: Option<&Path>,
) -> Result<(Vec<String>, Vec<String>)> {
    if !cert_path.is_file() {
        anyhow::bail!("CA certificate does not exist at {}", cert_path.display());
    }
    // Stage a world-readable copy in /tmp or read directly if accessible by effective user;
    // since creds/ is 0700 owned by effective user, reading cert_path as effective user works,
    // and passing PEM bytes via a temporary 0644 file in /tmp guarantees access even under unusual setups.
    let pem_bytes = fs::read(cert_path)
        .with_context(|| format!("read CA certificate {}", cert_path.display()))?;
    let staged_cert = std::env::temp_dir().join(format!(
        ".{slug}-ca-import-{}.crt",
        uuid::Uuid::new_v4().simple()
    ));
    let staged_ok = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut f = opts.open(&staged_cert)?;
        if let Err(e) = f.write_all(&pem_bytes) {
            drop(f);
            let _ = fs::remove_file(&staged_cert);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
        }
        Ok(())
    })()
    .is_ok();
    let cert_for_import = if staged_ok {
        staged_cert.clone()
    } else {
        cert_path.to_path_buf()
    };

    let nickname = ca_nss_nickname(slug);
    let targets = discover_browser_nss_targets(user_home);
    let mut installed = Vec::new();
    let mut warnings = Vec::new();

    for t in targets {
        if !t.db_dir.exists() {
            if !t.create_if_missing {
                continue;
            }
            if let Err(e) = ensure_user_dir_0700(&t.db_dir, user_home) {
                warnings.push(format!(
                    "{}: could not create {} ({e})",
                    t.label,
                    t.db_dir.display()
                ));
                continue;
            }
        }

        let db_spec = format!("sql:{}", t.db_dir.display());

        // Initialize NSS SQLite DB if cert9.db does not exist yet
        if !t.db_dir.join("cert9.db").is_file() {
            let mut init_cmd = Command::new(certutil_bin);
            configure_cmd_for_effective_user(&mut init_cmd, user_home);
            match init_cmd
                .args(["-d", &db_spec, "-N", "--empty-password"])
                .output()
            {
                Ok(o) if o.status.success() => {
                    chown_nss_files(&t.db_dir);
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    warnings.push(format!("{}: certutil -N failed ({err})", t.label));
                    continue;
                }
                Err(e) => {
                    warnings.push(format!("{}: failed to invoke certutil ({e})", t.label));
                    continue;
                }
            }
        }

        // Remove any prior certificate with the same nickname so rotation/re-install is idempotent
        for _ in 0..4 {
            let mut del_cmd = Command::new(certutil_bin);
            configure_cmd_for_effective_user(&mut del_cmd, user_home);
            match del_cmd
                .args(["-d", &db_spec, "-D", "-n", &nickname])
                .output()
            {
                Ok(o) if o.status.success() => continue,
                _ => break,
            }
        }

        let mut add_cmd = Command::new(certutil_bin);
        configure_cmd_for_effective_user(&mut add_cmd, user_home);
        match add_cmd
            .args([
                "-d",
                &db_spec,
                "-A",
                "-t",
                "C,,",
                "-n",
                &nickname,
                "-i",
                &cert_for_import.display().to_string(),
            ])
            .output()
        {
            Ok(o) if o.status.success() => {
                chown_nss_files(&t.db_dir);
                if let Some(mp) = manifest_path {
                    record_alteration(
                        mp,
                        slug,
                        format!("browser_ca:{}", t.db_dir.display()),
                        AlterationKind::BrowserCa,
                        t.db_dir.display().to_string(),
                        false,
                        HashMap::from([
                            ("nickname".into(), nickname.clone()),
                            ("label".into(), t.label.clone()),
                            ("kind".into(), t.kind.clone()),
                        ]),
                    );
                    chown_to_effective_user(mp);
                }
                installed.push(format!("{} [{}]", t.label, t.db_dir.display()));
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                warnings.push(format!("{}: certutil -A failed ({err})", t.label));
            }
            Err(e) => {
                warnings.push(format!("{}: certutil execution failed ({e})", t.label));
            }
        }
    }

    if staged_cert.exists() {
        let _ = fs::remove_file(&staged_cert);
    }

    Ok((installed, warnings))
}

pub fn uninstall_single_browser_ca_entry(
    slug: &str,
    db_dir: &Path,
    nickname_override: Option<&str>,
) -> Result<String> {
    if !db_dir.join("cert9.db").is_file() {
        return Ok(format!(
            "Browser NSS store already absent ({})",
            db_dir.display()
        ));
    }
    let Some(certutil_bin) = detect_certutil() else {
        anyhow::bail!(
            "Cannot remove browser CA from {} because 'certutil' is missing ({})",
            db_dir.display(),
            certutil_install_hint()
        );
    };
    let home = effective_user_home();
    let nickname = nickname_override
        .map(ToString::to_string)
        .unwrap_or_else(|| ca_nss_nickname(slug));
    let db_spec = format!("sql:{}", db_dir.display());
    let mut removed_any = false;
    for _ in 0..4 {
        let mut del_cmd = Command::new(&certutil_bin);
        configure_cmd_for_effective_user(&mut del_cmd, &home);
        match del_cmd
            .args(["-d", &db_spec, "-D", "-n", &nickname])
            .output()
        {
            Ok(o) if o.status.success() => {
                removed_any = true;
            }
            _ => break,
        }
    }
    chown_nss_files(db_dir);
    if removed_any {
        Ok(format!(
            "Removed '{}' from browser NSS store {}",
            nickname,
            db_dir.display()
        ))
    } else {
        Ok(format!(
            "No '{}' entry present in {}",
            nickname,
            db_dir.display()
        ))
    }
}

pub fn uninstall_browser_nss_ca_in_home(
    slug: &str,
    user_home: &Path,
    certutil_bin: Option<&Path>,
    manifest_path: Option<&Path>,
) -> (Vec<String>, Vec<String>) {
    let default_nick = ca_nss_nickname(slug);
    let mut candidate_dbs: Vec<(PathBuf, String, String)> = Vec::new();
    let mut seen = HashSet::new();

    if let Some(mp) = manifest_path {
        let m = SystemManifest::load(mp, slug);
        for e in m
            .entries
            .into_iter()
            .filter(|e| e.kind == AlterationKind::BrowserCa)
        {
            let p = PathBuf::from(&e.target);
            if seen.insert(p.clone()) {
                let nick = e
                    .meta
                    .get("nickname")
                    .cloned()
                    .unwrap_or_else(|| default_nick.clone());
                let label = e
                    .meta
                    .get("label")
                    .cloned()
                    .unwrap_or_else(|| e.target.clone());
                candidate_dbs.push((p, nick, label));
            }
        }
    }
    for t in discover_browser_nss_targets(user_home) {
        if seen.insert(t.db_dir.clone()) {
            candidate_dbs.push((t.db_dir, default_nick.clone(), t.label));
        }
    }

    let mut actions = Vec::new();
    let mut warnings = Vec::new();

    let Some(cu) = certutil_bin else {
        if candidate_dbs
            .iter()
            .any(|(d, _, _)| d.join("cert9.db").is_file())
        {
            warnings.push(format!(
                "'certutil' is not installed — could not clean browser NSS stores ({}).",
                certutil_install_hint()
            ));
        }
        return (actions, warnings);
    };

    for (db_dir, nick, label) in candidate_dbs {
        if !db_dir.join("cert9.db").is_file() {
            continue;
        }
        let db_spec = format!("sql:{}", db_dir.display());
        let mut removed = false;
        for _ in 0..4 {
            let mut del_cmd = Command::new(cu);
            configure_cmd_for_effective_user(&mut del_cmd, user_home);
            match del_cmd.args(["-d", &db_spec, "-D", "-n", &nick]).output() {
                Ok(o) if o.status.success() => removed = true,
                _ => break,
            }
        }
        if removed {
            chown_nss_files(&db_dir);
            actions.push(format!("Removed CA from {label} [{}]", db_dir.display()));
        }
    }

    if let Some(mp) = manifest_path {
        clear_alteration_kind(mp, slug, &AlterationKind::BrowserCa);
        chown_to_effective_user(mp);
    }

    (actions, warnings)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OsCaInstallOutcome {
    Installed(String),
    SkippedContainerNoStore(String),
}

pub(crate) const LINUX_CA_TRUST_STORES: &[(&str, &str, &[&str], &str)] = &[
    (
        "/usr/local/share/ca-certificates",
        "update-ca-certificates",
        &[],
        "Debian/Ubuntu",
    ),
    (
        "/etc/pki/ca-trust/source/anchors",
        "update-ca-trust",
        &["extract"],
        "RHEL/Fedora",
    ),
    (
        "/etc/ca-certificates/trust-source/anchors",
        "trust",
        &["extract-compat"],
        "Arch",
    ),
];

pub(crate) fn has_supported_os_trust_store_in(stores: &[(&str, &str, &[&str], &str)]) -> bool {
    if cfg!(target_os = "macos") {
        return Path::new("/Library/Keychains/System.keychain").exists();
    }
    stores.iter().any(|(dir, _, _, _)| Path::new(dir).is_dir())
}

pub(crate) fn has_supported_os_trust_store() -> bool {
    has_supported_os_trust_store_in(LINUX_CA_TRUST_STORES)
}

pub(crate) fn install_linux_os_ca_with_stores(
    cert_path: &Path,
    slug: &str,
    manifest_path: Option<&Path>,
    stores: &[(&str, &str, &[&str], &str)],
    is_container: bool,
) -> Result<OsCaInstallOutcome> {
    for (dir, cmd, args, distro) in stores {
        if Path::new(dir).is_dir() {
            let dst = format!("{dir}/{slug}-ca.crt");
            fs::copy(cert_path, &dst)
                .with_context(|| format!("copy CA to {dst} (run with sudo)"))?;
            let status = Command::new(cmd)
                .args(*args)
                .status()
                .with_context(|| format!("run {cmd}"))?;
            if !status.success() {
                anyhow::bail!("{cmd} exited with {status}");
            }
            if let Some(mp) = manifest_path {
                record_alteration(
                    mp,
                    slug,
                    format!("system_ca:{dst}"),
                    AlterationKind::SystemCa,
                    dst.clone(),
                    true,
                    HashMap::from([
                        ("refresh_cmd".into(), (*cmd).into()),
                        ("store".into(), (*distro).into()),
                    ]),
                );
                chown_to_effective_user(mp);
            }
            return Ok(OsCaInstallOutcome::Installed(format!(
                "OS trust store: installed {dst} ({distro})"
            )));
        }
    }
    if is_container {
        return Ok(OsCaInstallOutcome::SkippedContainerNoStore(format!(
            "Running as a container router (no OS trust store present): the proxy does not need to trust its own CA. Install ca.crt in the client containers whose traffic is decrypted (path: {}).",
            cert_path.display()
        )));
    }
    let supported = stores
        .iter()
        .map(|(dir, _, _, distro)| format!("{distro} ({dir})"))
        .collect::<Vec<_>>()
        .join(", ");
    anyhow::bail!(
        "Unsupported OS trust store layout (checked {supported}). Install your distro's ca-certificates package or add {} to the existing system bundle.",
        cert_path.display()
    )
}

pub(crate) fn report_for_skipped_container_ca(msg: String) -> CaTrustReport {
    CaTrustReport {
        os_store_action: Some(msg.clone()),
        browser_actions: Vec::new(),
        warnings: Vec::new(),
        certutil_path: detect_certutil().map(|p| p.display().to_string()),
        certutil_install_cmd: certutil_install_hint(),
        summary: msg,
    }
}

fn install_os_ca_only(
    cert_path: &Path,
    slug: &str,
    manifest_path: Option<&Path>,
) -> Result<OsCaInstallOutcome> {
    if cfg!(target_os = "macos") {
        let keychain = "/Library/Keychains/System.keychain";
        let mut child = Command::new("security")
            .args([
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                keychain,
                &cert_path.display().to_string(),
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context("run macOS security add-trusted-cert")?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let status = loop {
            if let Some(st) = child.try_wait().context("poll security add-trusted-cert")? {
                break Some(st);
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        let Some(st) = status else {
            anyhow::bail!(
                "macOS System Keychain install timed out waiting for administrator authorization dialog. Run from an interactive macOS desktop session or trust {} manually in Keychain Access (or set SSL_CERT_FILE={}).",
                cert_path.display(),
                cert_path.display()
            );
        };
        if !st.success() {
            let mut err_buf = String::new();
            if let Some(mut se) = child.stderr.take() {
                use std::io::Read;
                let _ = se.read_to_string(&mut err_buf);
            }
            let err = err_buf.trim();
            anyhow::bail!(
                "macOS System Keychain install failed ({err}). Re-run with `sudo` or add {} in Keychain Access.",
                cert_path.display()
            );
        }
        if let Some(mp) = manifest_path {
            record_alteration(
                mp,
                slug,
                format!("system_ca:{keychain}"),
                AlterationKind::SystemCa,
                keychain.to_string(),
                true,
                HashMap::from([
                    ("store".into(), "macOS System Keychain".into()),
                    ("nickname".into(), ca_nss_nickname(slug)),
                ]),
            );
            chown_to_effective_user(mp);
        }
        return Ok(OsCaInstallOutcome::Installed(format!(
            "OS trust store: installed {} into {keychain} (macOS)",
            cert_path.display()
        )));
    }
    install_linux_os_ca_with_stores(
        cert_path,
        slug,
        manifest_path,
        LINUX_CA_TRUST_STORES,
        crate::host::privilege::detect_container(),
    )
}

fn system_ca_bundle_path() -> Option<String> {
    [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ]
    .into_iter()
    .find(|p| Path::new(p).exists())
    .map(ToString::to_string)
}

fn ca_rc_markers(slug: &str) -> (String, String) {
    let tag = slug
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect::<String>();
    (
        format!("# BEGIN {tag} CA"),
        format!("# END {tag} CA"),
    )
}

fn strip_ca_rc_blocks(src: &str, slug: &str) -> (String, bool) {
    let (s1, e1) = ca_rc_markers(slug);
    let mut lines = Vec::new();
    let mut skipping = false;
    let mut removed = false;
    for line in src.lines() {
        let t = line.trim();
        if t == s1 {
            skipping = true;
            removed = true;
            continue;
        }
        if t == e1 {
            skipping = false;
            continue;
        }
        if !skipping {
            lines.push(line);
        }
    }
    let trimmed = lines.join("\n");
    let trimmed_end = trimmed.trim_end();
    let result = if trimmed_end.is_empty() {
        String::new()
    } else {
        format!("{trimmed_end}\n")
    };
    (result, removed)
}

pub(crate) fn remove_ca_rc_block(path: &Path, slug: &str) -> Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path)?;
    let (new_content, removed) = strip_ca_rc_blocks(&existing, slug);
    if removed {
        fs::write(path, new_content)?;
        chown_to_effective_user(path);
    }
    Ok(removed)
}

fn render_guarded_ca_exports(ca_path_for_py: &str, ca_path_for_node: &str) -> String {
    let py_q = ca_path_for_py.replace('"', "\\\"");
    let node_q = ca_path_for_node.replace('"', "\\\"");
    format!(
        "if [ -r \"{py_q}\" ]; then\n  export SSL_CERT_FILE=\"{py_q}\"\n  export REQUESTS_CA_BUNDLE=\"{py_q}\"\n  export CURL_CA_BUNDLE=\"{py_q}\"\n  export GIT_SSL_CAINFO=\"{py_q}\"\n  export AWS_CA_BUNDLE=\"{py_q}\"\nfi\n\
if [ -r \"{node_q}\" ]; then\n  export NODE_EXTRA_CA_CERTS=\"{node_q}\"\nfi"
    )
}

fn update_user_shell_profile(
    user_home: &Path,
    slug: &str,
    ca_path_for_py: &str,
    ca_path_for_node: &str,
    manifest_path: Option<&Path>,
) -> Vec<String> {
    let mut updated = Vec::new();
    let (block_start, block_end) = ca_rc_markers(slug);
    let exports = render_guarded_ca_exports(ca_path_for_py, ca_path_for_node);
    let block = format!("{block_start}\n{exports}\n{block_end}\n");

    if cfg!(target_os = "linux") {
        let env_d = user_home.join(".config/environment.d");
        if fs::create_dir_all(&env_d).is_ok() {
            chown_to_effective_user(&env_d);
            let conf_path = env_d.join(format!("99-{slug}-ca.conf"));
            let conf_content = format!(
                "SSL_CERT_FILE={ca_path_for_py}\n\
                REQUESTS_CA_BUNDLE={ca_path_for_py}\n\
                CURL_CA_BUNDLE={ca_path_for_py}\n\
                GIT_SSL_CAINFO={ca_path_for_py}\n\
                AWS_CA_BUNDLE={ca_path_for_py}\n\
                NODE_EXTRA_CA_CERTS={ca_path_for_node}\n"
            );
            let needs_write = fs::read_to_string(&conf_path)
                .map(|c| c != conf_content)
                .unwrap_or(true);
            if (!needs_write) || fs::write(&conf_path, conf_content).is_ok() {
                if needs_write {
                    chown_to_effective_user(&conf_path);
                    if let Some(mp) = manifest_path {
                        record_alteration(
                            mp,
                            slug,
                            format!("env_profile:{}", conf_path.display()),
                            AlterationKind::EnvProfile,
                            conf_path.display().to_string(),
                            false,
                            HashMap::from([("type".into(), "environment_d".into())]),
                        );
                        chown_to_effective_user(mp);
                    }
                }
                updated.push(conf_path.display().to_string());
            }
        }
        // Also push into systemd user manager environment so desktop/Electron apps launched
        // in the current session inherit CA trust without a full logout.
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            let _ = Command::new("systemctl")
                .args([
                    "--user",
                    "set-environment",
                    &format!("SSL_CERT_FILE={ca_path_for_py}"),
                    &format!("REQUESTS_CA_BUNDLE={ca_path_for_py}"),
                    &format!("CURL_CA_BUNDLE={ca_path_for_py}"),
                    &format!("GIT_SSL_CAINFO={ca_path_for_py}"),
                    &format!("AWS_CA_BUNDLE={ca_path_for_py}"),
                    &format!("NODE_EXTRA_CA_CERTS={ca_path_for_node}"),
                ])
                .output();
        }
    }

    for file_name in [".bashrc", ".zshrc", ".profile"] {
        let p = user_home.join(file_name);
        if !p.is_file() {
            continue;
        }
        let Ok(existing) = fs::read_to_string(&p) else {
            continue;
        };
        let (cleaned, _) = strip_ca_rc_blocks(&existing, slug);
        let trimmed = cleaned.trim_end();
        let new_content = if trimmed.is_empty() {
            block.clone()
        } else {
            format!("{trimmed}\n\n{block}")
        };

        if existing == new_content {
            updated.push(p.display().to_string());
            continue;
        }

        if fs::write(&p, new_content).is_ok() {
            chown_to_effective_user(&p);
            if let Some(mp) = manifest_path {
                record_alteration(
                    mp,
                    slug,
                    format!("env_profile:{}", p.display()),
                    AlterationKind::EnvProfile,
                    p.display().to_string(),
                    false,
                    HashMap::from([
                        ("type".into(), "rc_block".into()),
                        ("marker_start".into(), block_start.clone()),
                        ("marker_end".into(), block_end.clone()),
                    ]),
                );
                chown_to_effective_user(mp);
            }
            updated.push(p.display().to_string());
        }
    }

    updated
}

/// Idempotent unprivileged helper that ensures the current user's shell RC files,
/// `~/.config/environment.d/99-<slug>-ca.conf`, and `systemd --user` session environment
/// carry `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`,
/// `GIT_SSL_CAINFO`, and `AWS_CA_BUNDLE` whenever the CA is trusted on the host.
pub fn ensure_user_ca_env_profile(
    cert_path: &Path,
    slug: &str,
    manifest_path: Option<&Path>,
) -> Vec<String> {
    if !cert_path.exists() {
        return Vec::new();
    }
    let sys_ca_bundle = system_ca_bundle_path();
    let sys_installed = system_ca_installed_path(slug);
    let ca_path_for_py = if sys_installed.is_some() {
        sys_ca_bundle
            .clone()
            .or_else(|| sys_installed.clone())
            .unwrap_or_else(|| cert_path.display().to_string())
    } else {
        return Vec::new();
    };
    // Prefer the combined OS CA bundle when available so Node.js trusts both
    // the local Root CA and any host/corporate CAs (disambiguated via AKI).
    let ca_path_for_node = sys_ca_bundle
        .or(sys_installed)
        .unwrap_or_else(|| cert_path.display().to_string());
    let user_home = effective_user_home();
    update_user_shell_profile(
        &user_home,
        slug,
        &ca_path_for_py,
        &ca_path_for_node,
        manifest_path,
    )
}

fn cleanup_user_shell_profile(user_home: &Path, slug: &str) -> Vec<String> {
    let mut cleaned = Vec::new();

    let conf_name = format!("99-{slug}-ca.conf");
    let conf_path = user_home.join(".config/environment.d").join(&conf_name);
    if conf_path.is_file() && fs::remove_file(&conf_path).is_ok() {
        cleaned.push(conf_path.display().to_string());
    }

    for file_name in [".bashrc", ".zshrc", ".profile"] {
        let p = user_home.join(file_name);
        if remove_ca_rc_block(&p, slug).unwrap_or(false) {
            cleaned.push(p.display().to_string());
        }
    }

    cleaned
}

pub fn install_env_profile_ca(
    cert_path: &Path,
    slug: &str,
    manifest_path: Option<&Path>,
) -> Result<Option<String>> {
    let sys_ca_bundle = system_ca_bundle_path();
    let sys_installed = system_ca_installed_path(slug);
    let ca_path_for_node = sys_ca_bundle
        .clone()
        .or_else(|| sys_installed.clone())
        .unwrap_or_else(|| cert_path.display().to_string());
    let ca_path_for_py = sys_ca_bundle
        .or(sys_installed)
        .unwrap_or_else(|| ca_path_for_node.clone());

    let mut actions = Vec::new();

    let profile_d = Path::new("/etc/profile.d");
    if profile_d.is_dir() {
        let script_path = profile_d.join(format!("{slug}-ca.sh"));
        let exports = render_guarded_ca_exports(&ca_path_for_py, &ca_path_for_node);
        let content = format!(
            "# Root CA trust variables for Python, Node.js, and CLI tools\n{exports}\n"
        );
        if write_ca_file_with_mode(&script_path, &content, 0o644).is_ok() {

            if let Some(mp) = manifest_path {
                record_alteration(
                    mp,
                    slug,
                    format!("env_profile:{}", script_path.display()),
                    AlterationKind::EnvProfile,
                    script_path.display().to_string(),
                    true,
                    HashMap::from([("type".into(), "profile_d".into())]),
                );
                chown_to_effective_user(mp);
            }
            actions.push(format!("/etc/profile.d/{slug}-ca.sh"));
        }
    }

    let user_home = effective_user_home();
    let user_files = update_user_shell_profile(
        &user_home,
        slug,
        &ca_path_for_py,
        &ca_path_for_node,
        manifest_path,
    );
    actions.extend(user_files);

    if !actions.is_empty() {
        return Ok(Some(format!(
            "Environment profile: configured SSL_CERT_FILE, REQUESTS_CA_BUNDLE & NODE_EXTRA_CA_CERTS across {}",
            actions.join(", ")
        )));
    }

    Ok(None)
}

pub fn uninstall_env_profile_ca(slug: &str, manifest_path: Option<&Path>) -> Option<String> {
    let mut cleaned = Vec::new();
    let script_path = format!("/etc/profile.d/{slug}-ca.sh");
    if Path::new(&script_path).is_file() && fs::remove_file(&script_path).is_ok() {
        cleaned.push(script_path);
    }

    let user_home = effective_user_home();
    let user_cleaned = cleanup_user_shell_profile(&user_home, slug);
    cleaned.extend(user_cleaned);

    if let Some(mp) = manifest_path {
        clear_alteration_kind(mp, slug, &AlterationKind::EnvProfile);
        chown_to_effective_user(mp);
    }

    if !cleaned.is_empty() {
        return Some(format!("Environment profile: cleaned up {}", cleaned.join(", ")));
    }
    None
}

pub fn install_ca_everywhere(
    cert_path: &Path,
    slug: &str,
    manifest_path: Option<&Path>,
    provision_tools: bool,
) -> Result<CaTrustReport> {
    if !cert_path.exists() {
        anyhow::bail!("CA certificate does not exist at {}", cert_path.display());
    }
    let os_msg = match install_os_ca_only(cert_path, slug, manifest_path)? {
        OsCaInstallOutcome::Installed(msg) => msg,
        OsCaInstallOutcome::SkippedContainerNoStore(msg) => {
            return Ok(report_for_skipped_container_ca(msg));
        }
    };
    let env_msg = install_env_profile_ca(cert_path, slug, manifest_path)?;
    let mut browser_actions = Vec::new();
    if let Some(ref em) = env_msg {
        browser_actions.push(em.clone());
    }
    let mut warnings = Vec::new();
    let install_cmd = certutil_install_hint();

    let mut certutil = detect_certutil();
    if certutil.is_none() && provision_tools {
        match provision_certutil_package() {
            Ok(msg) => {
                browser_actions.push(msg);
                certutil = detect_certutil();
            }
            Err(e) => {
                warnings.push(format!("Automatic certutil provisioning failed: {e}"));
            }
        }
    }

    let user_home = effective_user_home();
    if let Some(ref cu) = certutil {
        match install_browser_nss_ca_in_home(cert_path, slug, &user_home, cu, manifest_path) {
            Ok((installed, mut warns)) => {
                for item in installed {
                    browser_actions.push(format!("Browser trust: {item}"));
                }
                warnings.append(&mut warns);
            }
            Err(e) => warnings.push(format!("Browser NSS import error: {e}")),
        }
    } else {
        let browsers = detect_installed_browsers(&user_home);
        let b_list = if browsers.is_empty() {
            "Chrome/Brave/Chromium/Firefox".to_string()
        } else {
            browsers.join(", ")
        };
        warnings.push(format!(
            "Missing 'certutil' — OS store updated, but cannot populate browser stores ({b_list}). Install via `{install_cmd}` (or re-run with `--provision-tools`)."
        ));
    }

    let mut lines = vec![os_msg.clone()];
    for b in &browser_actions {
        lines.push(b.clone());
    }
    if !browser_actions.is_empty() {
        lines.push("Note: Reload open tabs (or restart open browsers once if newly initialized) for NSS trust to take effect.".to_string());
    }
    if !os_msg.is_empty() || env_msg.is_some() {
        lines.push("Note: Restart background services (like dockerd) or open CLIs so they load the updated system CA bundle.".to_string());
    }
    for w in &warnings {
        lines.push(format!("Warning: {w}"));
    }

    Ok(CaTrustReport {
        os_store_action: Some(os_msg),
        browser_actions,
        warnings,
        certutil_path: certutil.map(|p| p.display().to_string()),
        certutil_install_cmd: install_cmd,
        summary: lines.join("\n"),
    })
}

pub fn uninstall_ca_everywhere(slug: &str, manifest_path: Option<&Path>) -> Result<CaTrustReport> {
    let user_home = effective_user_home();
    let certutil = detect_certutil();
    let (mut browser_actions, mut warnings) =
        uninstall_browser_nss_ca_in_home(slug, &user_home, certutil.as_deref(), manifest_path);

    if let Some(env_action) = uninstall_env_profile_ca(slug, manifest_path) {
        browser_actions.push(env_action);
    }

    let candidates = [
        (
            format!("/usr/local/share/ca-certificates/{slug}-ca.crt"),
            "update-ca-certificates",
            vec!["--fresh"],
        ),
        (
            format!("/etc/pki/ca-trust/source/anchors/{slug}-ca.crt"),
            "update-ca-trust",
            vec!["extract"],
        ),
        (
            format!("/etc/ca-certificates/trust-source/anchors/{slug}-ca.crt"),
            "trust",
            vec!["extract-compat"],
        ),
    ];
    let mut os_store_action = None;
    if cfg!(target_os = "macos") {
        let nickname = ca_nss_nickname(slug);
        let keychain = "/Library/Keychains/System.keychain";
        let out = Command::new("security")
            .args(["delete-certificate", "-c", &nickname, keychain])
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            os_store_action = Some(format!(
                "OS trust store: removed '{nickname}' from {keychain}"
            ));
        }
    } else {
        for (dst, cmd, args) in candidates {
            if Path::new(&dst).exists() {
                fs::remove_file(&dst).with_context(|| format!("remove {dst} (run with sudo)"))?;
                let _ = Command::new(cmd).args(args).status();
                os_store_action = Some(format!(
                    "OS trust store: removed {dst} and refreshed certificates"
                ));
                break;
            }
        }
    }
    if let Some(mp) = manifest_path {
        clear_alteration_kind(mp, slug, &AlterationKind::SystemCa);
        chown_to_effective_user(mp);
    }

    let mut lines = Vec::new();
    if let Some(ref os_msg) = os_store_action {
        lines.push(os_msg.clone());
    } else {
        lines.push("OS trust store: no installed system CA certificate found".to_string());
    }
    for b in &browser_actions {
        lines.push(b.clone());
    }
    for w in &warnings {
        lines.push(format!("Warning: {w}"));
    }
    if os_store_action.is_none() && browser_actions.is_empty() && warnings.is_empty() {
        warnings.clear();
    }

    Ok(CaTrustReport {
        os_store_action,
        browser_actions,
        warnings,
        certutil_path: certutil.map(|p| p.display().to_string()),
        certutil_install_cmd: certutil_install_hint(),
        summary: lines.join("\n"),
    })
}

#[allow(dead_code)]
pub fn install_system_ca(
    cert_path: &Path,
    slug: &str,
    manifest_path: Option<&Path>,
) -> Result<String> {
    Ok(install_ca_everywhere(cert_path, slug, manifest_path, false)?.summary)
}

pub fn uninstall_system_ca(slug: &str, manifest_path: Option<&Path>) -> Result<String> {
    Ok(uninstall_ca_everywhere(slug, manifest_path)?.summary)
}
