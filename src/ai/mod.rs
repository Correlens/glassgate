pub mod decisions;
pub mod llm;
pub mod semantic;
pub mod tools;
pub mod workbench;

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[derive(Default)]
pub enum LlmApiKind {
    #[default]
    OpenaiCompletions,
    AnthropicMessages,
}


impl std::fmt::Display for LlmApiKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OpenaiCompletions => write!(f, "openai-completions"),
            Self::AnthropicMessages => write!(f, "anthropic-messages"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum AuthMode {
    #[default]
    ApiKey,
    GoogleCredentials,
}


impl std::fmt::Display for AuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiKey => write!(f, "api_key"),
            Self::GoogleCredentials => write!(f, "google_credentials"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum ThinkingEffort {
    #[default]
    None,
    Minimal,
    Low,
    Medium,
    High,
    Max,
}


impl ThinkingEffort {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Max => "max",
        }
    }

    /// Approximate Anthropic extended-thinking budget tokens for each effort level.
    pub fn anthropic_budget_tokens(&self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Minimal => Some(1024),
            Self::Low => Some(2048),
            Self::Medium => Some(6144),
            Self::High => Some(12288),
            Self::Max => Some(24576),
        }
    }
}

/// Pi `models.json`-compatible model descriptor cached inside `config.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AiModelInfo {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input: Vec<String>,
    #[serde(default)]
    pub supports_thinking: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning_efforts: Vec<String>,
}

impl Default for AiModelInfo {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            context_window: None,
            max_tokens: None,
            input: vec!["text".to_string()],
            supports_thinking: false,
            reasoning_efforts: Vec::new(),
        }
    }
}

/// Versioned AI Decision engine configuration (`convient.decision` v1 seam).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DecisionConfig {
    pub enabled: bool,
    pub schema_version: u32,
    pub provider: String,
    pub model: String,
    /// Either `$ENV_VAR` / `env:ENV_VAR` or an explicit literal API key.
    pub api_key: String,
    pub endpoint: String,
    /// Required only for `cloudflare` (32-char hex Workers AI account ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<AiModelInfo>,
}

impl Default for DecisionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            schema_version: decisions::SCHEMA_VERSION,
            provider: "google".to_string(),
            model: "gemini-2.5-flash".to_string(),
            api_key: "$GEMINI_API_KEY".to_string(),
            endpoint: "https://generativelanguage.googleapis.com".to_string(),
            account_id: None,
            timeout_secs: 45,
            models: Vec::new(),
        }
    }
}

/// Unified LLM configuration (OpenAI-compatible & Anthropic-compatible, Pi `models.json` seam).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    pub enabled: bool,
    pub api: LlmApiKind,
    pub name: String,
    pub base_url: String,
    pub auth_mode: AuthMode,
    /// Either `$ENV_VAR` / `env:ENV_VAR` or an explicit literal API key.
    pub api_key: String,
    /// When true, send `Authorization: Bearer <key>` (also supported on Anthropic gateways).
    pub auth_header: bool,
    /// Path or `$ENV_VAR` pointing to Google ADC / service-account `credentials.json`.
    pub credentials_file: String,
    /// GCP project ID or `$GOOGLE_CLOUD_PROJECT` (for Vertex AI).
    pub gcp_project: String,
    /// GCP region/location or `$GOOGLE_CLOUD_LOCATION` (e.g. `us-central1`, `eu`, `global`).
    pub gcp_location: String,
    pub default_model: String,
    pub max_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    pub thinking_enabled: bool,
    pub thinking_effort: ThinkingEffort,
    pub timeout_secs: u64,
    /// Maximum agentic tool-calling steps per turn (0 = unlimited, up to safety ceiling 256).
    #[serde(default)]
    pub max_tool_steps: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<AiModelInfo>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api: LlmApiKind::OpenaiCompletions,
            name: "OpenAI Compatible".to_string(),
            base_url: "https://api.openai.com/v1".to_string(),
            auth_mode: AuthMode::ApiKey,
            api_key: "$OPENAI_API_KEY".to_string(),
            auth_header: true,
            credentials_file: "$GOOGLE_APPLICATION_CREDENTIALS".to_string(),
            gcp_project: "$GOOGLE_CLOUD_PROJECT".to_string(),
            gcp_location: "$GOOGLE_CLOUD_LOCATION".to_string(),
            default_model: String::new(),
            max_tokens: 1024,
            temperature: None,
            thinking_enabled: false,
            thinking_effort: ThinkingEffort::None,
            timeout_secs: 90,
            max_tool_steps: 0,
            extra_headers: BTreeMap::new(),
            models: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    pub decision: DecisionConfig,
    pub llm: LlmConfig,
}

/// Result of resolving a `$ENV_VAR`, `env:ENV_VAR`, or literal secret/setting.
#[derive(Debug, Clone, Serialize)]
pub struct SecretResolution {
    #[serde(skip_serializing)]
    pub value: Option<String>,
    pub is_env_ref: bool,
    pub env_var: Option<String>,
    pub is_configured: bool,
    pub resolved: bool,
    pub masked_display: String,
    pub source_label: String,
}

/// Parse `$VAR`, `${VAR}`, or `env:VAR` returning `Some(var_name)` if it's an env reference.
pub fn parse_env_ref(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("env:") {
        let name = rest.trim();
        if is_valid_env_name(name) {
            return Some(name.to_string());
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        let name = rest.trim();
        if is_valid_env_name(name) {
            return Some(name.to_string());
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix('$') {
        let name = rest.trim();
        if is_valid_env_name(name) {
            return Some(name.to_string());
        }
    }
    None
}

fn is_valid_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Resolve a string value that may be a `$ENV_VAR`, `env:VAR`, or literal.
pub fn resolve_value_or_env(raw: &str, fallback_env: Option<&str>) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        if let Some(var) = parse_env_ref(trimmed) {
            return std::env::var(&var)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
        }
        return Some(trimmed.to_string());
    }
    if let Some(env_name) = fallback_env {
        return std::env::var(env_name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
    }
    None
}

/// Parse a URL's normalized `(scheme, host, port)` origin tuple for SSRF/credential checks.
pub fn url_origin_key(raw: &str) -> Option<(String, String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let uri = trimmed.parse::<Uri>().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let host = uri
        .host()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((scheme, host, port))
}

/// Returns `true` when `raw_url` is empty (meaning use provider default) or matches
/// the canonical default provider origin `(scheme, host, port)`.
pub fn url_matches_canonical_origin(raw_url: &str, canonical_default: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return true;
    }
    url_origin_key(trimmed).is_some() && url_origin_key(trimmed) == url_origin_key(canonical_default)
}

pub fn canonical_llm_default_url(api: LlmApiKind) -> &'static str {
    match api {
        LlmApiKind::OpenaiCompletions => "https://api.openai.com/v1",
        LlmApiKind::AnthropicMessages => "https://api.anthropic.com",
    }
}

/// Ambient environment-variable fallback is only permitted when talking to the provider's
/// canonical default origin, preventing implicit credential exfiltration to custom endpoints.
pub fn llm_fallback_env(api: LlmApiKind, base_url: &str) -> Option<&'static str> {
    if !url_matches_canonical_origin(base_url, canonical_llm_default_url(api)) {
        return None;
    }
    match api {
        LlmApiKind::OpenaiCompletions => Some("OPENAI_API_KEY"),
        LlmApiKind::AnthropicMessages => Some("ANTHROPIC_API_KEY"),
    }
}

pub fn decision_fallback_env(provider_id: &str, endpoint: &str) -> Option<&'static str> {
    let env_name = decisions::provider_key_env(provider_id)?;
    let default_ep = decisions::provider_default_endpoint(provider_id)?;
    url_matches_canonical_origin(endpoint, default_ep).then_some(env_name)
}

/// Resolve an API key specification with full metadata (safe to serialize for Web UI/CLI).
pub fn resolve_secret_spec(raw: &str, fallback_env: Option<&str>) -> SecretResolution {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if let Some(fb) = fallback_env {
            let val = std::env::var(fb)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let resolved = val.is_some();
            return SecretResolution {
                masked_display: val.as_deref().map(mask_secret).unwrap_or_default(),
                value: val,
                is_env_ref: true,
                env_var: Some(fb.to_string()),
                is_configured: false,
                resolved,
                source_label: if resolved {
                    format!("${fb} (env default · resolved)")
                } else {
                    format!("${fb} (env default · not set)")
                },
            };
        }
        return SecretResolution {
            value: None,
            is_env_ref: false,
            env_var: None,
            is_configured: false,
            resolved: false,
            masked_display: String::new(),
            source_label: "not configured".to_string(),
        };
    }

    if let Some(var) = parse_env_ref(trimmed) {
        let val = std::env::var(&var)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let resolved = val.is_some();
        return SecretResolution {
            masked_display: format!("${var}"),
            value: val,
            is_env_ref: true,
            env_var: Some(var.clone()),
            is_configured: true,
            resolved,
            source_label: if resolved {
                format!("${var} (resolved)")
            } else {
                format!("${var} (missing in env)")
            },
        };
    }

    SecretResolution {
        masked_display: mask_secret(trimmed),
        value: Some(trimmed.to_string()),
        is_env_ref: false,
        env_var: None,
        is_configured: true,
        resolved: true,
        source_label: "explicit key (configured)".to_string(),
    }
}

pub fn mask_secret(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}••••{tail}")
}

pub fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(s) if !s.is_empty() => text.replace(s, "<redacted>"),
        _ => text.to_string(),
    }
}

pub fn sanitize_diagnostic(text: &str, secret: Option<&str>, max_len: usize) -> String {
    let redacted = redact_secret(text, secret);
    let collapsed: String = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() > max_len {
        format!(
            "{}...",
            &collapsed[..collapsed.floor_char_boundary(max_len)]
        )
    } else {
        collapsed
    }
}

/// Expand `~` or `$ENV_VAR` into a filesystem path.
pub fn resolve_credentials_path(raw: &str) -> Option<PathBuf> {
    let val = resolve_value_or_env(raw, Some("GOOGLE_APPLICATION_CREDENTIALS"))?;
    if let Some(rest) = val.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home).join(rest));
        }
    Some(PathBuf::from(val))
}

/// Inspect Google credentials JSON without leaking private keys or refresh tokens.
#[derive(Debug, Clone, Serialize)]
pub struct GoogleCredentialsInfo {
    pub path: String,
    pub exists: bool,
    pub cred_type: Option<String>,
    pub project_id: Option<String>,
    pub account: Option<String>,
    pub error: Option<String>,
}

pub fn inspect_google_credentials(raw_spec: &str) -> GoogleCredentialsInfo {
    let Some(path) = resolve_credentials_path(raw_spec) else {
        return GoogleCredentialsInfo {
            path: String::new(),
            exists: false,
            cred_type: None,
            project_id: None,
            account: None,
            error: Some(
                "No Google credentials path configured and GOOGLE_APPLICATION_CREDENTIALS is unset"
                    .into(),
            ),
        };
    };
    let path_str = path.display().to_string();
    if !path.is_file() {
        return GoogleCredentialsInfo {
            path: path_str,
            exists: false,
            cred_type: None,
            project_id: None,
            account: None,
            error: Some(format!("Credentials file not found: {}", path.display())),
        };
    }
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            return GoogleCredentialsInfo {
                path: path_str,
                exists: true,
                cred_type: None,
                project_id: None,
                account: None,
                error: Some(format!("Cannot read credentials file: {e}")),
            };
        }
    };
    let parsed: Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(e) => {
            return GoogleCredentialsInfo {
                path: path_str,
                exists: true,
                cred_type: None,
                project_id: None,
                account: None,
                error: Some(format!("Invalid credentials JSON: {e}")),
            };
        }
    };
    let cred_type = parsed
        .get("type")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let project_id = parsed
        .get("project_id")
        .or_else(|| parsed.get("quota_project_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let account = parsed
        .get("client_email")
        .or_else(|| parsed.get("account"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let err = match cred_type.as_deref() {
        Some("authorized_user") | Some("service_account") => None,
        Some(other) => Some(format!(
            "Unsupported Google credentials type '{other}' (expected authorized_user or service_account)"
        )),
        None => Some("Missing 'type' field in credentials JSON".to_string()),
    };
    GoogleCredentialsInfo {
        path: path_str,
        exists: true,
        cred_type,
        project_id,
        account,
        error: err,
    }
}

#[derive(Debug, Clone)]
struct CachedGoogleToken {
    access_token: String,
    quota_project: Option<String>,
    expires_at: Instant,
}

fn google_token_cache() -> &'static Mutex<HashMap<String, CachedGoogleToken>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedGoogleToken>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone)]
pub struct GoogleAccessToken {
    pub access_token: String,
    pub quota_project: Option<String>,
}

/// Exchange Google `credentials.json` (`authorized_user` or `service_account`) for a short-lived
/// OAuth2 Bearer access token, with in-memory expiry caching.
pub async fn get_google_access_token(
    creds_path: &Path,
    timeout: Duration,
) -> Result<GoogleAccessToken> {
    let cache_key = creds_path.display().to_string();
    {
        let guard = google_token_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&cache_key)
            && Instant::now() < entry.expires_at {
                return Ok(GoogleAccessToken {
                    access_token: entry.access_token.clone(),
                    quota_project: entry.quota_project.clone(),
                });
            }
    }

    let raw = fs::read_to_string(creds_path)
        .with_context(|| format!("read Google credentials {}", creds_path.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parse Google credentials JSON {}", creds_path.display()))?;

    let cred_type = doc
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("Google credentials JSON missing 'type' field"))?;

    let (token_url, form_body, quota_project) = match cred_type {
        "authorized_user" => {
            let client_id = doc
                .get("client_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("authorized_user credentials missing 'client_id'"))?;
            let client_secret = doc
                .get("client_secret")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("authorized_user credentials missing 'client_secret'"))?;
            let refresh_token = doc
                .get("refresh_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("authorized_user credentials missing 'refresh_token'"))?;
            let quota = doc
                .get("quota_project_id")
                .or_else(|| doc.get("project_id"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let body = format!(
                "grant_type=refresh_token&client_id={}&client_secret={}&refresh_token={}",
                url_encode(client_id),
                url_encode(client_secret),
                url_encode(refresh_token)
            );
            (
                "https://oauth2.googleapis.com/token".to_string(),
                body,
                quota,
            )
        }
        "service_account" => {
            let client_email = doc
                .get("client_email")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("service_account credentials missing 'client_email'"))?;
            let private_key_pem = doc
                .get("private_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("service_account credentials missing 'private_key'"))?;
            let token_uri = doc
                .get("token_uri")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("https://oauth2.googleapis.com/token")
                .to_string();
            let quota = doc
                .get("project_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let jwt = build_service_account_jwt(client_email, private_key_pem, &token_uri)?;
            let body = format!(
                "grant_type={}&assertion={}",
                url_encode("urn:ietf:params:oauth:grant-type:jwt-bearer"),
                url_encode(&jwt)
            );
            (token_uri, body, quota)
        }
        other => {
            anyhow::bail!(
                "unsupported Google credentials type '{other}' (expected authorized_user or service_account)"
            );
        }
    };

    let headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let resp = http_request(
        Method::POST,
        &token_url,
        &headers,
        Some(form_body.into_bytes()),
        timeout,
    )
    .await
    .context("Google OAuth2 token exchange request failed")?;

    if !(200..300).contains(&resp.status) {
        anyhow::bail!(
            "Google OAuth2 token exchange failed (HTTP {}): {}",
            resp.status,
            sanitize_diagnostic(&resp.body_text(), None, 400)
        );
    }
    let parsed: Value =
        serde_json::from_slice(&resp.body).context("parse Google OAuth2 token response JSON")?;
    let access_token = parsed
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Google OAuth2 response missing 'access_token'"))?
        .to_string();
    let expires_in = parsed
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600);
    let ttl = Duration::from_secs(expires_in.saturating_sub(120).max(30));

    let mut guard = google_token_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.insert(
        cache_key,
        CachedGoogleToken {
            access_token: access_token.clone(),
            quota_project: quota_project.clone(),
            expires_at: Instant::now() + ttl,
        },
    );

    Ok(GoogleAccessToken {
        access_token,
        quota_project,
    })
}

fn build_service_account_jwt(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
) -> Result<String> {
    let der = decode_pem_private_key(private_key_pem)?;
    let key_pair = RsaKeyPair::from_pkcs8(&der)
        .map_err(|_| anyhow!("failed to parse PKCS#8 RSA private_key from service account JSON"))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let header = json!({ "alg": "RS256", "typ": "JWT" });
    let claims = json!({
        "iss": client_email,
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600,
    });
    let signing_input = format!(
        "{}.{}",
        B64_URL.encode(serde_json::to_vec(&header)?),
        B64_URL.encode(serde_json::to_vec(&claims)?)
    );
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| anyhow!("RSA-SHA256 JWT signing failed"))?;
    Ok(format!("{signing_input}.{}", B64_URL.encode(&sig)))
}

fn decode_pem_private_key(pem: &str) -> Result<Vec<u8>> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN") && t.contains("PRIVATE KEY") {
            in_block = true;
            continue;
        }
        if t.starts_with("-----END") {
            break;
        }
        if in_block {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        anyhow::bail!("no PEM private key block found");
    }
    B64_STD
        .decode(b64.as_bytes())
        .context("base64-decode PEM private key")
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Raw HTTP response returned by our redirect-refusing transport.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub latency_ms: u64,
}

impl RawHttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == needle)
            .map(|(_, v)| v.as_str())
    }
}

fn ai_tls_connector() -> TlsConnector {
    let settings = crate::proxy::upstream::global_transport_settings();
    crate::proxy::upstream::build_upstream_tls_connector(
        vec![b"http/1.1".to_vec()],
        settings.insecure,
        settings.ca_file.as_deref().map(Path::new),
        None,
    )
}

static AI_SOCKET_MARK: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0x1337);

pub fn set_ai_socket_mark(mark: u32) {
    AI_SOCKET_MARK.store(mark, std::sync::atomic::Ordering::Relaxed);
}

pub fn current_ai_socket_mark() -> u32 {
    AI_SOCKET_MARK.load(std::sync::atomic::Ordering::Relaxed)
}

async fn connect_ai_socket_marked(host: &str, port: u16) -> Result<TcpStream> {
    let settings = crate::proxy::upstream::global_transport_settings();
    let cur_mark = current_ai_socket_mark();
    if let Some(proxy) = crate::proxy::upstream::resolve_upstream_proxy(host, port, &settings) {
        return crate::proxy::upstream::connect_via_http_proxy(&proxy, host, port, cur_mark).await;
    }
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("DNS lookup failed for {host}:{port}"))?;
    let mut last_err: Option<anyhow::Error> = None;
    for addr in addrs {
        if let Some(reason) = crate::proxy::check_resolved_addr_forbidden_with_ports(
            host,
            addr,
            &settings.self_proxy_ports,
        ) {
            last_err = Some(anyhow!(reason));
            continue;
        }
        let socket = match if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()
        } else {
            tokio::net::TcpSocket::new_v6()
        } {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e.into());
                continue;
            }
        };
        #[cfg(target_os = "linux")]
        {
            if cur_mark > 0 {
                use std::os::fd::AsRawFd;
                static AI_SO_MARK_WARNED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                let fd = socket.as_raw_fd();
                let mark = cur_mark as libc::c_int;
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_MARK,
                        &mark as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if rc != 0 && !AI_SO_MARK_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    let err = std::io::Error::last_os_error();
                    tracing::warn!(
                        "setsockopt(SO_MARK=0x{cur_mark:x}) failed on AI client socket ({err}); CAP_NET_ADMIN is required for transparent loop exemption"
                    );
                }
            }
        }
        match socket.connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e.into()),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no addresses resolved for {host}:{port}")))
}

/// Redirect-refusing async HTTP/1.1 + HTTPS JSON/form transport.
/// Never follows 3xx redirects so API keys & Bearer tokens cannot leak across origins.
pub async fn http_request(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<RawHttpResponse> {
    let started = Instant::now();
    let uri: Uri = url
        .parse()
        .with_context(|| format!("invalid URL '{url}'"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("URL missing scheme: '{url}'"))?
        .to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        anyhow::bail!("unsupported URL scheme '{scheme}' (must be https or http)");
    }
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("URL missing host: '{url}'"))?
        .to_string();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let payload = body.unwrap_or_default();
    let mut req_builder = Request::builder()
        .method(method)
        .uri(&path_and_query)
        .header("Host", &host_header)
        .header(
            "User-Agent",
            concat!(env!("BRAND_SLUG"), "/", env!("APP_VERSION")),
        )
        .header("Accept", "application/json")
        .header("Connection", "close");
    if !payload.is_empty() {
        req_builder = req_builder.header("Content-Length", payload.len().to_string());
    }
    let mut header_map = HeaderMap::new();
    for (k, v) in headers {
        let hk = HeaderName::from_bytes(k.as_bytes())
            .with_context(|| format!("invalid header name '{k}'"))?;
        let hv =
            HeaderValue::from_str(v).with_context(|| format!("invalid header value for '{k}'"))?;
        header_map.insert(hk, hv);
    }
    let mut req = req_builder
        .body(Full::new(Bytes::from(payload)))
        .context("build HTTP request")?;
    for (k, v) in header_map {
        if let Some(name) = k {
            req.headers_mut().insert(name, v);
        }
    }

    let fut = async move {
        let tcp = connect_ai_socket_marked(host.as_str(), port)
            .await
            .with_context(|| format!("TCP connect to {host}:{port} failed"))?;

        let resp = if scheme == "https" {
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("invalid TLS server name '{host}'"))?;
            let tls = ai_tls_connector()
                .connect(server_name, tcp)
                .await
                .with_context(|| format!("TLS handshake with {host}:{port} failed"))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .context("HTTP/1.1 handshake over TLS failed")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .context("send HTTPS request failed")?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .context("HTTP/1.1 handshake failed")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .context("send HTTP request failed")?
        };

        let status = resp.status().as_u16();
        let mut resp_headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(val) = v.to_str() {
                resp_headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
            }
        }
        if (300..400).contains(&status) {
            let loc = resp_headers
                .get("location")
                .cloned()
                .unwrap_or_else(|| "<no location>".into());
            anyhow::bail!(
                "HTTP redirect {status} to '{loc}' refused (auth headers never follow redirects)"
            );
        }

        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        while let Some(frame) = body_stream.frame().await {
            let frame = frame.context("read HTTP response frame")?;
            if let Some(chunk) = frame.data_ref() {
                if collected.len() + chunk.len() > MAX_HTTP_BODY_BYTES {
                    let remain = MAX_HTTP_BODY_BYTES.saturating_sub(collected.len());
                    collected.extend_from_slice(&chunk[..remain]);
                    break;
                }
                collected.extend_from_slice(chunk);
            }
        }
        Ok::<RawHttpResponse, anyhow::Error>(RawHttpResponse {
            status,
            headers: resp_headers,
            body: collected,
            latency_ms: started.elapsed().as_millis() as u64,
        })
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("request to '{url}' timed out after {}s", timeout.as_secs()))?
}

/// Returns true for transient upstream HTTP status codes that are safe to retry.
pub(crate) fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504 | 529)
}

/// Returns true when an HTTP 429 response represents a hard quota, daily-limit, or billing
/// exhaustion error that cannot succeed on immediate retry.
pub(crate) fn is_non_retryable_quota_error(status: u16, body: &str) -> bool {
    if status != 429 {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    [
        "insufficient_quota",
        "quota_exceeded",
        "free_daily_limit_exceeded",
        "daily_limit_exceeded",
        "billing_hard_limit_reached",
        "credit_balance_too_low",
        "exceeded your current quota",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn compute_backoff_delay_ms(attempt: usize, initial_ms: u64, max_ms: u64) -> u64 {
    if initial_ms == 0 || max_ms == 0 {
        return 0;
    }
    let exp = initial_ms
        .saturating_mul(1u64 << attempt.min(6))
        .min(max_ms);
    let jitter = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64)
        % 250;
    exp.saturating_add(jitter).min(max_ms)
}

/// Computes the retry delay in milliseconds from `Retry-After-Ms` / numeric `Retry-After`
/// headers (clamped to `max_ms`, respecting explicit `0` without a high floor), or falls back
/// to bounded exponential backoff with small monotonic jitter.
pub(crate) fn compute_retry_delay_ms(
    resp: &RawHttpResponse,
    attempt: usize,
    initial_ms: u64,
    max_ms: u64,
) -> u64 {
    if let Some(ms) = resp
        .header("retry-after-ms")
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        return ms.min(max_ms);
    }
    if let Some(secs) = resp
        .header("retry-after")
        .and_then(|v| v.trim().parse::<f64>().ok())
        && secs.is_finite()
        && secs >= 0.0
    {
        return ((secs * 1000.0) as u64).min(max_ms);
    }
    compute_backoff_delay_ms(attempt, initial_ms, max_ms)
}

/// Returns true only for transient socket/IO transport errors (reset, broken pipe,
/// unexpected EOF, connection aborted, timed out). Never retries SSRF/forbidden address,
/// redirect refusal, invalid URL/headers, TLS/certificate errors, or DNS failures.
pub(crate) fn is_retryable_transport_error(err: &anyhow::Error) -> bool {
    let mut full_chain = String::new();
    for cause in err.chain() {
        if !full_chain.is_empty() {
            full_chain.push_str(" | ");
        }
        full_chain.push_str(&cause.to_string());
    }
    let lower = full_chain.to_ascii_lowercase();

    // Explicitly exclude non-retryable security, configuration, DNS, and TLS failures.
    for non_retryable in [
        "invalid url",
        "url missing",
        "unsupported url scheme",
        "invalid header",
        "http redirect",
        "refused (auth headers",
        "refused upstream connection",
        "forbidden",
        "ssrf",
        "dns lookup failed",
        "no addresses resolved",
        "tls handshake",
        "invalid tls server name",
        "certificate",
    ] {
        if lower.contains(non_retryable) {
            return false;
        }
    }

    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::TimedOut
            )
        {
            return true;
        }
        if let Some(hyper_err) = cause.downcast_ref::<hyper::Error>()
            && (hyper_err.is_incomplete_message()
                || hyper_err.is_closed()
                || hyper_err.is_body_write_aborted()
                || hyper_err.is_canceled())
        {
            return true;
        }
    }

    lower.contains("timed out")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("connection aborted")
}

/// Executes an HTTP/HTTPS request with bounded retries on transient HTTP statuses
/// (408/429/500/502/503/504/529) and transient transport IO failures.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn http_request_with_retry(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    attempt_timeout: Duration,
    max_retries: usize,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    total_budget: Duration,
    secret_to_redact: Option<&str>,
) -> Result<RawHttpResponse> {
    let started = Instant::now();
    let mut attempt = 0usize;
    let redacted_url = redact_secret(url, secret_to_redact);

    loop {
        match http_request(
            method.clone(),
            url,
            headers,
            body.clone(),
            attempt_timeout,
        )
        .await
        {
            Ok(resp) => {
                let body_for_check = if resp.status == 429 {
                    resp.body_text()
                } else {
                    String::new()
                };
                if is_retryable_http_status(resp.status)
                    && !is_non_retryable_quota_error(resp.status, &body_for_check)
                    && attempt < max_retries
                {
                    let delay_ms = compute_retry_delay_ms(
                        &resp,
                        attempt,
                        initial_backoff_ms,
                        max_backoff_ms,
                    );
                    if started.elapsed() + Duration::from_millis(delay_ms) <= total_budget {
                        let snippet =
                            sanitize_diagnostic(&resp.body_text(), secret_to_redact, 200);
                        tracing::warn!(
                            url = %redacted_url,
                            status = resp.status,
                            attempt = attempt + 1,
                            max_attempts = max_retries + 1,
                            delay_ms,
                            body = %snippet,
                            "transient AI HTTP status; retrying request"
                        );
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        attempt += 1;
                        continue;
                    }
                }
                return Ok(resp);
            }
            Err(err) => {
                if is_retryable_transport_error(&err) && attempt < max_retries {
                    let delay_ms =
                        compute_backoff_delay_ms(attempt, initial_backoff_ms, max_backoff_ms);
                    if started.elapsed() + Duration::from_millis(delay_ms) <= total_budget {
                        let err_msg =
                            sanitize_diagnostic(&format!("{err:#}"), secret_to_redact, 200);
                        tracing::warn!(
                            url = %redacted_url,
                            attempt = attempt + 1,
                            max_attempts = max_retries + 1,
                            delay_ms,
                            error = %err_msg,
                            "transient AI transport error; retrying request"
                        );
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        attempt += 1;
                        continue;
                    }
                }
                return Err(err);
            }
        }
    }
}

/// Redacted view of `AiConfig` returned to the Web UI and `ggate ai status`.
#[derive(Debug, Clone, Serialize)]
pub struct AiConfigView {
    pub decision: DecisionConfigView,
    pub llm: LlmConfigView,
    pub decision_providers: Vec<decisions::DecisionProviderMeta>,
    pub llm_presets: Vec<llm::LlmPresetMeta>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecisionConfigView {
    pub enabled: bool,
    pub schema_version: u32,
    pub provider: String,
    pub model: String,
    pub calibrated: bool,
    pub endpoint: String,
    pub account_id: Option<String>,
    pub timeout_secs: u64,
    pub api_key_display: String,
    pub api_key_resolution: SecretResolution,
    pub models: Vec<AiModelInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LlmConfigView {
    pub enabled: bool,
    pub api: LlmApiKind,
    pub name: String,
    pub base_url: String,
    pub auth_mode: AuthMode,
    pub auth_header: bool,
    pub api_key_display: String,
    pub api_key_resolution: SecretResolution,
    pub credentials_file: String,
    pub credentials_info: GoogleCredentialsInfo,
    pub gcp_project: String,
    pub gcp_project_resolved: Option<String>,
    pub gcp_location: String,
    pub gcp_location_resolved: Option<String>,
    pub default_model: String,
    pub max_tokens: u32,
    pub temperature: Option<f32>,
    pub thinking_enabled: bool,
    pub thinking_effort: ThinkingEffort,
    pub timeout_secs: u64,
    pub max_tool_steps: u32,
    pub extra_headers: BTreeMap<String, String>,
    pub models: Vec<AiModelInfo>,
}

pub fn build_ai_config_view(ai: &AiConfig) -> AiConfigView {
    let dec = &ai.decision;
    let dec_fallback_env = decision_fallback_env(&dec.provider, &dec.endpoint);
    let dec_res = resolve_secret_spec(&dec.api_key, dec_fallback_env);
    let dec_key_display = if dec_res.is_env_ref && !dec.api_key.trim().is_empty() {
        dec.api_key.trim().to_string()
    } else if dec_res.is_configured {
        dec_res.masked_display.clone()
    } else {
        String::new()
    };

    let l = &ai.llm;
    let llm_fallback_env = llm_fallback_env(l.api, &l.base_url);
    let llm_res = resolve_secret_spec(&l.api_key, llm_fallback_env);
    let llm_key_display = if llm_res.is_env_ref && !l.api_key.trim().is_empty() {
        l.api_key.trim().to_string()
    } else if llm_res.is_configured {
        llm_res.masked_display.clone()
    } else {
        String::new()
    };
    let creds_info = inspect_google_credentials(&l.credentials_file);
    let gcp_project_resolved = resolve_value_or_env(&l.gcp_project, Some("GOOGLE_CLOUD_PROJECT"))
        .or_else(|| creds_info.project_id.clone());
    let gcp_location_resolved =
        resolve_value_or_env(&l.gcp_location, Some("GOOGLE_CLOUD_LOCATION"));

    AiConfigView {
        decision: DecisionConfigView {
            enabled: dec.enabled,
            schema_version: dec.schema_version,
            provider: dec.provider.clone(),
            model: dec.model.clone(),
            calibrated: decisions::is_calibrated(&dec.provider, &dec.model),
            endpoint: dec.endpoint.clone(),
            account_id: dec.account_id.clone(),
            timeout_secs: dec.timeout_secs,
            api_key_display: dec_key_display,
            api_key_resolution: dec_res,
            models: dec.models.clone(),
        },
        llm: LlmConfigView {
            enabled: l.enabled,
            api: l.api,
            name: l.name.clone(),
            base_url: l.base_url.clone(),
            auth_mode: l.auth_mode,
            auth_header: l.auth_header,
            api_key_display: llm_key_display,
            api_key_resolution: llm_res,
            credentials_file: l.credentials_file.clone(),
            credentials_info: creds_info,
            gcp_project: l.gcp_project.clone(),
            gcp_project_resolved,
            gcp_location: l.gcp_location.clone(),
            gcp_location_resolved,
            default_model: l.default_model.clone(),
            max_tokens: l.max_tokens,
            temperature: l.temperature,
            thinking_enabled: l.thinking_enabled,
            thinking_effort: l.thinking_effort,
            timeout_secs: l.timeout_secs,
            max_tool_steps: l.max_tool_steps,
            extra_headers: l.extra_headers.clone(),
            models: l.models.clone(),
        },
        decision_providers: decisions::provider_catalog(),
        llm_presets: llm::preset_catalog(),
    }
}
