use crate::ai::{
    AiModelInfo, AuthMode, LlmApiKind, LlmConfig, ThinkingEffort, get_google_access_token,
    http_request, http_request_with_retry, redact_secret, resolve_credentials_path,
    resolve_secret_spec, resolve_value_or_env, sanitize_diagnostic,
};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

const ANTHROPIC_API_VERSION: &str = "2023-06-01";
const VERTEX_ANTHROPIC_VERSION: &str = "vertex-2023-10-16";
const LLM_MAX_RETRIES: usize = 3;
const LLM_BACKOFF_INITIAL_MS: u64 = 800;
const LLM_BACKOFF_MAX_MS: u64 = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmToolDef {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmToolCall {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmMessage {
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<LlmToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl LlmMessage {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: content.into(),
            ..Default::default()
        }
    }

    pub fn assistant_tool_calls(content: impl Into<String>, tool_calls: Vec<LlmToolCall>) -> Self {
        Self {
            role: "assistant".into(),
            content: content.into(),
            tool_calls,
            ..Default::default()
        }
    }

    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: "tool".into(),
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            name: Some(name.into()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmRequest {
    pub model: String,
    pub messages: Vec<LlmMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub thinking_enabled: bool,
    #[serde(default)]
    pub thinking_effort: ThinkingEffort,
    #[serde(default)]
    pub json_mode: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<LlmToolDef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LlmResponse {
    pub id: String,
    pub api: LlmApiKind,
    pub model: String,
    pub text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<LlmToolCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Value>,
    pub latency_ms: u64,
    pub http_status: u16,
    pub request_url: String,
    pub raw_response: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct LlmError {
    pub api: LlmApiKind,
    pub http_status: Option<u16>,
    pub message: String,
    pub raw_body: String,
    pub request_url: Option<String>,
    pub config_error: bool,
}

impl std::fmt::Display for LlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(code) = self.http_status {
            write!(f, "[llm/{}] HTTP {}: {}", self.api, code, self.message)
        } else {
            write!(f, "[llm/{}] {}", self.api, self.message)
        }
    }
}

impl std::error::Error for LlmError {}

#[derive(Debug, Clone, Serialize)]
pub struct LlmModelListResult {
    pub ok: bool,
    pub api: LlmApiKind,
    pub request_url: String,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub models: Vec<AiModelInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_response: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LlmProbeResult {
    pub ok: bool,
    pub mode: String,
    pub api: LlmApiKind,
    pub auth_mode: AuthMode,
    pub model: String,
    pub latency_ms: u64,
    pub http_status: Option<u16>,
    pub request_url: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_response: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LlmPresetMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub api: LlmApiKind,
    pub base_url: &'static str,
    pub auth_mode: AuthMode,
    pub auth_header: bool,
    pub api_key: &'static str,
    pub default_model: &'static str,
}

pub fn preset_catalog() -> Vec<LlmPresetMeta> {
    vec![
        LlmPresetMeta {
            id: "openai",
            name: "OpenAI",
            api: LlmApiKind::OpenaiCompletions,
            base_url: "https://api.openai.com/v1",
            auth_mode: AuthMode::ApiKey,
            auth_header: true,
            api_key: "$OPENAI_API_KEY",
            default_model: "gpt-4.1-mini",
        },
        LlmPresetMeta {
            id: "anthropic",
            name: "Anthropic",
            api: LlmApiKind::AnthropicMessages,
            base_url: "https://api.anthropic.com",
            auth_mode: AuthMode::ApiKey,
            auth_header: false,
            api_key: "$ANTHROPIC_API_KEY",
            default_model: "claude-sonnet-4-5",
        },
        LlmPresetMeta {
            id: "mistral",
            name: "Mistral AI",
            api: LlmApiKind::OpenaiCompletions,
            base_url: "https://api.mistral.ai/v1",
            auth_mode: AuthMode::ApiKey,
            auth_header: true,
            api_key: "$MISTRAL_API_KEY",
            default_model: "mistral-small-latest",
        },
        LlmPresetMeta {
            id: "tokenharbor",
            name: "TokenHarbor (OpenAI)",
            api: LlmApiKind::OpenaiCompletions,
            base_url: "https://tokenharbor.ai/v1",
            auth_mode: AuthMode::ApiKey,
            auth_header: true,
            api_key: "$TOKENHARBOR_API_KEY",
            default_model: "",
        },
        LlmPresetMeta {
            id: "experientiallabs-openai",
            name: "Experiential Labs (OpenAI)",
            api: LlmApiKind::OpenaiCompletions,
            base_url: "https://api.experientiallabs.ai/v1",
            auth_mode: AuthMode::ApiKey,
            auth_header: true,
            api_key: "$EXPERIENTIAL_API_KEY",
            default_model: "",
        },
        LlmPresetMeta {
            id: "experientiallabs-anthropic",
            name: "Experiential Labs (Anthropic)",
            api: LlmApiKind::AnthropicMessages,
            base_url: "https://api.experientiallabs.ai",
            auth_mode: AuthMode::ApiKey,
            auth_header: false,
            api_key: "$EXPERIENTIAL_API_KEY",
            default_model: "claude-fable-5.2:free",
        },
        LlmPresetMeta {
            id: "vertex-openai",
            name: "Google Vertex AI (OpenAI API)",
            api: LlmApiKind::OpenaiCompletions,
            base_url: "https://aiplatform.googleapis.com",
            auth_mode: AuthMode::GoogleCredentials,
            auth_header: true,
            api_key: "",
            default_model: "google/gemini-3.8-flash",
        },
        LlmPresetMeta {
            id: "vertex-anthropic",
            name: "Google Vertex AI (Anthropic API)",
            api: LlmApiKind::AnthropicMessages,
            base_url: "https://aiplatform.googleapis.com",
            auth_mode: AuthMode::GoogleCredentials,
            auth_header: true,
            api_key: "",
            default_model: "claude-sonnet-4-5@20250929",
        },
    ]
}

/// Unified trait implemented by both OpenAI-compatible and Anthropic-compatible LLM clients.
pub trait LlmProvider: Send + Sync {
    fn api_kind(&self) -> LlmApiKind;

    fn list_models<'a>(
        &'a self,
        cfg: &'a LlmConfig,
    ) -> Pin<Box<dyn Future<Output = LlmModelListResult> + Send + 'a>>;

    fn complete<'a>(
        &'a self,
        cfg: &'a LlmConfig,
        req: &'a LlmRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, LlmError>> + Send + 'a>>;
}

pub fn create_llm_provider(api: LlmApiKind) -> Box<dyn LlmProvider> {
    match api {
        LlmApiKind::OpenaiCompletions => Box::new(OpenAiCompatibleProvider),
        LlmApiKind::AnthropicMessages => Box::new(AnthropicCompatibleProvider),
    }
}

struct ResolvedAuth {
    headers: Vec<(String, String)>,
    secret_to_redact: String,
    gcp_project: Option<String>,
    gcp_location: Option<String>,
}

async fn resolve_llm_auth(
    cfg: &LlmConfig,
    api: LlmApiKind,
    timeout: Duration,
) -> Result<ResolvedAuth, LlmError> {
    let cfg_err = |msg: String| LlmError {
        api,
        http_status: None,
        message: msg,
        raw_body: String::new(),
        request_url: None,
        config_error: true,
    };
    let mut headers = Vec::new();
    headers.push(("Content-Type".into(), "application/json".into()));
    for (k, v) in &cfg.extra_headers {
        let k = k.trim();
        if !k.is_empty() {
            let resolved_v = resolve_value_or_env(v, None).unwrap_or_else(|| v.clone());
            headers.push((k.to_string(), resolved_v));
        }
    }

    match cfg.auth_mode {
        AuthMode::ApiKey => {
            let fb = crate::ai::llm_fallback_env(api, &cfg.base_url);
            let res = resolve_secret_spec(&cfg.api_key, fb);
            let key = res.value.ok_or_else(|| {
                cfg_err(format!(
                    "no API key resolved for LLM ({}); export {} or set ai.llm.api_key",
                    res.source_label,
                    res.env_var.as_deref().unwrap_or(fb.unwrap_or("API_KEY"))
                ))
            })?;
            match api {
                LlmApiKind::OpenaiCompletions => {
                    headers.push(("Authorization".into(), format!("Bearer {key}")));
                }
                LlmApiKind::AnthropicMessages => {
                    headers.push(("anthropic-version".into(), ANTHROPIC_API_VERSION.into()));
                    if cfg.auth_header {
                        headers.push(("Authorization".into(), format!("Bearer {key}")));
                    } else {
                        headers.push(("x-api-key".into(), key.clone()));
                    }
                }
            }
            Ok(ResolvedAuth {
                headers,
                secret_to_redact: key,
                gcp_project: None,
                gcp_location: None,
            })
        }
        AuthMode::GoogleCredentials => {
            let creds_path = resolve_credentials_path(&cfg.credentials_file).ok_or_else(|| {
                cfg_err(
                    "no Google credentials file configured (set ai.llm.credentials_file or export GOOGLE_APPLICATION_CREDENTIALS)"
                        .into(),
                )
            })?;
            if !creds_path.is_file() {
                return Err(cfg_err(format!(
                    "Google credentials file not found: {}",
                    creds_path.display()
                )));
            }
            let tok = get_google_access_token(&creds_path, timeout)
                .await
                .map_err(|e| LlmError {
                    api,
                    http_status: None,
                    message: format!("Google credentials OAuth2 failed: {e:#}"),
                    raw_body: String::new(),
                    request_url: Some("https://oauth2.googleapis.com/token".into()),
                    config_error: false,
                })?;
            let gcp_project = resolve_value_or_env(&cfg.gcp_project, Some("GOOGLE_CLOUD_PROJECT"))
                .or(tok.quota_project.clone());
            let gcp_location =
                resolve_value_or_env(&cfg.gcp_location, Some("GOOGLE_CLOUD_LOCATION"))
                    .or_else(|| Some("us-central1".to_string()));
            headers.push((
                "Authorization".into(),
                format!("Bearer {}", tok.access_token),
            ));
            if let Some(ref proj) = gcp_project
                && !proj.is_empty() {
                    headers.push(("x-goog-user-project".into(), proj.clone()));
                }
            Ok(ResolvedAuth {
                headers,
                secret_to_redact: tok.access_token,
                gcp_project,
                gcp_location,
            })
        }
    }
}

fn is_vertex_endpoint(cfg: &LlmConfig) -> bool {
    cfg.auth_mode == AuthMode::GoogleCredentials
        && (cfg.base_url.trim().is_empty()
            || cfg
                .base_url
                .to_ascii_lowercase()
                .contains("aiplatform.googleapis.com"))
}

fn vertex_origin(location: &str) -> String {
    let loc = location.trim();
    if loc.is_empty() || loc.eq_ignore_ascii_case("global") {
        "https://aiplatform.googleapis.com".to_string()
    } else {
        format!("https://{loc}-aiplatform.googleapis.com")
    }
}

fn infer_thinking_support(id: &str, item: &Value) -> bool {
    if item
        .get("reasoning")
        .or_else(|| item.get("supports_reasoning"))
        .or_else(|| item.get("supports_thinking"))
        .or_else(|| item.get("thinking"))
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        return true;
    }
    let lower = id.to_ascii_lowercase();
    lower.contains("o1")
        || lower.contains("o3")
        || lower.contains("o4")
        || lower.contains("r1")
        || lower.contains("reason")
        || lower.contains("thinking")
        || lower.contains("claude-3-7")
        || lower.contains("claude-3.7")
        || lower.contains("claude-sonnet-4")
        || lower.contains("claude-opus-4")
        || lower.contains("claude-opus-5")
        || lower.contains("claude-sonnet-5")
        || lower.contains("claude-fable")
        || lower.contains("gemini-2.5")
        || lower.contains("gemini-3")
        || lower.contains("gpt-5")
        || lower.contains("gpt-6")
}

fn parse_model_entry(item: &Value) -> Option<AiModelInfo> {
    let id = item.get("id").and_then(|v| v.as_str())?.trim();
    if id.is_empty() {
        return None;
    }
    let name = item
        .get("display_name")
        .or_else(|| item.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or(id)
        .to_string();
    let context_window = item
        .get("context_window")
        .or_else(|| item.get("context_length"))
        .or_else(|| item.get("input_token_limit"))
        .or_else(|| item.get("max_context_length"))
        .and_then(|v| v.as_u64());
    let max_tokens = item
        .get("max_tokens")
        .or_else(|| item.get("max_completion_tokens"))
        .or_else(|| item.get("max_output_tokens"))
        .or_else(|| item.get("output_token_limit"))
        .and_then(|v| v.as_u64());
    let supports_thinking = infer_thinking_support(id, item);
    let reasoning_efforts = if supports_thinking {
        vec![
            "minimal".into(),
            "low".into(),
            "medium".into(),
            "high".into(),
        ]
    } else {
        Vec::new()
    };
    Some(AiModelInfo {
        id: id.to_string(),
        name,
        context_window,
        max_tokens,
        input: vec!["text".into()],
        supports_thinking,
        reasoning_efforts,
    })
}

// --- 1. OpenAI-Compatible Provider (`openai-completions`) ---

pub struct OpenAiCompatibleProvider;

impl OpenAiCompatibleProvider {
    fn chat_url(cfg: &LlmConfig, auth: &ResolvedAuth) -> Result<String, LlmError> {
        let base = cfg.base_url.trim().trim_end_matches('/');
        if is_vertex_endpoint(cfg) && !base.contains("/projects/") {
            let project = auth.gcp_project.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| LlmError {
                api: LlmApiKind::OpenaiCompletions,
                http_status: None,
                message: "Vertex AI requires gcp_project (set ai.llm.gcp_project or GOOGLE_CLOUD_PROJECT)".into(),
                raw_body: String::new(),
                request_url: None,
                config_error: true,
            })?;
            let loc = auth.gcp_location.as_deref().unwrap_or("us-central1");
            let origin = vertex_origin(loc);
            return Ok(format!(
                "{origin}/v1beta1/projects/{project}/locations/{loc}/endpoints/openapi/chat/completions"
            ));
        }
        if base.is_empty() {
            return Ok("https://api.openai.com/v1/chat/completions".into());
        }
        if base.ends_with("/chat/completions") {
            Ok(base.to_string())
        } else if base.ends_with("/v1") || base.ends_with("/openapi") {
            Ok(format!("{base}/chat/completions"))
        } else {
            Ok(format!("{base}/v1/chat/completions"))
        }
    }

    fn models_url(cfg: &LlmConfig, auth: &ResolvedAuth) -> Result<String, LlmError> {
        let base = cfg.base_url.trim().trim_end_matches('/');
        if is_vertex_endpoint(cfg) && !base.contains("/projects/") {
            let project = auth.gcp_project.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| LlmError {
                api: LlmApiKind::OpenaiCompletions,
                http_status: None,
                message: "Vertex AI requires gcp_project (set ai.llm.gcp_project or GOOGLE_CLOUD_PROJECT)".into(),
                raw_body: String::new(),
                request_url: None,
                config_error: true,
            })?;
            let loc = auth.gcp_location.as_deref().unwrap_or("us-central1");
            let origin = vertex_origin(loc);
            return Ok(format!(
                "{origin}/v1beta1/projects/{project}/locations/{loc}/publishers/google/models"
            ));
        }
        if base.is_empty() {
            return Ok("https://api.openai.com/v1/models".into());
        }
        if let Some(prefix) = base.strip_suffix("/chat/completions") {
            Ok(format!("{prefix}/models"))
        } else if base.ends_with("/models") {
            Ok(base.to_string())
        } else if base.ends_with("/v1") || base.ends_with("/openapi") {
            Ok(format!("{base}/models"))
        } else {
            Ok(format!("{base}/v1/models"))
        }
    }
}

impl LlmProvider for OpenAiCompatibleProvider {
    fn api_kind(&self) -> LlmApiKind {
        LlmApiKind::OpenaiCompletions
    }

    fn list_models<'a>(
        &'a self,
        cfg: &'a LlmConfig,
    ) -> Pin<Box<dyn Future<Output = LlmModelListResult> + Send + 'a>> {
        Box::pin(async move {
            let timeout = Duration::from_secs(cfg.timeout_secs.clamp(5, 120));
            let auth = match resolve_llm_auth(cfg, LlmApiKind::OpenaiCompletions, timeout).await {
                Ok(a) => a,
                Err(e) => {
                    return LlmModelListResult {
                        ok: false,
                        api: LlmApiKind::OpenaiCompletions,
                        request_url: cfg.base_url.clone(),
                        http_status: e.http_status,
                        latency_ms: 0,
                        models: Vec::new(),
                        note: None,
                        error: Some(e.to_string()),
                        raw_response: if e.raw_body.is_empty() {
                            None
                        } else {
                            Some(e.raw_body)
                        },
                    };
                }
            };
            let url = match Self::models_url(cfg, &auth) {
                Ok(u) => u,
                Err(e) => {
                    return LlmModelListResult {
                        ok: false,
                        api: LlmApiKind::OpenaiCompletions,
                        request_url: cfg.base_url.clone(),
                        http_status: None,
                        latency_ms: 0,
                        models: Vec::new(),
                        note: None,
                        error: Some(e.to_string()),
                        raw_response: None,
                    };
                }
            };
            match http_request(Method::GET, &url, &auth.headers, None, timeout).await {
                Ok(resp) => {
                    let raw_text = redact_secret(&resp.body_text(), Some(&auth.secret_to_redact));
                    if !(200..300).contains(&resp.status) {
                        // Vertex publisher listing may return 404 on some regions even when OAuth2 succeeded
                        if is_vertex_endpoint(cfg) && resp.status == 404 {
                            let curated = vec![
                                AiModelInfo {
                                    id: "google/gemini-3.8-flash".into(),
                                    name: "Gemini 3.8 Flash (Vertex OpenAI)".into(),
                                    context_window: Some(1_048_576),
                                    max_tokens: Some(65536),
                                    input: vec!["text".into(), "image".into()],
                                    supports_thinking: true,
                                    reasoning_efforts: vec![
                                        "minimal".into(),
                                        "low".into(),
                                        "medium".into(),
                                        "high".into(),
                                    ],
                                },
                                AiModelInfo {
                                    id: "google/gemini-2.5-flash".into(),
                                    name: "Gemini 2.5 Flash (Vertex OpenAI)".into(),
                                    context_window: Some(1_048_576),
                                    max_tokens: Some(65536),
                                    input: vec!["text".into(), "image".into()],
                                    supports_thinking: true,
                                    reasoning_efforts: vec![
                                        "minimal".into(),
                                        "low".into(),
                                        "medium".into(),
                                        "high".into(),
                                    ],
                                },
                                AiModelInfo {
                                    id: "google/gemini-2.5-pro".into(),
                                    name: "Gemini 2.5 Pro (Vertex OpenAI)".into(),
                                    context_window: Some(1_048_576),
                                    max_tokens: Some(65536),
                                    input: vec!["text".into(), "image".into()],
                                    supports_thinking: true,
                                    reasoning_efforts: vec![
                                        "low".into(),
                                        "medium".into(),
                                        "high".into(),
                                    ],
                                },
                            ];
                            return LlmModelListResult {
                                ok: true,
                                api: LlmApiKind::OpenaiCompletions,
                                request_url: url,
                                http_status: Some(resp.status),
                                latency_ms: resp.latency_ms,
                                models: curated,
                                note: Some("Vertex OAuth2 token verified; loaded curated Vertex OpenAI models".into()),
                                error: None,
                                raw_response: Some(raw_text.chars().take(4096).collect()),
                            };
                        }
                        return LlmModelListResult {
                            ok: false,
                            api: LlmApiKind::OpenaiCompletions,
                            request_url: url,
                            http_status: Some(resp.status),
                            latency_ms: resp.latency_ms,
                            models: Vec::new(),
                            note: None,
                            error: Some(format!(
                                "HTTP {}: {}",
                                resp.status,
                                sanitize_diagnostic(&raw_text, Some(&auth.secret_to_redact), 400)
                            )),
                            raw_response: Some(raw_text.chars().take(8192).collect()),
                        };
                    }
                    let mut models = Vec::new();
                    if let Ok(v) = serde_json::from_str::<Value>(&raw_text) {
                        let arr = v
                            .get("data")
                            .and_then(|d| d.as_array())
                            .or_else(|| v.get("models").and_then(|m| m.as_array()))
                            .or_else(|| v.as_array());
                        if let Some(items) = arr {
                            for item in items {
                                if let Some(m) = parse_model_entry(item) {
                                    models.push(m);
                                }
                            }
                        }
                    }
                    models.sort_by(|a, b| a.id.cmp(&b.id));
                    LlmModelListResult {
                        ok: true,
                        api: LlmApiKind::OpenaiCompletions,
                        request_url: url,
                        http_status: Some(resp.status),
                        latency_ms: resp.latency_ms,
                        models,
                        note: None,
                        error: None,
                        raw_response: Some(raw_text.chars().take(8192).collect()),
                    }
                }
                Err(e) => LlmModelListResult {
                    ok: false,
                    api: LlmApiKind::OpenaiCompletions,
                    request_url: url,
                    http_status: None,
                    latency_ms: 0,
                    models: Vec::new(),
                    note: None,
                    error: Some(sanitize_diagnostic(
                        &format!("{e:#}"),
                        Some(&auth.secret_to_redact),
                        400,
                    )),
                    raw_response: None,
                },
            }
        })
    }

    fn complete<'a>(
        &'a self,
        cfg: &'a LlmConfig,
        req: &'a LlmRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let timeout = Duration::from_secs(cfg.timeout_secs.clamp(5, 600));
            let auth = resolve_llm_auth(cfg, LlmApiKind::OpenaiCompletions, timeout).await?;
            let model = if req.model.trim().is_empty() {
                cfg.default_model.trim()
            } else {
                req.model.trim()
            };
            if model.is_empty() {
                return Err(LlmError {
                    api: LlmApiKind::OpenaiCompletions,
                    http_status: None,
                    message: "no model specified (set ai.llm.default_model or pick a model)".into(),
                    raw_body: String::new(),
                    request_url: None,
                    config_error: true,
                });
            }
            let url = Self::chat_url(cfg, &auth)?;
            let mut msgs = Vec::new();
            if let Some(ref sys) = req.system
                && !sys.trim().is_empty() {
                    msgs.push(json!({ "role": "system", "content": sys }));
                }
            for m in &req.messages {
                if m.role == "tool" {
                    let mut obj = Map::new();
                    obj.insert("role".into(), Value::String("tool".into()));
                    obj.insert(
                        "tool_call_id".into(),
                        Value::String(m.tool_call_id.clone().unwrap_or_default()),
                    );
                    if let Some(ref name) = m.name
                        && !name.is_empty() {
                            obj.insert("name".into(), Value::String(name.clone()));
                        }
                    obj.insert("content".into(), Value::String(m.content.clone()));
                    msgs.push(Value::Object(obj));
                } else if m.role == "assistant" && !m.tool_calls.is_empty() {
                    let tcs: Vec<Value> = m
                        .tool_calls
                        .iter()
                        .map(|tc| {
                            let args_str = match &tc.arguments {
                                Value::String(s) => s.clone(),
                                other => serde_json::to_string(other).unwrap_or_else(|_| "{}".into()),
                            };
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": args_str,
                                }
                            })
                        })
                        .collect();
                    // Send empty string instead of null so strict OpenAI-compatible APIs (e.g. Mistral)
                    // accept assistant tool_calls turns without schema validation errors.
                    msgs.push(json!({
                        "role": "assistant",
                        "content": m.content,
                        "tool_calls": tcs,
                    }));
                } else {
                    msgs.push(json!({ "role": m.role, "content": m.content }));
                }
            }

            let model_lc = model.to_ascii_lowercase();
            let prefers_completion_tokens = model_lc.starts_with("o1")
                || model_lc.starts_with("o3")
                || model_lc.starts_with("o4")
                || model_lc.contains("gpt-5")
                || model_lc.contains("gpt-6")
                || model_lc.contains("/o1")
                || model_lc.contains("/o3")
                || model_lc.contains("/o4");
            let is_reasoning_model = prefers_completion_tokens;

            let build_openai_payload = |use_completion_tokens: bool, omit_temp: bool| -> Result<Vec<u8>, LlmError> {
                let mut payload = Map::new();
                payload.insert("model".into(), Value::String(model.to_string()));
                payload.insert("messages".into(), Value::Array(msgs.clone()));
                if let Some(mt) = req.max_tokens.or(Some(cfg.max_tokens)).filter(|&n| n > 0) {
                    let key = if use_completion_tokens {
                        "max_completion_tokens"
                    } else {
                        "max_tokens"
                    };
                    payload.insert(key.into(), json!(mt));
                }
                if !omit_temp
                    && let Some(temp) = req.temperature.or(cfg.temperature) {
                        payload.insert("temperature".into(), json!(temp));
                    }
                if req.thinking_enabled && req.thinking_effort != ThinkingEffort::None {
                    payload.insert(
                        "reasoning_effort".into(),
                        Value::String(req.thinking_effort.as_str().to_string()),
                    );
                }
                if req.json_mode && req.tools.is_empty() {
                    payload.insert("response_format".into(), json!({ "type": "json_object" }));
                }
                if !req.tools.is_empty() {
                    let oai_tools: Vec<Value> = req
                        .tools
                        .iter()
                        .map(|t| {
                            json!({
                                "type": "function",
                                "function": {
                                    "name": t.name,
                                    "description": t.description,
                                    "parameters": t.parameters,
                                }
                            })
                        })
                        .collect();
                    payload.insert("tools".into(), Value::Array(oai_tools));
                    payload.insert("tool_choice".into(), Value::String("auto".into()));
                }
                serde_json::to_vec(&Value::Object(payload)).map_err(|e| LlmError {
                    api: LlmApiKind::OpenaiCompletions,
                    http_status: None,
                    message: format!("serialize request: {e}"),
                    raw_body: String::new(),
                    request_url: Some(url.clone()),
                    config_error: false,
                })
            };

            let total_budget = timeout.max(Duration::from_secs(30));
            let mut use_comp_tok = prefers_completion_tokens;
            let mut omit_temp = is_reasoning_model;
            let body_bytes = build_openai_payload(use_comp_tok, omit_temp)?;
            let mut resp = http_request_with_retry(
                Method::POST,
                &url,
                &auth.headers,
                Some(body_bytes),
                timeout,
                LLM_MAX_RETRIES,
                LLM_BACKOFF_INITIAL_MS,
                LLM_BACKOFF_MAX_MS,
                total_budget,
                Some(&auth.secret_to_redact),
            )
            .await
            .map_err(|e| LlmError {
                api: LlmApiKind::OpenaiCompletions,
                http_status: None,
                message: sanitize_diagnostic(
                    &format!("{e:#}"),
                    Some(&auth.secret_to_redact),
                    500,
                ),
                raw_body: String::new(),
                request_url: Some(url.clone()),
                config_error: false,
            })?;
            let mut raw_text = redact_secret(&resp.body_text(), Some(&auth.secret_to_redact));

            if resp.status == 400 {
                let lower_err = raw_text.to_ascii_lowercase();
                let retry_tok = !use_comp_tok && lower_err.contains("max_completion_tokens");
                let retry_temp = !omit_temp && lower_err.contains("temperature");
                if retry_tok || retry_temp {
                    if retry_tok {
                        use_comp_tok = true;
                    }
                    if retry_temp {
                        omit_temp = true;
                    }
                    let retry_bytes = build_openai_payload(use_comp_tok, omit_temp)?;
                    resp = http_request_with_retry(
                        Method::POST,
                        &url,
                        &auth.headers,
                        Some(retry_bytes),
                        timeout,
                        LLM_MAX_RETRIES,
                        LLM_BACKOFF_INITIAL_MS,
                        LLM_BACKOFF_MAX_MS,
                        total_budget,
                        Some(&auth.secret_to_redact),
                    )
                    .await
                    .map_err(|e| LlmError {
                        api: LlmApiKind::OpenaiCompletions,
                        http_status: None,
                        message: sanitize_diagnostic(
                            &format!("{e:#}"),
                            Some(&auth.secret_to_redact),
                            500,
                        ),
                        raw_body: String::new(),
                        request_url: Some(url.clone()),
                        config_error: false,
                    })?;
                    raw_text = redact_secret(&resp.body_text(), Some(&auth.secret_to_redact));
                }
            }

            if !(200..300).contains(&resp.status) {
                return Err(LlmError {
                    api: LlmApiKind::OpenaiCompletions,
                    http_status: Some(resp.status),
                    message: sanitize_diagnostic(&raw_text, Some(&auth.secret_to_redact), 400),
                    raw_body: raw_text.chars().take(8192).collect(),
                    request_url: Some(url),
                    config_error: false,
                });
            }
            let parsed: Value = serde_json::from_str(&raw_text).map_err(|e| LlmError {
                api: LlmApiKind::OpenaiCompletions,
                http_status: Some(resp.status),
                message: format!("invalid JSON response: {e}"),
                raw_body: raw_text.chars().take(8192).collect(),
                request_url: Some(url.clone()),
                config_error: false,
            })?;
            let choice0 = parsed
                .get("choices")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first());
            let msg = choice0.and_then(|c| c.get("message"));
            let text = match msg.and_then(|m| m.get("content")) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|part| part.get("text").and_then(|v| v.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            };
            let mut tool_calls = Vec::new();
            if let Some(arr) = msg.and_then(|m| m.get("tool_calls")).and_then(|v| v.as_array()) {
                for tc in arr {
                    let id = tc
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("call00001")
                        .to_string();
                    let func = tc.get("function");
                    let Some(name) = func.and_then(|f| f.get("name")).and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let raw_args = func.and_then(|f| f.get("arguments"));
                    let arguments = match raw_args {
                        Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({})),
                        Some(Value::Object(_)) => raw_args.unwrap().clone(),
                        _ => json!({}),
                    };
                    tool_calls.push(LlmToolCall {
                        id,
                        name: name.to_string(),
                        arguments,
                    });
                }
            }
            let thinking = msg
                .and_then(|m| {
                    m.get("reasoning_content")
                        .or_else(|| m.get("reasoning"))
                        .or_else(|| m.get("thinking"))
                })
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let stop_reason = choice0
                .and_then(|c| c.get("finish_reason"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            Ok(LlmResponse {
                id: parsed
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("openai-resp")
                    .to_string(),
                api: LlmApiKind::OpenaiCompletions,
                model: parsed
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or(model)
                    .to_string(),
                text,
                tool_calls,
                thinking,
                stop_reason,
                usage: parsed.get("usage").cloned(),
                latency_ms: resp.latency_ms,
                http_status: resp.status,
                request_url: url,
                raw_response: parsed,
            })
        })
    }
}

// --- 2. Anthropic-Compatible Provider (`anthropic-messages`) ---

pub struct AnthropicCompatibleProvider;

impl AnthropicCompatibleProvider {
    fn messages_url(
        cfg: &LlmConfig,
        auth: &ResolvedAuth,
        model: &str,
    ) -> Result<(String, bool), LlmError> {
        let base = cfg.base_url.trim().trim_end_matches('/');
        if is_vertex_endpoint(cfg) && !base.contains(":rawPredict") {
            let project = auth.gcp_project.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| LlmError {
                api: LlmApiKind::AnthropicMessages,
                http_status: None,
                message: "Vertex Anthropic requires gcp_project (set ai.llm.gcp_project or GOOGLE_CLOUD_PROJECT)".into(),
                raw_body: String::new(),
                request_url: None,
                config_error: true,
            })?;
            let loc = auth.gcp_location.as_deref().unwrap_or("us-east5");
            let origin = vertex_origin(loc);
            return Ok((
                format!(
                    "{origin}/v1/projects/{project}/locations/{loc}/publishers/anthropic/models/{model}:rawPredict"
                ),
                true,
            ));
        }
        if base.is_empty() {
            return Ok(("https://api.anthropic.com/v1/messages".into(), false));
        }
        if base.ends_with("/messages") || base.ends_with(":rawPredict") {
            Ok((base.to_string(), base.ends_with(":rawPredict")))
        } else if base.ends_with("/v1") {
            Ok((format!("{base}/messages"), false))
        } else {
            Ok((format!("{base}/v1/messages"), false))
        }
    }

    fn models_url(cfg: &LlmConfig) -> String {
        let base = cfg.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            "https://api.anthropic.com/v1/models".into()
        } else if let Some(prefix) = base.strip_suffix("/messages") {
            format!("{prefix}/models")
        } else if base.ends_with("/models") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/models")
        } else {
            format!("{base}/v1/models")
        }
    }
}

impl LlmProvider for AnthropicCompatibleProvider {
    fn api_kind(&self) -> LlmApiKind {
        LlmApiKind::AnthropicMessages
    }

    fn list_models<'a>(
        &'a self,
        cfg: &'a LlmConfig,
    ) -> Pin<Box<dyn Future<Output = LlmModelListResult> + Send + 'a>> {
        Box::pin(async move {
            let timeout = Duration::from_secs(cfg.timeout_secs.clamp(5, 120));
            let auth = match resolve_llm_auth(cfg, LlmApiKind::AnthropicMessages, timeout).await {
                Ok(a) => a,
                Err(e) => {
                    return LlmModelListResult {
                        ok: false,
                        api: LlmApiKind::AnthropicMessages,
                        request_url: cfg.base_url.clone(),
                        http_status: e.http_status,
                        latency_ms: 0,
                        models: Vec::new(),
                        note: None,
                        error: Some(e.to_string()),
                        raw_response: if e.raw_body.is_empty() {
                            None
                        } else {
                            Some(e.raw_body)
                        },
                    };
                }
            };
            if is_vertex_endpoint(cfg) {
                let curated = vec![
                    AiModelInfo {
                        id: "claude-sonnet-4-5@20250929".into(),
                        name: "Claude Sonnet 4.5 (Vertex)".into(),
                        context_window: Some(200_000),
                        max_tokens: Some(64_000),
                        input: vec!["text".into(), "image".into()],
                        supports_thinking: true,
                        reasoning_efforts: vec!["low".into(), "medium".into(), "high".into()],
                    },
                    AiModelInfo {
                        id: "claude-opus-4-1@20250805".into(),
                        name: "Claude Opus 4.1 (Vertex)".into(),
                        context_window: Some(200_000),
                        max_tokens: Some(32_000),
                        input: vec!["text".into(), "image".into()],
                        supports_thinking: true,
                        reasoning_efforts: vec!["low".into(), "medium".into(), "high".into()],
                    },
                    AiModelInfo {
                        id: "claude-haiku-4-5@20251001".into(),
                        name: "Claude Haiku 4.5 (Vertex)".into(),
                        context_window: Some(200_000),
                        max_tokens: Some(64_000),
                        input: vec!["text".into(), "image".into()],
                        supports_thinking: true,
                        reasoning_efforts: vec!["low".into(), "medium".into(), "high".into()],
                    },
                ];
                return LlmModelListResult {
                    ok: true,
                    api: LlmApiKind::AnthropicMessages,
                    request_url: "https://oauth2.googleapis.com/token".into(),
                    http_status: Some(200),
                    latency_ms: 0,
                    models: curated,
                    note: Some(
                        "Google OAuth2 token verified; Vertex Anthropic models loaded from curated catalog".into(),
                    ),
                    error: None,
                    raw_response: None,
                };
            }
            let url = Self::models_url(cfg);
            match http_request(Method::GET, &url, &auth.headers, None, timeout).await {
                Ok(resp) => {
                    let raw_text = redact_secret(&resp.body_text(), Some(&auth.secret_to_redact));
                    if !(200..300).contains(&resp.status) {
                        return LlmModelListResult {
                            ok: false,
                            api: LlmApiKind::AnthropicMessages,
                            request_url: url,
                            http_status: Some(resp.status),
                            latency_ms: resp.latency_ms,
                            models: Vec::new(),
                            note: None,
                            error: Some(format!(
                                "HTTP {}: {}",
                                resp.status,
                                sanitize_diagnostic(&raw_text, Some(&auth.secret_to_redact), 400)
                            )),
                            raw_response: Some(raw_text.chars().take(8192).collect()),
                        };
                    }
                    let mut models = Vec::new();
                    if let Ok(v) = serde_json::from_str::<Value>(&raw_text)
                        && let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                            for item in arr {
                                if let Some(m) = parse_model_entry(item) {
                                    models.push(m);
                                }
                            }
                        }
                    models.sort_by(|a, b| a.id.cmp(&b.id));
                    LlmModelListResult {
                        ok: true,
                        api: LlmApiKind::AnthropicMessages,
                        request_url: url,
                        http_status: Some(resp.status),
                        latency_ms: resp.latency_ms,
                        models,
                        note: None,
                        error: None,
                        raw_response: Some(raw_text.chars().take(8192).collect()),
                    }
                }
                Err(e) => LlmModelListResult {
                    ok: false,
                    api: LlmApiKind::AnthropicMessages,
                    request_url: url,
                    http_status: None,
                    latency_ms: 0,
                    models: Vec::new(),
                    note: None,
                    error: Some(sanitize_diagnostic(
                        &format!("{e:#}"),
                        Some(&auth.secret_to_redact),
                        400,
                    )),
                    raw_response: None,
                },
            }
        })
    }

    fn complete<'a>(
        &'a self,
        cfg: &'a LlmConfig,
        req: &'a LlmRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let timeout = Duration::from_secs(cfg.timeout_secs.clamp(5, 600));
            let auth = resolve_llm_auth(cfg, LlmApiKind::AnthropicMessages, timeout).await?;
            let model = if req.model.trim().is_empty() {
                cfg.default_model.trim()
            } else {
                req.model.trim()
            };
            if model.is_empty() {
                return Err(LlmError {
                    api: LlmApiKind::AnthropicMessages,
                    http_status: None,
                    message: "no model specified (set ai.llm.default_model or pick a model)".into(),
                    raw_body: String::new(),
                    request_url: None,
                    config_error: true,
                });
            }
            let (url, is_vertex_raw) = Self::messages_url(cfg, &auth, model)?;
            let mut system_parts = Vec::new();
            if let Some(ref sys) = req.system
                && !sys.trim().is_empty() {
                    system_parts.push(sys.clone());
                }
            let mut msgs: Vec<Value> = Vec::new();
            let mut idx = 0usize;
            while idx < req.messages.len() {
                let m = &req.messages[idx];
                if m.role.eq_ignore_ascii_case("system") {
                    system_parts.push(m.content.clone());
                    idx += 1;
                    continue;
                }
                if m.role == "tool" {
                    let mut blocks = Vec::new();
                    while idx < req.messages.len() && req.messages[idx].role == "tool" {
                        let tm = &req.messages[idx];
                        blocks.push(json!({
                            "type": "tool_result",
                            "tool_use_id": tm.tool_call_id.clone().unwrap_or_default(),
                            "content": tm.content,
                        }));
                        idx += 1;
                    }
                    msgs.push(json!({ "role": "user", "content": blocks }));
                    continue;
                }
                if m.role == "assistant" && !m.tool_calls.is_empty() {
                    let mut blocks = Vec::new();
                    if !m.content.trim().is_empty() {
                        blocks.push(json!({ "type": "text", "text": m.content }));
                    }
                    for tc in &m.tool_calls {
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments,
                        }));
                    }
                    msgs.push(json!({ "role": "assistant", "content": blocks }));
                    idx += 1;
                    continue;
                }
                msgs.push(json!({ "role": m.role, "content": m.content }));
                idx += 1;
            }
            let mut max_tokens = req.max_tokens.unwrap_or(cfg.max_tokens).max(64);
            let mut payload = Map::new();
            if is_vertex_raw {
                payload.insert(
                    "anthropic_version".into(),
                    Value::String(VERTEX_ANTHROPIC_VERSION.into()),
                );
            } else {
                payload.insert("model".into(), Value::String(model.to_string()));
            }
            if !system_parts.is_empty() {
                payload.insert("system".into(), Value::String(system_parts.join("\n\n")));
            }
            payload.insert("messages".into(), Value::Array(msgs));
            if !req.tools.is_empty() {
                let ant_tools: Vec<Value> = req
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "input_schema": t.parameters,
                        })
                    })
                    .collect();
                payload.insert("tools".into(), Value::Array(ant_tools));
            }
            if req.thinking_enabled {
                if let Some(budget) = req.thinking_effort.anthropic_budget_tokens() {
                    if max_tokens <= budget {
                        max_tokens = budget + 1024;
                    }
                    payload.insert(
                        "thinking".into(),
                        json!({ "type": "enabled", "budget_tokens": budget }),
                    );
                }
            } else if let Some(temp) = req.temperature.or(cfg.temperature) {
                payload.insert("temperature".into(), json!(temp));
            }
            payload.insert("max_tokens".into(), json!(max_tokens));

            let total_budget = timeout.max(Duration::from_secs(30));
            let body_bytes = serde_json::to_vec(&Value::Object(payload)).map_err(|e| LlmError {
                api: LlmApiKind::AnthropicMessages,
                http_status: None,
                message: format!("serialize request: {e}"),
                raw_body: String::new(),
                request_url: Some(url.clone()),
                config_error: false,
            })?;
            let resp = http_request_with_retry(
                Method::POST,
                &url,
                &auth.headers,
                Some(body_bytes),
                timeout,
                LLM_MAX_RETRIES,
                LLM_BACKOFF_INITIAL_MS,
                LLM_BACKOFF_MAX_MS,
                total_budget,
                Some(&auth.secret_to_redact),
            )
            .await
            .map_err(|e| LlmError {
                api: LlmApiKind::AnthropicMessages,
                http_status: None,
                message: sanitize_diagnostic(
                    &format!("{e:#}"),
                    Some(&auth.secret_to_redact),
                    500,
                ),
                raw_body: String::new(),
                request_url: Some(url.clone()),
                config_error: false,
            })?;
            let raw_text = redact_secret(&resp.body_text(), Some(&auth.secret_to_redact));
            if !(200..300).contains(&resp.status) {
                return Err(LlmError {
                    api: LlmApiKind::AnthropicMessages,
                    http_status: Some(resp.status),
                    message: sanitize_diagnostic(&raw_text, Some(&auth.secret_to_redact), 400),
                    raw_body: raw_text.chars().take(8192).collect(),
                    request_url: Some(url),
                    config_error: false,
                });
            }
            let parsed: Value = serde_json::from_str(&raw_text).map_err(|e| LlmError {
                api: LlmApiKind::AnthropicMessages,
                http_status: Some(resp.status),
                message: format!("invalid JSON response: {e}"),
                raw_body: raw_text.chars().take(8192).collect(),
                request_url: Some(url.clone()),
                config_error: false,
            })?;
            let mut text_parts = Vec::new();
            let mut thinking_parts = Vec::new();
            let mut tool_calls = Vec::new();
            if let Some(arr) = parsed.get("content").and_then(|v| v.as_array()) {
                for blk in arr {
                    let btype = blk.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if btype == "thinking" {
                        if let Some(t) = blk.get("thinking").and_then(|v| v.as_str()) {
                            thinking_parts.push(t.to_string());
                        }
                    } else if btype == "tool_use" {
                        let id = blk
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("toolu_1")
                            .to_string();
                        if let Some(name) = blk.get("name").and_then(|v| v.as_str()) {
                            let arguments = blk.get("input").cloned().unwrap_or_else(|| json!({}));
                            tool_calls.push(LlmToolCall {
                                id,
                                name: name.to_string(),
                                arguments,
                            });
                        }
                    } else if let Some(t) = blk.get("text").and_then(|v| v.as_str()) {
                        text_parts.push(t.to_string());
                    }
                }
            }
            Ok(LlmResponse {
                id: parsed
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("anthropic-resp")
                    .to_string(),
                api: LlmApiKind::AnthropicMessages,
                model: parsed
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or(model)
                    .to_string(),
                text: text_parts.join("\n"),
                tool_calls,
                thinking: if thinking_parts.is_empty() {
                    None
                } else {
                    Some(thinking_parts.join("\n"))
                },
                stop_reason: parsed
                    .get("stop_reason")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                usage: parsed.get("usage").cloned(),
                latency_ms: resp.latency_ms,
                http_status: resp.status,
                request_url: url,
                raw_response: parsed,
            })
        })
    }
}

// --- High-level public seam functions for callers, CLI, and Web UI ---

pub async fn complete_llm(cfg: &LlmConfig, req: &LlmRequest) -> Result<LlmResponse, LlmError> {
    let provider = create_llm_provider(cfg.api);
    provider.complete(cfg, req).await
}

pub async fn refresh_llm_models(cfg: &LlmConfig) -> LlmModelListResult {
    let provider = create_llm_provider(cfg.api);
    provider.list_models(cfg).await
}

pub async fn probe_llm_connection(cfg: &LlmConfig) -> LlmProbeResult {
    let provider = create_llm_provider(cfg.api);
    let api = provider.api_kind();
    let res = provider.list_models(cfg).await;
    if res.ok {
        let note = res
            .note
            .as_deref()
            .map(|n| format!(" · {n}"))
            .unwrap_or_default();
        LlmProbeResult {
            ok: true,
            mode: "connection".into(),
            api,
            auth_mode: cfg.auth_mode,
            model: cfg.default_model.clone(),
            latency_ms: res.latency_ms,
            http_status: res.http_status,
            request_url: res.request_url,
            summary: format!(
                "Connected ({} models discovered, {}ms){}",
                res.models.len(),
                res.latency_ms,
                note
            ),
            reply_text: None,
            thinking_text: None,
            usage: None,
            models_count: Some(res.models.len()),
            error: None,
            raw_response: res.raw_response,
        }
    } else {
        let err = res
            .error
            .unwrap_or_else(|| "connection probe failed".into());
        LlmProbeResult {
            ok: false,
            mode: "connection".into(),
            api,
            auth_mode: cfg.auth_mode,
            model: cfg.default_model.clone(),
            latency_ms: res.latency_ms,
            http_status: res.http_status,
            request_url: res.request_url,
            summary: format!("FAILED: {err}"),
            reply_text: None,
            thinking_text: None,
            usage: None,
            models_count: None,
            error: Some(err),
            raw_response: res.raw_response,
        }
    }
}

pub async fn ping_llm_model(cfg: &LlmConfig, prompt_override: Option<&str>) -> LlmProbeResult {
    let prompt = prompt_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Reply with exactly: pong");
    let req = LlmRequest {
        model: cfg.default_model.clone(),
        messages: vec![LlmMessage::user(prompt)],
        system: Some(
            "You are responding to a connectivity ping. Keep the reply very short.".into(),
        ),
        max_tokens: Some(if cfg.thinking_enabled { 2048 } else { 256 }),
        temperature: cfg.temperature,
        thinking_enabled: cfg.thinking_enabled,
        thinking_effort: cfg.thinking_effort,
        json_mode: false,
        ..Default::default()
    };
    let started = Instant::now();
    match complete_llm(cfg, &req).await {
        Ok(res) => {
            let pretty_raw = serde_json::to_string_pretty(&res.raw_response)
                .unwrap_or_else(|_| res.raw_response.to_string());
            let preview = sanitize_diagnostic(&res.text, None, 120);
            LlmProbeResult {
                ok: true,
                mode: "ping".into(),
                api: res.api,
                auth_mode: cfg.auth_mode,
                model: res.model,
                latency_ms: res.latency_ms,
                http_status: Some(res.http_status),
                request_url: res.request_url,
                summary: format!("OK ({}ms) — \"{}\"", res.latency_ms, preview),
                reply_text: Some(res.text),
                thinking_text: res.thinking,
                usage: res.usage,
                models_count: None,
                error: None,
                raw_response: Some(pretty_raw),
            }
        }
        Err(e) => LlmProbeResult {
            ok: false,
            mode: "ping".into(),
            api: cfg.api,
            auth_mode: cfg.auth_mode,
            model: cfg.default_model.clone(),
            latency_ms: started.elapsed().as_millis() as u64,
            http_status: e.http_status,
            request_url: e
                .request_url
                .clone()
                .unwrap_or_else(|| cfg.base_url.clone()),
            summary: format!("FAILED: {}", e.message),
            reply_text: None,
            thinking_text: None,
            usage: None,
            models_count: None,
            error: Some(e.to_string()),
            raw_response: if e.raw_body.is_empty() {
                None
            } else {
                Some(e.raw_body)
            },
        },
    }
}
