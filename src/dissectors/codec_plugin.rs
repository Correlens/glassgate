//! Generic declarative codec primitives used by loadable dissector plugins
//! (`plugins/dissectors/*` or `~/.config/glassgate/dissectors/*`).
//!
//! Keeps vendor-specific protocols out of core while supporting:
//! - Custom 64-byte base64 substitution + thirds rotation + bounded zstd decompression
//! - Prefix-framed base64 JSON auth token envelope inspection (with encrypted-field redaction)
//! - JSON-wrapped SSE stream reassembly (OpenAI-style chat/tool-call/thinking deltas inside envelopes)

use crate::dissectors::DissectionInput;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::Read;

/// Hard upper bound (16 MiB) on zstd decompression inside declarative codec plugins
/// to prevent zip-bomb OOM aborts on untrusted network payloads.
pub const MAX_CODEC_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

const STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeaderMatchSpec {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name_prefix: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value_prefix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestCodecSpec {
    /// `"custom_b64_thirds_rotation"`
    pub kind: String,
    /// 64-byte custom substitution alphabet mapping 1:1 to standard Base64.
    pub alphabet: String,
    #[serde(default = "default_pad_char")]
    pub padding_char: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encoding_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unwrap_json_field: Option<String>,
}

fn default_pad_char() -> String {
    "=".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthTokenSpec {
    pub header: String,
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact_encrypted_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact_note: Option<String>,
    #[serde(default = "default_token_field_key")]
    pub field_key: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extract_claims: BTreeMap<String, String>,
}

fn default_token_field_key() -> String {
    "auth_token".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResponseCodecSpec {
    /// `"sse_json_envelope"`
    pub kind: String,
    #[serde(default = "default_body_field")]
    pub body_field: String,
    #[serde(default = "default_status_field")]
    pub status_field: String,
    #[serde(default = "default_sse_label")]
    pub sse_format_label: String,
}

fn default_body_field() -> String {
    "body".to_string()
}

fn default_status_field() -> String {
    "statusCodeValue".to_string()
}

fn default_sse_label() -> String {
    "json_envelope".to_string()
}

/// Build an O(1) lookup table from a 64-byte custom alphabet + padding byte to standard Base64.
pub fn build_b64_reverse_table(custom_alphabet: &[u8], pad_byte: u8) -> Option<[u8; 256]> {
    if custom_alphabet.len() != 64 {
        return None;
    }
    let mut table = [0u8; 256];
    for (i, &custom_ch) in custom_alphabet.iter().enumerate() {
        table[custom_ch as usize] = STD_B64[i];
    }
    table[pad_byte as usize] = b'=';
    Some(table)
}

pub fn looks_custom_b64_encoded(body: &[u8], table: &[u8; 256]) -> bool {
    body.len() >= 4 && body.iter().all(|&b| table[b as usize] != 0)
}

/// Decode a body encoded with custom base64 substitution + thirds rotation + optional zstd frame
/// (strictly bounded to `MAX_CODEC_DECOMPRESSED_BYTES` against zstd bombs).
pub fn decode_custom_b64_thirds_body(
    body: &[u8],
    custom_alphabet: &[u8],
    pad_byte: u8,
) -> Result<Vec<u8>, String> {
    if body.is_empty() {
        return Err("empty body".to_string());
    }
    let table = build_b64_reverse_table(custom_alphabet, pad_byte)
        .ok_or_else(|| "invalid 64-byte custom base64 alphabet".to_string())?;
    let mut mapped = Vec::with_capacity(body.len());
    for &b in body {
        let std_b = table[b as usize];
        if std_b == 0 {
            return Err(format!("byte 0x{b:02x} outside custom base64 alphabet"));
        }
        mapped.push(std_b);
    }
    let n = mapped.len();
    let third = n / 3;
    let mut original = Vec::with_capacity(n);
    original.extend_from_slice(&mapped[n - third..]);
    original.extend_from_slice(&mapped[third..n - third]);
    original.extend_from_slice(&mapped[..third]);
    let decoded = B64
        .decode(&original)
        .map_err(|e| format!("base64 stage: {e}"))?;

    // Zstd magic number: 0xFD2FB528 (little-endian: 28 B5 2F FD)
    if decoded.len() >= 4 && decoded[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        let dec = zstd::stream::read::Decoder::new(&decoded[..])
            .map_err(|e| format!("zstd init stage: {e}"))?;
        let mut limited = dec.take((MAX_CODEC_DECOMPRESSED_BYTES + 1) as u64);
        let mut out = Vec::new();
        limited
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd stage: {e}"))?;
        if out.len() > MAX_CODEC_DECOMPRESSED_BYTES {
            return Err(format!(
                "zstd decompressed payload exceeds {} MiB limit",
                MAX_CODEC_DECOMPRESSED_BYTES / (1024 * 1024)
            ));
        }
        return Ok(out);
    }
    Ok(decoded)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

pub fn header_rule_matches(headers: &[(String, String)], rule: &HeaderMatchSpec) -> bool {
    let want_name = rule.name.to_ascii_lowercase();
    let want_name_prefix = rule.name_prefix.to_ascii_lowercase();
    let want_val_prefix = rule.value_prefix.to_ascii_lowercase();
    headers.iter().any(|(k, v)| {
        let kl = k.to_ascii_lowercase();
        let name_ok = if !want_name.is_empty() {
            kl == want_name
        } else if !want_name_prefix.is_empty() {
            kl.starts_with(&want_name_prefix)
        } else {
            true
        };
        let val_ok = want_val_prefix.is_empty() || v.to_ascii_lowercase().starts_with(&want_val_prefix);
        name_ok && val_ok
    })
}

fn decode_prefixed_token_envelope(raw_header: &str, spec: &AuthTokenSpec) -> Option<Value> {
    let prefix_low = spec.prefix.to_ascii_lowercase();
    let hdr_trimmed = raw_header.trim();
    if !hdr_trimmed.to_ascii_lowercase().starts_with(&prefix_low) {
        return None;
    }
    let rest = &hdr_trimmed[spec.prefix.len()..];
    let payload_b64 = rest.split('.').next()?;
    let raw = B64.decode(payload_b64).ok()?;
    let mut payload = serde_json::from_slice::<Value>(&raw).ok()?;
    if let (Some(obj), Some(enc_key)) = (payload.as_object_mut(), spec.redact_encrypted_field.as_deref())
        && let Some(val) = obj.get(enc_key).and_then(|v| v.as_str())
        && !val.is_empty()
    {
        obj.insert(
            enc_key.to_string(),
            json!({
                "encrypted": true,
                "note": spec.redact_note.as_deref().unwrap_or("encrypted envelope field"),
            }),
        );
    }
    Some(payload)
}

#[derive(Default)]
struct PartialToolCall {
    id: String,
    name: String,
    args_buf: String,
}

pub fn reassemble_envelope_sse(raw: &[u8], spec: &ResponseCodecSpec) -> Option<Value> {
    let text = std::str::from_utf8(raw).ok()?;
    if !text.contains("data:") {
        return None;
    }
    let mut event_count: usize = 0;
    let mut assistant_text = String::new();
    let mut thinking_text = String::new();
    let mut tool_calls: Vec<Value> = Vec::new();
    let mut openai_tools: BTreeMap<usize, PartialToolCall> = BTreeMap::new();
    let mut model = String::new();
    let mut chat_id = String::new();
    let mut finish_reason = String::new();
    let mut usage: Option<Value> = None;
    let mut first_token_ms: Option<u64> = None;
    let mut total_duration_ms: Option<u64> = None;
    let mut server_duration_ms: Option<u64> = None;
    let mut upstream_error: Option<Value> = None;
    let mut saw_done = false;
    let mut event_types: Vec<String> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            let ev_name = ev.trim().to_string();
            if !ev_name.is_empty() && !event_types.contains(&ev_name) {
                event_types.push(ev_name);
            }
            continue;
        }
        let Some(payload) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload.is_empty() {
            continue;
        }
        if payload == "[DONE]" {
            saw_done = true;
            continue;
        }
        let Ok(envelope) = serde_json::from_str::<Value>(payload) else {
            continue;
        };

        if envelope.get("firstTokenDuration").is_some() {
            first_token_ms = envelope
                .get("firstTokenDuration")
                .and_then(|v| v.as_u64())
                .or(first_token_ms);
            total_duration_ms = envelope.get("totalDuration").and_then(|v| v.as_u64());
            server_duration_ms = envelope.get("serverDuration").and_then(|v| v.as_u64());
            continue;
        }

        let body_str = envelope.get(&spec.body_field).and_then(|v| v.as_str());
        if body_str == Some("[DONE]") {
            saw_done = true;
            continue;
        }
        let (chunk, status) = if let Some(body) = body_str {
            let status = envelope
                .get(&spec.status_field)
                .and_then(|v| v.as_u64())
                .unwrap_or(200);
            (serde_json::from_str::<Value>(body).ok(), status)
        } else if envelope.get("choices").is_some() {
            (Some(envelope.clone()), 200)
        } else {
            (None, 200)
        };
        if status != 200 {
            let snippet = envelope
                .get(&spec.body_field)
                .and_then(|v| v.as_str())
                .unwrap_or(payload)
                .chars()
                .take(256)
                .collect::<String>();
            upstream_error = Some(json!({ "status": status, "body": snippet }));
            continue;
        }
        let Some(chunk) = chunk else {
            continue;
        };
        event_count += 1;

        if model.is_empty()
            && let Some(m) = chunk.get("model").and_then(|v| v.as_str())
        {
            model = m.to_string();
        }
        if chat_id.is_empty()
            && let Some(i) = chunk.get("id").and_then(|v| v.as_str())
        {
            chat_id = i.to_string();
        }
        if let Some(u) = chunk.get("usage").filter(|v| !v.is_null()) {
            usage = Some(u.clone());
        }
        if let Some(choices) = chunk.get("choices").and_then(|v| v.as_array()) {
            for choice in choices {
                if let Some(fr) = choice.get("finish_reason").and_then(|v| v.as_str())
                    && !fr.is_empty()
                {
                    finish_reason = fr.to_string();
                }
                let Some(delta) = choice.get("delta") else {
                    continue;
                };
                if let Some(t) = delta.get("content").and_then(|v| v.as_str()) {
                    assistant_text.push_str(t);
                }
                if let Some(t) = delta.get("reasoning_content").and_then(|v| v.as_str()) {
                    thinking_text.push_str(t);
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                    for tc in tcs {
                        let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                        let entry = openai_tools.entry(idx).or_default();
                        if let Some(id) = tc.get("id").and_then(|v| v.as_str())
                            && !id.is_empty()
                        {
                            entry.id = id.to_string();
                        }
                        if let Some(func) = tc.get("function") {
                            if let Some(n) = func.get("name").and_then(|v| v.as_str())
                                && !n.is_empty()
                            {
                                entry.name.push_str(n);
                            }
                            if let Some(a) = func.get("arguments").and_then(|v| v.as_str()) {
                                entry.args_buf.push_str(a);
                            }
                        }
                    }
                }
            }
        }
    }

    for (_idx, tc) in openai_tools {
        let parsed_args =
            serde_json::from_str::<Value>(&tc.args_buf).unwrap_or_else(|_| json!(tc.args_buf));
        tool_calls.push(json!({
            "type": "function",
            "id": tc.id,
            "name": tc.name,
            "arguments": parsed_args,
        }));
    }

    if event_count == 0 && upstream_error.is_none() && first_token_ms.is_none() {
        return None;
    }
    Some(json!({
        "sse_format": spec.sse_format_label,
        "sse_events": event_count,
        "stream_complete": saw_done,
        "event_types": event_types,
        "model": model,
        "chat_id": chat_id,
        "assistant_text": assistant_text,
        "thinking": thinking_text,
        "tool_calls": tool_calls,
        "finish_reason": finish_reason,
        "usage": usage,
        "first_token_ms": first_token_ms,
        "total_duration_ms": total_duration_ms,
        "server_duration_ms": server_duration_ms,
        "upstream_error": upstream_error,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn dissect_declarative_codec(
    dissector_id: &str,
    dissector_name: &str,
    category: &str,
    protocol: Option<&str>,
    default_fields: &BTreeMap<String, String>,
    auth_token_spec: Option<&AuthTokenSpec>,
    extract_headers: &BTreeMap<String, String>,
    request_codec: Option<&RequestCodecSpec>,
    response_codec: Option<&ResponseCodecSpec>,
    inp: &DissectionInput<'_>,
) -> Value {
    let mut fields = Map::new();
    for (k, v) in default_fields {
        fields.insert(k.clone(), json!(v));
    }

    if let Some(tspec) = auth_token_spec {
        let raw_hdr = header_value(inp.req_headers, &tspec.header);
        if let Some(tok) = decode_prefixed_token_envelope(raw_hdr, tspec) {
            for (claim_key, out_key) in &tspec.extract_claims {
                if let Some(v) = tok.get(claim_key).and_then(|v| v.as_str())
                    && !v.is_empty()
                {
                    fields.insert(out_key.clone(), json!(v));
                }
            }
            fields.insert(tspec.field_key.clone(), tok);
        }
    }

    for (hdr_name, field_key) in extract_headers {
        let v = header_value(inp.req_headers, hdr_name);
        if !v.is_empty() {
            fields.insert(field_key.clone(), json!(v));
        }
    }

    let mut decoded_request = Value::Null;
    let mut payload_json: Option<Value> = None;

    if let Some(rc) = request_codec
        && rc.kind == "custom_b64_thirds_rotation"
    {
        let pad_byte = rc.padding_char.as_bytes().first().copied().unwrap_or(b'=');
        if let Some(table) = build_b64_reverse_table(rc.alphabet.as_bytes(), pad_byte)
            && looks_custom_b64_encoded(inp.req_body, &table)
        {
            if !rc.encoding_label.is_empty() {
                fields.insert("body_encoding".into(), json!(rc.encoding_label));
            }
            match decode_custom_b64_thirds_body(inp.req_body, rc.alphabet.as_bytes(), pad_byte) {
                Ok(plain) => {
                    if let Ok(parsed) = serde_json::from_slice::<Value>(&plain) {
                        let unwrapped = rc
                            .unwrap_json_field
                            .as_deref()
                            .and_then(|fk| parsed.get(fk))
                            .and_then(|v| v.as_str())
                            .and_then(|s| serde_json::from_str::<Value>(s).ok());
                        if let Some(ref inner) = unwrapped {
                            fields.insert("nested_payload".into(), inner.clone());
                        }
                        payload_json = Some(parsed.clone());
                        decoded_request = json!({
                            "encode_version": parsed.get("encodeVersion").cloned().unwrap_or(Value::Null),
                            "payload": unwrapped.unwrap_or(parsed),
                        });
                    } else {
                        fields.insert(
                            "decode_error".into(),
                            json!("decoded body is not valid JSON"),
                        );
                    }
                }
                Err(e) => {
                    fields.insert("decode_error".into(), json!(e));
                }
            }
        }
    }

    if payload_json.is_none()
        && inp.req_body.first() == Some(&b'{')
        && let Ok(parsed) = serde_json::from_slice::<Value>(inp.req_body)
    {
        decoded_request = parsed.clone();
        payload_json = Some(parsed);
    }

    if let Some(ref req) = payload_json {
        for key in [
            "chat_task",
            "session_id",
            "session_type",
            "agent_id",
            "task_id",
            "aliyun_user_type",
        ] {
            if let Some(v) = req.get(key).and_then(|v| v.as_str()) {
                fields.insert(key.into(), json!(v));
            }
        }
        if let Some(max) = req
            .get("parameters")
            .and_then(|p| p.get("max_tokens").or_else(|| p.get("max_new_tokens")))
            .and_then(|v| v.as_u64())
        {
            fields.insert("max_tokens".into(), json!(max));
        }
        if let Some(business) = req.get("business") {
            if let Some(bt) = business.get("type").and_then(|v| v.as_str()) {
                fields.insert("business_type".into(), json!(bt));
            }
            if let Some(prod) = business.get("product").and_then(|v| v.as_str()) {
                fields.insert("product".into(), json!(prod));
            }
        }
        if let Some(key) = req
            .get("model_config")
            .and_then(|m| m.get("key"))
            .and_then(|v| v.as_str())
            && !key.is_empty()
        {
            fields.insert("model".into(), json!(key));
        }
        if let Some(messages) = req.get("messages").and_then(|v| v.as_array()) {
            fields.insert("messages".into(), json!(messages.len()));
            let mut roles = BTreeMap::new();
            let mut content_chars: usize = 0;
            for m in messages {
                if let Some(role) = m.get("role").and_then(|v| v.as_str()) {
                    *roles.entry(role.to_string()).or_insert(0u64) += 1;
                }
                if let Some(c) = m.get("content").and_then(|v| v.as_str()) {
                    content_chars += c.chars().count();
                }
            }
            fields.insert("message_roles".into(), json!(roles));
            fields.insert("prompt_chars".into(), json!(content_chars));
        }
        if let Some(tools) = req.get("tools").and_then(|v| v.as_array())
            && !tools.is_empty()
        {
            fields.insert("tools_defined".into(), json!(tools.len()));
            let names: Vec<&str> = tools
                .iter()
                .filter_map(|t| {
                    t.get("function")
                        .and_then(|f| f.get("name"))
                        .or_else(|| t.get("name"))
                        .and_then(|v| v.as_str())
                })
                .collect();
            if !names.is_empty() {
                fields.insert("tool_names".into(), json!(names));
            }
        }
        let prompt = match req.get("chat_context") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(obj @ Value::Object(_)) => obj
                .get("text")
                .or_else(|| obj.get("chatPrompt"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            _ => None,
        };
        if let Some(p) = prompt
            && !p.is_empty()
        {
            let preview: String = p.chars().take(160).collect();
            fields.insert("user_prompt".into(), json!(preview));
        }
    }

    let sse = response_codec
        .filter(|rc| rc.kind == "sse_json_envelope")
        .and_then(|rc| reassemble_envelope_sse(inp.resp_body, rc));
    let resp_json = if sse.is_none() {
        serde_json::from_slice::<Value>(inp.resp_body).ok()
    } else {
        None
    };

    if let Some(ref s) = sse {
        if let Some(m) = s.get("model").and_then(|v| v.as_str())
            && !m.is_empty()
            && !fields.contains_key("model")
        {
            fields.insert("model".into(), json!(m));
        }
        if let Some(n) = s.get("sse_events") {
            fields.insert("sse_events".into(), n.clone());
        }
        if let Some(tc) = s.get("tool_calls").and_then(|v| v.as_array())
            && !tc.is_empty()
        {
            fields.insert("tool_calls_count".into(), json!(tc.len()));
            let names: Vec<&str> = tc
                .iter()
                .filter_map(|t| t.get("name").and_then(|v| v.as_str()))
                .collect();
            fields.insert("called_tools".into(), json!(names));
        }
        if let Some(th) = s.get("thinking").and_then(|v| v.as_str())
            && !th.is_empty()
        {
            fields.insert("has_thinking".into(), json!(true));
        }
        if let Some(fr) = s
            .get("finish_reason")
            .and_then(|v| v.as_str())
            .filter(|x| !x.is_empty())
        {
            fields.insert("finish_reason".into(), json!(fr));
        }
        if let Some(u) = s.get("usage").filter(|v| !v.is_null()) {
            fields.insert("usage".into(), u.clone());
        }
        if let Some(ft) = s.get("first_token_ms").and_then(|v| v.as_u64()) {
            fields.insert("first_token_ms".into(), json!(ft));
        }
        if let Some(e) = s.get("upstream_error").filter(|v| !v.is_null()) {
            fields.insert("upstream_error".into(), e.clone());
        }
    } else if let Some(ref rj) = resp_json
        && let Some(chat) = rj.get("chat").and_then(|v| v.as_array())
    {
        fields.insert("models_listed".into(), json!(chat.len()));
    }

    let endpoint = inp.path.split('?').next().unwrap_or("/");
    let model = fields
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let sse_events = sse
        .as_ref()
        .and_then(|s| s.get("sse_events"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let messages = fields.get("messages").and_then(|v| v.as_u64()).unwrap_or(0);
    let summary = if sse_events > 0 && messages > 0 {
        format!("{dissector_name} · {model} · {messages} msgs → {sse_events} SSE events")
    } else if sse_events > 0 {
        format!("{dissector_name} SSE · {endpoint} · {sse_events} events")
    } else if let Some(bt) = fields.get("business_type").and_then(|v| v.as_str()) {
        format!("{dissector_name} · {endpoint} ({bt})")
    } else if let Some(cnt) = fields.get("models_listed").and_then(|v| v.as_u64()) {
        format!("{dissector_name} Catalog · {cnt} models")
    } else {
        format!("{dissector_name} · {endpoint}")
    };

    json!({
        "dissector": dissector_id,
        "protocol": protocol.unwrap_or(dissector_name),
        "category": category,
        "confidence": 0.95,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_request,
        "decoded_response": sse.or(resp_json).unwrap_or(Value::Null),
    })
}
