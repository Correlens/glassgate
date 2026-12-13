use crate::dissectors::DissectionInput;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// Standard base64 alphabet used by the Qoder client before permutation.
const QODER_STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// Qoder "Encode=1" alphabet: each standard base64 character is substituted 1:1.
const QODER_CUSTOM_B64: &[u8; 64] = b"_doRTgHZBKcGVjlvpC,@aFSx#DPuNJme&i*MzLOEn)sUrthbf%Y^w.(kIQyXqWA!";

/// Compile-time O(1) lookup table: custom alphabet byte -> standard base64 byte (0 = invalid).
const QODER_CUSTOM_TO_STD: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 64 {
        table[QODER_CUSTOM_B64[i] as usize] = QODER_STD_B64[i];
        i += 1;
    }
    table[b'$' as usize] = b'=';
    table
};

/// Heuristic: does this body look like a Qoder Encode=1 payload?
/// Every byte must be part of the custom alphabet or the '$' padding marker (O(1) per byte).
pub fn looks_qoder_encoded(body: &[u8]) -> bool {
    if body.len() < 4 {
        return false;
    }
    body.iter().all(|&b| QODER_CUSTOM_TO_STD[b as usize] != 0)
}

/// Decode a Qoder Encode=1 body:
/// 1. un-substitute the custom base64 alphabet ('=' is written as '$'),
/// 2. undo the thirds rotation (last third + middle + first third on the wire),
/// 3. base64-decode, and 4. transparently zstd-decompress when the payload is zstd.
pub fn decode_qoder_body(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.is_empty() {
        return Err("empty body".to_string());
    }
    let mut mapped = Vec::with_capacity(body.len());
    for &b in body {
        let std_b = QODER_CUSTOM_TO_STD[b as usize];
        if std_b == 0 {
            return Err(format!("byte 0x{:02x} outside Qoder alphabet", b));
        }
        mapped.push(std_b);
    }
    let n = mapped.len();
    let third = n / 3;
    // Wire layout: A = S[n-third..], B = S[third..n-third], C = S[..third]
    let mut original = Vec::with_capacity(n);
    original.extend_from_slice(&mapped[n - third..]);
    original.extend_from_slice(&mapped[third..n - third]);
    original.extend_from_slice(&mapped[..third]);
    let decoded = B64
        .decode(&original)
        .map_err(|e| format!("base64 stage: {e}"))?;
    // Some Qoder builds zstd-compress the JSON before the alphabet stage.
    if decoded.len() >= 4 && decoded[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return zstd::stream::decode_all(&decoded[..]).map_err(|e| format!("zstd stage: {e}"));
    }
    Ok(decoded)
}

/// Decode the `Authorization: Bearer COSY.<base64 payload>.<md5>` token envelope.
/// The inner `info` is AES-128-CBC ciphertext whose key is RSA-wrapped in
/// `cosy-key`, so it stays opaque — everything else is plaintext JSON.
fn decode_cosy_token(auth: &str) -> Option<Value> {
    let payload_b64 = auth
        .strip_prefix("Bearer COSY.")
        .or_else(|| auth.strip_prefix("bearer COSY."))?
        .split('.')
        .next()?;
    let raw = B64.decode(payload_b64).ok()?;
    let mut payload = serde_json::from_slice::<Value>(&raw).ok()?;
    if let Some(obj) = payload.as_object_mut() {
        if let Some(info) = obj.get("info").and_then(|v| v.as_str()) {
            if !info.is_empty() {
                obj.insert(
                    "info".to_string(),
                    json!({ "encrypted": true, "note": "AES-128-CBC, key in cosy-key (RSA-wrapped)" }),
                );
            }
        }
    }
    Some(payload)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

#[derive(Default)]
struct PartialToolCall {
    id: String,
    name: String,
    args_buf: String,
}

/// Reassemble Qoder's SSE envelope stream. Each frame is
/// `data:{"headers":{...},"body":"<OpenAI chat chunk JSON>","statusCode":200,...}`
/// plus optional `event:finish` markers, a timing metadata frame, and `[DONE]`.
fn reassemble_qoder_sse(raw: &[u8]) -> Option<Value> {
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
    let mut current_event = String::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_event.clear();
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            current_event = ev.trim().to_string();
            if !event_types.contains(&current_event) {
                event_types.push(current_event.clone());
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

        // Timing metadata frame (firstTokenDuration/totalDuration/serverDuration)
        if envelope.get("firstTokenDuration").is_some() {
            first_token_ms = envelope
                .get("firstTokenDuration")
                .and_then(|v| v.as_u64())
                .or(first_token_ms);
            total_duration_ms = envelope.get("totalDuration").and_then(|v| v.as_u64());
            server_duration_ms = envelope.get("serverDuration").and_then(|v| v.as_u64());
            continue;
        }

        // Standard Qoder envelope: the chat chunk hides in the string field "body".
        let body_str = envelope.get("body").and_then(|v| v.as_str());
        if body_str == Some("[DONE]") {
            saw_done = true;
            continue;
        }
        let (chunk, status) = if let Some(body) = body_str {
            let status = envelope
                .get("statusCodeValue")
                .and_then(|v| v.as_u64())
                .unwrap_or(200);
            (serde_json::from_str::<Value>(body).ok(), status)
        } else if envelope.get("choices").is_some() {
            // Some gateway builds emit bare OpenAI chunks without the envelope.
            (Some(envelope.clone()), 200)
        } else {
            (None, 200)
        };
        if status != 200 {
            let snippet = envelope
                .get("body")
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

        if let Some(m) = chunk.get("model").and_then(|v| v.as_str()) {
            if model.is_empty() {
                model = m.to_string();
            }
        }
        if let Some(i) = chunk.get("id").and_then(|v| v.as_str()) {
            if chat_id.is_empty() {
                chat_id = i.to_string();
            }
        }
        if let Some(u) = chunk.get("usage").filter(|v| !v.is_null()) {
            usage = Some(u.clone());
        }
        if let Some(choices) = chunk.get("choices").and_then(|v| v.as_array()) {
            for choice in choices {
                if let Some(fr) = choice.get("finish_reason").and_then(|v| v.as_str()) {
                    if !fr.is_empty() {
                        finish_reason = fr.to_string();
                    }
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
                        if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                            if !id.is_empty() {
                                entry.id = id.to_string();
                            }
                        }
                        if let Some(func) = tc.get("function") {
                            if let Some(n) = func.get("name").and_then(|v| v.as_str()) {
                                if !n.is_empty() {
                                    entry.name.push_str(n);
                                }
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
        "sse_format": "qoder_cosy_envelope",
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

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    // ARMS/APM telemetry on qoder.sh hosts is protobuf, not Cosy — leave it to the OTLP/Clearcut paths.
    if p.starts_with("/apm/") {
        return false;
    }
    let has_cosy = inp.req_headers.iter().any(|(k, v)| {
        k.to_ascii_lowercase().starts_with("cosy-")
            || (k.eq_ignore_ascii_case("authorization")
                && v.to_ascii_lowercase().starts_with("bearer cosy."))
    });
    let is_qoder = h.contains("qoder.");
    if p.starts_with("/algo/api/") && (is_qoder || has_cosy) {
        return true;
    }
    if has_cosy {
        return true;
    }
    is_qoder && (p.contains("encode=1") || looks_qoder_encoded(inp.req_body))
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let mut fields = Map::new();
    fields.insert("provider".to_string(), json!("qoder"));

    // --- Cosy transport headers & token envelope ---
    let auth = header_value(inp.req_headers, "authorization");
    if let Some(token) = decode_cosy_token(auth) {
        for key in ["cosyVersion", "ideVersion", "version", "requestId"] {
            if let Some(v) = token.get(key).and_then(|v| v.as_str()) {
                if !v.is_empty() {
                    fields.insert(
                        if key == "cosyVersion" { "cosy_version".into() }
                        else if key == "ideVersion" { "ide_version".into() }
                        else if key == "requestId" { "cosy_request_id".into() }
                        else { "cosy_payload_version".into() },
                        json!(v),
                    );
                }
            }
        }
        fields.insert("cosy_token".to_string(), token);
    }
    let cosy_headers = [
        ("cosy-version", "cosy_version"),
        ("cosy-user", "cosy_user"),
        ("cosy-machineid", "cosy_machine_id"),
        ("cosy-machinetoken", "cosy_machine_token"),
        ("cosy-machinecode", "cosy_machine_code"),
        ("cosy-machinehostname", "cosy_machine_hostname"),
        ("cosy-machineos", "cosy_machine_os"),
        ("cosy-machinetype", "cosy_machine_type"),
        ("cosy-clienttype", "cosy_client_type"),
        ("cosy-clientip", "cosy_client_ip"),
        ("cosy-data-policy", "cosy_data_policy"),
        ("cosy-organization-id", "cosy_organization_id"),
    ];
    for (header, field) in cosy_headers {
        let v = header_value(inp.req_headers, header);
        if !v.is_empty() {
            fields.insert(field.to_string(), json!(v));
        }
    }
    let model_key = header_value(inp.req_headers, "x-model-key");
    if !model_key.is_empty() {
        fields.insert("model".to_string(), json!(model_key));
    }
    let model_source = header_value(inp.req_headers, "x-model-source");
    if !model_source.is_empty() {
        fields.insert("model_source".to_string(), json!(model_source));
    }

    // --- Decode the Encode=1 request body ---
    let mut decoded_request: Value = Value::Null;
    let mut payload_json: Option<Value> = None;
    if looks_qoder_encoded(inp.req_body) {
        fields.insert("body_encoding".to_string(), json!("qoder_base64x (Encode=1)"));
        match decode_qoder_body(inp.req_body) {
            Ok(plain) => {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&plain) {
                    // business/finish & codebase sync wrap a stringified JSON payload
                    let unwrapped = parsed
                        .get("payload")
                        .and_then(|v| v.as_str())
                        .and_then(|s| serde_json::from_str::<Value>(s).ok());
                    if let Some(ref inner) = unwrapped {
                        fields.insert("nested_payload".to_string(), inner.clone());
                    }
                    payload_json = Some(parsed.clone());
                    decoded_request = json!({
                        "encode_version": parsed.get("encodeVersion").cloned().unwrap_or(Value::Null),
                        "payload": unwrapped.unwrap_or_else(|| parsed.clone()),
                    });
                } else {
                    fields.insert(
                        "decode_error".to_string(),
                        json!("decoded body is not valid JSON"),
                    );
                }
            }
            Err(e) => {
                fields.insert("decode_error".to_string(), json!(e));
            }
        }
    } else if inp.req_body.first() == Some(&b'{') {
        // Rare: an un-encoded Qoder JSON body (e.g. future builds dropping Encode=1)
        if let Ok(parsed) = serde_json::from_slice::<Value>(inp.req_body) {
            payload_json = Some(parsed.clone());
            decoded_request = parsed.clone();
        }
    }

    // --- Request payload semantics (agent chat) ---
    if let Some(ref req) = payload_json {
        if let Some(task) = req.get("chat_task").and_then(|v| v.as_str()) {
            fields.insert("chat_task".to_string(), json!(task));
        }
        if let Some(sess) = req.get("session_id").and_then(|v| v.as_str()) {
            fields.insert("session_id".to_string(), json!(sess));
        }
        if let Some(st) = req.get("session_type").and_then(|v| v.as_str()) {
            fields.insert("session_type".to_string(), json!(st));
        }
        if let Some(agent) = req.get("agent_id").and_then(|v| v.as_str()) {
            fields.insert("agent_id".to_string(), json!(agent));
        }
        if let Some(task) = req.get("task_id").and_then(|v| v.as_str()) {
            fields.insert("task_id".to_string(), json!(task));
        }
        if let Some(ut) = req.get("aliyun_user_type").and_then(|v| v.as_str()) {
            fields.insert("aliyun_user_type".to_string(), json!(ut));
        }
        if let Some(max) = req
            .get("parameters")
            .and_then(|p| p.get("max_tokens").or_else(|| p.get("max_new_tokens")))
            .and_then(|v| v.as_u64())
        {
            fields.insert("max_tokens".to_string(), json!(max));
        }
        if let Some(business) = req.get("business") {
            if let Some(bt) = business.get("type").and_then(|v| v.as_str()) {
                fields.insert("business_type".to_string(), json!(bt));
            }
            if let Some(prod) = business.get("product").and_then(|v| v.as_str()) {
                fields.insert("product".to_string(), json!(prod));
            }
        }
        // Model: model_config.key is authoritative when present
        if let Some(key) = req
            .get("model_config")
            .and_then(|m| m.get("key"))
            .and_then(|v| v.as_str())
        {
            if !key.is_empty() {
                fields.insert("model".to_string(), json!(key));
            }
        }
        if let Some(messages) = req.get("messages").and_then(|v| v.as_array()) {
            fields.insert("messages".to_string(), json!(messages.len()));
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
            fields.insert("message_roles".to_string(), json!(roles));
            fields.insert("prompt_chars".to_string(), json!(content_chars));
        }
        if let Some(tools) = req.get("tools").and_then(|v| v.as_array()) {
            if !tools.is_empty() {
                fields.insert("tools_defined".to_string(), json!(tools.len()));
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
                    fields.insert("tool_names".to_string(), json!(names));
                }
            }
        }
        // The user prompt rides in chat_context (string in IDE builds, object in CLI builds)
        let prompt = match req.get("chat_context") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(obj @ Value::Object(_)) => obj
                .get("text")
                .or_else(|| obj.get("chatPrompt"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            _ => None,
        };
        if let Some(p) = prompt {
            if !p.is_empty() {
                let chars: Vec<char> = p.chars().collect();
                let preview: String = chars.into_iter().take(160).collect();
                fields.insert("user_prompt".to_string(), json!(preview));
            }
        }
    }

    // --- Response: SSE envelope stream or plain JSON ---
    let sse = reassemble_qoder_sse(inp.resp_body);
    let resp_json = if sse.is_none() {
        serde_json::from_slice::<Value>(inp.resp_body).ok()
    } else {
        None
    };
    if let Some(ref s) = sse {
        if let Some(m) = s.get("model").and_then(|v| v.as_str()) {
            if !m.is_empty() && !fields.contains_key("model") {
                fields.insert("model".to_string(), json!(m));
            }
        }
        if let Some(n) = s.get("sse_events") {
            fields.insert("sse_events".to_string(), n.clone());
        }
        if let Some(tc) = s.get("tool_calls").and_then(|v| v.as_array()) {
            if !tc.is_empty() {
                fields.insert("tool_calls_count".to_string(), json!(tc.len()));
                let names: Vec<&str> = tc
                    .iter()
                    .filter_map(|t| t.get("name").and_then(|v| v.as_str()))
                    .collect();
                fields.insert("called_tools".to_string(), json!(names));
            }
        }
        if let Some(th) = s.get("thinking").and_then(|v| v.as_str()) {
            if !th.is_empty() {
                fields.insert("has_thinking".to_string(), json!(true));
            }
        }
        if let Some(fr) = s
            .get("finish_reason")
            .and_then(|v| v.as_str())
            .filter(|x| !x.is_empty())
        {
            fields.insert("finish_reason".to_string(), json!(fr));
        }
        if let Some(u) = s.get("usage").filter(|v| !v.is_null()) {
            fields.insert("usage".to_string(), u.clone());
        }
        if let Some(ft) = s.get("first_token_ms").and_then(|v| v.as_u64()) {
            fields.insert("first_token_ms".to_string(), json!(ft));
        }
        if let Some(e) = s.get("upstream_error").filter(|v| !v.is_null()) {
            fields.insert("upstream_error".to_string(), e.clone());
        }
    } else if let Some(ref rj) = resp_json {
        if let Some(chat) = rj.get("chat").and_then(|v| v.as_array()) {
            fields.insert("models_listed".to_string(), json!(chat.len()));
        }
    }

    // --- Summary ---
    let endpoint = inp
        .path
        .split('?')
        .next()
        .unwrap_or("/")
        .trim_start_matches("/algo/api/v2/service/pro/")
        .to_string();
    let model = fields
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let sse_events = sse
        .as_ref()
        .and_then(|s| s.get("sse_events"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let messages = fields
        .get("messages")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let summary = if inp.path.contains("agent_chat_generation") {
        format!("Qoder Cosy Agent Chat · {model} · {messages} msgs → {sse_events} SSE events")
    } else if sse_events > 0 {
        format!("Qoder Cosy SSE · {endpoint} · {sse_events} events")
    } else if let Some(bt) = fields.get("business_type").and_then(|v| v.as_str()) {
        format!("Qoder Cosy Telemetry · {endpoint} ({bt})")
    } else if fields.contains_key("models_listed") {
        format!(
            "Qoder Cosy Model Catalog · {} models",
            fields.get("models_listed").and_then(|v| v.as_u64()).unwrap_or(0)
        )
    } else {
        format!("Qoder Cosy API · {endpoint}")
    };

    json!({
        "dissector": "qoder_cosy",
        "protocol": "Qoder Cosy (Encode=1)",
        "category": "ai_inference",
        "confidence": 0.95,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_request,
        "decoded_response": sse.or(resp_json).unwrap_or(Value::Null),
    })
}
