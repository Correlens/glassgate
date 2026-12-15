use crate::dissectors::DissectionInput;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub fn detect_provider(host: &str, path: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h.contains("api.anthropic.com") {
        "anthropic"
    } else if h.contains("api.mistral.ai") || h.contains("mistral.ai") {
        "mistral"
    } else if h.contains("kimi.com") || h.contains("moonshot.") {
        "kimi"
    } else if h.contains("tokenharbor.ai") {
        "tokenharbor"
    } else if h.contains("api.x.ai") {
        "xai"
    } else if h.contains("chatgpt.com") {
        if p.contains("/codex") {
            "chatgpt_codex"
        } else {
            "chatgpt"
        }
    } else if h.contains("multica") {
        "multica"
    } else if h.contains("openrouter.ai") {
        "openrouter"
    } else if h.contains("generativelanguage.googleapis.com")
        || h.contains("cloudcode-pa.googleapis.com")
        || h.contains("aicode.googleapis.com")
        || h.contains("aiplatform.googleapis.com")
    {
        "gemini"
    } else if h.contains("api.openai.com") {
        "openai"
    } else if h.contains("experientiallabs.ai") {
        "experientiallabs"
    } else {
        "llm_generic"
    }
}

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    let rct = inp.resp_content_type.to_ascii_lowercase();

    // Known LLM inference hosts
    if h.contains("generativelanguage.googleapis.com")
        || h.contains("cloudcode-pa.googleapis.com")
        || h.contains("aicode.googleapis.com")
        || h.contains("aiplatform.googleapis.com")
        || h.contains("api.openai.com")
        || h.contains("api.anthropic.com")
        || h.contains("openrouter.ai")
        || h.contains("api.mistral.ai")
        || h.contains("api.kimi.com")
        || h.contains("code.kimi.com")
        || h.contains("api.moonshot.")
        || h.contains("tokenharbor.ai")
        || h.contains("api.x.ai")
        || h.contains("multica")
        || h.contains("api.experientiallabs.ai")
    {
        return true;
    }

    // ChatGPT / Codex backend inference endpoints (avoid hijacking chatgpt.com static assets or ab.chatgpt.com OTLP)
    if h == "chatgpt.com"
        && (p.contains("/backend-api/codex")
            || p.contains("/backend-api/conversation")
            || p.contains("/responses"))
    {
        return true;
    }

    // Standard LLM API URL paths across any custom gateway/proxy
    if p.contains("generatecontent")
        || p.contains("/chat/completions")
        || p.contains("/v1/messages")
        || p.contains("/v1/responses")
        || p.contains("/backend-api/codex/responses")
        || p.contains(":rawpredict")
        || p.contains(":streamrawpredict")
    {
        return true;
    }

    // Only claim generic text/event-stream if payload actually contains LLM SSE signatures
    if rct.contains("text/event-stream")
        && let Ok(s) = std::str::from_utf8(&inp.resp_body[..inp.resp_body.len().min(4096)])
            && (s.contains("\"choices\"")
                || s.contains("content_block_delta")
                || s.contains("response.output_text.delta")
                || s.contains("\"candidates\"")
                || s.contains("message_start"))
            {
                return true;
            }
    false
}

#[derive(Default)]
struct PartialToolCall {
    id: String,
    name: String,
    args_buf: String,
}

fn reassemble_sse(raw: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(raw).ok()?;
    if !text.contains("data:") {
        return None;
    }
    let mut event_count: usize = 0;
    let mut sse_format = "openai";
    let mut assistant_text = String::new();
    let mut thinking_text = String::new();
    let mut tool_calls: Vec<Value> = Vec::new();
    let mut model = String::new();
    let mut finish_reason = String::new();
    let mut usage: Option<Value> = None;

    // Track Anthropic content blocks by index (supports interleaved text, thinking, tool_use)
    let mut anthropic_blocks: BTreeMap<usize, PartialToolCall> = BTreeMap::new();
    let mut anthropic_usage = Map::new();

    // Track OpenAI / Mistral / Kimi / xAI streaming tool_calls by index
    let mut openai_tools: BTreeMap<usize, PartialToolCall> = BTreeMap::new();

    // Track OpenAI / Codex Responses API function_call items by item_id/output_index
    let mut responses_tools: BTreeMap<String, PartialToolCall> = BTreeMap::new();

    let mut current_event = String::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_event.clear();
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            current_event = ev.trim().to_string();
            continue;
        }
        let Some(payload) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        let Ok(j) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        event_count += 1;

        let ev_type = j
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or(current_event.as_str());

        // --- 1. Anthropic Messages SSE ---
        match ev_type {
            "message_start" => {
                sse_format = "anthropic";
                if let Some(msg) = j.get("message") {
                    if let Some(m) = msg.get("model").and_then(|v| v.as_str())
                        && model.is_empty() {
                            model = m.to_string();
                        }
                    if let Some(u) = msg.get("usage").and_then(|v| v.as_object()) {
                        for (k, v) in u {
                            anthropic_usage.insert(k.clone(), v.clone());
                        }
                    }
                }
                continue;
            }
            "content_block_start" => {
                sse_format = "anthropic";
                let idx = j.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(cb) = j.get("content_block") {
                    let cb_type = cb.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if cb_type == "tool_use" {
                        let id = cb
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let name = cb
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        anthropic_blocks.insert(
                            idx,
                            PartialToolCall {
                                id,
                                name,
                                args_buf: String::new(),
                            },
                        );
                    } else if cb_type == "text" {
                        if let Some(t) = cb.get("text").and_then(|v| v.as_str()) {
                            assistant_text.push_str(t);
                        }
                    } else if cb_type == "thinking"
                        && let Some(t) = cb.get("thinking").and_then(|v| v.as_str()) {
                            thinking_text.push_str(t);
                        }
                }
                continue;
            }
            "content_block_delta" => {
                sse_format = "anthropic";
                let idx = j.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(delta) = j.get("delta") {
                    let dtype = delta.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    match dtype {
                        "text_delta" => {
                            if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                assistant_text.push_str(t);
                            }
                        }
                        "thinking_delta" => {
                            if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                                thinking_text.push_str(t);
                            }
                        }
                        "input_json_delta" => {
                            if let Some(pj) = delta.get("partial_json").and_then(|v| v.as_str()) {
                                anthropic_blocks
                                    .entry(idx)
                                    .or_default()
                                    .args_buf
                                    .push_str(pj);
                            }
                        }
                        _ => {
                            if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                assistant_text.push_str(t);
                            }
                            if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                                thinking_text.push_str(t);
                            }
                        }
                    }
                }
                continue;
            }
            "content_block_stop" => {
                sse_format = "anthropic";
                let idx = j.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(tb) = anthropic_blocks.remove(&idx) {
                    let parsed_input = serde_json::from_str::<Value>(&tb.args_buf)
                        .unwrap_or_else(|_| json!(tb.args_buf));
                    tool_calls.push(json!({
                        "type": "tool_use",
                        "id": tb.id,
                        "name": tb.name,
                        "input": parsed_input,
                    }));
                }
                continue;
            }
            "message_delta" => {
                sse_format = "anthropic";
                if let Some(sr) = j
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(|v| v.as_str())
                {
                    finish_reason = sr.to_string();
                }
                if let Some(u) = j.get("usage").and_then(|v| v.as_object()) {
                    for (k, v) in u {
                        anthropic_usage.insert(k.clone(), v.clone());
                    }
                }
                continue;
            }
            "message_stop" => {
                sse_format = "anthropic";
                continue;
            }
            _ => {}
        }

        // --- 2. OpenAI / ChatGPT Codex Responses API SSE ---
        if ev_type.starts_with("response.") {
            sse_format = "responses_api";
            match ev_type {
                "response.created" | "response.in_progress" => {
                    if let Some(m) = j
                        .get("response")
                        .and_then(|r| r.get("model"))
                        .and_then(|v| v.as_str())
                        && model.is_empty() {
                            model = m.to_string();
                        }
                }
                "response.output_text.delta" => {
                    if let Some(d) = j.get("delta").and_then(|v| v.as_str()) {
                        assistant_text.push_str(d);
                    }
                }
                "response.reasoning_summary_text.delta" | "response.reasoning.delta" => {
                    if let Some(d) = j.get("delta").and_then(|v| v.as_str()) {
                        thinking_text.push_str(d);
                    }
                }
                "response.output_item.added" => {
                    if let Some(item) = j.get("item") {
                        let itype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if itype == "function_call" || itype == "custom_tool_call" {
                            let key = item
                                .get("id")
                                .or_else(|| item.get("call_id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("call_0")
                                .to_string();
                            responses_tools.insert(
                                key.clone(),
                                PartialToolCall {
                                    id: item
                                        .get("call_id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or(&key)
                                        .to_string(),
                                    name: item
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                    args_buf: String::new(),
                                },
                            );
                        }
                    }
                }
                "response.function_call_arguments.delta" => {
                    let key = j
                        .get("item_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("call_0")
                        .to_string();
                    if let Some(d) = j.get("delta").and_then(|v| v.as_str()) {
                        responses_tools.entry(key).or_default().args_buf.push_str(d);
                    }
                }
                "response.output_item.done" => {
                    if let Some(item) = j.get("item") {
                        let itype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if itype == "function_call" || itype == "custom_tool_call" {
                            let key = item
                                .get("id")
                                .or_else(|| item.get("call_id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("call_0");
                            let partial = responses_tools.remove(key);
                            let args_str = item
                                .get("arguments")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                                .or_else(|| partial.as_ref().map(|p| p.args_buf.clone()))
                                .unwrap_or_default();
                            let parsed_args = serde_json::from_str::<Value>(&args_str)
                                .unwrap_or_else(|_| json!(args_str));
                            tool_calls.push(json!({
                                "type": itype,
                                "id": item.get("call_id").or_else(|| item.get("id")).and_then(|v| v.as_str()).unwrap_or(key),
                                "name": item.get("name").and_then(|v| v.as_str()).unwrap_or(partial.as_ref().map(|p| p.name.as_str()).unwrap_or("")),
                                "arguments": parsed_args,
                            }));
                        }
                    }
                }
                "response.completed" | "response.incomplete" | "response.failed" => {
                    if let Some(resp) = j.get("response") {
                        if let Some(m) = resp.get("model").and_then(|v| v.as_str())
                            && model.is_empty() {
                                model = m.to_string();
                            }
                        if let Some(st) = resp.get("status").and_then(|v| v.as_str()) {
                            finish_reason = st.to_string();
                        }
                        if let Some(u) = resp.get("usage") {
                            usage = Some(u.clone());
                        }
                    }
                }
                _ => {}
            }
            continue;
        }

        // --- 3. OpenAI / Mistral / Kimi / xAI / TokenHarbor / OpenRouter Chat Completions SSE ---
        if let Some(m) = j.get("model").and_then(|v| v.as_str())
            && model.is_empty() {
                model = m.to_string();
            }
        if let Some(u) = j.get("usage").filter(|v| !v.is_null()) {
            usage = Some(u.clone());
        }
        if let Some(choices) = j.get("choices").and_then(|v| v.as_array()) {
            for c in choices {
                if let Some(fr) = c.get("finish_reason").and_then(|v| v.as_str()) {
                    finish_reason = fr.to_string();
                }
                if let Some(delta) = c.get("delta") {
                    if let Some(t) = delta.get("content").and_then(|v| v.as_str()) {
                        assistant_text.push_str(t);
                    }
                    if let Some(t) = delta
                        .get("reasoning_content")
                        .or_else(|| delta.get("reasoning"))
                        .and_then(|v| v.as_str())
                    {
                        thinking_text.push_str(t);
                    }
                    if let Some(tc_arr) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                        for tc in tc_arr {
                            let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                            let entry = openai_tools.entry(idx).or_default();
                            if let Some(id) = tc.get("id").and_then(|v| v.as_str())
                                && !id.is_empty() {
                                    entry.id = id.to_string();
                                }
                            if let Some(func) = tc.get("function") {
                                if let Some(n) = func.get("name").and_then(|v| v.as_str())
                                    && !n.is_empty() {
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

        // --- 4. Gemini / Cloud Code streaming response ---
        let root = j.get("response").unwrap_or(&j);
        if let Some(m) = root.get("modelVersion").and_then(|v| v.as_str()) {
            sse_format = "gemini";
            if model.is_empty() {
                model = m.to_string();
            }
        }
        if let Some(u) = root.get("usageMetadata") {
            usage = Some(u.clone());
        }
        if let Some(cands) = root.get("candidates").and_then(|v| v.as_array()) {
            sse_format = "gemini";
            for cand in cands {
                if let Some(fr) = cand.get("finishReason").and_then(|v| v.as_str()) {
                    finish_reason = fr.to_string();
                }
                if let Some(parts) = cand
                    .get("content")
                    .and_then(|c| c.get("parts"))
                    .and_then(|p| p.as_array())
                {
                    for part in parts {
                        let is_thought = part
                            .get("thought")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                            if is_thought {
                                thinking_text.push_str(t);
                            } else {
                                assistant_text.push_str(t);
                            }
                        }
                        if let Some(fc) = part.get("functionCall") {
                            tool_calls.push(fc.clone());
                        }
                    }
                }
            }
        }
    }

    // Flush any remaining open streaming tool call buffers
    for (_idx, tb) in anthropic_blocks {
        let parsed =
            serde_json::from_str::<Value>(&tb.args_buf).unwrap_or_else(|_| json!(tb.args_buf));
        tool_calls.push(json!({ "type": "tool_use", "id": tb.id, "name": tb.name, "input": parsed }));
    }
    for (_idx, tb) in openai_tools {
        let parsed =
            serde_json::from_str::<Value>(&tb.args_buf).unwrap_or_else(|_| json!(tb.args_buf));
        tool_calls.push(json!({ "type": "function", "id": tb.id, "name": tb.name, "arguments": parsed }));
    }
    for (_k, tb) in responses_tools {
        let parsed =
            serde_json::from_str::<Value>(&tb.args_buf).unwrap_or_else(|_| json!(tb.args_buf));
        tool_calls.push(json!({ "type": "function_call", "id": tb.id, "name": tb.name, "arguments": parsed }));
    }
    if usage.is_none() && !anthropic_usage.is_empty() {
        usage = Some(Value::Object(anthropic_usage));
    }

    if event_count == 0 {
        return None;
    }
    Some(json!({
        "sse_format": sse_format,
        "sse_events": event_count,
        "model": model,
        "finish_reason": finish_reason,
        "assistant_text": assistant_text,
        "thinking": thinking_text,
        "tool_calls": tool_calls,
        "usage": usage,
    }))
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let provider = detect_provider(inp.host, inp.path);
    let req_json = serde_json::from_slice::<Value>(inp.req_body).ok();
    let sse = reassemble_sse(inp.resp_body);
    let resp_json = if sse.is_some() {
        None
    } else {
        serde_json::from_slice::<Value>(inp.resp_body).ok()
    };

    let mut model = req_json
        .as_ref()
        .and_then(|j| {
            j.get("model")
                .or_else(|| j.get("request").and_then(|r| r.get("model")))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("")
        .to_string();
    if model.is_empty() {
        if let Some(ref s) = sse {
            model = s
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
        } else if let Some(ref rj) = resp_json {
            model = rj
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
        }
    }

    let msg_count = req_json
        .as_ref()
        .and_then(|j| {
            j.get("messages")
                .or_else(|| j.get("input"))
                .or_else(|| j.get("contents"))
                .or_else(|| j.get("request").and_then(|r| r.get("contents")))
                .and_then(|v| v.as_array())
                .map(|a| a.len())
        })
        .unwrap_or(0);

    let tool_defs = req_json
        .as_ref()
        .and_then(|j| j.get("tools").and_then(|v| v.as_array()).map(|a| a.len()))
        .unwrap_or(0);

    let reasoning_effort = req_json.as_ref().and_then(|j| {
        j.get("reasoning_effort")
            .or_else(|| j.get("reasoning").and_then(|r| r.get("effort")))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    });

    let mut fields = Map::new();
    fields.insert("provider".into(), json!(provider));
    if !model.is_empty() {
        fields.insert("model".into(), json!(model));
    }
    if msg_count > 0 {
        fields.insert("messages".into(), json!(msg_count));
    }
    if tool_defs > 0 {
        fields.insert("tools_defined".into(), json!(tool_defs));
    }
    if let Some(ref eff) = reasoning_effort {
        fields.insert("reasoning_effort".into(), json!(eff));
    }
    if let Some(ref s) = sse {
        if let Some(sf) = s.get("sse_format").and_then(|v| v.as_str()) {
            fields.insert("sse_format".into(), json!(sf));
        }
        if let Some(n) = s.get("sse_events") {
            fields.insert("sse_events".into(), n.clone());
        }
        if let Some(tc) = s.get("tool_calls").and_then(|v| v.as_array())
            && !tc.is_empty() {
                fields.insert("tool_calls_count".into(), json!(tc.len()));
            }
        if let Some(th) = s.get("thinking").and_then(|v| v.as_str())
            && !th.is_empty() {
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
    } else if let Some(ref rj) = resp_json
        && let Some(u) = rj
            .get("usage")
            .or_else(|| rj.get("usageMetadata"))
            .filter(|v| !v.is_null())
        {
            fields.insert("usage".into(), u.clone());
        }

    let summary = if !model.is_empty() && sse.is_some() {
        let ev = sse
            .as_ref()
            .and_then(|s| s.get("sse_events"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        format!("LLM Stream [{provider}] · {model} ({ev} SSE events)")
    } else if !model.is_empty() {
        format!("LLM API [{provider}] · {model} ({msg_count} msgs)")
    } else if sse.is_some() {
        format!("LLM SSE Stream [{provider}]")
    } else {
        format!(
            "LLM API [{provider}] · {}",
            inp.path.split('?').next().unwrap_or("/")
        )
    };

    let path = inp.path.split('?').next().unwrap_or(inp.path).to_ascii_lowercase();
    let inference = ["chat/completions", "responses", "messages", "generatecontent", "rawpredict", "conversation"].iter().any(|p| path.contains(p))
        || req_json.as_ref().is_some_and(|j| j.get("messages").is_some() || j.get("contents").is_some() || j.get("input").is_some()) || sse.is_some();
    let operation = if inference { "inference" } else if path.contains("quota") { "quota" } else if path.contains("models") { "models" } else { "metadata" };
    json!({
        "operation": operation,
        "dissector": "llm_api",
        "protocol": if sse.is_some() { "LLM API (SSE)" } else { "LLM API" },
        "category": if inference { "ai_inference" } else { "ai_metadata" },
        "confidence": 0.95,
        "summary": summary,
        "fields": fields,
        "decoded_request": req_json.unwrap_or(Value::Null),
        "decoded_response": sse.or(resp_json).unwrap_or(Value::Null),
    })
}
