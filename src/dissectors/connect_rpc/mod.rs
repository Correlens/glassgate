use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{SchemaMap, decode_protobuf_wire, maybe_gunzip};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrpcMethodSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let ct = inp.req_content_type.to_ascii_lowercase();
    let rct = inp.resp_content_type.to_ascii_lowercase();
    if ct.contains("connect+")
        || ct.contains("application/grpc")
        || rct.contains("connect+")
        || rct.contains("application/grpc")
    {
        return true;
    }
    // Connect-RPC style paths: /package.ServiceName/MethodName
    let path = inp.path.split('?').next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    segs.len() == 2 && segs[0].contains('.')
}

pub fn parse_frames_with_schema(
    data: &[u8],
    schema: Option<&SchemaMap>,
    root_msg: Option<&str>,
) -> Option<Vec<Value>> {
    if data.len() < 5 {
        return None;
    }
    let mut pos = 0usize;
    let mut frames = Vec::new();
    while pos + 5 <= data.len() {
        let flags = data[pos];
        if flags > 3 {
            return None;
        }
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
            as usize;
        let payload_start = pos.checked_add(5)?;
        let payload_end = payload_start.checked_add(len)?;
        if payload_end > data.len() {
            return None;
        }
        let raw = &data[payload_start..payload_end];
        pos = payload_end;

        let compressed = (flags & 0x01) != 0;
        let end_stream = (flags & 0x02) != 0;
        let (unpacked, _) = if compressed {
            maybe_gunzip(raw)
        } else {
            (raw.to_vec(), false)
        };

        let payload_val = if let Ok(s) = std::str::from_utf8(&unpacked) {
            if let Ok(j) = serde_json::from_str::<Value>(s.trim()) {
                j
            } else if let Some(pb) = decode_protobuf_wire(&unpacked, schema, root_msg, 0) {
                pb
            } else {
                json!(s)
            }
        } else if let Some(pb) = decode_protobuf_wire(&unpacked, schema, root_msg, 0) {
            pb
        } else {
            json!(format!(
                "0x{}",
                hex::encode(&unpacked[..unpacked.len().min(64)])
            ))
        };

        frames.push(json!({
            "flags": flags,
            "compressed": compressed,
            "end_stream": end_stream,
            "bytes": unpacked.len(),
            "payload": payload_val,
        }));
        if frames.len() >= 100 {
            break;
        }
    }
    if pos != data.len() || frames.is_empty() {
        return None;
    }
    Some(frames)
}

fn field_value<'a>(obj: &'a Value, name: &str) -> Option<&'a Value> {
    let m = obj.as_object()?;
    let prefix = format!("{name} [#");
    for (k, v) in m {
        if k == name || k.starts_with(&prefix) {
            return Some(v);
        }
    }
    None
}

fn event_summary(payload: &Value) -> Option<Value> {
    let mut out = Map::new();
    if let Some(job_id) = field_value(payload, "job_id") {
        out.insert("job_id".into(), job_id.clone());
    }
    if let Some(ev) = field_value(payload, "event") {
        if let Some(seq) = field_value(ev, "seq") {
            out.insert("seq".into(), seq.clone());
        }
        for kind in ["progress", "log", "result", "error", "cancel"] {
            if let Some(body) = field_value(ev, kind) {
                out.insert("event".into(), json!(kind));
                match kind {
                    "log" => {
                        if let Some(level) = field_value(body, "level") {
                            out.insert("log_level".into(), level.clone());
                        }
                        if let Some(msg) = field_value(body, "message") {
                            out.insert("log_message".into(), msg.clone());
                        }
                    }
                    "progress" => {
                        if let Some(it) = field_value(body, "iteration") {
                            out.insert("iteration".into(), it.clone());
                        }
                        if let Some(total) = field_value(body, "total_iterations") {
                            out.insert("total_iterations".into(), total.clone());
                        }
                        if let Some(msg) = field_value(body, "message") {
                            out.insert("progress_message".into(), msg.clone());
                        }
                    }
                    "result" => {
                        if let Some(sc) = field_value(body, "status_code") {
                            out.insert("status_code".into(), sc.clone());
                        }
                        if let Some(b) = field_value(body, "body") {
                            let preview = match b {
                                Value::String(s) => s.chars().take(500).collect::<String>(),
                                other => other.to_string().chars().take(500).collect::<String>(),
                            };
                            out.insert("result_body_preview".into(), json!(preview));
                        }
                    }
                    "error" => {
                        for (src, dst) in [
                            ("code", "error_code"),
                            ("message", "error_message"),
                            ("retryable", "retryable"),
                        ] {
                            if let Some(v) = field_value(body, src) {
                                out.insert(dst.into(), v.clone());
                            }
                        }
                    }
                    "cancel" => {
                        if let Some(reason) = field_value(body, "reason") {
                            out.insert("cancel_reason".into(), reason.clone());
                        }
                    }
                    _ => {}
                }
                break;
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

pub fn dissect_with_schema(
    inp: &DissectionInput<'_>,
    schema: Option<&SchemaMap>,
    grpc_methods: Option<&BTreeMap<String, GrpcMethodSpec>>,
    protocol_label: Option<&str>,
) -> Value {
    let path = inp.path.split('?').next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let service = segs.first().copied().unwrap_or("unknown");
    let method = segs.get(1).copied().unwrap_or("unknown");

    let method_spec = grpc_methods.and_then(|m| m.get(method));
    let req_root = method_spec.and_then(|s| s.request.as_deref());
    let resp_root = method_spec.and_then(|s| s.response.as_deref());

    let req_frames = parse_frames_with_schema(inp.req_body, schema, req_root);
    let resp_frames = parse_frames_with_schema(inp.resp_body, schema, resp_root);

    let req_frame_count = req_frames.as_ref().map(|v| v.len()).unwrap_or(0);
    let resp_frame_count = resp_frames.as_ref().map(|v| v.len()).unwrap_or(0);

    let mut summary = format!("{service}/{method}");
    if req_frame_count > 0 {
        summary.push_str(&format!(
            " ({req_frame_count} req frame{})",
            if req_frame_count == 1 { "" } else { "s" }
        ));
    }
    if resp_frame_count > 0 {
        summary.push_str(&format!(
            " ({resp_frame_count} resp frame{})",
            if resp_frame_count == 1 { "" } else { "s" }
        ));
    }

    let mut fields = Map::new();
    fields.insert("service".into(), json!(service));
    fields.insert("method".into(), json!(method));
    fields.insert("req_frames".into(), json!(req_frame_count));
    fields.insert("resp_frames".into(), json!(resp_frame_count));

    if schema.is_some() {
        fields.insert(
            "schema_messages".into(),
            json!({
                "request": req_root,
                "response": resp_root,
            }),
        );
        if let Some(ref frames) = req_frames {
            let summaries: Vec<Value> = frames
                .iter()
                .filter_map(|f| f.get("payload").and_then(event_summary))
                .collect();
            if !summaries.is_empty() {
                fields.insert("rpc_events".into(), Value::Array(summaries));
            }
        }
        if let Some(ref frames) = resp_frames
            && let Some(payload) = frames.first().and_then(|f| f.get("payload"))
            && let Some(obj) = payload.as_object()
        {
            let keys: Vec<String> = obj.keys().cloned().collect();
            fields.insert("response_fields".into(), json!(keys));
        }
    }

    let req_decoded = match req_frames {
        Some(frames) => Value::Array(frames),
        None => serde_json::from_slice::<Value>(inp.req_body)
            .ok()
            .or_else(|| decode_protobuf_wire(inp.req_body, schema, req_root, 0))
            .unwrap_or_else(|| json!(String::from_utf8_lossy(inp.req_body))),
    };
    let resp_decoded = match resp_frames {
        Some(frames) => Value::Array(frames),
        None => serde_json::from_slice::<Value>(inp.resp_body)
            .ok()
            .or_else(|| decode_protobuf_wire(inp.resp_body, schema, resp_root, 0))
            .unwrap_or_else(|| json!(String::from_utf8_lossy(inp.resp_body))),
    };

    let is_telemetry = service.to_ascii_lowercase().contains("analytics")
        || service.to_ascii_lowercase().contains("telemetry")
        || method.to_ascii_lowercase().contains("track");

    json!({
        "dissector": "connect_rpc",
        "protocol": protocol_label.unwrap_or("Connect-RPC / gRPC"),
        "category": if is_telemetry { "telemetry" } else { "rpc" },
        "confidence": 0.95,
        "summary": summary,
        "fields": fields,
        "decoded_request": req_decoded,
        "decoded_response": resp_decoded,
    })
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    dissect_with_schema(inp, None, None, None)
}
