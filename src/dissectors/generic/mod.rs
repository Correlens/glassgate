use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{decode_protobuf_wire, looks_like_protobuf, maybe_gunzip};
use serde_json::{Map, Value, json};

fn decode_body(raw: &[u8]) -> Value {
    if raw.is_empty() {
        return Value::Null;
    }
    let (buf, was_gz) = maybe_gunzip(raw);
    if let Ok(j) = serde_json::from_slice::<Value>(&buf) {
        return if was_gz { json!({"_gunzipped": j}) } else { j };
    }
    if looks_like_protobuf(&buf) {
        if let Some(pb) = decode_protobuf_wire(&buf, None, None, 0) {
            return json!({ "_protobuf_wire": pb });
        }
    }
    if let Ok(s) = std::str::from_utf8(&buf) {
        let preview: String = s.chars().take(4000).collect();
        return json!(preview);
    }
    let hex_len = buf.len().min(96);
    json!(format!(
        "binary ({} bytes): 0x{}",
        buf.len(),
        hex::encode(&buf[..hex_len])
    ))
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let req_dec = decode_body(inp.req_body);
    let resp_dec = decode_body(inp.resp_body);

    let mut fields = Map::new();
    if !inp.req_content_type.is_empty() {
        fields.insert("req_content_type".into(), json!(inp.req_content_type));
    }
    if !inp.resp_content_type.is_empty() {
        fields.insert("resp_content_type".into(), json!(inp.resp_content_type));
    }
    fields.insert("req_bytes".into(), json!(inp.req_body.len()));
    fields.insert("resp_bytes".into(), json!(inp.resp_body.len()));

    let ct_short = inp.resp_content_type.split(';').next().unwrap_or("").trim();
    let proto = if ct_short.contains("json") {
        "HTTP JSON"
    } else if ct_short.contains("protobuf") || ct_short.contains("octet-stream") {
        "HTTP Binary"
    } else if ct_short.contains("html") {
        "HTTP HTML"
    } else {
        "HTTP"
    };

    let summary = format!(
        "{} {} ({} -> {} B)",
        inp.method,
        inp.path.split('?').next().unwrap_or("/"),
        inp.req_body.len(),
        inp.resp_body.len()
    );

    json!({
        "dissector": "generic",
        "protocol": proto,
        "category": "http",
        "confidence": 0.5,
        "summary": summary,
        "fields": fields,
        "decoded_request": req_dec,
        "decoded_response": resp_dec,
    })
}
