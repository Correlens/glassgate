use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{
    decode_protobuf_wire, extract_highlights, looks_like_protobuf, maybe_gunzip,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    let rct = inp.req_content_type.to_ascii_lowercase();
    let sct = inp.resp_content_type.to_ascii_lowercase();

    if h.contains("android.clients.google.com")
        && (p.starts_with("/checkin") || p.starts_with("/c2dm/"))
    {
        return true;
    }
    if h.contains("content-autofill.googleapis.com") && p.contains("/v1/pages/") {
        return true;
    }
    if h.contains("google.com") && p.starts_with("/async/folae") {
        return true;
    }
    if rct.contains("application/x-protobuffer")
        || sct.contains("application/x-protobuffer")
        || rct.contains("application/x-protobuf")
        || sct.contains("application/x-protobuf")
    {
        return true;
    }
    false
}

fn percent_decode_str(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hx) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hx, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_b64_any(s: &str) -> Option<Vec<u8>> {
    let cleaned = percent_decode_str(s);
    let trimmed = cleaned.trim();
    if trimmed.len() < 4 {
        return None;
    }
    let no_pad = trimmed.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(no_pad)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| B64_STD.decode(trimmed))
        .ok()
}

/// Decodes base64url-encoded protobuf embedded inside URL path segments
/// (e.g., `/v1/pages/<base64url-proto>` for Chrome Autofill).
fn decode_url_path_proto(path: &str) -> Option<(String, Value)> {
    let path_only = path.split('?').next().unwrap_or(path);
    // Explicitly check `/v1/pages/<seg>` first
    if let Some(rest) = path_only.split("/v1/pages/").nth(1) {
        let seg = rest.split('/').next().unwrap_or(rest).trim();
        if let Some(raw) = decode_b64_any(seg) {
            let (unpacked, _) = maybe_gunzip(&raw);
            if looks_like_protobuf(&unpacked) {
                if let Some(pb) = decode_protobuf_wire(&unpacked, None, None, 0) {
                    return Some((seg.to_string(), pb));
                }
            }
        }
    }
    // Generic fallback: check any long base64url path segment (>16 chars)
    for seg in path_only.split('/').filter(|s| s.len() >= 16) {
        if let Some(raw) = decode_b64_any(seg) {
            let (unpacked, _) = maybe_gunzip(&raw);
            if looks_like_protobuf(&unpacked) {
                if let Some(pb) = decode_protobuf_wire(&unpacked, None, None, 0) {
                    return Some((seg.to_string(), pb));
                }
            }
        }
    }
    None
}

fn decode_form_kv(raw: &[u8]) -> Option<Value> {
    let s = std::str::from_utf8(raw).ok()?;
    if !s.contains('=') {
        return None;
    }
    let mut map = Map::new();
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let dk = percent_decode_str(k);
            let dv = percent_decode_str(v);
            if !dk.is_empty() {
                map.insert(dk, json!(dv));
            }
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();

    let (raw_req, req_gz) = maybe_gunzip(inp.req_body);
    let (raw_resp, resp_gz) = maybe_gunzip(inp.resp_body);

    let url_proto = decode_url_path_proto(inp.path);

    let decoded_req = if !raw_req.is_empty() {
        if looks_like_protobuf(&raw_req) {
            decode_protobuf_wire(&raw_req, None, None, 0)
        } else {
            None
        }
        .or_else(|| serde_json::from_slice::<Value>(&raw_req).ok())
        .or_else(|| {
            if p.contains("/c2dm/") || inp.req_content_type.to_ascii_lowercase().contains("x-www-form")
            {
                decode_form_kv(&raw_req)
            } else {
                None
            }
        })
        .unwrap_or_else(|| json!(String::from_utf8_lossy(&raw_req[..raw_req.len().min(1024)])))
    } else if let Some((ref seg, ref pb)) = url_proto {
        json!({
            "_url_path_base64_segment": seg,
            "_url_path_protobuf": pb,
        })
    } else {
        Value::Null
    };

    let decoded_resp = if !raw_resp.is_empty() {
        if looks_like_protobuf(&raw_resp) {
            decode_protobuf_wire(&raw_resp, None, None, 0)
        } else {
            None
        }
        .or_else(|| {
            // Some Google autofill responses are base64-encoded protobuf strings
            if let Ok(s) = std::str::from_utf8(&raw_resp) {
                let raw = decode_b64_any(s.trim())?;
                let (u, _) = maybe_gunzip(&raw);
                if looks_like_protobuf(&u) {
                    return decode_protobuf_wire(&u, None, None, 0);
                }
            }
            None
        })
        .or_else(|| serde_json::from_slice::<Value>(&raw_resp).ok())
        .unwrap_or_else(|| json!(String::from_utf8_lossy(&raw_resp[..raw_resp.len().min(1024)])))
    } else {
        Value::Null
    };

    let mut fields = Map::new();
    let subtype = if h.contains("content-autofill") || p.contains("/v1/pages/") {
        "chrome_autofill"
    } else if p.starts_with("/c2dm/") {
        "gcm_c2dm_register"
    } else if p.starts_with("/checkin") {
        "android_checkin"
    } else if p.starts_with("/async/folae") {
        "google_async_folae"
    } else {
        "protobuf_body"
    };
    fields.insert("subtype".into(), json!(subtype));
    fields.insert("req_gzip".into(), json!(req_gz));
    fields.insert("resp_gzip".into(), json!(resp_gz));
    if url_proto.is_some() {
        fields.insert("url_path_proto_decoded".into(), json!(true));
    }
    if let Some(obj) = decoded_req.as_object() {
        fields.insert("req_proto_fields".into(), json!(obj.len()));
    }
    if let Some(obj) = decoded_resp.as_object() {
        fields.insert("resp_proto_fields".into(), json!(obj.len()));
    }
    extract_highlights(
        &decoded_req,
        &["app", "sender", "device", "chrome", "android", "digest"],
        &mut fields,
    );

    let (protocol, summary) = match subtype {
        "chrome_autofill" => (
            "Google Chrome Autofill (URL Base64-Protobuf)",
            format!(
                "Chrome Autofill Protobuf · {} ({} -> {} B)",
                if url_proto.is_some() {
                    "URL path proto decoded"
                } else {
                    "body decoded"
                },
                raw_req.len(),
                raw_resp.len()
            ),
        ),
        "gcm_c2dm_register" => (
            "Google C2DM / GCM Registration",
            format!(
                "GCM/C2DM Register · app={}",
                fields
                    .get("app")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
            ),
        ),
        "android_checkin" => (
            "Google Android Checkin (Protobuf)",
            format!(
                "Google Checkin Protobuf · {} B req -> {} B resp",
                raw_req.len(),
                raw_resp.len()
            ),
        ),
        "google_async_folae" => (
            "Google Async Folae",
            format!(
                "Google Async Folae · {} B req -> {} B resp",
                raw_req.len(),
                raw_resp.len()
            ),
        ),
        _ => (
            "Protobuf HTTP (x-protobuffer)",
            format!(
                "Protobuf HTTP · {} ({} -> {} B)",
                inp.path.split('?').next().unwrap_or("/"),
                raw_req.len(),
                raw_resp.len()
            ),
        ),
    };

    json!({
        "dissector": "google_checkin",
        "protocol": protocol,
        "category": if subtype == "android_checkin" || subtype == "chrome_autofill" { "telemetry" } else { "rpc" },
        "confidence": 0.94,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_req,
        "decoded_response": decoded_resp,
    })
}
