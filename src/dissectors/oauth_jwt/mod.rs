use crate::dissectors::DissectionInput;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    if h.contains("oauth2.")
        || h.contains("accounts.")
        || p.contains("/oauth")
        || p.contains("/token")
    {
        return true;
    }
    // Check for JWT in Authorization header
    for (k, v) in inp.req_headers {
        if k.eq_ignore_ascii_case("authorization") && v.contains("eyJ") {
            return true;
        }
    }
    false
}

fn decode_jwt(tok: &str) -> Option<Value> {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let hdr_bytes = URL_SAFE_NO_PAD.decode(parts[0]).ok()?;
    let pay_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    let header: Value = serde_json::from_slice(&hdr_bytes).ok()?;
    let claims: Value = serde_json::from_slice(&pay_bytes).ok()?;
    Some(json!({
        "header": header,
        "claims": claims,
        "signature_len": parts[2].len(),
    }))
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let mut fields = Map::new();
    let mut jwts = Vec::new();

    for (k, v) in inp.req_headers {
        if k.eq_ignore_ascii_case("authorization") {
            let token = v
                .trim()
                .strip_prefix("Bearer ")
                .or_else(|| v.trim().strip_prefix("bearer "))
                .unwrap_or(v.trim());
            if let Some(j) = decode_jwt(token) {
                if let Some(sub) = j
                    .get("claims")
                    .and_then(|c| c.get("sub"))
                    .and_then(|s| s.as_str())
                {
                    fields.insert("jwt_sub".into(), json!(sub));
                }
                if let Some(iss) = j
                    .get("claims")
                    .and_then(|c| c.get("iss"))
                    .and_then(|s| s.as_str())
                {
                    fields.insert("jwt_iss".into(), json!(iss));
                }
                jwts.push(j);
            }
        }
    }

    let mut decoded_req = serde_json::from_slice::<Value>(inp.req_body)
        .ok()
        .unwrap_or(Value::Null);
    if decoded_req.is_null() && !inp.req_body.is_empty() {
        if let Ok(s) = std::str::from_utf8(inp.req_body) {
            if s.contains('=') {
                let mut form = Map::new();
                for pair in s.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "grant_type" || k == "scope" || k == "client_id" {
                            fields.insert(k.to_string(), json!(v));
                        }
                        form.insert(k.to_string(), json!(v));
                    }
                }
                if !form.is_empty() {
                    decoded_req = Value::Object(form);
                }
            }
        }
    }

    let decoded_resp = serde_json::from_slice::<Value>(inp.resp_body)
        .ok()
        .unwrap_or(Value::Null);
    if let Some(id_tok) = decoded_resp.get("id_token").and_then(|v| v.as_str()) {
        if let Some(j) = decode_jwt(id_tok) {
            jwts.push(j);
        }
    }
    if !jwts.is_empty() {
        fields.insert("jwt_count".into(), json!(jwts.len()));
    }

    let summary = if let Some(gt) = fields.get("grant_type").and_then(|v| v.as_str()) {
        format!("OAuth2 · grant_type={gt}")
    } else if !jwts.is_empty() {
        format!("JWT Auth · {} token(s) decoded", jwts.len())
    } else {
        format!("Auth / OAuth2 · {}", inp.host)
    };

    json!({
        "dissector": "oauth_jwt",
        "protocol": "OAuth2 / JWT",
        "category": "auth",
        "confidence": 0.88,
        "summary": summary,
        "fields": fields,
        "jwts": jwts,
        "decoded_request": decoded_req,
        "decoded_response": decoded_resp,
    })
}
