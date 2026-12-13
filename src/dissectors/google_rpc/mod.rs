use crate::dissectors::DissectionInput;
use serde_json::{Map, Value, json};

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let p = inp.path.to_ascii_lowercase();
    if p.contains("batchexecute") || p.contains("/graphql") || p.contains("/$rpc/") {
        return true;
    }
    if let Ok(s) = std::str::from_utf8(inp.req_body) {
        if s.contains("f.req=")
            || s.contains("\"jsonrpc\"")
            || s.contains("\"query\"") && s.contains("operationName")
        {
            return true;
        }
    }
    false
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_batchexecute_resp(raw: &[u8]) -> Option<Value> {
    let s = std::str::from_utf8(raw).ok()?;
    let body = s
        .trim_start_matches(")]}\'\n")
        .trim_start_matches(")]}\'\r\n");
    let mut chunks = Vec::new();
    for line in body.lines() {
        let l = line.trim();
        if l.starts_with('[') || l.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                chunks.push(v);
            }
        }
    }
    if chunks.is_empty() {
        None
    } else {
        Some(Value::Array(chunks))
    }
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let req_str = std::str::from_utf8(inp.req_body).unwrap_or("");
    let mut fields = Map::new();
    let mut decoded_req = Value::Null;
    let mut proto = "RPC / GraphQL";
    let mut summary = format!("RPC · {}", inp.path.split('?').next().unwrap_or("/"));

    if inp.path.contains("batchexecute") || req_str.contains("f.req=") {
        proto = "Google BatchExecute";
        let mut form = Map::new();
        for pair in req_str.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let dec = percent_decode(v);
                let val = serde_json::from_str::<Value>(&dec).unwrap_or_else(|_| json!(dec));
                form.insert(percent_decode(k), val);
            }
        }
        if let Some(q) = inp.path.split_once('?').map(|x| x.1) {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "rpcids" {
                        let rpcids = percent_decode(v);
                        fields.insert("rpcids".into(), json!(rpcids));
                        summary = format!("BatchExecute · rpcids={rpcids}");
                    }
                }
            }
        }
        decoded_req = Value::Object(form);
    } else if let Ok(j) = serde_json::from_str::<Value>(req_str) {
        if let Some(m) = j.get("method").and_then(|v| v.as_str()) {
            proto = "JSON-RPC 2.0";
            fields.insert("method".into(), json!(m));
            summary = format!("JSON-RPC · {m}");
        } else if let Some(op) = j.get("operationName").and_then(|v| v.as_str()) {
            proto = "GraphQL";
            fields.insert("operation".into(), json!(op));
            summary = format!("GraphQL · {op}");
        }
        decoded_req = j;
    }

    let decoded_resp = parse_batchexecute_resp(inp.resp_body)
        .or_else(|| serde_json::from_slice::<Value>(inp.resp_body).ok())
        .unwrap_or(Value::Null);

    json!({
        "dissector": "google_rpc",
        "protocol": proto,
        "category": "rpc",
        "confidence": 0.9,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_req,
        "decoded_response": decoded_resp,
    })
}
