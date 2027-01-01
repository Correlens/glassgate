use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::maybe_gunzip;
use serde_json::{Map, Value, json};

const STATSIG_HOSTS: &[&str] = &[
    "statsig.anthropic.com",
    "events.statsigapi.net",
    "statsigapi.net",
    "featuregates.org",
    "beyondwickedmapping.org",
];

const STATSIG_PATHS: &[&str] = &["/v1/rgstr", "/v1/log_event", "/v1/initialize"];

fn has_statsig_header(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, _)| {
        let kl = k.to_ascii_lowercase();
        kl == "statsig-api-key" || kl == "statsig-sdk-type" || kl == "statsig-sdk-version"
    })
}

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.split('?').next().unwrap_or(inp.path).to_ascii_lowercase();

    let host_match = STATSIG_HOSTS
        .iter()
        .any(|sh| h == *sh || h.ends_with(&format!(".{sh}")));
    let path_match = STATSIG_PATHS
        .iter()
        .any(|sp| p == *sp || p.starts_with(&format!("{sp}/")));

    if host_match && (path_match || inp.method.eq_ignore_ascii_case("POST")) {
        return true;
    }
    if path_match && has_statsig_header(inp.req_headers) {
        return true;
    }
    false
}

fn header_val(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn sanitize_statsig_payload(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("secret")
                    || kl.contains("token")
                    || kl.contains("api_key")
                    || kl.contains("apikey")
                    || kl == "email"
                    || kl == "ip"
                {
                    out.insert(k.clone(), json!("[REDACTED]"));
                } else {
                    out.insert(k.clone(), sanitize_statsig_payload(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().take(50).map(sanitize_statsig_payload).collect()),
        other => other.clone(),
    }
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let (raw_req, was_gz) = maybe_gunzip(inp.req_body);
    let mut fields = Map::new();
    fields.insert("gzip_compressed".into(), json!(was_gz));
    fields.insert("raw_bytes".into(), json!(raw_req.len()));
    fields.insert(
        "api_key_present".into(),
        json!(header_val(inp.req_headers, "statsig-api-key").is_some()),
    );

    if let Some(sdk_t) = header_val(inp.req_headers, "statsig-sdk-type") {
        fields.insert("sdk_type".into(), json!(sdk_t));
    }
    if let Some(sdk_v) = header_val(inp.req_headers, "statsig-sdk-version") {
        fields.insert("sdk_version".into(), json!(sdk_v));
    }

    let decoded_resp = if !inp.resp_body.is_empty() {
        let (raw_resp, _) = maybe_gunzip(inp.resp_body);
        serde_json::from_slice::<Value>(&raw_resp)
            .ok()
            .map(|v| {
                if let Some(gates) = v.get("feature_gates").and_then(|g| g.as_object()) {
                    fields.insert("feature_gate_count".into(), json!(gates.len()));
                }
                if let Some(cfgs) = v.get("dynamic_configs").and_then(|c| c.as_object()) {
                    fields.insert("dynamic_config_count".into(), json!(cfgs.len()));
                }
                sanitize_statsig_payload(&v)
            })
    } else {
        None
    };

    if raw_req.is_empty() {
        return json!({
            "dissector": "statsig_telemetry",
            "protocol": "Statsig Feature Flags / Telemetry",
            "category": "telemetry",
            "confidence": 0.85,
            "summary": format!("Statsig {} {}", inp.method, inp.path.split('?').next().unwrap_or("/")),
            "fields": fields,
            "decoded_request": Value::Null,
            "decoded_response": decoded_resp,
        });
    }

    let Ok(req_json) = serde_json::from_slice::<Value>(&raw_req) else {
        fields.insert("parse_error".into(), json!("invalid_json"));
        return json!({
            "dissector": "statsig_telemetry",
            "protocol": "Statsig Feature Flags / Telemetry",
            "category": "telemetry",
            "confidence": 0.78,
            "summary": format!("Statsig malformed JSON payload ({} B)", raw_req.len()),
            "fields": fields,
            "decoded_request": Value::Null,
            "decoded_response": decoded_resp,
        });
    };

    if let Some(meta) = req_json.get("statsigMetadata").and_then(|m| m.as_object()) {
        if let Some(s) = meta.get("sdkType").and_then(|v| v.as_str()) {
            fields.entry("sdk_type".to_string()).or_insert_with(|| json!(s));
        }
        if let Some(s) = meta.get("sdkVersion").and_then(|v| v.as_str()) {
            fields.entry("sdk_version".to_string()).or_insert_with(|| json!(s));
        }
        if meta.get("stableID").is_some() {
            fields.insert("stable_id_present".into(), json!(true));
        }
        if meta.get("sessionID").is_some() {
            fields.insert("session_id_present".into(), json!(true));
        }
    }

    let mut event_names: Vec<String> = Vec::new();
    let mut exposure_count: usize = 0;
    let mut event_count: usize = 0;
    if let Some(events) = req_json.get("events").and_then(|e| e.as_array()) {
        event_count = events.len();
        for ev in events.iter().take(200) {
            if let Some(name) = ev.get("eventName").and_then(|n| n.as_str()) {
                if name.starts_with("statsig::") && name.contains("exposure") {
                    exposure_count += 1;
                }
                if event_names.len() < 30 && !event_names.iter().any(|x| x == name) {
                    event_names.push(name.to_string());
                }
            }
        }
    }
    fields.insert("event_count".into(), json!(event_count));
    fields.insert("exposure_count".into(), json!(exposure_count));
    if !event_names.is_empty() {
        fields.insert("event_names".into(), json!(event_names));
    }

    let summary = if event_count > 0 {
        format!(
            "Statsig Telemetry · {} event(s) [{}]",
            event_count,
            event_names.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        )
    } else if fields.contains_key("feature_gate_count") {
        format!(
            "Statsig Initialize · {} gate(s)",
            fields.get("feature_gate_count").and_then(|v| v.as_u64()).unwrap_or(0)
        )
    } else {
        format!(
            "Statsig Telemetry · {}{}",
            inp.host,
            inp.path.split('?').next().unwrap_or("/")
        )
    };

    json!({
        "dissector": "statsig_telemetry",
        "protocol": "Statsig Feature Flags / Telemetry",
        "category": "telemetry",
        "confidence": 0.96,
        "summary": summary,
        "fields": fields,
        "decoded_request": sanitize_statsig_payload(&req_json),
        "decoded_response": decoded_resp,
    })
}
