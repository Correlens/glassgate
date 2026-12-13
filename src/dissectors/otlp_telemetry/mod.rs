use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{
    decode_protobuf_wire, extract_highlights, looks_like_protobuf, maybe_gunzip,
};
use serde_json::{Map, Value, json};

const TELEMETRY_HOSTS: &[&str] = &[
    "ab.chatgpt.com",
    "edge.openspec.dev",
    "telemetry-logs.kimi.com",
    "mobile.events.data.microsoft.com",
    "events.data.microsoft.com",
    "collector.github.com",
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
    "posthog.com",
    "api.segment.io",
    "api.segment.com",
    "analytics.",
    "telemetry.",
    "otlp.",
];

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    let ct = inp.req_content_type.to_ascii_lowercase();

    if ct.contains("x-sentry-envelope") {
        return true;
    }
    if p.contains("/otlp/v1/")
        || p.starts_with("/v1/metrics")
        || p.starts_with("/v1/traces")
        || p.starts_with("/v1/logs")
        || p.contains("/envelope")
    {
        return true;
    }
    if TELEMETRY_HOSTS.iter().any(|th| h.contains(th)) {
        return true;
    }
    if p == "/batch"
        || p.starts_with("/batch/")
        || p.ends_with("/batch")
        || p.ends_with("/batch/")
        || p.contains("/v1/batch")
        || p.contains("/v1/track")
        || p.contains("/v1/capture")
    {
        return true;
    }

    // Content inspection for OTLP JSON or Sentry envelope on arbitrary hosts
    if !inp.req_body.is_empty() && inp.req_body.len() <= 512 * 1024 {
        let sample = &inp.req_body[..inp.req_body.len().min(2048)];
        if let Ok(s) = std::str::from_utf8(sample) {
            if s.contains("\"resourceMetrics\"")
                || s.contains("\"resourceSpans\"")
                || s.contains("\"resourceLogs\"")
            {
                return true;
            }
            if s.contains("\"event_id\"") && s.contains("\"dsn\"") && s.contains('\n') {
                return true;
            }
        }
    }
    false
}

fn otlp_attr_value(attr: &Value) -> Option<String> {
    let v = attr.get("value")?;
    if let Some(s) = v.get("stringValue").and_then(|x| x.as_str()) {
        return Some(s.to_string());
    }
    if let Some(i) = v.get("intValue") {
        return Some(i.to_string().trim_matches('"').to_string());
    }
    if let Some(b) = v.get("boolValue").and_then(|x| x.as_bool()) {
        return Some(b.to_string());
    }
    if let Some(d) = v.get("doubleValue").and_then(|x| x.as_f64()) {
        return Some(d.to_string());
    }
    None
}

fn collect_otlp_attributes(
    attrs: Option<&Value>,
    service_name: &mut Option<String>,
    sdk: &mut Option<String>,
    identifiers: &mut Map<String, Value>,
) {
    let Some(arr) = attrs.and_then(|v| v.as_array()) else {
        return;
    };
    let mut sdk_name: Option<String> = None;
    let mut sdk_ver: Option<String> = None;
    for a in arr.iter().take(128) {
        let Some(key) = a.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(val) = otlp_attr_value(a) else {
            continue;
        };
        let kl = key.to_ascii_lowercase();
        if kl == "service.name" && service_name.is_none() {
            *service_name = Some(val.clone());
        } else if kl == "telemetry.sdk.name" {
            sdk_name = Some(val.clone());
        } else if kl == "telemetry.sdk.version" {
            sdk_ver = Some(val.clone());
        }
        if (kl.contains("user")
            || kl.contains("device")
            || kl.contains("session")
            || kl.contains("account")
            || kl.contains("client_id")
            || kl.contains("machine")
            || kl.contains("distinct")
            || kl.contains("installation")
            || kl == "host.name"
            || kl == "os.type")
            && !val.is_empty()
            && identifiers.len() < 24
        {
            identifiers.insert(key.to_string(), json!(val));
        }
    }
    if sdk.is_none() {
        match (sdk_name, sdk_ver) {
            (Some(n), Some(v)) => *sdk = Some(format!("{n}/{v}")),
            (Some(n), None) => *sdk = Some(n),
            _ => {}
        }
    }
}

fn parse_otlp_json(root: &Value) -> Option<(String, Vec<String>, Map<String, Value>)> {
    let obj = root.as_object()?;
    let mut signal_kinds = Vec::new();
    let mut event_names: Vec<String> = Vec::new();
    let mut total_items: usize = 0;
    let mut service_name: Option<String> = None;
    let mut sdk: Option<String> = None;
    let mut identifiers = Map::new();

    if let Some(rm_arr) = obj.get("resourceMetrics").and_then(|v| v.as_array()) {
        signal_kinds.push("metrics");
        for rm in rm_arr.iter().take(32) {
            collect_otlp_attributes(
                rm.get("resource").and_then(|r| r.get("attributes")),
                &mut service_name,
                &mut sdk,
                &mut identifiers,
            );
            if let Some(sm_arr) = rm.get("scopeMetrics").and_then(|v| v.as_array()) {
                for sm in sm_arr.iter().take(32) {
                    if sdk.is_none() {
                        if let Some(sc) = sm.get("scope") {
                            let sn = sc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let sv = sc.get("version").and_then(|v| v.as_str()).unwrap_or("");
                            if !sn.is_empty() {
                                sdk = Some(if sv.is_empty() {
                                    sn.to_string()
                                } else {
                                    format!("{sn}/{sv}")
                                });
                            }
                        }
                    }
                    if let Some(metrics) = sm.get("metrics").and_then(|v| v.as_array()) {
                        total_items += metrics.len();
                        for m in metrics.iter().take(64) {
                            if let Some(name) = m.get("name").and_then(|v| v.as_str()) {
                                if event_names.len() < 32 && !event_names.iter().any(|e| e == name)
                                {
                                    event_names.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(rs_arr) = obj.get("resourceSpans").and_then(|v| v.as_array()) {
        signal_kinds.push("traces");
        for rs in rs_arr.iter().take(32) {
            collect_otlp_attributes(
                rs.get("resource").and_then(|r| r.get("attributes")),
                &mut service_name,
                &mut sdk,
                &mut identifiers,
            );
            if let Some(ss_arr) = rs.get("scopeSpans").and_then(|v| v.as_array()) {
                for ss in ss_arr.iter().take(32) {
                    if let Some(spans) = ss.get("spans").and_then(|v| v.as_array()) {
                        total_items += spans.len();
                        for sp in spans.iter().take(64) {
                            if let Some(name) = sp.get("name").and_then(|v| v.as_str()) {
                                if event_names.len() < 32 && !event_names.iter().any(|e| e == name)
                                {
                                    event_names.push(name.to_string());
                                }
                            }
                            collect_otlp_attributes(
                                sp.get("attributes"),
                                &mut service_name,
                                &mut sdk,
                                &mut identifiers,
                            );
                        }
                    }
                }
            }
        }
    }

    if let Some(rl_arr) = obj.get("resourceLogs").and_then(|v| v.as_array()) {
        signal_kinds.push("logs");
        for rl in rl_arr.iter().take(32) {
            collect_otlp_attributes(
                rl.get("resource").and_then(|r| r.get("attributes")),
                &mut service_name,
                &mut sdk,
                &mut identifiers,
            );
            if let Some(sl_arr) = rl.get("scopeLogs").and_then(|v| v.as_array()) {
                for sl in sl_arr.iter().take(32) {
                    if let Some(records) = sl.get("logRecords").and_then(|v| v.as_array()) {
                        total_items += records.len();
                        for lr in records.iter().take(64) {
                            if let Some(body_s) = lr
                                .get("body")
                                .and_then(|b| b.get("stringValue"))
                                .and_then(|v| v.as_str())
                            {
                                let clip: String = body_s.chars().take(64).collect();
                                if event_names.len() < 32 && !event_names.iter().any(|e| e == &clip)
                                {
                                    event_names.push(clip);
                                }
                            }
                            collect_otlp_attributes(
                                lr.get("attributes"),
                                &mut service_name,
                                &mut sdk,
                                &mut identifiers,
                            );
                        }
                    }
                }
            }
        }
    }

    if signal_kinds.is_empty() {
        return None;
    }

    let mut fields = Map::new();
    fields.insert("format".into(), json!(format!("otlp_{}", signal_kinds.join("+"))));
    fields.insert("event_count".into(), json!(total_items));
    if let Some(svc) = service_name {
        fields.insert("service_name".into(), json!(svc));
    }
    if let Some(s) = sdk {
        fields.insert("sdk".into(), json!(s));
    }
    if !event_names.is_empty() {
        fields.insert("event_names".into(), json!(event_names));
    }
    if !identifiers.is_empty() {
        fields.insert("identifiers".into(), Value::Object(identifiers));
    }
    Some((
        format!("OTLP ({}) · {} item(s)", signal_kinds.join("/"), total_items),
        event_names,
        fields,
    ))
}

fn parse_sentry_envelope(raw: &[u8]) -> Option<(Value, Map<String, Value>, String)> {
    let text = std::str::from_utf8(raw).ok()?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 2 {
        return None;
    }
    let header: Value = serde_json::from_str(lines[0].trim()).ok()?;
    let hobj = header.as_object()?;
    if !hobj.contains_key("event_id") && !hobj.contains_key("dsn") && !hobj.contains_key("sdk") {
        return None;
    }

    let mut items = Vec::new();
    let mut item_types = Vec::new();
    let mut identifiers = Map::new();
    let mut sdk = hobj.get("sdk").and_then(|s| {
        let n = s.get("name").and_then(|v| v.as_str())?;
        let ver = s.get("version").and_then(|v| v.as_str()).unwrap_or("");
        Some(if ver.is_empty() {
            n.to_string()
        } else {
            format!("{n}/{ver}")
        })
    });

    let mut idx = 1usize;
    while idx < lines.len() && items.len() < 32 {
        if let Ok(item_hdr) = serde_json::from_str::<Value>(lines[idx].trim()) {
            let itype = item_hdr
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            item_types.push(itype.clone());
            let payload_val = if idx + 1 < lines.len() {
                idx += 1;
                serde_json::from_str::<Value>(lines[idx].trim())
                    .unwrap_or_else(|_| json!(lines[idx]))
            } else {
                Value::Null
            };
            if sdk.is_none() {
                sdk = payload_val.get("sdk").and_then(|s| {
                    let n = s.get("name").and_then(|v| v.as_str())?;
                    let ver = s.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    Some(format!("{n}/{ver}"))
                });
            }
            if let Some(u) = payload_val.get("user").and_then(|v| v.as_object()) {
                for (k, v) in u {
                    if let Some(s) = v.as_str() {
                        identifiers.insert(format!("user.{k}"), json!(s));
                    }
                }
            }
            if let Some(sid) = payload_val.get("sid").and_then(|v| v.as_str()) {
                identifiers.insert("session_id".into(), json!(sid));
            }
            if let Some(did) = payload_val.get("did").and_then(|v| v.as_str()) {
                identifiers.insert("distinct_id".into(), json!(did));
            }
            items.push(json!({
                "type": itype,
                "header": item_hdr,
                "payload": payload_val,
            }));
        }
        idx += 1;
    }

    let mut fields = Map::new();
    fields.insert("format".into(), json!("sentry_envelope"));
    fields.insert("event_count".into(), json!(items.len()));
    fields.insert("event_names".into(), json!(item_types));
    if let Some(eid) = hobj.get("event_id").and_then(|v| v.as_str()) {
        fields.insert("event_id".into(), json!(eid));
    }
    if let Some(s) = sdk {
        fields.insert("sdk".into(), json!(s));
    }
    if !identifiers.is_empty() {
        fields.insert("identifiers".into(), Value::Object(identifiers));
    }
    let summary = format!(
        "Sentry Envelope · {} item(s) [{}]",
        items.len(),
        item_types.join(", ")
    );
    Some((
        json!({ "envelope_header": header, "items": items }),
        fields,
        summary,
    ))
}

fn parse_analytics_batch(root: &Value, host: &str) -> (Map<String, Value>, String) {
    let mut fields = Map::new();
    let mut event_names: Vec<String> = Vec::new();
    let mut identifiers = Map::new();
    let mut sdk: Option<String> = None;

    let batch_slice: Vec<&Value> = match root {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(obj) => {
            // Check top-level SDK/identifiers (PostHog / Segment / MS Events)
            for key in ["distinct_id", "userId", "anonymousId", "device_id", "machine_id", "session_id", "client_id"] {
                if let Some(v) = obj.get(key).and_then(|x| x.as_str()) {
                    identifiers.insert(key.to_string(), json!(v));
                }
            }
            if let Some(lib) = obj
                .get("context")
                .and_then(|c| c.get("library"))
                .and_then(|l| l.as_object())
            {
                let n = lib.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let ver = lib.get("version").and_then(|v| v.as_str()).unwrap_or("");
                if !n.is_empty() {
                    sdk = Some(format!("{n}/{ver}"));
                }
            }
            if let Some(arr) = obj
                .get("batch")
                .or_else(|| obj.get("events"))
                .or_else(|| obj.get("records"))
                .or_else(|| obj.get("items"))
                .or_else(|| obj.get("logs"))
                .and_then(|v| v.as_array())
            {
                arr.iter().collect()
            } else {
                vec![root]
            }
        }
        _ => Vec::new(),
    };

    for item in batch_slice.iter().take(128) {
        if let Some(obj) = item.as_object() {
            let ename = obj
                .get("event")
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("event_name"))
                .or_else(|| obj.get("type"))
                .or_else(|| obj.get("action"))
                .and_then(|v| v.as_str());
            if let Some(n) = ename {
                if event_names.len() < 32 && !event_names.iter().any(|e| e == n) {
                    event_names.push(n.to_string());
                }
            }
            for key in [
                "distinct_id",
                "userId",
                "user_id",
                "anonymousId",
                "anonymous_id",
                "device_id",
                "deviceId",
                "session_id",
                "client_id",
            ] {
                if let Some(v) = obj.get(key).and_then(|x| x.as_str()) {
                    if identifiers.len() < 24 && !v.is_empty() {
                        identifiers.insert(key.to_string(), json!(v));
                    }
                }
            }
            if let Some(props) = obj.get("properties").and_then(|v| v.as_object()) {
                if sdk.is_none() {
                    let lib = props.get("$lib").and_then(|v| v.as_str()).unwrap_or("");
                    let ver = props
                        .get("$lib_version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !lib.is_empty() {
                        sdk = Some(if ver.is_empty() {
                            lib.to_string()
                        } else {
                            format!("{lib}/{ver}")
                        });
                    }
                }
                for key in ["distinct_id", "user_id", "$device_id", "$session_id", "os", "$os"] {
                    if let Some(v) = props.get(key).and_then(|x| x.as_str()) {
                        if identifiers.len() < 24 && !v.is_empty() {
                            identifiers.insert(key.to_string(), json!(v));
                        }
                    }
                }
            }
        }
    }

    fields.insert("format".into(), json!("analytics_batch"));
    fields.insert("event_count".into(), json!(batch_slice.len()));
    if let Some(s) = sdk {
        fields.insert("sdk".into(), json!(s));
    }
    if !event_names.is_empty() {
        fields.insert("event_names".into(), json!(event_names));
    }
    if !identifiers.is_empty() {
        fields.insert("identifiers".into(), Value::Object(identifiers));
    }

    let preview = if event_names.is_empty() {
        host.to_string()
    } else {
        event_names.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
    };
    let summary = format!(
        "Telemetry Batch · {} event(s) [{}]",
        batch_slice.len(),
        preview
    );
    (fields, summary)
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let (raw_req, was_gz) = maybe_gunzip(inp.req_body);
    let (raw_resp, _) = maybe_gunzip(inp.resp_body);

    let decoded_resp = serde_json::from_slice::<Value>(&raw_resp)
        .ok()
        .or_else(|| {
            if looks_like_protobuf(&raw_resp) {
                decode_protobuf_wire(&raw_resp, None, None, 0)
            } else {
                None
            }
        })
        .unwrap_or(Value::Null);

    // 1. Try Sentry Envelope first (multi-line JSON)
    if let Some((env_val, mut fields, summary)) = parse_sentry_envelope(&raw_req) {
        fields.insert("gzip_compressed".into(), json!(was_gz));
        fields.insert("raw_bytes".into(), json!(raw_req.len()));
        return json!({
            "dissector": "otlp_telemetry",
            "protocol": "Sentry Envelope",
            "category": "telemetry",
            "confidence": 0.96,
            "summary": summary,
            "fields": fields,
            "decoded_request": env_val,
            "decoded_response": decoded_resp,
        });
    }

    // 2. Try JSON (OTLP JSON or PostHog/Segment/Analytics Batch)
    if let Ok(req_json) = serde_json::from_slice::<Value>(&raw_req) {
        if let Some((summary, _names, mut fields)) = parse_otlp_json(&req_json) {
            fields.insert("gzip_compressed".into(), json!(was_gz));
            fields.insert("raw_bytes".into(), json!(raw_req.len()));
            return json!({
                "dissector": "otlp_telemetry",
                "protocol": "OpenTelemetry (OTLP JSON)",
                "category": "telemetry",
                "confidence": 0.97,
                "summary": summary,
                "fields": fields,
                "decoded_request": req_json,
                "decoded_response": decoded_resp,
            });
        }
        let (mut fields, summary) = parse_analytics_batch(&req_json, inp.host);
        fields.insert("gzip_compressed".into(), json!(was_gz));
        fields.insert("raw_bytes".into(), json!(raw_req.len()));
        return json!({
            "dissector": "otlp_telemetry",
            "protocol": "Telemetry / Analytics Batch",
            "category": "telemetry",
            "confidence": 0.92,
            "summary": summary,
            "fields": fields,
            "decoded_request": req_json,
            "decoded_response": decoded_resp,
        });
    }

    // 3. Try OTLP / Telemetry Protobuf wire decoding
    if looks_like_protobuf(&raw_req) {
        if let Some(pb) = decode_protobuf_wire(&raw_req, None, None, 0) {
            let mut fields = Map::new();
            fields.insert("format".into(), json!("otlp_protobuf"));
            fields.insert("gzip_compressed".into(), json!(was_gz));
            fields.insert("raw_bytes".into(), json!(raw_req.len()));
            extract_highlights(
                &pb,
                &["service", "sdk", "version", "user", "device", "session", "metric"],
                &mut fields,
            );
            return json!({
                "dissector": "otlp_telemetry",
                "protocol": "OpenTelemetry (OTLP Protobuf)",
                "category": "telemetry",
                "confidence": 0.93,
                "summary": format!("OTLP Protobuf Telemetry · {} ({} B)", inp.host, raw_req.len()),
                "fields": fields,
                "decoded_request": pb,
                "decoded_response": decoded_resp,
            });
        }
    }

    // 4. Fallback NDJSON telemetry lines
    let mut lines_json = Vec::new();
    if let Ok(s) = std::str::from_utf8(&raw_req) {
        for line in s.lines().take(64) {
            if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                lines_json.push(v);
            }
        }
    }
    if !lines_json.is_empty() {
        let arr = Value::Array(lines_json);
        let (mut fields, summary) = parse_analytics_batch(&arr, inp.host);
        fields.insert("format".into(), json!("telemetry_ndjson"));
        fields.insert("gzip_compressed".into(), json!(was_gz));
        return json!({
            "dissector": "otlp_telemetry",
            "protocol": "Telemetry NDJSON Stream",
            "category": "telemetry",
            "confidence": 0.90,
            "summary": summary,
            "fields": fields,
            "decoded_request": arr,
            "decoded_response": decoded_resp,
        });
    }

    let mut fields = Map::new();
    fields.insert("format".into(), json!("telemetry_raw"));
    fields.insert("gzip_compressed".into(), json!(was_gz));
    fields.insert("raw_bytes".into(), json!(raw_req.len()));
    json!({
        "dissector": "otlp_telemetry",
        "protocol": "Telemetry",
        "category": "telemetry",
        "confidence": 0.80,
        "summary": format!("Telemetry · {}{} ({} B)", inp.host, inp.path.split('?').next().unwrap_or("/"), raw_req.len()),
        "fields": fields,
        "decoded_request": String::from_utf8_lossy(&raw_req[..raw_req.len().min(2048)]),
        "decoded_response": decoded_resp,
    })
}
