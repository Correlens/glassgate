use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{
    FieldMeta, SchemaMap, decode_protobuf_wire, extract_highlights, maybe_gunzip,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::OnceLock;

const CLEARCUT_SCHEMA_JSON: &str = include_str!("../../../assets/schemas/clearcut_fields.json");

static SCHEMA: OnceLock<SchemaMap> = OnceLock::new();

fn load_schema() -> &'static SchemaMap {
    SCHEMA.get_or_init(|| {
        let mut map: SchemaMap = HashMap::new();
        let Ok(root) = serde_json::from_str::<Value>(CLEARCUT_SCHEMA_JSON) else {
            return map;
        };
        if let Some(obj) = root.as_object() {
            for (msg_name, fields_val) in obj {
                let mut f_map: HashMap<u32, FieldMeta> = HashMap::new();
                if let Some(fobj) = fields_val.as_object() {
                    for (num_str, meta_val) in fobj {
                        if let Ok(num) = num_str.parse::<u32>() {
                            let name = meta_val
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown")
                                .to_string();
                            let message_type = meta_val
                                .get("message")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            f_map.insert(
                                num,
                                FieldMeta {
                                    name,
                                    message_type,
                                    value_map: HashMap::new(),
                                },
                            );
                        }
                    }
                }
                map.insert(msg_name.clone(), f_map);
            }
        }
        map
    })
}

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    let ct = inp.req_content_type.to_ascii_lowercase();
    if h.contains("play.googleapis.com")
        || h.contains("play.google.com")
        || h.contains("firebaselogging")
        || h.contains("clientmetrics")
    {
        return p.starts_with("/log")
            || p.contains("batchlog")
            || ct.contains("protobuf")
            || ct.contains("octet-stream");
    }
    false
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let schema = load_schema();
    let (raw_req, was_gz) = maybe_gunzip(inp.req_body);

    let decoded_req = decode_protobuf_wire(&raw_req, Some(schema), Some("LogRequest"), 0)
        .or_else(|| serde_json::from_slice::<Value>(&raw_req).ok())
        .unwrap_or_else(|| {
            if raw_req.is_empty() {
                Value::Null
            } else {
                json!(format!(
                    "0x{}",
                    hex::encode(&raw_req[..raw_req.len().min(64)])
                ))
            }
        });

    let (raw_resp, _) = maybe_gunzip(inp.resp_body);
    let decoded_resp = decode_protobuf_wire(&raw_resp, Some(schema), None, 0)
        .or_else(|| serde_json::from_slice::<Value>(&raw_resp).ok())
        .unwrap_or(Value::Null);

    let mut fields = Map::new();
    fields.insert("gzip_compressed".into(), json!(was_gz));
    fields.insert("raw_bytes".into(), json!(raw_req.len()));
    extract_highlights(
        &decoded_req,
        &[
            "log_source_name",
            "log_source",
            "client_id",
            "ide_name",
            "ide_version",
            "os",
            "application_build",
        ],
        &mut fields,
    );

    let src_label = fields
        .get("log_source_name")
        .or_else(|| fields.get("log_source"))
        .map(|v| v.to_string().trim_matches('"').to_string())
        .unwrap_or_else(|| "Clearcut".to_string());

    let summary = format!(
        "Google Clearcut Telemetry · source={src_label} ({} B)",
        raw_req.len()
    );

    json!({
        "dissector": "clearcut",
        "protocol": "Google Clearcut (Protobuf)",
        "category": "telemetry",
        "confidence": 0.96,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_req,
        "decoded_response": decoded_resp,
    })
}
