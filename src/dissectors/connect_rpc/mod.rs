use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{decode_protobuf_wire, maybe_gunzip};
use serde_json::{Map, Value, json};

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

fn parse_frames(data: &[u8]) -> Option<Vec<Value>> {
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
            } else if let Some(pb) = decode_protobuf_wire(&unpacked, None, None, 0) {
                pb
            } else {
                json!(s)
            }
        } else if let Some(pb) = decode_protobuf_wire(&unpacked, None, None, 0) {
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

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let path = inp.path.split('?').next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let service = segs.first().copied().unwrap_or("unknown");
    let method = segs.get(1).copied().unwrap_or("unknown");

    let req_frames = parse_frames(inp.req_body);
    let resp_frames = parse_frames(inp.resp_body);

    let req_decoded = req_frames.clone().map(Value::Array).unwrap_or_else(|| {
        serde_json::from_slice::<Value>(inp.req_body)
            .ok()
            .or_else(|| decode_protobuf_wire(inp.req_body, None, None, 0))
            .unwrap_or_else(|| json!(String::from_utf8_lossy(inp.req_body)))
    });
    let resp_decoded = resp_frames.clone().map(Value::Array).unwrap_or_else(|| {
        serde_json::from_slice::<Value>(inp.resp_body)
            .ok()
            .or_else(|| decode_protobuf_wire(inp.resp_body, None, None, 0))
            .unwrap_or_else(|| json!(String::from_utf8_lossy(inp.resp_body)))
    });

    let mut summary = format!("{service}/{method}");
    if let Some(ref rf) = req_frames {
        summary.push_str(&format!(
            " ({} req frame{})",
            rf.len(),
            if rf.len() == 1 { "" } else { "s" }
        ));
    }
    if let Some(ref sf) = resp_frames {
        summary.push_str(&format!(
            " ({} resp frame{})",
            sf.len(),
            if sf.len() == 1 { "" } else { "s" }
        ));
    }

    let mut fields = Map::new();
    fields.insert("service".into(), json!(service));
    fields.insert("method".into(), json!(method));
    fields.insert(
        "req_frames".into(),
        json!(req_frames.as_ref().map(|v| v.len()).unwrap_or(0)),
    );
    fields.insert(
        "resp_frames".into(),
        json!(resp_frames.as_ref().map(|v| v.len()).unwrap_or(0)),
    );

    let is_telemetry = service.to_ascii_lowercase().contains("analytics")
        || service.to_ascii_lowercase().contains("telemetry")
        || method.to_ascii_lowercase().contains("track");

    json!({
        "dissector": "connect_rpc",
        "protocol": "Connect-RPC / gRPC",
        "category": if is_telemetry { "telemetry" } else { "rpc" },
        "confidence": 0.95,
        "summary": summary,
        "fields": fields,
        "decoded_request": req_decoded,
        "decoded_response": resp_decoded,
    })
}
