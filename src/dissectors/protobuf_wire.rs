use flate2::read::GzDecoder;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::Read;

/// Decompress gzip payload if magic bytes 1f 8b are present (bounded to 16 MB against zip bombs).
pub fn maybe_gunzip(data: &[u8]) -> (Vec<u8>, bool) {
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        let mut dec = GzDecoder::new(data).take(16 * 1024 * 1024);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return (out, true);
        }
    }
    (data.to_vec(), false)
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

#[derive(Debug, Clone)]
pub struct FieldMeta {
    pub name: String,
    pub message_type: Option<String>,
    pub value_map: HashMap<String, String>,
}

pub type SchemaMap = HashMap<String, HashMap<u32, FieldMeta>>;

/// Check if raw bytes parse cleanly as a protobuf wire message.
pub fn looks_like_protobuf(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let mut pos = 0usize;
    let mut fields = 0usize;
    while pos < data.len() {
        let Some(tag) = read_varint(data, &mut pos) else {
            return false;
        };
        let wire = (tag & 0x07) as u8;
        let field_num = tag >> 3;
        if field_num == 0 || field_num > 536_870_911 {
            return false;
        }
        match wire {
            0 => {
                if read_varint(data, &mut pos).is_none() {
                    return false;
                }
            }
            1 => {
                let Some(end) = pos.checked_add(8) else {
                    return false;
                };
                if end > data.len() {
                    return false;
                }
                pos = end;
            }
            2 => {
                let Some(len) = read_varint(data, &mut pos) else {
                    return false;
                };
                let Ok(len) = usize::try_from(len) else {
                    return false;
                };
                let Some(end) = pos.checked_add(len) else {
                    return false;
                };
                if end > data.len() {
                    return false;
                }
                pos = end;
            }
            5 => {
                let Some(end) = pos.checked_add(4) else {
                    return false;
                };
                if end > data.len() {
                    return false;
                }
                pos = end;
            }
            _ => return false,
        }
        fields += 1;
        if fields > 4096 {
            break;
        }
    }
    pos == data.len() && fields > 0
}

fn is_mostly_printable(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let good = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    good * 100 >= s.chars().count() * 90
}

/// Recursively decode protobuf wire bytes into a structured JSON Value.
pub fn decode_protobuf_wire(
    data: &[u8],
    schema: Option<&SchemaMap>,
    msg_name: Option<&str>,
    depth: usize,
) -> Option<Value> {
    if depth > 10 || data.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let mut out: Map<String, Value> = Map::new();
    let mut field_count = 0usize;

    let msg_fields = schema.and_then(|s| msg_name.and_then(|m| s.get(m)));

    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let wire = (tag & 0x07) as u8;
        let field_num = (tag >> 3) as u32;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }

        let meta = msg_fields.and_then(|m| m.get(&field_num));
        let key = meta
            .map(|m| format!("{} [#{field_num}]", m.name))
            .unwrap_or_else(|| format!("field_{field_num}"));

        let val = match wire {
            0 => {
                let v = read_varint(data, &mut pos)?;
                if let Some(mapped) = meta.and_then(|m| m.value_map.get(&v.to_string())) {
                    json!(format!("{v} ({mapped})"))
                } else {
                    json!(v)
                }
            }
            1 => {
                let end = pos.checked_add(8)?;
                if end > data.len() {
                    return None;
                }
                let v = u64::from_le_bytes(data[pos..end].try_into().ok()?);
                pos = end;
                json!(v)
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                let slice = &data[pos..end];
                pos = end;

                // Try nested message if schema specifies one
                if let Some(sub_msg) = meta.and_then(|m| m.message_type.as_deref()) {
                    if let Some(decoded) =
                        decode_protobuf_wire(slice, schema, Some(sub_msg), depth + 1)
                    {
                        decoded
                    } else {
                        decode_bytes_heuristically(slice, schema, depth)
                    }
                } else {
                    decode_bytes_heuristically(slice, schema, depth)
                }
            }
            5 => {
                let end = pos.checked_add(4)?;
                if end > data.len() {
                    return None;
                }
                let v = u32::from_le_bytes(data[pos..end].try_into().ok()?);
                pos = end;
                json!(v)
            }
            _ => return None,
        };

        match out.get_mut(&key) {
            Some(Value::Array(arr)) => arr.push(val),
            Some(existing) => {
                let prev = existing.take();
                *existing = Value::Array(vec![prev, val]);
            }
            None => {
                out.insert(key, val);
            }
        }
        field_count += 1;
        if field_count > 512 {
            out.insert("_truncated".to_string(), json!(true));
            break;
        }
    }

    if field_count == 0 {
        return None;
    }
    Some(Value::Object(out))
}

fn decode_bytes_heuristically(slice: &[u8], schema: Option<&SchemaMap>, depth: usize) -> Value {
    if slice.is_empty() {
        return json!("");
    }
    // Check gzip nested blob
    if slice.len() >= 4 && slice[0] == 0x1f && slice[1] == 0x8b {
        let (unpacked, ok) = maybe_gunzip(slice);
        if ok {
            if let Some(sub) = decode_protobuf_wire(&unpacked, schema, None, depth + 1) {
                return json!({ "_gzip_protobuf": sub });
            }
            if let Ok(s) = std::str::from_utf8(&unpacked)
                && is_mostly_printable(s) {
                    if let Ok(j) = serde_json::from_str::<Value>(s.trim()) {
                        return json!({ "_gzip_json": j });
                    }
                    return json!({ "_gzip_text": s });
                }
        }
    }
    // Try UTF-8 string / JSON first if cleanly printable
    if let Ok(s) = std::str::from_utf8(slice)
        && is_mostly_printable(s) {
            let trimmed = s.trim();
            if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
                && let Ok(j) = serde_json::from_str::<Value>(trimmed) {
                    return j;
                }
            return json!(s);
        }
    // Otherwise try nested protobuf wire
    if depth < 8 && looks_like_protobuf(slice)
        && let Some(sub) = decode_protobuf_wire(slice, schema, None, depth + 1) {
            return sub;
        }
    // Binary hex preview
    let preview_len = slice.len().min(64);
    let suffix = if slice.len() > preview_len {
        format!(" ... ({} bytes total)", slice.len())
    } else {
        String::new()
    };
    json!(format!(
        "0x{}{}",
        hex::encode(&slice[..preview_len]),
        suffix
    ))
}

/// Recursively parse a protobuf field-map JSON document into a `SchemaMap`.
pub fn parse_schema_json(raw_json: &str) -> SchemaMap {
    let mut map: SchemaMap = HashMap::new();
    let Ok(root) = serde_json::from_str::<Value>(raw_json) else {
        return map;
    };
    let Some(obj) = root.as_object() else {
        return map;
    };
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
                    let mut value_map = HashMap::new();
                    if let Some(vm) = meta_val.get("value_map").and_then(|v| v.as_object()) {
                        for (k, v) in vm {
                            if let Some(s) = v.as_str() {
                                value_map.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    f_map.insert(
                        num,
                        FieldMeta {
                            name,
                            message_type,
                            value_map,
                        },
                    );
                }
            }
        }
        map.insert(msg_name.clone(), f_map);
    }
    map
}

/// Recursively search a decoded JSON structure for interesting strings/identifiers.
pub fn extract_highlights(val: &Value, keys: &[&str], out: &mut Map<String, Value>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                for want in keys {
                    if kl.contains(want) && !out.contains_key(*want) {
                        match v {
                            Value::String(s) if !s.is_empty() && s.len() < 200 => {
                                out.insert((*want).to_string(), json!(s));
                            }
                            Value::Number(n) => {
                                out.insert((*want).to_string(), json!(n));
                            }
                            _ => {}
                        }
                    }
                }
                extract_highlights(v, keys, out);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(20) {
                extract_highlights(item, keys, out);
            }
        }
        _ => {}
    }
}
