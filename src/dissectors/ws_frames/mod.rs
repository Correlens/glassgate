use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::{decode_protobuf_wire, looks_like_protobuf};
use serde_json::{Map, Value, json};

pub const MAX_WS_TAP_BYTES: usize = 64 * 1024;
const MAX_DECODED_FRAMES: usize = 100;

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let p = inp.path.to_ascii_lowercase();
    let rct = inp.resp_content_type.to_ascii_lowercase();

    for (k, v) in inp.req_headers {
        if k.eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket") {
            return true;
        }
        if k.eq_ignore_ascii_case("sec-websocket-key") {
            return true;
        }
    }
    if h.starts_with("ws.")
        || h.contains("ws.chatgpt.com")
        || h.contains("alive.github.com")
        || h.contains("tunnel-edge")
        || h.contains("tunnel-control")
        || h.contains("mqtt")
        || p.contains("/websocket")
        || p.contains("/socket.io")
        || p.contains("/mqtt")
        || p == "/ws"
        || p.starts_with("/ws/")
    {
        return true;
    }
    if rct.contains("text/event-stream") {
        return true;
    }
    if looks_like_mqtt(inp.req_body) || looks_like_mqtt(inp.resp_body) {
        return true;
    }
    false
}

fn opcode_name(op: u8) -> &'static str {
    match op {
        0x0 => "continuation",
        0x1 => "text",
        0x2 => "binary",
        0x8 => "close",
        0x9 => "ping",
        0xA => "pong",
        _ => "reserved",
    }
}

fn decode_ws_payload(opcode: u8, payload: &[u8]) -> Value {
    if payload.is_empty() {
        return Value::Null;
    }
    if opcode == 0x8 && payload.len() >= 2 {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
        return json!({ "close_code": code, "reason": reason });
    }
    if opcode == 0x1 || opcode == 0x0 {
        if let Ok(s) = std::str::from_utf8(payload) {
            let trimmed = s.trim();
            if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
            {
                if let Ok(j) = serde_json::from_str::<Value>(trimmed) {
                    return j;
                }
            }
            let preview: String = s.chars().take(2048).collect();
            return json!(preview);
        }
    }
    // Binary frame: try JSON, then Protobuf wire, then UTF-8, then hex
    if let Ok(s) = std::str::from_utf8(payload) {
        let trimmed = s.trim();
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            if let Ok(j) = serde_json::from_str::<Value>(trimmed) {
                return j;
            }
        }
    }
    if looks_like_protobuf(payload) {
        if let Some(pb) = decode_protobuf_wire(payload, None, None, 0) {
            return json!({ "_protobuf_wire": pb });
        }
    }
    if let Ok(s) = std::str::from_utf8(payload) {
        if s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        {
            return json!(s.chars().take(2048).collect::<String>());
        }
    }
    let hex_len = payload.len().min(64);
    json!(format!(
        "0x{}{}",
        hex::encode(&payload[..hex_len]),
        if payload.len() > hex_len {
            format!(" ... ({} B)", payload.len())
        } else {
            String::new()
        }
    ))
}

/// Parses RFC 6455 WebSocket frames from a tapped byte buffer (bounds-checked, panic-free).
pub fn parse_rfc6455_frames(buf: &[u8], direction: &str) -> Vec<Value> {
    let mut frames = Vec::new();
    let mut pos = 0usize;

    while pos + 2 <= buf.len() && frames.len() < MAX_DECODED_FRAMES {
        let b0 = buf[pos];
        let b1 = buf[pos + 1];
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let len_code = (b1 & 0x7f) as u64;
        pos += 2;

        // Reject invalid reserved opcodes if buffer doesn't look like WS frames
        if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
            break;
        }

        let payload_len: usize = if len_code <= 125 {
            len_code as usize
        } else if len_code == 126 {
            if pos + 2 > buf.len() {
                break;
            }
            let l = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            l
        } else {
            if pos + 8 > buf.len() {
                break;
            }
            let raw_l = u64::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            pos += 8;
            let Ok(l) = usize::try_from(raw_l) else {
                break;
            };
            l
        };

        let mask_key = if masked {
            if pos + 4 > buf.len() {
                break;
            }
            let mk = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
            pos += 4;
            Some(mk)
        } else {
            None
        };

        // Guard against truncated frame at end of bounded tap buffer
        let Some(end) = pos.checked_add(payload_len) else {
            break;
        };
        let available_end = end.min(buf.len());
        let truncated = end > buf.len();
        let raw_slice = &buf[pos..available_end];
        pos = available_end;

        let unmasked: Vec<u8> = if let Some(mk) = mask_key {
            raw_slice
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mk[i & 3])
                .collect()
        } else {
            raw_slice.to_vec()
        };

        let decoded = decode_ws_payload(opcode, &unmasked);
        frames.push(json!({
            "direction": direction,
            "fin": fin,
            "opcode": opcode_name(opcode),
            "masked": masked,
            "bytes": payload_len,
            "truncated": truncated,
            "payload": decoded,
        }));
        if truncated {
            break;
        }
    }
    frames
}

fn parse_generic_sse(buf: &[u8]) -> Option<Vec<Value>> {
    let text = std::str::from_utf8(buf).ok()?;
    if !text.contains("data:") {
        return None;
    }
    let mut events = Vec::new();
    let mut cur_event = String::new();
    let mut cur_id = String::new();
    let mut cur_data = Vec::new();

    let flush = |events: &mut Vec<Value>, ev: &mut String, id: &mut String, data: &mut Vec<String>| {
        if data.is_empty() && ev.is_empty() {
            return;
        }
        let joined = data.join("\n");
        let payload = serde_json::from_str::<Value>(joined.trim()).unwrap_or_else(|_| json!(joined));
        events.push(json!({
            "event": if ev.is_empty() { "message" } else { ev.as_str() },
            "id": if id.is_empty() { Value::Null } else { json!(id.clone()) },
            "data": payload,
        }));
        ev.clear();
        id.clear();
        data.clear();
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut events, &mut cur_event, &mut cur_id, &mut cur_data);
            if events.len() >= MAX_DECODED_FRAMES {
                break;
            }
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("event:") {
            cur_event = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("id:") {
            cur_id = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("data:") {
            cur_data.push(v.trim().to_string());
        }
    }
    if events.len() < MAX_DECODED_FRAMES {
        flush(&mut events, &mut cur_event, &mut cur_id, &mut cur_data);
    }
    if events.is_empty() {
        None
    } else {
        Some(events)
    }
}

/// Heuristic check for MQTT v3.1.1 / v5.0 control packets.
pub fn looks_like_mqtt(buf: &[u8]) -> bool {
    if buf.len() < 2 {
        return false;
    }
    let pkt_type = buf[0] >> 4;
    if !(1..=15).contains(&pkt_type) {
        return false;
    }
    let Some((rem_len, hdr_len)) = decode_mqtt_remaining_len(&buf[1..]) else {
        return false;
    };
    let total = 1 + hdr_len + rem_len;
    // CONNECT packet starts with protocol name length 0x00 0x04 "MQTT" or 0x00 0x06 "MQIsdp"
    if pkt_type == 1 && buf.len() >= 1 + hdr_len + 6 {
        let p = 1 + hdr_len;
        if buf[p..].starts_with(b"\x00\x04MQTT") || buf[p..].starts_with(b"\x00\x06MQIsdp") {
            return true;
        }
    }
    // CONNACK (type 2, rem_len 2..=32), PINGREQ (12, 0), PINGRESP (13, 0), DISCONNECT (14, 0..=4)
    if (pkt_type == 2 && (2..=32).contains(&rem_len) && buf.len() >= total)
        || ((pkt_type == 12 || pkt_type == 13) && rem_len == 0 && (buf[0] & 0x0f) == 0)
    {
        return true;
    }
    false
}

fn decode_mqtt_remaining_len(slice: &[u8]) -> Option<(usize, usize)> {
    let mut multiplier = 1usize;
    let mut value = 0usize;
    let mut idx = 0usize;
    loop {
        if idx >= slice.len() || idx >= 4 {
            return None;
        }
        let enc = slice[idx];
        value = value.checked_add(((enc & 0x7f) as usize).checked_mul(multiplier)?)?;
        idx += 1;
        if (enc & 0x80) == 0 {
            return Some((value, idx));
        }
        multiplier = multiplier.checked_mul(128)?;
    }
}

fn mqtt_packet_type_name(pkt_type: u8) -> &'static str {
    match pkt_type {
        1 => "CONNECT",
        2 => "CONNACK",
        3 => "PUBLISH",
        4 => "PUBACK",
        5 => "PUBREC",
        6 => "PUBREL",
        7 => "PUBCOMP",
        8 => "SUBSCRIBE",
        9 => "SUBACK",
        10 => "UNSUBSCRIBE",
        11 => "UNSUBACK",
        12 => "PINGREQ",
        13 => "PINGRESP",
        14 => "DISCONNECT",
        15 => "AUTH",
        _ => "RESERVED",
    }
}

/// Parses MQTT v3.1.1 / v5.0 control packets from a stream tap buffer.
pub fn parse_mqtt_packets(buf: &[u8], direction: &str) -> Vec<Value> {
    let mut packets = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= buf.len() && packets.len() < MAX_DECODED_FRAMES {
        let b0 = buf[pos];
        let pkt_type = b0 >> 4;
        let flags = b0 & 0x0f;
        if !(1..=15).contains(&pkt_type) {
            break;
        }
        let Some((rem_len, len_bytes)) = decode_mqtt_remaining_len(&buf[pos + 1..]) else {
            break;
        };
        let body_start = pos + 1 + len_bytes;
        if body_start > buf.len() {
            break;
        }
        let body_end = body_start.saturating_add(rem_len).min(buf.len());
        let truncated = body_start.saturating_add(rem_len) > buf.len();
        let body = &buf[body_start..body_end];
        pos = body_end;

        let mut detail = Map::new();
        match pkt_type {
            1 if body.len() >= 6 => {
                // CONNECT
                let proto_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                if 2 + proto_len + 4 <= body.len() {
                    let proto_name = String::from_utf8_lossy(&body[2..2 + proto_len]).into_owned();
                    let level = body[2 + proto_len];
                    let conn_flags = body[2 + proto_len + 1];
                    let keep_alive =
                        u16::from_be_bytes([body[2 + proto_len + 2], body[2 + proto_len + 3]]);
                    detail.insert("protocol".into(), json!(proto_name));
                    detail.insert(
                        "version".into(),
                        json!(match level {
                            3 => "3.1",
                            4 => "3.1.1",
                            5 => "5.0",
                            _ => "unknown",
                        }),
                    );
                    detail.insert("keep_alive_sec".into(), json!(keep_alive));
                    detail.insert("clean_start".into(), json!((conn_flags & 0x02) != 0));
                    let mut p = 2 + proto_len + 4;
                    if level == 5 {
                        if let Some((prop_len, pl_bytes)) = decode_mqtt_remaining_len(&body[p..]) {
                            p = (p + pl_bytes + prop_len).min(body.len());
                        }
                    }
                    if p + 2 <= body.len() {
                        let cid_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                        p += 2;
                        if p + cid_len <= body.len() {
                            detail.insert(
                                "client_id".into(),
                                json!(String::from_utf8_lossy(&body[p..p + cid_len]).into_owned()),
                            );
                        }
                    }
                }
            }
            2 if body.len() >= 2 => {
                // CONNACK
                detail.insert("session_present".into(), json!((body[0] & 0x01) != 0));
                detail.insert("return_code".into(), json!(body[1]));
            }
            3 if body.len() >= 2 => {
                // PUBLISH
                let qos = (flags >> 1) & 0x03;
                let retain = (flags & 0x01) != 0;
                let dup = (flags & 0x08) != 0;
                let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut p = 2usize;
                if p + tlen <= body.len() {
                    let topic = String::from_utf8_lossy(&body[p..p + tlen]).into_owned();
                    detail.insert("topic".into(), json!(topic));
                    p += tlen;
                    if qos > 0 && p + 2 <= body.len() {
                        let pkt_id = u16::from_be_bytes([body[p], body[p + 1]]);
                        detail.insert("packet_id".into(), json!(pkt_id));
                        p += 2;
                    }
                    let payload = &body[p..];
                    detail.insert("qos".into(), json!(qos));
                    detail.insert("retain".into(), json!(retain));
                    detail.insert("dup".into(), json!(dup));
                    detail.insert("payload".into(), decode_ws_payload(0x2, payload));
                }
            }
            8 if body.len() >= 2 => {
                // SUBSCRIBE
                let pkt_id = u16::from_be_bytes([body[0], body[1]]);
                detail.insert("packet_id".into(), json!(pkt_id));
                let mut p = 2usize;
                let mut topics = Vec::new();
                while p + 2 <= body.len() && topics.len() < 16 {
                    let tl = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                    p += 2;
                    if p + tl > body.len() {
                        break;
                    }
                    let tf = String::from_utf8_lossy(&body[p..p + tl]).into_owned();
                    p += tl;
                    let opts = if p < body.len() {
                        let o = body[p];
                        p += 1;
                        o
                    } else {
                        0
                    };
                    topics.push(json!({ "topic_filter": tf, "qos": opts & 0x03 }));
                }
                detail.insert("subscriptions".into(), json!(topics));
            }
            _ => {
                if !body.is_empty() {
                    detail.insert("payload".into(), decode_ws_payload(0x2, body));
                }
            }
        }

        packets.push(json!({
            "direction": direction,
            "packet_type": mqtt_packet_type_name(pkt_type),
            "type_code": pkt_type,
            "flags": flags,
            "bytes": rem_len,
            "truncated": truncated,
            "detail": detail,
        }));
        if truncated {
            break;
        }
    }
    packets
}

/// Parses custom ALPN / multiplexed binary tunnel streams (Yamux 12-byte headers,
/// length-prefixed JSON/Protobuf frames, or custom edge tunnel chunks).
pub fn parse_tunnel_stream(buf: &[u8], direction: &str) -> Vec<Value> {
    if buf.is_empty() {
        return Vec::new();
    }
    // 1. Check if stream starts with RFC 6455 WebSocket frames
    let ws = parse_rfc6455_frames(buf, direction);
    if !ws.is_empty() {
        return ws;
    }
    // 2. Check if stream is MQTT
    if looks_like_mqtt(buf) {
        let mqtt = parse_mqtt_packets(buf, direction);
        if !mqtt.is_empty() {
            return mqtt;
        }
    }
    // 3. Check for Yamux multiplexed frames (version=0, type=0..=3, 12-byte big-endian header)
    if buf.len() >= 12 && buf[0] == 0x00 && buf[1] <= 0x03 {
        let mut frames = Vec::new();
        let mut pos = 0usize;
        while pos + 12 <= buf.len() && frames.len() < MAX_DECODED_FRAMES {
            let ver = buf[pos];
            let ftype = buf[pos + 1];
            if ver != 0 || ftype > 3 {
                break;
            }
            let flags = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
            let stream_id =
                u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
            let length =
                u32::from_be_bytes([buf[pos + 8], buf[pos + 9], buf[pos + 10], buf[pos + 11]])
                    as usize;
            pos += 12;
            let data_len = if ftype == 0x00 { length } else { 0 };
            let end = pos.saturating_add(data_len).min(buf.len());
            let slice = &buf[pos..end];
            pos = end;
            let type_name = match ftype {
                0 => "Data",
                1 => "WindowUpdate",
                2 => "Ping",
                3 => "GoAway",
                _ => "Unknown",
            };
            frames.push(json!({
                "direction": direction,
                "mux": "yamux",
                "frame_type": type_name,
                "flags": flags,
                "stream_id": stream_id,
                "length": length,
                "payload": decode_ws_payload(0x2, slice),
            }));
            if end < pos.saturating_add(data_len) {
                break;
            }
        }
        if !frames.is_empty() {
            return frames;
        }
    }
    // 4. Fallback: decode as structured JSON lines, Protobuf wire, UTF-8 text, or hex chunk summary
    vec![json!({
        "direction": direction,
        "bytes": buf.len(),
        "payload": decode_ws_payload(0x2, buf),
    })]
}

/// Dissect a non-HTTP TLS-TUNNEL or TCP stream tap (MQTT, edge tunnel, Yamux, custom ALPN).
pub fn dissect_stream_tap(
    host: &str,
    path: &str,
    proto_hint: &str,
    alpn: Option<&str>,
    dst_port: u16,
    c2s_tap: &[u8],
    s2c_tap: &[u8],
    total_up: u64,
    total_down: u64,
) -> (Value, String, String) {
    let h_low = host.to_ascii_lowercase();
    let alpn_str = alpn.unwrap_or("").to_string();
    let is_mqtt = dst_port == 1883
        || dst_port == 8883
        || alpn_str.eq_ignore_ascii_case("mqtt")
        || h_low.contains("mqtt")
        || looks_like_mqtt(c2s_tap)
        || looks_like_mqtt(s2c_tap);

    let (protocol_label, c2s_frames, s2c_frames) = if is_mqtt {
        (
            "MQTT (v3.1.1 / v5.0)".to_string(),
            parse_mqtt_packets(c2s_tap, "client->server"),
            parse_mqtt_packets(s2c_tap, "server->client"),
        )
    } else {
        let label = if h_low.contains("tunnel-edge") {
            if alpn_str.is_empty() {
                "Edge Tunnel (TLS Stream)".to_string()
            } else {
                format!("Edge Tunnel (ALPN: {alpn_str})")
            }
        } else if !alpn_str.is_empty() {
            format!("{proto_hint} Stream (ALPN: {alpn_str})")
        } else {
            format!("{proto_hint} Binary / Multiplexed Stream")
        };
        (
            label,
            parse_tunnel_stream(c2s_tap, "client->server"),
            parse_tunnel_stream(s2c_tap, "server->client"),
        )
    };

    let mut fields = Map::new();
    fields.insert("protocol_family".into(), json!(if is_mqtt { "mqtt" } else { "tunnel" }));
    if !alpn_str.is_empty() {
        fields.insert("alpn".into(), json!(alpn_str));
    }
    fields.insert("client_frames_decoded".into(), json!(c2s_frames.len()));
    fields.insert("server_frames_decoded".into(), json!(s2c_frames.len()));
    fields.insert("total_up_bytes".into(), json!(total_up));
    fields.insert("total_down_bytes".into(), json!(total_down));
    fields.insert("tap_cap_bytes".into(), json!(MAX_WS_TAP_BYTES));

    let summary = format!(
        "{} · {}:{} ({} c2s / {} s2c frames · {} B up / {} B down)",
        protocol_label,
        host,
        dst_port,
        c2s_frames.len(),
        s2c_frames.len(),
        total_up,
        total_down
    );

    let req_preview = if !c2s_frames.is_empty() {
        serde_json::to_string_pretty(&c2s_frames)
            .unwrap_or_else(|_| format!("[{protocol_label}: {} c2s frames]", c2s_frames.len()))
    } else {
        format!("[{protocol_label}: {total_up} B sent, {total_down} B received]")
    };
    let resp_preview = if !s2c_frames.is_empty() {
        serde_json::to_string_pretty(&s2c_frames)
            .unwrap_or_else(|_| format!("[{protocol_label}: {} s2c frames]", s2c_frames.len()))
    } else {
        String::new()
    };

    let dissection = json!({
        "dissector": "ws_frames",
        "protocol": protocol_label,
        "category": "realtime",
        "confidence": 0.94,
        "summary": summary,
        "fields": fields,
        "path": path,
        "decoded_request": c2s_frames,
        "decoded_response": s2c_frames,
    });
    (dissection, req_preview, resp_preview)
}

/// Dissect a live tapped WebSocket connection (client->server & server->client wire buffers).
/// Returns `(dissection_json, req_preview_text, resp_preview_text)`.
pub fn dissect_ws_stream(
    host: &str,
    path: &str,
    req_headers: &[(String, String)],
    c2s_tap: &[u8],
    s2c_tap: &[u8],
    total_up: u64,
    total_down: u64,
) -> (Value, String, String) {
    let c2s_frames = parse_rfc6455_frames(c2s_tap, "client->server");
    let s2c_frames = parse_rfc6455_frames(s2c_tap, "server->client");

    let mut subproto = String::new();
    for (k, v) in req_headers {
        if k.eq_ignore_ascii_case("sec-websocket-protocol") {
            subproto = v.clone();
            break;
        }
    }

    let mut fields = Map::new();
    fields.insert("client_frames_decoded".into(), json!(c2s_frames.len()));
    fields.insert("server_frames_decoded".into(), json!(s2c_frames.len()));
    fields.insert("total_up_bytes".into(), json!(total_up));
    fields.insert("total_down_bytes".into(), json!(total_down));
    fields.insert("tap_cap_bytes".into(), json!(MAX_WS_TAP_BYTES));
    if !subproto.is_empty() {
        fields.insert("subprotocol".into(), json!(subproto));
    }

    let summary = format!(
        "WebSocket Stream · {} ({} c2s / {} s2c frames decoded · {} B up / {} B down)",
        host,
        c2s_frames.len(),
        s2c_frames.len(),
        total_up,
        total_down
    );

    let req_preview = if !c2s_frames.is_empty() {
        serde_json::to_string_pretty(&c2s_frames)
            .unwrap_or_else(|_| format!("[WebSocket: {} c2s frames]", c2s_frames.len()))
    } else {
        format!("[WebSocket stream: {total_up} B sent, {total_down} B received]")
    };
    let resp_preview = if !s2c_frames.is_empty() {
        serde_json::to_string_pretty(&s2c_frames)
            .unwrap_or_else(|_| format!("[WebSocket: {} s2c frames]", s2c_frames.len()))
    } else {
        String::new()
    };

    let dissection = json!({
        "dissector": "ws_frames",
        "protocol": "WebSocket (RFC 6455)",
        "category": "realtime",
        "confidence": 0.95,
        "summary": summary,
        "fields": fields,
        "path": path,
        "decoded_request": c2s_frames,
        "decoded_response": s2c_frames,
    });
    (dissection, req_preview, resp_preview)
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    // 1. Check for SSE event stream first if resp_content_type is text/event-stream
    if inp
        .resp_content_type
        .to_ascii_lowercase()
        .contains("text/event-stream")
    {
        if let Some(events) = parse_generic_sse(inp.resp_body) {
            let mut fields = Map::new();
            fields.insert("sse_events".into(), json!(events.len()));
            let event_types: Vec<String> = events
                .iter()
                .filter_map(|e| e.get("event").and_then(|v| v.as_str()).map(str::to_string))
                .take(10)
                .collect();
            fields.insert("event_types".into(), json!(event_types));
            return json!({
                "dissector": "ws_frames",
                "protocol": "SSE Event Stream",
                "category": "realtime",
                "confidence": 0.92,
                "summary": format!("SSE Stream · {} ({} event(s))", inp.host, events.len()),
                "fields": fields,
                "decoded_request": serde_json::from_slice::<Value>(inp.req_body).unwrap_or(Value::Null),
                "decoded_response": events,
            });
        }
    }

    // 1b. Check for MQTT packets in req_body / resp_body
    if looks_like_mqtt(inp.req_body) || looks_like_mqtt(inp.resp_body) {
        let c2s = parse_mqtt_packets(inp.req_body, "client->server");
        let s2c = parse_mqtt_packets(inp.resp_body, "server->client");
        let mut fields = Map::new();
        fields.insert("protocol_family".into(), json!("mqtt"));
        fields.insert("client_packets".into(), json!(c2s.len()));
        fields.insert("server_packets".into(), json!(s2c.len()));
        return json!({
            "dissector": "ws_frames",
            "protocol": "MQTT (v3.1.1 / v5.0)",
            "category": "realtime",
            "confidence": 0.95,
            "summary": format!("MQTT Stream · {} ({} c2s / {} s2c packets)", inp.host, c2s.len(), s2c.len()),
            "fields": fields,
            "decoded_request": c2s,
            "decoded_response": s2c,
        });
    }

    // 2. Try parsing RFC 6455 WebSocket frames in req_body and resp_body
    let c2s_frames = parse_rfc6455_frames(inp.req_body, "client->server");
    let s2c_frames = parse_rfc6455_frames(inp.resp_body, "server->client");
    let mut fields = Map::new();
    fields.insert("client_frames_decoded".into(), json!(c2s_frames.len()));
    fields.insert("server_frames_decoded".into(), json!(s2c_frames.len()));
    fields.insert("req_bytes".into(), json!(inp.req_body.len()));
    fields.insert("resp_bytes".into(), json!(inp.resp_body.len()));

    let summary = if !c2s_frames.is_empty() || !s2c_frames.is_empty() {
        format!(
            "WebSocket Frames · {} ({} c2s / {} s2c frames)",
            inp.host,
            c2s_frames.len(),
            s2c_frames.len()
        )
    } else {
        format!(
            "WebSocket / Realtime · {}{} ({} -> {} B)",
            inp.host,
            inp.path.split('?').next().unwrap_or("/"),
            inp.req_body.len(),
            inp.resp_body.len()
        )
    };

    let decoded_req = if !c2s_frames.is_empty() {
        Value::Array(c2s_frames)
    } else {
        serde_json::from_slice::<Value>(inp.req_body).unwrap_or_else(|_| {
            if inp.req_body.is_empty() {
                Value::Null
            } else {
                json!(String::from_utf8_lossy(&inp.req_body[..inp.req_body.len().min(2048)]))
            }
        })
    };
    let decoded_resp = if !s2c_frames.is_empty() {
        Value::Array(s2c_frames)
    } else {
        serde_json::from_slice::<Value>(inp.resp_body).unwrap_or_else(|_| {
            if inp.resp_body.is_empty() {
                Value::Null
            } else {
                json!(String::from_utf8_lossy(&inp.resp_body[..inp.resp_body.len().min(2048)]))
            }
        })
    };

    json!({
        "dissector": "ws_frames",
        "protocol": "WebSocket / SSE Frames",
        "category": "realtime",
        "confidence": 0.93,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_req,
        "decoded_response": decoded_resp,
    })
}
