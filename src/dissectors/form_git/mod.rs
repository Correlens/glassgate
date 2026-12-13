use crate::dissectors::DissectionInput;
use crate::dissectors::protobuf_wire::maybe_gunzip;
use serde_json::{Map, Value, json};

pub fn matches(inp: &DissectionInput<'_>) -> bool {
    let p = inp.path.to_ascii_lowercase();
    let rct = inp.req_content_type.to_ascii_lowercase();
    let sct = inp.resp_content_type.to_ascii_lowercase();

    if p.contains("/git-upload-pack")
        || p.contains("/git-receive-pack")
        || (p.contains("/info/refs") && p.contains("service=git-"))
        || rct.contains("application/x-git-upload-pack")
        || rct.contains("application/x-git-receive-pack")
        || sct.contains("application/x-git-upload-pack")
        || sct.contains("application/x-git-receive-pack")
    {
        return true;
    }

    if rct.contains("application/x-www-form-urlencoded") || rct.contains("multipart/form-data") {
        return true;
    }

    false
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hx) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hx, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses Git Smart HTTP pkt-line framing (4-hex-digit length prefix) safely.
fn parse_git_pkt_lines(data: &[u8]) -> Value {
    let (raw, was_gz) = maybe_gunzip(data);
    let mut pos = 0usize;
    let mut wants = Vec::new();
    let mut haves = Vec::new();
    let mut refs = Vec::new();
    let mut commands = Vec::new();
    let mut capabilities = Vec::new();
    let mut raw_lines = Vec::new();
    let mut pack_bytes = 0usize;

    while pos + 4 <= raw.len() && raw_lines.len() < 256 {
        // Detect binary PACK payload following pkt-lines (git-receive-pack / upload-pack response)
        if &raw[pos..pos + 4] == b"PACK" {
            pack_bytes = raw.len() - pos;
            break;
        }
        let Ok(len_str) = std::str::from_utf8(&raw[pos..pos + 4]) else {
            break;
        };
        let Ok(pkt_len) = usize::from_str_radix(len_str, 16) else {
            break;
        };
        if pkt_len == 0 {
            pos += 4;
            continue;
        }
        if pkt_len <= 2 {
            // 0001 delim-pkt, 0002 response-end-pkt
            pos += 4;
            continue;
        }
        if pkt_len < 4 || pos.checked_add(pkt_len).is_none_or(|e| e > raw.len()) {
            break;
        }
        let line_bytes = &raw[pos + 4..pos + pkt_len];
        pos += pkt_len;

        // Skip sideband binary pack data (band 1) in upload-pack responses
        if line_bytes.first() == Some(&0x01) {
            pack_bytes = pack_bytes.saturating_add(line_bytes.len().saturating_sub(1));
            continue;
        }
        let clean_bytes = if line_bytes.first().is_some_and(|&b| b == 0x02 || b == 0x03) {
            &line_bytes[1..]
        } else {
            line_bytes
        };

        let text = String::from_utf8_lossy(clean_bytes);
        let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            raw_lines.push(trimmed.to_string());
            continue;
        }

        // Split optional NUL-delimited capabilities (e.g. `<sha> refs/heads/main\0multi_ack thin-pack`)
        let (main_part, cap_part) = match trimmed.split_once('\0') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        if let Some(caps) = cap_part {
            for c in caps.split_whitespace().take(32) {
                if !capabilities.iter().any(|x| x == c) {
                    capabilities.push(c.to_string());
                }
            }
        }

        if let Some(rest) = main_part.strip_prefix("want ") {
            let mut toks = rest.split_whitespace();
            if let Some(oid) = toks.next() {
                wants.push(oid.to_string());
            }
            for c in toks.take(32) {
                if !capabilities.iter().any(|x| x == c) {
                    capabilities.push(c.to_string());
                }
            }
        } else if let Some(rest) = main_part.strip_prefix("have ") {
            if let Some(oid) = rest.split_whitespace().next() {
                haves.push(oid.to_string());
            }
        } else {
            let toks: Vec<&str> = main_part.split_whitespace().collect();
            if toks.len() == 2 && toks[0].len() >= 7 && toks[0].chars().all(|c| c.is_ascii_hexdigit())
            {
                refs.push(json!({ "oid": toks[0], "ref": toks[1] }));
            } else if toks.len() == 3
                && toks[0].len() >= 7
                && toks[0].chars().all(|c| c.is_ascii_hexdigit())
                && toks[1].len() >= 7
                && toks[1].chars().all(|c| c.is_ascii_hexdigit())
            {
                commands.push(json!({ "old_oid": toks[0], "new_oid": toks[1], "ref": toks[2] }));
            } else {
                raw_lines.push(main_part.to_string());
            }
        }
    }

    json!({
        "gzip_compressed": was_gz,
        "wants": wants,
        "haves": haves,
        "refs": refs,
        "commands": commands,
        "capabilities": capabilities,
        "packfile_bytes": pack_bytes,
        "lines": raw_lines,
    })
}

fn dissect_git(inp: &DissectionInput<'_>) -> Value {
    let path_only = inp.path.split('?').next().unwrap_or(inp.path);
    let p_low = inp.path.to_ascii_lowercase();
    let service = if p_low.contains("git-receive-pack")
        || inp.req_content_type.contains("git-receive-pack")
    {
        "git-receive-pack"
    } else if p_low.contains("git-upload-pack")
        || inp.req_content_type.contains("git-upload-pack")
    {
        "git-upload-pack"
    } else {
        "git-smart-http"
    };

    let repo = path_only
        .trim_end_matches("/info/refs")
        .trim_end_matches("/git-upload-pack")
        .trim_end_matches("/git-receive-pack")
        .trim_start_matches('/')
        .to_string();

    let decoded_req = if inp.req_body.is_empty() {
        Value::Null
    } else {
        parse_git_pkt_lines(inp.req_body)
    };
    let decoded_resp = if inp.resp_body.is_empty() {
        Value::Null
    } else {
        parse_git_pkt_lines(inp.resp_body)
    };

    let wants_n = decoded_req
        .get("wants")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let cmds_n = decoded_req
        .get("commands")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let refs_n = decoded_resp
        .get("refs")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    let mut fields = Map::new();
    fields.insert("service".into(), json!(service));
    if !repo.is_empty() {
        fields.insert("repository".into(), json!(repo));
    }
    if wants_n > 0 {
        fields.insert("wants".into(), json!(wants_n));
    }
    if cmds_n > 0 {
        fields.insert("push_commands".into(), json!(cmds_n));
    }
    if refs_n > 0 {
        fields.insert("advertised_refs".into(), json!(refs_n));
    }

    let summary = format!(
        "Git Smart HTTP · {service} {} ({})",
        if repo.is_empty() { inp.host } else { &repo },
        if refs_n > 0 {
            format!("{refs_n} refs advertised")
        } else if cmds_n > 0 {
            format!("{cmds_n} push ref updates")
        } else if wants_n > 0 {
            format!("{wants_n} want(s)")
        } else {
            format!("{} -> {} B", inp.req_body.len(), inp.resp_body.len())
        }
    );

    json!({
        "dissector": "form_git",
        "protocol": "Git Smart HTTP",
        "category": "vcs",
        "confidence": 0.96,
        "summary": summary,
        "fields": fields,
        "decoded_request": decoded_req,
        "decoded_response": decoded_resp,
    })
}

fn extract_boundary(ct: &str) -> Option<String> {
    for part in ct.split(';').skip(1) {
        let t = part.trim();
        if let Some((k, v)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let clean = v.trim().trim_matches('"').trim_matches('\'');
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn dissect_multipart(inp: &DissectionInput<'_>) -> Value {
    let boundary = extract_boundary(inp.req_content_type).unwrap_or_default();
    let raw_str = String::from_utf8_lossy(inp.req_body);
    let mut parts_out = Vec::new();
    let mut part_names = Vec::new();

    if !boundary.is_empty() {
        let delim = format!("--{boundary}");
        for chunk in raw_str.split(&delim).skip(1).take(64) {
            let trimmed = chunk.trim_start_matches(&['\r', '\n'][..]);
            if trimmed.starts_with("--") || trimmed.is_empty() {
                continue;
            }
            let (hdr_block, body_part) = trimmed
                .split_once("\r\n\r\n")
                .or_else(|| trimmed.split_once("\n\n"))
                .unwrap_or(("", trimmed));
            let body_clean = body_part.trim_end_matches(&['\r', '\n'][..]);

            let mut name = String::new();
            let mut filename = String::new();
            let mut part_ct = String::new();
            for hline in hdr_block.lines() {
                if let Some((hk, hv)) = hline.split_once(':') {
                    let hkl = hk.trim().to_ascii_lowercase();
                    if hkl == "content-type" {
                        part_ct = hv.trim().to_string();
                    } else if hkl == "content-disposition" {
                        for seg in hv.split(';') {
                            let s = seg.trim();
                            if let Some(v) = s.strip_prefix("name=") {
                                name = v.trim().trim_matches('"').to_string();
                            } else if let Some(v) = s.strip_prefix("filename=") {
                                filename = v.trim().trim_matches('"').to_string();
                            }
                        }
                    }
                }
            }
            if !name.is_empty() && part_names.len() < 20 {
                part_names.push(name.clone());
            }
            let preview: String = body_clean.chars().take(512).collect();
            let val = serde_json::from_str::<Value>(body_clean.trim()).unwrap_or_else(|_| json!(preview));
            parts_out.push(json!({
                "name": name,
                "filename": if filename.is_empty() { Value::Null } else { json!(filename) },
                "content_type": if part_ct.is_empty() { Value::Null } else { json!(part_ct) },
                "bytes": body_clean.len(),
                "value": val,
            }));
        }
    }

    let mut fields = Map::new();
    fields.insert("form_type".into(), json!("multipart"));
    fields.insert("part_count".into(), json!(parts_out.len()));
    if !part_names.is_empty() {
        fields.insert("part_names".into(), json!(part_names));
    }

    json!({
        "dissector": "form_git",
        "protocol": "Multipart Form Data",
        "category": "http",
        "confidence": 0.92,
        "summary": format!("Multipart Form · {} part(s) [{}]", parts_out.len(), part_names.join(", ")),
        "fields": fields,
        "decoded_request": parts_out,
        "decoded_response": serde_json::from_slice::<Value>(inp.resp_body).unwrap_or(Value::Null),
    })
}

fn dissect_urlencoded(inp: &DissectionInput<'_>) -> Value {
    let raw = String::from_utf8_lossy(inp.req_body);
    let mut form = Map::new();
    let mut keys = Vec::new();

    for pair in raw.split('&').filter(|s| !s.is_empty()).take(256) {
        let (k, v) = match pair.split_once('=') {
            Some((a, b)) => (percent_decode(a), percent_decode(b)),
            None => (percent_decode(pair), String::new()),
        };
        if !k.is_empty() && keys.len() < 24 && !keys.iter().any(|x| x == &k) {
            keys.push(k.clone());
        }
        let val = serde_json::from_str::<Value>(v.trim()).unwrap_or_else(|_| json!(v));
        match form.get_mut(&k) {
            Some(Value::Array(arr)) => arr.push(val),
            Some(existing) => {
                let prev = existing.take();
                *existing = Value::Array(vec![prev, val]);
            }
            None => {
                form.insert(k, val);
            }
        }
    }

    let mut fields = Map::new();
    fields.insert("form_type".into(), json!("urlencoded"));
    fields.insert("field_count".into(), json!(form.len()));
    if !keys.is_empty() {
        fields.insert("keys".into(), json!(keys));
    }

    json!({
        "dissector": "form_git",
        "protocol": "URL-Encoded Form",
        "category": "http",
        "confidence": 0.91,
        "summary": format!(
            "Form Submit · {} field(s) [{}]",
            form.len(),
            keys.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ),
        "fields": fields,
        "decoded_request": Value::Object(form),
        "decoded_response": serde_json::from_slice::<Value>(inp.resp_body).unwrap_or(Value::Null),
    })
}

pub fn dissect(inp: &DissectionInput<'_>) -> Value {
    let p = inp.path.to_ascii_lowercase();
    let rct = inp.req_content_type.to_ascii_lowercase();
    let sct = inp.resp_content_type.to_ascii_lowercase();

    if p.contains("/git-upload-pack")
        || p.contains("/git-receive-pack")
        || (p.contains("/info/refs") && p.contains("service=git-"))
        || rct.contains("application/x-git-")
        || sct.contains("application/x-git-")
    {
        return dissect_git(inp);
    }
    if rct.contains("multipart/form-data") {
        return dissect_multipart(inp);
    }
    dissect_urlencoded(inp)
}
