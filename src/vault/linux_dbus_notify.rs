//! Minimal zero-dependency Linux D-Bus wire-protocol client for interactive
//! `org.freedesktop.Notifications` alerts (`Notify`, `ActionInvoked`, `ActivationToken`,
//! `NotificationClosed`, `CloseNotification`).
//!
//! Why this exists instead of shelling out to `/usr/bin/notify-send`:
//! Ubuntu's default `/etc/apparmor.d/notify-send` profile only allows
//! `member={GetServerInformation,Notify}` and explicitly DENIES `GetCapabilities`
//! and signal delivery (`ActionInvoked`), breaking clickable `--action=` notifications
//! on Ubuntu GNOME. Connecting directly to the user's session D-Bus from `glasstap`
//! itself keeps a single bus connection open (required for GNOME Shell's unicast
//! `ActionInvoked` and `ActivationToken` signals), bypasses the broken `notify-send`
//! AppArmor profile, and has zero external runtime dependencies.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxNotifyResult {
    pub notification_id: u32,
    pub action: Option<String>,
    pub activation_token: Option<String>,
    pub closed: bool,
}

/// Resolves the session D-Bus Unix socket path from `DBUS_SESSION_BUS_ADDRESS`
/// (e.g. `unix:path=/run/user/1000/bus,guid=...`) or defaults to `/run/user/<euid>/bus`.
pub fn resolve_session_bus_socket() -> Result<PathBuf> {
    if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        && let Some(p) = parse_dbus_unix_path(&addr)
    {
        return Ok(p);
    }
    let uid = unsafe { libc::geteuid() };
    let default_path = PathBuf::from(format!("/run/user/{uid}/bus"));
    if default_path.exists() {
        return Ok(default_path);
    }
    anyhow::bail!(
        "session D-Bus socket not found (DBUS_SESSION_BUS_ADDRESS unset and {} absent)",
        default_path.display()
    )
}

pub fn parse_dbus_unix_path(addr: &str) -> Option<PathBuf> {
    for part in addr.split(';') {
        let trimmed = part.trim();
        let Some(rest) = trimmed.strip_prefix("unix:") else {
            continue;
        };
        for kv in rest.split(',') {
            if let Some(raw_path) = kv.strip_prefix("path=")
                && !raw_path.is_empty()
            {
                return Some(PathBuf::from(percent_decode_dbus(raw_path)));
            }
        }
    }
    None
}

fn percent_decode_dbus(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    pad_to(buf, 4);
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_i32(buf: &mut Vec<u8>, v: i32) {
    pad_to(buf, 4);
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_string(buf: &mut Vec<u8>, s: &str) {
    pad_to(buf, 4);
    let b = s.as_bytes();
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
    buf.push(0);
}

fn write_signature(buf: &mut Vec<u8>, sig: &str) {
    let b = sig.as_bytes();
    buf.push(b.len() as u8);
    buf.extend_from_slice(b);
    buf.push(0);
}

enum HeaderField<'a> {
    Path(&'a str),
    Interface(&'a str),
    Member(&'a str),
    Destination(&'a str),
    Signature(&'a str),
}

fn encode_method_call(
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    destination: &str,
    signature: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut fields_buf = Vec::new();
    let mut fields = vec![
        HeaderField::Path(path),
        HeaderField::Interface(interface),
        HeaderField::Member(member),
        HeaderField::Destination(destination),
    ];
    if let Some(sig) = signature {
        fields.push(HeaderField::Signature(sig));
    }

    for f in fields {
        // Each header field struct `(yv)` aligns to 8 bytes relative to start of message.
        // Because the fields array starts at message byte offset 16 (already 8-byte aligned),
        // aligning `fields_buf` to 8 aligns each struct to 8 bytes in the full message.
        pad_to(&mut fields_buf, 8);
        match f {
            HeaderField::Path(v) => {
                fields_buf.push(1);
                write_signature(&mut fields_buf, "o");
                write_string(&mut fields_buf, v);
            }
            HeaderField::Interface(v) => {
                fields_buf.push(2);
                write_signature(&mut fields_buf, "s");
                write_string(&mut fields_buf, v);
            }
            HeaderField::Member(v) => {
                fields_buf.push(3);
                write_signature(&mut fields_buf, "s");
                write_string(&mut fields_buf, v);
            }
            HeaderField::Destination(v) => {
                fields_buf.push(6);
                write_signature(&mut fields_buf, "s");
                write_string(&mut fields_buf, v);
            }
            HeaderField::Signature(v) => {
                fields_buf.push(8);
                write_signature(&mut fields_buf, "g");
                write_signature(&mut fields_buf, v);
            }
        }
    }

    let mut msg = Vec::with_capacity(24 + fields_buf.len() + body.len());
    msg.push(b'l'); // little-endian
    msg.push(1); // METHOD_CALL
    msg.push(0); // flags
    msg.push(1); // protocol version 1
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields_buf.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields_buf);
    pad_to(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

#[allow(clippy::too_many_arguments)]
pub fn encode_notify_body(
    app_name: &str,
    replaces_id: u32,
    app_icon: &str,
    summary: &str,
    body: &str,
    actions: &[(&str, &str)],
    urgency: u8,
    expire_timeout_ms: i32,
) -> Vec<u8> {
    let mut b = Vec::new();
    write_string(&mut b, app_name);
    write_u32(&mut b, replaces_id);
    write_string(&mut b, app_icon);
    write_string(&mut b, summary);
    write_string(&mut b, body);

    // `as` actions array: [key1, label1, key2, label2, ...]
    let mut actions_bytes = Vec::new();
    for (key, label) in actions {
        write_string(&mut actions_bytes, key);
        write_string(&mut actions_bytes, label);
    }
    write_u32(&mut b, actions_bytes.len() as u32);
    b.extend_from_slice(&actions_bytes);

    // `a{sv}` hints dict: align 4 for array length, then align 8 before first DICT_ENTRY `{sv}`.
    pad_to(&mut b, 4);
    let len_pos = b.len();
    b.extend_from_slice(&0u32.to_le_bytes());
    pad_to(&mut b, 8);
    let dict_start = b.len();

    // Entry: "urgency" -> variant byte(urgency)
    write_string(&mut b, "urgency");
    write_signature(&mut b, "y");
    b.push(urgency);

    let dict_len = (b.len() - dict_start) as u32;
    b[len_pos..len_pos + 4].copy_from_slice(&dict_len.to_le_bytes());

    // `i` expire_timeout
    write_i32(&mut b, expire_timeout_ms);
    b
}

#[derive(Debug)]
struct DecodedMsg {
    msg_type: u8,
    endian: u8,
    member: Option<String>,
    reply_serial: Option<u32>,
    body: Vec<u8>,
}

fn read_u32_at(buf: &[u8], pos: &mut usize, endian: u8) -> Result<u32> {
    let rem = *pos % 4;
    if rem != 0 {
        *pos += 4 - rem;
    }
    if *pos + 4 > buf.len() {
        anyhow::bail!("truncated D-Bus u32");
    }
    let bytes: [u8; 4] = buf[*pos..*pos + 4].try_into().unwrap();
    *pos += 4;
    Ok(if endian == b'B' {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
}

fn read_string_at(buf: &[u8], pos: &mut usize, endian: u8) -> Result<String> {
    let len = read_u32_at(buf, pos, endian)? as usize;
    if *pos + len + 1 > buf.len() {
        anyhow::bail!("truncated D-Bus string");
    }
    let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned();
    *pos += len + 1; // skip trailing NUL
    Ok(s)
}

fn read_sig_at(buf: &[u8], pos: &mut usize) -> Result<String> {
    if *pos >= buf.len() {
        anyhow::bail!("truncated D-Bus signature len");
    }
    let len = buf[*pos] as usize;
    *pos += 1;
    if *pos + len + 1 > buf.len() {
        anyhow::bail!("truncated D-Bus signature");
    }
    let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned();
    *pos += len + 1;
    Ok(s)
}

fn skip_variant_value(buf: &[u8], pos: &mut usize, endian: u8, sig: &str) -> Result<()> {
    match sig {
        "y" => {
            *pos += 1;
        }
        "b" | "u" | "i" | "h" => {
            let _ = read_u32_at(buf, pos, endian)?;
        }
        "n" | "q" => {
            let rem = *pos % 2;
            if rem != 0 {
                *pos += 2 - rem;
            }
            *pos += 2;
        }
        "x" | "t" | "d" => {
            let rem = *pos % 8;
            if rem != 0 {
                *pos += 8 - rem;
            }
            *pos += 8;
        }
        "s" | "o" => {
            let _ = read_string_at(buf, pos, endian)?;
        }
        "g" => {
            let _ = read_sig_at(buf, pos)?;
        }
        _ => anyhow::bail!("unsupported header variant signature '{sig}'"),
    }
    Ok(())
}

fn read_dbus_message<R: Read>(reader: &mut R) -> std::io::Result<Option<DecodedMsg>> {
    let mut fixed = [0u8; 16];
    match reader.read_exact(&mut fixed) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }

    let endian = fixed[0];
    let msg_type = fixed[1];
    let u32_from = |b: [u8; 4]| {
        if endian == b'B' {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let body_len = u32_from(fixed[4..8].try_into().unwrap()) as usize;
    let fields_len = u32_from(fixed[12..16].try_into().unwrap()) as usize;

    // Protect against corrupt/oversized frames on the local bus.
    if fields_len > 64 * 1024 || body_len > 2 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversized D-Bus frame",
        ));
    }

    let header_unpadded = 16 + fields_len;
    let header_padded = (header_unpadded + 7) & !7;
    let pad_len = header_padded - header_unpadded;

    let mut rest = vec![0u8; fields_len + pad_len + body_len];
    reader.read_exact(&mut rest)?;

    let fields_slice = &rest[..fields_len];
    let body = rest[fields_len + pad_len..].to_vec();

    let mut member = None;
    let mut reply_serial = None;
    let mut pos = 0usize;
    while pos < fields_slice.len() {
        let rem = pos % 8;
        if rem != 0 {
            pos += 8 - rem;
        }
        if pos >= fields_slice.len() {
            break;
        }
        let code = fields_slice[pos];
        pos += 1;
        let Ok(sig) = read_sig_at(fields_slice, &mut pos) else {
            break;
        };
        match (code, sig.as_str()) {
            (3, "s") => {
                if let Ok(m) = read_string_at(fields_slice, &mut pos, endian) {
                    member = Some(m);
                }
            }
            (5, "u") => {
                if let Ok(rs) = read_u32_at(fields_slice, &mut pos, endian) {
                    reply_serial = Some(rs);
                }
            }
            _ => {
                if skip_variant_value(fields_slice, &mut pos, endian, &sig).is_err() {
                    break;
                }
            }
        }
    }

    Ok(Some(DecodedMsg {
        msg_type,
        endian,
        member,
        reply_serial,
        body,
    }))
}

fn dbus_sasl_external_auth(stream: &mut UnixStream) -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    let uid_str = uid.to_string();
    let uid_hex: String = uid_str.bytes().map(|b| format!("{b:02x}")).collect();

    stream.write_all(&[0u8])?;
    stream.write_all(format!("AUTH EXTERNAL {uid_hex}\r\n").as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if !line.starts_with("OK ") {
        anyhow::bail!("D-Bus EXTERNAL auth rejected: {}", line.trim());
    }

    stream.write_all(b"BEGIN\r\n")?;
    stream.flush()?;
    Ok(())
}

/// Sends an interactive critical desktop notification over the user's session D-Bus
/// and waits up to `timeout_secs` on the **same connection** for `ActionInvoked`,
/// `ActivationToken`, or `NotificationClosed`.
///
/// When `timeout_secs == 0`, immediately closes the notification after receiving its ID
/// (useful for live smoke tests without leaving a visible toast behind).
pub fn send_interactive_dbus_notification(
    app_name: &str,
    app_icon: &str,
    title: &str,
    body: &str,
    actions: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<LinuxNotifyResult> {
    let bus_path = resolve_session_bus_socket()?;
    let mut stream = UnixStream::connect(&bus_path)
        .with_context(|| format!("connect to session D-Bus at {}", bus_path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    dbus_sasl_external_auth(&mut stream)?;

    // 1. Hello() -> registers our unique bus name so GNOME Shell can unicast ActionInvoked back.
    let hello_msg = encode_method_call(
        1,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        "org.freedesktop.DBus",
        None,
        &[],
    );
    stream.write_all(&hello_msg)?;

    // 2. AddMatch() -> also catches broadcast ActionInvoked on non-GNOME daemons (KDE/dunst/mako).
    let mut match_body = Vec::new();
    write_string(
        &mut match_body,
        "type='signal',interface='org.freedesktop.Notifications'",
    );
    let add_match_msg = encode_method_call(
        2,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "AddMatch",
        "org.freedesktop.DBus",
        Some("s"),
        &match_body,
    );
    stream.write_all(&add_match_msg)?;

    // 3. Notify() -> sends interactive notification with rich body + clickable actions.
    let expire_ms = if timeout_secs == 0 {
        1000
    } else {
        (timeout_secs.min(300) * 1000) as i32
    };
    let notify_body = encode_notify_body(
        app_name,
        0,
        app_icon,
        title,
        body,
        actions,
        2, // critical urgency so it stays visible until user acts
        expire_ms,
    );
    let notify_msg = encode_method_call(
        3,
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
        "Notify",
        "org.freedesktop.Notifications",
        Some("susssasa{sv}i"),
        &notify_body,
    );
    stream.write_all(&notify_msg)?;
    stream.flush()?;

    // Wait for Notify reply to obtain notification_id.
    let mut notif_id: Option<u32> = None;
    let init_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < init_deadline {
        let Some(msg) = read_dbus_message(&mut stream)? else {
            continue;
        };
        if msg.reply_serial == Some(3) {
            if msg.msg_type == 3 {
                let mut p = 0;
                let err_txt = read_string_at(&msg.body, &mut p, msg.endian)
                    .unwrap_or_else(|_| "unknown D-Bus error".to_string());
                anyhow::bail!("org.freedesktop.Notifications.Notify failed: {err_txt}");
            }
            if msg.msg_type == 2 {
                let mut p = 0;
                notif_id = Some(read_u32_at(&msg.body, &mut p, msg.endian)?);
                break;
            }
        }
    }

    let notification_id =
        notif_id.ok_or_else(|| anyhow::anyhow!("timed out waiting for Notify reply"))?;

    if timeout_secs == 0 {
        send_close_notification(&mut stream, 4, notification_id);
        return Ok(LinuxNotifyResult {
            notification_id,
            action: None,
            activation_token: None,
            closed: true,
        });
    }

    // Listen on the exact same D-Bus connection for ActivationToken / ActionInvoked / NotificationClosed.
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    let wait_deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut activation_token: Option<String> = None;

    while Instant::now() < wait_deadline {
        let msg = match read_dbus_message(&mut stream) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(_) => break,
        };
        if msg.msg_type != 4 {
            continue;
        }
        match msg.member.as_deref() {
            Some("ActivationToken") => {
                let mut p = 0;
                if let Ok(id) = read_u32_at(&msg.body, &mut p, msg.endian)
                    && id == notification_id
                    && let Ok(tok) = read_string_at(&msg.body, &mut p, msg.endian)
                    && !tok.is_empty()
                {
                    activation_token = Some(tok);
                }
            }
            Some("ActionInvoked") => {
                let mut p = 0;
                if let Ok(id) = read_u32_at(&msg.body, &mut p, msg.endian)
                    && id == notification_id
                    && let Ok(action_key) = read_string_at(&msg.body, &mut p, msg.endian)
                {
                    return Ok(LinuxNotifyResult {
                        notification_id,
                        action: Some(action_key),
                        activation_token,
                        closed: false,
                    });
                }
            }
            Some("NotificationClosed") => {
                let mut p = 0;
                if let Ok(id) = read_u32_at(&msg.body, &mut p, msg.endian)
                    && id == notification_id
                {
                    return Ok(LinuxNotifyResult {
                        notification_id,
                        action: None,
                        activation_token,
                        closed: true,
                    });
                }
            }
            _ => {}
        }
    }

    // Timeout elapsed without click: cleanly close the notification so it doesn't linger.
    send_close_notification(&mut stream, 4, notification_id);
    Ok(LinuxNotifyResult {
        notification_id,
        action: None,
        activation_token,
        closed: true,
    })
}

fn send_close_notification(stream: &mut UnixStream, serial: u32, notification_id: u32) {
    let mut body = Vec::new();
    write_u32(&mut body, notification_id);
    let close_msg = encode_method_call(
        serial,
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
        "CloseNotification",
        "org.freedesktop.Notifications",
        Some("u"),
        &body,
    );
    let _ = stream.write_all(&close_msg);
    let _ = stream.flush();
}
