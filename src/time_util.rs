use std::time::SystemTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

/// Current UTC timestamp formatted as RFC 3339 (e.g. `2026-12-15T07:30:00.123456789Z`).
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Current UTC `(rfc3339_string, epoch_seconds_f64)`.
pub fn now_rfc3339_and_epoch() -> (String, f64) {
    let dt = OffsetDateTime::now_utc();
    let rfc = dt
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let secs = dt.unix_timestamp_nanos() as f64 / 1_000_000_000.0;
    (rfc, secs)
}

/// Current UTC Unix timestamp in whole seconds (clamped to `>= 0`).
pub fn now_unix_secs_u32() -> u32 {
    OffsetDateTime::now_utc().unix_timestamp().max(0) as u32
}

/// Format a `SystemTime` as UTC RFC 3339.
pub fn system_time_to_rfc3339(st: SystemTime) -> String {
    OffsetDateTime::from(st)
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// Compact UTC timestamp for backup filenames (`YYYYMMDDTHHMMSSZ`).
pub fn now_compact_utc() -> String {
    let fmt = format_description!("[year][month][day]T[hour][minute][second]Z");
    OffsetDateTime::now_utc()
        .format(&fmt)
        .unwrap_or_else(|_| "19700101T000000Z".to_string())
}

/// Compact local (or UTC fallback) timestamp for PCAP recording filenames (`YYYYMMDD-HHMMSS`).
pub fn now_compact_local() -> String {
    let fmt = format_description!("[year][month][day]-[hour][minute][second]");
    let dt = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    dt.format(&fmt)
        .unwrap_or_else(|_| "19700101-000000".to_string())
}

/// Return `(year, month, day)` for `(today - days_before)` and `(today + days_after)` in UTC.
pub fn validity_ymd_window(days_before: i64, days_after: i64) -> ((i32, u8, u8), (i32, u8, u8)) {
    let today: Date = OffsetDateTime::now_utc().date();
    let nb = today.saturating_sub(Duration::days(days_before));
    let na = today.saturating_add(Duration::days(days_after));
    (
        (nb.year(), nb.month() as u8, nb.day()),
        (na.year(), na.month() as u8, na.day()),
    )
}
