//! Small UTC date/time helpers shared by probes, diagnostics and reporting.
//!
//! The wire and report surfaces only need the fixed RFC 3339 shape
//! (`YYYY-MM-DDTHH:MM:SSZ`), so the crate keeps this arithmetic local instead of
//! depending on a calendar crate.

/// Remaining time before `deadline`, falling back to `fallback` when the
/// deadline could not be represented (e.g. a caller supplied `Duration::MAX`).
pub fn remaining_timeout(deadline: Option<std::time::Instant>, fallback: std::time::Duration) -> std::time::Duration {
    deadline.map_or(fallback, |d| d.saturating_duration_since(std::time::Instant::now()))
}

/// Days since 1970-01-01 for a proleptic-Gregorian civil date (Hinnant's
/// algorithm).
pub const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Convert days since 1970-01-01 back to a civil `(year, month, day)`.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if m <= 2 { y + 1 } else { y },
        u32::try_from(m).expect("month"),
        u32::try_from(d).expect("day"),
    )
}

/// Format a non-negative Unix timestamp as an RFC 3339 UTC string.
pub fn format_utc(ts: i64) -> Option<String> {
    if ts < 0 {
        return None;
    }
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (year, month, day) = civil_from_days(days);
    Some(format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z"))
}

fn rfc3339_fields(rfc3339: &str) -> Option<(i64, i64, i64, i64, i64, i64)> {
    let bytes = rfc3339.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let field = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = rfc3339.get(range)?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let year = field(0..4)?;
    let month = field(5..7)?;
    let day = field(8..10)?;
    let hour = field(11..13)?;
    let minute = field(14..16)?;
    let second = field(17..19)?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=month_days).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    Some((year, month, day, hour, minute, second))
}

/// Whether an RFC 3339 UTC timestamp denotes an instant already in the past.
pub fn rfc3339_is_in_past(rfc3339: &str) -> bool {
    let Some((y, mo, d, h, mi, s)) = rfc3339_fields(rfc3339) else {
        return false;
    };
    let now_secs = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |dur| dur.as_secs()),
    )
    .unwrap_or(0);
    days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + s <= now_secs
}

/// Days from today until the date encoded in an RFC 3339 UTC timestamp;
/// negative when that date is already past. `None` when unparseable.
pub fn days_until_from_rfc3339(rfc3339: &str) -> Option<i64> {
    let (year, month, day, _, _, _) = rfc3339_fields(rfc3339)?;
    let now_days = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs()
            / 86_400,
    )
    .ok()?;
    Some(days_from_civil(year, month, day) - now_days)
}

/// Build an RFC 3339 UTC date string `N` days from today (negative = past), at
/// 23:59:59Z, for report and diagnostic boundary tests.
#[cfg(test)]
pub fn rfc3339_days_from_now(days: i64) -> String {
    let now_days = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_secs()
            / 86_400,
    )
    .expect("days fit i64");
    let (y, m, d) = civil_from_days(now_days + days);
    format!("{y:04}-{m:02}-{d:02}T23:59:59Z")
}

/// Build an RFC 3339 UTC timestamp `offset_secs` from now (negative = past),
/// for tests of the `days == 0` already-passed boundary.
#[cfg(test)]
pub fn rfc3339_relative(offset_secs: i64) -> String {
    let now = std::time::SystemTime::now();
    let t = if offset_secs >= 0 {
        now + std::time::Duration::from_secs(offset_secs as u64)
    } else {
        now - std::time::Duration::from_secs(offset_secs.unsigned_abs())
    };
    let secs = t.duration_since(std::time::UNIX_EPOCH).expect("epoch").as_secs();
    let (y, m, d) = civil_from_days(i64::try_from(secs / 86_400).expect("days fit i64"));
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
