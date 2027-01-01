//! RFC 3339 UTC timestamps, std only (house copy from eval-seal lineage).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Format a `SystemTime` as RFC 3339 UTC with ns precision, e.g.
/// `2026-12-31T12:33:14.500000000Z`.
pub fn format_utc(t: SystemTime) -> String {
    let (secs, nanos) = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (
                0u64.wrapping_sub(d.as_secs()),
                1_000_000_000 - d.subsec_nanos().max(1),
            )
        }
    };
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Format integer unix-ns as RFC 3339 UTC.
pub fn format_utc_ns(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let nanos = ns.rem_euclid(1_000_000_000) as u32;
    format_utc(UNIX_EPOCH + Duration::new(secs as u64, nanos))
}

/// Current unix time in integer nanoseconds.
pub fn now_ns() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i64,
        Err(_) => 0,
    }
}

/// Howard Hinnant's civil_from_days (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse a UTC RFC 3339 timestamp (second precision, optional fractional,
/// trailing `Z` required) back to `SystemTime`.
pub fn parse_utc(s: &str) -> Result<SystemTime, String> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || bytes[bytes.len() - 1] != b'Z' {
        return Err(format!("not an RFC3339 UTC timestamp: {s}"));
    }
    let num = |a: usize, b: usize| -> Result<u64, String> {
        s[a..b]
            .parse::<u64>()
            .map_err(|_| format!("bad timestamp field in {s}"))
    };
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(format!("bad timestamp separators in {s}"));
    }
    let y = num(0, 4)? as i64;
    let mo = num(5, 7)?;
    let d = num(8, 10)?;
    let h = num(11, 13)?;
    let mi = num(14, 16)?;
    let sec = num(17, 19)?;
    let days = days_from_civil(y, mo as u32, d as u32);
    let secs = days as i128 * 86_400 + (h * 3600 + mi * 60 + sec) as i128;
    if secs < 0 {
        return Err(format!("timestamp before unix epoch: {s}"));
    }
    let mut frac_ns: u32 = 0;
    if bytes[19] == b'.' {
        let mut j = 20;
        while j < bytes.len() - 1 && bytes[j].is_ascii_digit() {
            frac_ns = frac_ns * 10 + (bytes[j] - b'0') as u32;
            j += 1;
        }
        let digits = (j - 20) as u32;
        for _ in digits..9 {
            frac_ns *= 10;
        }
    }
    Ok(UNIX_EPOCH + Duration::new(secs as u64, frac_ns))
}

/// Parse UTC RFC 3339 to integer unix-ns.
pub fn parse_utc_ns(s: &str) -> Result<i64, String> {
    let t = parse_utc(s)?;
    let d = t
        .duration_since(UNIX_EPOCH)
        .map_err(|_| format!("{s}: before epoch"))?;
    Ok(d.as_nanos() as i64)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    fn t(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }
    #[test]
    fn epoch_and_anchors() {
        assert_eq!(format_utc(t(0)), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_utc(t(1_767_225_600)),
            "2026-01-01T00:00:00.000000000Z"
        );
        assert_eq!(
            format_utc(UNIX_EPOCH + Duration::new(1_767_184_394, 500_000_000)),
            "2025-12-31T12:33:14.500000000Z"
        );
    }
    #[test]
    fn roundtrip() {
        for secs in [0u64, 59, 60, 3_599, 86_399, 1_767_184_394, 4_102_444_800] {
            let s = format_utc(t(secs));
            assert_eq!(parse_utc(&s).unwrap(), t(secs), "{s}");
        }
    }
    #[test]
    fn ns_helpers() {
        assert_eq!(
            parse_utc_ns("2025-12-31T12:33:14.5Z").unwrap(),
            1_767_184_394_500_000_000
        );
        assert_eq!(
            format_utc_ns(1_767_184_394_500_000_000),
            "2025-12-31T12:33:14.500000000Z"
        );
        assert!(parse_utc_ns("2026-12-31T12:33:14").is_err());
        assert!(parse_utc_ns("not a date").is_err());
    }
}
