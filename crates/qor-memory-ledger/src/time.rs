use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{schema, Result};

/// Format `SystemTime` as `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fractional seconds).
pub fn format_rfc3339_utc(now: SystemTime) -> Result<String> {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| schema("clock before unix epoch"))?
        .as_secs();
    Ok(unix_secs_to_rfc3339(secs))
}

pub fn now_rfc3339() -> Result<String> {
    format_rfc3339_utc(SystemTime::now())
}

pub fn unix_secs_to_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = tod / 3_600;
    let min = (tod % 3_600) / 60;
    let sec = tod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant civil-from-days (proleptic Gregorian).
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

pub fn validate_timestamp(ts: &str) -> Result<()> {
    let b = ts.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(schema("timestamp must be YYYY-MM-DDTHH:MM:SSZ"));
    }
    for (i, ch) in b.iter().enumerate() {
        if matches!(i, 4 | 7 | 10 | 13 | 16 | 19) {
            continue;
        }
        if !ch.is_ascii_digit() {
            return Err(schema("timestamp must be YYYY-MM-DDTHH:MM:SSZ"));
        }
    }
    Ok(())
}
