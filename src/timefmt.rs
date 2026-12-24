//! UTC time without a calendar crate.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::Time;

pub fn now() -> Time {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => Time {
            secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            nanos: d.subsec_nanos(),
        },
        Err(_) => Time::default(),
    }
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's algorithm.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `2026-12-25 14:03:09`, in UTC.
pub fn format(t: Time) -> String {
    let days = t.secs.div_euclid(86_400);
    let rem = t.secs.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn format_date(t: Time) -> String {
    format(t).chars().take(10).collect()
}

/// Days since the epoch, for grouping.
pub fn day_number(t: Time) -> i64 {
    t.secs.div_euclid(86_400)
}

/// Month index (year*12+month) for grouping.
pub fn month_number(t: Time) -> i64 {
    let (y, m, _) = civil(day_number(t));
    y * 12 + i64::from(m)
}

/// Parse `30d`, `12h`, `2w`, `90m`, `45s` into seconds.
pub fn parse_duration(s: &str) -> Option<i64> {
    let (num, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = num.parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => return None,
    };
    n.checked_mul(mult).filter(|v| *v >= 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(format(Time { secs: 0, nanos: 0 }), "1970-01-01 00:00:00");
        assert_eq!(
            format(Time {
                secs: 951_782_400,
                nanos: 0
            }),
            "2000-02-29 00:00:00"
        );
        assert_eq!(
            format(Time {
                secs: 1_798_207_389,
                nanos: 0
            }),
            "2026-12-25 14:03:09"
        );
        assert_eq!(format(Time { secs: -1, nanos: 0 }), "1969-12-31 23:59:59");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("2w"), Some(14 * 86_400));
        assert_eq!(parse_duration("90m"), Some(5400));
        assert_eq!(parse_duration("x"), None);
        assert_eq!(parse_duration("5"), None);
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("-3d"), None);
    }
}
