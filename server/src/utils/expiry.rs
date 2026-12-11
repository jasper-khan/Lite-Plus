use chrono::{
    DateTime, Datelike, Duration, FixedOffset, LocalResult, NaiveDate, NaiveDateTime, NaiveTime,
    Offset, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;

pub const DEFAULT_TIMEZONE: &str = "Asia/Shanghai";

pub fn normalize_timezone(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_TIMEZONE.to_string());
    }
    if is_beijing_tz(trimmed) {
        return Ok(trimmed.to_string());
    }
    trimmed
        .parse::<Tz>()
        .map(|_| trimmed.to_string())
        .map_err(|_| format!("unknown expiry timezone {trimmed:?}"))
}

fn is_beijing_tz(name: &str) -> bool {
    matches!(
        name.trim(),
        "" | DEFAULT_TIMEZONE | "Asia/Chongqing" | "PRC"
    )
}

fn beijing_fixed() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid +08:00")
}

pub fn is_long_term(expired_at: Option<DateTime<Utc>>) -> bool {
    match expired_at {
        None => true,
        Some(ts) => ts.timestamp() == 0 && ts.timestamp_subsec_nanos() == 0
            || ts.year() < 2
            || ts.year() > 2200,
    }
}

pub fn is_finite(expired_at: Option<DateTime<Utc>>) -> bool {
    !is_long_term(expired_at)
}

pub fn parse_local_datetime(local: &str, timezone: &str) -> Result<DateTime<Utc>, String> {
    let trimmed = local.trim();
    let naive = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S")
        .map_err(|_| "expiry local datetime must be YYYY-MM-DDTHH:mm:ss".to_string())?;
    if naive.format("%Y-%m-%dT%H:%M:%S").to_string() != trimmed {
        return Err("expiry local datetime must be YYYY-MM-DDTHH:mm:ss".to_string());
    }
    let zone = normalize_timezone(timezone)?;
    if is_beijing_tz(&zone) {
        return Ok(beijing_fixed()
            .from_local_datetime(&naive)
            .single()
            .expect("fixed offset")
            .with_timezone(&Utc));
    }
    let tz: Tz = zone
        .parse()
        .map_err(|_| format!("unknown expiry timezone {zone:?}"))?;
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => Ok(dt.with_timezone(&Utc)),
        LocalResult::Ambiguous(first, _) => Ok(first.with_timezone(&Utc)),
        LocalResult::None => Err(format!("expiry local datetime does not exist in timezone {zone}")),
    }
}

pub fn format_local_datetime(instant: DateTime<Utc>, timezone: &str) -> String {
    let zone = normalize_timezone(timezone).unwrap_or_else(|_| DEFAULT_TIMEZONE.to_string());
    if is_beijing_tz(&zone) {
        return instant
            .with_timezone(&beijing_fixed())
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
    }
    match zone.parse::<Tz>() {
        Ok(tz) => instant
            .with_timezone(&tz)
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string(),
        Err(_) => instant
            .with_timezone(&beijing_fixed())
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string(),
    }
}

pub fn advance(
    instant: DateTime<Utc>,
    timezone: &str,
    billing_cycle: i32,
) -> Result<DateTime<Utc>, String> {
    if billing_cycle <= 0 {
        return Err("billing cycle must be positive".to_string());
    }
    let zone = normalize_timezone(timezone)?;
    let (year, month, day, hour, minute, second, nano) = wall_parts(instant, &zone);
    let (years, months, days) = match billing_cycle {
        27..=32 => (0i32, 1i32, 0i64),
        87..=95 => (0, 3, 0),
        175..=185 => (0, 6, 0),
        360..=370 => (1, 0, 0),
        720..=750 => (2, 0, 0),
        1080..=1150 => (3, 0, 0),
        1800..=1850 => (5, 0, 0),
        other => (0, 0, other as i64),
    };
    // Match Go's time.Date(year+years, month+months, day+days) overflow semantics
    let base_date = add_ymd_go_style(year, month, day, years, months, days);
    resolve_wall_time(
        &zone,
        base_date.year(),
        base_date.month(),
        base_date.day(),
        hour,
        minute,
        second,
        nano,
    )
}

pub fn keep_clock_on_date(
    instant: DateTime<Utc>,
    timezone: &str,
    year: i32,
    month: u32,
    day: u32,
) -> Result<DateTime<Utc>, String> {
    let zone = normalize_timezone(timezone).unwrap_or_else(|_| DEFAULT_TIMEZONE.to_string());
    let (_, _, _, hour, minute, second, nano) = wall_parts(instant, &zone);
    resolve_wall_time(&zone, year, month, day, hour, minute, second, nano)
}

pub fn next_due(
    expired_at: DateTime<Utc>,
    timezone: &str,
    billing_cycle: i32,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, String> {
    if billing_cycle <= 0 {
        return Err("billing cycle must be positive".to_string());
    }
    if is_long_term(Some(expired_at)) {
        return Err("long-term expiry cannot be renewed".to_string());
    }
    let zone = normalize_timezone(timezone).unwrap_or_else(|_| DEFAULT_TIMEZONE.to_string());
    let mut base = expired_at;
    let (now_y, now_m, now_d, _, _, _, _) = wall_parts(now, &zone);
    let thirty_days_ago = now - Duration::days(30);
    if base < thirty_days_ago {
        base = keep_clock_on_date(base, &zone, now_y, now_m, now_d)?;
    }
    let mut next = advance(base, &zone, billing_cycle)?;
    for _ in 0..4000 {
        if next > now {
            break;
        }
        next = advance(next, &zone, billing_cycle)?;
    }
    if next <= now {
        return Err(format!(
            "unable to advance expiry past {}",
            now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ));
    }
    Ok(next)
}

pub fn format_local_display(instant: DateTime<Utc>, timezone: &str) -> String {
    let zone = normalize_timezone(timezone).unwrap_or_else(|_| DEFAULT_TIMEZONE.to_string());
    let local_str = if is_beijing_tz(&zone) {
        instant
            .with_timezone(&beijing_fixed())
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    } else {
        match zone.parse::<Tz>() {
            Ok(tz) => instant
                .with_timezone(&tz)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
            Err(_) => instant
                .with_timezone(&beijing_fixed())
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
        }
    };
    format!("{local_str} {zone}")
}

pub fn due(now: DateTime<Utc>, expired_at: DateTime<Utc>) -> bool {
    now >= expired_at
}

pub fn remaining_days_ceil(expired_at: DateTime<Utc>, now: DateTime<Utc>) -> i32 {
    let rem = expired_at.signed_duration_since(now);
    if rem <= Duration::zero() {
        return 0;
    }
    let days = (rem.num_nanoseconds().unwrap_or(0) as f64) / (86_400.0 * 1e9);
    (days - 1e-12).ceil() as i32
}

fn wall_parts(instant: DateTime<Utc>, zone: &str) -> (i32, u32, u32, u32, u32, u32, u32) {
    if is_beijing_tz(zone) {
        let dt = instant.with_timezone(&beijing_fixed());
        return (
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            dt.nanosecond(),
        );
    }
    if let Ok(tz) = zone.parse::<Tz>() {
        let dt = instant.with_timezone(&tz);
        return (
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            dt.nanosecond(),
        );
    }
    let dt = instant.with_timezone(&beijing_fixed());
    (
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.nanosecond(),
    )
}

fn add_ymd_go_style(
    year: i32,
    month: u32,
    day: u32,
    add_years: i32,
    add_months: i32,
    add_days: i64,
) -> NaiveDate {
    let total_months = (year + add_years) * 12 + (month as i32 - 1) + add_months;
    let ny = total_months.div_euclid(12);
    let nm = (total_months.rem_euclid(12) + 1) as u32;
    let first_of_month = NaiveDate::from_ymd_opt(ny, nm, 1).expect("valid month start");
    first_of_month + Duration::days((day as i64 - 1) + add_days)
}

fn resolve_wall_time(
    zone: &str,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nano: u32,
) -> Result<DateTime<Utc>, String> {
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| format!("expiry local datetime does not exist in timezone {zone}"))?;
    let time = NaiveTime::from_hms_nano_opt(hour, minute, second, nano)
        .ok_or_else(|| format!("expiry local datetime does not exist in timezone {zone}"))?;
    let naive = date.and_time(time);
    if is_beijing_tz(zone) {
        return Ok(beijing_fixed()
            .from_local_datetime(&naive)
            .single()
            .expect("fixed offset")
            .with_timezone(&Utc));
    }
    let tz: Tz = zone
        .parse()
        .map_err(|_| format!("unknown expiry timezone {zone:?}"))?;
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => Ok(dt.with_timezone(&Utc)),
        LocalResult::Ambiguous(first, _) => Ok(first.with_timezone(&Utc)),
        LocalResult::None => {
            // Find exact DST forward gap by scanning around the local wall time.
            let approx_utc = Utc.from_utc_datetime(&naive);
            let start = approx_utc - Duration::hours(24);
            let end = approx_utc + Duration::hours(24);
            let mut prev = start.with_timezone(&tz);
            let mut cur_utc = start + Duration::minutes(1);
            let mut gap = None;
            while cur_utc < end {
                let cur = cur_utc.with_timezone(&tz);
                let prev_civil = prev.naive_local();
                let cur_civil = cur.naive_local();
                let jump = cur_civil.signed_duration_since(prev_civil);
                if jump > Duration::seconds(61) && naive > prev_civil && naive < cur_civil {
                    gap = Some(jump - Duration::minutes(1));
                    break;
                }
                prev = cur;
                cur_utc += Duration::minutes(1);
            }
            let gap = gap.ok_or_else(|| {
                format!("expiry local datetime does not exist in timezone {zone}")
            })?;
            let shifted = naive + gap;
            match tz.from_local_datetime(&shifted) {
                LocalResult::Single(dt) => Ok(dt.with_timezone(&Utc)),
                LocalResult::Ambiguous(first, _) => Ok(first.with_timezone(&Utc)),
                LocalResult::None => {
                    let off = (approx_utc + Duration::hours(3))
                        .with_timezone(&tz)
                        .offset()
                        .fix()
                        .local_minus_utc();
                    Ok(Utc.from_utc_datetime(&(shifted - Duration::seconds(off as i64))))
                }
            }
        }
    }
}
