use chrono::{DateTime, Datelike, Duration as ChronoDuration, FixedOffset, NaiveDate, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

pub fn beijing_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid +08:00 offset")
}

pub fn parse_timezone(name: &str) -> Tz {
    name.trim()
        .parse::<Tz>()
        .unwrap_or(chrono_tz::Asia::Shanghai)
}

pub fn format_beijing_date(value: DateTime<Utc>) -> String {
    value
        .with_timezone(&beijing_offset())
        .format("%Y-%m-%d")
        .to_string()
}

pub fn format_date_in(tz: Tz, value: DateTime<Utc>) -> String {
    value.with_timezone(&tz).format("%Y-%m-%d").to_string()
}

pub fn is_valid_timezone(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.parse::<Tz>().is_ok()
}

pub fn normalize_traffic_report_time(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    match NaiveTime::parse_from_str(trimmed, "%H:%M") {
        Ok(parsed) if parsed.format("%H:%M").to_string() == trimmed => Ok(trimmed.to_string()),
        _ => Err("traffic report time must use HH:mm format".to_string()),
    }
}

pub fn beijing_day_start_utc(value: DateTime<Utc>) -> DateTime<Utc> {
    let bj = value.with_timezone(&beijing_offset());
    let midnight = bj.date_naive().and_hms_opt(0, 0, 0).unwrap();
    beijing_offset()
        .from_local_datetime(&midnight)
        .single()
        .unwrap()
        .with_timezone(&Utc)
}

pub fn local_midnight_utc(tz: Tz, date: NaiveDate) -> DateTime<Utc> {
    let naive = date.and_hms_opt(0, 0, 0).unwrap();
    match tz.from_local_datetime(&naive) {
        chrono::LocalResult::Single(dt) => dt.with_timezone(&Utc),
        chrono::LocalResult::Ambiguous(a, _) => a.with_timezone(&Utc),
        chrono::LocalResult::None => {
            // DST spring-forward gap at midnight: advance by 1h to first valid local instant.
            let shifted = naive + ChronoDuration::hours(1);
            tz.from_local_datetime(&shifted)
                .earliest()
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|| DateTime::from_naive_utc_and_offset(naive, Utc))
        }
    }
}

pub fn day_start_utc_in(tz: Tz, value: DateTime<Utc>) -> DateTime<Utc> {
    let local_date = value.with_timezone(&tz).date_naive();
    local_midnight_utc(tz, local_date)
}

pub fn add_days_in(tz: Tz, day_start_utc: DateTime<Utc>, days: i64) -> DateTime<Utc> {
    let local_date = day_start_utc.with_timezone(&tz).date_naive();
    let shifted = local_date + ChronoDuration::days(days);
    local_midnight_utc(tz, shifted)
}

pub fn same_day_in(tz: Tz, left: DateTime<Utc>, right: DateTime<Utc>) -> bool {
    let l = left.with_timezone(&tz);
    let r = right.with_timezone(&tz);
    l.year() == r.year() && l.month() == r.month() && l.day() == r.day()
}
