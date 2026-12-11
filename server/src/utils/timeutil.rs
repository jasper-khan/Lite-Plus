use chrono::{DateTime, FixedOffset, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

pub fn beijing_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid +08:00 offset")
}

pub fn format_beijing_date(value: DateTime<Utc>) -> String {
    value
        .with_timezone(&beijing_offset())
        .format("%Y-%m-%d")
        .to_string()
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
