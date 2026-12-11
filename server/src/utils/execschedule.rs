use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, TimeZone, Utc};

pub const KIND_INTERVAL: &str = "interval";
pub const KIND_DAILY: &str = "daily";
pub const KIND_WEEKLY: &str = "weekly";
pub const KIND_MONTHLY: &str = "monthly";

pub const MIN_INTERVAL_MINUTES: i32 = 1;
pub const MAX_INTERVAL_MINUTES: i32 = 30 * 24 * 60;
pub const MAX_CLIENTS: usize = 100;
pub const MAX_SCHEDULES: usize = 30;
pub const MAX_NAME_RUNES: usize = 64;
pub const MAX_COMMAND_BYTES: usize = 64 << 10;
pub const RUN_HISTORY: usize = 50;

pub const ERR_NAME_REQUIRED: &str = "scheduled task name is required";
pub const ERR_NAME_TOO_LONG: &str = "scheduled task name is too long";
pub const ERR_COMMAND_EMPTY: &str = "Command cannot be empty";
pub const ERR_COMMAND_TOO_LONG: &str = "Command is too long";
pub const ERR_INVALID_SCHEDULE: &str = "invalid scheduled task";
pub const ERR_INTERVAL: &str = "scheduled task interval is invalid";
pub const ERR_TIME: &str = "scheduled task time is invalid";
pub const ERR_WEEKDAY: &str = "scheduled task weekday is invalid";
pub const ERR_MONTH_DAY: &str = "scheduled task month day is invalid";

/// Validated remote command schedule specification.
/// `weekday` / `weekdays` use Go `time.Weekday` numbering: Sunday = 0 .. Saturday = 6.
/// `month_day` is 1..=31 for monthly schedules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    pub kind: String,
    pub interval_minutes: i32,
    pub time_of_day: String,
    pub weekday: i32,
    pub weekdays: Option<Vec<i32>>,
    pub month_day: i32,
}

pub fn beijing_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid UTC+8 offset")
}

pub fn validate(
    kind: &str,
    interval_minutes: i32,
    time_of_day: &str,
    weekday: i32,
) -> Result<Spec, String> {
    normalize(Spec {
        kind: kind.to_string(),
        interval_minutes,
        time_of_day: time_of_day.to_string(),
        weekday,
        weekdays: None,
        month_day: 0,
    })
}

pub fn normalize(mut spec: Spec) -> Result<Spec, String> {
    match spec.kind.as_str() {
        KIND_INTERVAL => {
            if spec.interval_minutes < MIN_INTERVAL_MINUTES
                || spec.interval_minutes > MAX_INTERVAL_MINUTES
            {
                return Err(ERR_INTERVAL.to_string());
            }
            spec.time_of_day.clear();
            spec.weekday = 0;
            spec.weekdays = None;
            spec.month_day = 0;
        }
        KIND_DAILY | KIND_WEEKLY | KIND_MONTHLY => {
            let parsed = parse_clock(&spec.time_of_day)?;
            spec.time_of_day = parsed;
            spec.interval_minutes = 0;
            if spec.kind == KIND_DAILY {
                spec.weekday = 0;
                spec.weekdays = None;
                spec.month_day = 0;
            } else if spec.kind == KIND_MONTHLY {
                if spec.month_day < 1 || spec.month_day > 31 {
                    return Err(ERR_MONTH_DAY.to_string());
                }
                spec.weekday = 0;
                spec.weekdays = None;
            } else {
                let raw_days = match spec.weekdays {
                    Some(d) => d,
                    None => vec![spec.weekday],
                };
                let days = normalize_weekdays(&raw_days)?;
                spec.weekday = days[0];
                spec.weekdays = Some(days);
                spec.month_day = 0;
            }
        }
        _ => return Err(ERR_INVALID_SCHEDULE.to_string()),
    }
    Ok(spec)
}

fn normalize_weekdays(days: &[i32]) -> Result<Vec<i32>, String> {
    let mut seen = [false; 7];
    let mut out = Vec::with_capacity(days.len());
    for &day in days {
        if !(0..=6).contains(&day) {
            return Err(ERR_WEEKDAY.to_string());
        }
        let idx = day as usize;
        if seen[idx] {
            continue;
        }
        seen[idx] = true;
        out.push(day);
    }
    if out.is_empty() {
        return Err(ERR_WEEKDAY.to_string());
    }
    out.sort_unstable();
    Ok(out)
}

pub fn format_weekdays(days: &[i32]) -> String {
    if days.is_empty() {
        return String::new();
    }
    days.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

pub fn parse_weekdays(value: &str) -> Option<Vec<i32>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        if let Ok(day) = part.trim().parse::<i32>() {
            out.push(day);
        }
    }
    Some(out)
}

pub fn validate_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ERR_NAME_REQUIRED.to_string());
    }
    if trimmed.chars().count() > MAX_NAME_RUNES {
        return Err(ERR_NAME_TOO_LONG.to_string());
    }
    Ok(trimmed.to_string())
}

pub fn validate_command(command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err(ERR_COMMAND_EMPTY.to_string());
    }
    if command.len() > MAX_COMMAND_BYTES {
        return Err(ERR_COMMAND_TOO_LONG.to_string());
    }
    Ok(())
}

/// Computes the first instant strictly after `after` using `offset` for wall-clock schedules.
pub fn next(spec: Spec, after: DateTime<Utc>, offset: FixedOffset) -> Result<DateTime<Utc>, String> {
    let checked = normalize(spec)?;
    match checked.kind.as_str() {
        KIND_INTERVAL => Ok(after + chrono::Duration::minutes(checked.interval_minutes as i64)),
        KIND_DAILY => {
            let (hour, minute) = clock_parts(&checked.time_of_day);
            let local = after.with_timezone(&offset);
            let mut date = local.date_naive();
            let mut candidate = make_local_utc(date, hour, minute, offset);
            if candidate <= after {
                date = date.succ_opt().unwrap_or(date);
                candidate = make_local_utc(date, hour, minute, offset);
            }
            Ok(candidate)
        }
        KIND_MONTHLY => {
            let (hour, minute) = clock_parts(&checked.time_of_day);
            Ok(next_month_day(after, offset, checked.month_day, hour, minute))
        }
        _ => {
            let (hour, minute) = clock_parts(&checked.time_of_day);
            let days = checked.weekdays.unwrap_or_else(|| vec![checked.weekday]);
            let mut soonest: Option<DateTime<Utc>> = None;
            for day in days {
                let candidate = next_weekday(after, offset, day, hour, minute);
                if soonest.map_or(true, |s| candidate < s) {
                    soonest = Some(candidate);
                }
            }
            soonest.ok_or_else(|| ERR_WEEKDAY.to_string())
        }
    }
}

fn make_local_utc(date: NaiveDate, hour: u32, minute: u32, offset: FixedOffset) -> DateTime<Utc> {
    let naive = date
        .and_hms_opt(hour, minute, 0)
        .expect("valid hms");
    offset
        .from_local_datetime(&naive)
        .single()
        .expect("fixed offset unambiguous")
        .with_timezone(&Utc)
}

fn next_weekday(
    after: DateTime<Utc>,
    offset: FixedOffset,
    weekday: i32,
    hour: u32,
    minute: u32,
) -> DateTime<Utc> {
    let local = after.with_timezone(&offset);
    let current_wd = local.weekday().num_days_from_sunday() as i32;
    let delta = (weekday - current_wd + 7) % 7;
    let mut date = local.date_naive() + chrono::Duration::days(delta as i64);
    let mut candidate = make_local_utc(date, hour, minute, offset);
    if candidate <= after {
        date += chrono::Duration::days(7);
        candidate = make_local_utc(date, hour, minute, offset);
    }
    candidate
}

fn next_month_day(
    after: DateTime<Utc>,
    offset: FixedOffset,
    day: i32,
    hour: u32,
    minute: u32,
) -> DateTime<Utc> {
    let local = after.with_timezone(&offset);
    let mut year = local.year();
    let mut month = local.month();
    for _ in 0..14 {
        let clamped = clamped_month_day(year, month, day as u32);
        let date = NaiveDate::from_ymd_opt(year, month, clamped).expect("valid clamped date");
        let candidate = make_local_utc(date, hour, minute, offset);
        if candidate > after {
            return candidate;
        }
        month += 1;
        if month > 12 {
            month = 1;
            year += 1;
        }
    }
    let clamped = clamped_month_day(year, month, day as u32);
    let date = NaiveDate::from_ymd_opt(year, month, clamped).expect("valid clamped date");
    make_local_utc(date, hour, minute, offset)
}

fn clamped_month_day(year: i32, month: u32, day: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_next = NaiveDate::from_ymd_opt(next_year, next_month, 1).expect("valid month start");
    let last = first_next.pred_opt().expect("valid prev day").day();
    day.min(last)
}

fn parse_clock(value: &str) -> Result<String, String> {
    let b = value.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return Err(ERR_TIME.to_string());
    }
    if !b[0].is_ascii_digit()
        || !b[1].is_ascii_digit()
        || !b[3].is_ascii_digit()
        || !b[4].is_ascii_digit()
    {
        return Err(ERR_TIME.to_string());
    }
    let hour = (b[0] - b'0') * 10 + (b[1] - b'0');
    let minute = (b[3] - b'0') * 10 + (b[4] - b'0');
    if hour > 23 || minute > 59 {
        return Err(ERR_TIME.to_string());
    }
    Ok(value.to_string())
}

fn clock_parts(value: &str) -> (u32, u32) {
    let b = value.as_bytes();
    let hour = ((b[0] - b'0') * 10 + (b[1] - b'0')) as u32;
    let minute = ((b[3] - b'0') * 10 + (b[4] - b'0')) as u32;
    (hour, minute)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monthly_clamp_and_multi_weekday_next() {
        let bj = beijing_offset();
        // 2026-01-31 12:00+08:00 -> monthly day 31 at 09:00 -> 2026-02-28 09:00+08:00
        let after = bj
            .with_ymd_and_hms(2026, 1, 31, 12, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc);
        let spec = Spec {
            kind: KIND_MONTHLY.to_string(),
            time_of_day: "09:00".to_string(),
            month_day: 31,
            ..Default::default()
        };
        let n = next(spec, after, bj).unwrap().with_timezone(&bj);
        assert_eq!(n.format("%Y-%m-%d %H:%M").to_string(), "2026-02-28 09:00");

        // Multi-weekday picks soonest strictly after
        // 2026-02-02 is Monday (1); weekdays [3, 5] -> Wednesday 2026-02-04
        let mon = bj
            .with_ymd_and_hms(2026, 2, 2, 10, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc);
        let wspec = Spec {
            kind: KIND_WEEKLY.to_string(),
            time_of_day: "08:30".to_string(),
            weekdays: Some(vec![5, 3, 3]),
            ..Default::default()
        };
        let wn = next(wspec, mon, bj).unwrap().with_timezone(&bj);
        assert_eq!(wn.format("%Y-%m-%d %H:%M").to_string(), "2026-02-04 08:30");
    }
}
