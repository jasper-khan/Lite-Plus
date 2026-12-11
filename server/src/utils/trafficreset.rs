use chrono::{DateTime, Datelike, FixedOffset, LocalResult, NaiveDate, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

pub const DEFAULT_TIMEZONE: &str = "Asia/Shanghai";
pub const DEFAULT_TIME: &str = "00:00:00";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub day: i32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub timezone: String,
}

pub fn enabled(day: Option<i32>) -> bool {
    matches!(day, Some(d) if (1..=31).contains(&d))
}

pub fn parse_clock(value: &str) -> Result<(u32, u32, u32), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok((0, 0, 0));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err("traffic reset time must be HH:MM or HH:MM:SS".to_string());
    }
    let hour: u32 = parts[0]
        .parse()
        .map_err(|_| "traffic reset time must be HH:MM or HH:MM:SS".to_string())?;
    let minute: u32 = parts[1]
        .parse()
        .map_err(|_| "traffic reset time must be HH:MM or HH:MM:SS".to_string())?;
    let second: u32 = if parts.len() == 3 {
        parts[2]
            .parse()
            .map_err(|_| "traffic reset time must be HH:MM or HH:MM:SS".to_string())?
    } else {
        0
    };
    if hour > 23 || minute > 59 || second > 59 {
        return Err("traffic reset time is out of range".to_string());
    }
    Ok((hour, minute, second))
}

pub fn format_clock(hour: u32, minute: u32, second: u32) -> String {
    format!("{hour:02}:{minute:02}:{second:02}")
}

pub fn normalize_clock(value: &str) -> Result<String, String> {
    let (h, m, s) = parse_clock(value)?;
    Ok(format_clock(h, m, s))
}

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
        .map_err(|_| format!("unknown traffic reset timezone {trimmed:?}"))
}

pub fn is_beijing_tz(name: &str) -> bool {
    matches!(
        name.trim(),
        "" | DEFAULT_TIMEZONE | "Asia/Chongqing" | "PRC"
    )
}

#[derive(Debug, Clone, Copy)]
pub enum ResolvedZone {
    Beijing,
    Iana(Tz),
}

impl ResolvedZone {
    pub fn resolve(name: &str) -> Self {
        let trimmed = name.trim();
        if is_beijing_tz(trimmed) {
            return Self::Beijing;
        }
        match trimmed.parse::<Tz>() {
            Ok(tz) => Self::Iana(tz),
            Err(_) => Self::Beijing,
        }
    }

    pub fn date_parts(&self, instant: DateTime<Utc>) -> (i32, u32, u32) {
        match self {
            Self::Beijing => {
                let bj = instant.with_timezone(&beijing_fixed());
                (bj.year(), bj.month(), bj.day())
            }
            Self::Iana(tz) => {
                let loc = instant.with_timezone(tz);
                (loc.year(), loc.month(), loc.day())
            }
        }
    }

    pub fn format_date(&self, instant: DateTime<Utc>) -> String {
        match self {
            Self::Beijing => instant
                .with_timezone(&beijing_fixed())
                .format("%Y-%m-%d")
                .to_string(),
            Self::Iana(tz) => instant.with_timezone(tz).format("%Y-%m-%d").to_string(),
        }
    }

    pub fn format_rfc3339(&self, instant: DateTime<Utc>) -> String {
        match self {
            Self::Beijing => instant
                .with_timezone(&beijing_fixed())
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
            Self::Iana(tz) => instant
                .with_timezone(tz)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        }
    }

    pub fn wall_to_utc(
        &self,
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> DateTime<Utc> {
        let date = NaiveDate::from_ymd_opt(year, month, day).expect("valid calendar date");
        let time = NaiveTime::from_hms_opt(hour, minute, second).expect("valid clock time");
        let naive = date.and_time(time);
        match self {
            Self::Beijing => beijing_fixed()
                .from_local_datetime(&naive)
                .single()
                .expect("fixed offset")
                .with_timezone(&Utc),
            Self::Iana(tz) => match tz.from_local_datetime(&naive) {
                LocalResult::Single(dt) => dt.with_timezone(&Utc),
                LocalResult::Ambiguous(first, _) => first.with_timezone(&Utc),
                LocalResult::None => {
                    // Go's time.Date shifts a nonexistent spring-forward wall time forward by the DST gap.
                    let probe = tz
                        .from_local_datetime(&(naive + chrono::Duration::hours(2)))
                        .earliest()
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|| Utc.from_utc_datetime(&naive));
                    let before = (probe - chrono::Duration::hours(3)).with_timezone(tz);
                    let after = probe.with_timezone(tz);
                    use chrono::Offset;
                    let off_before = before.offset().fix().local_minus_utc();
                    let off_after = after.offset().fix().local_minus_utc();
                    let gap = (off_after - off_before).max(3600) as i64;
                    let shifted = naive + chrono::Duration::seconds(gap);
                    tz.from_local_datetime(&shifted)
                        .earliest()
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|| Utc.from_utc_datetime(&shifted))
                }
            },
        }
    }
}

fn beijing_fixed() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid +08:00")
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    let (ny, nm) = next_year_month(year, month);
    let first_next = NaiveDate::from_ymd_opt(ny, nm, 1).expect("valid month");
    first_next
        .pred_opt()
        .expect("valid pred")
        .day()
}

fn next_year_month(year: i32, month: u32) -> (i32, u32) {
    if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    }
}

fn prev_year_month(year: i32, month: u32) -> (i32, u32) {
    if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    }
}

impl Schedule {
    pub fn from_fields(day: Option<i32>, clock: &str, timezone: &str) -> Self {
        let (hour, minute, second) = parse_clock(clock).unwrap_or((0, 0, 0));
        let tz = normalize_timezone(timezone).unwrap_or_else(|_| DEFAULT_TIMEZONE.to_string());
        Self {
            day: day.unwrap_or(0),
            hour,
            minute,
            second,
            timezone: tz,
        }
    }

    pub fn active(&self) -> bool {
        (1..=31).contains(&self.day)
    }

    pub fn zone(&self) -> ResolvedZone {
        ResolvedZone::resolve(&self.timezone)
    }

    fn boundary(&self, year: i32, month: u32) -> DateTime<Utc> {
        let last = days_in_month(year, month);
        let d = (self.day as u32).min(last);
        self.zone()
            .wall_to_utc(year, month, d, self.hour, self.minute, self.second)
    }

    pub fn last(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if !self.active() {
            return None;
        }
        let (year, month, _) = self.zone().date_parts(now);
        let this = self.boundary(year, month);
        if now >= this {
            return Some(this);
        }
        let (py, pm) = prev_year_month(year, month);
        Some(self.boundary(py, pm))
    }

    pub fn next(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if !self.active() {
            return None;
        }
        let (year, month, _) = self.zone().date_parts(now);
        let this = self.boundary(year, month);
        if now < this {
            return Some(this);
        }
        let (ny, nm) = next_year_month(year, month);
        Some(self.boundary(ny, nm))
    }

    pub fn uses_legacy_cycle_key(&self) -> bool {
        self.hour == 0 && self.minute == 0 && self.second == 0 && is_beijing_tz(&self.timezone)
    }

    pub fn civil_date_key(&self, now: DateTime<Utc>) -> String {
        match self.last(now) {
            Some(dt) => self.zone().format_date(dt),
            None => String::new(),
        }
    }

    pub fn cycle_key(&self, now: DateTime<Utc>) -> String {
        let Some(last) = self.last(now) else {
            return String::new();
        };
        if self.uses_legacy_cycle_key() {
            self.zone().format_date(last)
        } else {
            last.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        }
    }

    pub fn format_next(&self, now: DateTime<Utc>) -> String {
        match self.next(now) {
            Some(dt) => self.zone().format_rfc3339(dt),
            None => String::new(),
        }
    }
}

pub fn legacy_custom_cycle_keys(
    day: Option<i32>,
    clock: &str,
    timezone: &str,
    now: DateTime<Utc>,
) -> Option<(String, String)> {
    let schedule = Schedule::from_fields(day, clock, timezone);
    if !schedule.active() || schedule.uses_legacy_cycle_key() {
        return None;
    }
    let civil = schedule.civil_date_key(now);
    let precise = schedule.cycle_key(now);
    if civil.is_empty() || precise.is_empty() {
        return None;
    }
    Some((civil, precise))
}

pub fn remap_legacy_custom_cycle_key(
    stored: &str,
    day: Option<i32>,
    clock: &str,
    timezone: &str,
    now: DateTime<Utc>,
) -> (String, bool) {
    let Some((civil, precise)) = legacy_custom_cycle_keys(day, clock, timezone, now) else {
        return (stored.to_string(), false);
    };
    let trimmed = stored.trim();
    if trimmed.is_empty() || trimmed.contains('T') || trimmed != civil {
        return (stored.to_string(), false);
    }
    (precise, true)
}
