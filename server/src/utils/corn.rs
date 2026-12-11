use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Datelike, FixedOffset, TimeZone, Timelike, Utc};
use tokio::task::JoinHandle;

use crate::utils::log;

pub type CronTaskFn = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Debug, Clone)]
pub enum Schedule {
    Every(Duration),
    Cron {
        seconds: HashSet<u32>,
        minutes: HashSet<u32>,
        hours: HashSet<u32>,
        dom: HashSet<u32>,
        months: HashSet<u32>,
        dow: HashSet<u32>,
        offset: FixedOffset,
    },
}

impl Schedule {
    pub fn next_after(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Schedule::Every(d) => chrono::Duration::from_std(*d).ok().map(|cd| now + cd),
            Schedule::Cron {
                seconds,
                minutes,
                hours,
                dom,
                months,
                dow,
                offset,
            } => {
                // Start at the next whole second (matching Go pkg/corn/corn.go)
                let base_secs = now.timestamp() + 1;
                let mut cur = DateTime::from_timestamp(base_secs, 0)?;
                let limit = cur + chrono::Duration::days(366);
                while cur < limit {
                    let local = cur.with_timezone(offset);
                    if !months.contains(&local.month()) {
                        // Advance to 1st of next month 00:00:00
                        let next_m = if local.month() == 12 {
                            (local.year() + 1, 1)
                        } else {
                            (local.year(), local.month() + 1)
                        };
                        if let Some(naive) = chrono::NaiveDate::from_ymd_opt(next_m.0, next_m.1, 1)
                            .and_then(|d| d.and_hms_opt(0, 0, 0))
                        {
                            if let Some(dt) = offset.from_local_datetime(&naive).single() {
                                cur = dt.with_timezone(&Utc);
                                continue;
                            }
                        }
                        cur += chrono::Duration::seconds(1);
                        continue;
                    }
                    let weekday = local.weekday().num_days_from_sunday();
                    if !dom.contains(&local.day()) || !dow.contains(&weekday) {
                        // Advance to start of next day
                        let secs_left = 86_400 - local.num_seconds_from_midnight() as i64;
                        cur += chrono::Duration::seconds(secs_left.max(1));
                        continue;
                    }
                    if !hours.contains(&local.hour()) {
                        let secs_left =
                            3600 - (local.minute() as i64 * 60 + local.second() as i64);
                        cur += chrono::Duration::seconds(secs_left.max(1));
                        continue;
                    }
                    if !minutes.contains(&local.minute()) {
                        let secs_left = 60 - local.second() as i64;
                        cur += chrono::Duration::seconds(secs_left.max(1));
                        continue;
                    }
                    if seconds.contains(&local.second()) {
                        return Some(cur);
                    }
                    cur += chrono::Duration::seconds(1);
                }
                None
            }
        }
    }
}

pub fn every(duration: Duration) -> String {
    let ms = duration.as_millis();
    if ms > 0 && ms % 1000 == 0 {
        format!("@every {}s", ms / 1000)
    } else {
        format!("@every {}ms", ms.max(1))
    }
}

pub fn parse_in_offset(spec: &str, offset: FixedOffset) -> Result<Schedule, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty spec".to_string());
    }
    if let Some(rest) = spec.strip_prefix("@every ") {
        let dur = parse_go_duration(rest.trim())?;
        if dur.is_zero() {
            return Err("@every duration must be positive".to_string());
        }
        return Ok(Schedule::Every(dur));
    }
    let mut fields: Vec<&str> = spec.split_whitespace().collect();
    if fields.len() == 5 {
        fields.insert(0, "0");
    }
    if fields.len() != 6 {
        return Err(format!("expected 5 or 6 fields, got {}", fields.len()));
    }
    let seconds = parse_field(fields[0], 0, 59).map_err(|e| format!("second: {e}"))?;
    let minutes = parse_field(fields[1], 0, 59).map_err(|e| format!("minute: {e}"))?;
    let hours = parse_field(fields[2], 0, 23).map_err(|e| format!("hour: {e}"))?;
    let dom = parse_field(fields[3], 1, 31).map_err(|e| format!("day-of-month: {e}"))?;
    let months = parse_field(fields[4], 1, 12).map_err(|e| format!("month: {e}"))?;
    let mut dow = parse_field(fields[5], 0, 7).map_err(|e| format!("day-of-week: {e}"))?;
    if dow.remove(&7) {
        dow.insert(0);
    }
    Ok(Schedule::Cron {
        seconds,
        minutes,
        hours,
        dom,
        months,
        dow,
        offset,
    })
}

fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total_nanos: u128 = 0;
    while idx < bytes.len() {
        let num_start = idx;
        while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
            idx += 1;
        }
        if idx == num_start {
            return Err(format!("invalid duration {raw:?}"));
        }
        let val: f64 = s[num_start..idx]
            .parse()
            .map_err(|_| format!("invalid duration number in {raw:?}"))?;
        if !val.is_finite() || val < 0.0 {
            return Err(format!("invalid duration value in {raw:?}"));
        }
        let unit_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_digit() && bytes[idx] != b'.' {
            idx += 1;
        }
        let mult: f64 = match &s[unit_start..idx] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            u => return Err(format!("unknown duration unit {u:?}")),
        };
        total_nanos = total_nanos.saturating_add((val * mult) as u128);
    }
    let secs = (total_nanos / 1_000_000_000) as u64;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

fn parse_field(field: &str, min: u32, max: u32) -> Result<HashSet<u32>, String> {
    let mut values = HashSet::new();
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty part".to_string());
        }
        let (base, step) = if let Some((lhs, rhs)) = part.split_once('/') {
            if rhs.contains('/') {
                return Err(format!("invalid step {part:?}"));
            }
            let st: u32 = rhs
                .parse()
                .map_err(|_| format!("invalid step {rhs:?}"))?;
            if st == 0 {
                return Err(format!("invalid step {rhs:?}"));
            }
            (lhs, st)
        } else {
            (part, 1)
        };
        let (start, end) = parse_range(base, min, max)?;
        let mut cur = start;
        while cur <= end {
            values.insert(cur);
            cur = cur.saturating_add(step);
            if cur == u32::MAX {
                break;
            }
        }
    }
    Ok(values)
}

fn parse_range(base: &str, min: u32, max: u32) -> Result<(u32, u32), String> {
    if base == "*" || base.is_empty() {
        return Ok((min, max));
    }
    if let Some((a, b)) = base.split_once('-') {
        if b.contains('-') {
            return Err(format!("invalid range {base:?}"));
        }
        let start: u32 = a
            .parse()
            .map_err(|_| format!("invalid range start {a:?}"))?;
        let end: u32 = b
            .parse()
            .map_err(|_| format!("invalid range end {b:?}"))?;
        if start > end || start < min || end > max {
            return Err(format!("range {base:?} out of bounds {min}-{max}"));
        }
        return Ok((start, end));
    }
    let v: u32 = base
        .parse()
        .map_err(|_| format!("invalid value {base:?}"))?;
    if v < min || v > max {
        return Err(format!("value {v} out of bounds {min}-{max}"));
    }
    Ok((v, v))
}

#[derive(Default)]
pub struct CronManager {
    jobs: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl CronManager {
    pub fn new() -> Self {
        Self {
            jobs: Mutex::new(HashMap::new()),
        }
    }

    pub fn add_job(
        &self,
        name: &str,
        spec: &str,
        run_immediately: bool,
        task: CronTaskFn,
    ) -> Result<(), String> {
        let local_offset = chrono::Local::now().offset().fix();
        self.add_job_in_offset(name, spec, local_offset, run_immediately, task)
    }

    pub fn add_job_in_offset(
        &self,
        name: &str,
        spec: &str,
        offset: FixedOffset,
        run_immediately: bool,
        task: CronTaskFn,
    ) -> Result<(), String> {
        if name.trim().is_empty() {
            return Err("corn job name is empty".to_string());
        }
        let sched = parse_in_offset(spec, offset)
            .map_err(|e| format!("corn job {name:?} spec is invalid: {e}"))?;
        let job_name = name.to_string();
        let handle = tokio::spawn(async move {
            if run_immediately {
                let t = Arc::clone(&task);
                tokio::spawn(async move {
                    t().await;
                });
            }
            let Some(mut next_tick) = sched.next_after(Utc::now()) else {
                log::warn("scheduler", &format!("corn job {job_name} has no next run time"));
                return;
            };
            loop {
                let wait = (next_tick - Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO);
                tokio::time::sleep(wait).await;
                let t = Arc::clone(&task);
                tokio::spawn(async move {
                    t().await;
                });
                let base = next_tick.max(Utc::now());
                let Some(next) = sched.next_after(base) else {
                    return;
                };
                next_tick = next;
            }
        });
        let mut g = self.jobs.lock().unwrap();
        if let Some(old) = g.insert(name.to_string(), handle) {
            old.abort();
        }
        Ok(())
    }

    pub fn remove_prefix(&self, prefix: &str) {
        let mut g = self.jobs.lock().unwrap();
        let keys: Vec<String> = g
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        for k in keys {
            if let Some(h) = g.remove(&k) {
                h.abort();
            }
        }
    }

    pub fn stop_all(&self) {
        let mut g = self.jobs.lock().unwrap();
        for (_, h) in g.drain() {
            h.abort();
        }
    }
}

impl Drop for CronManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

use chrono::Offset;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::timeutil;

    #[test]
    fn test_corn_parse_every_and_beijing_cron() {
        let every_sched = parse_in_offset("@every 30s", FixedOffset::east_opt(0).unwrap()).unwrap();
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        assert_eq!(every_sched.next_after(now).unwrap().timestamp(), 1_700_000_030);

        let bj = timeutil::beijing_offset();
        let daily = parse_in_offset("0 0 9 * * *", bj).unwrap();
        // 2026-06-01 08:30:00+08:00 -> next is 09:00:00+08:00
        let t0 = DateTime::parse_from_rfc3339("2026-06-01T08:30:00+08:00")
            .unwrap()
            .with_timezone(&Utc);
        let t1 = daily.next_after(t0).unwrap().with_timezone(&bj);
        assert_eq!(t1.hour(), 9);
        assert_eq!(t1.minute(), 0);
        assert_eq!(t1.second(), 0);
        assert_eq!(t1.day(), 1);
    }
}
