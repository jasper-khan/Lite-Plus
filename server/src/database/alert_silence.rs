use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension};

use crate::database::dbcore::DbCore;

pub const KIND_OFFLINE: &str = "offline";
pub const KIND_LOAD: &str = "load";
pub const KIND_LATENCY: &str = "latency";
pub const KIND_RETURN_ROUTE: &str = "return_route";

pub fn is_silenced(db: &DbCore, kind: &str, target: &str, now: DateTime<Utc>) -> bool {
    let kind = kind.trim();
    let target = target.trim();
    if kind.is_empty() || target.is_empty() {
        return false;
    }
    db.with_conn(|conn| {
        let row: Option<(Option<String>, i64)> = conn
            .query_row(
                "SELECT silenced_until, silenced_forever FROM alert_silences
                 WHERE kind = ?1 AND target = ?2",
                params![kind, target],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((until_raw, forever)) = row else {
            return Ok(false);
        };
        if forever != 0 {
            return Ok(true);
        }
        if let Some(raw) = until_raw {
            if let Some(dt) = parse_db_dt(&raw) {
                return Ok(dt > now);
            }
        }
        Ok(false)
    })
    .unwrap_or(false)
}

pub fn parse_db_dt(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
        if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Some(DateTime::from_naive_utc_and_offset(ndt, Utc));
        }
    }
    None
}
