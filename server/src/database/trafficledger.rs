use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, TimeZone, Timelike, Utc};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::metricstore::{traffic_counter_delta, MetricStoreService};
use crate::database::models::{Client, TrafficCycleFirstDay};
use crate::utils::{random, timeutil, trafficreset};

pub const DAILY_LEDGER_RETENTION_DAYS: i64 = 2;
pub const WEEKLY_LEDGER_RETENTION_DAYS: i64 = 8;
pub const MONTHLY_LEDGER_RETENTION_DAYS: i64 = 35;
pub const DASHBOARD_LEDGER_RETENTION_DAYS: i64 = 31;
pub const DASHBOARD_HISTORY_DAYS: i64 = 30;
pub const METRIC_SAFETY_RETENTION_DAYS: i64 = 2;

const CALIBRATED_CYCLE_CACHE_TTL: Duration = Duration::from_secs(15);
const TRAFFIC_COUNTER_RECOVERY_WINDOW_SECS: i64 = 30 * 60;
const TRAFFIC_DELTA_ANOMALY_MULTIPLIER: i64 = 4;
const TRAFFIC_DELTA_ANOMALY_ALLOWANCE: i64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub up: i64,
    pub down: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUsage {
    pub up: i64,
    pub down: i64,
}

#[derive(Debug, Clone)]
pub struct HourlyUsage {
    pub hour: DateTime<Utc>,
    pub usage: Usage,
}

#[derive(Debug, Clone, Default)]
pub struct DeltaRecord {
    pub time: DateTime<Utc>,
    pub net_total_up: i64,
    pub net_total_down: i64,
    pub traffic_up: i64,
    pub traffic_down: i64,
    pub traffic_up_set: bool,
    pub traffic_down_set: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationHistory {
    pub calibration_id: String,
    pub target: Usage,
    pub adjustment: SignedUsage,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operator: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationSnapshot {
    pub client: String,
    pub cycle: String,
    pub cycle_start: DateTime<Utc>,
    pub cycle_end: DateTime<Utc>,
    pub raw: Usage,
    pub adjustment: SignedUsage,
    pub effective: Usage,
    pub history: Vec<CalibrationHistory>,
    pub history_complete: bool,
}

#[derive(Debug, Clone)]
struct CalibrationDay {
    day: String,
    raw: Usage,
    adjustment: SignedUsage,
    effective: Usage,
}

#[derive(Default)]
struct CalibratedCycleCacheState {
    expires: Option<DateTime<Utc>>,
    values: Option<HashMap<String, Usage>>,
    unavailable: HashSet<String>,
}

pub struct TrafficLedgerService {
    db: Arc<DbCore>,
    ensure_mu: tokio::sync::Mutex<()>,
    calibrated_cache: Mutex<CalibratedCycleCacheState>,
}

impl TrafficLedgerService {
    pub fn new(db: Arc<DbCore>) -> Self {
        Self {
            db,
            ensure_mu: tokio::sync::Mutex::new(()),
            calibrated_cache: Mutex::new(CalibratedCycleCacheState::default()),
        }
    }

    pub fn invalidate_calibrated_cycle_cache(&self) {
        let mut g = self.calibrated_cache.lock().unwrap();
        g.expires = None;
        g.values = None;
        g.unavailable.clear();
    }

    pub async fn ensure_range(
        &self,
        metrics: &MetricStoreService,
        client_ids: &[String],
        start_day: DateTime<Utc>,
        end_day: DateTime<Utc>,
    ) -> Result<(), String> {
        let (start, end) = normalize_range(start_day, end_day)?;
        let mut ids: Vec<String> = client_ids
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        ids.sort();

        let _guard = self.ensure_mu.lock().await;
        let start_key = day_key(start);
        let end_key = day_key(end);

        let mut existing: HashSet<(String, String)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT client, day FROM traffic_daily_ledgers WHERE day >= ?1 AND day < ?2",
            )?;
            let rows = stmt.query_map(params![start_key, end_key], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut set = HashSet::new();
            for r in rows {
                set.insert(r?);
            }
            Ok(set)
        })?;

        let days = list_day_keys(start, end);
        for client_id in ids {
            let complete = days
                .iter()
                .all(|d| existing.contains(&(client_id.clone(), d.clone())));
            if complete {
                continue;
            }
            let daily = self
                .metric_usages_by_day(metrics, &client_id, start, end)
                .await
                .map_err(|e| format!("settle traffic ledger for client {client_id}: {e}"))?;

            let mut to_write: Vec<(String, i64, i64)> = Vec::new();
            for key in &days {
                let Some(u) = daily.get(key) else {
                    return Err(format!(
                        "settle traffic ledger for client {client_id}: calculator omitted {key}"
                    ));
                };
                if existing.contains(&(client_id.clone(), key.clone())) {
                    continue;
                }
                to_write.push((key.clone(), u.up, u.down));
            }
            if to_write.is_empty() {
                continue;
            }
            let now_str = format_db_time(Utc::now());
            self.db.with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                for (d, up, down) in &to_write {
                    tx.execute(
                        "INSERT INTO traffic_daily_ledgers (client, day, up_bytes, down_bytes, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
                         ON CONFLICT(client, day) DO UPDATE SET
                            up_bytes = excluded.up_bytes,
                            down_bytes = excluded.down_bytes,
                            updated_at = excluded.updated_at",
                        params![client_id, d, up, down, now_str],
                    )?;
                }
                tx.commit()
            })?;
            for (d, _, _) in to_write {
                existing.insert((client_id.clone(), d));
            }
        }
        Ok(())
    }

    pub fn sum_range(
        &self,
        client_id: &str,
        start_day: DateTime<Utc>,
        end_day: DateTime<Utc>,
    ) -> Result<Usage, String> {
        let (start, end) = normalize_range(start_day, end_day)?;
        let start_key = day_key(start);
        let end_key = day_key(end);
        let rows: Vec<(i64, i64)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT up_bytes, down_bytes FROM traffic_daily_ledgers
                 WHERE client = ?1 AND day >= ?2 AND day < ?3 ORDER BY day ASC",
            )?;
            let mapped = stmt.query_map(params![client_id, start_key, end_key], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            Ok(out)
        })?;
        let expected = day_count(start, end);
        if rows.len() != expected {
            return Err(format!(
                "traffic ledger for client {client_id} is incomplete: have {} of {expected} days",
                rows.len()
            ));
        }
        let mut usage = Usage::default();
        for (up, down) in rows {
            usage.up = usage.up.saturating_add(up);
            usage.down = usage.down.saturating_add(down);
        }
        Ok(usage)
    }

    /// Backfill historical daily traffic ledgers for all enabled traffic report clients before
    /// lowering any legacy 8/35-day metric retention (1:1 port of Go `BackfillEnabledHistory`).
    pub async fn backfill_enabled_history(
        &self,
        metrics: &MetricStoreService,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let targets: Vec<(String, i64)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT client, daily, weekly, monthly FROM traffic_report_notifications WHERE enable != 0",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, i64>(3)? != 0,
                ))
            })?;
            let mut by_client: BTreeMap<String, i64> = BTreeMap::new();
            for r in rows {
                let (cid, daily, weekly, monthly) = r?;
                let days = if monthly {
                    MONTHLY_LEDGER_RETENTION_DAYS
                } else if weekly {
                    WEEKLY_LEDGER_RETENTION_DAYS
                } else if daily {
                    DAILY_LEDGER_RETENTION_DAYS
                } else {
                    0
                };
                if !cid.is_empty() && days > 0 {
                    let e = by_client.entry(cid).or_insert(0);
                    if days > *e {
                        *e = days;
                    }
                }
            }
            Ok(by_client.into_iter().collect())
        })?;

        let today = beijing_day(now);
        for (client_id, retention_days) in targets {
            let start = add_beijing_days(today, -retention_days);
            let has_rows = self.client_has_ledger_rows(&client_id)?;
            if has_rows {
                let mut recent_start = add_beijing_days(today, -METRIC_SAFETY_RETENTION_DAYS);
                if recent_start < start {
                    recent_start = start;
                }
                self.ensure_range(metrics, std::slice::from_ref(&client_id), recent_start, today)
                    .await?;
                if self.ledger_range_complete(&client_id, start, today)? {
                    continue;
                }
            }
            self.ensure_range(metrics, std::slice::from_ref(&client_id), start, today)
                .await?;
            if has_rows {
                continue;
            }
            let ledger_usage = self.sum_range(&client_id, start, today)?;
            let metric_usage = self
                .metric_usage(
                    metrics,
                    &client_id,
                    start,
                    today - ChronoDuration::nanoseconds(1),
                )
                .await
                .map_err(|e| format!("validate traffic ledger for client {client_id}: {e}"))?;
            if ledger_usage != metric_usage {
                return Err(format!(
                    "traffic ledger validation failed for client {client_id}: ledger up/down={}/{}, metrics up/down={}/{}",
                    ledger_usage.up, ledger_usage.down, metric_usage.up, metric_usage.down
                ));
            }
        }
        Ok(())
    }

    fn client_has_ledger_rows(&self, client_id: &str) -> Result<bool, String> {
        let count: i64 = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM traffic_daily_ledgers WHERE client = ?1 LIMIT 1)",
                    params![client_id],
                    |r| r.get(0),
                )
            })
            .map_err(|e| format!("inspect traffic ledger for client {client_id}: {e}"))?;
        Ok(count > 0)
    }

    fn ledger_range_complete(
        &self,
        client_id: &str,
        start_day: DateTime<Utc>,
        end_day: DateTime<Utc>,
    ) -> Result<bool, String> {
        let (start, end) = normalize_range(start_day, end_day)?;
        let count: i64 = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM traffic_daily_ledgers WHERE client = ?1 AND day >= ?2 AND day < ?3",
                    params![client_id, day_key(start), day_key(end)],
                    |r| r.get(0),
                )
            })
            .map_err(|e| format!("inspect traffic ledger range for client {client_id}: {e}"))?;
        Ok(count == day_count(start, end) as i64)
    }

    pub async fn maintain(
        &self,
        metrics: &MetricStoreService,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let mut targets: BTreeMap<String, i64> = BTreeMap::new();
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT uuid FROM clients ORDER BY uuid ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                let id = r?;
                if !id.is_empty() {
                    targets.insert(id, DASHBOARD_LEDGER_RETENTION_DAYS);
                }
            }
            let mut nstmt = conn.prepare(
                "SELECT client, daily, weekly, monthly FROM traffic_report_notifications WHERE enable != 0",
            )?;
            let nrows = nstmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, i64>(3)? != 0,
                ))
            })?;
            for r in nrows {
                let (cid, daily, weekly, monthly) = r?;
                let days = if monthly {
                    MONTHLY_LEDGER_RETENTION_DAYS
                } else if weekly {
                    WEEKLY_LEDGER_RETENTION_DAYS
                } else if daily {
                    DAILY_LEDGER_RETENTION_DAYS
                } else {
                    0
                };
                if !cid.is_empty() && days > 0 {
                    let entry = targets.entry(cid).or_insert(0);
                    if days > *entry {
                        *entry = days;
                    }
                }
            }
            Ok(())
        })?;

        let client_ids: Vec<String> = targets.keys().cloned().collect();
        let today = beijing_day(now);
        if !client_ids.is_empty() {
            let dashboard_start = add_beijing_days(today, -(DASHBOARD_HISTORY_DAYS - 1));
            self.ensure_range(metrics, &client_ids, dashboard_start, today)
                .await?;
            self.persist_cycle_first_days(metrics, now).await?;
        }

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for (cid, ret_days) in &targets {
                let cutoff = day_key(add_beijing_days(today, -*ret_days));
                tx.execute(
                    "DELETE FROM traffic_daily_ledgers WHERE client = ?1 AND day < ?2",
                    params![cid, cutoff],
                )?;
            }
            if client_ids.is_empty() {
                tx.execute("DELETE FROM traffic_daily_ledgers WHERE client <> ''", [])?;
            } else {
                // Remove rows for clients no longer present
                let valid: HashSet<&String> = client_ids.iter().collect();
                let mut existing_clients = Vec::new();
                {
                    let mut stmt =
                        tx.prepare("SELECT DISTINCT client FROM traffic_daily_ledgers")?;
                    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                    for r in rows {
                        existing_clients.push(r?);
                    }
                }
                for cid in existing_clients {
                    if !valid.contains(&cid) {
                        tx.execute(
                            "DELETE FROM traffic_daily_ledgers WHERE client = ?1",
                            params![cid],
                        )?;
                    }
                }
            }
            tx.commit()
        })?;
        Ok(())
    }

    pub async fn metric_usage(
        &self,
        metrics: &MetricStoreService,
        client_id: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Usage, String> {
        if end < start {
            return Err("traffic metric range end precedes start".to_string());
        }
        let (records, previous) = self
            .metric_records_and_baseline(metrics, client_id, start, end)
            .await?;
        let (up, down) = sum_traffic_deltas(&records, previous.as_ref());
        Ok(Usage { up, down })
    }

    pub async fn metric_usages_by_day(
        &self,
        metrics: &MetricStoreService,
        client_id: &str,
        start_day: DateTime<Utc>,
        end_day: DateTime<Utc>,
    ) -> Result<HashMap<String, Usage>, String> {
        let (start, end) = normalize_range(start_day, end_day)?;
        let (records, previous) = self
            .metric_records_and_baseline(
                metrics,
                client_id,
                start,
                end - ChronoDuration::nanoseconds(1),
            )
            .await?;
        Ok(usages_by_day_from_records(
            start,
            end,
            &records,
            previous.as_ref(),
        ))
    }

    pub async fn metric_usage_by_hour_batch(
        &self,
        metrics: &MetricStoreService,
        client_ids: &[String],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<(HashMap<String, Usage>, HashMap<String, Vec<HourlyUsage>>), String> {
        if end < start {
            return Err("traffic metric range end precedes start".to_string());
        }
        let (records, baselines) = metrics
            .get_traffic_records_by_clients_and_time(client_ids, start, end)
            .await?;
        let mut by_client: HashMap<String, Vec<DeltaRecord>> = HashMap::new();
        for rec in records {
            by_client.entry(rec.client).or_default().push(DeltaRecord {
                time: rec.time,
                net_total_up: rec.net_total_up,
                net_total_down: rec.net_total_down,
                traffic_up: rec.traffic_up,
                traffic_down: rec.traffic_down,
                traffic_up_set: rec.traffic_up_set,
                traffic_down_set: rec.traffic_down_set,
            });
        }

        let mut usage_by_client = HashMap::new();
        let mut hourly_by_client = HashMap::new();
        let mut seen = HashSet::new();
        for cid in client_ids {
            if cid.is_empty() || !seen.insert(cid.clone()) {
                continue;
            }
            let prev = baselines.get(cid).map(|b| DeltaRecord {
                time: b.time,
                net_total_up: b.net_total_up,
                net_total_down: b.net_total_down,
                ..Default::default()
            });
            let recs = by_client.get(cid).map(Vec::as_slice).unwrap_or(&[]);
            let (usage, hourly) = usage_by_hour_from_records(recs, prev.as_ref());
            usage_by_client.insert(cid.clone(), usage);
            hourly_by_client.insert(cid.clone(), hourly);
        }
        Ok((usage_by_client, hourly_by_client))
    }

    async fn metric_records_and_baseline(
        &self,
        metrics: &MetricStoreService,
        client_id: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<(Vec<DeltaRecord>, Option<DeltaRecord>), String> {
        let recs_raw = metrics
            .get_traffic_records_by_client_and_time(client_id, start, end)
            .await?;
        let mut recs: Vec<DeltaRecord> = recs_raw
            .into_iter()
            .map(|r| DeltaRecord {
                time: r.time,
                net_total_up: r.net_total_up,
                net_total_down: r.net_total_down,
                traffic_up: r.traffic_up,
                traffic_down: r.traffic_down,
                traffic_up_set: r.traffic_up_set,
                traffic_down_set: r.traffic_down_set,
            })
            .collect();
        recs.sort_by_key(|r| r.time);

        let baselines = metrics
            .get_latest_traffic_before(&[client_id.to_string()], start)
            .await?;
        let previous = baselines.get(client_id).map(|b| DeltaRecord {
            time: b.time,
            net_total_up: b.net_total_up,
            net_total_down: b.net_total_down,
            ..Default::default()
        });
        Ok((recs, previous))
    }

    async fn persist_cycle_first_days(
        &self,
        metrics: &MetricStoreService,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let clients: Vec<(String, Option<i32>, String, String)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT uuid, traffic_reset_day, traffic_reset_time, traffic_reset_timezone FROM clients",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i32>>(1)?,
                    r.get::<_, Option<String>>(2)?
                        .unwrap_or_else(|| trafficreset::DEFAULT_TIME.to_string()),
                    r.get::<_, Option<String>>(3)?
                        .unwrap_or_else(|| trafficreset::DEFAULT_TIMEZONE.to_string()),
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;
        for (uuid, day, clock, tz) in clients {
            let _ = self
                .sync_cycle_first_day(metrics, &uuid, day, &clock, &tz, now)
                .await?;
        }
        Ok(())
    }

    async fn sync_cycle_first_day(
        &self,
        metrics: &MetricStoreService,
        client_uuid: &str,
        reset_day: Option<i32>,
        reset_time: &str,
        reset_tz: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Usage>, String> {
        let Ok((cycle_start, cycle)) = current_traffic_cycle_from_fields(reset_day, reset_time, reset_tz, now) else {
            return Ok(None);
        };
        let Some((_, end, start_day)) = cycle_first_day_window(cycle_start) else {
            return Ok(None);
        };
        let stored = self.load_stored_cycle_first_day(client_uuid, &cycle)?;
        if let Some(ref row) = stored {
            if row.sealed || row.recovered {
                return Ok(Some(Usage {
                    up: row.up_bytes,
                    down: row.down_bytes,
                }));
            }
        }
        let first_day_ended = start_day < beijing_day(now);
        if first_day_ended && stored.is_none() && !first_day_history_still_retained(cycle_start, now)
        {
            return Ok(None);
        }
        let covered = stored
            .as_ref()
            .and_then(|r| r.covered_until)
            .unwrap_or(cycle_start);
        let to = now.min(end);
        let mut row = stored.clone().unwrap_or(TrafficCycleFirstDay {
            client: client_uuid.to_string(),
            cycle: cycle.clone(),
            day: day_key(start_day),
            up_bytes: 0,
            down_bytes: 0,
            covered_until: None,
            sealed: false,
            recovered: false,
        });
        if covered <= to {
            let extra = self.metric_usage(metrics, client_uuid, covered, to).await?;
            row.up_bytes = row.up_bytes.saturating_add(extra.up);
            row.down_bytes = row.down_bytes.saturating_add(extra.down);
            row.covered_until = Some(to + ChronoDuration::nanoseconds(1));
        } else if stored.is_none() {
            return Ok(None);
        }
        row.sealed = first_day_ended || now >= end + ChronoDuration::nanoseconds(1);
        self.upsert_cycle_first_day(&row)?;
        Ok(Some(Usage {
            up: row.up_bytes,
            down: row.down_bytes,
        }))
    }

    fn load_stored_cycle_first_day(
        &self,
        client_id: &str,
        cycle: &str,
    ) -> Result<Option<TrafficCycleFirstDay>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT client, cycle, day, up_bytes, down_bytes, covered_until, sealed, recovered
                 FROM traffic_cycle_first_days WHERE client = ?1 AND cycle = ?2 LIMIT 1",
                params![client_id, cycle],
                |r| {
                    Ok(TrafficCycleFirstDay {
                        client: r.get(0)?,
                        cycle: r.get(1)?,
                        day: r.get(2)?,
                        up_bytes: r.get(3)?,
                        down_bytes: r.get(4)?,
                        covered_until: parse_db_time_opt(r.get(5)?),
                        sealed: r.get::<_, i64>(6)? != 0,
                        recovered: r.get::<_, i64>(7)? != 0,
                    })
                },
            )
            .optional()
        })
    }

    fn upsert_cycle_first_day(&self, row: &TrafficCycleFirstDay) -> Result<(), String> {
        let now_str = format_db_time(Utc::now());
        let cov_str = row.covered_until.map(format_db_time);
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO traffic_cycle_first_days (
                    client, cycle, day, up_bytes, down_bytes, covered_until, sealed, recovered, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
                 ON CONFLICT(client, cycle) DO UPDATE SET
                    day = excluded.day,
                    up_bytes = excluded.up_bytes,
                    down_bytes = excluded.down_bytes,
                    covered_until = excluded.covered_until,
                    sealed = excluded.sealed,
                    recovered = excluded.recovered,
                    updated_at = excluded.updated_at",
                params![
                    row.client,
                    row.cycle,
                    row.day,
                    row.up_bytes,
                    row.down_bytes,
                    cov_str,
                    i64::from(row.sealed),
                    i64::from(row.recovered),
                    now_str
                ],
            )?;
            Ok(())
        })
    }

    pub async fn load_calibration_snapshot(
        &self,
        metrics: &MetricStoreService,
        client: &Client,
        now: DateTime<Utc>,
    ) -> Result<CalibrationSnapshot, String> {
        let (days, mut snapshot) = self.load_calibration_days(metrics, client, now).await?;
        for d in &days {
            snapshot.raw = add_usage(snapshot.raw, d.raw);
            snapshot.adjustment = add_signed_usage(snapshot.adjustment, d.adjustment);
            snapshot.effective = add_usage(snapshot.effective, d.effective);
        }
        snapshot.history = self.load_calibration_history(&client.uuid, &snapshot.cycle)?;
        Ok(snapshot)
    }

    pub async fn calibrate_current_cycle(
        &self,
        metrics: &MetricStoreService,
        client: &Client,
        target: Usage,
        operator: &str,
        now: DateTime<Utc>,
    ) -> Result<CalibrationSnapshot, String> {
        if target.up < 0 || target.down < 0 {
            return Err("traffic calibration values cannot be negative".to_string());
        }
        let (days, mut snapshot) = self.load_calibration_days(metrics, client, now).await?;
        for d in &days {
            snapshot.raw = add_usage(snapshot.raw, d.raw);
            snapshot.adjustment = add_signed_usage(snapshot.adjustment, d.adjustment);
            snapshot.effective = add_usage(snapshot.effective, d.effective);
        }
        let up_delta = target.up - snapshot.effective.up;
        let down_delta = target.down - snapshot.effective.down;

        if up_delta == 0 && down_delta == 0 {
            let existing_count: i64 = self.db.with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM traffic_calibration_adjustments WHERE client = ?1 AND cycle = ?2",
                    params![client.uuid, snapshot.cycle],
                    |r| r.get(0),
                )
            })?;
            if existing_count == 0 {
                let cal_id = hex::encode(random::random_bytes(16));
                let today_key = day_key(beijing_day(now));
                let now_str = format_db_time(now);
                self.db.with_conn_mut(|conn| {
                    let tx = conn.transaction()?;
                    tx.execute(
                        "INSERT INTO traffic_calibration_adjustments (
                            calibration_id, client, cycle, day, up_delta, down_delta, target_up, target_down, operator, created_at
                         ) VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?6, ?7, ?8)",
                        params![
                            cal_id,
                            client.uuid,
                            snapshot.cycle,
                            today_key,
                            target.up,
                            target.down,
                            operator,
                            now_str
                        ],
                    )?;
                    if !snapshot.history_complete {
                        mark_cycle_first_day_recovered_tx(&tx, client, now)?;
                    }
                    tx.commit()
                })?;
                self.invalidate_calibrated_cycle_cache();
                return self.load_calibration_snapshot(metrics, client, now).await;
            }
            if !snapshot.history_complete {
                self.db.with_conn_mut(|conn| {
                    let tx = conn.transaction()?;
                    mark_cycle_first_day_recovered_tx(&tx, client, now)?;
                    tx.commit()
                })?;
                self.invalidate_calibrated_cycle_cache();
                return self.load_calibration_snapshot(metrics, client, now).await;
            }
            snapshot.history = self.load_calibration_history(&client.uuid, &snapshot.cycle)?;
            return Ok(snapshot);
        }

        let up_alloc = allocate_calibration(&days, up_delta, |d| d.effective.up)?;
        let down_alloc = allocate_calibration(&days, down_delta, |d| d.effective.down)?;
        let cal_id = hex::encode(random::random_bytes(16));
        let now_str = format_db_time(now);

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for d in &days {
                let u = up_alloc.get(&d.day).copied().unwrap_or(0);
                let dn = down_alloc.get(&d.day).copied().unwrap_or(0);
                if u == 0 && dn == 0 {
                    continue;
                }
                tx.execute(
                    "INSERT INTO traffic_calibration_adjustments (
                        calibration_id, client, cycle, day, up_delta, down_delta, target_up, target_down, operator, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        cal_id,
                        client.uuid,
                        snapshot.cycle,
                        d.day,
                        u,
                        dn,
                        target.up,
                        target.down,
                        operator,
                        now_str
                    ],
                )?;
            }
            if !snapshot.history_complete {
                mark_cycle_first_day_recovered_tx(&tx, client, now)?;
            }
            tx.commit()
        })?;
        self.invalidate_calibrated_cycle_cache();
        self.load_calibration_snapshot(metrics, client, now).await
    }

    async fn load_calibration_days(
        &self,
        metrics: &MetricStoreService,
        client: &Client,
        now: DateTime<Utc>,
    ) -> Result<(Vec<CalibrationDay>, CalibrationSnapshot), String> {
        let (cycle_start, cycle) = current_traffic_cycle_for(client, now)?;
        let today = beijing_day(now);
        let mut start_day = beijing_day(cycle_start);
        if start_day > today {
            start_day = today;
        }
        let (mut days_by_key, mut day_keys) = calibration_days_by_key(cycle_start, today);

        let ledger_start = if is_beijing_midnight(cycle_start) {
            start_day
        } else {
            add_beijing_days(start_day, 1)
        };
        if ledger_start < today {
            self.ensure_range(metrics, &[client.uuid.clone()], ledger_start, today)
                .await
                .map_err(|e| format!("settle traffic before calibration: {e}"))?;
            let ls_key = day_key(ledger_start);
            let td_key = day_key(today);
            let rows: Vec<(String, i64, i64)> = self.db.with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT day, up_bytes, down_bytes FROM traffic_daily_ledgers
                     WHERE client = ?1 AND day >= ?2 AND day < ?3",
                )?;
                let mapped = stmt.query_map(params![client.uuid, ls_key, td_key], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
                let mut out = Vec::new();
                for r in mapped {
                    out.push(r?);
                }
                Ok(out)
            })?;
            for (d, up, down) in rows {
                if let Some(entry) = days_by_key.get_mut(&d) {
                    entry.raw = Usage { up, down };
                }
            }
        }

        let mut history_complete = true;
        if !is_beijing_midnight(cycle_start) && start_day < today {
            match self
                .sync_cycle_first_day(
                    metrics,
                    &client.uuid,
                    client.traffic_reset_day,
                    &client.traffic_reset_time,
                    &client.traffic_reset_timezone,
                    now,
                )
                .await?
            {
                Some(first) => {
                    apply_day_usage(&mut days_by_key, &mut day_keys, start_day, first);
                }
                None => {
                    history_complete = false;
                }
            }
        }

        let current_start = if cycle_start > today { cycle_start } else { today };
        let current = self
            .metric_usage(metrics, &client.uuid, current_start, now)
            .await
            .map_err(|e| format!("read current traffic before calibration: {e}"))?;
        apply_day_usage(&mut days_by_key, &mut day_keys, today, current);

        let adjustments: Vec<(String, i64, i64)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT day, COALESCE(SUM(up_delta), 0), COALESCE(SUM(down_delta), 0)
                 FROM traffic_calibration_adjustments
                 WHERE client = ?1 AND cycle = ?2 GROUP BY day",
            )?;
            let mapped = stmt.query_map(params![client.uuid, cycle], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
            let mut out = Vec::new();
            for r in mapped {
                out.push(r?);
            }
            Ok(out)
        })?;
        for (d, up_d, dn_d) in adjustments {
            if let Some(entry) = days_by_key.get_mut(&d) {
                entry.adjustment = SignedUsage { up: up_d, down: dn_d };
            }
        }

        let mut days = Vec::with_capacity(day_keys.len());
        for key in day_keys {
            if let Some(mut day) = days_by_key.remove(&key) {
                day.effective = Usage {
                    up: add_signed_non_negative(day.raw.up, day.adjustment.up),
                    down: add_signed_non_negative(day.raw.down, day.adjustment.down),
                };
                days.push(day);
            }
        }
        let snapshot = CalibrationSnapshot {
            client: client.uuid.clone(),
            cycle,
            cycle_start,
            cycle_end: cycle_end_day(client, cycle_start),
            raw: Usage::default(),
            adjustment: SignedUsage::default(),
            effective: Usage::default(),
            history: Vec::new(),
            history_complete,
        };
        Ok((days, snapshot))
    }

    fn load_calibration_history(
        &self,
        client_id: &str,
        cycle: &str,
    ) -> Result<Vec<CalibrationHistory>, String> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT calibration_id, target_up, target_down, operator, created_at,
                        COALESCE(SUM(up_delta), 0), COALESCE(SUM(down_delta), 0)
                 FROM traffic_calibration_adjustments
                 WHERE client = ?1 AND cycle = ?2
                 GROUP BY calibration_id, target_up, target_down, operator, created_at
                 ORDER BY created_at DESC LIMIT 10",
            )?;
            let rows = stmt.query_map(params![client_id, cycle], |r| {
                Ok(CalibrationHistory {
                    calibration_id: r.get(0)?,
                    target: Usage {
                        up: r.get(1)?,
                        down: r.get(2)?,
                    },
                    operator: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    created_at: parse_db_time(r.get(4)?),
                    adjustment: SignedUsage {
                        up: r.get(5)?,
                        down: r.get(6)?,
                    },
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn daily_adjustments(
        &self,
        start_day: DateTime<Utc>,
        end_day: DateTime<Utc>,
    ) -> Result<HashMap<String, SignedUsage>, String> {
        let (start, end) = normalize_range(start_day, end_day)?;
        let sk = day_key(start);
        let ek = day_key(end);
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT client, day, COALESCE(SUM(up_delta), 0), COALESCE(SUM(down_delta), 0)
                 FROM traffic_calibration_adjustments
                 WHERE day >= ?1 AND day < ?2 GROUP BY client, day",
            )?;
            let rows = stmt.query_map(params![sk, ek], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?;
            let mut map = HashMap::new();
            for r in rows {
                let (c, d, up, dn) = r?;
                map.insert(format!("{c}\0{d}"), SignedUsage { up, down: dn });
            }
            Ok(map)
        })
    }

    pub async fn current_calibrated_cycle_usages(
        &self,
        metrics: &MetricStoreService,
        now: DateTime<Utc>,
    ) -> Result<HashMap<String, Usage>, String> {
        let (values, _) = self.current_calibrated_cycle_state(metrics, now).await?;
        Ok(values)
    }

    pub async fn current_calibrated_cycle_state(
        &self,
        metrics: &MetricStoreService,
        now: DateTime<Utc>,
    ) -> Result<(HashMap<String, Usage>, HashSet<String>), String> {
        {
            let g = self.calibrated_cache.lock().unwrap();
            if let (Some(exp), Some(vals)) = (g.expires, &g.values) {
                if now < exp {
                    return Ok((vals.clone(), g.unavailable.clone()));
                }
            }
        }

        let today = beijing_day(now);
        let cutoff = day_key(add_beijing_days(today, -32));
        let refs: Vec<(String, String)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT client, cycle FROM traffic_calibration_adjustments
                 WHERE cycle >= ?1 GROUP BY client, cycle",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;

        if refs.is_empty() {
            let mut g = self.calibrated_cache.lock().unwrap();
            g.values = Some(HashMap::new());
            g.unavailable.clear();
            g.expires = Some(now + ChronoDuration::from_std(CALIBRATED_CYCLE_CACHE_TTL).unwrap());
            return Ok((HashMap::new(), HashSet::new()));
        }

        let mut cycles_by_client: HashMap<String, Vec<String>> = HashMap::new();
        for (c, cyc) in refs {
            cycles_by_client.entry(c).or_default().push(cyc);
        }

        let client_rows: Vec<(String, Option<i32>, String, String)> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT uuid, traffic_reset_day, traffic_reset_time, traffic_reset_timezone FROM clients",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i32>>(1)?,
                    r.get::<_, Option<String>>(2)?
                        .unwrap_or_else(|| trafficreset::DEFAULT_TIME.to_string()),
                    r.get::<_, Option<String>>(3)?
                        .unwrap_or_else(|| trafficreset::DEFAULT_TIMEZONE.to_string()),
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let row = r?;
                if cycles_by_client.contains_key(&row.0) {
                    out.push(row);
                }
            }
            Ok(out)
        })?;

        struct ActiveCal {
            uuid: String,
            reset_day: Option<i32>,
            reset_time: String,
            reset_tz: String,
            cycle_start: DateTime<Utc>,
            cycle: String,
            start_day: DateTime<Utc>,
            ledger_from: DateTime<Utc>,
        }

        let mut active_clients = Vec::new();
        let mut active_ids = Vec::new();
        let mut min_ledger_start: Option<DateTime<Utc>> = None;

        for (uuid, day, clock, tz) in client_rows {
            let Ok((cycle_start, current)) = current_traffic_cycle_from_fields(day, &clock, &tz, now) else {
                continue;
            };
            let is_active = cycles_by_client
                .get(&uuid)
                .map(|v| v.iter().any(|c| c == &current))
                .unwrap_or(false);
            if !is_active {
                continue;
            }
            let mut start_day = beijing_day(cycle_start);
            if start_day > today {
                start_day = today;
            }
            let ledger_from = if is_beijing_midnight(cycle_start) {
                start_day
            } else {
                add_beijing_days(start_day, 1)
            };
            if ledger_from < today {
                min_ledger_start = Some(match min_ledger_start {
                    Some(prev) => prev.min(ledger_from),
                    None => ledger_from,
                });
            }
            active_ids.push(uuid.clone());
            active_clients.push(ActiveCal {
                uuid,
                reset_day: day,
                reset_time: clock,
                reset_tz: tz,
                cycle_start,
                cycle: current,
                start_day,
                ledger_from,
            });
        }

        let mut values = HashMap::new();
        let mut unavailable = HashSet::new();

        if !active_clients.is_empty() {
            let mut ledger_by_client_day: HashMap<(String, String), Usage> = HashMap::new();
            if let Some(mls) = min_ledger_start {
                if mls < today {
                    self.ensure_range(metrics, &active_ids, mls, today).await?;
                    let sk = day_key(mls);
                    let ek = day_key(today);
                    self.db.with_conn(|conn| {
                        let mut stmt = conn.prepare(
                            "SELECT client, day, up_bytes, down_bytes FROM traffic_daily_ledgers
                             WHERE day >= ?1 AND day < ?2",
                        )?;
                        let rows = stmt.query_map(params![sk, ek], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, i64>(3)?,
                            ))
                        })?;
                        for r in rows {
                            let (c, d, up, down) = r?;
                            ledger_by_client_day.insert((c, d), Usage { up, down });
                        }
                        Ok(())
                    })?;
                }
            }

            let adj_by_key: HashMap<(String, String, String), SignedUsage> = self.db.with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT client, cycle, day, COALESCE(SUM(up_delta), 0), COALESCE(SUM(down_delta), 0)
                     FROM traffic_calibration_adjustments WHERE cycle >= ?1
                     GROUP BY client, cycle, day",
                )?;
                let rows = stmt.query_map(params![cutoff], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })?;
                let mut map = HashMap::new();
                for r in rows {
                    let (c, cyc, d, up, down) = r?;
                    map.insert((c, cyc, d), SignedUsage { up, down });
                }
                Ok(map)
            })?;

            let today_key = day_key(today);
            for item in active_clients {
                let (mut days_by_key, mut day_keys) = calibration_days_by_key(item.cycle_start, today);
                if item.ledger_from < today {
                    let lf_key = day_key(item.ledger_from);
                    for k in &day_keys {
                        if k >= &lf_key && k < &today_key {
                            if let Some(&u) = ledger_by_client_day.get(&(item.uuid.clone(), k.clone())) {
                                if let Some(d) = days_by_key.get_mut(k) {
                                    d.raw = u;
                                }
                            }
                        }
                    }
                }
                if !is_beijing_midnight(item.cycle_start) && item.start_day < today {
                    match self
                        .sync_cycle_first_day(
                            metrics,
                            &item.uuid,
                            item.reset_day,
                            &item.reset_time,
                            &item.reset_tz,
                            now,
                        )
                        .await
                    {
                        Ok(Some(first)) => {
                            apply_day_usage(&mut days_by_key, &mut day_keys, item.start_day, first);
                        }
                        _ => {
                            unavailable.insert(item.uuid.clone());
                            continue;
                        }
                    }
                }
                let current_start = if item.cycle_start > today {
                    item.cycle_start
                } else {
                    today
                };
                let cur_usage = match self
                    .metric_usage(metrics, &item.uuid, current_start, now)
                    .await
                {
                    Ok(u) => u,
                    Err(_) => {
                        unavailable.insert(item.uuid.clone());
                        continue;
                    }
                };
                apply_day_usage(&mut days_by_key, &mut day_keys, today, cur_usage);

                let mut effective = Usage::default();
                for k in &day_keys {
                    let Some(d) = days_by_key.get(k) else {
                        continue;
                    };
                    let adj = adj_by_key
                        .get(&(item.uuid.clone(), item.cycle.clone(), k.clone()))
                        .copied()
                        .unwrap_or_default();
                    effective = add_usage(
                        effective,
                        Usage {
                            up: add_signed_non_negative(d.raw.up, adj.up),
                            down: add_signed_non_negative(d.raw.down, adj.down),
                        },
                    );
                }
                values.insert(item.uuid, effective);
            }
        }

        {
            let mut g = self.calibrated_cache.lock().unwrap();
            g.values = Some(values.clone());
            g.unavailable = unavailable.clone();
            g.expires = Some(now + ChronoDuration::from_std(CALIBRATED_CYCLE_CACHE_TTL).unwrap());
        }
        Ok((values, unavailable))
    }
}

pub fn remap_calibration_on_schedule_change_tx(
    tx: &Transaction<'_>,
    previous: &Client,
    updated: &Client,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if previous.uuid.is_empty() {
        return Ok(());
    }
    let Ok((_, old_cycle)) = current_traffic_cycle_for(previous, now) else {
        return Ok(());
    };
    let Ok((new_start, new_cycle)) = current_traffic_cycle_for(updated, now) else {
        return Ok(());
    };
    if old_cycle.is_empty() || new_cycle.is_empty() || old_cycle == new_cycle {
        return Ok(());
    }
    let old_count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM traffic_calibration_adjustments WHERE client = ?1 AND cycle = ?2",
            params![previous.uuid, old_cycle],
            |r| r.get(0),
        )
        .map_err(|e| format!("check existing traffic calibration before schedule change: {e}"))?;
    if old_count == 0 {
        return Ok(());
    }
    let new_count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM traffic_calibration_adjustments WHERE client = ?1 AND cycle = ?2",
            params![previous.uuid, new_cycle],
            |r| r.get(0),
        )
        .map_err(|e| format!("check target cycle traffic calibration: {e}"))?;
    if new_count > 0 {
        return Ok(());
    }
    tx.execute(
        "UPDATE traffic_calibration_adjustments SET cycle = ?1 WHERE client = ?2 AND cycle = ?3",
        params![new_cycle, previous.uuid, old_cycle],
    )
    .map_err(|e| format!("remap traffic calibration cycle: {e}"))?;

    if !is_beijing_midnight(new_start)
        && beijing_day(new_start) < beijing_day(now)
        && !first_day_history_still_retained(new_start, now)
    {
        let found: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM traffic_cycle_first_days WHERE client = ?1 AND cycle = ?2",
                params![updated.uuid, new_cycle],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if found == 0 {
            mark_cycle_first_day_recovered_tx(tx, updated, now).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn mark_cycle_first_day_recovered_tx(
    tx: &Transaction<'_>,
    client: &Client,
    now: DateTime<Utc>,
) -> Result<(), rusqlite::Error> {
    let Ok((cycle_start, cycle)) = current_traffic_cycle_for(client, now) else {
        return Ok(());
    };
    let Some((_, end, start_day)) = cycle_first_day_window(cycle_start) else {
        return Ok(());
    };
    let now_str = format_db_time(Utc::now());
    let cov_str = format_db_time(end + ChronoDuration::nanoseconds(1));
    let dk = day_key(start_day);
    tx.execute(
        "INSERT INTO traffic_cycle_first_days (
            client, cycle, day, up_bytes, down_bytes, covered_until, sealed, recovered, created_at, updated_at
         ) VALUES (?1, ?2, ?3, 0, 0, ?4, 1, 1, ?5, ?5)
         ON CONFLICT(client, cycle) DO UPDATE SET
            day = excluded.day,
            covered_until = COALESCE(traffic_cycle_first_days.covered_until, excluded.covered_until),
            sealed = 1,
            recovered = 1,
            updated_at = excluded.updated_at",
        params![client.uuid, cycle, dk, cov_str, now_str],
    )?;
    Ok(())
}

// --- Pure math & date helpers ---

pub fn beijing_day(t: DateTime<Utc>) -> DateTime<Utc> {
    timeutil::beijing_day_start_utc(t)
}

pub fn add_beijing_days(day_utc: DateTime<Utc>, delta_days: i64) -> DateTime<Utc> {
    let bj = day_utc.with_timezone(&timeutil::beijing_offset());
    let next_date = bj.date_naive() + ChronoDuration::days(delta_days);
    let midnight = next_date.and_hms_opt(0, 0, 0).unwrap();
    timeutil::beijing_offset()
        .from_local_datetime(&midnight)
        .single()
        .unwrap()
        .with_timezone(&Utc)
}

pub fn day_key(day: DateTime<Utc>) -> String {
    timeutil::format_beijing_date(day)
}

pub fn day_count(start_day: DateTime<Utc>, end_day: DateTime<Utc>) -> usize {
    let s = beijing_day(start_day).with_timezone(&timeutil::beijing_offset()).date_naive();
    let e = beijing_day(end_day).with_timezone(&timeutil::beijing_offset()).date_naive();
    let diff = (e - s).num_days();
    if diff > 0 { diff as usize } else { 0 }
}

fn list_day_keys(start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = beijing_day(start);
    let end_d = beijing_day(end);
    while cur < end_d {
        out.push(day_key(cur));
        cur = add_beijing_days(cur, 1);
    }
    out
}

pub fn normalize_range(
    start_day: DateTime<Utc>,
    end_day: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let start = beijing_day(start_day);
    let end = beijing_day(end_day);
    if start >= end {
        return Err("traffic ledger range must contain at least one complete day".to_string());
    }
    Ok((start, end))
}

pub fn is_beijing_midnight(t: DateTime<Utc>) -> bool {
    t == beijing_day(t)
}

pub fn billable_usage(kind: &str, up: i64, down: i64) -> i64 {
    match kind.trim().to_ascii_lowercase().as_str() {
        "up" => up,
        "down" => down,
        "min" => up.min(down),
        "max" => up.max(down),
        _ => up.saturating_add(down),
    }
}

pub fn current_traffic_cycle_for(
    client: &Client,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, String), String> {
    current_traffic_cycle_from_fields(
        client.traffic_reset_day,
        &client.traffic_reset_time,
        &client.traffic_reset_timezone,
        now,
    )
}

pub fn current_traffic_cycle_from_fields(
    reset_day: Option<i32>,
    reset_time: &str,
    reset_tz: &str,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, String), String> {
    let sched = trafficreset::Schedule::from_fields(reset_day, reset_time, reset_tz);
    if !sched.active() {
        return Err("traffic reset day must be configured before calibration".to_string());
    }
    let start = sched
        .last(now)
        .ok_or_else(|| "traffic reset day must be configured before calibration".to_string())?;
    Ok((start, sched.cycle_key(now)))
}

fn cycle_end_day(client: &Client, cycle_start: DateTime<Utc>) -> DateTime<Utc> {
    let mut sched = trafficreset::Schedule::from_fields(
        client.traffic_reset_day,
        &client.traffic_reset_time,
        &client.traffic_reset_timezone,
    );
    if !sched.active() {
        let d = client.traffic_reset_day.filter(|&d| (1..=31).contains(&d)).unwrap_or(1);
        sched = trafficreset::Schedule::from_fields(Some(d), "", "");
    }
    sched
        .next(cycle_start)
        .map(|n| n - ChronoDuration::nanoseconds(1))
        .unwrap_or(cycle_start)
}

fn cycle_first_day_window(cycle_start: DateTime<Utc>) -> Option<(DateTime<Utc>, DateTime<Utc>, DateTime<Utc>)> {
    if is_beijing_midnight(cycle_start) {
        return None;
    }
    let start_day = beijing_day(cycle_start);
    let end = add_beijing_days(start_day, 1) - ChronoDuration::nanoseconds(1);
    Some((cycle_start, end, start_day))
}

fn first_day_history_still_retained(cycle_start: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now >= cycle_start && now <= cycle_start + ChronoDuration::hours(24)
}

fn calibration_days_by_key(
    cycle_start: DateTime<Utc>,
    today: DateTime<Utc>,
) -> (HashMap<String, CalibrationDay>, Vec<String>) {
    let today = beijing_day(today);
    let mut start_day = beijing_day(cycle_start);
    if start_day > today {
        start_day = today;
    }
    let mut by_key = HashMap::new();
    let mut keys = Vec::new();
    let mut cur = start_day;
    while cur <= today {
        let k = day_key(cur);
        by_key.insert(
            k.clone(),
            CalibrationDay {
                day: k.clone(),
                raw: Usage::default(),
                adjustment: SignedUsage::default(),
                effective: Usage::default(),
            },
        );
        keys.push(k);
        cur = add_beijing_days(cur, 1);
    }
    (by_key, keys)
}

fn apply_day_usage(
    days_by_key: &mut HashMap<String, CalibrationDay>,
    day_keys: &mut Vec<String>,
    day: DateTime<Utc>,
    usage: Usage,
) {
    let k = day_key(day);
    if let Some(d) = days_by_key.get_mut(&k) {
        d.raw = usage;
    } else {
        days_by_key.insert(
            k.clone(),
            CalibrationDay {
                day: k.clone(),
                raw: usage,
                adjustment: SignedUsage::default(),
                effective: Usage::default(),
            },
        );
        day_keys.push(k);
    }
}

fn allocate_calibration<F>(
    days: &[CalibrationDay],
    delta: i64,
    effective: F,
) -> Result<HashMap<String, i64>, String>
where
    F: Fn(&CalibrationDay) -> i64,
{
    let mut allocated = HashMap::new();
    if delta == 0 || days.is_empty() {
        return Ok(allocated);
    }
    if delta > 0 {
        allocated.insert(days.last().unwrap().day.clone(), delta);
        return Ok(allocated);
    }
    let mut remaining = -delta;
    for d in days.iter().rev() {
        if remaining <= 0 {
            break;
        }
        let avail = effective(d);
        if avail <= 0 {
            continue;
        }
        let take = avail.min(remaining);
        allocated.insert(d.day.clone(), -take);
        remaining -= take;
    }
    if remaining != 0 {
        return Err("traffic calibration would make historical usage negative".to_string());
    }
    Ok(allocated)
}

pub fn apply_adjustment(raw: Usage, adj: SignedUsage) -> Usage {
    Usage {
        up: add_signed_non_negative(raw.up, adj.up),
        down: add_signed_non_negative(raw.down, adj.down),
    }
}

pub fn shift_cumulative_counter(value: i64, newest_raw: i64, newest_effective: i64) -> i64 {
    add_signed_non_negative(value, newest_effective.saturating_sub(newest_raw))
}

pub fn apply_hourly_adjustment(
    hours: &[HourlyUsage],
    adjustment: SignedUsage,
    now: DateTime<Utc>,
) -> Vec<HourlyUsage> {
    let mut result = hours.to_vec();
    let bj = now.with_timezone(&timeutil::beijing_offset());
    let cur_hour = timeutil::beijing_offset()
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(bj.year(), bj.month(), bj.day())
                .unwrap()
                .and_hms_opt(bj.hour(), 0, 0)
                .unwrap(),
        )
        .single()
        .unwrap()
        .with_timezone(&Utc);
    if result.is_empty() {
        result.push(HourlyUsage {
            hour: cur_hour,
            usage: Usage::default(),
        });
    }
    apply_hourly_dir(&mut result, adjustment.up, true);
    apply_hourly_dir(&mut result, adjustment.down, false);
    result
}

fn apply_hourly_dir(hours: &mut [HourlyUsage], delta: i64, is_up: bool) {
    if hours.is_empty() {
        return;
    }
    if delta >= 0 {
        let last = hours.last_mut().unwrap();
        if is_up {
            last.usage.up = last.usage.up.saturating_add(delta);
        } else {
            last.usage.down = last.usage.down.saturating_add(delta);
        }
        return;
    }
    let mut remaining = -delta;
    for h in hours.iter_mut().rev() {
        if remaining <= 0 {
            break;
        }
        let field = if is_up { &mut h.usage.up } else { &mut h.usage.down };
        let take = (*field).min(remaining);
        *field -= take;
        remaining -= take;
    }
}

pub fn add_usage(a: Usage, b: Usage) -> Usage {
    Usage {
        up: a.up.saturating_add(b.up),
        down: a.down.saturating_add(b.down),
    }
}

pub fn add_signed_usage(a: SignedUsage, b: SignedUsage) -> SignedUsage {
    SignedUsage {
        up: a.up.saturating_add(b.up),
        down: a.down.saturating_add(b.down),
    }
}

pub fn add_signed_non_negative(value: i64, delta: i64) -> i64 {
    if delta >= 0 {
        value.saturating_add(delta)
    } else if delta <= -value {
        0
    } else {
        value + delta
    }
}

pub fn sum_traffic_deltas(records: &[DeltaRecord], previous: Option<&DeltaRecord>) -> (i64, i64) {
    let has_prev = previous.is_some();
    let prev_up = previous.map(|p| p.net_total_up).unwrap_or(0);
    let prev_down = previous.map(|p| p.net_total_down).unwrap_or(0);
    let forced = correlated_counter_discontinuities(records, has_prev, prev_up, prev_down);
    let up: i64 = traffic_deltas_by_record(
        records,
        has_prev,
        prev_up,
        |r| r.net_total_up,
        |r| r.traffic_up,
        |r| r.traffic_up_set,
        &forced,
    )
    .into_iter()
    .sum();
    let down: i64 = traffic_deltas_by_record(
        records,
        has_prev,
        prev_down,
        |r| r.net_total_down,
        |r| r.traffic_down,
        |r| r.traffic_down_set,
        &forced,
    )
    .into_iter()
    .sum();
    (up, down)
}

pub fn usage_by_hour_from_records(
    records: &[DeltaRecord],
    previous: Option<&DeltaRecord>,
) -> (Usage, Vec<HourlyUsage>) {
    let has_prev = previous.is_some();
    let prev_up = previous.map(|p| p.net_total_up).unwrap_or(0);
    let prev_down = previous.map(|p| p.net_total_down).unwrap_or(0);
    let forced = correlated_counter_discontinuities(records, has_prev, prev_up, prev_down);
    let up_deltas = traffic_deltas_by_record(
        records,
        has_prev,
        prev_up,
        |r| r.net_total_up,
        |r| r.traffic_up,
        |r| r.traffic_up_set,
        &forced,
    );
    let down_deltas = traffic_deltas_by_record(
        records,
        has_prev,
        prev_down,
        |r| r.net_total_down,
        |r| r.traffic_down,
        |r| r.traffic_down_set,
        &forced,
    );

    let mut by_hour: BTreeMap<DateTime<Utc>, Usage> = BTreeMap::new();
    let mut total = Usage::default();
    for (idx, rec) in records.iter().enumerate() {
        let bj = rec.time.with_timezone(&timeutil::beijing_offset());
        let hour = timeutil::beijing_offset()
            .from_local_datetime(
                &NaiveDate::from_ymd_opt(bj.year(), bj.month(), bj.day())
                    .unwrap()
                    .and_hms_opt(bj.hour(), 0, 0)
                    .unwrap(),
            )
            .single()
            .unwrap()
            .with_timezone(&Utc);
        let entry = by_hour.entry(hour).or_default();
        entry.up += up_deltas[idx];
        entry.down += down_deltas[idx];
        total.up += up_deltas[idx];
        total.down += down_deltas[idx];
    }
    let hourly = by_hour
        .into_iter()
        .map(|(hour, usage)| HourlyUsage { hour, usage })
        .collect();
    (total, hourly)
}

pub fn usages_by_day_from_records(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    records: &[DeltaRecord],
    previous: Option<&DeltaRecord>,
) -> HashMap<String, Usage> {
    let mut result = HashMap::new();
    for k in list_day_keys(start, end) {
        result.insert(k, Usage::default());
    }
    let has_prev = previous.is_some();
    let prev_up = previous.map(|p| p.net_total_up).unwrap_or(0);
    let prev_down = previous.map(|p| p.net_total_down).unwrap_or(0);
    let forced = correlated_counter_discontinuities(records, has_prev, prev_up, prev_down);
    let up_deltas = traffic_deltas_by_record(
        records,
        has_prev,
        prev_up,
        |r| r.net_total_up,
        |r| r.traffic_up,
        |r| r.traffic_up_set,
        &forced,
    );
    let down_deltas = traffic_deltas_by_record(
        records,
        has_prev,
        prev_down,
        |r| r.net_total_down,
        |r| r.traffic_down,
        |r| r.traffic_down_set,
        &forced,
    );
    for (idx, rec) in records.iter().enumerate() {
        let k = day_key(rec.time);
        if let Some(u) = result.get_mut(&k) {
            u.up += up_deltas[idx];
            u.down += down_deltas[idx];
        }
    }
    result
}

fn traffic_deltas_by_record<FT, FD, FS>(
    records: &[DeltaRecord],
    mut has_baseline: bool,
    mut baseline: i64,
    total_val: FT,
    stored_delta: FD,
    stored_delta_set: FS,
    forced_discontinuities: &HashSet<usize>,
) -> Vec<i64>
where
    FT: Fn(&DeltaRecord) -> i64,
    FD: Fn(&DeltaRecord) -> i64,
    FS: Fn(&DeltaRecord) -> bool,
{
    let mut deltas = vec![0i64; records.len()];
    let mut i = 0;
    while i < records.len() {
        let current = total_val(&records[i]);
        if has_baseline && current < baseline {
            if forced_discontinuities.contains(&i) {
                baseline = current;
                i += 1;
                continue;
            }
            if let Some(rec_idx) =
                find_counter_recovery(records, i + 1, baseline, records[i].time, &total_val)
            {
                let recovered = total_val(&records[rec_idx]);
                deltas[rec_idx] += recovered - baseline;
                baseline = recovered;
                i = rec_idx + 1;
                continue;
            }
            baseline = current;
            i += 1;
            continue;
        }
        let mut delta = stored_delta(&records[i]);
        if has_baseline {
            delta = traffic_delta_or_fallback(delta, stored_delta_set(&records[i]), current, baseline);
            if current >= baseline {
                let direct = current - baseline;
                if delta > traffic_delta_upper_bound(direct) {
                    delta = direct;
                }
            }
        }
        deltas[i] += delta;
        baseline = current;
        has_baseline = true;
        i += 1;
    }
    deltas
}

fn correlated_counter_discontinuities(
    records: &[DeltaRecord],
    mut has_baseline: bool,
    mut prev_up: i64,
    mut prev_down: i64,
) -> HashSet<usize> {
    let mut forced = HashSet::new();
    for (i, rec) in records.iter().enumerate() {
        if has_baseline && rec.net_total_up < prev_up && rec.net_total_down < prev_down {
            let up_rec =
                find_counter_recovery(records, i + 1, prev_up, rec.time, |r| r.net_total_up);
            let dn_rec =
                find_counter_recovery(records, i + 1, prev_down, rec.time, |r| r.net_total_down);
            if up_rec.is_none() || dn_rec.is_none() || up_rec != dn_rec {
                forced.insert(i);
            }
        }
        prev_up = rec.net_total_up;
        prev_down = rec.net_total_down;
        has_baseline = true;
    }
    forced
}

fn find_counter_recovery<F>(
    records: &[DeltaRecord],
    start: usize,
    baseline: i64,
    drop_time: DateTime<Utc>,
    total_val: F,
) -> Option<usize>
where
    F: Fn(&DeltaRecord) -> i64,
{
    for (offset, rec) in records[start..].iter().enumerate() {
        if rec.time.signed_duration_since(drop_time).num_seconds()
            > TRAFFIC_COUNTER_RECOVERY_WINDOW_SECS
        {
            break;
        }
        if total_val(rec) >= baseline {
            return Some(start + offset);
        }
    }
    None
}

fn traffic_delta_upper_bound(direct_delta: i64) -> i64 {
    if direct_delta > (i64::MAX - TRAFFIC_DELTA_ANOMALY_ALLOWANCE) / TRAFFIC_DELTA_ANOMALY_MULTIPLIER
    {
        return i64::MAX;
    }
    direct_delta * TRAFFIC_DELTA_ANOMALY_MULTIPLIER + TRAFFIC_DELTA_ANOMALY_ALLOWANCE
}

pub fn traffic_delta_or_fallback(
    stored_delta: i64,
    stored_delta_set: bool,
    current_total: i64,
    previous_total: i64,
) -> i64 {
    if stored_delta_set {
        stored_delta.max(0)
    } else {
        traffic_counter_delta(current_total, previous_total)
    }
}
