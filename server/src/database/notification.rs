use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::database::alert_silence::{
    parse_db_dt, KIND_LATENCY, KIND_LOAD, KIND_OFFLINE, KIND_RETURN_ROUTE,
};
use crate::database::dbcore::DbCore;
use crate::database::metricstore::{
    latency_comparison_band, round_latency_ms, MetricStoreService, METRIC_CONNECTIONS,
    METRIC_CONNECTIONS_UDP, METRIC_CPU, METRIC_DISK, METRIC_LOAD, METRIC_NET_IN, METRIC_NET_OUT,
    METRIC_NET_TOTAL_DOWN, METRIC_NET_TOTAL_UP, METRIC_PROCESS, METRIC_RAM, METRIC_SWAP,
    METRIC_TRAFFIC_DOWN, METRIC_TRAFFIC_UP,
};
use crate::database::models::Client;
use crate::database::notification_defaults::{
    ADAPTIVE_BASELINE_FROZEN, ADAPTIVE_BASELINE_READY, ADAPTIVE_BASELINE_RECOVERY_HOLD,
    ADAPTIVE_BASELINE_WARMING, LATENCY_ALERT_HIGH, LATENCY_ALERT_LOW, LATENCY_ALERT_NORMAL,
};
use crate::database::ping_tasks::{adaptive_baseline_fingerprint, PingTask};
use crate::database::trafficledger::METRIC_SAFETY_RETENTION_DAYS;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineNotification {
    pub client: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_info: Option<Client>,
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_grace")]
    pub grace_period: i32,
    pub last_notified: Option<DateTime<Utc>>,
}

fn default_grace() -> i32 {
    180
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadNotification {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub clients: Vec<String>,
    #[serde(default)]
    pub default_on: bool,
    #[serde(default = "default_cpu")]
    pub metric: String,
    #[serde(default = "default_threshold")]
    pub threshold: f32,
    #[serde(default = "default_ratio")]
    pub ratio: f32,
    #[serde(default = "default_load_interval")]
    pub interval: i32,
    pub last_notified: Option<DateTime<Utc>>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn default_cpu() -> String {
    "cpu".to_string()
}
fn default_threshold() -> f32 {
    80.0
}
fn default_ratio() -> f32 {
    0.8
}
fn default_load_interval() -> i32 {
    15
}

pub fn load_notification_rule_fingerprint(rule: &LoadNotification) -> String {
    let payload = format!(
        "{}:{:08x}:{:08x}:{}",
        rule.metric.trim().to_ascii_lowercase(),
        rule.threshold.to_bits(),
        rule.ratio.to_bits(),
        rule.interval
    );
    hex::encode(Sha256::digest(payload.as_bytes()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadNotificationState {
    pub notification_id: u64,
    pub client: String,
    pub rule_fingerprint: String,
    pub alert_active: bool,
    pub active_since: Option<DateTime<Utc>>,
    pub last_evaluated_at: DateTime<Utc>,
    pub latest_value: f64,
    pub matched_samples: i32,
    pub total_samples: i32,
    pub last_notified: Option<DateTime<Utc>>,
    pub recovery_pending: bool,
    pub silenced_until: Option<DateTime<Utc>>,
    pub silenced_forever: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficReportNotification {
    pub client: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_info: Option<Client>,
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub daily: bool,
    #[serde(default)]
    pub weekly: bool,
    #[serde(default)]
    pub monthly: bool,
    #[serde(default = "default_true")]
    pub include_traffic: bool,
    #[serde(default)]
    pub include_billing: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingLossNotification {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    #[serde(default)]
    pub client: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_info: Option<Client>,
    #[serde(default)]
    pub task_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<PingTask>,
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub loss_enabled: bool,
    #[serde(default = "default_loss_win")]
    pub window_seconds: i32,
    #[serde(default = "default_loss_th")]
    pub loss_threshold: f64,
    #[serde(default = "default_one")]
    pub minimum_samples: i32,
    #[serde(default = "default_loss_cd")]
    pub cooldown_seconds: i32,
    pub last_notified: Option<DateTime<Utc>>,
    #[serde(default)]
    pub alert_active: bool,
    #[serde(default)]
    pub loss_incident_notified: bool,

    #[serde(default)]
    pub latency_enabled: bool,
    #[serde(default)]
    pub adaptive_baseline_enabled: bool,
    #[serde(default = "default_lat_win")]
    pub latency_window_seconds: i32,
    #[serde(default = "default_lat_min")]
    pub latency_minimum_samples: i32,
    #[serde(default = "default_lat_cd")]
    pub latency_cooldown_seconds: i32,
    #[serde(default)]
    pub fixed_baseline_ms: f64,
    #[serde(default)]
    pub low_latency_threshold_ms: f64,
    #[serde(default)]
    pub high_latency_threshold_ms: f64,
    #[serde(default = "default_dev")]
    pub adaptive_lower_deviation_percent: f64,
    #[serde(default = "default_dev")]
    pub adaptive_upper_deviation_percent: f64,
    #[serde(default = "default_base_win")]
    pub baseline_window_seconds: i32,
    #[serde(default = "default_base_min")]
    pub baseline_minimum_samples: i32,
    #[serde(default = "default_lat_state")]
    pub latency_alert_state: String,
    #[serde(default)]
    pub latency_incident_notified: bool,
    pub latency_active_since: Option<DateTime<Utc>>,
    pub latency_last_notified: Option<DateTime<Utc>>,
    pub latency_last_evaluated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub latency_latest_average_ms: f64,
    #[serde(default)]
    pub latency_successful_samples: i32,
    pub adaptive_baseline_ms: Option<f64>,
    #[serde(default = "default_base_status")]
    pub adaptive_baseline_status: String,
    #[serde(default)]
    pub adaptive_baseline_sample_count: i32,
    pub adaptive_baseline_updated_at: Option<DateTime<Utc>>,
    pub adaptive_baseline_resume_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub adaptive_baseline_fingerprint: String,
    pub adaptive_baseline_started_at: Option<DateTime<Utc>>,
}

fn default_loss_win() -> i32 {
    60
}
fn default_loss_th() -> f64 {
    5.0
}
fn default_one() -> i32 {
    1
}
fn default_loss_cd() -> i32 {
    300
}
fn default_lat_win() -> i32 {
    300
}
fn default_lat_min() -> i32 {
    3
}
fn default_lat_cd() -> i32 {
    1800
}
fn default_dev() -> f64 {
    20.0
}
fn default_base_win() -> i32 {
    86400
}
fn default_base_min() -> i32 {
    30
}
fn default_lat_state() -> String {
    LATENCY_ALERT_NORMAL.to_string()
}
fn default_base_status() -> String {
    ADAPTIVE_BASELINE_WARMING.to_string()
}

impl PingLossNotification {
    pub fn normalized_latency_alert_state(&self) -> &'static str {
        match self.latency_alert_state.trim().to_ascii_lowercase().as_str() {
            LATENCY_ALERT_HIGH => LATENCY_ALERT_HIGH,
            LATENCY_ALERT_LOW => LATENCY_ALERT_LOW,
            _ => LATENCY_ALERT_NORMAL,
        }
    }

    pub fn has_adaptive_baseline(&self) -> bool {
        self.adaptive_baseline_ms.map_or(false, |v| v > 0.0)
    }

    pub fn normalized_adaptive_baseline_status(&self) -> &'static str {
        if !self.has_adaptive_baseline() {
            return ADAPTIVE_BASELINE_WARMING;
        }
        match self
            .adaptive_baseline_status
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            ADAPTIVE_BASELINE_READY => ADAPTIVE_BASELINE_READY,
            ADAPTIVE_BASELINE_FROZEN => ADAPTIVE_BASELINE_FROZEN,
            ADAPTIVE_BASELINE_RECOVERY_HOLD => ADAPTIVE_BASELINE_RECOVERY_HOLD,
            _ => ADAPTIVE_BASELINE_WARMING,
        }
    }

    pub fn latency_alerting(&self) -> bool {
        matches!(
            self.normalized_latency_alert_state(),
            LATENCY_ALERT_HIGH | LATENCY_ALERT_LOW
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrentLoadAlert {
    pub notification_id: u64,
    pub notification_name: String,
    pub client: String,
    pub client_name: String,
    pub metric: String,
    pub threshold: f32,
    pub ratio: f32,
    pub interval: i32,
    pub active_since: Option<DateTime<Utc>>,
    pub last_evaluated_at: DateTime<Utc>,
    pub latest_value: f64,
    pub matched_samples: i32,
    pub total_samples: i32,
    pub silenced: bool,
    pub silenced_until: Option<DateTime<Utc>>,
    pub silenced_forever: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertCenterItem {
    pub kind: String,
    pub id: String,
    pub target: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub task_id: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub task_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<DateTime<Utc>>,
    pub href: String,
    pub silenced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub silenced_until: Option<DateTime<Utc>>,
    pub silenced_forever: bool,
    pub current: bool,
}

#[derive(Debug, Clone)]
pub struct AlertSilenceRow {
    pub kind: String,
    pub target: String,
    pub label: String,
    pub silenced_until: Option<DateTime<Utc>>,
    pub silenced_forever: bool,
}

// ---- Silence Helpers ----

pub fn parse_silence_mode(
    mode: &str,
    now: DateTime<Utc>,
) -> Result<(Option<DateTime<Utc>>, bool), String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "off" => Ok((None, false)),
        "24h" => Ok((Some(now + ChronoDuration::hours(24)), false)),
        "3d" => Ok((Some(now + ChronoDuration::days(3)), false)),
        "7d" => Ok((Some(now + ChronoDuration::days(7)), false)),
        "forever" => Ok((None, true)),
        _ => Err("unsupported silence mode".to_string()),
    }
}

pub fn silence_active(
    until: Option<DateTime<Utc>>,
    forever: bool,
    now: DateTime<Utc>,
) -> bool {
    if forever {
        return true;
    }
    until.map_or(false, |t| t > now)
}

pub fn load_silence_target(notification_id: u64, client: &str) -> String {
    format!("{notification_id}:{}", client.trim())
}

pub fn parse_load_silence_target(target: &str) -> Result<(u64, String), String> {
    let Some((id_str, client)) = target.trim().split_once(':') else {
        return Err("invalid load target".to_string());
    };
    let client = client.trim();
    if client.is_empty() {
        return Err("invalid load target".to_string());
    }
    let id = id_str
        .parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| "invalid load target".to_string())?;
    Ok((id, client.to_string()))
}

pub fn set_generic_silence(
    db: &DbCore,
    kind: &str,
    target: &str,
    label: &str,
    mode: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let kind = kind.trim();
    let target = target.trim();
    if kind.is_empty() || target.is_empty() {
        return Err("kind and target are required".to_string());
    }
    if !matches!(kind, KIND_OFFLINE | KIND_LATENCY | KIND_RETURN_ROUTE) {
        return Err("unsupported alert kind".to_string());
    }
    let (until, forever) = parse_silence_mode(mode, now)?;
    if mode.trim().eq_ignore_ascii_case("off") {
        db.with_conn(|conn| {
            conn.execute(
                "DELETE FROM alert_silences WHERE kind = ?1 AND target = ?2",
                params![kind, target],
            )?;
            Ok(())
        })?;
        return Ok(());
    }
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO alert_silences (kind, target, label, silenced_until, silenced_forever, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(kind, target) DO UPDATE SET
                label = excluded.label,
                silenced_until = excluded.silenced_until,
                silenced_forever = excluded.silenced_forever,
                updated_at = excluded.updated_at",
            params![
                kind,
                target,
                label.trim(),
                until.map(|t| t.to_rfc3339()),
                i32::from(forever),
                now.to_rfc3339(),
            ],
        )?;
        Ok(())
    })
}

fn list_active_generic_silences(
    db: &DbCore,
    now: DateTime<Utc>,
) -> Result<Vec<AlertSilenceRow>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT kind, target, label, silenced_until, silenced_forever FROM alert_silences",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AlertSilenceRow {
                kind: r.get(0)?,
                target: r.get(1)?,
                label: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                silenced_until: r.get::<_, Option<String>>(3)?.and_then(|s| parse_db_dt(&s)),
                silenced_forever: r.get::<_, i64>(4).unwrap_or(0) != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let row = r?;
            if silence_active(row.silenced_until, row.silenced_forever, now) {
                out.push(row);
            }
        }
        Ok(out)
    })
}

// ---- Load Notification DAO ----

pub fn get_all_load_notifications(db: &DbCore) -> Result<Vec<LoadNotification>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, name, clients, all_clients, metric, threshold, ratio, interval, last_notified
             FROM load_notifications ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_load_notification)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn add_load_notification(
    db: &DbCore,
    clients: Vec<String>,
    default_on: bool,
    name: &str,
    metric: &str,
    threshold: f32,
    ratio: f32,
    interval: i32,
) -> Result<u64, String> {
    let clients_json = serde_json::to_string(&clients).unwrap_or_else(|_| "[]".into());
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO load_notifications (name, clients, all_clients, metric, threshold, ratio, interval)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                name,
                clients_json,
                i32::from(default_on),
                metric,
                threshold as f64,
                ratio as f64,
                interval,
            ],
        )?;
        Ok(conn.last_insert_rowid().max(0) as u64)
    })
}

pub fn delete_load_notifications(db: &DbCore, ids: &[u64]) -> Result<(), String> {
    if ids.is_empty() {
        return Err("id is required".to_string());
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let mut deleted = 0usize;
        for &id in ids {
            tx.execute(
                "DELETE FROM load_notification_states WHERE notification_id = ?1",
                params![id as i64],
            )?;
            deleted += tx.execute(
                "DELETE FROM load_notifications WHERE id = ?1",
                params![id as i64],
            )?;
        }
        if deleted == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        tx.commit()?;
        Ok(())
    })
}

pub fn edit_load_notifications(
    db: &DbCore,
    notifications: &[LoadNotification],
) -> Result<(), String> {
    if notifications.is_empty() {
        return Err("at least one load notification is required".to_string());
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for n in notifications {
            if n.id == 0 {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "load notification ID is required".into(),
                ));
            }
            if !n.default_on && n.clients.is_empty() {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "clients is required when default_on is false".into(),
                ));
            }
            let existing = tx.query_row(
                "SELECT id, name, clients, all_clients, metric, threshold, ratio, interval, last_notified
                 FROM load_notifications WHERE id = ?1",
                params![n.id as i64],
                row_to_load_notification,
            )?;
            let semantics_changed =
                load_notification_rule_fingerprint(&existing) != load_notification_rule_fingerprint(n);
            let clients_json = serde_json::to_string(&n.clients).unwrap_or_else(|_| "[]".into());
            if semantics_changed {
                tx.execute(
                    "UPDATE load_notifications
                     SET name = ?1, clients = ?2, all_clients = ?3, metric = ?4,
                         threshold = ?5, ratio = ?6, interval = ?7, last_notified = NULL
                     WHERE id = ?8",
                    params![
                        n.name,
                        clients_json,
                        i32::from(n.default_on),
                        n.metric,
                        n.threshold as f64,
                        n.ratio as f64,
                        n.interval,
                        n.id as i64,
                    ],
                )?;
                tx.execute(
                    "DELETE FROM load_notification_states WHERE notification_id = ?1",
                    params![n.id as i64],
                )?;
            } else {
                tx.execute(
                    "UPDATE load_notifications
                     SET name = ?1, clients = ?2, all_clients = ?3, metric = ?4,
                         threshold = ?5, ratio = ?6, interval = ?7
                     WHERE id = ?8",
                    params![
                        n.name,
                        clients_json,
                        i32::from(n.default_on),
                        n.metric,
                        n.threshold as f64,
                        n.ratio as f64,
                        n.interval,
                        n.id as i64,
                    ],
                )?;
                let keep: HashSet<&str> = n.clients.iter().map(String::as_str).collect();
                let mut stmt = tx.prepare(
                    "SELECT client FROM load_notification_states WHERE notification_id = ?1",
                )?;
                let existing_clients: Vec<String> = stmt
                    .query_map(params![n.id as i64], |r| r.get::<_, String>(0))?
                    .filter_map(Result::ok)
                    .collect();
                drop(stmt);
                for c in existing_clients {
                    if !keep.contains(c.as_str()) {
                        tx.execute(
                            "DELETE FROM load_notification_states WHERE notification_id = ?1 AND client = ?2",
                            params![n.id as i64, c],
                        )?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    })
}

pub fn add_load_default_on_client_uuid(db: &DbCore, uuid: &str) -> Result<bool, String> {
    if uuid.is_empty() {
        return Ok(false);
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let mut stmt =
            tx.prepare("SELECT id, clients FROM load_notifications WHERE all_clients != 0")?;
        let rows: Vec<(u64, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as u64,
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                ))
            })?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        let mut changed = false;
        for (id, raw) in rows {
            let mut clients: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
            if clients.iter().any(|c| c == uuid) {
                continue;
            }
            clients.push(uuid.to_string());
            let json_str = serde_json::to_string(&clients).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "UPDATE load_notifications SET clients = ?1 WHERE id = ?2",
                params![json_str, id as i64],
            )?;
            changed = true;
        }
        tx.commit()?;
        Ok(changed)
    })
}

pub fn load_alert_state_current(
    state: &LoadNotificationState,
    rule: &LoadNotification,
    now: DateTime<Utc>,
) -> bool {
    if !state.alert_active || rule.id == 0 || rule.interval <= 0 {
        return false;
    }
    if state.rule_fingerprint != load_notification_rule_fingerprint(rule) {
        return false;
    }
    let fresh_mins = (rule.interval as i64 * 2).max(2);
    state.last_evaluated_at + ChronoDuration::minutes(fresh_mins) > now
}

pub fn list_current_load_alerts(
    db: &DbCore,
    now: DateTime<Utc>,
) -> Result<Vec<CurrentLoadAlert>, String> {
    let rules: HashMap<u64, LoadNotification> = get_all_load_notifications(db)?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let client_names = load_client_names_map(db);
    let states = db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT notification_id, client, rule_fingerprint, alert_active, active_since,
                    last_evaluated_at, latest_value, matched_samples, total_samples, last_notified,
                    recovery_pending, silenced_until, silenced_forever, created_at, updated_at
             FROM load_notification_states
             WHERE alert_active != 0
             ORDER BY active_since DESC, notification_id ASC, client ASC",
        )?;
        let rows = stmt.query_map([], row_to_load_state)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })?;

    let mut out = Vec::new();
    for st in states {
        let Some(rule) = rules.get(&st.notification_id) else {
            continue;
        };
        if !load_alert_state_current(&st, rule, now) {
            continue;
        }
        let silenced = silence_active(st.silenced_until, st.silenced_forever, now);
        let silenced_until = if silenced && !st.silenced_forever {
            st.silenced_until
        } else {
            None
        };
        out.push(CurrentLoadAlert {
            notification_id: st.notification_id,
            notification_name: rule.name.clone(),
            client: st.client.clone(),
            client_name: client_names.get(&st.client).cloned().unwrap_or_default(),
            metric: rule.metric.clone(),
            threshold: rule.threshold,
            ratio: rule.ratio,
            interval: rule.interval,
            active_since: st.active_since,
            last_evaluated_at: st.last_evaluated_at,
            latest_value: st.latest_value,
            matched_samples: st.matched_samples,
            total_samples: st.total_samples,
            silenced,
            silenced_until,
            silenced_forever: st.silenced_forever,
        });
    }
    Ok(out)
}

pub fn set_load_alert_silence(
    db: &DbCore,
    notification_id: u64,
    client: &str,
    mode: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let client = client.trim();
    if notification_id == 0 || client.is_empty() {
        return Err("notification_id and client are required".to_string());
    }
    let (until, forever) = parse_silence_mode(mode, now)?;
    let rule = db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT id, name, clients, all_clients, metric, threshold, ratio, interval, last_notified
                 FROM load_notifications WHERE id = ?1",
                params![notification_id as i64],
                row_to_load_notification,
            )
            .optional()
        })?
        .ok_or_else(|| "record not found".to_string())?;
    let state = db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT notification_id, client, rule_fingerprint, alert_active, active_since,
                        last_evaluated_at, latest_value, matched_samples, total_samples, last_notified,
                        recovery_pending, silenced_until, silenced_forever, created_at, updated_at
                 FROM load_notification_states
                 WHERE notification_id = ?1 AND client = ?2",
                params![notification_id as i64, client],
                row_to_load_state,
            )
            .optional()
        })?
        .ok_or_else(|| "record not found".to_string())?;
    if !load_alert_state_current(&state, &rule, now) {
        return Err("record not found".to_string());
    }
    let updated = db.with_conn(|conn| {
        conn.execute(
            "UPDATE load_notification_states
             SET silenced_until = ?1, silenced_forever = ?2
             WHERE notification_id = ?3 AND client = ?4 AND alert_active != 0",
            params![
                until.map(|t| t.to_rfc3339()),
                i32::from(forever),
                notification_id as i64,
                client,
            ],
        )
    })?;
    if updated == 0 {
        return Err("record not found".to_string());
    }
    Ok(())
}

pub fn clear_load_alert_silence(
    db: &DbCore,
    notification_id: u64,
    client: &str,
) -> Result<(), String> {
    let client = client.trim();
    if notification_id == 0 || client.is_empty() {
        return Err("notification_id and client are required".to_string());
    }
    let updated = db.with_conn(|conn| {
        conn.execute(
            "UPDATE load_notification_states
             SET silenced_until = NULL, silenced_forever = 0
             WHERE notification_id = ?1 AND client = ?2",
            params![notification_id as i64, client],
        )
    })?;
    if updated == 0 {
        return Err("record not found".to_string());
    }
    Ok(())
}

// ---- Alert Center ----

pub fn list_alert_center(
    db: &DbCore,
    now: DateTime<Utc>,
    online: &HashSet<String>,
) -> Result<Vec<AlertCenterItem>, String> {
    let mut items: Vec<AlertCenterItem> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for alert in list_current_load_alerts(db, now)? {
        let target = load_silence_target(alert.notification_id, &alert.client);
        let summary = alert.metric.trim().to_ascii_uppercase();
        let item = AlertCenterItem {
            kind: KIND_LOAD.to_string(),
            id: format!("load:{target}"),
            target: target.clone(),
            title: alert.notification_name.trim().to_string(),
            summary,
            node_uuid: alert.client,
            node_name: alert.client_name,
            task_id: 0,
            task_name: String::new(),
            occurred_at: alert.active_since,
            href: "/admin/notification/load".to_string(),
            silenced: alert.silenced,
            silenced_until: alert.silenced_until,
            silenced_forever: alert.silenced_forever,
            current: true,
        };
        seen.insert((item.kind.clone(), item.target.clone()));
        items.push(item);
    }

    let client_names = load_client_names_map(db);
    for row in list_offline_notifications(db)? {
        if !row.enable || online.contains(&row.client) {
            continue;
        }
        let name = client_names
            .get(&row.client)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| row.client.clone());
        let item = AlertCenterItem {
            kind: KIND_OFFLINE.to_string(),
            id: format!("offline:{}", row.client),
            target: row.client.clone(),
            title: name.clone(),
            summary: String::new(),
            node_uuid: row.client.clone(),
            node_name: name,
            task_id: 0,
            task_name: String::new(),
            occurred_at: row.last_notified,
            href: format!("/admin/servers/{}", row.client),
            silenced: false,
            silenced_until: None,
            silenced_forever: false,
            current: true,
        };
        seen.insert((item.kind.clone(), item.target.clone()));
        items.push(item);
    }

    for row in list_ping_loss_notifications(db)? {
        if !row.enable {
            continue;
        }
        let target = row.id.to_string();
        let node_name = client_names
            .get(&row.client)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| row.client.clone());
        let task_name = row
            .task
            .as_ref()
            .map(|t| t.name.trim().to_string())
            .unwrap_or_default();
        let href = format!(
            "/admin/notification/ping-loss?node={}&task={}",
            row.client, row.task_id
        );
        if row.loss_enabled && row.alert_active {
            let item = AlertCenterItem {
                kind: KIND_LATENCY.to_string(),
                id: format!("latency:loss:{target}"),
                target: target.clone(),
                title: "丢包异常".to_string(),
                summary: task_name.clone(),
                node_uuid: row.client.clone(),
                node_name: node_name.clone(),
                task_id: row.task_id,
                task_name: task_name.clone(),
                occurred_at: row.last_notified,
                href: href.clone(),
                silenced: false,
                silenced_until: None,
                silenced_forever: false,
                current: true,
            };
            seen.insert((item.kind.clone(), item.target.clone()));
            items.push(item);
        }
        if row.latency_alerting() {
            let title = if row.normalized_latency_alert_state() == LATENCY_ALERT_LOW {
                "延迟过低"
            } else {
                "延迟过高"
            };
            let item = AlertCenterItem {
                kind: KIND_LATENCY.to_string(),
                id: format!("latency:delay:{target}"),
                target: target.clone(),
                title: title.to_string(),
                summary: task_name.clone(),
                node_uuid: row.client.clone(),
                node_name,
                task_id: row.task_id,
                task_name,
                occurred_at: row.latency_last_notified,
                href,
                silenced: false,
                silenced_until: None,
                silenced_forever: false,
                current: true,
            };
            seen.insert((item.kind.clone(), item.target.clone()));
            items.push(item);
        }
    }

    let switched_rr: Vec<(u64, String, String)> = db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.name, t.client FROM return_route_tasks t
             JOIN return_route_statuses s ON s.task_id = t.id
             WHERE t.enabled != 0 AND s.state = 'switched'
             ORDER BY t.id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?.max(0) as u64,
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, String>(2).unwrap_or_default(),
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })?;
    for (tid, name, client) in switched_rr {
        let target = tid.to_string();
        let display_name = if name.trim().is_empty() {
            target.clone()
        } else {
            name.trim().to_string()
        };
        let node_name = client_names
            .get(&client)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let item = AlertCenterItem {
            kind: KIND_RETURN_ROUTE.to_string(),
            id: format!("return_route:{target}"),
            target: target.clone(),
            title: display_name.clone(),
            summary: String::new(),
            node_uuid: client,
            node_name,
            task_id: tid,
            task_name: display_name,
            occurred_at: None,
            href: format!("/admin/return-route?task={target}"),
            silenced: false,
            silenced_until: None,
            silenced_forever: false,
            current: true,
        };
        seen.insert((item.kind.clone(), item.target.clone()));
        items.push(item);
    }

    let silences = list_active_generic_silences(db, now)?;
    let silence_map: HashMap<(String, String), AlertSilenceRow> = silences
        .iter()
        .map(|s| ((s.kind.clone(), s.target.clone()), s.clone()))
        .collect();

    for item in &mut items {
        if item.kind == KIND_LOAD {
            continue;
        }
        if let Some(s) = silence_map.get(&(item.kind.clone(), item.target.clone())) {
            if silence_active(s.silenced_until, s.silenced_forever, now) {
                item.silenced = true;
                item.silenced_forever = s.silenced_forever;
                if !s.silenced_forever {
                    item.silenced_until = s.silenced_until;
                }
            }
        }
    }

    // Leftover load silences
    let rules_map: HashMap<u64, LoadNotification> = get_all_load_notifications(db)?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let silenced_load_states = db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT notification_id, client, rule_fingerprint, alert_active, active_since,
                    last_evaluated_at, latest_value, matched_samples, total_samples, last_notified,
                    recovery_pending, silenced_until, silenced_forever, created_at, updated_at
             FROM load_notification_states
             WHERE silenced_forever != 0 OR silenced_until > ?1",
        )?;
        let rows = stmt.query_map(params![now.to_rfc3339()], row_to_load_state)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })?;
    for st in silenced_load_states {
        if !silence_active(st.silenced_until, st.silenced_forever, now) {
            continue;
        }
        let target = load_silence_target(st.notification_id, &st.client);
        if !seen.insert((KIND_LOAD.to_string(), target.clone())) {
            continue;
        }
        let rule = rules_map.get(&st.notification_id);
        let until = if st.silenced_forever {
            None
        } else {
            st.silenced_until.filter(|&t| t > now)
        };
        items.push(AlertCenterItem {
            kind: KIND_LOAD.to_string(),
            id: format!("load-silence:{target}"),
            target,
            title: rule.map(|r| r.name.trim().to_string()).unwrap_or_default(),
            summary: rule
                .map(|r| r.metric.trim().to_ascii_uppercase())
                .unwrap_or_default(),
            node_uuid: st.client.clone(),
            node_name: client_names.get(&st.client).cloned().unwrap_or_default(),
            task_id: 0,
            task_name: String::new(),
            occurred_at: None,
            href: "/admin/notification/load".to_string(),
            silenced: true,
            silenced_until: until,
            silenced_forever: st.silenced_forever,
            current: false,
        });
    }

    // Leftover generic silences
    for row in silences {
        if seen.contains(&(row.kind.clone(), row.target.clone())) {
            continue;
        }
        let label = if row.label.trim().is_empty() {
            row.target.clone()
        } else {
            row.label.trim().to_string()
        };
        let href = match row.kind.as_str() {
            KIND_OFFLINE => format!("/admin/servers/{}", row.target),
            KIND_LATENCY => "/admin/notification/ping-loss?state=active".to_string(),
            KIND_RETURN_ROUTE => format!("/admin/return-route?task={}", row.target),
            _ => "/admin/notification/center".to_string(),
        };
        items.push(AlertCenterItem {
            kind: row.kind.clone(),
            id: format!("{}-silence:{}", row.kind, row.target),
            target: row.target,
            title: label,
            summary: String::new(),
            node_uuid: String::new(),
            node_name: String::new(),
            task_id: 0,
            task_name: String::new(),
            occurred_at: None,
            href,
            silenced: true,
            silenced_until: if row.silenced_forever {
                None
            } else {
                row.silenced_until
            },
            silenced_forever: row.silenced_forever,
            current: false,
        });
    }

    Ok(items)
}

pub fn set_alert_center_silence(
    db: &DbCore,
    kind: &str,
    target: &str,
    label: &str,
    mode: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let kind = kind.trim();
    let target = target.trim();
    let mode_norm = mode.trim().to_ascii_lowercase();
    match kind {
        KIND_LOAD => {
            let (nid, client) = parse_load_silence_target(target)?;
            if mode_norm == "off" {
                clear_load_alert_silence(db, nid, &client)
            } else {
                set_load_alert_silence(db, nid, &client, &mode_norm, now)
            }
        }
        KIND_OFFLINE | KIND_LATENCY | KIND_RETURN_ROUTE => {
            set_generic_silence(db, kind, target, label, &mode_norm, now)
        }
        _ => Err("unsupported alert kind".to_string()),
    }
}

// ---- Offline Notification DAO ----

pub fn list_offline_notifications(db: &DbCore) -> Result<Vec<OfflineNotification>, String> {
    let clients_map = crate::database::clients::load_sanitized_clients_map(db);
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT client, enable, grace_period, last_notified FROM offline_notifications",
        )?;
        let rows = stmt.query_map([], |r| {
            let client: String = r.get(0)?;
            Ok(OfflineNotification {
                client_info: clients_map.get(&client).cloned(),
                client,
                enable: r.get::<_, i64>(1).unwrap_or(0) != 0,
                grace_period: r.get::<_, i32>(2).unwrap_or(180),
                last_notified: r.get::<_, Option<String>>(3)?.and_then(|s| parse_db_dt(&s)),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn edit_offline_notifications(
    db: &DbCore,
    items: &[OfflineNotification],
) -> Result<(), String> {
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for n in items {
            if n.client.trim().is_empty() {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "client UUID cannot be empty".into(),
                ));
            }
            if n.grace_period <= 0 {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "grace period must be a positive integer".into(),
                ));
            }
            tx.execute(
                "INSERT INTO offline_notifications (client, enable, grace_period)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(client) DO UPDATE SET
                    enable = excluded.enable,
                    grace_period = excluded.grace_period",
                params![n.client, i32::from(n.enable), n.grace_period],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
}

pub fn set_offline_notifications_enabled(
    db: &DbCore,
    uuids: &[String],
    enable: bool,
) -> Result<(), String> {
    if uuids.is_empty() {
        return Err("at least one client UUID is required".to_string());
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for u in uuids {
            if u.trim().is_empty() {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "client UUID cannot be empty".into(),
                ));
            }
            tx.execute(
                "INSERT INTO offline_notifications (client, enable, grace_period)
                 VALUES (?1, ?2, 180)
                 ON CONFLICT(client) DO UPDATE SET enable = excluded.enable",
                params![u, i32::from(enable)],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
}

// ---- Traffic Report Notification DAO ----

pub fn validate_traffic_report_notification(n: &TrafficReportNotification) -> Result<(), String> {
    if n.client.is_empty() {
        return Err("client UUID cannot be empty".to_string());
    }
    if n.enable && !n.daily && !n.weekly && !n.monthly {
        return Err(
            "at least one cadence must be selected when enabling traffic reports".to_string(),
        );
    }
    if n.enable && !n.include_traffic && !n.include_billing {
        return Err(
            "at least one report content type must be selected when enabling traffic reports"
                .to_string(),
        );
    }
    Ok(())
}

pub fn list_traffic_report_notifications(
    db: &DbCore,
) -> Result<Vec<TrafficReportNotification>, String> {
    let clients_map = crate::database::clients::load_sanitized_clients_map(db);
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT client, enable, daily, weekly, monthly, include_traffic, include_billing
             FROM traffic_report_notifications",
        )?;
        let rows = stmt.query_map([], |r| {
            let client: String = r.get(0)?;
            Ok(TrafficReportNotification {
                client_info: clients_map.get(&client).cloned(),
                client,
                enable: r.get::<_, i64>(1).unwrap_or(0) != 0,
                daily: r.get::<_, i64>(2).unwrap_or(0) != 0,
                weekly: r.get::<_, i64>(3).unwrap_or(0) != 0,
                monthly: r.get::<_, i64>(4).unwrap_or(0) != 0,
                include_traffic: r.get::<_, i64>(5).unwrap_or(1) != 0,
                include_billing: r.get::<_, i64>(6).unwrap_or(0) != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub async fn edit_traffic_report_notifications(
    db: &DbCore,
    metrics: &MetricStoreService,
    ledger: &crate::database::trafficledger::TrafficLedgerService,
    items: &[TrafficReportNotification],
) -> Result<(), String> {
    for n in items {
        validate_traffic_report_notification(n)?;
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for n in items {
            tx.execute(
                "INSERT INTO traffic_report_notifications
                 (client, enable, daily, weekly, monthly, include_traffic, include_billing)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(client) DO UPDATE SET
                    enable = excluded.enable,
                    daily = excluded.daily,
                    weekly = excluded.weekly,
                    monthly = excluded.monthly,
                    include_traffic = excluded.include_traffic,
                    include_billing = excluded.include_billing",
                params![
                    n.client,
                    i32::from(n.enable),
                    i32::from(n.daily),
                    i32::from(n.weekly),
                    i32::from(n.monthly),
                    i32::from(n.include_traffic),
                    i32::from(n.include_billing),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    })?;
    ensure_traffic_report_metric_retention(db, metrics, ledger).await
}

pub async fn enable_traffic_report_notifications(
    db: &DbCore,
    metrics: &MetricStoreService,
    ledger: &crate::database::trafficledger::TrafficLedgerService,
    uuids: &[String],
) -> Result<(), String> {
    if uuids.is_empty() {
        return Err("at least one client UUID is required".to_string());
    }
    let existing: HashMap<String, TrafficReportNotification> =
        list_traffic_report_notifications(db)?
            .into_iter()
            .map(|n| (n.client.clone(), n))
            .collect();
    for u in uuids {
        if u.is_empty() {
            return Err("client UUID cannot be empty".to_string());
        }
        let Some(ex) = existing.get(u) else {
            return Err(
                "at least one cadence must be selected when enabling traffic reports".to_string(),
            );
        };
        if !ex.daily && !ex.weekly && !ex.monthly {
            return Err(
                "at least one cadence must be selected when enabling traffic reports".to_string(),
            );
        }
        if !ex.include_traffic && !ex.include_billing {
            return Err(
                "at least one report content type must be selected when enabling traffic reports"
                    .to_string(),
            );
        }
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for u in uuids {
            tx.execute(
                "INSERT INTO traffic_report_notifications (client, enable)
                 VALUES (?1, 1)
                 ON CONFLICT(client) DO UPDATE SET enable = 1",
                params![u],
            )?;
        }
        tx.commit()?;
        Ok(())
    })?;
    ensure_traffic_report_metric_retention(db, metrics, ledger).await
}

pub fn disable_traffic_report_notifications(db: &DbCore, uuids: &[String]) -> Result<(), String> {
    if uuids.is_empty() {
        return Err("at least one client UUID is required".to_string());
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for u in uuids {
            if u.is_empty() {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "client UUID cannot be empty".into(),
                ));
            }
            tx.execute(
                "INSERT INTO traffic_report_notifications (client, enable)
                 VALUES (?1, 0)
                 ON CONFLICT(client) DO UPDATE SET enable = 0",
                params![u],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
}

fn traffic_report_retention_target(
    current_days: i32,
    required_days: i32,
    baseline_days: i32,
    backfill_complete: bool,
) -> (i32, bool) {
    if current_days == 0 && required_days == 0 {
        return (current_days, false);
    }
    let desired_days = required_days.max(baseline_days);
    if required_days > 0 && current_days < desired_days {
        return (desired_days, true);
    }
    if !backfill_complete || current_days <= desired_days {
        return (current_days, false);
    }
    // Only exact legacy auto-raised weekly/monthly values (8/35d) are restored.
    if current_days == 8 || current_days == 35 {
        return (desired_days, true);
    }
    (current_days, false)
}

pub async fn ensure_traffic_report_metric_retention(
    db: &DbCore,
    metrics: &MetricStoreService,
    ledger: &crate::database::trafficledger::TrafficLedgerService,
) -> Result<(), String> {
    let list = list_traffic_report_notifications(db)?;
    let required_days = if list
        .iter()
        .any(|n| n.enable && (n.daily || n.weekly || n.monthly))
    {
        METRIC_SAFETY_RETENTION_DAYS as i32
    } else {
        0
    };
    let store = metrics
        .get_store()
        .ok_or_else(|| "metric store is not initialized".to_string())?;
    let common_names = [
        METRIC_CPU,
        METRIC_RAM,
        METRIC_SWAP,
        METRIC_LOAD,
        METRIC_DISK,
        METRIC_NET_IN,
        METRIC_NET_OUT,
        METRIC_PROCESS,
        METRIC_CONNECTIONS,
        METRIC_CONNECTIONS_UDP,
    ];
    let mut counts: HashMap<i32, usize> = HashMap::new();
    for m in common_names {
        let def = store
            .get_metric(m)
            .await
            .map_err(|e| format!("get retention for {m}: {e}"))?;
        if let Some(d) = def {
            if d.retention_days > 0 {
                *counts.entry(d.retention_days).or_insert(0) += 1;
            }
        }
    }
    let mut baseline_days = 1i32;
    let mut best_count = 0usize;
    for (days, cnt) in counts {
        if cnt > best_count || (cnt == best_count && days < baseline_days) {
            baseline_days = days;
            best_count = cnt;
        }
    }
    let traffic_metrics = [
        METRIC_TRAFFIC_UP,
        METRIC_TRAFFIC_DOWN,
        METRIC_NET_TOTAL_UP,
        METRIC_NET_TOTAL_DOWN,
    ];
    for m in traffic_metrics {
        let Some(def) = store
            .get_metric(m)
            .await
            .map_err(|e| format!("get retention for {m}: {e}"))?
        else {
            continue;
        };
        let (target_days, changed) =
            traffic_report_retention_target(def.retention_days, required_days, baseline_days, false);
        if changed {
            store
                .set_metric_retention(m, target_days)
                .await
                .map_err(|e| format!("set retention for {m}: {e}"))?;
        }
    }

    ledger
        .backfill_enabled_history(metrics, Utc::now())
        .await
        .map_err(|e| format!("backfill daily traffic ledger: {e}"))?;

    for m in traffic_metrics {
        let Some(def) = store
            .get_metric(m)
            .await
            .map_err(|e| format!("get retention for {m} after ledger backfill: {e}"))?
        else {
            continue;
        };
        let (target_days, changed) =
            traffic_report_retention_target(def.retention_days, required_days, baseline_days, true);
        if changed {
            store
                .set_metric_retention(m, target_days)
                .await
                .map_err(|e| format!("restore retention for {m}: {e}"))?;
        }
    }
    Ok(())
}

// ---- Ping Loss & Latency Anomaly Notification DAO ----

pub fn validate_ping_loss_notification(n: &PingLossNotification) -> Result<(), String> {
    if n.client.is_empty() {
        return Err("client UUID cannot be empty".to_string());
    }
    if n.task_id == 0 {
        return Err("ping task is required".to_string());
    }
    if n.enable && !n.loss_enabled && !n.latency_enabled {
        return Err("enable packet-loss or latency anomaly alerts".to_string());
    }
    if n.window_seconds < 60 || n.window_seconds > 86400 {
        return Err("window must be between 60 and 86400 seconds".to_string());
    }
    if !n.loss_threshold.is_finite() || n.loss_threshold <= 0.0 || n.loss_threshold > 100.0 {
        return Err("loss threshold must be greater than 0 and at most 100".to_string());
    }
    if n.minimum_samples < 1 || n.minimum_samples > 100_000 {
        return Err("minimum samples must be between 1 and 100000".to_string());
    }
    if n.cooldown_seconds < 60 || n.cooldown_seconds > 604_800 {
        return Err("cooldown must be between 60 and 604800 seconds".to_string());
    }
    if n.latency_enabled {
        if n.latency_window_seconds < 60 || n.latency_window_seconds > 86400 {
            return Err("latency window must be between 60 and 86400 seconds".to_string());
        }
        if n.latency_minimum_samples < 1 || n.latency_minimum_samples > 100_000 {
            return Err("latency minimum samples must be between 1 and 100000".to_string());
        }
        if n.latency_cooldown_seconds < 60 || n.latency_cooldown_seconds > 604_800 {
            return Err("latency cooldown must be between 60 and 604800 seconds".to_string());
        }
        if n.adaptive_baseline_enabled {
            if !n.adaptive_lower_deviation_percent.is_finite()
                || n.adaptive_lower_deviation_percent <= 0.0
                || n.adaptive_lower_deviation_percent >= 100.0
            {
                return Err(
                    "lower deviation percent must be greater than 0 and less than 100".to_string(),
                );
            }
            if !n.adaptive_upper_deviation_percent.is_finite()
                || n.adaptive_upper_deviation_percent <= 0.0
                || n.adaptive_upper_deviation_percent > 1000.0
            {
                return Err(
                    "upper deviation percent must be greater than 0 and at most 1000".to_string(),
                );
            }
            if n.baseline_window_seconds < n.latency_window_seconds
                || n.baseline_window_seconds > 30 * 86400
            {
                return Err(
                    "baseline window must be between the latency window and 30 days".to_string(),
                );
            }
            if n.baseline_minimum_samples < 1 || n.baseline_minimum_samples > 1_000_000 {
                return Err(
                    "baseline minimum samples must be between 1 and 1000000".to_string(),
                );
            }
        } else {
            if !n.fixed_baseline_ms.is_finite() || n.fixed_baseline_ms <= 0.0 {
                return Err("fixed baseline must be greater than 0".to_string());
            }
            if !n.low_latency_threshold_ms.is_finite() || n.low_latency_threshold_ms < 0.0 {
                return Err("low latency threshold must be at least 0".to_string());
            }
            let (low, high, ok) = latency_comparison_band(
                n.low_latency_threshold_ms,
                n.high_latency_threshold_ms,
                (n.low_latency_threshold_ms + n.high_latency_threshold_ms) / 2.0,
            );
            if !ok {
                return Err(
                    "high latency threshold must be greater than the low latency threshold"
                        .to_string(),
                );
            }
            let baseline = round_latency_ms(n.fixed_baseline_ms);
            if baseline <= low || baseline >= high {
                return Err(
                    "fixed baseline must be between the low and high latency thresholds"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

pub fn list_ping_loss_notifications(db: &DbCore) -> Result<Vec<PingLossNotification>, String> {
    let clients_map = crate::database::clients::load_sanitized_clients_map(db);
    let ping_tasks: HashMap<u64, PingTask> = db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, weight, name, clients, all_clients, type, target, interval FROM ping_tasks",
        )?;
        let rows = stmt.query_map([], |r| {
            let raw = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            Ok(PingTask {
                id: r.get::<_, i64>(0)?.max(0) as u64,
                weight: r.get::<_, i32>(1).unwrap_or(0),
                name: r.get::<_, String>(2).unwrap_or_default(),
                clients: serde_json::from_str(&raw).unwrap_or_default(),
                default_on: r.get::<_, i64>(4).unwrap_or(0) != 0,
                task_type: r.get::<_, String>(5).unwrap_or_else(|_| "icmp".into()),
                target: r.get::<_, String>(6).unwrap_or_default(),
                interval: r.get::<_, i32>(7).unwrap_or(60),
            })
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let t = r?;
            map.insert(t.id, t);
        }
        Ok(map)
    })?;

    db.with_conn(|conn| {
        let sql = format!("{PING_LOSS_SELECT} ORDER BY id DESC");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            let mut n = row_to_ping_loss(r)?;
            n.client_info = clients_map.get(&n.client).cloned();
            n.task = ping_tasks.get(&n.task_id).cloned();
            Ok(n)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn add_ping_loss_notification(
    db: &DbCore,
    mut n: PingLossNotification,
) -> Result<u64, String> {
    validate_ping_loss_notification(&n)?;
    let task = validate_ping_loss_target_db(db, &n)?;
    apply_latency_defaults_if_zero(&mut n);
    let fp = if n.latency_enabled && n.adaptive_baseline_enabled {
        adaptive_baseline_fingerprint(
            &task.task_type,
            &task.target,
            n.baseline_window_seconds,
            n.baseline_minimum_samples,
        )
    } else {
        String::new()
    };
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO ping_loss_notifications (
                client, task_id, enable, loss_enabled, window_seconds, loss_threshold,
                minimum_samples, cooldown_seconds, alert_active, loss_incident_notified,
                latency_enabled, adaptive_baseline_enabled, latency_window_seconds,
                latency_minimum_samples, latency_cooldown_seconds, fixed_baseline_ms,
                low_latency_threshold_ms, high_latency_threshold_ms,
                adaptive_lower_deviation_percent, adaptive_upper_deviation_percent,
                baseline_window_seconds, baseline_minimum_samples, latency_alert_state,
                latency_incident_notified, adaptive_baseline_status,
                adaptive_baseline_sample_count, adaptive_baseline_fingerprint
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0,
                ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, 0, ?22, 0, ?23
             )",
            params![
                n.client,
                n.task_id as i64,
                i32::from(n.enable),
                i32::from(n.loss_enabled),
                n.window_seconds,
                n.loss_threshold,
                n.minimum_samples,
                n.cooldown_seconds,
                i32::from(n.latency_enabled),
                i32::from(n.adaptive_baseline_enabled),
                n.latency_window_seconds,
                n.latency_minimum_samples,
                n.latency_cooldown_seconds,
                n.fixed_baseline_ms,
                n.low_latency_threshold_ms,
                n.high_latency_threshold_ms,
                n.adaptive_lower_deviation_percent,
                n.adaptive_upper_deviation_percent,
                n.baseline_window_seconds,
                n.baseline_minimum_samples,
                LATENCY_ALERT_NORMAL,
                ADAPTIVE_BASELINE_WARMING,
                fp,
            ],
        )?;
        Ok(conn.last_insert_rowid().max(0) as u64)
    })
}

pub fn edit_ping_loss_notifications(
    db: &DbCore,
    items: &[PingLossNotification],
) -> Result<(), String> {
    if items.is_empty() {
        return Err("at least one notification is required".to_string());
    }
    let now = Utc::now();
    for item in items {
        if item.id == 0 {
            return Err("notification ID is required".to_string());
        }
        validate_ping_loss_notification(item)?;
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for item in items {
            let task = validate_ping_loss_target_conn(&tx, item)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
            let existing = tx
                .query_row(
                    &format!("{PING_LOSS_SELECT} WHERE id = ?1"),
                    params![item.id as i64],
                    row_to_ping_loss,
                )
                .optional()?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            apply_ping_loss_update_conn(&tx, &existing, item, &task, now)?;
        }
        tx.commit()?;
        Ok(())
    })
}

pub fn upsert_ping_loss_notifications(
    db: &DbCore,
    items: &[PingLossNotification],
) -> Result<(), String> {
    if items.is_empty() {
        return Err("at least one notification is required".to_string());
    }
    let now = Utc::now();
    for item in items {
        validate_ping_loss_notification(item)?;
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for raw_item in items {
            let task = validate_ping_loss_target_conn(&tx, raw_item)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
            let existing = tx
                .query_row(
                    &format!("{PING_LOSS_SELECT} WHERE client = ?1 AND task_id = ?2"),
                    params![raw_item.client, raw_item.task_id as i64],
                    row_to_ping_loss,
                )
                .optional()?;
            if let Some(ex) = existing {
                apply_ping_loss_update_conn(&tx, &ex, raw_item, &task, now)?;
            } else {
                let mut n = raw_item.clone();
                apply_latency_defaults_if_zero(&mut n);
                let fp = if n.latency_enabled && n.adaptive_baseline_enabled {
                    adaptive_baseline_fingerprint(
                        &task.task_type,
                        &task.target,
                        n.baseline_window_seconds,
                        n.baseline_minimum_samples,
                    )
                } else {
                    String::new()
                };
                tx.execute(
                    "INSERT INTO ping_loss_notifications (
                        client, task_id, enable, loss_enabled, window_seconds, loss_threshold,
                        minimum_samples, cooldown_seconds, alert_active, loss_incident_notified,
                        latency_enabled, adaptive_baseline_enabled, latency_window_seconds,
                        latency_minimum_samples, latency_cooldown_seconds, fixed_baseline_ms,
                        low_latency_threshold_ms, high_latency_threshold_ms,
                        adaptive_lower_deviation_percent, adaptive_upper_deviation_percent,
                        baseline_window_seconds, baseline_minimum_samples, latency_alert_state,
                        latency_incident_notified, adaptive_baseline_status,
                        adaptive_baseline_sample_count, adaptive_baseline_fingerprint
                     ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0,
                        ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, 0, ?22, 0, ?23
                     )",
                    params![
                        n.client,
                        n.task_id as i64,
                        i32::from(n.enable),
                        i32::from(n.loss_enabled),
                        n.window_seconds,
                        n.loss_threshold,
                        n.minimum_samples,
                        n.cooldown_seconds,
                        i32::from(n.latency_enabled),
                        i32::from(n.adaptive_baseline_enabled),
                        n.latency_window_seconds,
                        n.latency_minimum_samples,
                        n.latency_cooldown_seconds,
                        n.fixed_baseline_ms,
                        n.low_latency_threshold_ms,
                        n.high_latency_threshold_ms,
                        n.adaptive_lower_deviation_percent,
                        n.adaptive_upper_deviation_percent,
                        n.baseline_window_seconds,
                        n.baseline_minimum_samples,
                        LATENCY_ALERT_NORMAL,
                        ADAPTIVE_BASELINE_WARMING,
                        fp,
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    })
}

pub fn delete_ping_loss_notifications(db: &DbCore, ids: &[u64]) -> Result<(), String> {
    if ids.is_empty() {
        return Err("id is required".to_string());
    }
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let mut deleted = 0usize;
        for &id in ids {
            deleted += tx.execute(
                "DELETE FROM ping_loss_notifications WHERE id = ?1",
                params![id as i64],
            )?;
        }
        if deleted == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        tx.commit()?;
        Ok(())
    })
}

fn apply_ping_loss_update_conn(
    conn: &rusqlite::Connection,
    existing: &PingLossNotification,
    next: &PingLossNotification,
    task: &PingTask,
    now: DateTime<Utc>,
) -> Result<(), rusqlite::Error> {
    let loss_changed = existing.window_seconds != next.window_seconds
        || (existing.loss_threshold - next.loss_threshold).abs() > f64::EPSILON
        || existing.minimum_samples != next.minimum_samples
        || existing.cooldown_seconds != next.cooldown_seconds;

    let lat_changed = existing.adaptive_baseline_enabled != next.adaptive_baseline_enabled
        || existing.latency_window_seconds != next.latency_window_seconds
        || existing.latency_minimum_samples != next.latency_minimum_samples
        || existing.latency_cooldown_seconds != next.latency_cooldown_seconds
        || (existing.fixed_baseline_ms - next.fixed_baseline_ms).abs() > f64::EPSILON
        || (existing.low_latency_threshold_ms - next.low_latency_threshold_ms).abs() > f64::EPSILON
        || (existing.high_latency_threshold_ms - next.high_latency_threshold_ms).abs() > f64::EPSILON
        || (existing.adaptive_lower_deviation_percent - next.adaptive_lower_deviation_percent).abs()
            > f64::EPSILON
        || (existing.adaptive_upper_deviation_percent - next.adaptive_upper_deviation_percent).abs()
            > f64::EPSILON
        || existing.baseline_window_seconds != next.baseline_window_seconds
        || existing.baseline_minimum_samples != next.baseline_minimum_samples;

    let mut alert_active = existing.alert_active;
    let mut loss_incident_notified = existing.loss_incident_notified;
    if !next.enable || !next.loss_enabled || loss_changed {
        alert_active = false;
        loss_incident_notified = false;
    }

    let mut latency_alert_state = existing.latency_alert_state.clone();
    let mut latency_active_since = existing.latency_active_since;
    let mut latency_last_notified = existing.latency_last_notified;
    let mut latency_incident_notified = existing.latency_incident_notified;

    let latency_event_must_end = !next.enable || !next.latency_enabled || lat_changed;
    if !next.enable || !next.latency_enabled {
        latency_alert_state = LATENCY_ALERT_NORMAL.to_string();
        latency_active_since = None;
        latency_incident_notified = false;
    } else if lat_changed {
        latency_alert_state = LATENCY_ALERT_NORMAL.to_string();
        latency_active_since = None;
        latency_last_notified = None;
        latency_incident_notified = false;
    }

    let fp = adaptive_baseline_fingerprint(
        &task.task_type,
        &task.target,
        next.baseline_window_seconds,
        next.baseline_minimum_samples,
    );
    let reset_baseline = next.latency_enabled
        && next.adaptive_baseline_enabled
        && (!existing.adaptive_baseline_enabled
            || existing.baseline_window_seconds != next.baseline_window_seconds
            || existing.baseline_minimum_samples != next.baseline_minimum_samples
            || (!existing.adaptive_baseline_fingerprint.is_empty()
                && existing.adaptive_baseline_fingerprint != fp));

    let mut adaptive_baseline_ms = existing.adaptive_baseline_ms;
    let mut adaptive_baseline_status = existing.adaptive_baseline_status.clone();
    let mut adaptive_baseline_sample_count = existing.adaptive_baseline_sample_count;
    let mut adaptive_baseline_updated_at = existing.adaptive_baseline_updated_at;
    let mut adaptive_baseline_resume_at = existing.adaptive_baseline_resume_at;
    let mut adaptive_baseline_fingerprint = existing.adaptive_baseline_fingerprint.clone();

    if reset_baseline {
        adaptive_baseline_ms = None;
        adaptive_baseline_status = ADAPTIVE_BASELINE_WARMING.to_string();
        adaptive_baseline_sample_count = 0;
        adaptive_baseline_updated_at = None;
        adaptive_baseline_resume_at = None;
        adaptive_baseline_fingerprint = fp;
    } else if next.adaptive_baseline_enabled && existing.has_adaptive_baseline() {
        let stuck_frozen = existing.normalized_latency_alert_state() == LATENCY_ALERT_NORMAL
            && existing.normalized_adaptive_baseline_status() == ADAPTIVE_BASELINE_FROZEN;
        let existing_incident = existing.latency_alerting()
            || existing.normalized_adaptive_baseline_status() == ADAPTIVE_BASELINE_FROZEN;
        if stuck_frozen || (latency_event_must_end && existing_incident) {
            let win = if (60..=86400).contains(&next.latency_window_seconds) {
                next.latency_window_seconds
            } else if (60..=86400).contains(&existing.latency_window_seconds) {
                existing.latency_window_seconds
            } else {
                300
            };
            adaptive_baseline_status = ADAPTIVE_BASELINE_RECOVERY_HOLD.to_string();
            adaptive_baseline_resume_at = Some(now + ChronoDuration::seconds(win as i64));
        }
    }

    conn.execute(
        "UPDATE ping_loss_notifications SET
            client = ?1, task_id = ?2, enable = ?3, loss_enabled = ?4, window_seconds = ?5,
            loss_threshold = ?6, minimum_samples = ?7, cooldown_seconds = ?8,
            alert_active = ?9, loss_incident_notified = ?10,
            latency_enabled = ?11, adaptive_baseline_enabled = ?12,
            latency_window_seconds = ?13, latency_minimum_samples = ?14,
            latency_cooldown_seconds = ?15, fixed_baseline_ms = ?16,
            low_latency_threshold_ms = ?17, high_latency_threshold_ms = ?18,
            adaptive_lower_deviation_percent = ?19, adaptive_upper_deviation_percent = ?20,
            baseline_window_seconds = ?21, baseline_minimum_samples = ?22,
            latency_alert_state = ?23, latency_active_since = ?24,
            latency_last_notified = ?25, latency_incident_notified = ?26,
            adaptive_baseline_ms = ?27, adaptive_baseline_status = ?28,
            adaptive_baseline_sample_count = ?29, adaptive_baseline_updated_at = ?30,
            adaptive_baseline_resume_at = ?31, adaptive_baseline_fingerprint = ?32
         WHERE id = ?33",
        params![
            next.client,
            next.task_id as i64,
            i32::from(next.enable),
            i32::from(next.loss_enabled),
            next.window_seconds,
            next.loss_threshold,
            next.minimum_samples,
            next.cooldown_seconds,
            i32::from(alert_active),
            i32::from(loss_incident_notified),
            i32::from(next.latency_enabled),
            i32::from(next.adaptive_baseline_enabled),
            next.latency_window_seconds,
            next.latency_minimum_samples,
            next.latency_cooldown_seconds,
            next.fixed_baseline_ms,
            next.low_latency_threshold_ms,
            next.high_latency_threshold_ms,
            next.adaptive_lower_deviation_percent,
            next.adaptive_upper_deviation_percent,
            next.baseline_window_seconds,
            next.baseline_minimum_samples,
            latency_alert_state,
            latency_active_since.map(|t| t.to_rfc3339()),
            latency_last_notified.map(|t| t.to_rfc3339()),
            i32::from(latency_incident_notified),
            adaptive_baseline_ms,
            adaptive_baseline_status,
            adaptive_baseline_sample_count,
            adaptive_baseline_updated_at.map(|t| t.to_rfc3339()),
            adaptive_baseline_resume_at.map(|t| t.to_rfc3339()),
            adaptive_baseline_fingerprint,
            existing.id as i64,
        ],
    )?;
    Ok(())
}

fn validate_ping_loss_target_db(db: &DbCore, n: &PingLossNotification) -> Result<PingTask, String> {
    db.with_conn(|conn| {
        validate_ping_loss_target_conn(conn, n)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
    })
}

fn validate_ping_loss_target_conn(
    conn: &rusqlite::Connection,
    n: &PingLossNotification,
) -> Result<PingTask, String> {
    let client_ok: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM clients WHERE uuid = ?1",
            params![n.client],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if client_ok == 0 {
        return Err("client does not exist".to_string());
    }
    let task: Option<PingTask> = conn
        .query_row(
            "SELECT id, weight, name, clients, all_clients, type, target, interval
             FROM ping_tasks WHERE id = ?1",
            params![n.task_id as i64],
            |r| {
                let raw = r.get::<_, Option<String>>(3)?.unwrap_or_default();
                Ok(PingTask {
                    id: r.get::<_, i64>(0)?.max(0) as u64,
                    weight: r.get::<_, i32>(1).unwrap_or(0),
                    name: r.get::<_, String>(2).unwrap_or_default(),
                    clients: serde_json::from_str(&raw).unwrap_or_default(),
                    default_on: r.get::<_, i64>(4).unwrap_or(0) != 0,
                    task_type: r.get::<_, String>(5).unwrap_or_else(|_| "icmp".into()),
                    target: r.get::<_, String>(6).unwrap_or_default(),
                    interval: r.get::<_, i32>(7).unwrap_or(60),
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(task) = task else {
        return Err("ping task does not exist".to_string());
    };
    if !task.applies_to_client(&n.client) {
        return Err("ping task is not assigned to the selected client".to_string());
    }
    Ok(task)
}

fn apply_latency_defaults_if_zero(n: &mut PingLossNotification) {
    if n.latency_window_seconds == 0 {
        n.latency_window_seconds = 300;
    }
    if n.latency_minimum_samples == 0 {
        n.latency_minimum_samples = 30;
    }
    if n.latency_cooldown_seconds == 0 {
        n.latency_cooldown_seconds = 1800;
    }
    if n.adaptive_lower_deviation_percent == 0.0 {
        n.adaptive_lower_deviation_percent = 25.0;
    }
    if n.adaptive_upper_deviation_percent == 0.0 {
        n.adaptive_upper_deviation_percent = 25.0;
    }
    if n.baseline_window_seconds == 0 {
        n.baseline_window_seconds = 86400;
    }
    if n.baseline_minimum_samples == 0 {
        n.baseline_minimum_samples = 30;
    }
    if n.latency_alert_state.is_empty() {
        n.latency_alert_state = LATENCY_ALERT_NORMAL.to_string();
    }
    if n.adaptive_baseline_status.is_empty() {
        n.adaptive_baseline_status = ADAPTIVE_BASELINE_WARMING.to_string();
    }
}

// ---- SQL Row Mappers ----

pub const PING_LOSS_SELECT: &str = "SELECT
    id, client, task_id, enable, loss_enabled, window_seconds, loss_threshold,
    minimum_samples, cooldown_seconds, last_notified, alert_active, loss_incident_notified,
    latency_enabled, adaptive_baseline_enabled, latency_window_seconds,
    latency_minimum_samples, latency_cooldown_seconds, fixed_baseline_ms,
    low_latency_threshold_ms, high_latency_threshold_ms, adaptive_lower_deviation_percent,
    adaptive_upper_deviation_percent, baseline_window_seconds, baseline_minimum_samples,
    latency_alert_state, latency_incident_notified, latency_active_since,
    latency_last_notified, latency_last_evaluated_at, latency_latest_average_ms,
    latency_successful_samples, adaptive_baseline_ms, adaptive_baseline_status,
    adaptive_baseline_sample_count, adaptive_baseline_updated_at, adaptive_baseline_resume_at,
    adaptive_baseline_fingerprint, adaptive_baseline_started_at
 FROM ping_loss_notifications";

pub fn row_to_ping_loss(r: &rusqlite::Row<'_>) -> Result<PingLossNotification, rusqlite::Error> {
    Ok(PingLossNotification {
        id: r.get::<_, i64>(0)?.max(0) as u64,
        client: r.get(1)?,
        client_info: None,
        task_id: r.get::<_, i64>(2)?.max(0) as u64,
        task: None,
        enable: r.get::<_, i64>(3).unwrap_or(0) != 0,
        loss_enabled: r.get::<_, i64>(4).unwrap_or(0) != 0,
        window_seconds: r.get::<_, i32>(5).unwrap_or(60),
        loss_threshold: r.get::<_, f64>(6).unwrap_or(5.0),
        minimum_samples: r.get::<_, i32>(7).unwrap_or(1),
        cooldown_seconds: r.get::<_, i32>(8).unwrap_or(300),
        last_notified: r.get::<_, Option<String>>(9)?.and_then(|s| parse_db_dt(&s)),
        alert_active: r.get::<_, i64>(10).unwrap_or(0) != 0,
        loss_incident_notified: r.get::<_, i64>(11).unwrap_or(0) != 0,
        latency_enabled: r.get::<_, i64>(12).unwrap_or(0) != 0,
        adaptive_baseline_enabled: r.get::<_, i64>(13).unwrap_or(0) != 0,
        latency_window_seconds: r.get::<_, i32>(14).unwrap_or(300),
        latency_minimum_samples: r.get::<_, i32>(15).unwrap_or(3),
        latency_cooldown_seconds: r.get::<_, i32>(16).unwrap_or(1800),
        fixed_baseline_ms: r.get::<_, f64>(17).unwrap_or(0.0),
        low_latency_threshold_ms: r.get::<_, f64>(18).unwrap_or(0.0),
        high_latency_threshold_ms: r.get::<_, f64>(19).unwrap_or(0.0),
        adaptive_lower_deviation_percent: r.get::<_, f64>(20).unwrap_or(20.0),
        adaptive_upper_deviation_percent: r.get::<_, f64>(21).unwrap_or(20.0),
        baseline_window_seconds: r.get::<_, i32>(22).unwrap_or(86400),
        baseline_minimum_samples: r.get::<_, i32>(23).unwrap_or(30),
        latency_alert_state: r
            .get::<_, Option<String>>(24)?
            .unwrap_or_else(|| LATENCY_ALERT_NORMAL.into()),
        latency_incident_notified: r.get::<_, i64>(25).unwrap_or(0) != 0,
        latency_active_since: r.get::<_, Option<String>>(26)?.and_then(|s| parse_db_dt(&s)),
        latency_last_notified: r.get::<_, Option<String>>(27)?.and_then(|s| parse_db_dt(&s)),
        latency_last_evaluated_at: r.get::<_, Option<String>>(28)?.and_then(|s| parse_db_dt(&s)),
        latency_latest_average_ms: r.get::<_, f64>(29).unwrap_or(0.0),
        latency_successful_samples: r.get::<_, i32>(30).unwrap_or(0),
        adaptive_baseline_ms: r.get::<_, Option<f64>>(31)?,
        adaptive_baseline_status: r
            .get::<_, Option<String>>(32)?
            .unwrap_or_else(|| ADAPTIVE_BASELINE_WARMING.into()),
        adaptive_baseline_sample_count: r.get::<_, i32>(33).unwrap_or(0),
        adaptive_baseline_updated_at: r
            .get::<_, Option<String>>(34)?
            .and_then(|s| parse_db_dt(&s)),
        adaptive_baseline_resume_at: r
            .get::<_, Option<String>>(35)?
            .and_then(|s| parse_db_dt(&s)),
        adaptive_baseline_fingerprint: r.get::<_, Option<String>>(36)?.unwrap_or_default(),
        adaptive_baseline_started_at: r
            .get::<_, Option<String>>(37)?
            .and_then(|s| parse_db_dt(&s)),
    })
}

pub fn row_to_load_notification(
    r: &rusqlite::Row<'_>,
) -> Result<LoadNotification, rusqlite::Error> {
    let raw = r.get::<_, Option<String>>(2)?.unwrap_or_default();
    Ok(LoadNotification {
        id: r.get::<_, i64>(0)?.max(0) as u64,
        name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        clients: serde_json::from_str(&raw).unwrap_or_default(),
        default_on: r.get::<_, i64>(3).unwrap_or(0) != 0,
        metric: r.get::<_, String>(4).unwrap_or_else(|_| "cpu".into()),
        threshold: r.get::<_, f64>(5).unwrap_or(80.0) as f32,
        ratio: r.get::<_, f64>(6).unwrap_or(0.8) as f32,
        interval: r.get::<_, i32>(7).unwrap_or(15),
        last_notified: r.get::<_, Option<String>>(8)?.and_then(|s| parse_db_dt(&s)),
    })
}

pub fn row_to_load_state(r: &rusqlite::Row<'_>) -> Result<LoadNotificationState, rusqlite::Error> {
    Ok(LoadNotificationState {
        notification_id: r.get::<_, i64>(0)?.max(0) as u64,
        client: r.get(1)?,
        rule_fingerprint: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        alert_active: r.get::<_, i64>(3).unwrap_or(0) != 0,
        active_since: r.get::<_, Option<String>>(4)?.and_then(|s| parse_db_dt(&s)),
        last_evaluated_at: r
            .get::<_, Option<String>>(5)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
        latest_value: r.get::<_, f64>(6).unwrap_or(0.0),
        matched_samples: r.get::<_, i32>(7).unwrap_or(0),
        total_samples: r.get::<_, i32>(8).unwrap_or(0),
        last_notified: r.get::<_, Option<String>>(9)?.and_then(|s| parse_db_dt(&s)),
        recovery_pending: r.get::<_, i64>(10).unwrap_or(0) != 0,
        silenced_until: r.get::<_, Option<String>>(11)?.and_then(|s| parse_db_dt(&s)),
        silenced_forever: r.get::<_, i64>(12).unwrap_or(0) != 0,
        created_at: r
            .get::<_, Option<String>>(13)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
        updated_at: r
            .get::<_, Option<String>>(14)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
    })
}

fn load_client_names_map(db: &DbCore) -> HashMap<String, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare("SELECT uuid, name FROM clients")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut map = HashMap::new();
        for r in rows {
            let (u, n) = r?;
            map.insert(u, n);
        }
        Ok(map)
    })
    .unwrap_or_default()
}
