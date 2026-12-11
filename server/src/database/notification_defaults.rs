use std::collections::HashSet;

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::database::config::{
    self, ConfigStore, LATENCY_ANOMALY_NOTIFICATION_DEFAULT_KEY, OFFLINE_NOTIFICATION_DEFAULT_KEY,
    PING_LOSS_NOTIFICATION_DEFAULT_KEY, TRAFFIC_REPORT_DEFAULT_KEY,
};
use crate::database::dbcore::DbCore;

pub const LATENCY_ALERT_NORMAL: &str = "normal";
pub const LATENCY_ALERT_HIGH: &str = "high";
pub const LATENCY_ALERT_LOW: &str = "low";

pub const ADAPTIVE_BASELINE_WARMING: &str = "warming";
pub const ADAPTIVE_BASELINE_READY: &str = "ready";
pub const ADAPTIVE_BASELINE_FROZEN: &str = "frozen";
pub const ADAPTIVE_BASELINE_RECOVERY_HOLD: &str = "recovery_hold";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineNotificationDefaultConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_grace_period")]
    pub grace_period: i32,
}

fn default_grace_period() -> i32 {
    180
}

impl Default for OfflineNotificationDefaultConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            grace_period: 180,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingLossNotificationDefaultConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_loss_window")]
    pub window_seconds: i32,
    #[serde(default = "default_loss_threshold")]
    pub loss_threshold: f64,
    #[serde(default = "default_loss_min_samples")]
    pub minimum_samples: i32,
    #[serde(default = "default_loss_cooldown")]
    pub cooldown_seconds: i32,
}

fn default_loss_window() -> i32 {
    60
}
fn default_loss_threshold() -> f64 {
    5.0
}
fn default_loss_min_samples() -> i32 {
    1
}
fn default_loss_cooldown() -> i32 {
    300
}

impl Default for PingLossNotificationDefaultConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 60,
            loss_threshold: 5.0,
            minimum_samples: 1,
            cooldown_seconds: 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyAnomalyNotificationDefaultConfig {
    #[serde(default)]
    pub schema_version: i32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_latency_window")]
    pub window_seconds: i32,
    #[serde(default = "default_latency_min_samples")]
    pub minimum_samples: i32,
    #[serde(default = "default_latency_cooldown")]
    pub cooldown_seconds: i32,
    #[serde(default = "default_latency_dev")]
    pub lower_deviation_percent: f64,
    #[serde(default = "default_latency_dev")]
    pub upper_deviation_percent: f64,
    #[serde(default = "default_baseline_window")]
    pub baseline_window_seconds: i32,
    #[serde(default = "default_baseline_min_samples")]
    pub baseline_minimum_samples: i32,
}

fn default_latency_window() -> i32 {
    300
}
fn default_latency_min_samples() -> i32 {
    30
}
fn default_latency_cooldown() -> i32 {
    1800
}
fn default_latency_dev() -> f64 {
    25.0
}
fn default_baseline_window() -> i32 {
    86400
}
fn default_baseline_min_samples() -> i32 {
    30
}

impl Default for LatencyAnomalyNotificationDefaultConfig {
    fn default() -> Self {
        Self {
            schema_version: 2,
            enabled: false,
            window_seconds: 300,
            minimum_samples: 30,
            cooldown_seconds: 1800,
            lower_deviation_percent: 25.0,
            upper_deviation_percent: 25.0,
            baseline_window_seconds: 86400,
            baseline_minimum_samples: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficReportDefaultConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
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

impl Default for TrafficReportDefaultConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            daily: true,
            weekly: false,
            monthly: false,
            include_traffic: true,
            include_billing: false,
        }
    }
}

pub fn get_offline_default(config: &ConfigStore) -> Result<OfflineNotificationDefaultConfig, String> {
    config.get_as(
        OFFLINE_NOTIFICATION_DEFAULT_KEY,
        Some(OfflineNotificationDefaultConfig::default()),
    )
}

pub fn set_offline_default(
    config: &ConfigStore,
    value: OfflineNotificationDefaultConfig,
) -> Result<(), String> {
    if value.grace_period <= 0 {
        return Err("grace period must be a positive integer".to_string());
    }
    config.set(OFFLINE_NOTIFICATION_DEFAULT_KEY, &value)
}

pub fn get_ping_loss_default(
    config: &ConfigStore,
) -> Result<PingLossNotificationDefaultConfig, String> {
    config.get_as(
        PING_LOSS_NOTIFICATION_DEFAULT_KEY,
        Some(PingLossNotificationDefaultConfig::default()),
    )
}

pub fn set_ping_loss_default(
    config: &ConfigStore,
    value: PingLossNotificationDefaultConfig,
) -> Result<(), String> {
    validate_ping_loss_default(&value)?;
    config.set(PING_LOSS_NOTIFICATION_DEFAULT_KEY, &value)
}

pub fn get_latency_anomaly_default(
    config: &ConfigStore,
) -> Result<LatencyAnomalyNotificationDefaultConfig, String> {
    let raw = config.get_as(
        LATENCY_ANOMALY_NOTIFICATION_DEFAULT_KEY,
        Some(LatencyAnomalyNotificationDefaultConfig::default()),
    )?;
    let (upgraded, changed) = normalize_latency_anomaly_default(raw);
    if changed {
        config.set(LATENCY_ANOMALY_NOTIFICATION_DEFAULT_KEY, &upgraded)?;
    }
    Ok(upgraded)
}

fn normalize_latency_anomaly_default(
    mut value: LatencyAnomalyNotificationDefaultConfig,
) -> (LatencyAnomalyNotificationDefaultConfig, bool) {
    if value.schema_version >= 2 {
        return (value, false);
    }
    if value.minimum_samples != 3
        || (value.lower_deviation_percent - 20.0).abs() > f64::EPSILON
        || (value.upper_deviation_percent - 20.0).abs() > f64::EPSILON
    {
        return (value, false);
    }
    let def = LatencyAnomalyNotificationDefaultConfig::default();
    value.schema_version = def.schema_version;
    value.minimum_samples = def.minimum_samples;
    value.lower_deviation_percent = def.lower_deviation_percent;
    value.upper_deviation_percent = def.upper_deviation_percent;
    (value, true)
}

pub fn set_latency_anomaly_default(
    config: &ConfigStore,
    mut value: LatencyAnomalyNotificationDefaultConfig,
) -> Result<(), String> {
    validate_latency_anomaly_default(&value)?;
    if value.schema_version == 0 {
        value.schema_version = LatencyAnomalyNotificationDefaultConfig::default().schema_version;
    }
    config.set(LATENCY_ANOMALY_NOTIFICATION_DEFAULT_KEY, &value)
}

pub fn get_traffic_report_default(
    config: &ConfigStore,
) -> Result<TrafficReportDefaultConfig, String> {
    config.get_as(
        TRAFFIC_REPORT_DEFAULT_KEY,
        Some(TrafficReportDefaultConfig::default()),
    )
}

pub fn set_traffic_report_default(
    config: &ConfigStore,
    value: TrafficReportDefaultConfig,
) -> Result<(), String> {
    validate_traffic_report_default(&value)?;
    config.set(TRAFFIC_REPORT_DEFAULT_KEY, &value)
}

pub fn validate_ping_loss_default(value: &PingLossNotificationDefaultConfig) -> Result<(), String> {
    if value.window_seconds < 60 || value.window_seconds > 24 * 60 * 60 {
        return Err("window must be between 60 and 86400 seconds".to_string());
    }
    if !value.loss_threshold.is_finite() || value.loss_threshold <= 0.0 || value.loss_threshold > 100.0
    {
        return Err("loss threshold must be greater than 0 and at most 100".to_string());
    }
    if value.minimum_samples < 1 || value.minimum_samples > 100_000 {
        return Err("minimum samples must be between 1 and 100000".to_string());
    }
    if value.cooldown_seconds < 60 || value.cooldown_seconds > 7 * 24 * 60 * 60 {
        return Err("cooldown must be between 60 and 604800 seconds".to_string());
    }
    Ok(())
}

pub fn validate_latency_anomaly_default(
    value: &LatencyAnomalyNotificationDefaultConfig,
) -> Result<(), String> {
    if value.window_seconds < 60 || value.window_seconds > 24 * 60 * 60 {
        return Err("latency window must be between 60 and 86400 seconds".to_string());
    }
    if value.minimum_samples < 1 || value.minimum_samples > 100_000 {
        return Err("latency minimum samples must be between 1 and 100000".to_string());
    }
    if value.cooldown_seconds < 60 || value.cooldown_seconds > 7 * 24 * 60 * 60 {
        return Err("latency cooldown must be between 60 and 604800 seconds".to_string());
    }
    if !value.lower_deviation_percent.is_finite()
        || value.lower_deviation_percent <= 0.0
        || value.lower_deviation_percent >= 100.0
    {
        return Err("lower deviation percent must be greater than 0 and less than 100".to_string());
    }
    if !value.upper_deviation_percent.is_finite()
        || value.upper_deviation_percent <= 0.0
        || value.upper_deviation_percent > 1000.0
    {
        return Err("upper deviation percent must be greater than 0 and at most 1000".to_string());
    }
    if value.baseline_window_seconds < value.window_seconds
        || value.baseline_window_seconds > 30 * 24 * 60 * 60
    {
        return Err("baseline window must be between the latency window and 30 days".to_string());
    }
    if value.baseline_minimum_samples < 1 || value.baseline_minimum_samples > 1_000_000 {
        return Err("baseline minimum samples must be between 1 and 1000000".to_string());
    }
    Ok(())
}

pub fn validate_traffic_report_default(value: &TrafficReportDefaultConfig) -> Result<(), String> {
    if value.enabled && !value.daily && !value.weekly && !value.monthly {
        return Err(
            "at least one cadence must be selected when enabling traffic reports".to_string(),
        );
    }
    if value.enabled && !value.include_traffic && !value.include_billing {
        return Err(
            "at least one report content type must be selected when enabling traffic reports"
                .to_string(),
        );
    }
    Ok(())
}

pub fn apply_loaded_ping_health_defaults_to_task_clients(
    conn: &rusqlite::Connection,
    loss_cfg: &PingLossNotificationDefaultConfig,
    latency_cfg: &LatencyAnomalyNotificationDefaultConfig,
    task_id: u64,
    clients: &[String],
) -> Result<(), String> {
    if task_id == 0 || (!loss_cfg.enabled && !latency_cfg.enabled) {
        return Ok(());
    }
    let mut seen = HashSet::new();
    for client_uuid in clients {
        if client_uuid.is_empty() || !seen.insert(client_uuid.as_str()) {
            continue;
        }
        conn.execute(
            "INSERT OR IGNORE INTO ping_loss_notifications (
                client, task_id, enable, loss_enabled, window_seconds, loss_threshold,
                minimum_samples, cooldown_seconds, latency_enabled, adaptive_baseline_enabled,
                latency_window_seconds, latency_minimum_samples, latency_cooldown_seconds,
                adaptive_lower_deviation_percent, adaptive_upper_deviation_percent,
                baseline_window_seconds, baseline_minimum_samples,
                latency_alert_state, adaptive_baseline_status
             ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                client_uuid,
                task_id as i64,
                i32::from(loss_cfg.enabled),
                loss_cfg.window_seconds,
                loss_cfg.loss_threshold,
                loss_cfg.minimum_samples,
                loss_cfg.cooldown_seconds,
                i32::from(latency_cfg.enabled),
                i32::from(latency_cfg.enabled),
                latency_cfg.window_seconds,
                latency_cfg.minimum_samples,
                latency_cfg.cooldown_seconds,
                latency_cfg.lower_deviation_percent,
                latency_cfg.upper_deviation_percent,
                latency_cfg.baseline_window_seconds,
                latency_cfg.baseline_minimum_samples,
                LATENCY_ALERT_NORMAL,
                ADAPTIVE_BASELINE_WARMING,
            ],
        )
        .map_err(|e| format!("apply ping health notification default: {e}"))?;
    }
    Ok(())
}

/// Applies default offline, ping-health, and traffic-report notification rules to a newly
/// registered client. Returns `true` if a new traffic report rule was inserted.
pub fn apply_defaults_to_new_client(
    db: &DbCore,
    config: &ConfigStore,
    client_uuid: &str,
) -> Result<bool, String> {
    if client_uuid.is_empty() {
        return Ok(false);
    }
    let offline_cfg = get_offline_default(config)?;
    let ping_loss_cfg = get_ping_loss_default(config)?;
    let latency_cfg = get_latency_anomaly_default(config)?;
    let traffic_cfg = get_traffic_report_default(config)?;

    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let mut traffic_applied = false;
        if offline_cfg.enabled {
            tx.execute(
                "INSERT OR IGNORE INTO offline_notifications (client, enable, grace_period)
                 VALUES (?1, 1, ?2)",
                params![client_uuid, offline_cfg.grace_period],
            )?;
        }

        if ping_loss_cfg.enabled || latency_cfg.enabled {
            let pattern = format!("%\"{client_uuid}\"%");
            let mut stmt =
                tx.prepare("SELECT id, clients FROM ping_tasks WHERE clients LIKE ?1")?;
            let rows = stmt.query_map(params![pattern], |r| {
                let id = r.get::<_, i64>(0)?.max(0) as u64;
                let raw = r.get::<_, Option<String>>(1)?.unwrap_or_default();
                Ok((id, raw))
            })?;
            let mut matched_ids = Vec::new();
            for row in rows {
                let (id, raw) = row?;
                let list: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                if list.iter().any(|c| c == client_uuid) {
                    matched_ids.push(id);
                }
            }
            drop(stmt);
            for tid in matched_ids {
                apply_loaded_ping_health_defaults_to_task_clients(
                    &tx,
                    &ping_loss_cfg,
                    &latency_cfg,
                    tid,
                    &[client_uuid.to_string()],
                )
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
            }
        }

        if traffic_cfg.enabled {
            let n = tx.execute(
                "INSERT OR IGNORE INTO traffic_report_notifications
                 (client, enable, daily, weekly, monthly, include_traffic, include_billing)
                 VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    client_uuid,
                    i32::from(traffic_cfg.daily),
                    i32::from(traffic_cfg.weekly),
                    i32::from(traffic_cfg.monthly),
                    i32::from(traffic_cfg.include_traffic),
                    i32::from(traffic_cfg.include_billing),
                ],
            )?;
            traffic_applied = n > 0;
        }
        tx.commit()?;
        Ok(traffic_applied)
    })
}

// Keep unused import clean if config module functions are referenced directly.
#[allow(dead_code)]
fn _keep_config_ref() {
    let _ = config::TRAFFIC_REPORT_DEFAULT_KEY;
}
