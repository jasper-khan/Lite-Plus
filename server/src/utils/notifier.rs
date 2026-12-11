use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveTime, TimeZone, Timelike, Utc};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use crate::database::alert_silence::{
    self, parse_db_dt, KIND_LATENCY as SILENCE_KIND_LATENCY, KIND_OFFLINE as SILENCE_KIND_OFFLINE,
};
use crate::database::clients::{self, ClientService};
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::metricstore::{
    adaptive_baseline_range, latency_comparison_band, round_latency_ms, MetricStoreService,
    PingBaselineCandidate, PingHealthStats, PingLossStats,
};
use crate::database::models::{Client, Record};
use crate::database::notification::{
    self, load_notification_rule_fingerprint, row_to_load_notification, row_to_load_state,
    silence_active, LoadNotification, LoadNotificationState, OfflineNotification,
    PingLossNotification, TrafficReportNotification,
};
use crate::database::notification_defaults::{
    ADAPTIVE_BASELINE_FROZEN, ADAPTIVE_BASELINE_READY, ADAPTIVE_BASELINE_RECOVERY_HOLD,
    ADAPTIVE_BASELINE_WARMING, LATENCY_ALERT_HIGH, LATENCY_ALERT_LOW, LATENCY_ALERT_NORMAL,
};
use crate::database::ping_tasks::adaptive_baseline_fingerprint;
use crate::database::trafficledger::{
    add_beijing_days, apply_adjustment, beijing_day, billable_usage, day_key, SignedUsage,
    TrafficLedgerService, Usage,
};
use crate::utils::corn::{self, CronManager};
use crate::utils::expiry;
use crate::utils::geoip::GeoIpService;
use crate::utils::log;
use crate::utils::message_sender::{
    EventMessage, MessageSenderService, EVENT_ALERT, EVENT_D_REPORT, EVENT_EXPIRE, EVENT_LOGIN,
    EVENT_M_REPORT, EVENT_OFFLINE, EVENT_ONLINE, EVENT_W_REPORT, KIND_EXPIRE, KIND_LOAD,
    KIND_LOGIN, KIND_OFFLINE, KIND_ONLINE, KIND_PING_LATENCY, KIND_PING_LOSS, KIND_TRAFFIC,
    KIND_TRAFFIC_REPORT_DAILY, KIND_TRAFFIC_REPORT_MONTHLY, KIND_TRAFFIC_REPORT_WEEKLY,
};
use crate::utils::timeutil;
use crate::web::agent::AgentHub;

pub const DEFAULT_TRAFFIC_REPORT_TIME: &str = "00:00";
const PING_LOSS_CHECK_INTERVAL_SECS: u64 = 15;
const ADAPTIVE_BASELINE_EWMA_SLOW: f64 = 0.9;
const ADAPTIVE_BASELINE_EWMA_FAST: f64 = 0.1;

pub type AutoRenewalFn =
    Arc<dyn Fn(Client) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrafficReportSendResult {
    pub sent: bool,
    pub client_count: usize,
}

#[derive(Debug, Clone)]
struct ClientOfflineState {
    pending_offline_since: Option<DateTime<Utc>>,
    is_first_connection: bool,
    is_conn_exist: bool,
    connection_id: i64,
}

#[derive(Debug, Clone)]
struct TrafficReminderState {
    step: i32,
    limit: i64,
    limit_type: String,
    updated_at: Instant,
}

pub fn normalize_traffic_report_time(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let parsed = NaiveTime::parse_from_str(trimmed, "%H:%M")
        .map_err(|_| "traffic report time must use HH:mm format".to_string())?;
    if parsed.format("%H:%M").to_string() != trimmed {
        return Err("traffic report time must use HH:mm format".to_string());
    }
    Ok(trimmed.to_string())
}

pub struct NotifierService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    clients: Arc<ClientService>,
    metrics: Arc<MetricStoreService>,
    ledger: Arc<TrafficLedgerService>,
    agent_hub: Arc<AgentHub>,
    geoip: Arc<GeoIpService>,
    cron: Arc<CronManager>,
    sender: Arc<MessageSenderService>,
    suppress_offline: AtomicBool,
    offline_states: Mutex<HashMap<String, Arc<Mutex<ClientOfflineState>>>>,
    load_executing: Mutex<HashSet<u64>>,
    ping_loss_running: tokio::sync::Mutex<()>,
    traffic_cache: Mutex<HashMap<String, TrafficReminderState>>,
    auto_renewal_hook: Mutex<Option<AutoRenewalFn>>,
}

impl NotifierService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        clients: Arc<ClientService>,
        metrics: Arc<MetricStoreService>,
        ledger: Arc<TrafficLedgerService>,
        agent_hub: Arc<AgentHub>,
        geoip: Arc<GeoIpService>,
        cron: Arc<CronManager>,
        sender: Arc<MessageSenderService>,
    ) -> Self {
        Self {
            db,
            config,
            clients,
            metrics,
            ledger,
            agent_hub,
            geoip,
            cron,
            sender,
            suppress_offline: AtomicBool::new(false),
            offline_states: Mutex::new(HashMap::new()),
            load_executing: Mutex::new(HashSet::new()),
            ping_loss_running: tokio::sync::Mutex::new(()),
            traffic_cache: Mutex::new(HashMap::new()),
            auto_renewal_hook: Mutex::new(None),
        }
    }

    pub fn set_auto_renewal_hook(&self, hook: AutoRenewalFn) {
        *self.auto_renewal_hook.lock().unwrap() = Some(hook);
    }

    async fn run_auto_renewal(&self, client: Client) {
        let hook = self.auto_renewal_hook.lock().unwrap().clone();
        if let Some(f) = hook {
            f(client).await;
        }
    }

    // ---- Offline / Online Notifications ----

    pub fn suppress_offline_notifications(&self) {
        self.suppress_offline.store(true, Ordering::SeqCst);
    }

    pub fn resume_offline_notifications(&self) {
        self.suppress_offline.store(false, Ordering::SeqCst);
    }

    fn skip_offline_send(&self, client_id: &str) -> bool {
        if self.suppress_offline.load(Ordering::SeqCst) {
            return true;
        }
        self.agent_hub.is_present(client_id)
    }

    pub fn forget_client(&self, client_id: &str) {
        let removed = self.offline_states.lock().unwrap().remove(client_id);
        if let Some(st) = removed {
            let mut g = st.lock().unwrap();
            g.pending_offline_since = None;
            g.is_conn_exist = false;
            g.connection_id = g.connection_id.wrapping_add(1);
        }
        self.traffic_cache
            .lock()
            .unwrap()
            .remove(&format!("traffic:{client_id}"));
    }

    fn get_or_init_offline_state(&self, client_id: &str) -> Arc<Mutex<ClientOfflineState>> {
        let mut map = self.offline_states.lock().unwrap();
        map.entry(client_id.to_string())
            .or_insert_with(|| {
                Arc::new(Mutex::new(ClientOfflineState {
                    pending_offline_since: None,
                    is_first_connection: true,
                    is_conn_exist: false,
                    connection_id: 0,
                }))
            })
            .clone()
    }

    fn get_offline_config(&self, client_id: &str) -> Option<(OfflineNotification, bool)> {
        if !self
            .config
            .get_bool_no_write(config::NOTIFICATION_ENABLED_KEY, false)
        {
            return None;
        }
        let res = self.db.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO offline_notifications (client, enable, grace_period)
                 VALUES (?1, 0, 180)",
                params![client_id],
            )?;
            conn.query_row(
                "SELECT client, enable, grace_period, last_notified
                 FROM offline_notifications WHERE client = ?1",
                params![client_id],
                |r| {
                    Ok(OfflineNotification {
                        client: r.get(0)?,
                        client_info: None,
                        enable: r.get::<_, i64>(1).unwrap_or(0) != 0,
                        grace_period: r.get::<_, i32>(2).unwrap_or(180),
                        last_notified: r
                            .get::<_, Option<String>>(3)?
                            .and_then(|s| parse_db_dt(&s)),
                    })
                },
            )
            .optional()
        });
        match res {
            Ok(Some(cfg)) => {
                let en = cfg.enable;
                Some((cfg, en))
            }
            _ => None,
        }
    }

    pub fn rebind_online_connection(
        &self,
        client_id: &str,
        ended_conn_id: i64,
        surviving_conn_id: i64,
    ) {
        if client_id.is_empty() {
            return;
        }
        let st = { self.offline_states.lock().unwrap().get(client_id).cloned() };
        let Some(st) = st else {
            return;
        };
        let mut g = st.lock().unwrap();
        if g.connection_id == ended_conn_id || !g.is_conn_exist {
            g.connection_id = surviving_conn_id;
            g.pending_offline_since = None;
            g.is_conn_exist = true;
        }
    }

    pub fn notify_online_async(self: &Arc<Self>, client_id: &str, connection_id: i64) {
        if client_id.is_empty() {
            return;
        }
        let st = self.get_or_init_offline_state(client_id);
        let (notify_online, duplicate) = {
            let mut g = st.lock().unwrap();
            g.connection_id = connection_id;
            if g.is_first_connection {
                g.is_first_connection = false;
                g.pending_offline_since = None;
                g.is_conn_exist = true;
                (false, false)
            } else {
                let was_pending = g.pending_offline_since.is_some();
                g.pending_offline_since = None;
                if was_pending {
                    (false, false)
                } else if g.is_conn_exist {
                    (false, true)
                } else {
                    g.is_conn_exist = true;
                    (true, false)
                }
            }
        };
        let svc = Arc::clone(self);
        let cid = client_id.to_string();
        tokio::spawn(async move {
            svc.finish_online_notification(&cid, connection_id, notify_online, duplicate)
                .await;
        });
    }

    async fn finish_online_notification(
        &self,
        client_id: &str,
        _connection_id: i64,
        notify_online: bool,
        duplicate: bool,
    ) {
        let Ok(Some(client)) = self.clients.get_client_by_uuid(client_id) else {
            return;
        };
        self.run_auto_renewal(client.clone()).await;

        let Some((noti_conf, enabled)) = self.get_offline_config(client_id) else {
            return;
        };
        if !enabled || duplicate || !notify_online {
            return;
        }
        let now = Utc::now();
        let message = noti_conf
            .last_notified
            .filter(|&ts| now >= ts)
            .map(|ts| format!("离线时间：{}", format_chinese_duration(now - ts)))
            .unwrap_or_default();
        if let Err(e) = self
            .sender
            .send_event(EventMessage {
                kind: KIND_ONLINE.to_string(),
                event: EVENT_ONLINE.to_string(),
                clients: vec![client],
                time: now,
                message,
                emoji: "🟢".to_string(),
            })
            .await
        {
            log::error("notifier", &format!("Failed to send online notification: {e}"));
        }
    }

    pub fn offline_notification(self: &Arc<Self>, client_id: &str, ended_connection_id: i64) {
        if self.skip_offline_send(client_id) {
            return;
        }
        let Ok(Some(client)) = self.clients.get_client_by_uuid(client_id) else {
            return;
        };
        let Some((noti_conf, enabled)) = self.get_offline_config(client_id) else {
            return;
        };
        if !enabled {
            return;
        }
        let grace_secs = if noti_conf.grace_period > 0 {
            noti_conf.grace_period as u64
        } else {
            300
        };
        let now = Utc::now();
        let state = self.get_or_init_offline_state(client_id);
        {
            let mut g = state.lock().unwrap();
            if g.pending_offline_since.is_some() || g.connection_id != ended_connection_id {
                return;
            }
            g.pending_offline_since = Some(now);
        }

        let svc = Arc::clone(self);
        let cid = client_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(grace_secs)).await;
            let should_send = {
                let mut g = state.lock().unwrap();
                if g.pending_offline_since.is_none() || g.connection_id != ended_connection_id {
                    false
                } else if svc.skip_offline_send(&cid) {
                    g.pending_offline_since = None;
                    false
                } else {
                    g.pending_offline_since = None;
                    g.is_conn_exist = false;
                    true
                }
            };
            if !should_send {
                return;
            }
            let _ = svc.db.with_conn(|conn| {
                conn.execute(
                    "UPDATE offline_notifications SET last_notified = ?1 WHERE client = ?2",
                    params![now.to_rfc3339(), cid],
                )?;
                Ok(())
            });
            if alert_silence::is_silenced(&svc.db, SILENCE_KIND_OFFLINE, &cid, Utc::now()) {
                return;
            }
            if let Err(e) = svc
                .sender
                .send_event(EventMessage {
                    kind: KIND_OFFLINE.to_string(),
                    event: EVENT_OFFLINE.to_string(),
                    clients: vec![client],
                    time: Utc::now(),
                    message: String::new(),
                    emoji: "🔴".to_string(),
                })
                .await
            {
                log::error(
                    "notifier",
                    &format!("Failed to send offline notification: {e}"),
                );
            }
        });
    }

    // ---- Load Notification Scheduler & Evaluator ----

    pub fn reload_load_notification_schedule(self: &Arc<Self>) -> Result<(), String> {
        let rules = notification::get_all_load_notifications(&self.db)?;
        self.cron.remove_prefix("load-notification:");

        let mut groups: HashMap<i32, Vec<LoadNotification>> = HashMap::new();
        for r in &rules {
            if r.interval <= 0 {
                continue;
            }
            groups.entry(r.interval).or_default().push(r.clone());
        }
        for (interval, list) in groups {
            let svc = Arc::clone(self);
            let spec = corn::every(Duration::from_secs(interval as u64 * 60));
            let name = format!("load-notification:{interval}");
            self.cron.add_job(
                &name,
                &spec,
                false,
                Arc::new(move || {
                    let svc = Arc::clone(&svc);
                    let list = list.clone();
                    Box::pin(async move {
                        for task in list {
                            let svc = Arc::clone(&svc);
                            tokio::spawn(async move {
                                svc.execute_load_notification_task(task).await;
                            });
                        }
                    })
                }),
            )?;
        }

        // Background reconcile without sending notifications (matches Go ReloadLoadNotificationSchedule)
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            let now = Utc::now();
            for task in rules {
                if let Err(e) = svc.evaluate_load_notification_task(&task, now, false).await {
                    log::error(
                        "notifier",
                        &format!("Failed to reconcile load notification {}: {e}", task.id),
                    );
                }
            }
        });
        Ok(())
    }

    async fn execute_load_notification_task(&self, task: LoadNotification) {
        {
            let mut exec = self.load_executing.lock().unwrap();
            if !exec.insert(task.id) {
                return;
            }
        }
        let res = self
            .evaluate_load_notification_task(&task, Utc::now(), true)
            .await;
        self.load_executing.lock().unwrap().remove(&task.id);
        if let Err(e) = res {
            log::error(
                "notifier",
                &format!("Failed to evaluate load notification {}: {e}", task.id),
            );
        }
    }

    pub async fn evaluate_load_notification_task(
        &self,
        task: &LoadNotification,
        now: DateTime<Utc>,
        send_notification: bool,
    ) -> Result<(), String> {
        let window_start = now - ChronoDuration::minutes(task.interval as i64);
        let mut evaluations: Vec<LoadEval> = Vec::with_capacity(task.clients.len());

        for client_uuid in &task.clients {
            let records = match self
                .metrics
                .get_records_by_client_and_time_for_load_type_max_points(
                    client_uuid,
                    window_start,
                    now,
                    &task.metric,
                    0,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    log::error(
                        "notifier",
                        &format!(
                            "Failed to read {} records for {client_uuid} in load notification {}: {e}",
                            task.metric, task.id
                        ),
                    );
                    continue;
                }
            };
            let client_opt = if matches!(task.metric.as_str(), "ram" | "swap" | "disk") {
                match self.clients.get_client_by_uuid(client_uuid) {
                    Ok(Some(c)) => Some(c),
                    _ => continue,
                }
            } else {
                None
            };
            let (active, latest_value, matched) =
                evaluate_metric_threshold(&records, task, client_opt.as_ref());
            evaluations.push(LoadEval {
                client: client_uuid.clone(),
                active,
                latest_value,
                matched_samples: matched as i32,
                total_samples: records.len() as i32,
            });
        }

        let (notify_clients, current) = self.persist_load_evaluations(task, &evaluations, now)?;
        if !current || !send_notification {
            return Ok(());
        }

        let recovery_clients = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT client FROM load_notification_states
                 WHERE notification_id = ?1 AND recovery_pending != 0
                 ORDER BY client ASC",
            )?;
            let rows = stmt.query_map(params![task.id as i64], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;

        let mut errs = Vec::new();
        if !recovery_clients.is_empty() {
            if let Err(e) = self
                .send_load_client_notifications(&recovery_clients, task, now, true)
                .await
            {
                errs.push(e);
            }
        }
        if !notify_clients.is_empty() {
            if let Err(e) = self
                .send_load_client_notifications(&notify_clients, task, now, false)
                .await
            {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    fn persist_load_evaluations(
        &self,
        task: &LoadNotification,
        evals: &[LoadEval],
        now: DateTime<Utc>,
    ) -> Result<(Vec<String>, bool), String> {
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let stored = tx
                .query_row(
                    "SELECT id, name, clients, all_clients, metric, threshold, ratio, interval, last_notified
                     FROM load_notifications WHERE id = ?1",
                    params![task.id as i64],
                    row_to_load_notification,
                )
                .optional()?;
            let Some(stored) = stored else {
                return Ok((Vec::new(), false));
            };
            if stored.name != task.name
                || stored.default_on != task.default_on
                || stored.clients != task.clients
                || stored.metric != task.metric
                || (stored.threshold - task.threshold).abs() > f32::EPSILON
                || (stored.ratio - task.ratio).abs() > f32::EPSILON
                || stored.interval != task.interval
            {
                return Ok((Vec::new(), false));
            }
            let assigned: HashSet<&str> = stored.clients.iter().map(String::as_str).collect();
            let mut existing_states: HashMap<String, LoadNotificationState> = HashMap::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT notification_id, client, rule_fingerprint, alert_active, active_since,
                            last_evaluated_at, latest_value, matched_samples, total_samples, last_notified,
                            recovery_pending, silenced_until, silenced_forever, created_at, updated_at
                     FROM load_notification_states WHERE notification_id = ?1",
                )?;
                let rows = stmt.query_map(params![task.id as i64], row_to_load_state)?;
                for r in rows {
                    let st = r?;
                    existing_states.insert(st.client.clone(), st);
                }
            }
            for c in existing_states.keys() {
                if !assigned.contains(c.as_str()) {
                    tx.execute(
                        "DELETE FROM load_notification_states WHERE notification_id = ?1 AND client = ?2",
                        params![task.id as i64, c],
                    )?;
                }
            }

            let fp = load_notification_rule_fingerprint(&stored);
            let mut notify_clients = Vec::new();
            let now_str = now.to_rfc3339();
            for ev in evals {
                if !assigned.contains(ev.client.as_str()) {
                    continue;
                }
                let prev = existing_states
                    .get(&ev.client)
                    .filter(|p| p.rule_fingerprint == fp);

                let mut last_notified = prev.and_then(|p| p.last_notified);
                let mut recovery_pending = prev.map_or(false, |p| p.recovery_pending);
                let silenced_until = prev.and_then(|p| p.silenced_until);
                let silenced_forever = prev.map_or(false, |p| p.silenced_forever);
                let active_since;

                if ev.active {
                    recovery_pending = false;
                    active_since = prev
                        .filter(|p| p.alert_active)
                        .and_then(|p| p.active_since)
                        .or(Some(now));
                } else {
                    active_since = None;
                    if prev.map_or(false, |p| p.alert_active && p.last_notified.is_some()) {
                        recovery_pending = true;
                    } else if !recovery_pending {
                        last_notified = None;
                    }
                }

                tx.execute(
                    "INSERT INTO load_notification_states (
                        notification_id, client, rule_fingerprint, alert_active, active_since,
                        last_evaluated_at, latest_value, matched_samples, total_samples,
                        last_notified, recovery_pending, silenced_until, silenced_forever,
                        created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
                     ON CONFLICT(notification_id, client) DO UPDATE SET
                        rule_fingerprint = excluded.rule_fingerprint,
                        alert_active = excluded.alert_active,
                        active_since = excluded.active_since,
                        last_evaluated_at = excluded.last_evaluated_at,
                        latest_value = excluded.latest_value,
                        matched_samples = excluded.matched_samples,
                        total_samples = excluded.total_samples,
                        last_notified = excluded.last_notified,
                        recovery_pending = excluded.recovery_pending,
                        silenced_until = excluded.silenced_until,
                        silenced_forever = excluded.silenced_forever,
                        updated_at = excluded.updated_at",
                    params![
                        task.id as i64,
                        ev.client,
                        fp,
                        i32::from(ev.active),
                        active_since.map(|t| t.to_rfc3339()),
                        now_str,
                        ev.latest_value,
                        ev.matched_samples,
                        ev.total_samples,
                        last_notified.map(|t| t.to_rfc3339()),
                        i32::from(recovery_pending),
                        silenced_until.map(|t| t.to_rfc3339()),
                        i32::from(silenced_forever),
                        now_str,
                    ],
                )?;

                let is_silenced = silence_active(silenced_until, silenced_forever, now);
                let prev_ln = prev.and_then(|p| p.last_notified);
                let skip_cd = prev_ln.map_or(false, |ts| {
                    now - ts < ChronoDuration::minutes(stored.interval as i64)
                });
                if ev.active && !is_silenced && !skip_cd {
                    notify_clients.push(ev.client.clone());
                }
            }
            tx.commit()?;
            Ok((notify_clients, true))
        })
    }

    async fn send_load_client_notifications(
        &self,
        client_uuids: &[String],
        task: &LoadNotification,
        now: DateTime<Utc>,
        recovery: bool,
    ) -> Result<(), String> {
        let mut errs = Vec::new();
        let mut alert_sent = false;
        let now_str = now.to_rfc3339();

        for cid in client_uuids {
            let client = match self.clients.get_client_by_uuid(cid) {
                Ok(Some(c)) => c,
                _ => {
                    errs.push(format!("load client {cid} not found"));
                    continue;
                }
            };
            let (emoji, msg) = if recovery {
                ("✅", format!("{} 已恢复", task.name))
            } else {
                ("⚠️", task.name.clone())
            };
            if let Err(e) = self
                .sender
                .send_event(EventMessage {
                    kind: KIND_LOAD.to_string(),
                    event: EVENT_ALERT.to_string(),
                    clients: vec![client],
                    time: now,
                    message: msg,
                    emoji: emoji.to_string(),
                })
                .await
            {
                errs.push(format!("send client {cid}: {e}"));
                continue;
            }
            let upd = self.db.with_conn(|conn| {
                if recovery {
                    conn.execute(
                        "UPDATE load_notification_states
                         SET last_notified = NULL, recovery_pending = 0
                         WHERE notification_id = ?1 AND client = ?2 AND recovery_pending != 0",
                        params![task.id as i64, cid],
                    )
                } else {
                    conn.execute(
                        "UPDATE load_notification_states
                         SET last_notified = ?1
                         WHERE notification_id = ?2 AND client = ?3 AND alert_active != 0",
                        params![now_str, task.id as i64, cid],
                    )
                }
            });
            if let Err(e) = upd {
                errs.push(e);
                continue;
            }
            if !recovery {
                alert_sent = true;
            }
        }
        if alert_sent {
            let _ = self.db.with_conn(|conn| {
                conn.execute(
                    "UPDATE load_notifications SET last_notified = ?1 WHERE id = ?2",
                    params![now_str, task.id as i64],
                )?;
                Ok(())
            });
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    // ---- Ping Loss & Latency Anomaly Evaluator ----

    pub fn init_ping_loss_schedule(self: &Arc<Self>) -> Result<(), String> {
        let svc = Arc::clone(self);
        self.cron.add_job(
            "ping-loss-notification",
            &corn::every(Duration::from_secs(PING_LOSS_CHECK_INTERVAL_SECS)),
            false,
            Arc::new(move || {
                let svc = Arc::clone(&svc);
                Box::pin(async move {
                    svc.check_ping_loss_notifications().await;
                })
            }),
        )
    }

    pub async fn check_ping_loss_notifications(&self) {
        let Ok(_guard) = self.ping_loss_running.try_lock() else {
            return;
        };
        if !self
            .config
            .get_bool_no_write(config::NOTIFICATION_ENABLED_KEY, false)
        {
            return;
        }
        if self.metrics.get_store().is_none() {
            return;
        }
        let notifications = match notification::list_ping_loss_notifications(&self.db) {
            Ok(list) => list.into_iter().filter(|n| n.enable).collect::<Vec<_>>(),
            Err(e) => {
                log::error("notifier", &format!("Failed to load ping loss notifications: {e}"));
                return;
            }
        };
        let now = Utc::now();
        for n in notifications {
            let mut loss_stats = PingLossStats::default();
            let mut loss_action = PingLossAction::None;
            let mut latency_stats = PingHealthStats::default();
            let mut latency_eval = PingLatencyEval {
                notification: n.clone(),
                action: PingLatencyAction::None,
            };
            let mut latency_evaluated = false;
            let mut shared_loaded = false;

            if n.latency_enabled {
                let win_start = now - ChronoDuration::seconds(n.latency_window_seconds as i64);
                if let Ok(stats) = self
                    .metrics
                    .query_ping_health_stats(&n.client, n.task_id, win_start, now)
                    .await
                {
                    latency_stats = stats.clone();
                    shared_loaded = true;
                    if n.loss_enabled && n.window_seconds == n.latency_window_seconds {
                        loss_stats = PingLossStats {
                            total: stats.total,
                            lost: stats.lost,
                        };
                        loss_action = evaluate_ping_loss(&n, &loss_stats, now);
                    }
                    let (prepared, candidate) =
                        self.load_adaptive_baseline_candidate(&n, now).await;
                    let ping_interval = n.task.as_ref().map(|t| t.interval).unwrap_or(60);
                    latency_eval = evaluate_latency_anomaly(
                        prepared,
                        stats,
                        candidate,
                        win_start,
                        now,
                        ping_interval,
                    );
                    latency_evaluated = true;
                }
            }

            if n.loss_enabled && (!shared_loaded || n.window_seconds != n.latency_window_seconds) {
                let win_start = now - ChronoDuration::seconds(n.window_seconds as i64);
                if let Ok(stats) = self
                    .metrics
                    .query_ping_loss_stats(&n.client, n.task_id, win_start, now)
                    .await
                {
                    loss_stats = stats.clone();
                    loss_action = evaluate_ping_loss(&n, &stats, now);
                }
            }

            let need_silence = loss_action.requires_send() || latency_eval.action.requires_send();
            let silenced = if need_silence {
                alert_silence::is_silenced(&self.db, SILENCE_KIND_LATENCY, &n.id.to_string(), now)
            } else {
                false
            };

            let mut loss_sent = true;
            if loss_action.requires_send()
                && !(silenced && loss_action != PingLossAction::Recovery)
            {
                let client = self
                    .clients
                    .get_client_by_uuid(&n.client)
                    .ok()
                    .flatten()
                    .or_else(|| n.client_info.clone())
                    .unwrap_or_else(|| fallback_client(&n.client));
                let emoji = if loss_action == PingLossAction::Recovery {
                    "✅"
                } else {
                    "⚠️"
                };
                if self
                    .sender
                    .send_event(EventMessage {
                        kind: KIND_PING_LOSS.to_string(),
                        event: ping_loss_event_title(loss_action).to_string(),
                        clients: vec![client],
                        time: now,
                        message: format_ping_loss_message(&n, &loss_stats, loss_action),
                        emoji: emoji.to_string(),
                    })
                    .await
                    .is_err()
                {
                    loss_sent = false;
                }
            }

            let mut latency_sent = true;
            if latency_eval.action.requires_send()
                && !(silenced && latency_eval.action != PingLatencyAction::Recovery)
            {
                let client = self
                    .clients
                    .get_client_by_uuid(&n.client)
                    .ok()
                    .flatten()
                    .or_else(|| n.client_info.clone())
                    .unwrap_or_else(|| fallback_client(&n.client));
                let emoji = if latency_eval.action == PingLatencyAction::Recovery {
                    "✅"
                } else {
                    "⚠️"
                };
                if self
                    .sender
                    .send_event(EventMessage {
                        kind: KIND_PING_LATENCY.to_string(),
                        event: ping_latency_event_title(latency_eval.action).to_string(),
                        clients: vec![client],
                        time: now,
                        message: format_ping_latency_message(
                            &latency_eval.notification,
                            &latency_stats,
                            latency_eval.action,
                        ),
                        emoji: emoji.to_string(),
                    })
                    .await
                    .is_err()
                {
                    latency_sent = false;
                }
            }

            let _ = self.persist_ping_health_state(
                &n,
                now,
                loss_action,
                loss_sent,
                &latency_eval,
                latency_evaluated,
                latency_sent,
            );
        }
    }

    async fn load_adaptive_baseline_candidate(
        &self,
        n: &PingLossNotification,
        now: DateTime<Utc>,
    ) -> (PingLossNotification, PingBaselineCandidate) {
        let mut next = n.clone();
        if !next.adaptive_baseline_enabled {
            return (next, PingBaselineCandidate::default());
        }
        let (tt, tg) = next
            .task
            .as_ref()
            .map(|t| (t.task_type.as_str(), t.target.as_str()))
            .unwrap_or(("", ""));
        let fp = adaptive_baseline_fingerprint(
            tt,
            tg,
            next.baseline_window_seconds,
            next.baseline_minimum_samples,
        );
        if !next.adaptive_baseline_fingerprint.is_empty() && next.adaptive_baseline_fingerprint != fp
        {
            reset_latency_identity(&mut next, now, &fp);
        }
        let need_cand = !next.has_adaptive_baseline()
            || next.normalized_adaptive_baseline_status() == ADAPTIVE_BASELINE_WARMING;
        if !need_cand {
            return (next, PingBaselineCandidate::default());
        }
        let (start, end) = adaptive_baseline_range(
            now,
            next.latency_window_seconds,
            next.baseline_window_seconds,
            next.adaptive_baseline_started_at,
        );
        if start >= end {
            return (next, PingBaselineCandidate::default());
        }
        let cand = self
            .metrics
            .query_ping_baseline_candidate(&next.client, next.task_id, start, end)
            .await
            .unwrap_or_default();
        (next, cand)
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_ping_health_state(
        &self,
        prev: &PingLossNotification,
        now: DateTime<Utc>,
        loss_action: PingLossAction,
        loss_sent: bool,
        eval: &PingLatencyEval,
        latency_evaluated: bool,
        latency_sent: bool,
    ) -> Result<(), String> {
        let mut alert_active = prev.alert_active;
        let mut loss_incident_notified = prev.loss_incident_notified;
        let mut last_notified = prev.last_notified;
        let mut changed = false;

        match loss_action {
            PingLossAction::Alert => {
                alert_active = true;
                changed = true;
                if loss_sent {
                    loss_incident_notified = true;
                    last_notified = Some(now);
                } else if !prev.loss_incident_notified {
                    loss_incident_notified = false;
                    last_notified = None;
                }
            }
            PingLossAction::Recovery => {
                if loss_sent {
                    alert_active = false;
                    loss_incident_notified = false;
                    last_notified = Some(now);
                    changed = true;
                }
            }
            PingLossAction::SilentEnd => {
                alert_active = false;
                loss_incident_notified = false;
                changed = true;
            }
            PingLossAction::None => {}
        }

        let mut next = if latency_evaluated {
            changed = true;
            let mut n = eval.notification.clone();
            if eval.action == PingLatencyAction::Recovery && !latency_sent {
                n.latency_alert_state = prev.latency_alert_state.clone();
                n.latency_active_since = prev.latency_active_since;
                n.adaptive_baseline_status = prev.adaptive_baseline_status.clone();
                n.adaptive_baseline_resume_at = prev.adaptive_baseline_resume_at;
                n.adaptive_baseline_ms = prev.adaptive_baseline_ms;
                n.latency_incident_notified = prev.latency_incident_notified;
            }
            if latency_sent && eval.action.requires_send() {
                n.latency_last_notified = Some(now);
                n.latency_incident_notified = eval.action != PingLatencyAction::Recovery;
            } else if eval.action.starts_new_incident() && !latency_sent {
                n.latency_last_notified = None;
                n.latency_incident_notified = false;
            } else if eval.action == PingLatencyAction::SilentEnd {
                n.latency_incident_notified = false;
            }
            n
        } else {
            prev.clone()
        };

        if !changed {
            return Ok(());
        }
        next.alert_active = alert_active;
        next.loss_incident_notified = loss_incident_notified;
        next.last_notified = last_notified;

        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE ping_loss_notifications SET
                    alert_active = ?1, loss_incident_notified = ?2, last_notified = ?3,
                    latency_alert_state = ?4, latency_incident_notified = ?5,
                    latency_active_since = ?6, latency_last_notified = ?7,
                    latency_last_evaluated_at = ?8, latency_latest_average_ms = ?9,
                    latency_successful_samples = ?10, adaptive_baseline_ms = ?11,
                    adaptive_baseline_status = ?12, adaptive_baseline_sample_count = ?13,
                    adaptive_baseline_updated_at = ?14, adaptive_baseline_resume_at = ?15,
                    adaptive_baseline_fingerprint = ?16, adaptive_baseline_started_at = ?17
                 WHERE id = ?18",
                params![
                    i32::from(next.alert_active),
                    i32::from(next.loss_incident_notified),
                    next.last_notified.map(|t| t.to_rfc3339()),
                    next.normalized_latency_alert_state(),
                    i32::from(next.latency_incident_notified),
                    next.latency_active_since.map(|t| t.to_rfc3339()),
                    next.latency_last_notified.map(|t| t.to_rfc3339()),
                    next.latency_last_evaluated_at.map(|t| t.to_rfc3339()),
                    next.latency_latest_average_ms,
                    next.latency_successful_samples,
                    next.adaptive_baseline_ms,
                    next.normalized_adaptive_baseline_status(),
                    next.adaptive_baseline_sample_count,
                    next.adaptive_baseline_updated_at.map(|t| t.to_rfc3339()),
                    next.adaptive_baseline_resume_at.map(|t| t.to_rfc3339()),
                    next.adaptive_baseline_fingerprint,
                    next.adaptive_baseline_started_at.map(|t| t.to_rfc3339()),
                    prev.id as i64,
                ],
            )?;
            Ok(())
        })
    }

    // ---- Traffic Threshold Checker ----

    pub async fn check_traffic(&self) {
        if let Err(e) = self.clients.persist_traffic_display_fields() {
            log::error(
                "notifier",
                &format!("failed to persist traffic cycle display fields: {e}"),
            );
        }
        let reports = self.agent_hub.get_latest_reports();
        if reports.is_empty() {
            return;
        }
        let start_threshold = self
            .config
            .get_value(config::TRAFFIC_LIMIT_PERCENTAGE_KEY)
            .ok()
            .flatten()
            .and_then(|v| v.as_f64())
            .unwrap_or(80.0);
        if start_threshold <= 0.0 {
            return;
        }
        let mut step = self
            .config
            .get_value(config::TRAFFIC_REMINDER_STEP_KEY)
            .ok()
            .flatten()
            .and_then(|v| v.as_f64())
            .unwrap_or(5.0);
        if !(1.0..=100.0).contains(&step) {
            step = 5.0;
        }
        let Ok(all_clients) = self.clients.get_all_client_basic_info() else {
            return;
        };
        let now = Utc::now();
        let Ok((calibrated, unavailable)) = self
            .ledger
            .current_calibrated_cycle_state(&self.metrics, now)
            .await
        else {
            return;
        };

        for c in all_clients {
            if unavailable.contains(&c.uuid) {
                continue;
            }
            let Some(rep) = reports.get(&c.uuid) else {
                continue;
            };
            let (up, down) = if let Some(cal) = calibrated.get(&c.uuid) {
                (cal.up, cal.down)
            } else {
                (rep.network.total_up, rep.network.total_down)
            };
            let (limit, type_name) = clients::effective_traffic_limit(c.clone(), now);
            let used = billable_usage(&type_name, up, down);
            if limit <= 0 || used <= 0 {
                continue;
            }
            let pct = used as f64 / limit as f64 * 100.0;
            let key = format!("traffic:{}", c.uuid);
            let cur_step = match next_traffic_reminder_percent(pct, start_threshold, step) {
                Some(s) => s,
                None => continue,
            };
            let should_send = {
                let mut cache = self.traffic_cache.lock().unwrap();
                let entry = cache.entry(key).or_insert_with(|| TrafficReminderState {
                    step: 0,
                    limit,
                    limit_type: type_name.clone(),
                    updated_at: Instant::now(),
                });
                if entry.updated_at.elapsed() > Duration::from_secs(30 * 86400)
                    || entry.limit != limit
                    || entry.limit_type != type_name
                {
                    entry.step = 0;
                    entry.limit = limit;
                    entry.limit_type = type_name.clone();
                }
                if cur_step < entry.step {
                    entry.step = 0;
                }
                if cur_step > entry.step {
                    entry.step = cur_step;
                    entry.updated_at = Instant::now();
                    true
                } else {
                    false
                }
            };
            if should_send {
                let msg = format!(
                    "used {}% ({} / {}), type={}",
                    cur_step,
                    human_bytes(used),
                    human_bytes(limit),
                    type_name
                );
                let _ = self
                    .sender
                    .send_event(EventMessage {
                        kind: KIND_TRAFFIC.to_string(),
                        event: "Traffic".to_string(),
                        clients: vec![c],
                        time: Utc::now(),
                        message: msg,
                        emoji: "⚠️".to_string(),
                    })
                    .await;
            }
        }
    }

    // ---- Traffic Reports (Daily / Weekly / Monthly Beijing) ----

    pub fn init_traffic_report_schedule(self: &Arc<Self>) {
        if let Err(e) = self.reload_traffic_report_schedule() {
            log::error(
                "notifier",
                &format!("Failed to register traffic report schedules: {e}"),
            );
        }
        let ledger = Arc::clone(&self.ledger);
        let metrics = Arc::clone(&self.metrics);
        let _ = self.cron.add_job(
            "traffic-ledger-maintenance",
            "@every 1h",
            true,
            Arc::new(move || {
                let ledger = Arc::clone(&ledger);
                let metrics = Arc::clone(&metrics);
                Box::pin(async move {
                    if let Err(e) = ledger.maintain(&metrics, Utc::now()).await {
                        log::error("notifier", &format!("Failed to maintain traffic ledger: {e}"));
                    }
                })
            }),
        );
    }

    pub fn reload_traffic_report_schedule(self: &Arc<Self>) -> Result<(), String> {
        let raw = self
            .config
            .get_string_no_write(config::TRAFFIC_REPORT_TIME_KEY, DEFAULT_TRAFFIC_REPORT_TIME);
        let norm = normalize_traffic_report_time(&raw)?;
        let parsed = NaiveTime::parse_from_str(&norm, "%H:%M").map_err(|e| e.to_string())?;
        let (hour, minute) = (parsed.hour(), parsed.minute());
        let bj = timeutil::beijing_offset();

        let jobs = [
            ("traffic-report-daily", format!("0 {minute} {hour} * * *"), (true, false, false)),
            ("traffic-report-weekly", format!("0 {minute} {hour} * * 1"), (false, true, false)),
            ("traffic-report-monthly", format!("0 {minute} {hour} 1 * *"), (false, false, true)),
        ];
        for (name, spec, (d, w, m)) in jobs {
            let svc = Arc::clone(self);
            self.cron.add_job_in_offset(
                name,
                &spec,
                bj,
                false,
                Arc::new(move || {
                    let svc = Arc::clone(&svc);
                    Box::pin(async move {
                        if let Err(e) = svc.send_traffic_report(d, w, m, false).await {
                            log::error(
                                "notifier",
                                &format!("Failed to send scheduled traffic report: {e}"),
                            );
                        }
                    })
                }),
            )?;
        }
        Ok(())
    }

    pub async fn send_daily_traffic_report_now(&self) -> Result<TrafficReportSendResult, String> {
        self.send_traffic_report(true, false, false, true).await
    }

    pub async fn send_traffic_report(
        &self,
        daily: bool,
        weekly: bool,
        monthly: bool,
        current_daily: bool,
    ) -> Result<TrafficReportSendResult, String> {
        let mut result = TrafficReportSendResult::default();
        if !self
            .config
            .get_bool_no_write(config::NOTIFICATION_ENABLED_KEY, false)
        {
            return Err("notifications are disabled".to_string());
        }
        let now = Utc::now();
        let (event_type, label, suffix, emoji) = if daily {
            (
                EVENT_D_REPORT,
                "daily",
                if current_daily { "今日流量" } else { "昨日流量" },
                "📊",
            )
        } else if weekly {
            (EVENT_W_REPORT, "weekly", "上周流量", "📈")
        } else if monthly {
            (EVENT_M_REPORT, "monthly", "上个月流量", "📅")
        } else {
            return Err("traffic report cadence is required".to_string());
        };

        let (start, end) = if current_daily {
            let start_day = beijing_day(now);
            (start_day, now)
        } else {
            previous_traffic_report_range(now, label)
        };

        let notifications: Vec<TrafficReportNotification> =
            notification::list_traffic_report_notifications(&self.db)?
                .into_iter()
                .filter(|n| {
                    n.enable
                        && ((daily && n.daily) || (weekly && n.weekly) || (monthly && n.monthly))
                })
                .collect();
        if notifications.is_empty() {
            return Ok(result);
        }
        let uuids: Vec<String> = notifications.iter().map(|n| n.client.clone()).collect();
        let client_list = self.clients.get_client_basic_info_by_uuids(&uuids)?;
        let by_client: HashMap<String, TrafficReportNotification> = notifications
            .into_iter()
            .map(|n| (n.client.clone(), n))
            .collect();

        let targets: Vec<(Client, TrafficReportNotification)> = client_list
            .into_iter()
            .filter_map(|c| by_client.get(&c.uuid).cloned().map(|n| (c, n)))
            .collect();

        let ledger_start = beijing_day(start);
        let ledger_end = beijing_day(end + ChronoDuration::nanoseconds(1));

        if !current_daily {
            let ids: Vec<String> = targets
                .iter()
                .filter(|(c, n)| n.include_traffic || (n.include_billing && c.price > 0.0))
                .map(|(c, _)| c.uuid.clone())
                .collect();
            if !ids.is_empty() {
                self.ledger
                    .ensure_range(&self.metrics, &ids, ledger_start, ledger_end)
                    .await?;
            }
        }

        let mut lines = Vec::new();
        let mut event_clients = Vec::new();
        let mut last_client_error: Option<String> = None;
        let mut total_up = 0i64;
        let mut total_down = 0i64;
        let mut total_billed = 0i64;
        let mut include_traffic_total = false;
        let mut include_billing_total = false;

        for (client, noti) in targets {
            let has_content = noti.include_traffic || (noti.include_billing && client.price > 0.0);
            if !has_content {
                continue;
            }
            let usage_res: Result<Usage, String> = if current_daily {
                match self
                    .ledger
                    .metric_usage(&self.metrics, &client.uuid, start, end)
                    .await
                {
                    Ok(raw) => {
                        let next_day = add_beijing_days(ledger_start, 1);
                        let key = format!("{}\0{}", client.uuid, day_key(ledger_start));
                        match self.ledger.daily_adjustments(ledger_start, next_day) {
                            Ok(m) => Ok(apply_adjustment(
                                raw,
                                m.get(&key).copied().unwrap_or_default(),
                            )),
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            } else {
                match self.ledger.sum_range(&client.uuid, ledger_start, ledger_end) {
                    Ok(raw) => match self.ledger.daily_adjustments(ledger_start, ledger_end) {
                        Ok(adj_map) => {
                            let prefix = format!("{}\0", client.uuid);
                            let mut total_adj = SignedUsage::default();
                            for (k, a) in &adj_map {
                                if k.starts_with(&prefix) {
                                    total_adj.up += a.up;
                                    total_adj.down += a.down;
                                }
                            }
                            Ok(apply_adjustment(raw, total_adj))
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            };
            let usage = match usage_res {
                Ok(u) => u,
                Err(e) => {
                    log::error(
                        "notifier",
                        &format!(
                            "Failed to compute traffic for client {} ({label}): {e}",
                            client.uuid
                        ),
                    );
                    last_client_error = Some(e);
                    continue;
                }
            };

            let line = format_traffic_report_line(
                &client,
                suffix,
                usage,
                noti.include_traffic,
                noti.include_billing,
            );
            if line.is_empty() {
                continue;
            }
            if noti.include_traffic {
                total_up += usage.up;
                total_down += usage.down;
                include_traffic_total = true;
            }
            if noti.include_billing && client.price > 0.0 {
                let rule = traffic_billing_rule(&client);
                total_billed += billable_usage(rule, usage.up, usage.down);
                include_billing_total = true;
            }
            lines.push(line);
            event_clients.push(client);
        }

        if lines.is_empty() {
            if let Some(err) = last_client_error {
                return Err(format!("compute traffic report: {err}"));
            }
            return Ok(result);
        }
        let mut total_parts = Vec::new();
        if include_traffic_total {
            total_parts.push(format!("上行 {}", human_bytes(total_up)));
            total_parts.push(format!("下行 {}", human_bytes(total_down)));
        }
        if include_billing_total {
            total_parts.push(format!("计费流量 {}", human_bytes(total_billed)));
        }
        if !total_parts.is_empty() {
            lines.push(format!("总计：{}", total_parts.join("，")));
        }

        let kind = match event_type {
            EVENT_W_REPORT => KIND_TRAFFIC_REPORT_WEEKLY,
            EVENT_M_REPORT => KIND_TRAFFIC_REPORT_MONTHLY,
            _ => KIND_TRAFFIC_REPORT_DAILY,
        };
        self.sender
            .send_event(EventMessage {
                kind: kind.to_string(),
                event: event_type.to_string(),
                clients: event_clients.clone(),
                time: now,
                message: lines.join("\n"),
                emoji: emoji.to_string(),
            })
            .await
            .map_err(|e| format!("send {label} traffic report: {e}"))?;

        result.sent = true;
        result.client_count = event_clients.len();
        Ok(result)
    }

    // ---- Expiry & Auto-Renewal ----

    pub async fn check_auto_renewal_scheduled_work(&self) {
        let Ok(list) = self.clients.get_all_client_basic_info() else {
            return;
        };
        for client in list {
            self.run_auto_renewal(client).await;
        }
    }

    pub async fn check_expire(&self) {
        let enabled = self
            .config
            .get_bool_no_write(config::EXPIRE_NOTIFICATION_ENABLED_KEY, false);
        let lead_days = self
            .config
            .get_i64_no_write(config::EXPIRE_NOTIFICATION_LEAD_DAYS_KEY, 7);
        let Ok(list) = self.clients.get_all_client_basic_info() else {
            return;
        };
        let now = Utc::now();

        if enabled {
            let mut msg = String::new();
            let threshold = now + ChronoDuration::days(lead_days);
            for client in &list {
                if !expiry::is_finite(client.expired_at) {
                    continue;
                }
                let Some(exp) = client.expired_at else {
                    continue;
                };
                if exp <= now || exp > threshold {
                    continue;
                }
                let days_left = expiry::remaining_days_ceil(exp, now);
                let until = expiry::format_local_display(exp, &client.expiry_timezone);
                msg.push_str(&format!("• {} ({}d) {}\n", client.name, days_left, until));
            }
            if !msg.is_empty() {
                let _ = self
                    .sender
                    .send_event(EventMessage {
                        kind: KIND_EXPIRE.to_string(),
                        event: EVENT_EXPIRE.to_string(),
                        clients: Vec::new(),
                        time: Utc::now(),
                        message: msg,
                        emoji: "⏳".to_string(),
                    })
                    .await;
            }
        }
        for client in list {
            self.run_auto_renewal(client).await;
        }
    }

    // ---- Login Notification ----

    pub async fn send_login_notification(&self, _username: &str, method: &str, ip: &str, ua: &str) {
        if !self
            .config
            .get_bool_no_write(config::LOGIN_NOTIFICATION_KEY, false)
        {
            return;
        }
        let loc = match ip.trim().parse::<std::net::IpAddr>() {
            Ok(addr) => self
                .geoip
                .get_geo_info(addr)
                .await
                .ok()
                .flatten()
                .map(|info| info.name)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string()),
            Err(_) => "unknown".to_string(),
        };
        let msg = format!("{method}: {ip} ({loc})\n{ua}");
        let _ = self
            .sender
            .send_event(EventMessage {
                kind: KIND_LOGIN.to_string(),
                event: EVENT_LOGIN.to_string(),
                clients: Vec::new(),
                time: Utc::now(),
                message: msg,
                emoji: "🔑".to_string(),
            })
            .await;
    }
}

// ---- Pure Evaluation Helpers (1:1 with Go) ----

struct LoadEval {
    client: String,
    active: bool,
    latest_value: f64,
    matched_samples: i32,
    total_samples: i32,
}

fn evaluate_metric_threshold(
    records: &[Record],
    task: &LoadNotification,
    client: Option<&Client>,
) -> (bool, f64, usize) {
    if records.is_empty() {
        return (false, 0.0, 0);
    }
    let min_req = ((records.len() as f64) * (task.ratio as f64)).ceil() as usize;
    let min_req = min_req.max(1);
    let mut exceeded = 0usize;
    for r in records {
        if get_metric_value(r, &task.metric, client) >= task.threshold {
            exceeded += 1;
        }
    }
    let latest = get_metric_value(records.last().unwrap(), &task.metric, client) as f64;
    (exceeded >= min_req, latest, exceeded)
}

fn get_metric_value(record: &Record, metric: &str, client: Option<&Client>) -> f32 {
    match metric {
        "cpu" => record.cpu,
        "gpu" => record.gpu,
        "net_in" | "netin" => bytes_per_sec_to_mbps(record.net_in),
        "net_out" | "netout" => bytes_per_sec_to_mbps(record.net_out),
        "ram" => client
            .filter(|c| c.mem_total > 0)
            .map(|c| record.ram as f32 / c.mem_total as f32 * 100.0)
            .unwrap_or(0.0),
        "swap" => client
            .filter(|c| c.swap_total > 0)
            .map(|c| record.swap as f32 / c.swap_total as f32 * 100.0)
            .unwrap_or(0.0),
        "load" => record.load,
        "temp" => record.temp,
        "disk" => client
            .filter(|c| c.disk_total > 0)
            .map(|c| record.disk as f32 / c.disk_total as f32 * 100.0)
            .unwrap_or(0.0),
        _ => 0.0,
    }
}

fn bytes_per_sec_to_mbps(bps: i64) -> f32 {
    if bps <= 0 {
        0.0
    } else {
        (bps as f64 * 8.0 / 1_000_000.0) as f32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PingLossAction {
    None,
    Alert,
    Recovery,
    SilentEnd,
}

impl PingLossAction {
    fn requires_send(self) -> bool {
        matches!(self, PingLossAction::Alert | PingLossAction::Recovery)
    }
}

fn evaluate_ping_loss(
    n: &PingLossNotification,
    stats: &PingLossStats,
    now: DateTime<Utc>,
) -> PingLossAction {
    if !n.enable || !n.loss_enabled || stats.total < n.minimum_samples as i64 {
        return PingLossAction::None;
    }
    if stats.loss_rate() <= n.loss_threshold {
        if !n.alert_active {
            return PingLossAction::None;
        }
        return if n.loss_incident_notified {
            PingLossAction::Recovery
        } else {
            PingLossAction::SilentEnd
        };
    }
    if n.alert_active {
        if let Some(ln) = n.last_notified {
            if now < ln + ChronoDuration::seconds(n.cooldown_seconds as i64) {
                return PingLossAction::None;
            }
        }
    }
    PingLossAction::Alert
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PingLatencyAction {
    None,
    AlertHigh,
    AlertLow,
    Persist,
    Recovery,
    FlipHigh,
    FlipLow,
    SilentEnd,
}

impl PingLatencyAction {
    fn requires_send(self) -> bool {
        matches!(
            self,
            PingLatencyAction::AlertHigh
                | PingLatencyAction::AlertLow
                | PingLatencyAction::Persist
                | PingLatencyAction::Recovery
                | PingLatencyAction::FlipHigh
                | PingLatencyAction::FlipLow
        )
    }

    fn starts_new_incident(self) -> bool {
        matches!(
            self,
            PingLatencyAction::AlertHigh
                | PingLatencyAction::AlertLow
                | PingLatencyAction::FlipHigh
                | PingLatencyAction::FlipLow
        )
    }
}

struct PingLatencyEval {
    notification: PingLossNotification,
    action: PingLatencyAction,
}

fn latency_thresholds(n: &PingLossNotification) -> (f64, f64, bool) {
    if n.adaptive_baseline_enabled {
        let Some(base) = n.adaptive_baseline_ms.filter(|&v| v > 0.0) else {
            return (0.0, 0.0, false);
        };
        let baseline = round_latency_ms(base);
        let raw_low = baseline * (1.0 - n.adaptive_lower_deviation_percent / 100.0);
        let raw_high = baseline * (1.0 + n.adaptive_upper_deviation_percent / 100.0);
        return latency_comparison_band(raw_low, raw_high, baseline);
    }
    let anchor = (n.low_latency_threshold_ms + n.high_latency_threshold_ms) / 2.0;
    latency_comparison_band(
        n.low_latency_threshold_ms,
        n.high_latency_threshold_ms,
        anchor,
    )
}

fn latency_window_covered(
    stats: &PingHealthStats,
    window_start: DateTime<Utc>,
    now: DateTime<Utc>,
    n: &PingLossNotification,
    ping_interval_secs: i32,
) -> bool {
    let mut required = n.latency_minimum_samples.max(1);
    if ping_interval_secs > 0 && n.latency_window_seconds > 0 {
        let expected = n.latency_window_seconds / ping_interval_secs;
        let covered = (expected as f64 * 0.8).ceil() as i32;
        if covered > required {
            required = covered;
        }
    }
    if stats.successful < required as i64 {
        return false;
    }
    let (Some(first), Some(last)) = (stats.first_successful_at, stats.last_successful_at) else {
        return false;
    };
    let tol_secs = if ping_interval_secs > 0 {
        (2 * ping_interval_secs as i64).max(30)
    } else {
        30
    };
    let tol = ChronoDuration::seconds(tol_secs);
    first <= window_start + tol && last >= now - tol
}

fn latency_average_inside(stats: &PingHealthStats, low: f64, high: f64) -> bool {
    if !stats.has_latency {
        return false;
    }
    if stats.average_latency_ms == 0.0 {
        return true;
    }
    stats.average_latency_ms > low && stats.average_latency_ms < high
}

fn latency_extrema_inside(stats: &PingHealthStats, low: f64, high: f64) -> bool {
    if stats.min_latency_ms > 0.0 && stats.min_latency_ms <= low {
        return false;
    }
    if stats.max_latency_ms > 0.0 && stats.max_latency_ms >= high {
        return false;
    }
    true
}

fn latency_clean_for_baseline(
    stats: &PingHealthStats,
    window_start: DateTime<Utc>,
    now: DateTime<Utc>,
    n: &PingLossNotification,
    ping_interval_secs: i32,
    low: f64,
    high: f64,
) -> bool {
    latency_window_covered(stats, window_start, now, n, ping_interval_secs)
        && latency_average_inside(stats, low, high)
        && latency_extrema_inside(stats, low, high)
}

fn reset_latency_identity(next: &mut PingLossNotification, now: DateTime<Utc>, fp: &str) {
    next.latency_alert_state = LATENCY_ALERT_NORMAL.to_string();
    next.latency_incident_notified = false;
    next.latency_active_since = None;
    next.latency_last_notified = None;
    next.adaptive_baseline_ms = None;
    next.adaptive_baseline_status = ADAPTIVE_BASELINE_WARMING.to_string();
    next.adaptive_baseline_sample_count = 0;
    next.adaptive_baseline_updated_at = None;
    next.adaptive_baseline_resume_at = None;
    next.adaptive_baseline_fingerprint = fp.to_string();
    next.adaptive_baseline_started_at = Some(now);
}

fn evaluate_latency_anomaly(
    mut next: PingLossNotification,
    mut stats: PingHealthStats,
    candidate: PingBaselineCandidate,
    window_start: DateTime<Utc>,
    now: DateTime<Utc>,
    ping_interval_secs: i32,
) -> PingLatencyEval {
    if !next.enable || !next.latency_enabled {
        return PingLatencyEval {
            notification: next,
            action: PingLatencyAction::None,
        };
    }

    if next.adaptive_baseline_enabled {
        let (tt, tg) = next
            .task
            .as_ref()
            .map(|t| (t.task_type.as_str(), t.target.as_str()))
            .unwrap_or(("", ""));
        let fp = adaptive_baseline_fingerprint(
            tt,
            tg,
            next.baseline_window_seconds,
            next.baseline_minimum_samples,
        );
        if !next.adaptive_baseline_fingerprint.is_empty() && next.adaptive_baseline_fingerprint != fp
        {
            reset_latency_identity(&mut next, now, &fp);
            return PingLatencyEval {
                notification: next,
                action: PingLatencyAction::None,
            };
        }
        next.adaptive_baseline_fingerprint = fp;
        // Repair stuck frozen baseline
        if next.has_adaptive_baseline()
            && next.normalized_latency_alert_state() == LATENCY_ALERT_NORMAL
            && next.normalized_adaptive_baseline_status() == ADAPTIVE_BASELINE_FROZEN
        {
            let win = if next.latency_window_seconds >= 60 {
                next.latency_window_seconds
            } else {
                300
            };
            next.adaptive_baseline_status = ADAPTIVE_BASELINE_RECOVERY_HOLD.to_string();
            next.adaptive_baseline_resume_at = Some(now + ChronoDuration::seconds(win as i64));
        }
        if !next.has_adaptive_baseline()
            || next.normalized_adaptive_baseline_status() == ADAPTIVE_BASELINE_WARMING
        {
            let med = round_latency_ms(candidate.median_ms);
            if candidate.successful >= next.baseline_minimum_samples as i64 && med > 0.0 {
                next.adaptive_baseline_ms = Some(med);
                next.adaptive_baseline_status = ADAPTIVE_BASELINE_READY.to_string();
                next.adaptive_baseline_sample_count = candidate.successful as i32;
                next.adaptive_baseline_updated_at = Some(now);
            } else {
                next.adaptive_baseline_status = ADAPTIVE_BASELINE_WARMING.to_string();
                next.adaptive_baseline_sample_count = candidate.successful as i32;
                return PingLatencyEval {
                    notification: next,
                    action: PingLatencyAction::None,
                };
            }
        }
    }

    stats.average_latency_ms = round_latency_ms(stats.average_latency_ms);
    stats.min_latency_ms = round_latency_ms(stats.min_latency_ms);
    stats.max_latency_ms = round_latency_ms(stats.max_latency_ms);
    if stats.successful < next.latency_minimum_samples as i64
        || !stats.has_latency
        || stats.average_latency_ms < 0.0
    {
        return PingLatencyEval {
            notification: next,
            action: PingLatencyAction::None,
        };
    }

    let (low, high, ok) = latency_thresholds(&next);
    if !ok {
        return PingLatencyEval {
            notification: next,
            action: PingLatencyAction::None,
        };
    }

    next.latency_latest_average_ms = stats.average_latency_ms;
    next.latency_successful_samples = stats.successful as i32;
    next.latency_last_evaluated_at = Some(now);

    let above = stats.average_latency_ms > 0.0 && stats.average_latency_ms >= high;
    let below = stats.average_latency_ms > 0.0 && stats.average_latency_ms <= low;
    let recovered = latency_window_covered(&stats, window_start, now, &next, ping_interval_secs)
        && latency_average_inside(&stats, low, high);
    let cd_elapsed = next.latency_last_notified.map_or(true, |ts| {
        now >= ts + ChronoDuration::seconds(next.latency_cooldown_seconds as i64)
    });

    let mut action = PingLatencyAction::None;
    match next.normalized_latency_alert_state() {
        LATENCY_ALERT_NORMAL => {
            if above {
                action = PingLatencyAction::AlertHigh;
                next.latency_alert_state = LATENCY_ALERT_HIGH.to_string();
                next.latency_incident_notified = false;
                next.latency_active_since = Some(now);
                if next.adaptive_baseline_enabled {
                    next.adaptive_baseline_status = ADAPTIVE_BASELINE_FROZEN.to_string();
                    next.adaptive_baseline_resume_at = None;
                }
            } else if below {
                action = PingLatencyAction::AlertLow;
                next.latency_alert_state = LATENCY_ALERT_LOW.to_string();
                next.latency_incident_notified = false;
                next.latency_active_since = Some(now);
                if next.adaptive_baseline_enabled {
                    next.adaptive_baseline_status = ADAPTIVE_BASELINE_FROZEN.to_string();
                    next.adaptive_baseline_resume_at = None;
                }
            }
        }
        LATENCY_ALERT_HIGH => {
            if below {
                action = PingLatencyAction::FlipLow;
                next.latency_alert_state = LATENCY_ALERT_LOW.to_string();
                next.latency_incident_notified = false;
                next.latency_active_since = Some(now);
                if next.adaptive_baseline_enabled {
                    next.adaptive_baseline_status = ADAPTIVE_BASELINE_FROZEN.to_string();
                }
            } else if recovered {
                action = if next.latency_incident_notified {
                    PingLatencyAction::Recovery
                } else {
                    PingLatencyAction::SilentEnd
                };
                apply_latency_recovery(&mut next, now);
                next.latency_incident_notified = false;
            } else if above && cd_elapsed {
                action = if next.latency_last_notified.is_none() {
                    PingLatencyAction::AlertHigh
                } else {
                    PingLatencyAction::Persist
                };
            }
        }
        LATENCY_ALERT_LOW => {
            if above {
                action = PingLatencyAction::FlipHigh;
                next.latency_alert_state = LATENCY_ALERT_HIGH.to_string();
                next.latency_incident_notified = false;
                next.latency_active_since = Some(now);
                if next.adaptive_baseline_enabled {
                    next.adaptive_baseline_status = ADAPTIVE_BASELINE_FROZEN.to_string();
                }
            } else if recovered {
                action = if next.latency_incident_notified {
                    PingLatencyAction::Recovery
                } else {
                    PingLatencyAction::SilentEnd
                };
                apply_latency_recovery(&mut next, now);
                next.latency_incident_notified = false;
            } else if below && cd_elapsed {
                action = if next.latency_last_notified.is_none() {
                    PingLatencyAction::AlertLow
                } else {
                    PingLatencyAction::Persist
                };
            }
        }
        _ => {}
    }

    if next.normalized_latency_alert_state() == LATENCY_ALERT_NORMAL
        && next.adaptive_baseline_enabled
        && next.has_adaptive_baseline()
    {
        let st = next.normalized_adaptive_baseline_status();
        if st != ADAPTIVE_BASELINE_FROZEN && st != ADAPTIVE_BASELINE_WARMING {
            let mut allow_update = true;
            if st == ADAPTIVE_BASELINE_RECOVERY_HOLD {
                if next.adaptive_baseline_resume_at.map_or(false, |r| now < r)
                    || !latency_clean_for_baseline(
                        &stats,
                        window_start,
                        now,
                        &next,
                        ping_interval_secs,
                        low,
                        high,
                    )
                {
                    allow_update = false;
                } else {
                    next.adaptive_baseline_status = ADAPTIVE_BASELINE_READY.to_string();
                    next.adaptive_baseline_resume_at = None;
                }
            }
            if allow_update
                && latency_clean_for_baseline(
                    &stats,
                    window_start,
                    now,
                    &next,
                    ping_interval_secs,
                    low,
                    high,
                )
                && next.adaptive_baseline_updated_at.map_or(true, |u| {
                    now >= u + ChronoDuration::seconds(next.latency_window_seconds as i64)
                })
            {
                if let Some(cur) = next.adaptive_baseline_ms {
                    let updated = round_latency_ms(
                        cur * ADAPTIVE_BASELINE_EWMA_SLOW
                            + stats.average_latency_ms * ADAPTIVE_BASELINE_EWMA_FAST,
                    );
                    next.adaptive_baseline_ms = Some(updated);
                    next.adaptive_baseline_updated_at = Some(now);
                    next.adaptive_baseline_sample_count = stats.successful as i32;
                    next.adaptive_baseline_status = ADAPTIVE_BASELINE_READY.to_string();
                }
            }
        }
    }

    PingLatencyEval {
        notification: next,
        action,
    }
}

fn apply_latency_recovery(next: &mut PingLossNotification, now: DateTime<Utc>) {
    next.latency_alert_state = LATENCY_ALERT_NORMAL.to_string();
    next.latency_active_since = None;
    if !next.adaptive_baseline_enabled || !next.has_adaptive_baseline() {
        return;
    }
    next.adaptive_baseline_status = ADAPTIVE_BASELINE_RECOVERY_HOLD.to_string();
    next.adaptive_baseline_resume_at =
        Some(now + ChronoDuration::seconds(next.latency_window_seconds as i64));
}

fn ping_loss_event_title(action: PingLossAction) -> &'static str {
    if action == PingLossAction::Recovery {
        "延迟监测告警 · 丢包恢复"
    } else {
        "延迟监测告警 · 丢包异常"
    }
}

fn ping_latency_event_title(action: PingLatencyAction) -> &'static str {
    if action == PingLatencyAction::Recovery {
        "延迟监测告警 · 延迟恢复"
    } else {
        "延迟监测告警 · 延迟异常"
    }
}

fn format_ping_loss_window(seconds: i32) -> String {
    if seconds % 3600 == 0 {
        format!("{} 小时", seconds / 3600)
    } else if seconds % 60 == 0 {
        format!("{} 分钟", seconds / 60)
    } else {
        format!("{seconds} 秒")
    }
}

fn format_ping_loss_message(
    n: &PingLossNotification,
    stats: &PingLossStats,
    action: PingLossAction,
) -> String {
    let client_name = n
        .client_info
        .as_ref()
        .map(|c| c.name.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(&n.client);
    let task_name = n
        .task
        .as_ref()
        .map(|t| t.name.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("未命名任务");
    let target = n
        .task
        .as_ref()
        .map(|t| t.target.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    format!(
        "{}\n服务器：{client_name}\n检测任务：{task_name}\n检测目标：{target}\n统计窗口：最近 {}\n丢包：{:.2}%（{}/{}）\n告警阈值：{:.2}%",
        ping_loss_event_title(action),
        format_ping_loss_window(n.window_seconds),
        stats.loss_rate(),
        stats.lost,
        stats.total,
        n.loss_threshold,
    )
}

fn format_ping_latency_message(
    n: &PingLossNotification,
    stats: &PingHealthStats,
    action: PingLatencyAction,
) -> String {
    let client_name = n
        .client_info
        .as_ref()
        .map(|c| c.name.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(&n.client);
    let task_name = n
        .task
        .as_ref()
        .map(|t| t.name.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("未命名任务");
    let target = n
        .task
        .as_ref()
        .map(|t| t.target.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let (low, high, _) = latency_thresholds(n);
    let heading = match action {
        PingLatencyAction::Recovery => "延迟监测告警 · 延迟恢复",
        PingLatencyAction::FlipHigh => "延迟监测告警 · 由过低转为过高",
        PingLatencyAction::FlipLow => "延迟监测告警 · 由过高转为过低",
        PingLatencyAction::Persist => {
            if n.normalized_latency_alert_state() == LATENCY_ALERT_LOW {
                "延迟监测告警 · 延迟过低仍在持续"
            } else {
                "延迟监测告警 · 延迟过高仍在持续"
            }
        }
        _ => ping_latency_event_title(action),
    };
    let mode = if n.adaptive_baseline_enabled {
        "自适应基线"
    } else {
        "固定阈值"
    };
    let mut lines = vec![
        heading.to_string(),
        format!("服务器：{client_name}"),
        format!("检测任务：{task_name}"),
        format!("检测目标：{target}"),
        format!("判定模式：{mode}"),
        format!("统计窗口：最近 {}", format_ping_loss_window(n.latency_window_seconds)),
        format!("平均延迟：{:.2} ms", stats.average_latency_ms),
    ];
    let is_high = matches!(
        action,
        PingLatencyAction::AlertHigh | PingLatencyAction::FlipHigh
    ) || (action == PingLatencyAction::Persist
        && n.normalized_latency_alert_state() == LATENCY_ALERT_HIGH);
    let is_low = matches!(
        action,
        PingLatencyAction::AlertLow | PingLatencyAction::FlipLow
    ) || (action == PingLatencyAction::Persist
        && n.normalized_latency_alert_state() == LATENCY_ALERT_LOW);
    if n.adaptive_baseline_enabled && n.has_adaptive_baseline() {
        lines.push(format!("冻结基线：{:.2} ms", n.adaptive_baseline_ms.unwrap_or(0.0)));
        if is_high {
            lines.push(format!("允许上浮：{:.1}%", n.adaptive_upper_deviation_percent));
            lines.push(format!("异常边界：>= {high:.2} ms"));
        } else if is_low {
            lines.push(format!("允许下浮：{:.1}%", n.adaptive_lower_deviation_percent));
            lines.push(format!("异常边界：<= {low:.2} ms"));
        } else {
            lines.push(format!("允许下浮：{:.1}%", n.adaptive_lower_deviation_percent));
            lines.push(format!("允许上浮：{:.1}%", n.adaptive_upper_deviation_percent));
            lines.push(format!("正常范围：{low:.2}-{high:.2} ms"));
        }
    } else {
        if n.fixed_baseline_ms > 0.0 {
            lines.push(format!("基线：{:.2} ms", n.fixed_baseline_ms));
        }
        if action == PingLatencyAction::Recovery {
            lines.push(format!("正常范围：{low:.2}-{high:.2} ms"));
        } else if is_high {
            lines.push(format!("异常边界：>= {high:.2} ms"));
        } else {
            lines.push(format!("异常边界：<= {low:.2} ms"));
        }
    }
    if action == PingLatencyAction::Recovery {
        lines.push(format!(
            "最近 {}的平均延迟已回到 {low:.2}-{high:.2} ms",
            format_ping_loss_window(n.latency_window_seconds)
        ));
    }
    lines.push(format!("成功样本：{}", stats.successful));
    lines.push(format!("丢包率：{:.2}%", stats.loss_rate()));
    lines.join("\n")
}

pub fn next_traffic_reminder_percent(
    usage_percent: f64,
    start_threshold: f64,
    mut step: f64,
) -> Option<i32> {
    if start_threshold <= 0.0 || usage_percent < start_threshold {
        return None;
    }
    if !(1.0..=100.0).contains(&step) {
        step = 5.0;
    }
    if usage_percent >= 100.0 {
        return Some(100);
    }
    let steps = ((usage_percent - start_threshold) / step + 1e-9).floor();
    let mark = (start_threshold + steps * step + 1e-9).floor() as i32;
    Some(mark.clamp(1, 99))
}

fn previous_traffic_report_range(now: DateTime<Utc>, period: &str) -> (DateTime<Utc>, DateTime<Utc>) {
    let bj = timeutil::beijing_offset();
    let local = now.with_timezone(&bj);
    let today = local.date_naive();
    let (start_date, end_date) = match period {
        "daily" => {
            let y = today.pred_opt().unwrap_or(today);
            (y, today)
        }
        "weekly" => {
            let wd = today.weekday().num_days_from_monday() as i64;
            let last_mon = today - ChronoDuration::days(wd + 7);
            (last_mon, last_mon + ChronoDuration::days(7))
        }
        "monthly" => {
            let end_d = chrono::NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap_or(today);
            let (py, pm) = if today.month() == 1 {
                (today.year() - 1, 12)
            } else {
                (today.year(), today.month() - 1)
            };
            let start_d = chrono::NaiveDate::from_ymd_opt(py, pm, 1).unwrap_or(end_d);
            (start_d, end_d)
        }
        _ => (today, today),
    };
    let start_utc = bj
        .from_local_datetime(&start_date.and_hms_opt(0, 0, 0).unwrap())
        .single()
        .unwrap()
        .with_timezone(&Utc);
    let end_utc = bj
        .from_local_datetime(&end_date.and_hms_opt(0, 0, 0).unwrap())
        .single()
        .unwrap()
        .with_timezone(&Utc)
        - ChronoDuration::nanoseconds(1);
    (start_utc, end_utc)
}

fn traffic_billing_rule(client: &Client) -> &'static str {
    match client.traffic_limit_type.trim().to_ascii_lowercase().as_str() {
        "up" => "up",
        "down" => "down",
        "min" => "min",
        "max" => "max",
        _ => "sum",
    }
}

fn format_traffic_report_line(
    client: &Client,
    suffix: &str,
    usage: Usage,
    include_traffic: bool,
    include_billing: bool,
) -> String {
    let name = if client.name.trim().is_empty() {
        client.uuid.as_str()
    } else {
        client.name.trim()
    };
    let mut parts = Vec::new();
    if include_traffic {
        parts.push(format!("上行 {}", human_bytes(usage.up)));
        parts.push(format!("下行 {}", human_bytes(usage.down)));
    }
    if include_billing && client.price > 0.0 {
        let rule = traffic_billing_rule(client);
        let billed = billable_usage(rule, usage.up, usage.down);
        parts.push(format!("计费流量 {}（{rule}）", human_bytes(billed)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{name} {suffix}：{}", parts.join("，"))
    }
}

pub fn human_bytes(b: i64) -> String {
    const UNIT: i64 = 1024;
    if b < UNIT {
        return format!("{b} B");
    }
    let mut div = UNIT as f64;
    let mut exp = 0usize;
    let mut n = b / UNIT;
    while n >= UNIT {
        div *= UNIT as f64;
        exp += 1;
        n /= UNIT;
    }
    let prefixes = ["K", "M", "G", "T", "P", "E"];
    let idx = exp.min(prefixes.len() - 1);
    format!("{:.2} {}B", b as f64 / div, prefixes[idx])
}

fn format_chinese_duration(d: ChronoDuration) -> String {
    let total = d.num_seconds().max(0);
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;
    let mut out = String::new();
    if hours > 0 {
        out.push_str(&format!("{hours}小时"));
    }
    if mins > 0 {
        out.push_str(&format!("{mins}分钟"));
    }
    if secs > 0 || out.is_empty() {
        out.push_str(&format!("{secs}秒"));
    }
    out
}

fn fallback_client(uuid: &str) -> Client {
    let now = Utc::now();
    Client {
        uuid: uuid.to_string(),
        token: String::new(),
        previous_token: String::new(),
        previous_token_expires_at: None,
        name: String::new(),
        cpu_name: String::new(),
        virtualization: String::new(),
        arch: String::new(),
        cpu_cores: 0,
        cpu_physical_cores: 0,
        os: String::new(),
        kernel_version: String::new(),
        gpu_name: String::new(),
        ipv4: String::new(),
        ipv6: String::new(),
        region: String::new(),
        region_override: String::new(),
        remark: String::new(),
        public_remark: String::new(),
        mem_total: 0,
        swap_total: 0,
        disk_total: 0,
        version: String::new(),
        weight: 0,
        price: 0.0,
        billing_cycle: 0,
        auto_renewal: false,
        currency: "$".into(),
        expired_at: None,
        expiry_timezone: "Asia/Shanghai".into(),
        group: String::new(),
        tags: String::new(),
        bandwidth: String::new(),
        hidden: false,
        remote_protocol: 0,
        remote_control_enabled: false,
        remote_control_protected: false,
        mcp_full: false,
        mcp_full_version: 0,
        firewall: false,
        firewall_version: 0,
        service_protection: false,
        service_protection_version: 0,
        traffic_limit: 0,
        traffic_limit_type: "sum".into(),
        traffic_reset_day: None,
        traffic_reset_time: "00:00:00".into(),
        traffic_reset_timezone: "Asia/Shanghai".into(),
        traffic_reset_allowance: 0,
        traffic_reset_cycle: String::new(),
        effective_traffic_limit: 0,
        effective_traffic_type: String::new(),
        deployment_status: String::new(),
        created_at: now,
        updated_at: now,
    }
}
