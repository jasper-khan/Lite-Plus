use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::database::config::ConfigStore;
use crate::database::dbcore::DbCore;
use crate::database::metricstore::{MetricStoreService, PingAssignment};
use crate::database::models::PingRecord;
use crate::database::notification_defaults::{
    self, ADAPTIVE_BASELINE_WARMING, LATENCY_ALERT_NORMAL,
};
use crate::protocol::v2;
use crate::utils::corn::{self, CronManager};
use crate::utils::log;
use crate::web::agent::AgentHub;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingTask {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    #[serde(default)]
    pub weight: i32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub clients: Vec<String>,
    #[serde(default)]
    pub default_on: bool,
    #[serde(rename = "type", default = "default_ping_type")]
    pub task_type: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_ping_interval")]
    pub interval: i32,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn default_ping_type() -> String {
    "icmp".to_string()
}

fn default_ping_interval() -> i32 {
    60
}

impl PingTask {
    /// Matches Go `models.PingTask.AppliesToClient(uuid)`: checks ONLY `task.clients`.
    /// `default_on` only controls auto-enrollment of newly added clients.
    pub fn applies_to_client(&self, uuid: &str) -> bool {
        if uuid.is_empty() {
            return false;
        }
        self.clients.iter().any(|c| c == uuid)
    }
}

pub fn adaptive_baseline_fingerprint(
    task_type: &str,
    target: &str,
    baseline_window_seconds: i32,
    baseline_minimum_samples: i32,
) -> String {
    let payload = format!(
        "{}\x1f{}\x1f{}\x1f{}",
        task_type.trim(),
        target.trim(),
        baseline_window_seconds,
        baseline_minimum_samples
    );
    let sum = Sha256::digest(payload.as_bytes());
    hex::encode(&sum[..8])
}

pub struct PingTaskService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    metrics: Arc<MetricStoreService>,
    agent_hub: Arc<AgentHub>,
    cron: Arc<CronManager>,
    scheduled: RwLock<HashMap<i32, Vec<PingTask>>>,
}

impl PingTaskService {
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
        cron: Arc<CronManager>,
    ) -> Self {
        Self {
            db,
            config,
            metrics,
            agent_hub,
            cron,
            scheduled: RwLock::new(HashMap::new()),
        }
    }

    pub fn is_ping_task_assigned(&self, task_id: u64, client_uuid: &str) -> bool {
        if task_id == 0 || client_uuid.is_empty() {
            return false;
        }
        let g = self.scheduled.read().unwrap();
        for list in g.values() {
            for t in list {
                if t.id == task_id && t.applies_to_client(client_uuid) {
                    return true;
                }
            }
        }
        false
    }

    pub fn reload_schedule(&self) -> Result<(), String> {
        let tasks = self.get_all_ping_tasks()?;
        self.apply_schedule(&tasks)
    }

    pub fn apply_schedule(&self, ping_tasks: &[PingTask]) -> Result<(), String> {
        self.cron.remove_prefix("ping:");
        let mut groups: HashMap<i32, Vec<PingTask>> = HashMap::new();
        for t in ping_tasks {
            if t.interval <= 0 {
                continue;
            }
            groups.entry(t.interval).or_default().push(t.clone());
        }
        {
            let mut g = self.scheduled.write().unwrap();
            *g = groups.clone();
        }
        for (interval, list) in groups {
            let hub = Arc::clone(&self.agent_hub);
            let metrics = Arc::clone(&self.metrics);
            let spec = corn::every(Duration::from_secs(interval as u64));
            let name = format!("ping:{interval}");
            self.cron.add_job(
                &name,
                &spec,
                false,
                Arc::new(move || {
                    let hub = Arc::clone(&hub);
                    let metrics = Arc::clone(&metrics);
                    let list = list.clone();
                    Box::pin(async move {
                        for task in list {
                            let hub = Arc::clone(&hub);
                            let metrics = Arc::clone(&metrics);
                            tokio::spawn(async move {
                                for client_uuid in &task.clients {
                                    let blocked = metrics.entity_writes_blocked(client_uuid);
                                    let params_val = serde_json::to_value(v2::PingParams {
                                        task_id: task.id,
                                        r#type: task.task_type.clone(),
                                        target: task.target.clone(),
                                    })
                                    .unwrap_or(serde_json::Value::Null);
                                    hub.dispatch_v2_event(
                                        client_uuid,
                                        v2::METHOD_AGENT_PING,
                                        params_val,
                                        blocked,
                                    );
                                }
                            });
                        }
                    })
                }),
            )?;
        }
        Ok(())
    }

    pub fn get_all_ping_tasks(&self) -> Result<Vec<PingTask>, String> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, weight, name, clients, all_clients, type, target, interval
                 FROM ping_tasks ORDER BY weight ASC, id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let raw_clients = r.get::<_, Option<String>>(3)?.unwrap_or_default();
                let clients: Vec<String> = serde_json::from_str(&raw_clients).unwrap_or_default();
                Ok(PingTask {
                    id: r.get::<_, i64>(0)?.max(0) as u64,
                    weight: r.get::<_, i32>(1).unwrap_or(0),
                    name: r.get::<_, String>(2).unwrap_or_default(),
                    clients,
                    default_on: r.get::<_, i64>(4).unwrap_or(0) != 0,
                    task_type: r.get::<_, String>(5).unwrap_or_else(|_| "icmp".to_string()),
                    target: r.get::<_, String>(6).unwrap_or_default(),
                    interval: r.get::<_, i32>(7).unwrap_or(60),
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    pub fn add_ping_task(
        &self,
        clients: Vec<String>,
        default_on: bool,
        name: &str,
        target: &str,
        task_type: &str,
        interval: i32,
    ) -> Result<u64, String> {
        let loss_default = notification_defaults::get_ping_loss_default(&self.config)?;
        let latency_default = notification_defaults::get_latency_anomaly_default(&self.config)?;
        let clients_json = serde_json::to_string(&clients).unwrap_or_else(|_| "[]".to_string());

        let task_id: u64 = self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO ping_tasks (weight, name, clients, all_clients, type, target, interval)
                 VALUES (0, ?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    name,
                    clients_json,
                    i32::from(default_on),
                    task_type,
                    target,
                    interval
                ],
            )?;
            let id = tx.last_insert_rowid().max(0) as u64;
            let updated = tx.execute(
                "UPDATE ping_tasks SET weight = ?1 WHERE id = ?2",
                params![id as i32, id as i64],
            )?;
            if updated == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            notification_defaults::apply_loaded_ping_health_defaults_to_task_clients(
                &tx,
                &loss_default,
                &latency_default,
                id,
                &clients,
            )
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
            tx.commit()?;
            Ok(id)
        })?;

        let _ = self.reload_schedule();
        Ok(task_id)
    }

    /// Deletes ping tasks by ID, cleans up dependent ping_loss_notifications, queues metric cleanup,
    /// and detaches any return_route_tasks referencing them as mainland reachability ping task.
    /// Returns detached `(client, ip_version)` keys so the caller can recompute mainland reachability.
    pub async fn delete_ping_task(&self, ids: &[u64]) -> Result<Vec<(String, i32)>, String> {
        if ids.is_empty() {
            return Err("ping task id is required".to_string());
        }
        self.metrics.block_ping_task_writes(ids);
        let db_res = self.delete_ping_task_rows(ids);
        let detached = match db_res {
            Ok(d) => d,
            Err(e) => {
                self.metrics.unblock_ping_task_writes(ids);
                return Err(e);
            }
        };
        if let Err(e) = self.metrics.process_pending_cleanup_jobs().await {
            log::error(
                "metricstore",
                &format!("Ping tasks were deleted; metric cleanup remains queued: {e}"),
            );
        }
        self.reload_schedule()?;
        Ok(detached)
    }

    fn delete_ping_task_rows(&self, ids: &[u64]) -> Result<Vec<(String, i32)>, String> {
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut detached = Vec::new();
            let mut deleted_any = 0usize;

            for &id in ids {
                MetricStoreService::enqueue_ping_task_cleanup_conn(&tx, id)?;
                tx.execute(
                    "DELETE FROM ping_loss_notifications WHERE task_id = ?1",
                    params![id as i64],
                )?;
                {
                    let mut stmt = tx.prepare(
                        "SELECT client, ip_version FROM return_route_tasks
                         WHERE mainland_reachability_ping_task_id = ?1",
                    )?;
                    let rows = stmt.query_map(params![id as i64], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i32>(1)?))
                    })?;
                    for r in rows {
                        detached.push(r?);
                    }
                }
                tx.execute(
                    "UPDATE return_route_tasks SET mainland_reachability_ping_task_id = NULL
                     WHERE mainland_reachability_ping_task_id = ?1",
                    params![id as i64],
                )?;
                deleted_any +=
                    tx.execute("DELETE FROM ping_tasks WHERE id = ?1", params![id as i64])?;
            }
            if deleted_any == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            tx.commit()?;
            Ok(detached)
        })
    }

    pub async fn edit_ping_tasks(&self, tasks: &[PingTask]) -> Result<(), String> {
        if tasks.is_empty() {
            return Err("at least one ping task is required".to_string());
        }
        let task_ids = unique_task_ids(tasks);
        self.metrics.block_ping_task_writes(&task_ids);
        // Block removed assignments BEFORE unblocking task writes so in-flight ping reports
        // cannot slip into detached (client, task_id) pairs during the handoff window.
        let edit_res = self.edit_ping_tasks_db(tasks);
        match edit_res {
            Ok(removed_assignments) => {
                if !removed_assignments.is_empty() {
                    self.metrics
                        .block_ping_assignment_writes(&removed_assignments);
                }
                self.metrics.unblock_ping_task_writes(&task_ids);
            }
            Err(e) => {
                self.metrics.unblock_ping_task_writes(&task_ids);
                return Err(e);
            }
        }
        let reload_res = self.reload_schedule();
        if let Err(e) = self.metrics.process_pending_cleanup_jobs().await {
            log::error(
                "metricstore",
                &format!("Ping assignments were removed; metric cleanup remains queued: {e}"),
            );
        }
        reload_res
    }

    fn edit_ping_tasks_db(&self, tasks: &[PingTask]) -> Result<Vec<PingAssignment>, String> {
        let mut removed_assignments: Vec<PingAssignment> = Vec::new();
        let mut pending_defaults: Vec<(u64, Vec<String>)> = Vec::new();
        let mut identity_changed: Vec<PingTask> = Vec::new();
        let now_str = Utc::now().to_rfc3339();

        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for task in tasks {
                if task.id == 0 {
                    return Err(rusqlite::Error::ToSqlConversionFailure(
                        "ping task ID is required".into(),
                    ));
                }
                let (existing_clients_raw, existing_type, existing_target): (String, String, String) =
                    tx.query_row(
                        "SELECT COALESCE(clients, '[]'), type, target FROM ping_tasks WHERE id = ?1",
                        params![task.id as i64],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?;
                let existing_clients: Vec<String> =
                    serde_json::from_str(&existing_clients_raw).unwrap_or_default();
                let clients_json =
                    serde_json::to_string(&task.clients).unwrap_or_else(|_| "[]".to_string());
                tx.execute(
                    "UPDATE ping_tasks
                     SET name = ?1, clients = ?2, all_clients = ?3, type = ?4, target = ?5, interval = ?6
                     WHERE id = ?7",
                    params![
                        task.name,
                        clients_json,
                        i32::from(task.default_on),
                        task.task_type,
                        task.target,
                        task.interval,
                        task.id as i64
                    ],
                )?;

                if existing_type.trim() != task.task_type.trim()
                    || existing_target.trim() != task.target.trim()
                {
                    identity_changed.push(task.clone());
                    reset_ping_loss_learning_for_task_identity(&tx, task, &now_str)?;
                }

                let removed = diff_removed(&existing_clients, &task.clients);
                let added = diff_added(&existing_clients, &task.clients);
                if !added.is_empty() {
                    pending_defaults.push((task.id, added));
                }
                for client in removed {
                    tx.execute(
                        "DELETE FROM ping_loss_notifications WHERE task_id = ?1 AND client = ?2",
                        params![task.id as i64, client],
                    )?;
                    let assignment = PingAssignment {
                        client,
                        task_id: task.id,
                    };
                    MetricStoreService::enqueue_ping_assignment_cleanup_conn(&tx, &assignment)?;
                    removed_assignments.push(assignment);
                }
            }
            tx.commit()?;
            Ok(())
        })?;

        if !pending_defaults.is_empty() {
            let loss_default = notification_defaults::get_ping_loss_default(&self.config)?;
            let latency_default = notification_defaults::get_latency_anomaly_default(&self.config)?;
            self.db.with_conn(|conn| {
                for (tid, clients) in &pending_defaults {
                    notification_defaults::apply_loaded_ping_health_defaults_to_task_clients(
                        conn,
                        &loss_default,
                        &latency_default,
                        *tid,
                        clients,
                    )
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
                }
                Ok(())
            })?;
        }

        if !identity_changed.is_empty() {
            let now_str = Utc::now().to_rfc3339();
            self.db.with_conn(|conn| {
                for task in &identity_changed {
                    reset_ping_loss_learning_for_task_identity(conn, task, &now_str)?;
                }
                Ok(())
            })?;
        }

        Ok(removed_assignments)
    }

    pub fn update_ping_task_order(&self, order: &HashMap<u64, i32>) -> Result<(), String> {
        if order.is_empty() {
            return Ok(());
        }
        let mut ids: Vec<u64> = order.keys().copied().collect();
        ids.sort_unstable();
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut found = 0usize;
            for &id in &ids {
                let exists: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM ping_tasks WHERE id = ?1",
                    params![id as i64],
                    |r| r.get(0),
                )?;
                if exists > 0 {
                    found += 1;
                }
            }
            if found != ids.len() {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            for id in ids {
                let weight = order[&id];
                tx.execute(
                    "UPDATE ping_tasks SET weight = ?1 WHERE id = ?2",
                    params![weight, id as i64],
                )?;
            }
            tx.commit()?;
            Ok(())
        })?;
        self.reload_schedule()
    }

    pub fn add_default_on_client_uuid(&self, uuid: &str) -> Result<(), String> {
        if uuid.is_empty() {
            return Ok(());
        }
        let changed = self.db.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT id, clients FROM ping_tasks WHERE all_clients != 0")?;
            let rows = stmt.query_map([], |r| {
                let id = r.get::<_, i64>(0)?.max(0) as u64;
                let raw = r.get::<_, Option<String>>(1)?.unwrap_or_default();
                Ok((id, raw))
            })?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            drop(stmt);
            let mut updated_any = false;
            for (id, raw) in list {
                let mut clients: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                if clients.iter().any(|c| c == uuid) {
                    continue;
                }
                clients.push(uuid.to_string());
                let json_str = serde_json::to_string(&clients).unwrap_or_else(|_| "[]".to_string());
                conn.execute(
                    "UPDATE ping_tasks SET clients = ?1 WHERE id = ?2",
                    params![json_str, id as i64],
                )?;
                updated_any = true;
            }
            Ok(updated_any)
        })?;
        if changed {
            self.reload_schedule()?;
        }
        Ok(())
    }

    pub async fn save_ping_record(&self, record: PingRecord) -> Result<(), String> {
        if !self.is_ping_task_assigned(record.task_id, &record.client) {
            return Err(format!(
                "ping task {} is not assigned to client {}",
                record.task_id, record.client
            ));
        }
        self.metrics.write_ping_record(record).await
    }

    pub async fn delete_all_ping_records(&self) -> Result<(), String> {
        self.metrics.delete_all_ping_records().await
    }

    pub async fn get_ping_records(
        &self,
        uuid: &str,
        task_id: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<PingRecord>, String> {
        self.metrics.get_ping_records(uuid, task_id, start, end).await
    }
}

fn reset_ping_loss_learning_for_task_identity(
    conn: &rusqlite::Connection,
    task: &PingTask,
    now_str: &str,
) -> Result<(), rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, baseline_window_seconds, baseline_minimum_samples
         FROM ping_loss_notifications WHERE task_id = ?1",
    )?;
    let rows = stmt.query_map(params![task.id as i64], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i32>(1)?, r.get::<_, i32>(2)?))
    })?;
    let mut rules = Vec::new();
    for r in rows {
        rules.push(r?);
    }
    drop(stmt);
    for (rule_id, bw, bm) in rules {
        let fp = adaptive_baseline_fingerprint(&task.task_type, &task.target, bw, bm);
        conn.execute(
            "UPDATE ping_loss_notifications
             SET latency_alert_state = ?1,
                 latency_incident_notified = 0,
                 latency_active_since = NULL,
                 latency_last_notified = NULL,
                 adaptive_baseline_ms = NULL,
                 adaptive_baseline_status = ?2,
                 adaptive_baseline_sample_count = 0,
                 adaptive_baseline_updated_at = NULL,
                 adaptive_baseline_resume_at = NULL,
                 adaptive_baseline_fingerprint = ?3,
                 adaptive_baseline_started_at = ?4
             WHERE id = ?5",
            params![
                LATENCY_ALERT_NORMAL,
                ADAPTIVE_BASELINE_WARMING,
                fp,
                now_str,
                rule_id
            ],
        )?;
    }
    Ok(())
}

fn unique_task_ids(tasks: &[PingTask]) -> Vec<u64> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for t in tasks {
        if t.id > 0 && seen.insert(t.id) {
            ids.push(t.id);
        }
    }
    ids
}

fn diff_added(prev: &[String], next: &[String]) -> Vec<String> {
    let existing: HashSet<&str> = prev.iter().map(String::as_str).filter(|s| !s.is_empty()).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in next {
        if !c.is_empty() && !existing.contains(c.as_str()) && seen.insert(c.as_str()) {
            out.push(c.clone());
        }
    }
    out
}

fn diff_removed(prev: &[String], next: &[String]) -> Vec<String> {
    let remaining: HashSet<&str> = next.iter().map(String::as_str).collect();
    prev.iter()
        .filter(|c| !remaining.contains(c.as_str()))
        .cloned()
        .collect()
}
