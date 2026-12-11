pub mod reachability;
pub mod rules;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::database::alert_silence::{self, parse_db_dt, KIND_RETURN_ROUTE};
use crate::database::dbcore::DbCore;
use crate::database::metricstore::MetricStoreService;
use crate::database::models::Client;
use crate::database::return_route::reachability::{
    blocked_mainland_task_ids, cleanup_mainland_reachability_data, evaluate_mainland_reachability,
    hide_invalid_mainland_ping_associations, reachability_views_for_tasks,
    write_mainland_probe_sample_conn, ReturnRouteReachabilityView,
};
use crate::database::return_route::rules::{
    build_mainland_path_hops, classify_mainland_reachability,
    classify_return_route_signatures_with_rules, infer_target_reached,
    is_pending_return_route_line, is_public_return_route_ip, update_mainland_baseline,
    ReturnRouteRuleManager, ReturnRouteRuleView, ReturnRouteSignature,
    MAINLAND_LINE_STATE_REBASING, MAINLAND_LINE_STATE_STABLE, MAINLAND_LINE_STATE_SWITCHING,
};
use crate::protocol::v2;
use crate::utils::corn::{self, CronManager};
use crate::utils::message_sender::{
    EventMessage, MessageSenderService, EVENT_RETURN_ROUTE, KIND_RETURN_ROUTE as ROUTE_KIND_RETURN,
};
use crate::web::agent::AgentHub;

pub const RETURN_ROUTE_EVENT_RETENTION_DAYS: i64 = 90;
pub const ERR_RETURN_ROUTE_TASK_SLOT_TAKEN: &str = "该服务器已有相同的回程探测任务";

pub const RETURN_ROUTE_LINE_CUG_VIP: &str = "CUG VIP";
pub const RETURN_ROUTE_LINE_CUG_OPTIMIZED: &str = "CUG 优化";
pub const RETURN_ROUTE_LINE_CUG_PENDING: &str = "CUG 待确认";
pub const RETURN_ROUTE_LINE_CN2_PENDING: &str = "CN2 待确认";

pub const MAINLAND_OUTCOME_REACHABLE: &str = "reachable";
pub const MAINLAND_OUTCOME_TRUNCATED: &str = "route_truncated";
pub const MAINLAND_OUTCOME_INDETERMINATE: &str = "indeterminate";
pub const MAINLAND_OUTCOME_INVALID: &str = "invalid";

pub const MAINLAND_STATE_NORMAL: &str = "normal";
pub const MAINLAND_STATE_OBSERVING: &str = "observing";
pub const MAINLAND_STATE_SUSPECTED_BLOCKED: &str = "suspected_blocked";
pub const MAINLAND_STATE_RECOVERING: &str = "recovering";
pub const MAINLAND_STATE_UNDETERMINED: &str = "undetermined";

pub const MAINLAND_DISPLAY_NORMAL: &str = "normal";
pub const MAINLAND_DISPLAY_SINGLE_CARRIER: &str = "single_carrier";
pub const MAINLAND_DISPLAY_INSUFFICIENT: &str = "insufficient";
pub const MAINLAND_DISPLAY_COLLECTING: &str = "collecting";
pub const MAINLAND_DISPLAY_UNDETERMINED: &str = "undetermined";
pub const MAINLAND_DISPLAY_SUSPECTED_BLOCKED: &str = "suspected_blocked";

pub const MAINLAND_EVENT_BLOCKED: &str = "mainland_blocked";
pub const MAINLAND_EVENT_REPEAT: &str = "mainland_repeat";
pub const MAINLAND_EVENT_RECOVERY: &str = "mainland_recovery";

pub const MAINLAND_LINE_BLOCKED: &str = "suspected_blocked";
pub const MAINLAND_LINE_REACHABLE: &str = "mainland_reachable";

const RETURN_ROUTE_PROBE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteTask {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub client: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_info: Option<Client>,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_ip_v4")]
    pub ip_version: i32,
    #[serde(default)]
    pub expected_line: String,
    #[serde(default = "default_icmp")]
    pub protocol: String,
    #[serde(default = "default_rr_interval")]
    pub interval: i32,
    #[serde(default = "default_switch_confirm")]
    pub switch_confirm: i32,
    #[serde(default = "default_recovery_confirm")]
    pub recovery_confirm: i32,
    #[serde(default = "default_rr_cooldown")]
    pub cooldown: i32,
    #[serde(default = "default_true")]
    pub notify: bool,
    #[serde(default = "default_true")]
    pub notify_recovery: bool,
    #[serde(default)]
    pub mainland_reachability_enabled: bool,
    #[serde(default = "default_true")]
    pub mainland_reachability_notify: bool,
    #[serde(default = "default_true")]
    pub mainland_reachability_recovery_notify: bool,
    #[serde(default)]
    pub mainland_reachability_ping_task_id: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn default_ip_v4() -> i32 {
    4
}
fn default_icmp() -> String {
    "icmp".to_string()
}
fn default_rr_interval() -> i32 {
    180
}
fn default_switch_confirm() -> i32 {
    2
}
fn default_recovery_confirm() -> i32 {
    3
}
fn default_rr_cooldown() -> i32 {
    1800
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteTemplate {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_ip_v4")]
    pub ip_version: i32,
    #[serde(default)]
    pub expected_line: String,
    #[serde(default = "default_icmp")]
    pub protocol: String,
    #[serde(default = "default_rr_interval")]
    pub interval: i32,
    #[serde(default = "default_switch_confirm")]
    pub switch_confirm: i32,
    #[serde(default = "default_recovery_confirm")]
    pub recovery_confirm: i32,
    #[serde(default = "default_rr_cooldown")]
    pub cooldown: i32,
    #[serde(default = "default_true")]
    pub notify: bool,
    #[serde(default = "default_true")]
    pub notify_recovery: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub apply_to_new: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteStatus {
    pub task_id: u64,
    #[serde(default)]
    pub current_line: String,
    #[serde(default = "default_pending")]
    pub state: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub asn_path: Vec<String>,
    #[serde(default)]
    pub route_path: Vec<String>,
    #[serde(default)]
    pub candidate_line: String,
    #[serde(default)]
    pub candidate_count: i32,
    #[serde(default)]
    pub last_error: String,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_changed_at: Option<DateTime<Utc>>,
    pub last_notified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub baseline_line: String,
    #[serde(default)]
    pub baseline_version: i32,
    #[serde(default)]
    pub baseline_route_signature: String,
    #[serde(default)]
    pub baseline_terminal_ttl: i32,
    #[serde(default)]
    pub baseline_terminal_anchor: String,
    #[serde(default)]
    pub baseline_target_reached: bool,
    #[serde(default)]
    pub baseline_ready: bool,
    pub baseline_updated_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub baseline_recent: String,
    pub updated_at: DateTime<Utc>,
}

fn default_pending() -> String {
    "pending".to_string()
}

impl Default for ReturnRouteStatus {
    fn default() -> Self {
        Self {
            task_id: 0,
            current_line: String::new(),
            state: "pending".to_string(),
            confidence: 0.0,
            asn_path: Vec::new(),
            route_path: Vec::new(),
            candidate_line: String::new(),
            candidate_count: 0,
            last_error: String::new(),
            last_checked_at: None,
            last_changed_at: None,
            last_notified_at: None,
            baseline_line: String::new(),
            baseline_version: 0,
            baseline_route_signature: String::new(),
            baseline_terminal_ttl: 0,
            baseline_terminal_anchor: String::new(),
            baseline_target_reached: false,
            baseline_ready: false,
            baseline_updated_at: None,
            baseline_recent: String::new(),
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteEvent {
    #[serde(default)]
    pub id: u64,
    pub task_id: u64,
    pub client: String,
    #[serde(default)]
    pub task_name: String,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_ip_v4")]
    pub ip_version: i32,
    #[serde(default)]
    pub expected_line: String,
    pub kind: String,
    #[serde(default)]
    pub from_line: String,
    pub to_line: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub asn_path: Vec<String>,
    #[serde(default)]
    pub route_path: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteEventItem {
    #[serde(flatten)]
    pub event: ReturnRouteEvent,
    pub node_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteOverview {
    pub tasks: Vec<ReturnRouteTask>,
    pub statuses: Vec<ReturnRouteStatus>,
    pub events: Vec<ReturnRouteEvent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReturnRouteSummary {
    pub tasks: i64,
    pub active: i64,
    pub healthy: i64,
    pub switched: i64,
    pub abnormal: i64,
    pub suspected_blocked: i64,
    pub recent_events: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReturnRouteTaskQuery {
    #[serde(default)]
    pub page: i64,
    #[serde(default)]
    pub page_size: i64,
    #[serde(default)]
    pub task_id: u64,
    #[serde(default)]
    pub keyword: String,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub carriers: Vec<String>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub states: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReturnRouteTaskPage {
    pub tasks: Vec<ReturnRouteTask>,
    pub statuses: Vec<ReturnRouteStatus>,
    pub reachability: Vec<ReturnRouteReachabilityView>,
    pub probing_task_ids: Vec<u64>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReturnRouteTaskBatchEdit {
    #[serde(default)]
    pub ids: Vec<u64>,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_ip_v4")]
    pub ip_version: i32,
    #[serde(default)]
    pub expected_line: String,
    #[serde(default = "default_icmp")]
    pub protocol: String,
    #[serde(default = "default_rr_interval")]
    pub interval: i32,
    #[serde(default = "default_switch_confirm")]
    pub switch_confirm: i32,
    #[serde(default = "default_recovery_confirm")]
    pub recovery_confirm: i32,
    #[serde(default = "default_rr_cooldown")]
    pub cooldown: i32,
    #[serde(default = "default_true")]
    pub notify: bool,
    #[serde(default = "default_true")]
    pub notify_recovery: bool,
    #[serde(default)]
    pub mainland_reachability_enabled: bool,
    #[serde(default = "default_true")]
    pub mainland_reachability_notify: bool,
    #[serde(default = "default_true")]
    pub mainland_reachability_recovery_notify: bool,
    #[serde(default)]
    pub mainland_reachability_ping_task_id: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReturnRouteEventQuery {
    #[serde(default)]
    pub page: i64,
    #[serde(default)]
    pub page_size: i64,
    #[serde(default)]
    pub keyword: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub carriers: Vec<String>,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub expected_line: String,
    #[serde(default)]
    pub expected_lines: Vec<String>,
    #[serde(default)]
    pub actual_line: String,
    #[serde(default)]
    pub actual_lines: Vec<String>,
    #[serde(default)]
    pub start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub end: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReturnRouteEventPage {
    pub events: Vec<ReturnRouteEventItem>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ApplyReturnRouteTemplatesResult {
    pub created: usize,
    pub skipped: usize,
    pub dispatched: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReturnRouteTemplateBatchEdit {
    #[serde(default)]
    pub ids: Vec<u64>,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_rr_interval")]
    pub interval: i32,
    #[serde(default = "default_switch_confirm")]
    pub switch_confirm: i32,
    #[serde(default = "default_recovery_confirm")]
    pub recovery_confirm: i32,
    #[serde(default = "default_rr_cooldown")]
    pub cooldown: i32,
    #[serde(default = "default_true")]
    pub notify: bool,
    #[serde(default = "default_true")]
    pub notify_recovery: bool,
    #[serde(default)]
    pub apply_to_new: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicReturnRouteTask {
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub ping_task_id: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub line: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicReturnRoute {
    pub client: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tasks: Vec<PublicReturnRouteTask>,
    #[serde(skip_serializing_if = "is_false")]
    pub suspected_blocked: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub high_confidence: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

pub fn return_route_lines() -> &'static [&'static str] {
    &[
        "CMIN2",
        "CMI",
        "CMNET",
        "CN2 GIA",
        "CN2 GT",
        "163",
        RETURN_ROUTE_LINE_CUG_VIP,
        RETURN_ROUTE_LINE_CUG_OPTIMIZED,
        "9929",
        "4837",
    ]
}

pub fn normalize_return_route_line(value: &str) -> String {
    let line = value.trim().to_ascii_uppercase();
    if line == "10099" {
        RETURN_ROUTE_LINE_CUG_VIP.to_string()
    } else if line == "CUG 优化" {
        RETURN_ROUTE_LINE_CUG_OPTIMIZED.to_string()
    } else {
        line
    }
}

pub fn is_return_route_line(value: &str) -> bool {
    let norm = normalize_return_route_line(value);
    return_route_lines().iter().any(|&l| l == norm)
}

pub fn return_route_carrier_name(carrier: &str) -> &str {
    match carrier.trim().to_ascii_lowercase().as_str() {
        "mobile" => "中国移动",
        "telecom" => "中国电信",
        "unicom" => "中国联通",
        _ => carrier,
    }
}

pub fn repeat_notification_due(
    last_notified_at: Option<DateTime<Utc>>,
    cooldown: i32,
    now: DateTime<Utc>,
) -> bool {
    match last_notified_at {
        None => true,
        Some(_) if cooldown <= 0 => true,
        Some(ts) => now >= ts + ChronoDuration::seconds(cooldown as i64),
    }
}

pub struct ReturnRouteService {
    db: Arc<DbCore>,
    metrics: Arc<MetricStoreService>,
    agent_hub: Arc<AgentHub>,
    cron: Arc<CronManager>,
    sender: Arc<MessageSenderService>,
    rules: Arc<ReturnRouteRuleManager>,
    probing: Arc<Mutex<HashMap<u64, Instant>>>,
}

impl ReturnRouteService {
    pub fn new(
        db: Arc<DbCore>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
        cron: Arc<CronManager>,
        sender: Arc<MessageSenderService>,
        external_rules_path: Option<PathBuf>,
        bgp_path: Option<PathBuf>,
    ) -> Self {
        Self {
            db,
            metrics,
            agent_hub,
            cron,
            sender,
            rules: Arc::new(ReturnRouteRuleManager::new(external_rules_path, bgp_path)),
            probing: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn rules(&self) -> &Arc<ReturnRouteRuleManager> {
        &self.rules
    }

    pub fn get_rules(&self) -> ReturnRouteRuleView {
        self.rules.get_view()
    }

    pub fn reload_rules(&self) -> Result<ReturnRouteRuleView, String> {
        self.rules.reload_rules()
    }

    pub fn update_rules(&self, data: &[u8]) -> Result<ReturnRouteRuleView, String> {
        self.rules.update_rules(data)
    }

    pub async fn refresh_bgp_rules(&self) -> Result<ReturnRouteRuleView, String> {
        self.rules.refresh_bgp_rules().await
    }

    pub fn start_background(&self) {
        self.rules.start_watcher();
    }

    pub fn stop_background(&self) {
        self.rules.stop_watcher();
    }

    // ---- Probe In-Flight & Scheduling ----

    pub fn start_probe(&self, task_id: u64) {
        if task_id == 0 {
            return;
        }
        let mut g = self.probing.lock().unwrap();
        g.entry(task_id).or_insert_with(Instant::now);
    }

    pub fn probe_in_flight(&self, task_id: u64) -> bool {
        if task_id == 0 {
            return false;
        }
        let mut g = self.probing.lock().unwrap();
        if let Some(&started) = g.get(&task_id) {
            if started.elapsed() >= RETURN_ROUTE_PROBE_TIMEOUT {
                g.remove(&task_id);
                return false;
            }
            return true;
        }
        false
    }

    pub fn probing_task_ids(&self) -> Vec<u64> {
        let mut g = self.probing.lock().unwrap();
        g.retain(|_, started| started.elapsed() < RETURN_ROUTE_PROBE_TIMEOUT);
        g.keys().copied().collect()
    }

    pub fn finish_probe(&self, task_id: u64) {
        self.probing.lock().unwrap().remove(&task_id);
    }

    pub fn dispatch_task(&self, task: &ReturnRouteTask) -> bool {
        let blocked = self.metrics.entity_writes_blocked(&task.client);
        let params_val = serde_json::to_value(v2::RouteParams {
            task_id: task.id,
            protocol: task.protocol.clone(),
            target: task.target.clone(),
            ip_version: task.ip_version,
            max_hops: 30,
        })
        .unwrap_or(serde_json::Value::Null);
        let ok = self
            .agent_hub
            .dispatch_v2_event(&task.client, v2::METHOD_AGENT_ROUTE, params_val, blocked);
        if ok {
            self.start_probe(task.id);
        }
        ok
    }

    pub fn reload_schedule(&self) -> Result<(), String> {
        let tasks = self.get_enabled_tasks()?;
        self.cron.remove_prefix("return-route:");
        for task in tasks {
            if task.interval <= 0 || task.client.is_empty() {
                continue;
            }
            let hub = Arc::clone(&self.agent_hub);
            let metrics = Arc::clone(&self.metrics);
            let probing = Arc::clone(&self.probing);
            let t = task.clone();
            let spec = corn::every(Duration::from_secs(task.interval as u64));
            let name = format!("return-route:{}", task.id);
            self.cron.add_job(
                &name,
                &spec,
                false,
                Arc::new(move || {
                    let hub = Arc::clone(&hub);
                    let metrics = Arc::clone(&metrics);
                    let probing = Arc::clone(&probing);
                    let t = t.clone();
                    Box::pin(async move {
                        {
                            let mut g = probing.lock().unwrap();
                            if let Some(&started) = g.get(&t.id) {
                                if started.elapsed() < RETURN_ROUTE_PROBE_TIMEOUT {
                                    return;
                                }
                                g.remove(&t.id);
                            }
                        }
                        let blocked = metrics.entity_writes_blocked(&t.client);
                        let pv = serde_json::to_value(v2::RouteParams {
                            task_id: t.id,
                            protocol: t.protocol.clone(),
                            target: t.target.clone(),
                            ip_version: t.ip_version,
                            max_hops: 30,
                        })
                        .unwrap_or(serde_json::Value::Null);
                        if hub.dispatch_v2_event(&t.client, v2::METHOD_AGENT_ROUTE, pv, blocked) {
                            probing.lock().unwrap().entry(t.id).or_insert_with(Instant::now);
                        }
                    })
                }),
            )?;
        }
        Ok(())
    }

    pub fn get_enabled_tasks(&self) -> Result<Vec<ReturnRouteTask>, String> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, client, carrier, region, target, ip_version, expected_line, protocol,
                        interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                        mainland_reachability_enabled, mainland_reachability_notify,
                        mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                        enabled, created_at, updated_at
                 FROM return_route_tasks WHERE enabled != 0 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], row_to_task)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    // ---- Task CRUD ----

    pub async fn add_task(&self, task: &mut ReturnRouteTask) -> Result<(u64, bool), String> {
        normalize_task_with_db(&self.db, task)?;
        ensure_task_slot_free(&self.db, task, &[])?;
        let now = Utc::now();
        task.created_at = now;
        task.updated_at = now;
        let id = self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO return_route_tasks (
                    name, client, carrier, region, target, ip_version, expected_line, protocol,
                    interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                    mainland_reachability_enabled, mainland_reachability_notify,
                    mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                    enabled, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?20)",
                params![
                    task.name,
                    task.client,
                    task.carrier,
                    task.region,
                    task.target,
                    task.ip_version,
                    task.expected_line,
                    task.protocol,
                    task.interval,
                    task.switch_confirm,
                    task.recovery_confirm,
                    task.cooldown,
                    i32::from(task.notify),
                    i32::from(task.notify_recovery),
                    i32::from(task.mainland_reachability_enabled),
                    i32::from(task.mainland_reachability_notify),
                    i32::from(task.mainland_reachability_recovery_notify),
                    task.mainland_reachability_ping_task_id.map(|v| v as i64),
                    i32::from(task.enabled),
                    now.to_rfc3339(),
                ],
            )?;
            Ok(conn.last_insert_rowid().max(0) as u64)
        })?;
        task.id = id;
        let _ = evaluate_mainland_reachability(
            &self.db,
            &self.metrics,
            &self.agent_hub,
            &self.sender,
            &task.client,
            task.ip_version,
            Some(task.clone()),
            Utc::now(),
        )
        .await;
        self.reload_schedule()?;
        let dispatched = task.enabled && self.dispatch_task(task);
        Ok((id, dispatched))
    }

    pub async fn edit_task(&self, task: &mut ReturnRouteTask) -> Result<(), String> {
        if task.id == 0 {
            return Err("task id is required".to_string());
        }
        normalize_task_with_db(&self.db, task)?;
        ensure_task_slot_free(&self.db, task, &[task.id])?;
        let previous = load_task_by_id(&self.db, task.id)?
            .ok_or_else(|| "record not found".to_string())?;
        let now = Utc::now();
        task.updated_at = now;
        let updated = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE return_route_tasks
                 SET name = ?1, client = ?2, carrier = ?3, region = ?4, target = ?5,
                     ip_version = ?6, expected_line = ?7, protocol = ?8, interval = ?9,
                     switch_confirm = ?10, recovery_confirm = ?11, cooldown = ?12,
                     notify = ?13, notify_recovery = ?14, enabled = ?15,
                     mainland_reachability_enabled = ?16,
                     mainland_reachability_notify = ?17,
                     mainland_reachability_recovery_notify = ?18,
                     mainland_reachability_ping_task_id = ?19,
                     updated_at = ?20
                 WHERE id = ?21",
                params![
                    task.name,
                    task.client,
                    task.carrier,
                    task.region,
                    task.target,
                    task.ip_version,
                    task.expected_line,
                    task.protocol,
                    task.interval,
                    task.switch_confirm,
                    task.recovery_confirm,
                    task.cooldown,
                    i32::from(task.notify),
                    i32::from(task.notify_recovery),
                    i32::from(task.enabled),
                    i32::from(task.mainland_reachability_enabled),
                    i32::from(task.mainland_reachability_notify),
                    i32::from(task.mainland_reachability_recovery_notify),
                    task.mainland_reachability_ping_task_id.map(|v| v as i64),
                    now.to_rfc3339(),
                    task.id as i64,
                ],
            )
        })?;
        if updated == 0 {
            return Err("record not found".to_string());
        }
        self.recompute_mainland_keys(&[
            (previous.client, previous.ip_version),
            (task.client.clone(), task.ip_version),
        ])
        .await;
        let _ = self.reload_schedule();
        Ok(())
    }

    pub async fn edit_tasks_batch(&self, mut params_in: ReturnRouteTaskBatchEdit) -> Result<(), String> {
        let ids = unique_u64s(&params_in.ids);
        if ids.is_empty() {
            return Err("task ids are required".to_string());
        }
        let existing = load_tasks_by_ids(&self.db, &ids)?;
        if existing.len() != ids.len() {
            return Err("record not found".to_string());
        }
        for cur in &existing {
            let mut candidate = ReturnRouteTask {
                id: cur.id,
                name: cur.name.clone(),
                client: cur.client.clone(),
                client_info: None,
                carrier: params_in.carrier.clone(),
                region: params_in.region.clone(),
                target: params_in.target.clone(),
                ip_version: params_in.ip_version,
                expected_line: params_in.expected_line.clone(),
                protocol: params_in.protocol.clone(),
                interval: params_in.interval,
                switch_confirm: params_in.switch_confirm,
                recovery_confirm: params_in.recovery_confirm,
                cooldown: params_in.cooldown,
                notify: params_in.notify,
                notify_recovery: params_in.notify_recovery,
                mainland_reachability_enabled: params_in.mainland_reachability_enabled,
                mainland_reachability_notify: params_in.mainland_reachability_notify,
                mainland_reachability_recovery_notify: params_in.mainland_reachability_recovery_notify,
                mainland_reachability_ping_task_id: params_in.mainland_reachability_ping_task_id,
                enabled: params_in.enabled,
                created_at: cur.created_at,
                updated_at: Utc::now(),
            };
            normalize_task_with_db(&self.db, &mut candidate)?;
            params_in.carrier = candidate.carrier;
            params_in.region = candidate.region;
            params_in.target = candidate.target;
            params_in.expected_line = candidate.expected_line;
            params_in.protocol = candidate.protocol;
            params_in.mainland_reachability_ping_task_id = candidate.mainland_reachability_ping_task_id;
        }
        let mut seen_slots = HashSet::new();
        for cur in &existing {
            let cand = ReturnRouteTask {
                client: cur.client.clone(),
                carrier: params_in.carrier.clone(),
                target: params_in.target.clone(),
                ip_version: params_in.ip_version,
                expected_line: params_in.expected_line.clone(),
                ..cur.clone()
            };
            if !seen_slots.insert(task_slot_key(&cand)) {
                return Err(ERR_RETURN_ROUTE_TASK_SLOT_TAKEN.to_string());
            }
            ensure_task_slot_free(&self.db, &cand, &ids)?;
        }

        let now = Utc::now().to_rfc3339();
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for &id in &ids {
                tx.execute(
                    "UPDATE return_route_tasks
                     SET carrier = ?1, region = ?2, target = ?3, ip_version = ?4, expected_line = ?5,
                         protocol = ?6, interval = ?7, switch_confirm = ?8, recovery_confirm = ?9,
                         cooldown = ?10, notify = ?11, notify_recovery = ?12, enabled = ?13,
                         mainland_reachability_enabled = ?14,
                         mainland_reachability_notify = ?15,
                         mainland_reachability_recovery_notify = ?16,
                         mainland_reachability_ping_task_id = ?17,
                         updated_at = ?18
                     WHERE id = ?19",
                    params![
                        params_in.carrier,
                        params_in.region,
                        params_in.target,
                        params_in.ip_version,
                        params_in.expected_line,
                        params_in.protocol,
                        params_in.interval,
                        params_in.switch_confirm,
                        params_in.recovery_confirm,
                        params_in.cooldown,
                        i32::from(params_in.notify),
                        i32::from(params_in.notify_recovery),
                        i32::from(params_in.enabled),
                        i32::from(params_in.mainland_reachability_enabled),
                        i32::from(params_in.mainland_reachability_notify),
                        i32::from(params_in.mainland_reachability_recovery_notify),
                        params_in.mainland_reachability_ping_task_id.map(|v| v as i64),
                        now,
                        id as i64,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })?;

        let mut keys: Vec<(String, i32)> = existing
            .iter()
            .map(|t| (t.client.clone(), t.ip_version))
            .collect();
        if params_in.ip_version == 4 || params_in.ip_version == 6 {
            for t in &existing {
                keys.push((t.client.clone(), params_in.ip_version));
            }
        }
        self.recompute_mainland_keys(&keys).await;
        let _ = self.reload_schedule();
        Ok(())
    }

    pub async fn delete_tasks(&self, ids: &[u64]) -> Result<(), String> {
        let ids = unique_u64s(ids);
        if ids.is_empty() {
            return Err("task id is required".to_string());
        }
        let existing = load_tasks_by_ids(&self.db, &ids)?;
        let keys: Vec<(String, i32)> = existing
            .iter()
            .map(|t| (t.client.clone(), t.ip_version))
            .collect();
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut deleted = 0usize;
            for &id in &ids {
                tx.execute(
                    "DELETE FROM return_route_events WHERE task_id = ?1",
                    params![id as i64],
                )?;
                tx.execute(
                    "DELETE FROM return_route_statuses WHERE task_id = ?1",
                    params![id as i64],
                )?;
                tx.execute(
                    "DELETE FROM return_route_probe_samples WHERE task_id = ?1",
                    params![id as i64],
                )?;
                deleted += tx.execute(
                    "DELETE FROM return_route_tasks WHERE id = ?1",
                    params![id as i64],
                )?;
            }
            if deleted == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            tx.commit()?;
            Ok(())
        })?;
        for &id in &ids {
            self.finish_probe(id);
        }
        self.recompute_mainland_keys(&keys).await;
        let _ = self.reload_schedule();
        Ok(())
    }

    pub fn run_task_now(&self, task_id: u64) -> Result<bool, String> {
        let task = load_task_by_id(&self.db, task_id)?
            .ok_or_else(|| "record not found".to_string())?;
        if !task.enabled {
            return Err("task is disabled".to_string());
        }
        Ok(self.dispatch_task(&task))
    }

    pub async fn recompute_mainland_keys(&self, keys: &[(String, i32)]) {
        let mut seen = HashSet::new();
        let now = Utc::now();
        for (client, ip_ver) in keys {
            if client.is_empty() || (*ip_ver != 4 && *ip_ver != 6) {
                continue;
            }
            if !seen.insert((client.clone(), *ip_ver)) {
                continue;
            }
            let _ = evaluate_mainland_reachability(
                &self.db,
                &self.metrics,
                &self.agent_hub,
                &self.sender,
                client,
                *ip_ver,
                None,
                now,
            )
            .await;
        }
    }

    // ---- Queries, Summary & Public ----

    pub fn get_overview(&self) -> Result<ReturnRouteOverview, String> {
        let mut tasks = load_all_tasks(&self.db)?;
        attach_client_info(&self.db, &mut tasks);
        let statuses = load_all_statuses(&self.db)?;
        let events = load_recent_events(&self.db, 200)?;
        Ok(ReturnRouteOverview {
            tasks,
            statuses,
            events,
        })
    }

    pub fn get_summary(&self) -> Result<ReturnRouteSummary, String> {
        let now = Utc::now();
        let blocked_ids = blocked_mainland_task_ids(&self.db)?;
        let cutoff = (now - ChronoDuration::hours(24)).to_rfc3339();
        self.db.with_conn(|conn| {
            let tasks: i64 =
                conn.query_row("SELECT COUNT(*) FROM return_route_tasks", [], |r| r.get(0))?;
            let active: i64 = conn.query_row(
                "SELECT COUNT(*) FROM return_route_tasks WHERE enabled != 0",
                [],
                |r| r.get(0),
            )?;
            let mut stmt = conn.prepare(
                "SELECT s.task_id, s.state, COALESCE(s.last_error, '')
                 FROM return_route_statuses s
                 JOIN return_route_tasks t ON t.id = s.task_id
                 WHERE t.enabled != 0",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as u64,
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut healthy = 0i64;
            let mut switched = 0i64;
            let mut abnormal = 0i64;
            for r in rows {
                let (tid, st, err) = r?;
                if st == "unknown" || !err.is_empty() {
                    abnormal += 1;
                } else if st == "switched" {
                    switched += 1;
                } else if st == "healthy" && !blocked_ids.contains(&tid) {
                    healthy += 1;
                }
            }
            let suspected_blocked: i64 = conn.query_row(
                "SELECT COUNT(*) FROM return_route_reachability_statuses WHERE display = ?1",
                params![MAINLAND_DISPLAY_SUSPECTED_BLOCKED],
                |r| r.get(0),
            )?;
            let recent_events: i64 = conn.query_row(
                "SELECT COUNT(*) FROM return_route_events WHERE occurred_at >= ?1",
                params![cutoff],
                |r| r.get(0),
            )?;
            Ok(ReturnRouteSummary {
                tasks,
                active,
                healthy,
                switched,
                abnormal,
                suspected_blocked,
                recent_events,
            })
        })
    }

    pub fn query_tasks(&self, params_in: ReturnRouteTaskQuery) -> Result<ReturnRouteTaskPage, String> {
        let (page, page_size) = normalize_pagination(params_in.page, params_in.page_size);
        let carriers = normalize_query_values(&params_in.carrier, &params_in.carriers, |s| {
            s.trim().to_ascii_lowercase()
        });
        for c in &carriers {
            if !matches!(c.as_str(), "mobile" | "telecom" | "unicom") {
                return Err(format!("unsupported carrier {c:?}"));
            }
        }
        let states = normalize_query_values(&params_in.state, &params_in.states, |s| {
            s.trim().to_ascii_lowercase()
        });
        for s in &states {
            if !matches!(
                s.as_str(),
                "disabled"
                    | "pending"
                    | "probing"
                    | "observing"
                    | "healthy"
                    | "switched"
                    | "abnormal"
                    | "suspected_blocked"
                    | "single_carrier"
                    | "insufficient"
                    | "collecting"
                    | "undetermined"
            ) {
                return Err(format!("unsupported state {s:?}"));
            }
        }

        let mut all_tasks = load_all_tasks(&self.db)?;
        attach_client_info(&self.db, &mut all_tasks);
        let all_statuses = load_all_statuses(&self.db)?;
        let status_map: HashMap<u64, ReturnRouteStatus> =
            all_statuses.into_iter().map(|s| (s.task_id, s)).collect();
        let probing_set: HashSet<u64> = self.probing_task_ids().into_iter().collect();
        let reach_views = reachability_views_for_tasks(&self.db, &all_tasks)?;
        let reach_map: HashMap<(String, i32), String> = reach_views
            .iter()
            .map(|v| ((v.client.clone(), v.ip_version), v.display.clone()))
            .collect();

        let kw = params_in.keyword.trim().to_ascii_lowercase();
        let filtered: Vec<ReturnRouteTask> = all_tasks
            .into_iter()
            .filter(|t| {
                if params_in.task_id > 0 && t.id != params_in.task_id {
                    return false;
                }
                if !carriers.is_empty() && !carriers.iter().any(|c| c == &t.carrier) {
                    return false;
                }
                if !kw.is_empty() {
                    let node_name = t
                        .client_info
                        .as_ref()
                        .map(|c| c.name.to_ascii_lowercase())
                        .unwrap_or_default();
                    let matches_kw = t.name.to_ascii_lowercase().contains(&kw)
                        || t.target.to_ascii_lowercase().contains(&kw)
                        || t.region.to_ascii_lowercase().contains(&kw)
                        || t.client.to_ascii_lowercase().contains(&kw)
                        || node_name.contains(&kw);
                    if !matches_kw {
                        return false;
                    }
                }
                if !states.is_empty() {
                    let st = status_map.get(&t.id);
                    let display = reach_map
                        .get(&(t.client.clone(), t.ip_version))
                        .map(String::as_str)
                        .unwrap_or("");
                    let matched = states.iter().any(|s| match s.as_str() {
                        "disabled" => !t.enabled,
                        "probing" => t.enabled && probing_set.contains(&t.id),
                        "pending" => {
                            t.enabled
                                && match st {
                                    None => true,
                                    Some(row) => row.state == "pending" && row.last_error.is_empty(),
                                }
                        }
                        "observing" => {
                            t.enabled
                                && st.map_or(false, |row| {
                                    row.state == "observing" && row.last_error.is_empty()
                                })
                        }
                        "healthy" => {
                            t.enabled
                                && display != MAINLAND_DISPLAY_SUSPECTED_BLOCKED
                                && st.map_or(false, |row| {
                                    row.state == "healthy" && row.last_error.is_empty()
                                })
                        }
                        "switched" => {
                            t.enabled
                                && st.map_or(false, |row| {
                                    row.state == "switched" && row.last_error.is_empty()
                                })
                        }
                        "abnormal" => {
                            t.enabled
                                && st.map_or(false, |row| {
                                    row.state == "unknown" || !row.last_error.is_empty()
                                })
                        }
                        "suspected_blocked"
                        | "single_carrier"
                        | "insufficient"
                        | "collecting"
                        | "undetermined" => t.mainland_reachability_enabled && display == s,
                        _ => false,
                    });
                    if !matched {
                        return false;
                    }
                }
                true
            })
            .collect();

        let total = filtered.len() as i64;
        let offset = ((page - 1) * page_size) as usize;
        let mut page_tasks: Vec<ReturnRouteTask> = filtered
            .into_iter()
            .skip(offset)
            .take(page_size as usize)
            .collect();
        hide_invalid_mainland_ping_associations(&self.db, &mut page_tasks)?;

        let mut page_statuses = Vec::new();
        let mut page_probing = Vec::new();
        for t in &page_tasks {
            if let Some(st) = status_map.get(&t.id) {
                page_statuses.push(st.clone());
            }
            if probing_set.contains(&t.id) {
                page_probing.push(t.id);
            }
        }
        let page_reach = reachability_views_for_tasks(&self.db, &page_tasks)?;
        Ok(ReturnRouteTaskPage {
            tasks: page_tasks,
            statuses: page_statuses,
            reachability: page_reach,
            probing_task_ids: page_probing,
            total,
            page,
            page_size,
        })
    }

    pub fn query_events(&self, params_in: ReturnRouteEventQuery) -> Result<ReturnRouteEventPage, String> {
        let (page, page_size) = normalize_pagination(params_in.page, params_in.page_size);
        if let (Some(s), Some(e)) = (params_in.start, params_in.end) {
            if e <= s {
                return Err("end must be after start".to_string());
            }
        }
        let kinds = normalize_query_values(&params_in.kind, &params_in.kinds, |s| {
            s.trim().to_ascii_lowercase()
        });
        for k in &kinds {
            if !matches!(
                k.as_str(),
                "switch"
                    | "recovery"
                    | MAINLAND_EVENT_BLOCKED
                    | MAINLAND_EVENT_REPEAT
                    | MAINLAND_EVENT_RECOVERY
            ) {
                return Err(format!("unsupported event kind {k:?}"));
            }
        }
        let actual_lines = normalize_query_values(
            &params_in.actual_line,
            &params_in.actual_lines,
            normalize_return_route_line,
        );
        for l in &actual_lines {
            if !is_return_route_line(l) {
                return Err(format!("unsupported actual_line {l:?}"));
            }
        }
        let carriers = normalize_query_values(&params_in.carrier, &params_in.carriers, |s| {
            s.trim().to_ascii_lowercase()
        });
        for c in &carriers {
            if !matches!(c.as_str(), "mobile" | "telecom" | "unicom") {
                return Err(format!("unsupported carrier {c:?}"));
            }
        }
        let regions = normalize_query_values(&params_in.region, &params_in.regions, |s| {
            s.trim().to_string()
        });
        let expected_lines = normalize_query_values(
            &params_in.expected_line,
            &params_in.expected_lines,
            normalize_return_route_line,
        );
        for l in &expected_lines {
            if !is_return_route_line(l) {
                return Err(format!("unsupported expected_line {l:?}"));
            }
        }

        let mut all_tasks = load_all_tasks(&self.db)?;
        attach_client_info(&self.db, &mut all_tasks);
        let task_map: HashMap<u64, ReturnRouteTask> =
            all_tasks.into_iter().map(|t| (t.id, t)).collect();
        let client_names = load_client_name_map(&self.db);

        let all_events = load_all_events(&self.db)?;
        let kw = params_in.keyword.trim().to_ascii_lowercase();

        let filtered: Vec<ReturnRouteEventItem> = all_events
            .into_iter()
            .filter_map(|mut ev| {
                if let Some(s) = params_in.start {
                    if ev.occurred_at < s {
                        return None;
                    }
                }
                if let Some(e) = params_in.end {
                    if ev.occurred_at >= e {
                        return None;
                    }
                }
                let task_opt = task_map.get(&ev.task_id);
                if let Some(t) = task_opt {
                    if ev.task_name.is_empty() {
                        ev.task_name = t.name.clone();
                    }
                    if ev.carrier.is_empty() {
                        ev.carrier = t.carrier.clone();
                    }
                    if ev.region.is_empty() {
                        ev.region = t.region.clone();
                    }
                    if ev.target.is_empty() {
                        ev.target = t.target.clone();
                    }
                    if ev.ip_version == 0 {
                        ev.ip_version = t.ip_version;
                    }
                    if ev.expected_line.is_empty() {
                        ev.expected_line = t.expected_line.clone();
                    }
                }
                let node_name = task_opt
                    .and_then(|t| t.client_info.as_ref().map(|c| c.name.clone()))
                    .or_else(|| client_names.get(&ev.client).cloned())
                    .unwrap_or_default();

                if !kinds.is_empty() && !kinds.iter().any(|k| k == &ev.kind) {
                    return None;
                }
                if !actual_lines.is_empty() && !actual_lines.iter().any(|l| l == &ev.to_line) {
                    return None;
                }
                if !carriers.is_empty() && !carriers.iter().any(|c| c == &ev.carrier) {
                    return None;
                }
                if !regions.is_empty() && !regions.iter().any(|r| r == &ev.region) {
                    return None;
                }
                if !expected_lines.is_empty()
                    && !expected_lines.iter().any(|l| l == &ev.expected_line)
                {
                    return None;
                }
                if !kw.is_empty() {
                    let hit = ev.task_name.to_ascii_lowercase().contains(&kw)
                        || ev.target.to_ascii_lowercase().contains(&kw)
                        || ev.client.to_ascii_lowercase().contains(&kw)
                        || node_name.to_ascii_lowercase().contains(&kw)
                        || ev
                            .asn_path
                            .iter()
                            .any(|a| a.to_ascii_lowercase().contains(&kw))
                        || ev
                            .route_path
                            .iter()
                            .any(|r| r.to_ascii_lowercase().contains(&kw));
                    if !hit {
                        return None;
                    }
                }
                Some(ReturnRouteEventItem {
                    event: ev,
                    node_name,
                })
            })
            .collect();

        let total = filtered.len() as i64;
        let offset = ((page - 1) * page_size) as usize;
        let page_events: Vec<ReturnRouteEventItem> = filtered
            .into_iter()
            .skip(offset)
            .take(page_size as usize)
            .collect();
        Ok(ReturnRouteEventPage {
            events: page_events,
            total,
            page,
            page_size,
        })
    }

    pub fn list_public_return_routes(
        &self,
        include_hidden: bool,
    ) -> Result<Vec<PublicReturnRoute>, String> {
        self.db.with_conn(|conn| {
            let mut hidden = HashSet::new();
            if !include_hidden {
                let mut stmt = conn.prepare("SELECT uuid FROM clients WHERE hidden != 0")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for r in rows {
                    let u = r?.trim().to_string();
                    if !u.is_empty() {
                        hidden.insert(u);
                    }
                }
            }

            let mut out: Vec<PublicReturnRoute> = Vec::new();
            let mut index: HashMap<String, usize> = HashMap::new();

            {
                let mut stmt = conn.prepare(
                    "SELECT t.client, COALESCE(s.current_line, ''), t.mainland_reachability_ping_task_id
                     FROM return_route_tasks t
                     JOIN return_route_statuses s ON s.task_id = t.id
                     WHERE t.enabled != 0
                     ORDER BY t.ip_version ASC, t.id ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?.filter(|&v| v > 0).map(|v| v as u64),
                    ))
                })?;
                for r in rows {
                    let (client, line, ping_id) = r?;
                    let client = client.trim().to_string();
                    let line = line.trim().to_string();
                    if client.is_empty() || line.is_empty() || hidden.contains(&client) {
                        continue;
                    }
                    let pos = if let Some(&p) = index.get(&client) {
                        p
                    } else {
                        let p = out.len();
                        index.insert(client.clone(), p);
                        out.push(PublicReturnRoute {
                            client,
                            lines: Vec::new(),
                            tasks: Vec::new(),
                            suspected_blocked: false,
                            high_confidence: false,
                        });
                        p
                    };
                    if !out[pos].lines.iter().any(|l| l == &line) {
                        out[pos].lines.push(line.clone());
                    }
                    if let Some(pid) = ping_id {
                        if !out[pos].tasks.iter().any(|t| t.ping_task_id == pid) {
                            out[pos].tasks.push(PublicReturnRouteTask {
                                ping_task_id: pid,
                                line,
                            });
                        }
                    }
                }
            }

            {
                let mut stmt = conn.prepare(
                    "SELECT client, high_confidence FROM return_route_reachability_statuses
                     WHERE display = ?1",
                )?;
                let rows = stmt.query_map(params![MAINLAND_DISPLAY_SUSPECTED_BLOCKED], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1).unwrap_or(0) != 0))
                })?;
                for r in rows {
                    let (client, hc) = r?;
                    let client = client.trim().to_string();
                    if client.is_empty() || hidden.contains(&client) {
                        continue;
                    }
                    let pos = if let Some(&p) = index.get(&client) {
                        p
                    } else {
                        let p = out.len();
                        index.insert(client.clone(), p);
                        out.push(PublicReturnRoute {
                            client,
                            lines: Vec::new(),
                            tasks: Vec::new(),
                            suspected_blocked: false,
                            high_confidence: false,
                        });
                        p
                    };
                    out[pos].suspected_blocked = true;
                    if hc {
                        out[pos].high_confidence = true;
                    }
                }
            }

            Ok(out)
        })
    }

    // ---- Templates ----

    pub fn list_templates(&self) -> Result<Vec<ReturnRouteTemplate>, String> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, carrier, region, target, ip_version, expected_line, protocol,
                        interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                        enabled, apply_to_new, created_at, updated_at
                 FROM return_route_templates ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], row_to_template)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn add_template(&self, tpl: &mut ReturnRouteTemplate) -> Result<u64, String> {
        normalize_template(tpl)?;
        ensure_template_name_unique(&self.db, tpl)?;
        let now = Utc::now();
        tpl.created_at = now;
        tpl.updated_at = now;
        let id = self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO return_route_templates (
                    name, carrier, region, target, ip_version, expected_line, protocol,
                    interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                    enabled, apply_to_new, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, ?15, ?15)",
                params![
                    tpl.name,
                    tpl.carrier,
                    tpl.region,
                    tpl.target,
                    tpl.ip_version,
                    tpl.expected_line,
                    tpl.protocol,
                    tpl.interval,
                    tpl.switch_confirm,
                    tpl.recovery_confirm,
                    tpl.cooldown,
                    i32::from(tpl.notify),
                    i32::from(tpl.notify_recovery),
                    i32::from(tpl.apply_to_new),
                    now.to_rfc3339(),
                ],
            )?;
            Ok(conn.last_insert_rowid().max(0) as u64)
        })?;
        tpl.id = id;
        Ok(id)
    }

    pub fn edit_template(&self, tpl: &mut ReturnRouteTemplate) -> Result<(), String> {
        if tpl.id == 0 {
            return Err("template id is required".to_string());
        }
        normalize_template(tpl)?;
        ensure_template_name_unique(&self.db, tpl)?;
        let now = Utc::now();
        tpl.updated_at = now;
        let n = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE return_route_templates
                 SET name = ?1, carrier = ?2, region = ?3, target = ?4, ip_version = ?5,
                     expected_line = ?6, protocol = ?7, interval = ?8, switch_confirm = ?9,
                     recovery_confirm = ?10, cooldown = ?11, notify = ?12, notify_recovery = ?13,
                     enabled = 1, apply_to_new = ?14, updated_at = ?15
                 WHERE id = ?16",
                params![
                    tpl.name,
                    tpl.carrier,
                    tpl.region,
                    tpl.target,
                    tpl.ip_version,
                    tpl.expected_line,
                    tpl.protocol,
                    tpl.interval,
                    tpl.switch_confirm,
                    tpl.recovery_confirm,
                    tpl.cooldown,
                    i32::from(tpl.notify),
                    i32::from(tpl.notify_recovery),
                    i32::from(tpl.apply_to_new),
                    now.to_rfc3339(),
                    tpl.id as i64,
                ],
            )
        })?;
        if n == 0 {
            return Err("record not found".to_string());
        }
        Ok(())
    }

    pub fn edit_templates_batch(&self, params_in: ReturnRouteTemplateBatchEdit) -> Result<(), String> {
        let ids = unique_u64s(&params_in.ids);
        if ids.is_empty() {
            return Err("template ids are required".to_string());
        }
        let existing = load_templates_by_ids(&self.db, &ids)?;
        if existing.len() != ids.len() {
            return Err("record not found".to_string());
        }
        let mut sample = existing[0].clone();
        sample.region = params_in.region;
        sample.target = params_in.target;
        sample.interval = params_in.interval;
        sample.switch_confirm = params_in.switch_confirm;
        sample.recovery_confirm = params_in.recovery_confirm;
        sample.cooldown = params_in.cooldown;
        sample.notify = params_in.notify;
        sample.notify_recovery = params_in.notify_recovery;
        sample.apply_to_new = params_in.apply_to_new;
        normalize_template(&mut sample)?;
        let now = Utc::now().to_rfc3339();
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for &id in &ids {
                tx.execute(
                    "UPDATE return_route_templates
                     SET region = ?1, target = ?2, interval = ?3, switch_confirm = ?4,
                         recovery_confirm = ?5, cooldown = ?6, notify = ?7, notify_recovery = ?8,
                         apply_to_new = ?9, updated_at = ?10
                     WHERE id = ?11",
                    params![
                        sample.region,
                        sample.target,
                        sample.interval,
                        sample.switch_confirm,
                        sample.recovery_confirm,
                        sample.cooldown,
                        i32::from(sample.notify),
                        i32::from(sample.notify_recovery),
                        i32::from(sample.apply_to_new),
                        now,
                        id as i64,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn delete_templates(&self, ids: &[u64]) -> Result<(), String> {
        let ids = unique_u64s(ids);
        if ids.is_empty() {
            return Err("template ids are required".to_string());
        }
        self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for &id in &ids {
                tx.execute(
                    "DELETE FROM return_route_templates WHERE id = ?1",
                    params![id as i64],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn apply_templates(
        &self,
        template_ids: &[u64],
        client_uuids: &[String],
    ) -> Result<ApplyReturnRouteTemplatesResult, String> {
        let t_ids = unique_u64s(template_ids);
        let clients = unique_client_uuids(client_uuids);
        if t_ids.is_empty() {
            return Err("template ids are required".to_string());
        }
        if clients.is_empty() {
            return Err("clients are required".to_string());
        }
        let templates = load_templates_by_ids(&self.db, &t_ids)?;
        if templates.len() != t_ids.len() {
            return Err("record not found".to_string());
        }

        let mut node_map: HashMap<String, (String, String)> = HashMap::new();
        self.db.with_conn(|conn| {
            for u in &clients {
                let row: Option<(String, String)> = conn
                    .query_row(
                        "SELECT uuid, name FROM clients WHERE LOWER(uuid) = LOWER(?1)",
                        params![u],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((actual_uuid, name)) = row {
                    node_map.insert(u.to_ascii_lowercase(), (actual_uuid, name));
                }
            }
            Ok(())
        })?;
        if node_map.len() != clients.len() {
            return Err("client not found".to_string());
        }

        let mut result = ApplyReturnRouteTemplatesResult::default();
        let mut created = Vec::new();
        let now = Utc::now();

        for u in &clients {
            let (node_uuid, node_name) = &node_map[&u.to_ascii_lowercase()];
            for tpl in &templates {
                let mut task = ReturnRouteTask {
                    id: 0,
                    name: task_name_for_client(node_name, &tpl.name, tpl.ip_version),
                    client: node_uuid.clone(),
                    client_info: None,
                    carrier: tpl.carrier.clone(),
                    region: tpl.region.clone(),
                    target: tpl.target.clone(),
                    ip_version: tpl.ip_version,
                    expected_line: tpl.expected_line.clone(),
                    protocol: tpl.protocol.clone(),
                    interval: tpl.interval,
                    switch_confirm: tpl.switch_confirm,
                    recovery_confirm: tpl.recovery_confirm,
                    cooldown: tpl.cooldown,
                    notify: tpl.notify,
                    notify_recovery: tpl.notify_recovery,
                    mainland_reachability_enabled: false,
                    mainland_reachability_notify: true,
                    mainland_reachability_recovery_notify: true,
                    mainland_reachability_ping_task_id: None,
                    enabled: true,
                    created_at: now,
                    updated_at: now,
                };
                normalize_task_with_db(&self.db, &mut task)?;
                task.name = task_name_for_client(node_name, &tpl.name, task.ip_version);
                if task_slot_taken(&self.db, &task, &[])? {
                    result.skipped += 1;
                    continue;
                }
                let id = self.db.with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO return_route_tasks (
                            name, client, carrier, region, target, ip_version, expected_line, protocol,
                            interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                            mainland_reachability_enabled, mainland_reachability_notify,
                            mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                            enabled, created_at, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 0, 1, 1, NULL, 1, ?15, ?15)",
                        params![
                            task.name,
                            task.client,
                            task.carrier,
                            task.region,
                            task.target,
                            task.ip_version,
                            task.expected_line,
                            task.protocol,
                            task.interval,
                            task.switch_confirm,
                            task.recovery_confirm,
                            task.cooldown,
                            i32::from(task.notify),
                            i32::from(task.notify_recovery),
                            now.to_rfc3339(),
                        ],
                    )?;
                    Ok(conn.last_insert_rowid().max(0) as u64)
                })?;
                task.id = id;
                created.push(task);
                result.created += 1;
            }
        }
        if result.created > 0 {
            self.reload_schedule()?;
            for task in &created {
                if task.enabled && self.dispatch_task(task) {
                    result.dispatched += 1;
                }
            }
        }
        Ok(result)
    }

    pub fn apply_templates_to_new_client(&self, uuid: &str) -> Result<(), String> {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return Ok(());
        }
        let ids: Vec<u64> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id FROM return_route_templates WHERE apply_to_new != 0 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| Ok(r.get::<_, i64>(0)?.max(0) as u64))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;
        if ids.is_empty() {
            return Ok(());
        }
        let _ = self.apply_templates(&ids, &[uuid.to_string()])?;
        Ok(())
    }

    // ---- Probe Result Ingestion & State Machine ----

    pub async fn save_return_route_result(
        &self,
        client: &str,
        result: v2::RouteResultParams,
    ) -> Result<(), String> {
        let mut task = load_task_by_id(&self.db, result.task_id)?
            .ok_or_else(|| "record not found".to_string())?;
        if !task.enabled || task.client != client {
            return Err("return route task is not assigned to this client".to_string());
        }
        let task_id = task.id;
        attach_client_info(&self.db, std::slice::from_mut(&mut task));

        let res = self.process_return_route_result(task, result).await;
        self.finish_probe(task_id);
        res
    }

    async fn process_return_route_result(
        &self,
        task: ReturnRouteTask,
        result: v2::RouteResultParams,
    ) -> Result<(), String> {
        let now_utc = Utc::now();
        let now = if (result.finished_at.timestamp() == 0
            && result.finished_at.timestamp_subsec_nanos() == 0)
            || result.finished_at > now_utc + ChronoDuration::minutes(1)
        {
            now_utc
        } else {
            result.finished_at.with_timezone(&Utc)
        };

        let mut route_path = Vec::with_capacity(result.hops.len());
        let mut public_ips = Vec::with_capacity(result.hops.len());
        for hop in &result.hops {
            let ip = hop.ip.trim();
            if hop.timeout || ip.is_empty() {
                route_path.push(format!("{} *", hop.ttl));
                continue;
            }
            route_path.push(format!("{} {} {:.1}ms", hop.ttl, ip, hop.latency_ms));
            if is_public_return_route_ip(ip) {
                public_ips.push(ip.to_string());
            }
        }

        let compiled_rules = self.rules.current();
        let asns = self.rules.lookup_asns(&public_ips, &compiled_rules).await;

        let mut asn_path = Vec::new();
        let mut seen_asn = HashSet::new();
        for ip in &public_ips {
            let asn = asns.get(ip).copied().unwrap_or(0);
            if asn > 0 && seen_asn.insert(asn) {
                asn_path.push(format!("AS{asn}"));
            }
        }

        let mut sig_hops = Vec::with_capacity(result.hops.len());
        for hop in &result.hops {
            let ip = hop.ip.trim();
            if hop.timeout || ip.is_empty() {
                sig_hops.push(ReturnRouteSignature {
                    ip: String::new(),
                    asn: 0,
                    hidden: true,
                });
                continue;
            }
            if is_public_return_route_ip(ip) {
                sig_hops.push(ReturnRouteSignature {
                    ip: ip.to_string(),
                    asn: asns.get(ip).copied().unwrap_or(0),
                    hidden: false,
                });
            }
        }

        let (line, confidence) =
            classify_return_route_signatures_with_rules(&sig_hops, &compiled_rules);
        let agent_error = result.error.trim().to_string();
        let mut probe_error = agent_error.clone();
        if probe_error.is_empty() && public_ips.is_empty() {
            probe_error = "no route hops were returned".to_string();
        }
        if probe_error.is_empty() && line == "UNKNOWN" {
            probe_error = "route collected, but no carrier ASN was identified".to_string();
        }

        let (resolved_target, target_reached) =
            infer_target_reached(&task.target, task.ip_version, &result);
        let path_hops = build_mainland_path_hops(&result.hops, &asns);

        let (event, status_snapshot) = self.db.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let existing = load_status_conn(&tx, task.id)?;
            let mut status = existing.clone().unwrap_or_else(|| ReturnRouteStatus {
                task_id: task.id,
                ..Default::default()
            });
            status.task_id = task.id;
            status.last_checked_at = Some(now);
            status.route_path = route_path.clone();
            status.asn_path = asn_path.clone();
            status.confidence = confidence;
            status.last_error = probe_error.clone();
            status.updated_at = now;

            let mut ev = None;
            if probe_error.is_empty() && line != "UNKNOWN" {
                ev = apply_observation(&mut status, &task, &line, now);
            } else if status.current_line.is_empty() {
                status.state = "unknown".to_string();
            }

            upsert_status_conn(&tx, &status)?;
            if let Some(ref e) = ev {
                insert_event_conn(&tx, e)?;
            }

            if task.mainland_reachability_enabled {
                let mut class = classify_mainland_reachability(
                    &agent_error,
                    &path_hops,
                    &line,
                    &task.expected_line,
                    &status,
                    target_reached,
                    &resolved_target,
                );
                if class.line_state != MAINLAND_LINE_STATE_SWITCHING {
                    let cur_line = status.current_line.clone();
                    update_mainland_baseline(&mut status, &class, &cur_line, now);
                    if status.baseline_ready && status.baseline_line == status.current_line.trim() {
                        if class.line_state == MAINLAND_LINE_STATE_REBASING {
                            class.line_state = MAINLAND_LINE_STATE_STABLE.to_string();
                        }
                        if class.target_reached
                            || (class.comparable
                                && !class.terminal_anchor.is_empty()
                                && status.baseline_terminal_anchor == class.terminal_anchor)
                        {
                            class.outcome = MAINLAND_OUTCOME_REACHABLE.to_string();
                        }
                    }
                    class.baseline_version = status.baseline_version;
                    upsert_status_conn(&tx, &status)?;
                }
                write_mainland_probe_sample_conn(&tx, &task, &class, now)?;
            }

            tx.commit()?;
            Ok((ev, status))
        })?;

        if task.mainland_reachability_enabled {
            let _ = evaluate_mainland_reachability(
                &self.db,
                &self.metrics,
                &self.agent_hub,
                &self.sender,
                &task.client,
                task.ip_version,
                Some(task.clone()),
                now,
            )
            .await;
        }

        if let Some(ev) = event {
            if should_send_event_notification(&task, &ev) {
                let db = Arc::clone(&self.db);
                let sender = Arc::clone(&self.sender);
                let t = task.clone();
                tokio::spawn(async move {
                    send_return_route_notification(&db, &sender, &t, &ev, false).await;
                });
            }
        } else if !is_pending_return_route_line(&line)
            && should_send_repeat_notification(&task, &status_snapshot, now)
        {
            if let Some(rem) = build_repeat_notification(&task, &status_snapshot, now) {
                let db = Arc::clone(&self.db);
                let sender = Arc::clone(&self.sender);
                let t = task.clone();
                tokio::spawn(async move {
                    send_return_route_notification(&db, &sender, &t, &rem, true).await;
                });
            }
        }

        Ok(())
    }

    pub fn cleanup_events(&self) -> Result<(), String> {
        let cutoff = (Utc::now() - ChronoDuration::days(RETURN_ROUTE_EVENT_RETENTION_DAYS))
            .to_rfc3339();
        self.db.with_conn(|conn| {
            conn.execute(
                "DELETE FROM return_route_events WHERE occurred_at < ?1",
                params![cutoff],
            )?;
            Ok(())
        })
    }

    pub fn cleanup_mainland_data(&self) -> Result<(), String> {
        cleanup_mainland_reachability_data(&self.db, Utc::now())
    }
}

// ---- State Machine & Notifications ----

pub fn apply_observation(
    status: &mut ReturnRouteStatus,
    task: &ReturnRouteTask,
    line: &str,
    now: DateTime<Utc>,
) -> Option<ReturnRouteEvent> {
    if is_pending_return_route_line(line) {
        status.candidate_line = line.to_string();
        status.candidate_count = 0;
        if status.current_line.is_empty() {
            status.state = "unknown".to_string();
        }
        return None;
    }
    advance_state(status, task, line, now)
}

fn advance_state(
    status: &mut ReturnRouteStatus,
    task: &ReturnRouteTask,
    line: &str,
    now: DateTime<Utc>,
) -> Option<ReturnRouteEvent> {
    let expected = normalize_return_route_line(&task.expected_line);
    if status.current_line.is_empty() && line == expected {
        status.current_line = line.to_string();
        status.state = "healthy".to_string();
        status.candidate_line.clear();
        status.candidate_count = 0;
        status.last_changed_at = Some(now);
        return None;
    }
    let mut target_state = "switched";
    let mut required = task.switch_confirm;
    let mut kind = "switch";
    let from = if status.current_line.is_empty() {
        expected.clone()
    } else {
        status.current_line.clone()
    };

    if line == expected {
        target_state = "healthy";
        required = task.recovery_confirm;
        kind = "recovery";
        if status.state != "switched" {
            status.current_line = line.to_string();
            status.state = "healthy".to_string();
            status.candidate_line.clear();
            status.candidate_count = 0;
            return None;
        }
    } else if status.state == "switched" && line == status.current_line {
        status.candidate_line.clear();
        status.candidate_count = 0;
        return None;
    }

    if status.candidate_line == line {
        status.candidate_count += 1;
    } else {
        status.candidate_line = line.to_string();
        status.candidate_count = 1;
    }

    if status.candidate_count < required {
        if status.current_line.is_empty() {
            status.state = "observing".to_string();
        }
        return None;
    }

    status.current_line = line.to_string();
    status.state = target_state.to_string();
    status.candidate_line.clear();
    status.candidate_count = 0;
    status.last_changed_at = Some(now);
    Some(ReturnRouteEvent {
        id: 0,
        task_id: task.id,
        client: task.client.clone(),
        task_name: task.name.clone(),
        carrier: task.carrier.clone(),
        region: task.region.clone(),
        target: task.target.clone(),
        ip_version: task.ip_version,
        expected_line: expected,
        kind: kind.to_string(),
        from_line: from,
        to_line: line.to_string(),
        confidence: status.confidence,
        asn_path: status.asn_path.clone(),
        route_path: status.route_path.clone(),
        detail: String::new(),
        occurred_at: now,
    })
}

fn should_send_event_notification(task: &ReturnRouteTask, event: &ReturnRouteEvent) -> bool {
    match event.kind.as_str() {
        "switch" => task.notify,
        "recovery" => task.notify_recovery,
        _ => false,
    }
}

fn should_send_repeat_notification(
    task: &ReturnRouteTask,
    status: &ReturnRouteStatus,
    now: DateTime<Utc>,
) -> bool {
    if !task.notify || status.state != "switched" || status.current_line.trim().is_empty() {
        return false;
    }
    repeat_notification_due(status.last_notified_at, task.cooldown, now)
}

fn build_repeat_notification(
    task: &ReturnRouteTask,
    status: &ReturnRouteStatus,
    now: DateTime<Utc>,
) -> Option<ReturnRouteEvent> {
    if status.state != "switched" || status.current_line.trim().is_empty() {
        return None;
    }
    let expected = normalize_return_route_line(&task.expected_line);
    Some(ReturnRouteEvent {
        id: 0,
        task_id: task.id,
        client: task.client.clone(),
        task_name: task.name.clone(),
        carrier: task.carrier.clone(),
        region: task.region.clone(),
        target: task.target.clone(),
        ip_version: task.ip_version,
        expected_line: expected.clone(),
        kind: "switch".to_string(),
        from_line: expected,
        to_line: status.current_line.clone(),
        confidence: status.confidence,
        asn_path: status.asn_path.clone(),
        route_path: status.route_path.clone(),
        detail: String::new(),
        occurred_at: now,
    })
}

async fn send_return_route_notification(
    db: &DbCore,
    sender: &Arc<MessageSenderService>,
    task: &ReturnRouteTask,
    event: &ReturnRouteEvent,
    repeated: bool,
) {
    let Ok(Some((notify, notify_rec, cooldown))) = db.with_conn(|conn| {
        conn.query_row(
            "SELECT notify, notify_recovery, cooldown FROM return_route_tasks WHERE id = ?1",
            params![task.id as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0).unwrap_or(0) != 0,
                    r.get::<_, i64>(1).unwrap_or(0) != 0,
                    r.get::<_, i32>(2).unwrap_or(1800),
                ))
            },
        )
        .optional()
    }) else {
        return;
    };
    if repeated {
        if !notify {
            return;
        }
    } else if (event.kind == "switch" && !notify) || (event.kind == "recovery" && !notify_rec) {
        return;
    }

    let now = Utc::now();
    let silenced = alert_silence::is_silenced(db, KIND_RETURN_ROUTE, &task.id.to_string(), now);
    if silenced && (repeated || event.kind != "recovery") {
        return;
    }
    if repeated {
        let last_notified = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT last_notified_at FROM return_route_statuses WHERE task_id = ?1",
                    params![task.id as i64],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
            })
            .ok()
            .flatten()
            .flatten()
            .and_then(|s| parse_db_dt(&s));
        if !repeat_notification_due(last_notified, cooldown, now) {
            return;
        }
    }

    let title = if repeated {
        "回程线路仍处于切线状态"
    } else if event.kind == "recovery" {
        "回程线路已恢复"
    } else {
        "回程线路已切换"
    };
    let expected = if event.expected_line.trim().is_empty() {
        task.expected_line.trim()
    } else {
        event.expected_line.trim()
    };
    let body = format!(
        "任务：{}\n运营商/地区：{} / {}\n探测目标：{}\n预期线路：{}\n线路变化：{} -> {}\n识别置信度：{:.0}%\n关键 ASN：{}",
        task.name,
        return_route_carrier_name(&task.carrier),
        task.region,
        task.target,
        expected,
        event.from_line,
        event.to_line,
        event.confidence * 100.0,
        event.asn_path.join(" -> ")
    );
    let client = task.client_info.clone().unwrap_or_else(|| Client {
        uuid: task.client.clone(),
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
    });
    if sender
        .send_event(EventMessage {
            kind: ROUTE_KIND_RETURN.to_string(),
            event: EVENT_RETURN_ROUTE.to_string(),
            clients: vec![client],
            time: event.occurred_at,
            message: format!("{title}\n{body}"),
            emoji: String::new(),
        })
        .await
        .is_ok()
    {
        let _ = db.with_conn(|conn| {
            conn.execute(
                "UPDATE return_route_statuses SET last_notified_at = ?1 WHERE task_id = ?2",
                params![now.to_rfc3339(), task.id as i64],
            )?;
            Ok(())
        });
    }
}

// ---- Normalization & Validation ----

fn normalize_task_fields(task: &mut ReturnRouteTask) -> Result<(), String> {
    task.name = task.name.trim().to_string();
    task.client = task.client.trim().to_string();
    task.carrier = task.carrier.trim().to_ascii_lowercase();
    task.region = task.region.trim().to_string();
    task.target = task.target.trim().to_string();
    task.expected_line = normalize_return_route_line(&task.expected_line);
    task.protocol = task.protocol.trim().to_ascii_lowercase();
    if task.name.is_empty() || task.target.is_empty() || task.expected_line.is_empty() {
        return Err("任务名称、探测目标和预期线路为必填项".to_string());
    }
    if !matches!(task.carrier.as_str(), "mobile" | "telecom" | "unicom") {
        return Err(format!("unsupported carrier {:?}", task.carrier));
    }
    if task.ip_version != 4 && task.ip_version != 6 {
        return Err("ip_version must be 4 or 6".to_string());
    }
    if task.protocol.is_empty() {
        task.protocol = "icmp".to_string();
    }
    if task.protocol != "icmp" {
        return Err("snapshot currently supports the built-in ICMP route probe".to_string());
    }
    if !is_return_route_line(&task.expected_line) {
        return Err(format!("unsupported expected_line {:?}", task.expected_line));
    }
    if task.interval < 60 || task.interval > 86400 {
        return Err("interval must be between 60 and 86400 seconds".to_string());
    }
    if task.switch_confirm < 1
        || task.switch_confirm > 20
        || task.recovery_confirm < 1
        || task.recovery_confirm > 20
    {
        return Err("confirmation counts must be between 1 and 20".to_string());
    }
    if task.cooldown < 0 || task.cooldown > 604800 {
        return Err("cooldown must be between 0 and 604800 seconds".to_string());
    }
    Ok(())
}

fn normalize_task_with_db(db: &DbCore, task: &mut ReturnRouteTask) -> Result<(), String> {
    normalize_task_fields(task)?;
    if task.client.is_empty() {
        return Err("任务名称、客户端、探测目标和预期线路为必填项".to_string());
    }
    let exists: i64 = db.with_conn(|conn| {
        conn.query_row(
            "SELECT COUNT(*) FROM clients WHERE uuid = ?1",
            params![task.client],
            |r| r.get(0),
        )
    })?;
    if exists == 0 {
        return Err("client not found".to_string());
    }
    if task.mainland_reachability_ping_task_id == Some(0) {
        task.mainland_reachability_ping_task_id = None;
    }
    let Some(pid) = task.mainland_reachability_ping_task_id else {
        if task.mainland_reachability_enabled {
            return Err("开启疑似被墙判定时需选择辅助延迟监测任务".to_string());
        }
        return Ok(());
    };
    let raw_clients: Option<String> = db.with_conn(|conn| {
        conn.query_row(
            "SELECT COALESCE(clients, '[]') FROM ping_tasks WHERE id = ?1",
            params![pid as i64],
            |r| r.get(0),
        )
        .optional()
    })?;
    let Some(raw) = raw_clients else {
        return Err("辅助延迟监测任务不存在".to_string());
    };
    let clients: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
    if !clients.iter().any(|c| c == &task.client) {
        return Err("辅助延迟监测任务未分配给当前服务器".to_string());
    }
    Ok(())
}

fn normalize_template(tpl: &mut ReturnRouteTemplate) -> Result<(), String> {
    let mut dummy = ReturnRouteTask {
        id: 0,
        name: tpl.name.trim().to_string(),
        client: String::new(),
        client_info: None,
        carrier: tpl.carrier.clone(),
        region: tpl.region.clone(),
        target: tpl.target.clone(),
        ip_version: tpl.ip_version,
        expected_line: tpl.expected_line.clone(),
        protocol: tpl.protocol.clone(),
        interval: tpl.interval,
        switch_confirm: tpl.switch_confirm,
        recovery_confirm: tpl.recovery_confirm,
        cooldown: tpl.cooldown,
        notify: tpl.notify,
        notify_recovery: tpl.notify_recovery,
        mainland_reachability_enabled: false,
        mainland_reachability_notify: true,
        mainland_reachability_recovery_notify: true,
        mainland_reachability_ping_task_id: None,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    normalize_task_fields(&mut dummy)?;
    tpl.name = dummy.name;
    tpl.carrier = dummy.carrier;
    tpl.region = dummy.region;
    tpl.target = dummy.target;
    tpl.ip_version = dummy.ip_version;
    tpl.expected_line = dummy.expected_line;
    tpl.protocol = dummy.protocol;
    tpl.interval = dummy.interval;
    tpl.switch_confirm = dummy.switch_confirm;
    tpl.recovery_confirm = dummy.recovery_confirm;
    tpl.cooldown = dummy.cooldown;
    tpl.notify = dummy.notify;
    tpl.notify_recovery = dummy.notify_recovery;
    tpl.enabled = true;
    Ok(())
}

fn ensure_template_name_unique(db: &DbCore, tpl: &ReturnRouteTemplate) -> Result<(), String> {
    let name = tpl.name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Err("任务名称、探测目标和预期线路为必填项".to_string());
    }
    let count: i64 = db.with_conn(|conn| {
        if tpl.id != 0 {
            conn.query_row(
                "SELECT COUNT(*) FROM return_route_templates WHERE LOWER(name) = ?1 AND id <> ?2",
                params![name, tpl.id as i64],
                |r| r.get(0),
            )
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM return_route_templates WHERE LOWER(name) = ?1",
                params![name],
                |r| r.get(0),
            )
        }
    })?;
    if count > 0 {
        return Err("已有相同名称的模板".to_string());
    }
    Ok(())
}

fn normalized_ip_version(v: i32) -> i32 {
    if v == 6 {
        6
    } else {
        4
    }
}

fn task_slot_key(task: &ReturnRouteTask) -> String {
    format!(
        "{}\0{}\0{}\0{}\0{}",
        task.client.trim().to_ascii_lowercase(),
        task.carrier.trim().to_ascii_lowercase(),
        normalized_ip_version(task.ip_version),
        normalize_return_route_line(&task.expected_line),
        task.target.trim().to_ascii_lowercase(),
    )
}

fn task_slot_taken(
    db: &DbCore,
    task: &ReturnRouteTask,
    except_ids: &[u64],
) -> Result<bool, String> {
    let client = task.client.trim().to_ascii_lowercase();
    let carrier = task.carrier.trim().to_ascii_lowercase();
    let target = task.target.trim().to_ascii_lowercase();
    let line = normalize_return_route_line(&task.expected_line);
    let ip_ver = normalized_ip_version(task.ip_version);
    let except: HashSet<u64> = except_ids.iter().copied().filter(|&x| x > 0).collect();

    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id FROM return_route_tasks
             WHERE LOWER(client) = ?1 AND LOWER(carrier) = ?2 AND LOWER(target) = ?3
               AND expected_line = ?4
               AND (ip_version = ?5 OR (?5 = 4 AND (ip_version IS NULL OR ip_version NOT IN (4, 6))))",
        )?;
        let rows = stmt.query_map(params![client, carrier, target, line, ip_ver], |r| {
            Ok(r.get::<_, i64>(0)?.max(0) as u64)
        })?;
        for r in rows {
            let id = r?;
            if !except.contains(&id) {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

fn ensure_task_slot_free(
    db: &DbCore,
    task: &ReturnRouteTask,
    except_ids: &[u64],
) -> Result<(), String> {
    if task_slot_taken(db, task, except_ids)? {
        Err(ERR_RETURN_ROUTE_TASK_SLOT_TAKEN.to_string())
    } else {
        Ok(())
    }
}

fn task_name_for_client(client_name: &str, task_name: &str, ip_version: i32) -> String {
    let cn = if client_name.trim().is_empty() {
        "client"
    } else {
        client_name.trim()
    };
    let tn = if task_name.trim().is_empty() {
        "task"
    } else {
        task_name.trim()
    };
    let ver = if ip_version == 6 { "V6" } else { "V4" };
    format!("{cn}_{tn}_{ver}")
}

fn unique_u64s(ids: &[u64]) -> Vec<u64> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &id in ids {
        if id > 0 && seen.insert(id) {
            out.push(id);
        }
    }
    out
}

fn unique_client_uuids(vals: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in vals {
        let t = v.trim();
        if t.is_empty() {
            continue;
        }
        if seen.insert(t.to_ascii_lowercase()) {
            out.push(t.to_string());
        }
    }
    out
}

fn normalize_pagination(page: i64, page_size: i64) -> (i64, i64) {
    let p = if page < 1 { 1 } else { page };
    let ps = if page_size < 1 {
        20
    } else if page_size > 100 {
        100
    } else {
        page_size
    };
    (p, ps)
}

fn normalize_query_values<F: Fn(&str) -> String>(
    single: &str,
    multiple: &[String],
    norm: F,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in std::iter::once(single).chain(multiple.iter().map(String::as_str)) {
        let v = norm(raw);
        if !v.is_empty() && seen.insert(v.clone()) {
            out.push(v);
        }
    }
    out
}

// ---- SQL Row Mappers & Helpers ----

pub(crate) fn row_to_task(r: &rusqlite::Row<'_>) -> Result<ReturnRouteTask, rusqlite::Error> {
    Ok(ReturnRouteTask {
        id: r.get::<_, i64>(0)?.max(0) as u64,
        name: r.get::<_, String>(1).unwrap_or_default(),
        client: r.get::<_, String>(2).unwrap_or_default(),
        client_info: None,
        carrier: r.get::<_, String>(3).unwrap_or_default(),
        region: r.get::<_, String>(4).unwrap_or_default(),
        target: r.get::<_, String>(5).unwrap_or_default(),
        ip_version: r.get::<_, i32>(6).unwrap_or(4),
        expected_line: r.get::<_, String>(7).unwrap_or_default(),
        protocol: r.get::<_, String>(8).unwrap_or_else(|_| "icmp".into()),
        interval: r.get::<_, i32>(9).unwrap_or(180),
        switch_confirm: r.get::<_, i32>(10).unwrap_or(2),
        recovery_confirm: r.get::<_, i32>(11).unwrap_or(3),
        cooldown: r.get::<_, i32>(12).unwrap_or(1800),
        notify: r.get::<_, i64>(13).unwrap_or(1) != 0,
        notify_recovery: r.get::<_, i64>(14).unwrap_or(1) != 0,
        mainland_reachability_enabled: r.get::<_, i64>(15).unwrap_or(0) != 0,
        mainland_reachability_notify: r.get::<_, i64>(16).unwrap_or(1) != 0,
        mainland_reachability_recovery_notify: r.get::<_, i64>(17).unwrap_or(1) != 0,
        mainland_reachability_ping_task_id: r
            .get::<_, Option<i64>>(18)?
            .filter(|&v| v > 0)
            .map(|v| v as u64),
        enabled: r.get::<_, i64>(19).unwrap_or(1) != 0,
        created_at: r
            .get::<_, Option<String>>(20)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
        updated_at: r
            .get::<_, Option<String>>(21)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
    })
}

fn row_to_template(r: &rusqlite::Row<'_>) -> Result<ReturnRouteTemplate, rusqlite::Error> {
    Ok(ReturnRouteTemplate {
        id: r.get::<_, i64>(0)?.max(0) as u64,
        name: r.get::<_, String>(1).unwrap_or_default(),
        carrier: r.get::<_, String>(2).unwrap_or_default(),
        region: r.get::<_, String>(3).unwrap_or_default(),
        target: r.get::<_, String>(4).unwrap_or_default(),
        ip_version: r.get::<_, i32>(5).unwrap_or(4),
        expected_line: r.get::<_, String>(6).unwrap_or_default(),
        protocol: r.get::<_, String>(7).unwrap_or_else(|_| "icmp".into()),
        interval: r.get::<_, i32>(8).unwrap_or(180),
        switch_confirm: r.get::<_, i32>(9).unwrap_or(2),
        recovery_confirm: r.get::<_, i32>(10).unwrap_or(3),
        cooldown: r.get::<_, i32>(11).unwrap_or(1800),
        notify: r.get::<_, i64>(12).unwrap_or(1) != 0,
        notify_recovery: r.get::<_, i64>(13).unwrap_or(1) != 0,
        enabled: r.get::<_, i64>(14).unwrap_or(1) != 0,
        apply_to_new: r.get::<_, i64>(15).unwrap_or(0) != 0,
        created_at: r
            .get::<_, Option<String>>(16)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
        updated_at: r
            .get::<_, Option<String>>(17)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
    })
}

fn row_to_status(r: &rusqlite::Row<'_>) -> Result<ReturnRouteStatus, rusqlite::Error> {
    let asn_raw = r.get::<_, Option<String>>(4)?.unwrap_or_default();
    let route_raw = r.get::<_, Option<String>>(5)?.unwrap_or_default();
    Ok(ReturnRouteStatus {
        task_id: r.get::<_, i64>(0)?.max(0) as u64,
        current_line: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        state: r
            .get::<_, Option<String>>(2)?
            .unwrap_or_else(|| "pending".into()),
        confidence: r.get::<_, f64>(3).unwrap_or(0.0),
        asn_path: serde_json::from_str(&asn_raw).unwrap_or_default(),
        route_path: serde_json::from_str(&route_raw).unwrap_or_default(),
        candidate_line: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        candidate_count: r.get::<_, i32>(7).unwrap_or(0),
        last_error: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        last_checked_at: r.get::<_, Option<String>>(9)?.and_then(|s| parse_db_dt(&s)),
        last_changed_at: r.get::<_, Option<String>>(10)?.and_then(|s| parse_db_dt(&s)),
        last_notified_at: r.get::<_, Option<String>>(11)?.and_then(|s| parse_db_dt(&s)),
        baseline_line: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        baseline_version: r.get::<_, i32>(13).unwrap_or(0),
        baseline_route_signature: r.get::<_, Option<String>>(14)?.unwrap_or_default(),
        baseline_terminal_ttl: r.get::<_, i32>(15).unwrap_or(0),
        baseline_terminal_anchor: r.get::<_, Option<String>>(16)?.unwrap_or_default(),
        baseline_target_reached: r.get::<_, i64>(17).unwrap_or(0) != 0,
        baseline_ready: r.get::<_, i64>(18).unwrap_or(0) != 0,
        baseline_updated_at: r.get::<_, Option<String>>(19)?.and_then(|s| parse_db_dt(&s)),
        baseline_recent: r.get::<_, Option<String>>(20)?.unwrap_or_default(),
        updated_at: r
            .get::<_, Option<String>>(21)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
    })
}

fn row_to_event(r: &rusqlite::Row<'_>) -> Result<ReturnRouteEvent, rusqlite::Error> {
    let asn_raw = r.get::<_, Option<String>>(13)?.unwrap_or_default();
    let route_raw = r.get::<_, Option<String>>(14)?.unwrap_or_default();
    Ok(ReturnRouteEvent {
        id: r.get::<_, i64>(0)?.max(0) as u64,
        task_id: r.get::<_, i64>(1)?.max(0) as u64,
        client: r.get::<_, String>(2).unwrap_or_default(),
        task_name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        carrier: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        region: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        target: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        ip_version: r.get::<_, i32>(7).unwrap_or(4),
        expected_line: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        kind: r.get::<_, String>(9).unwrap_or_default(),
        from_line: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        to_line: r.get::<_, String>(11).unwrap_or_default(),
        confidence: r.get::<_, f64>(12).unwrap_or(0.0),
        asn_path: serde_json::from_str(&asn_raw).unwrap_or_default(),
        route_path: serde_json::from_str(&route_raw).unwrap_or_default(),
        detail: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
        occurred_at: r
            .get::<_, Option<String>>(16)?
            .and_then(|s| parse_db_dt(&s))
            .unwrap_or_else(Utc::now),
    })
}

fn load_task_by_id(db: &DbCore, id: u64) -> Result<Option<ReturnRouteTask>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, name, client, carrier, region, target, ip_version, expected_line, protocol,
                    interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                    mainland_reachability_enabled, mainland_reachability_notify,
                    mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                    enabled, created_at, updated_at
             FROM return_route_tasks WHERE id = ?1",
            params![id as i64],
            row_to_task,
        )
        .optional()
    })
}

fn load_tasks_by_ids(db: &DbCore, ids: &[u64]) -> Result<Vec<ReturnRouteTask>, String> {
    db.with_conn(|conn| {
        let mut out = Vec::new();
        for &id in ids {
            if let Some(t) = conn
                .query_row(
                    "SELECT id, name, client, carrier, region, target, ip_version, expected_line, protocol,
                            interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                            mainland_reachability_enabled, mainland_reachability_notify,
                            mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                            enabled, created_at, updated_at
                     FROM return_route_tasks WHERE id = ?1",
                    params![id as i64],
                    row_to_task,
                )
                .optional()?
            {
                out.push(t);
            }
        }
        out.sort_by_key(|t| t.id);
        Ok(out)
    })
}

fn load_templates_by_ids(db: &DbCore, ids: &[u64]) -> Result<Vec<ReturnRouteTemplate>, String> {
    db.with_conn(|conn| {
        let mut out = Vec::new();
        for &id in ids {
            if let Some(t) = conn
                .query_row(
                    "SELECT id, name, carrier, region, target, ip_version, expected_line, protocol,
                            interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                            enabled, apply_to_new, created_at, updated_at
                     FROM return_route_templates WHERE id = ?1",
                    params![id as i64],
                    row_to_template,
                )
                .optional()?
            {
                out.push(t);
            }
        }
        out.sort_by_key(|t| t.id);
        Ok(out)
    })
}

fn load_all_tasks(db: &DbCore) -> Result<Vec<ReturnRouteTask>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, name, client, carrier, region, target, ip_version, expected_line, protocol,
                    interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                    mainland_reachability_enabled, mainland_reachability_notify,
                    mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                    enabled, created_at, updated_at
             FROM return_route_tasks ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

fn load_all_statuses(db: &DbCore) -> Result<Vec<ReturnRouteStatus>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT task_id, current_line, state, confidence, asn_path, route_path,
                    candidate_line, candidate_count, last_error, last_checked_at,
                    last_changed_at, last_notified_at, baseline_line, baseline_version,
                    baseline_route_signature, baseline_terminal_ttl, baseline_terminal_anchor,
                    baseline_target_reached, baseline_ready, baseline_updated_at, baseline_recent,
                    updated_at
             FROM return_route_statuses",
        )?;
        let rows = stmt.query_map([], row_to_status)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub(crate) fn load_statuses_for_task_ids(
    db: &DbCore,
    ids: &[u64],
) -> Result<Vec<ReturnRouteStatus>, String> {
    db.with_conn(|conn| {
        let mut out = Vec::new();
        for &id in ids {
            if let Some(st) = load_status_conn(conn, id)? {
                out.push(st);
            }
        }
        Ok(out)
    })
}

fn load_status_conn(
    conn: &rusqlite::Connection,
    task_id: u64,
) -> Result<Option<ReturnRouteStatus>, rusqlite::Error> {
    conn.query_row(
        "SELECT task_id, current_line, state, confidence, asn_path, route_path,
                candidate_line, candidate_count, last_error, last_checked_at,
                last_changed_at, last_notified_at, baseline_line, baseline_version,
                baseline_route_signature, baseline_terminal_ttl, baseline_terminal_anchor,
                baseline_target_reached, baseline_ready, baseline_updated_at, baseline_recent,
                updated_at
         FROM return_route_statuses WHERE task_id = ?1",
        params![task_id as i64],
        row_to_status,
    )
    .optional()
}

fn upsert_status_conn(
    conn: &rusqlite::Connection,
    st: &ReturnRouteStatus,
) -> Result<(), rusqlite::Error> {
    let asn_json = serde_json::to_string(&st.asn_path).unwrap_or_else(|_| "[]".into());
    let route_json = serde_json::to_string(&st.route_path).unwrap_or_else(|_| "[]".into());
    conn.execute(
        "INSERT INTO return_route_statuses (
            task_id, current_line, state, confidence, asn_path, route_path,
            candidate_line, candidate_count, last_error, last_checked_at,
            last_changed_at, last_notified_at, baseline_line, baseline_version,
            baseline_route_signature, baseline_terminal_ttl, baseline_terminal_anchor,
            baseline_target_reached, baseline_ready, baseline_updated_at, baseline_recent,
            updated_at
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22
         )
         ON CONFLICT(task_id) DO UPDATE SET
            current_line = excluded.current_line,
            state = excluded.state,
            confidence = excluded.confidence,
            asn_path = excluded.asn_path,
            route_path = excluded.route_path,
            candidate_line = excluded.candidate_line,
            candidate_count = excluded.candidate_count,
            last_error = excluded.last_error,
            last_checked_at = excluded.last_checked_at,
            last_changed_at = excluded.last_changed_at,
            last_notified_at = excluded.last_notified_at,
            baseline_line = excluded.baseline_line,
            baseline_version = excluded.baseline_version,
            baseline_route_signature = excluded.baseline_route_signature,
            baseline_terminal_ttl = excluded.baseline_terminal_ttl,
            baseline_terminal_anchor = excluded.baseline_terminal_anchor,
            baseline_target_reached = excluded.baseline_target_reached,
            baseline_ready = excluded.baseline_ready,
            baseline_updated_at = excluded.baseline_updated_at,
            baseline_recent = excluded.baseline_recent,
            updated_at = excluded.updated_at",
        params![
            st.task_id as i64,
            st.current_line,
            st.state,
            st.confidence,
            asn_json,
            route_json,
            st.candidate_line,
            st.candidate_count,
            st.last_error,
            st.last_checked_at.map(|d| d.to_rfc3339()),
            st.last_changed_at.map(|d| d.to_rfc3339()),
            st.last_notified_at.map(|d| d.to_rfc3339()),
            st.baseline_line,
            st.baseline_version,
            st.baseline_route_signature,
            st.baseline_terminal_ttl,
            st.baseline_terminal_anchor,
            i32::from(st.baseline_target_reached),
            i32::from(st.baseline_ready),
            st.baseline_updated_at.map(|d| d.to_rfc3339()),
            st.baseline_recent,
            st.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub(crate) fn insert_return_route_event_db(
    db: &DbCore,
    ev: &ReturnRouteEvent,
) -> Result<(), String> {
    db.with_conn(|conn| insert_event_conn(conn, ev))
}

fn insert_event_conn(
    conn: &rusqlite::Connection,
    ev: &ReturnRouteEvent,
) -> Result<(), rusqlite::Error> {
    let asn_json = serde_json::to_string(&ev.asn_path).unwrap_or_else(|_| "[]".into());
    let route_json = serde_json::to_string(&ev.route_path).unwrap_or_else(|_| "[]".into());
    conn.execute(
        "INSERT INTO return_route_events (
            task_id, client, task_name, carrier, region, target, ip_version, expected_line,
            kind, from_line, to_line, confidence, asn_path, route_path, detail, occurred_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            ev.task_id as i64,
            ev.client,
            ev.task_name,
            ev.carrier,
            ev.region,
            ev.target,
            ev.ip_version,
            ev.expected_line,
            ev.kind,
            ev.from_line,
            ev.to_line,
            ev.confidence,
            asn_json,
            route_json,
            ev.detail,
            ev.occurred_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn load_recent_events(db: &DbCore, limit: i64) -> Result<Vec<ReturnRouteEvent>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, task_id, client, task_name, carrier, region, target, ip_version,
                    expected_line, kind, from_line, to_line, confidence, asn_path, route_path,
                    detail, occurred_at
             FROM return_route_events ORDER BY occurred_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], row_to_event)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

fn load_all_events(db: &DbCore) -> Result<Vec<ReturnRouteEvent>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, task_id, client, task_name, carrier, region, target, ip_version,
                    expected_line, kind, from_line, to_line, confidence, asn_path, route_path,
                    detail, occurred_at
             FROM return_route_events ORDER BY occurred_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], row_to_event)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

fn load_client_name_map(db: &DbCore) -> HashMap<String, String> {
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

pub(crate) fn attach_client_info(db: &DbCore, tasks: &mut [ReturnRouteTask]) {
    if tasks.is_empty() {
        return;
    }
    let map = load_client_name_map(db);
    let now = Utc::now();
    for t in tasks {
        if let Some(name) = map.get(&t.client) {
            t.client_info = Some(Client {
                uuid: t.client.clone(),
                token: String::new(),
                previous_token: String::new(),
                previous_token_expires_at: None,
                name: name.clone(),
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
            });
        }
    }
}
