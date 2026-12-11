use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::database::alert_silence::parse_db_dt;
use crate::database::dbcore::DbCore;
use crate::database::metricstore::{MetricStoreService, PingLossStats};
use crate::database::models::Client;
use crate::database::ping_tasks::PingTask;
use crate::database::return_route::rules::{
    MainlandProbeClassification, MAINLAND_LINE_STATE_REBASING, MAINLAND_LINE_STATE_SWITCHING,
};
use crate::database::return_route::{
    repeat_notification_due, return_route_carrier_name, ReturnRouteEvent, ReturnRouteStatus,
    ReturnRouteTask, MAINLAND_DISPLAY_COLLECTING, MAINLAND_DISPLAY_INSUFFICIENT,
    MAINLAND_DISPLAY_NORMAL, MAINLAND_DISPLAY_SINGLE_CARRIER,
    MAINLAND_DISPLAY_SUSPECTED_BLOCKED, MAINLAND_DISPLAY_UNDETERMINED, MAINLAND_EVENT_BLOCKED,
    MAINLAND_EVENT_RECOVERY, MAINLAND_EVENT_REPEAT, MAINLAND_LINE_BLOCKED,
    MAINLAND_LINE_REACHABLE, MAINLAND_OUTCOME_INDETERMINATE, MAINLAND_OUTCOME_INVALID,
    MAINLAND_OUTCOME_REACHABLE, MAINLAND_OUTCOME_TRUNCATED, MAINLAND_STATE_NORMAL,
    MAINLAND_STATE_OBSERVING, MAINLAND_STATE_RECOVERING, MAINLAND_STATE_SUSPECTED_BLOCKED,
    MAINLAND_STATE_UNDETERMINED,
};
use crate::utils::message_sender::{
    EventMessage, MessageSenderService, EVENT_RETURN_ROUTE, KIND_MAINLAND_REACHABILITY,
};
use crate::utils::timeutil;
use crate::web::agent::AgentHub;

const MAINLAND_SAMPLE_RETENTION_SECS: i64 = 24 * 3600;
const MAINLAND_MIN_WINDOW_SECS: i64 = 5 * 60;
const MAINLAND_FAIL_RATE_THRESHOLD: f64 = 0.90;
const MAINLAND_MIN_VALID_SAMPLES: usize = 2;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MainlandCarrierStat {
    pub carrier: String,
    pub valid: usize,
    pub failures: usize,
    pub fail_rate: f64,
    pub abnormal: bool,
    pub has_baseline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_valid_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_line: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_note: String,
    pub window_seconds: i64,
    pub consecutive: usize,
    pub recovered: bool,
    pub path_candidate: bool,
    pub ping_ready: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ping_task_id: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ping_task_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ping_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ping_target: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub ping_total: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub ping_lost: i64,
    pub ping_loss_rate: f64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub ping_window_seconds: i64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct MainlandEvidenceBlob {
    evidence: Vec<MainlandCarrierStat>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    last_lines: HashMap<String, String>,
    window_seconds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MainlandReachabilityDetail {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failed_carriers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recovered_carriers: Vec<String>,
    window_seconds: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    evidence: Vec<MainlandCarrierStat>,
    agent_online: bool,
    high_confidence: bool,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    last_lines: HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    abnormal_started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    consecutive: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteReachabilityView {
    pub client: String,
    pub ip_version: i32,
    pub state: String,
    pub display: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_carriers: Vec<String>,
    pub high_confidence: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abnormal_started_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_changed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub last_lines: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<MainlandCarrierStat>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub window_seconds: i64,
}

#[derive(Debug, Clone)]
struct ReachabilityRow {
    id: i64,
    client: String,
    ip_version: i32,
    state: String,
    display: String,
    failed_carriers: Vec<String>,
    carrier_evidence: String,
    high_confidence: bool,
    abnormal_started_at: Option<DateTime<Utc>>,
    last_changed_at: Option<DateTime<Utc>>,
    last_notified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct ProbeSampleRow {
    task_id: u64,
    outcome: String,
    classified_line: String,
    line_state: String,
    terminal_anchor: String,
    baseline_version: i32,
    checked_at: DateTime<Utc>,
}

fn mainland_window_secs(interval: i32) -> i64 {
    let w = (interval as i64) * 2;
    w.max(MAINLAND_MIN_WINDOW_SECS)
}

fn mainland_assist_window_secs(return_interval: i32, ping_interval: i32) -> i64 {
    let mut w = mainland_window_secs(return_interval);
    if ping_interval > 0 {
        w = w.max((ping_interval as i64) * 2);
    }
    w
}

pub fn hide_invalid_mainland_ping_associations(
    db: &DbCore,
    tasks: &mut [ReturnRouteTask],
) -> Result<(), String> {
    let ids: HashSet<u64> = tasks
        .iter()
        .filter_map(|t| t.mainland_reachability_ping_task_id.filter(|&id| id > 0))
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let by_id = load_ping_tasks_map(db, &ids)?;
    for task in tasks {
        if let Some(pid) = task.mainland_reachability_ping_task_id {
            if pid == 0 {
                task.mainland_reachability_ping_task_id = None;
                continue;
            }
            let valid = by_id
                .get(&pid)
                .map(|p| p.id > 0 && p.applies_to_client(&task.client))
                .unwrap_or(false);
            if !valid {
                task.mainland_reachability_ping_task_id = None;
            }
        }
    }
    Ok(())
}

fn load_ping_tasks_map(db: &DbCore, ids: &HashSet<u64>) -> Result<HashMap<u64, PingTask>, String> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    db.with_conn(|conn| {
        let mut map = HashMap::new();
        for &id in ids {
            let row = conn
                .query_row(
                    "SELECT id, weight, name, clients, all_clients, type, target, interval
                     FROM ping_tasks WHERE id = ?1",
                    params![id as i64],
                    |r| {
                        let raw = r.get::<_, Option<String>>(3)?.unwrap_or_default();
                        let clients: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                        Ok(PingTask {
                            id: r.get::<_, i64>(0)?.max(0) as u64,
                            weight: r.get::<_, i32>(1).unwrap_or(0),
                            name: r.get::<_, String>(2).unwrap_or_default(),
                            clients,
                            default_on: r.get::<_, i64>(4).unwrap_or(0) != 0,
                            task_type: r.get::<_, String>(5).unwrap_or_else(|_| "icmp".into()),
                            target: r.get::<_, String>(6).unwrap_or_default(),
                            interval: r.get::<_, i32>(7).unwrap_or(60),
                        })
                    },
                )
                .optional()?;
            if let Some(p) = row {
                map.insert(p.id, p);
            }
        }
        Ok(map)
    })
}

pub fn write_mainland_probe_sample_conn(
    conn: &rusqlite::Connection,
    task: &ReturnRouteTask,
    class: &MainlandProbeClassification,
    now: DateTime<Utc>,
) -> Result<(), rusqlite::Error> {
    if !task.mainland_reachability_enabled {
        return Ok(());
    }
    let Some(ping_id) = task.mainland_reachability_ping_task_id.filter(|&id| id > 0) else {
        return Ok(());
    };
    let raw_clients: Option<String> = conn
        .query_row(
            "SELECT clients FROM ping_tasks WHERE id = ?1",
            params![ping_id as i64],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let Some(raw_clients) = raw_clients else {
        return Ok(());
    };
    let clients: Vec<String> = serde_json::from_str(&raw_clients).unwrap_or_default();
    if !clients.iter().any(|c| c == &task.client) {
        return Ok(());
    }

    conn.execute(
        "INSERT INTO return_route_probe_samples (
            task_id, client, carrier, ip_version, outcome, classified_line, line_state,
            route_signature, terminal_ttl, terminal_anchor, target_reached, baseline_version, checked_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            task.id as i64,
            task.client,
            task.carrier,
            task.ip_version,
            class.outcome,
            class.classified_line,
            class.line_state,
            class.signature,
            class.terminal_ttl,
            class.terminal_anchor,
            i32::from(class.target_reached),
            class.baseline_version,
            now.to_rfc3339(),
        ],
    )?;
    cleanup_mainland_reachability_conn(conn, now)
}

pub fn cleanup_mainland_reachability_data(db: &DbCore, now: DateTime<Utc>) -> Result<(), String> {
    db.with_conn(|conn| cleanup_mainland_reachability_conn(conn, now))
}

fn cleanup_mainland_reachability_conn(
    conn: &rusqlite::Connection,
    now: DateTime<Utc>,
) -> Result<(), rusqlite::Error> {
    let cutoff = (now - ChronoDuration::seconds(MAINLAND_SAMPLE_RETENTION_SECS)).to_rfc3339();
    conn.execute(
        "DELETE FROM return_route_probe_samples WHERE checked_at < ?1",
        params![cutoff],
    )?;
    conn.execute(
        "DELETE FROM return_route_reachability_statuses
         WHERE NOT EXISTS (
             SELECT 1 FROM return_route_tasks
             WHERE return_route_tasks.client = return_route_reachability_statuses.client
               AND return_route_tasks.ip_version = return_route_reachability_statuses.ip_version
               AND return_route_tasks.enabled != 0
               AND return_route_tasks.mainland_reachability_enabled != 0
         )",
        [],
    )?;
    Ok(())
}

pub async fn evaluate_mainland_reachability(
    db: &DbCore,
    metrics: &MetricStoreService,
    agent_hub: &AgentHub,
    sender: &Arc<MessageSenderService>,
    client: &str,
    ip_version: i32,
    trigger: Option<ReturnRouteTask>,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if client.trim().is_empty() || (ip_version != 4 && ip_version != 6) {
        return Ok(());
    }
    let participating = load_participating_tasks(db, client, ip_version)?;
    let existing = load_reachability_row(db, client, ip_version)?;

    if participating.is_empty() {
        if let Some(ex) = existing {
            db.with_conn(|conn| {
                conn.execute(
                    "DELETE FROM return_route_reachability_statuses WHERE id = ?1",
                    params![ex.id],
                )?;
                Ok(())
            })?;
        }
        return Ok(());
    }

    let trigger_task = trigger
        .filter(|t| t.id > 0)
        .unwrap_or_else(|| participating[0].clone());

    // Official Go: only live WebSocket connection counts as online for mainland reachability.
    let online = agent_hub.get_connected_client(client).is_some();
    let prev_state = existing
        .as_ref()
        .map(|e| {
            if e.state.is_empty() {
                MAINLAND_STATE_NORMAL.to_string()
            } else {
                e.state.clone()
            }
        })
        .unwrap_or_else(|| MAINLAND_STATE_NORMAL.to_string());

    let (stats, last_lines, max_window_secs) =
        compute_carrier_stats(db, metrics, &participating, now).await?;

    let mut carriers: Vec<String> = participating
        .iter()
        .map(|t| t.carrier.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    carriers.sort();

    let mut baseline_carriers = 0usize;
    let mut abnormal_carriers = Vec::new();
    let mut recovered_carriers = Vec::new();
    let mut missing_baseline = false;

    for carrier in &carriers {
        let Some(stat) = stats.get(carrier) else {
            missing_baseline = true;
            continue;
        };
        if !stat.has_baseline {
            missing_baseline = true;
            continue;
        }
        baseline_carriers += 1;
        if stat.abnormal {
            abnormal_carriers.push(carrier.clone());
        }
        if stat.recovered {
            recovered_carriers.push(carrier.clone());
        }
    }
    abnormal_carriers.sort();
    recovered_carriers.sort();

    let simultaneous = abnormal_simultaneous(&stats, &abnormal_carriers, now);
    let blocked_match = online && abnormal_carriers.len() >= 2 && simultaneous;
    let recovered = recovered_carriers.len() >= 2;

    let mut next_state = prev_state.clone();
    let display;
    let mut notify_kind = "";
    let mut high_confidence = abnormal_carriers.len() >= 3;
    let mut abnormal_started = existing.as_ref().and_then(|e| e.abnormal_started_at);

    if !online {
        display = MAINLAND_DISPLAY_UNDETERMINED.to_string();
        if existing.as_ref().map(|e| e.state.is_empty()).unwrap_or(true) {
            next_state = MAINLAND_STATE_UNDETERMINED.to_string();
        }
    } else if carriers.len() < 2 {
        display = MAINLAND_DISPLAY_INSUFFICIENT.to_string();
        if matches!(
            prev_state.as_str(),
            MAINLAND_STATE_SUSPECTED_BLOCKED | MAINLAND_STATE_RECOVERING | MAINLAND_STATE_OBSERVING
        ) {
            next_state = MAINLAND_STATE_NORMAL.to_string();
            abnormal_started = None;
        }
    } else if blocked_match {
        high_confidence = abnormal_carriers.len() >= 3;
        match prev_state.as_str() {
            MAINLAND_STATE_OBSERVING => {
                next_state = MAINLAND_STATE_SUSPECTED_BLOCKED.to_string();
                display = MAINLAND_DISPLAY_SUSPECTED_BLOCKED.to_string();
                notify_kind = MAINLAND_EVENT_BLOCKED;
                if abnormal_started.is_none() {
                    abnormal_started = Some(now);
                }
            }
            MAINLAND_STATE_SUSPECTED_BLOCKED | MAINLAND_STATE_RECOVERING => {
                next_state = MAINLAND_STATE_SUSPECTED_BLOCKED.to_string();
                display = MAINLAND_DISPLAY_SUSPECTED_BLOCKED.to_string();
                let max_cd = participating.iter().map(|t| t.cooldown).max().unwrap_or(0);
                let last_notified = existing.as_ref().and_then(|e| e.last_notified_at);
                if repeat_notification_due(last_notified, max_cd, now) {
                    notify_kind = MAINLAND_EVENT_REPEAT;
                }
            }
            _ => {
                next_state = MAINLAND_STATE_OBSERVING.to_string();
                display = MAINLAND_DISPLAY_NORMAL.to_string();
                if abnormal_started.is_none() {
                    abnormal_started = Some(now);
                }
            }
        }
    } else if prev_state == MAINLAND_STATE_SUSPECTED_BLOCKED
        || prev_state == MAINLAND_STATE_RECOVERING
    {
        if recovered && online {
            next_state = MAINLAND_STATE_NORMAL.to_string();
            display = MAINLAND_DISPLAY_NORMAL.to_string();
            notify_kind = MAINLAND_EVENT_RECOVERY;
            abnormal_started = existing.as_ref().and_then(|e| e.abnormal_started_at);
        } else {
            next_state = MAINLAND_STATE_RECOVERING.to_string();
            display = MAINLAND_DISPLAY_SUSPECTED_BLOCKED.to_string();
        }
    } else if prev_state == MAINLAND_STATE_OBSERVING {
        next_state = MAINLAND_STATE_NORMAL.to_string();
        abnormal_started = None;
        if abnormal_carriers.len() == 1 {
            display = MAINLAND_DISPLAY_SINGLE_CARRIER.to_string();
        } else if missing_baseline && baseline_carriers < 2 {
            display = MAINLAND_DISPLAY_COLLECTING.to_string();
        } else {
            display = MAINLAND_DISPLAY_NORMAL.to_string();
        }
    } else if abnormal_carriers.len() == 1 {
        display = MAINLAND_DISPLAY_SINGLE_CARRIER.to_string();
        next_state = MAINLAND_STATE_NORMAL.to_string();
    } else if missing_baseline && baseline_carriers < 2 {
        display = MAINLAND_DISPLAY_COLLECTING.to_string();
    } else {
        display = MAINLAND_DISPLAY_NORMAL.to_string();
        if next_state == MAINLAND_STATE_UNDETERMINED {
            next_state = MAINLAND_STATE_NORMAL.to_string();
        }
    }

    if !online {
        notify_kind = "";
    }
    if (next_state == MAINLAND_STATE_NORMAL || next_state == MAINLAND_STATE_UNDETERMINED)
        && notify_kind != MAINLAND_EVENT_RECOVERY
        && next_state == MAINLAND_STATE_NORMAL
        && display != MAINLAND_DISPLAY_SUSPECTED_BLOCKED
    {
        abnormal_started = None;
    }
    if notify_kind == MAINLAND_EVENT_RECOVERY {
        abnormal_started = existing.as_ref().and_then(|e| e.abnormal_started_at);
    }

    let changed = match &existing {
        None => true,
        Some(ex) => ex.state != next_state || ex.display != display,
    };

    let evidence_list: Vec<MainlandCarrierStat> = carriers
        .iter()
        .filter_map(|c| stats.get(c).cloned())
        .collect();
    let blob = serde_json::to_string(&MainlandEvidenceBlob {
        evidence: evidence_list,
        last_lines: last_lines.clone(),
        window_seconds: max_window_secs,
    })
    .unwrap_or_default();

    let final_high_conf = high_confidence && display == MAINLAND_DISPLAY_SUSPECTED_BLOCKED;
    let last_changed = if changed {
        Some(now)
    } else {
        existing.as_ref().and_then(|e| e.last_changed_at)
    };
    let failed_json = serde_json::to_string(&abnormal_carriers).unwrap_or_else(|_| "[]".into());

    let row_id = db.with_conn(|conn| {
        if let Some(ex) = &existing {
            conn.execute(
                "UPDATE return_route_reachability_statuses
                 SET state = ?1, display = ?2, failed_carriers = ?3, carrier_evidence = ?4,
                     high_confidence = ?5, abnormal_started_at = ?6, last_changed_at = ?7, updated_at = ?8
                 WHERE id = ?9",
                params![
                    next_state,
                    display,
                    failed_json,
                    blob,
                    i32::from(final_high_conf),
                    abnormal_started.map(|d| d.to_rfc3339()),
                    last_changed.map(|d| d.to_rfc3339()),
                    now.to_rfc3339(),
                    ex.id,
                ],
            )?;
            Ok(ex.id)
        } else {
            conn.execute(
                "INSERT INTO return_route_reachability_statuses (
                    client, ip_version, state, display, failed_carriers, carrier_evidence,
                    high_confidence, abnormal_started_at, last_changed_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    client,
                    ip_version,
                    next_state,
                    display,
                    failed_json,
                    blob,
                    i32::from(final_high_conf),
                    abnormal_started.map(|d| d.to_rfc3339()),
                    last_changed.map(|d| d.to_rfc3339()),
                    now.to_rfc3339(),
                ],
            )?;
            Ok(conn.last_insert_rowid())
        }
    })?;

    if notify_kind.is_empty() {
        return Ok(());
    }

    let row_snapshot = ReachabilityRow {
        id: row_id,
        client: client.to_string(),
        ip_version,
        state: next_state,
        display,
        failed_carriers: abnormal_carriers.clone(),
        carrier_evidence: blob,
        high_confidence: final_high_conf,
        abnormal_started_at: abnormal_started,
        last_changed_at: last_changed,
        last_notified_at: existing.as_ref().and_then(|e| e.last_notified_at),
    };

    let (event, title, body) = build_mainland_event(
        &trigger_task,
        &participating,
        &row_snapshot,
        &stats,
        &last_lines,
        &abnormal_carriers,
        &recovered_carriers,
        online,
        max_window_secs,
        notify_kind,
        now,
    );
    super::insert_return_route_event_db(db, &event)?;

    let should_notify = match notify_kind {
        MAINLAND_EVENT_BLOCKED | MAINLAND_EVENT_REPEAT => {
            participating.iter().any(|t| t.mainland_reachability_notify)
        }
        MAINLAND_EVENT_RECOVERY => participating
            .iter()
            .any(|t| t.mainland_reachability_recovery_notify),
        _ => false,
    };
    if !should_notify {
        return Ok(());
    }

    let client_info = load_client_for_notify(db, client);
    let send_res = sender
        .send_event(EventMessage {
            kind: KIND_MAINLAND_REACHABILITY.to_string(),
            event: EVENT_RETURN_ROUTE.to_string(),
            clients: vec![client_info],
            time: event.occurred_at,
            message: format!("{title}\n{body}"),
            emoji: String::new(),
        })
        .await;
    if send_res.is_ok() {
        let _ = db.with_conn(|conn| {
            conn.execute(
                "UPDATE return_route_reachability_statuses SET last_notified_at = ?1 WHERE id = ?2",
                params![now.to_rfc3339(), row_id],
            )?;
            Ok(())
        });
    }
    Ok(())
}

async fn compute_carrier_stats(
    db: &DbCore,
    metrics: &MetricStoreService,
    participating: &[ReturnRouteTask],
    now: DateTime<Utc>,
) -> Result<(HashMap<String, MainlandCarrierStat>, HashMap<String, String>, i64), String> {
    let mut ping_ids = HashSet::new();
    let mut task_ids = Vec::with_capacity(participating.len());
    for t in participating {
        task_ids.push(t.id);
        if let Some(pid) = t.mainland_reachability_ping_task_id.filter(|&id| id > 0) {
            ping_ids.insert(pid);
        }
    }
    let ping_by_id = load_ping_tasks_map(db, &ping_ids)?;

    let mut max_window = MAINLAND_MIN_WINDOW_SECS;
    for t in participating {
        let ping_interval = t
            .mainland_reachability_ping_task_id
            .and_then(|id| ping_by_id.get(&id))
            .filter(|p| p.id > 0 && p.applies_to_client(&t.client))
            .map(|p| p.interval)
            .unwrap_or(0);
        max_window = max_window.max(mainland_assist_window_secs(t.interval, ping_interval));
    }

    let statuses = super::load_statuses_for_task_ids(db, &task_ids)?;
    let status_map: HashMap<u64, ReturnRouteStatus> =
        statuses.into_iter().map(|s| (s.task_id, s)).collect();

    let mut last_lines: HashMap<String, String> = HashMap::new();
    for t in participating {
        if let Some(st) = status_map.get(&t.id) {
            let line = st.current_line.trim();
            if !line.is_empty() && !last_lines.contains_key(&t.carrier) {
                last_lines.insert(t.carrier.clone(), line.to_string());
            }
        }
    }

    let cutoff_str = (now - ChronoDuration::seconds(MAINLAND_SAMPLE_RETENTION_SECS)).to_rfc3339();
    let samples = load_probe_samples(db, &task_ids, &cutoff_str)?;
    let mut samples_by_task: HashMap<u64, Vec<ProbeSampleRow>> = HashMap::new();
    for s in samples {
        samples_by_task.entry(s.task_id).or_default().push(s);
    }

    struct PingEv {
        task: PingTask,
        stats: PingLossStats,
        window_secs: i64,
        abnormal: bool,
    }
    struct Merged {
        valid: usize,
        failures: usize,
        has_baseline: bool,
        latest_valid: Option<DateTime<Utc>>,
        last_line: String,
        last_note: String,
        window_secs: i64,
        consecutive: usize,
        any_recovered: bool,
        pings: HashMap<u64, PingEv>,
    }

    let mut merged_by_carrier: HashMap<String, Merged> = HashMap::new();
    let mut ping_cache: HashMap<(String, u64, i64), PingLossStats> = HashMap::new();

    for task in participating {
        let ping_opt = task
            .mainland_reachability_ping_task_id
            .and_then(|id| ping_by_id.get(&id))
            .filter(|p| p.id > 0 && p.applies_to_client(&task.client));
        let ping_interval = ping_opt.map(|p| p.interval).unwrap_or(0);
        let window_secs = mainland_assist_window_secs(task.interval, ping_interval);
        let status = status_map.get(&task.id);
        let has_baseline = status
            .map(|s| {
                s.baseline_ready
                    && !s.baseline_line.trim().is_empty()
                    && s.baseline_line == s.current_line.trim()
            })
            .unwrap_or(false);

        let item = merged_by_carrier
            .entry(task.carrier.clone())
            .or_insert_with(|| Merged {
                valid: 0,
                failures: 0,
                has_baseline: false,
                latest_valid: None,
                last_line: String::new(),
                last_note: String::new(),
                window_secs,
                consecutive: 0,
                any_recovered: false,
                pings: HashMap::new(),
            });
        if window_secs > item.window_secs {
            item.window_secs = window_secs;
        }
        if has_baseline {
            item.has_baseline = true;
        }

        if let Some(ping) = ping_opt {
            let need_query = match item.pings.get(&ping.id) {
                None => true,
                Some(ev) => window_secs > ev.window_secs,
            };
            if need_query {
                let cache_key = (task.client.clone(), ping.id, window_secs);
                let loss = if let Some(cached) = ping_cache.get(&cache_key) {
                    cached.clone()
                } else {
                    let start = now - ChronoDuration::seconds(window_secs);
                    let queried = metrics
                        .query_ping_loss_stats(&task.client, ping.id, start, now)
                        .await
                        .unwrap_or_default();
                    ping_cache.insert(cache_key, queried.clone());
                    queried
                };
                let abnormal = loss.total >= MAINLAND_MIN_VALID_SAMPLES as i64
                    && loss.loss_ratio() >= MAINLAND_FAIL_RATE_THRESHOLD;
                item.pings.insert(
                    ping.id,
                    PingEv {
                        task: ping.clone(),
                        stats: loss,
                        window_secs,
                        abnormal,
                    },
                );
            }
        }

        let task_samples = samples_by_task
            .get(&task.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let consecutive = consecutive_reachable(task_samples);
        if consecutive > item.consecutive {
            item.consecutive = consecutive;
        }
        if consecutive >= task.recovery_confirm.max(1) as usize {
            item.any_recovered = true;
        }

        let cutoff = now - ChronoDuration::seconds(window_secs);
        let baseline_ver = status.map(|s| s.baseline_version).unwrap_or(0);
        for sample in task_samples {
            if sample.checked_at < cutoff {
                continue;
            }
            if sample.baseline_version != baseline_ver {
                continue;
            }
            if sample.outcome == MAINLAND_OUTCOME_INVALID
                || sample.outcome == MAINLAND_OUTCOME_INDETERMINATE
            {
                continue;
            }
            if sample.line_state == MAINLAND_LINE_STATE_SWITCHING
                || sample.line_state == MAINLAND_LINE_STATE_REBASING
            {
                continue;
            }
            if sample.outcome != MAINLAND_OUTCOME_REACHABLE
                && sample.outcome != MAINLAND_OUTCOME_TRUNCATED
            {
                continue;
            }
            item.valid += 1;
            if sample.outcome == MAINLAND_OUTCOME_TRUNCATED {
                item.failures += 1;
                if item.last_note.is_empty() && !sample.terminal_anchor.trim().is_empty() {
                    item.last_note = sample.terminal_anchor.clone();
                }
            }
            if !sample.classified_line.is_empty() && item.last_line.is_empty() {
                item.last_line = sample.classified_line.clone();
            }
            if item.latest_valid.map_or(true, |t| sample.checked_at > t) {
                item.latest_valid = Some(sample.checked_at);
            }
        }
        if let Some(st) = status {
            let line = st.current_line.trim();
            if !line.is_empty() && item.last_line.is_empty() {
                item.last_line = line.to_string();
            }
        }
    }

    let mut stats = HashMap::new();
    for (carrier, item) in merged_by_carrier {
        let fail_rate = if item.valid > 0 {
            item.failures as f64 / item.valid as f64
        } else {
            0.0
        };
        let path_candidate = item.has_baseline
            && item.valid >= MAINLAND_MIN_VALID_SAMPLES
            && fail_rate >= MAINLAND_FAIL_RATE_THRESHOLD;
        let mut ping_abnormal = false;
        let mut chosen: Option<&PingEv> = None;
        for ev in item.pings.values() {
            if chosen.is_none() {
                chosen = Some(ev);
            }
            if ev.abnormal {
                ping_abnormal = true;
                chosen = Some(ev);
                break;
            }
        }
        let mut st = MainlandCarrierStat {
            carrier: carrier.clone(),
            valid: item.valid,
            failures: item.failures,
            fail_rate,
            abnormal: path_candidate && ping_abnormal,
            has_baseline: item.has_baseline,
            latest_valid_at: item.latest_valid,
            last_line: item.last_line.clone(),
            last_note: item.last_note.clone(),
            window_seconds: item.window_secs,
            consecutive: item.consecutive,
            recovered: item.any_recovered,
            path_candidate,
            ..Default::default()
        };
        if let Some(ch) = chosen {
            st.ping_ready = true;
            st.ping_task_id = ch.task.id;
            st.ping_task_name = ch.task.name.clone();
            st.ping_type = ch.task.task_type.clone();
            st.ping_target = ch.task.target.clone();
            st.ping_total = ch.stats.total;
            st.ping_lost = ch.stats.lost;
            st.ping_loss_rate = ch.stats.loss_ratio();
            st.ping_window_seconds = ch.window_secs;
        }
        if !item.last_line.is_empty() {
            last_lines.insert(carrier.clone(), item.last_line);
        }
        if item.window_secs > max_window {
            max_window = item.window_secs;
        }
        stats.insert(carrier, st);
    }

    Ok((stats, last_lines, max_window))
}

fn consecutive_reachable(samples: &[ProbeSampleRow]) -> usize {
    let mut count = 0usize;
    for s in samples {
        if s.line_state == MAINLAND_LINE_STATE_SWITCHING
            || s.line_state == MAINLAND_LINE_STATE_REBASING
        {
            break;
        }
        if s.outcome == MAINLAND_OUTCOME_INVALID || s.outcome == MAINLAND_OUTCOME_INDETERMINATE {
            continue;
        }
        if s.outcome == MAINLAND_OUTCOME_REACHABLE {
            count += 1;
            continue;
        }
        break;
    }
    count
}

fn abnormal_simultaneous(
    stats: &HashMap<String, MainlandCarrierStat>,
    abnormal: &[String],
    now: DateTime<Utc>,
) -> bool {
    if abnormal.len() < 2 {
        return false;
    }
    let mut max_win = MAINLAND_MIN_WINDOW_SECS;
    for c in abnormal {
        let Some(st) = stats.get(c) else {
            return false;
        };
        if st.window_seconds > max_win {
            max_win = st.window_seconds;
        }
        if st.latest_valid_at.is_none() {
            return false;
        }
    }
    for c in abnormal {
        let st = &stats[c];
        if let Some(ts) = st.latest_valid_at {
            if (now - ts).num_seconds() > max_win {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn build_mainland_event(
    trigger: &ReturnRouteTask,
    participating: &[ReturnRouteTask],
    row: &ReachabilityRow,
    stats: &HashMap<String, MainlandCarrierStat>,
    last_lines: &HashMap<String, String>,
    abnormal: &[String],
    recovered: &[String],
    online: bool,
    window_secs: i64,
    kind: &str,
    now: DateTime<Utc>,
) -> (ReturnRouteEvent, String, String) {
    let mut consecutive = HashMap::new();
    let mut evidence = Vec::new();
    for task in participating {
        if !consecutive.contains_key(&task.carrier) {
            if let Some(st) = stats.get(&task.carrier) {
                consecutive.insert(task.carrier.clone(), st.consecutive);
                evidence.push(st.clone());
            }
        }
    }
    let detail = MainlandReachabilityDetail {
        failed_carriers: abnormal.to_vec(),
        recovered_carriers: recovered.to_vec(),
        window_seconds: window_secs,
        evidence,
        agent_online: online,
        high_confidence: row.high_confidence,
        last_lines: last_lines.clone(),
        abnormal_started_at: row.abnormal_started_at,
        consecutive,
    };
    let raw = serde_json::to_string(&detail).unwrap_or_default();
    let (title, from_line, to_line) = match kind {
        MAINLAND_EVENT_REPEAT => ("IP 仍疑似被墙", "", MAINLAND_LINE_BLOCKED),
        MAINLAND_EVENT_RECOVERY => (
            "大陆方向可达性已恢复",
            MAINLAND_LINE_BLOCKED,
            MAINLAND_LINE_REACHABLE,
        ),
        _ => ("IP 疑似被墙", "", MAINLAND_LINE_BLOCKED),
    };
    let ip_ver = if trigger.ip_version == 4 || trigger.ip_version == 6 {
        trigger.ip_version
    } else {
        row.ip_version
    };
    let event = ReturnRouteEvent {
        id: 0,
        task_id: trigger.id,
        client: trigger.client.clone(),
        task_name: trigger.name.clone(),
        carrier: String::new(),
        region: trigger.region.clone(),
        target: trigger.target.clone(),
        ip_version: ip_ver,
        expected_line: trigger.expected_line.clone(),
        kind: kind.to_string(),
        from_line: from_line.to_string(),
        to_line: to_line.to_string(),
        confidence: 1.0,
        asn_path: Vec::new(),
        route_path: Vec::new(),
        detail: raw,
        occurred_at: now,
    };
    let body = format_mainland_notification(
        trigger,
        participating,
        row,
        stats,
        last_lines,
        abnormal,
        recovered,
        online,
        window_secs,
        kind,
        now,
    );
    (event, title.to_string(), body)
}

#[allow(clippy::too_many_arguments)]
fn format_mainland_notification(
    trigger: &ReturnRouteTask,
    participating: &[ReturnRouteTask],
    row: &ReachabilityRow,
    stats: &HashMap<String, MainlandCarrierStat>,
    last_lines: &HashMap<String, String>,
    abnormal: &[String],
    recovered: &[String],
    online: bool,
    window_secs: i64,
    kind: &str,
    now: DateTime<Utc>,
) -> String {
    let mut node_name = trigger
        .client_info
        .as_ref()
        .map(|c| c.name.trim().to_string())
        .unwrap_or_default();
    if node_name.is_empty() {
        for t in participating {
            if let Some(c) = &t.client_info {
                if !c.name.trim().is_empty() {
                    node_name = c.name.trim().to_string();
                    break;
                }
            }
        }
    }
    if node_name.is_empty() {
        node_name = trigger.client.clone();
    }
    let ip_label = if trigger.ip_version == 6 || row.ip_version == 6 {
        "IPv6"
    } else {
        "IPv4"
    };
    let agent = if online { "在线" } else { "离线" };
    let started = row.abnormal_started_at.unwrap_or(now);
    let dur = (now - started).num_seconds().max(0);
    let dur_str = if dur >= 3600 {
        format!("{} 小时 {} 分钟", dur / 3600, (dur % 3600) / 60)
    } else {
        format!("{} 分钟", dur / 60)
    };
    let fmt_bj = |dt: DateTime<Utc>| {
        dt.with_timezone(&timeutil::beijing_offset())
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    };
    let join_names = |cs: &[String]| {
        cs.iter()
            .map(|c| return_route_carrier_name(c))
            .collect::<Vec<_>>()
            .join("、")
    };
    let short_name = |c: &str| {
        return_route_carrier_name(c)
            .strip_prefix("中国")
            .unwrap_or(return_route_carrier_name(c))
            .to_string()
    };
    let fmt_last_lines = |cs: &[String]| {
        let parts: Vec<String> = cs
            .iter()
            .filter_map(|c| {
                let l = last_lines.get(c).map(|s| s.trim()).unwrap_or("");
                if l.is_empty() {
                    None
                } else {
                    Some(format!("{} {l}", short_name(c)))
                }
            })
            .collect();
        if parts.is_empty() {
            "-".to_string()
        } else {
            parts.join("；")
        }
    };

    match kind {
        MAINLAND_EVENT_REPEAT => {
            let rates = abnormal
                .iter()
                .map(|c| {
                    let r = stats.get(c).map(|s| s.fail_rate * 100.0).unwrap_or(0.0);
                    format!("{} {:.0}%", short_name(c), r)
                })
                .collect::<Vec<_>>()
                .join("；");
            format!(
                "节点：{node_name}\n异常运营商：{}\n当前异常率：{rates}\nAgent 状态：{agent}\n已持续：{dur_str}\n最后检查：{}",
                join_names(abnormal),
                fmt_bj(now)
            )
        }
        MAINLAND_EVENT_RECOVERY => {
            let cons = recovered
                .iter()
                .map(|c| {
                    let n = stats.get(c).map(|s| s.consecutive).unwrap_or(0);
                    format!("{} {n} 次", short_name(c))
                })
                .collect::<Vec<_>>()
                .join("；");
            format!(
                "节点：{node_name}\n地址类型：{ip_label}\n恢复运营商：{}\n连续正常：{cons}\n当前线路：{}\n异常持续：{dur_str}\n恢复时间：{}",
                join_names(recovered),
                fmt_last_lines(recovered),
                fmt_bj(now)
            )
        }
        _ => {
            let conf = if row.high_confidence {
                "高置信度疑似被墙（三网同时异常）"
            } else {
                "疑似被墙"
            };
            let mins = (window_secs / 60).max(1);
            let mut lines = vec![
                format!("节点：{node_name}"),
                format!("地址类型：{ip_label}"),
                format!("异常运营商：{}", join_names(abnormal)),
                format!("统计窗口：最近 {mins} 分钟"),
            ];
            for c in abnormal {
                let st = stats.get(c).cloned().unwrap_or_default();
                lines.push(format!(
                    "{}：{}/{} 次探测异常，异常率 {:.0}%",
                    return_route_carrier_name(c),
                    st.failures,
                    st.valid,
                    st.fail_rate * 100.0
                ));
            }
            let path_ev = abnormal
                .iter()
                .map(|c| {
                    let sh = short_name(c);
                    let l = last_lines.get(c).map(|s| s.trim()).unwrap_or("");
                    let note = stats
                        .get(c)
                        .map(|s| s.last_note.trim().to_string())
                        .unwrap_or_default();
                    if !l.is_empty() && !note.is_empty() {
                        format!("{sh}仍识别为 {l}，但在 {note} 后提前截断")
                    } else if !l.is_empty() {
                        format!("{sh}仍识别为 {l}，但未达到历史终点锚点")
                    } else {
                        format!("{sh}连续无法达到历史终点锚点")
                    }
                })
                .collect::<Vec<_>>()
                .join("；");
            let ping_parts: Vec<String> = abnormal
                .iter()
                .filter_map(|c| {
                    let st = stats.get(c)?;
                    if !st.ping_ready {
                        return None;
                    }
                    let name = if st.ping_task_name.trim().is_empty() {
                        "延迟监测"
                    } else {
                        st.ping_task_name.trim()
                    };
                    let kind_str = if st.ping_type.trim().is_empty() {
                        "ICMP".to_string()
                    } else {
                        st.ping_type.trim().to_ascii_uppercase()
                    };
                    Some(format!(
                        "{} {name} {kind_str}，丢包 {}/{}（{:.0}%）",
                        short_name(c),
                        st.ping_lost,
                        st.ping_total,
                        st.ping_loss_rate * 100.0
                    ))
                })
                .collect();
            let ping_ev = if ping_parts.is_empty() {
                "-".to_string()
            } else {
                ping_parts.join("；")
            };
            lines.push(format!("Agent 状态：{agent}"));
            lines.push(format!("最后正常线路：{}", fmt_last_lines(abnormal)));
            lines.push(format!(
                "路径证据：{}",
                if path_ev.is_empty() {
                    "参与运营商均未达到历史终点锚点"
                } else {
                    &path_ev
                }
            ));
            lines.push(format!("辅助延迟：{ping_ev}"));
            lines.push(format!("置信度：{conf}"));
            lines.push(format!("异常开始：{}", fmt_bj(started)));
            lines.push(format!("判定时间：{}", fmt_bj(now)));
            lines.join("\n")
        }
    }
}

fn load_participating_tasks(
    db: &DbCore,
    client: &str,
    ip_version: i32,
) -> Result<Vec<ReturnRouteTask>, String> {
    let mut list = db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, name, client, carrier, region, target, ip_version, expected_line, protocol,
                    interval, switch_confirm, recovery_confirm, cooldown, notify, notify_recovery,
                    mainland_reachability_enabled, mainland_reachability_notify,
                    mainland_reachability_recovery_notify, mainland_reachability_ping_task_id,
                    enabled, created_at, updated_at
             FROM return_route_tasks
             WHERE client = ?1 AND ip_version = ?2 AND enabled != 0 AND mainland_reachability_enabled != 0
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![client, ip_version], super::row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })?;
    super::attach_client_info(db, &mut list);
    Ok(list)
}

fn load_reachability_row(
    db: &DbCore,
    client: &str,
    ip_version: i32,
) -> Result<Option<ReachabilityRow>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, client, ip_version, state, display, failed_carriers, carrier_evidence,
                    high_confidence, abnormal_started_at, last_changed_at, last_notified_at
             FROM return_route_reachability_statuses
             WHERE client = ?1 AND ip_version = ?2",
            params![client, ip_version],
            row_to_reachability,
        )
        .optional()
    })
}

fn row_to_reachability(r: &rusqlite::Row<'_>) -> Result<ReachabilityRow, rusqlite::Error> {
    let fc_raw = r.get::<_, Option<String>>(5)?.unwrap_or_default();
    let failed_carriers: Vec<String> = serde_json::from_str(&fc_raw).unwrap_or_default();
    Ok(ReachabilityRow {
        id: r.get(0)?,
        client: r.get(1)?,
        ip_version: r.get(2)?,
        state: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        display: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        failed_carriers,
        carrier_evidence: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        high_confidence: r.get::<_, i64>(7).unwrap_or(0) != 0,
        abnormal_started_at: r
            .get::<_, Option<String>>(8)?
            .and_then(|s| parse_db_dt(&s)),
        last_changed_at: r
            .get::<_, Option<String>>(9)?
            .and_then(|s| parse_db_dt(&s)),
        last_notified_at: r
            .get::<_, Option<String>>(10)?
            .and_then(|s| parse_db_dt(&s)),
    })
}

fn load_probe_samples(
    db: &DbCore,
    task_ids: &[u64],
    cutoff_str: &str,
) -> Result<Vec<ProbeSampleRow>, String> {
    if task_ids.is_empty() {
        return Ok(Vec::new());
    }
    db.with_conn(|conn| {
        let mut out = Vec::new();
        for &tid in task_ids {
            let mut stmt = conn.prepare(
                "SELECT task_id, outcome, classified_line, line_state, terminal_anchor,
                        baseline_version, checked_at
                 FROM return_route_probe_samples
                 WHERE task_id = ?1 AND checked_at >= ?2
                 ORDER BY checked_at DESC",
            )?;
            let rows = stmt.query_map(params![tid as i64, cutoff_str], |r| {
                let checked = r
                    .get::<_, String>(6)
                    .ok()
                    .and_then(|s| parse_db_dt(&s))
                    .unwrap_or_else(Utc::now);
                Ok(ProbeSampleRow {
                    task_id: r.get::<_, i64>(0)?.max(0) as u64,
                    outcome: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    classified_line: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    line_state: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    terminal_anchor: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    baseline_version: r.get::<_, i32>(5).unwrap_or(0),
                    checked_at: checked,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    })
}

fn load_client_for_notify(db: &DbCore, uuid: &str) -> Client {
    let mut c = Client {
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
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    if let Ok(Some(name)) = db.with_conn(|conn| {
        conn.query_row(
            "SELECT name FROM clients WHERE uuid = ?1",
            params![uuid],
            |r| r.get::<_, String>(0),
        )
        .optional()
    }) {
        c.name = name;
    }
    c
}

pub fn reachability_views_for_tasks(
    db: &DbCore,
    tasks: &[ReturnRouteTask],
) -> Result<Vec<ReturnRouteReachabilityView>, String> {
    if tasks.is_empty() {
        return Ok(Vec::new());
    }
    let mut wanted: HashSet<(String, i32)> = HashSet::new();
    let mut clients: HashSet<String> = HashSet::new();
    for t in tasks {
        wanted.insert((t.client.clone(), t.ip_version));
        clients.insert(t.client.clone());
    }
    db.with_conn(|conn| {
        let mut views = Vec::new();
        for client in &clients {
            let mut stmt = conn.prepare(
                "SELECT id, client, ip_version, state, display, failed_carriers, carrier_evidence,
                        high_confidence, abnormal_started_at, last_changed_at, last_notified_at
                 FROM return_route_reachability_statuses WHERE client = ?1",
            )?;
            let rows = stmt.query_map(params![client], row_to_reachability)?;
            for row in rows {
                let r = row?;
                if wanted.contains(&(r.client.clone(), r.ip_version)) {
                    views.push(reachability_row_to_view(r));
                }
            }
        }
        Ok(views)
    })
}

fn reachability_row_to_view(row: ReachabilityRow) -> ReturnRouteReachabilityView {
    let mut view = ReturnRouteReachabilityView {
        client: row.client,
        ip_version: row.ip_version,
        state: row.state,
        display: row.display,
        failed_carriers: row.failed_carriers,
        high_confidence: row.high_confidence,
        abnormal_started_at: row.abnormal_started_at,
        last_changed_at: row.last_changed_at,
        last_lines: HashMap::new(),
        evidence: Vec::new(),
        window_seconds: 0,
    };
    if !row.carrier_evidence.is_empty() {
        if let Ok(blob) = serde_json::from_str::<MainlandEvidenceBlob>(&row.carrier_evidence) {
            view.evidence = blob.evidence;
            view.last_lines = blob.last_lines;
            view.window_seconds = blob.window_seconds;
        }
    }
    view
}

pub fn blocked_mainland_task_ids(db: &DbCore) -> Result<HashSet<u64>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT t.id FROM return_route_reachability_statuses s
             JOIN return_route_tasks t
               ON t.client = s.client AND t.ip_version = s.ip_version
             WHERE s.display = ?1 AND t.mainland_reachability_enabled != 0",
        )?;
        let rows = stmt.query_map(params![MAINLAND_DISPLAY_SUSPECTED_BLOCKED], |r| {
            Ok(r.get::<_, i64>(0)?.max(0) as u64)
        })?;
        let mut set = HashSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    })
}
